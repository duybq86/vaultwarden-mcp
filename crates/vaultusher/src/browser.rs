//! The private browser a sign-in runs in, and the hand-over of the session to the browser of the agent.

use std::fs::File;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use rustix::fs::{FlockOperation, OFlags, flock};
use serde_json::{Value, json};
use tokio::process::{Child, Command};
use url::{Host, Url};

use crate::cdp::{Cdp, Page};
use crate::config::BrowserConfig;
use crate::error::{AgentError, Result};
use crate::guard::Guard;
use crate::login::still_signed_out;
use crate::origin::Binding;

/// Checks the configured endpoint. The connection is not encrypted and carries sessions, so it must be a loopback address,
/// written as a number: a name could resolve to another machine.
#[must_use]
pub fn endpoint(cfg: &BrowserConfig) -> Option<Url> {
    let u = Url::parse(&cfg.cdp_endpoint).ok()?;
    let local = match u.host() {
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        _ => false,
    };
    (u.scheme() == "http" && local).then_some(u)
}

/// Connects to the browser of the agent.
///
/// # Errors
/// [`AgentError::BrowserUnavailable`].
pub async fn agent_browser(cfg: &BrowserConfig) -> Result<Cdp> {
    Cdp::connect(&endpoint(cfg).ok_or(AgentError::BrowserUnavailable)?).await
}

const PREFIX: &str = "vaultusher-";
const LOCK: &str = "lock";

/// A browser process and its directory. Dropping it ends every process of the browser, then removes the directory.
pub struct Reaper {
    child: Child,
    dir: Option<tempfile::TempDir>,
    /// Held while this process lives, so that [`sweep`] can tell a directory in use from one left behind.
    _lock: Option<File>,
}

impl Reaper {
    /// Starts `cmd` in a process group of its own.
    ///
    /// # Errors
    /// The error of the operating system.
    pub fn spawn(
        cmd: &mut Command,
        dir: tempfile::TempDir,
        lock: Option<File>,
    ) -> std::io::Result<Self> {
        let child = cmd.process_group(0).kill_on_drop(true).spawn()?;
        Ok(Reaper {
            child,
            dir: Some(dir),
            _lock: lock,
        })
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        use rustix::process::{Pid, Signal, kill_process_group};
        // `id` is `None` once the process was waited for, so the number cannot belong to someone else
        if let Some(pid) = self
            .child
            .id()
            .and_then(|p| i32::try_from(p).ok())
            .and_then(Pid::from_raw)
        {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        let Some(dir) = self.dir.take().map(tempfile::TempDir::keep) else {
            return;
        };
        // A process that is still dying can write once more: remove until the directory stays away.
        let mut gone = 0;
        for _ in 0..80 {
            let _ = std::fs::remove_dir_all(&dir);
            gone = if dir.exists() { 0 } else { gone + 1 };
            if gone == 3 {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        // The next start sweeps it. It holds no session: see `Private`.
        eprintln!("{{\"event\":\"profile_not_removed\"}}");
    }
}

/// Removes directories of private browsers whose Vaultusher was killed before it could do so.
pub fn sweep(base: &Path) {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let me = rustix::process::geteuid().as_raw();
    for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
        let path = e.path();
        let ours = e.file_name().to_string_lossy().starts_with(PREFIX)
            && std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && m.uid() == me);
        if !ours {
            continue;
        }
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
            .open(path.join(LOCK));
        // Without a lock file it is not one of ours, or it is being made right now.
        if let Ok(f) = lock
            && flock(&f, FlockOperation::NonBlockingLockExclusive).is_ok()
        {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// A browser with an empty temporary profile. It is reachable only through two pipes held by this process; there is no
/// port. It ends when this value is dropped, or when this process dies and the pipes close.
///
/// The sign-in runs in a browser context of its own, which Chrome keeps in memory like a private window. So even a
/// profile that is left behind holds no cookie and no storage of the site.
pub struct Private {
    pub cdp: Cdp,
    /// The browser context of the sign-in.
    pub context: String,
    _process: Reaper,
}

async fn new_context(cdp: &Cdp) -> Result<String> {
    let c = cdp
        .call(None, "Target.createBrowserContext", json!({}))
        .await?;
    c["browserContextId"]
        .as_str()
        .map(str::to_owned)
        .ok_or(AgentError::BrowserCommand)
}

impl Private {
    /// Starts it with the user agent of the agent's browser, since some sites tie a session to it.
    ///
    /// # Errors
    /// [`AgentError::BrowserUnavailable`].
    pub async fn launch(cfg: &BrowserConfig, user_agent: &str) -> Result<Private> {
        use command_fds::{CommandFdExt as _, FdMapping};
        use rustix::pipe::{PipeFlags, pipe_with};
        use tokio::net::unix::pipe;

        let gone = AgentError::BrowserUnavailable;
        let base = std::env::temp_dir();
        sweep(&base);
        let dir = tempfile::Builder::new()
            .prefix(PREFIX)
            .tempdir_in(base)
            .map_err(|_| gone)?;
        let lock = File::create(dir.path().join(LOCK)).map_err(|_| gone)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|_| gone)?;
        let (child_in, our_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let (our_in, child_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let mut cmd = Command::new(&cfg.executable);
        cmd.arg("--remote-debugging-pipe")
            .arg(format!(
                "--user-data-dir={}",
                dir.path().join("profile").display()
            ))
            .args([
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-breakpad",
                "--disable-component-update",
                "--disable-extensions",
                "--disable-sync",
                "--password-store=basic",
                "--use-mock-keychain",
                // http and https connect directly. Everything else, which is WebSockets, goes to a port where nothing
                // listens: the network gate does not see them.
                "--proxy-server=http=direct://;https=direct://;socks=127.0.0.1:9",
                "--proxy-bypass-list=<-loopback>",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            ]);
        if cfg.headless {
            cmd.arg("--headless=new");
        }
        if !user_agent.is_empty() {
            cmd.arg(format!("--user-agent={user_agent}"));
        }
        cmd.arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .fd_mappings(vec![
                FdMapping {
                    parent_fd: child_in,
                    child_fd: 3,
                },
                FdMapping {
                    parent_fd: child_out,
                    child_fd: 4,
                },
            ])
            .map_err(|_| gone)?;
        let process = Reaper::spawn(&mut cmd, dir, Some(lock)).map_err(|_| gone)?;
        // closes our copies of the ends that belong to the child
        drop(cmd);
        let cdp = Cdp::over_pipe(
            pipe::Sender::from_owned_fd(our_out).map_err(|_| gone)?,
            pipe::Receiver::from_owned_fd(our_in).map_err(|_| gone)?,
        );
        let context = new_context(&cdp).await.map_err(|_| gone)?;
        Ok(Private {
            cdp,
            context,
            _process: process,
        })
    }
}

/// The user agent string of a browser.
pub async fn user_agent(cdp: &Cdp) -> String {
    cdp.call(None, "Browser.getVersion", json!({}))
        .await
        .ok()
        .and_then(|v| v["userAgent"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The cookies to hand over: those of the item's own hosts, without any that hold a secret in a known encoding.
fn session_cookies(all: &Value, binding: &Binding, guard: &Guard) -> Vec<Value> {
    let mut out = Vec::new();
    for c in all["cookies"].as_array().into_iter().flatten() {
        let domain = c["domain"].as_str().unwrap_or("");
        if !binding.owns_cookie(domain) || guard.leaks(&c.to_string()) {
            continue;
        }
        let mut n = json!({"name": c["name"], "value": c["value"], "path": c["path"],
            "secure": c["secure"], "httpOnly": c["httpOnly"]});
        if domain.starts_with('.') {
            n["domain"] = json!(domain);
        } else {
            // a host-only cookie must be given by address: `domain` would widen it to subdomains
            let scheme = if c["secure"] == json!(true) {
                "https"
            } else {
                "http"
            };
            let host = if domain.contains(':') && !domain.starts_with('[') {
                format!("[{domain}]")
            } else {
                domain.to_owned()
            };
            n["url"] = json!(format!(
                "{scheme}://{host}{}",
                c["path"].as_str().unwrap_or("/")
            ));
        }
        for k in ["sameSite", "priority", "partitionKey"] {
            if let Some(v) = c.get(k) {
                n[k] = v.clone();
            }
        }
        if c["session"] != json!(true) {
            n["expires"] = c["expires"].clone();
        }
        out.push(n);
    }
    out
}

/// Opens the signed-in session in the agent's browser and returns the tab.
///
/// The session gets a browser context of its own, like a private window: it neither changes the sessions the agent's
/// browser already has nor reaches other tabs. Only cookies move. The tab opens at `at`, an address that was known before
/// the secret was used. If the session does not work there, the context is removed again.
///
/// # Errors
/// [`AgentError::SessionNotTransferred`], or see [`Cdp::call`].
pub async fn hand_over<'a>(
    private: &Private,
    to: &'a Cdp,
    at: &Url,
    start: &Url,
    binding: &Binding,
    guard: &Guard,
) -> Result<Page<'a>> {
    let all = private
        .cdp
        .call(
            None,
            "Storage.getCookies",
            json!({"browserContextId": private.context}),
        )
        .await?;
    let cookies = session_cookies(&all, binding, guard);
    if cookies.is_empty() {
        return Err(AgentError::SessionNotTransferred);
    }
    let context = new_context(to).await?;
    let opened = async {
        to.call(
            None,
            "Storage.setCookies",
            json!({"cookies": cookies, "browserContextId": context}),
        )
        .await?;
        let page = Page::open(to, Some(&context)).await?;
        page.navigate(at.as_str()).await?;
        if still_signed_out(&page, binding, start).await? {
            return Err(AgentError::SessionNotTransferred);
        }
        Ok(page)
    }
    .await;
    if opened.is_err() {
        let _ = to
            .call(
                None,
                "Target.disposeBrowserContext",
                json!({"browserContextId": context}),
            )
            .await;
    }
    opened
}

#[cfg(test)]
mod tests {
    use super::*;
    use vwclient::{ItemUri, UriMatch};

    #[test]
    fn endpoint_must_be_a_loopback_address() {
        let ok = |e: &str| {
            endpoint(&BrowserConfig {
                cdp_endpoint: e.into(),
                executable: "/b".into(),
                headless: true,
                login_timeout_seconds: 60,
            })
            .is_some()
        };
        assert!(ok("http://127.0.0.1:9222") && ok("http://[::1]:9222"));
        for bad in [
            "http://browser.test:9222",
            "http://localhost:9222",
            "http://10.0.0.1:9222",
            "http://0.0.0.0:9222",
            "ws://127.0.0.1:9222",
            "file:///x",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn sweeps_only_what_nobody_holds() {
        let base = tempfile::tempdir().unwrap();
        let make = |n: &str, lock: bool| {
            let d = base.path().join(n);
            std::fs::create_dir_all(d.join("profile")).unwrap();
            lock.then(|| File::create(d.join(LOCK)).unwrap())
        };
        let held = make("vaultusher-held", true).unwrap();
        flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
        drop(make("vaultusher-dead", true));
        make("vaultusher-nolock", false);
        make("other", true);
        sweep(base.path());
        let mut left: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["other", "vaultusher-held", "vaultusher-nolock"]);
    }

    #[test]
    fn cookies_keep_their_scope() {
        let b = Binding::new(
            &[ItemUri {
                uri: "https://login.a.test".into(),
                match_type: UriMatch::Default,
            }],
            &[],
        );
        let g = Guard::new();
        g.protect(b"hunter2-x", "p");
        let c = |n: &str, d: &str, v: &str| json!({"name": n, "value": v, "domain": d, "path": "/", "secure": true, "httpOnly": true, "session": true});
        let all = json!({"cookies": [c("host", "login.a.test", "1"), c("parent", ".a.test", "2"),
            c("sibling", "b.a.test", "3"), c("echo", "login.a.test", "hunter2-x")]});
        let out = session_cookies(&all, &b, &g);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["url"], "https://login.a.test/");
        assert!(out[0].get("domain").is_none());
        assert_eq!(out[1]["domain"], ".a.test");
    }
}

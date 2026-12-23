//! The private browser a sign-in runs in, and the hand-over of the session to the browser of the agent.

use std::fs::File;
use std::io::{Read as _, Write as _};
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
/// written as a number: a name could resolve to another machine. Nothing but host and port is accepted, since agents get to
/// see the endpoint and a user name, path or query could hold a credential.
#[must_use]
pub fn endpoint(cfg: &BrowserConfig) -> Option<Url> {
    let u = Url::parse(&cfg.cdp_endpoint).ok()?;
    let local = match u.host() {
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        _ => false,
    };
    let bare = u.username().is_empty()
        && u.password().is_none()
        && u.path() == "/"
        && u.query().is_none()
        && u.fragment().is_none();
    (u.scheme() == "http" && local && bare).then_some(u)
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
const PROFILE: &str = "profile";
/// The content of the lock file. It tells our directories from others that happen to have the same name.
const MARK: &[u8] = b"private browser of vaultusher\n";

/// The environment variables the private browser gets. Others can make it write down TLS keys (`SSLKEYLOGFILE`), load
/// foreign code or take extra flags.
const ENVIRONMENT: [&str; 10] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "TZ",
    // for a browser with a window
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
];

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

/// Makes the directory of a private browser. The lock file gets its name when it is locked and complete, so that [`sweep`]
/// never sees one that nobody holds yet.
fn make_dir(base: &Path) -> std::io::Result<(tempfile::TempDir, File)> {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::Builder::new()
        .prefix(PREFIX)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(base)?;
    let new = dir.path().join("lock.new");
    let mut lock = File::create_new(&new)?;
    flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
    lock.write_all(MARK)?;
    std::fs::rename(new, dir.path().join(LOCK))?;
    Ok((dir, lock))
}

/// Whether a directory was made by [`make_dir`] and nobody uses it any more. The returned file holds its lock.
fn abandoned(dir: &Path) -> Option<File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let me = rustix::process::geteuid().as_raw();
    let m = std::fs::symlink_metadata(dir).ok()?;
    if !m.is_dir() || m.uid() != me || m.mode() & 0o077 != 0 {
        return None;
    }
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(dir.join(LOCK))
        .ok()?;
    if !lock.metadata().ok()?.is_file() {
        return None;
    }
    flock(&lock, FlockOperation::NonBlockingLockExclusive).ok()?;
    let mut mark = Vec::new();
    (&lock)
        .take(MARK.len() as u64 + 1)
        .read_to_end(&mut mark)
        .ok()?;
    let only_ours = std::fs::read_dir(dir)
        .ok()?
        .all(|e| e.is_ok_and(|e| [LOCK, PROFILE].iter().any(|n| e.file_name() == *n)));
    (mark == MARK && only_ours).then_some(lock)
}

/// Removes directories of private browsers whose Vaultusher was killed before it could do so.
pub fn sweep(base: &Path) {
    for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().starts_with(PREFIX)
            && let Some(_lock) = abandoned(&e.path())
        {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// A browser with an empty temporary profile. It is reachable only through two pipes held by this process; there is no
/// port. It ends when this value is dropped, or when this process dies and the pipes close.
///
/// The sign-in runs in a browser context of its own, which Chrome keeps in memory like a private window. So even a
/// profile that is left behind holds no cookie and no storage of the site. In such a context Chrome also ignores
/// `dns-prefetch` and `preconnect`, which would pass the network gate.
pub struct Private {
    pub cdp: Cdp,
    /// The browser context of the sign-in.
    pub context: String,
    _process: Reaper,
}

/// Makes a browser context that the browser itself removes, with its tabs and cookies, when the connection `cdp` ends.
/// That holds however it ends: an error, a cancelled call, or the death of this process.
async fn new_context(cdp: &Cdp) -> Result<String> {
    let c = cdp
        .call(
            None,
            "Target.createBrowserContext",
            json!({"disposeOnDetach": true}),
        )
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
        let (dir, lock) = make_dir(&base).map_err(|_| gone)?;
        let (child_in, our_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let (our_in, child_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let mut cmd = Command::new(&cfg.executable);
        cmd.env_clear()
            .envs(
                ENVIRONMENT
                    .iter()
                    .filter_map(|n| Some((n, std::env::var_os(n)?))),
            )
            .arg("--remote-debugging-pipe")
            .arg(format!(
                "--user-data-dir={}",
                dir.path().join(PROFILE).display()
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
                // no UDP for WebRTC; TURN over TCP is still possible
                "--webrtc-ip-handling-policy=disable_non_proxied_udp",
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

/// Opens the signed-in session in the agent's browser and returns the target id of the tab.
///
/// The session gets a browser context of its own, like a private window: it neither changes the sessions the agent's
/// browser already has nor reaches other tabs. Only cookies move. The tab opens at `at`, an address that was known before
/// the secret was used.
///
/// The context lives as long as the connection `to`. Keep the connection for as long as the session is wanted, and drop it
/// to remove the session.
///
/// # Errors
/// [`AgentError::SessionNotTransferred`], or see [`Cdp::call`].
pub async fn hand_over(
    private: &Private,
    to: &Cdp,
    at: &Url,
    start: &Url,
    binding: &Binding,
    guard: &Guard,
) -> Result<String> {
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
    page.detach().await;
    Ok(page.target)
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
            "http://name@127.0.0.1:9222",
            "http://:secret@127.0.0.1:9222",
            "http://127.0.0.1:9222/path",
            "http://127.0.0.1:9222/?token=x",
            "http://127.0.0.1:9222/#x",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn sweeps_only_what_nobody_holds() {
        let base = tempfile::tempdir().unwrap();
        // in use
        let (held, _lock) = make_dir(base.path()).unwrap();
        // left behind
        let (dead, _) = make_dir(base.path()).unwrap();
        std::fs::create_dir_all(dead.path().join(PROFILE).join("Default")).unwrap();
        // the same name, but not ours, or not surely ours
        let make = |n: &str, mark: &[u8], extra: Option<&str>, mode: u32| {
            use std::os::unix::fs::PermissionsExt as _;
            let d = base.path().join(n);
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join(LOCK), mark).unwrap();
            if let Some(x) = extra {
                std::fs::write(d.join(x), "").unwrap();
            }
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        make("other", MARK, None, 0o700);
        make("vaultusher-extra", MARK, Some("notes"), 0o700);
        make("vaultusher-foreign", b"", None, 0o700);
        make("vaultusher-longer", &[MARK, b"x"].concat(), None, 0o700);
        make("vaultusher-open", MARK, None, 0o755);
        std::fs::create_dir(base.path().join("vaultusher-nolock")).unwrap();
        let mut want: Vec<_> = [
            "other",
            "vaultusher-extra",
            "vaultusher-foreign",
            "vaultusher-longer",
            "vaultusher-nolock",
            "vaultusher-open",
        ]
        .map(str::to_owned)
        .into();
        want.push(
            held.path()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned(),
        );
        want.sort();
        sweep(base.path());
        let mut left: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, want);
    }

    /// Many at once make and sweep: nobody loses a directory in use, and nobody fails to lock its own.
    #[test]
    fn making_and_sweeping_do_not_race() {
        let base = tempfile::tempdir().unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..200 {
                        let (dir, _lock) = make_dir(base.path()).unwrap();
                        sweep(base.path());
                        assert!(dir.path().join(LOCK).exists());
                    }
                });
            }
        });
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

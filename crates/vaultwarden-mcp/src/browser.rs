//! The private browser a sign-in runs in, and the hand-over of the session to the browser of the agent.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rustix::fs::{FlockOperation, OFlags, flock};
use serde_json::{Value, json};
use tokio::process::{Child, Command};
use url::{Host, Url};

use crate::cdp::{Cdp, Page};
use crate::config::BrowserConfig;
use crate::confine::{self, Filter, Reach};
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

const PREFIX: &str = "vaultwarden-mcp-";
const LOCK: &str = "lock";
/// Its name until it is locked and complete.
const NEW_LOCK: &str = "lock.new";
/// Making a directory takes milliseconds. One that is unfinished for this long was given up.
const UNFINISHED: Duration = Duration::from_secs(600);
const PROFILE: &str = "profile";
/// The content of the lock file. It tells our directories from others that happen to have the same name.
const MARK: &[u8] = b"private browser of vaultwarden-mcp\n";

/// The environment variables the private browser gets. Others can make it write down TLS keys (`SSLKEYLOGFILE`), load
/// foreign code or take extra flags.
pub(crate) const ENVIRONMENT: [&str; 10] = [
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
    let new = dir.path().join(NEW_LOCK);
    let mut lock = File::create_new(&new)?;
    flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
    lock.write_all(MARK)?;
    std::fs::rename(new, dir.path().join(LOCK))?;
    Ok((dir, lock))
}

/// Removes an empty directory that [`make_dir`] could not fill because the process was killed. Emptiness cannot prove whose
/// it is, but nothing is lost with it. The age keeps this away from one that is being made right now.
fn sweep_empty(dir: &Path) {
    let old = |m: &std::fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|t| t > UNFINISHED)
    };
    let random = dir
        .file_name()
        .and_then(|n| n.to_str()?.strip_prefix(PREFIX))
        .is_some_and(|r| r.len() == 6 && r.bytes().all(|b| b.is_ascii_alphanumeric()));
    if random && ours(dir).as_ref().is_some_and(old) {
        let _ = std::fs::remove_dir(dir); // fails if there is anything in it
    }
}

/// The metadata of a private directory of this user.
fn ours(dir: &Path) -> Option<std::fs::Metadata> {
    use std::os::unix::fs::MetadataExt as _;
    let me = rustix::process::geteuid().as_raw();
    std::fs::symlink_metadata(dir)
        .ok()
        .filter(|m| m.is_dir() && m.uid() == me && m.mode() & 0o077 == 0)
}

/// Whether a directory was made by [`make_dir`] and nobody uses it any more. `name` is the name of the lock file. The returned
/// file holds its lock.
fn abandoned(dir: &Path, name: &str) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    ours(dir)?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(dir.join(name))
        .ok()?;
    if !lock.metadata().ok()?.is_file() {
        return None;
    }
    let mut mark = Vec::new();
    (&lock)
        .take(MARK.len() as u64 + 1)
        .read_to_end(&mut mark)
        .ok()?;
    if mark != MARK {
        return None;
    }
    // Only now: a file without the mark may be one that its maker is about to lock.
    flock(&lock, FlockOperation::NonBlockingLockExclusive).ok()?;
    let only_ours = std::fs::read_dir(dir)
        .ok()?
        .all(|e| e.is_ok_and(|e| [name, PROFILE].iter().any(|n| e.file_name() == *n)));
    only_ours.then_some(lock)
}

/// The profile of a private browser: empty but for one preference, which stops the browser from fetching pages ahead of time.
/// Such requests (speculation rules) go past the network gate, with whatever a page puts into the address, and the page
/// they bring can then be shown without a request. 2 means never. Command line switches for the same had no effect. A policy
/// of the machine wins over this value: see [`never_fetches_ahead`].
fn make_profile(dir: &Path) -> std::io::Result<PathBuf> {
    let profile = dir.join(PROFILE);
    std::fs::create_dir_all(profile.join("Default"))?;
    std::fs::write(
        profile.join("Default/Preferences"),
        r#"{"net":{"network_prediction_options":2}}"#,
    )?;
    Ok(profile)
}

/// Removes directories of private browsers whose Vaultwarden MCP was killed before it could do so.
pub fn sweep(base: &Path) {
    for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
        if !e.file_name().to_string_lossy().starts_with(PREFIX) {
            continue;
        }
        let dir = e.path();
        // The mark is written under the lock. So a file that has it and is not locked belongs to a dead process, also under
        // its first name.
        if let Some(_lock) = [LOCK, NEW_LOCK].iter().find_map(|n| abandoned(&dir, n)) {
            let _ = std::fs::remove_dir_all(&dir);
        } else {
            sweep_empty(&dir);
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
    /// With `confine_network`: the only way of this browser to the network.
    pub filter: Option<Filter>,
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
    /// Starts it with the user agent of the agent's browser, since some sites tie a session to it. `reach` counts only with
    /// `confine_network`.
    ///
    /// # Errors
    /// [`AgentError::BrowserUnavailable`], or [`AgentError::UnsafeBrowser`] when it may fetch pages ahead of time.
    pub async fn launch(cfg: &BrowserConfig, user_agent: &str, reach: Reach) -> Result<Private> {
        use command_fds::{CommandFdExt as _, FdMapping};
        use rustix::pipe::{PipeFlags, pipe_with};
        use tokio::net::unix::pipe;

        let gone = AgentError::BrowserUnavailable;
        let base = std::env::temp_dir();
        sweep(&base);
        let (dir, lock) = make_dir(&base).map_err(|_| gone)?;
        let profile = make_profile(dir.path()).map_err(|_| gone)?;
        let (child_in, our_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let (our_in, child_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let mut cmd;
        let mut door = None;
        if cfg.confine_network {
            let (ours, theirs) = std::os::unix::net::UnixStream::pair().map_err(|_| gone)?;
            cmd = Command::new(std::env::current_exe().map_err(|_| gone)?);
            cmd.arg(confine::COMMAND).arg(&cfg.executable);
            cmd.stdin(std::os::fd::OwnedFd::from(theirs));
            door = Some(ours);
        } else {
            cmd = Command::new(&cfg.executable);
            cmd.stdin(Stdio::null());
        }
        // http and https go out directly or through the filter. Everything else, which is WebSockets, goes to a port where
        // nothing listens: the network gate does not see them.
        let way = if door.is_some() {
            format!("socks5://{}", confine::PROXY)
        } else {
            "direct://".into()
        };
        cmd.env_clear()
            .envs(
                ENVIRONMENT
                    .iter()
                    .filter_map(|n| Some((n, std::env::var_os(n)?))),
            )
            .arg("--remote-debugging-pipe")
            .arg(format!("--user-data-dir={}", profile.display()))
            .args([
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                // a page from that cache would come back without a request, and so past the network gate
                "--disable-back-forward-cache",
                "--disable-breakpad",
                "--disable-component-update",
                "--disable-extensions",
                "--disable-sync",
                // The answer "103 Early Hints" makes Chrome fetch any address past the network gate. It does so for HTTP/2
                // and HTTP/3 only, unless the first of these features is on. The second one stops `<link rel=prerender>`,
                // which ignores the preference in `make_profile`.
                "--disable-http2",
                "--disable-quic",
                "--disable-features=EnableEarlyHintsOnHttp11",
                "--enable-features=NoStatePrefetchHoldback",
                "--password-store=basic",
                "--use-mock-keychain",
                "--proxy-bypass-list=<-loopback>",
                // no UDP for WebRTC; TURN over TCP is still possible
                "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            ])
            .arg(format!(
                "--proxy-server=http={way};https={way};socks=127.0.0.1:9"
            ));
        if cfg.headless {
            cmd.arg("--headless=new");
        }
        if !user_agent.is_empty() {
            cmd.arg(format!("--user-agent={user_agent}"));
        }
        cmd.arg("about:blank")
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
        let filter = match door {
            Some(d) => Some(
                Filter::start(d, reach)
                    .await
                    .ok_or(AgentError::UnsafeBrowser)?,
            ),
            None => None,
        };
        let cdp = Cdp::over_pipe(
            pipe::Sender::from_owned_fd(our_out).map_err(|_| gone)?,
            pipe::Receiver::from_owned_fd(our_in).map_err(|_| gone)?,
        );
        let context = new_context(&cdp).await.map_err(|_| gone)?;
        if !never_fetches_ahead(&cdp).await {
            return Err(AgentError::UnsafeBrowser);
        }
        Ok(Private {
            cdp,
            context,
            filter,
            _process: process,
        })
    }
}

/// How long the question of [`never_fetches_ahead`] may take in all.
const ASK: Duration = Duration::from_secs(15);

/// Asks the browser whether the preference of [`make_profile`] is in effect. Only its settings pages can tell the value that
/// counts after policies; this one is the smallest. No answer in time counts as a no. This looks once, at the start: a policy
/// that arrives later is not seen.
async fn never_fetches_ahead(cdp: &Cdp) -> bool {
    let ask = async {
        let page = Page::open(cdp, None).await?;
        page.navigate("chrome://settings/strings.m.js").await?;
        let mut value = Value::Null;
        while value.is_null() {
            let r = page
                .call(
                    "Runtime.evaluate",
                    json!({"awaitPromise": true, "returnByValue": true, "expression":
                        "globalThis.chrome?.settingsPrivate?.getPref('net.network_prediction_options').then(p => p.value)"}),
                )
                .await;
            // fails, or gives nothing, while the page is still on its way
            value = r.map_or(Value::Null, |r| r["result"]["value"].clone());
            if value.is_null() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        cdp.call(None, "Target.closeTarget", json!({"targetId": page.target}))
            .await?;
        Ok::<_, AgentError>(value == json!(2))
    };
    tokio::time::timeout(ASK, ask)
        .await
        .is_ok_and(|r| r.unwrap_or(false))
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
/// The context lives as long as the connection `to`. On success a task keeps the connection until the last tab of the
/// context is closed; otherwise it ends here.
///
/// # Errors
/// [`AgentError::SessionNotTransferred`], or see [`Cdp::call`].
pub async fn hand_over(
    private: &Private,
    to: Cdp,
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
    let context = new_context(&to).await?;
    to.call(
        None,
        "Storage.setCookies",
        json!({"cookies": cookies, "browserContextId": context}),
    )
    .await?;
    let page = Page::open(&to, Some(&context)).await?;
    page.navigate(at.as_str()).await?;
    if still_signed_out(&page, binding, start).await? {
        return Err(AgentError::SessionNotTransferred);
    }
    page.detach().await;
    let target = page.target;
    tokio::spawn(keep(to, context));
    Ok(target)
}

/// Holds the connection while the context has a tab. The agent may open more tabs in it and close the first one.
async fn keep(cdp: Cdp, context: String) {
    let discover = json!({"discover": true, "filter": [{"type": "page"}]});
    if cdp
        .call(None, "Target.setDiscoverTargets", discover)
        .await
        .is_err()
    {
        return;
    }
    while let Ok(t) = cdp.call(None, "Target.getTargets", json!({})).await {
        let tabs = t["targetInfos"].as_array();
        let open = |t: &Value| t["type"] == "page" && t["browserContextId"] == json!(context);
        if !tabs.is_some_and(|t| t.iter().any(open)) {
            return;
        }
        cdp.tab_closed().await;
    }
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
                confine_network: false,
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
        make("vaultwarden-mcp-extra", MARK, Some("notes"), 0o700);
        make("vaultwarden-mcp-foreign", b"", None, 0o700);
        make(
            "vaultwarden-mcp-longer",
            &[MARK, b"x"].concat(),
            None,
            0o700,
        );
        make("vaultwarden-mcp-open", MARK, None, 0o755);
        std::fs::create_dir(base.path().join("vaultwarden-mcp-nolock")).unwrap();
        let mut want: Vec<_> = [
            "other",
            "vaultwarden-mcp-extra",
            "vaultwarden-mcp-foreign",
            "vaultwarden-mcp-longer",
            "vaultwarden-mcp-nolock",
            "vaultwarden-mcp-open",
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

    #[test]
    fn sweeps_unfinished_directories_only_when_sure() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tempfile::tempdir().unwrap();
        for (name, content, old, stays) in [
            ("vaultwarden-mcp-empty1", None, true, false),
            ("vaultwarden-mcp-fresh1", None, false, true),
            ("vaultwarden-mcp-my-own-name", None, true, true),
            ("vaultwarden-mcp-marked", Some(MARK), false, false),
            ("vaultwarden-mcp-blank1", Some(&b""[..]), true, true),
            ("vaultwarden-mcp-other1", Some(&b"mine"[..]), true, true),
        ] {
            let d = base.path().join(name);
            std::fs::create_dir(&d).unwrap();
            if let Some(c) = content {
                std::fs::write(d.join(NEW_LOCK), c).unwrap();
            }
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            if old {
                let t = std::time::SystemTime::now() - UNFINISHED * 2;
                File::open(&d).unwrap().set_modified(t).unwrap();
            }
            sweep(base.path());
            assert_eq!(d.exists(), stays, "{name}");
        }
        // one that is being made: marked, but locked
        let d = base.path().join("vaultwarden-mcp-making");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(d.join(NEW_LOCK), MARK).unwrap();
        let f = File::open(d.join(NEW_LOCK)).unwrap();
        flock(&f, FlockOperation::NonBlockingLockExclusive).unwrap();
        sweep(base.path());
        assert!(d.exists());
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

//! The browser of the agent, and the private browser used for isolated sign-in.

use serde_json::{Value, json};
use url::Url;

use crate::cdp::{Cdp, Page};
use crate::config::BrowserConfig;
use crate::error::{AgentError, Result};
use crate::guard::Guard;
use crate::origin::{Binding, is_loopback, origin_of};

/// Checks the configured endpoint. The browser behind it is handed sessions, so an address outside this machine needs
/// an explicit setting.
#[must_use]
pub fn endpoint(cfg: &BrowserConfig) -> Option<Url> {
    let u = Url::parse(&cfg.cdp_endpoint).ok()?;
    (u.scheme() == "http" && (is_loopback(&u) || cfg.allow_remote_cdp)).then_some(u)
}

/// Connects to the browser of the agent.
///
/// # Errors
/// [`AgentError::BrowserUnavailable`].
pub async fn agent_browser(cfg: &BrowserConfig) -> Result<Cdp> {
    Cdp::connect(&endpoint(cfg).ok_or(AgentError::BrowserUnavailable)?).await
}

/// A browser process and its temporary profile. Dropping it ends every process of the browser and removes the profile,
/// which may hold the cookies of a signed-in session.
#[cfg(unix)]
pub struct Reaper {
    child: tokio::process::Child,
    profile: Option<tempfile::TempDir>,
}

#[cfg(unix)]
impl Reaper {
    /// Starts `cmd` in a process group of its own.
    ///
    /// # Errors
    /// The error of the operating system.
    pub fn spawn(
        cmd: &mut tokio::process::Command,
        profile: tempfile::TempDir,
    ) -> std::io::Result<Self> {
        let child = cmd.process_group(0).kill_on_drop(true).spawn()?;
        Ok(Reaper {
            child,
            profile: Some(profile),
        })
    }
}

#[cfg(unix)]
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
        let Some(dir) = self.profile.take().map(tempfile::TempDir::keep) else {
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
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
}

/// A browser with an empty temporary profile. It is reachable only through two pipes held by this process; there is no
/// port. It ends when this value is dropped, or when this process dies and the pipes close.
#[cfg(unix)]
pub struct Private {
    pub cdp: Cdp,
    _process: Reaper,
}

#[cfg(unix)]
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
        let program = cfg.executable.as_ref().ok_or(gone)?;
        let profile = tempfile::Builder::new()
            .prefix("vaultusher-")
            .tempdir()
            .map_err(|_| gone)?;
        let (child_in, our_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let (our_in, child_out) = pipe_with(PipeFlags::CLOEXEC).map_err(|_| gone)?;
        let mut cmd = tokio::process::Command::new(program);
        cmd.arg("--remote-debugging-pipe")
            .arg(format!("--user-data-dir={}", profile.path().display()))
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
            ]);
        if cfg.headless {
            cmd.arg("--headless=new");
        }
        if !user_agent.is_empty() {
            cmd.arg(format!("--user-agent={user_agent}"));
        }
        cmd.args(&cfg.extra_args)
            .arg("about:blank")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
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
        let process = Reaper::spawn(&mut cmd, profile).map_err(|_| gone)?;
        // closes our copies of the ends that belong to the child
        drop(cmd);
        let cdp = Cdp::over_pipe(
            pipe::Sender::from_owned_fd(our_out).map_err(|_| gone)?,
            pipe::Receiver::from_owned_fd(our_in).map_err(|_| gone)?,
        );
        cdp.call(None, "Browser.getVersion", json!({}))
            .await
            .map_err(|_| gone)?;
        Ok(Private {
            cdp,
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

const READ_STORAGE: &str = "function () {
  const all = (s) => { const o = []; for (let i = 0; i < s.length; i++) { const k = s.key(i); o.push([k, s.getItem(k)]); } return o; };
  try { return {origin: location.origin, local: all(localStorage), session: all(sessionStorage)}; } catch { return null; }
}";

/// Copies the signed-in session of `from` into a new tab of the agent's browser and returns the tab.
///
/// Only cookies of the item's own hosts and the web storage of the current origin move. An entry that holds the
/// password or the code, in any encoding the scrubber knows, stays behind.
///
/// # Errors
/// See [`Cdp::call`].
pub async fn hand_over<'a>(
    private: &Cdp,
    from: &Page<'_>,
    to: &'a Cdp,
    at: &Url,
    binding: &Binding,
    guard: &Guard,
) -> Result<Page<'a>> {
    let got = private.call(None, "Storage.getCookies", json!({})).await?;
    let mut cookies = Vec::new();
    for c in got["cookies"].as_array().into_iter().flatten() {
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
        cookies.push(n);
    }

    let mut store = from.run(READ_STORAGE, &[]).await.unwrap_or(Value::Null);
    let origin_ok = store["origin"].as_str() == origin_of(at).as_deref();
    for k in ["local", "session"] {
        if let Some(a) = store[k].as_array_mut() {
            a.retain(|e| !guard.leaks(&e.to_string()));
        }
    }

    if !cookies.is_empty() {
        to.call(None, "Storage.setCookies", json!({"cookies": cookies}))
            .await?;
    }
    let page = Page::open(to).await?;
    let filled = |k: &str| store[k].as_array().is_some_and(|a| !a.is_empty());
    let mut script = None;
    if origin_ok && (filled("local") || filled("session")) {
        // Runs before the scripts of the page, once, and only on the origin the data came from.
        let source = format!(
            "(() => {{ const s = {store}; if (self !== top || location.origin !== s.origin) return; \
             for (const [k, v] of s.local) localStorage.setItem(k, v); \
             for (const [k, v] of s.session) sessionStorage.setItem(k, v); }})()"
        );
        let r = page
            .call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source": source}),
            )
            .await?;
        script = r["identifier"].as_str().map(str::to_owned);
    }
    let went = page.navigate(at.as_str()).await;
    if let Some(id) = script {
        let _ = page
            .call(
                "Page.removeScriptToEvaluateOnNewDocument",
                json!({"identifier": id}),
            )
            .await;
    }
    if let Err(e) = went {
        page.close().await;
        return Err(e);
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_stays_on_loopback() {
        let mut c = BrowserConfig::default();
        assert!(endpoint(&c).is_some());
        c.cdp_endpoint = "http://browser.test:9222".into();
        assert!(endpoint(&c).is_none());
        c.allow_remote_cdp = true;
        assert!(endpoint(&c).is_some());
        c.cdp_endpoint = "file:///x".into();
        assert!(endpoint(&c).is_none());
    }
}

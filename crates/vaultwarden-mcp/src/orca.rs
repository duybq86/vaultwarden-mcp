//! Opens a session in the browser that is built into Orca, through the `orca` command.
//!
//! That browser has no DevTools port. `orca cookie set` keeps `HttpOnly` but takes the value as an argument, which every user of the
//! machine can read in the list of processes. So the cookie goes in through a private file, which loses `HttpOnly`, and then a
//! page without scripts asks the site for the session once: the site sets the same cookie again itself, with `HttpOnly`. The tab goes on to the
//! site only when that has worked.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::AsyncReadExt as _;
use tokio::process::Command;
use url::Url;

use crate::error::{AgentError, Result};
use crate::owndir::Kind;
use crate::session::{FIRST_PAGE, GOOD, Session};

const COMMAND: Duration = Duration::from_secs(30);
const MAX_OUTPUT: u64 = 4 << 20;

/// The `orca` program.
pub struct Orca<'a>(pub &'a Path);

/// An id that Orca gave out. It becomes an argument of the next command, so it must not look like an option.
fn id(v: &Value) -> Result<String> {
    v.as_str()
        .filter(|s| {
            (1..=64).contains(&s.len())
                && !s.starts_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .map(str::to_owned)
        .ok_or(AgentError::BrowserUnavailable)
}

/// The tab of a sign-in, as far as that has come.
#[derive(Default)]
pub struct Tab {
    page: Option<String>,
    /// The cookie may be in the profile. Before that, the profile may hold the session of an earlier sign-in, which still works.
    filled: bool,
}

const FILE: &str = "cookie";

/// The directories for the cookie file.
const DIRS: Kind = Kind {
    prefix: "vaultwarden-mcp-session-",
    mark: b"session cookie of vaultwarden-mcp\n",
    holds: |name| name == FILE,
};

/// Where these directories can be: in memory if the system has such a place, else with the temporary files.
fn places() -> impl Iterator<Item = PathBuf> {
    let run = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let run = run.filter(|d| d.is_absolute());
    run.into_iter().chain([std::env::temp_dir()])
}

/// Removes cookie files that a killed Vaultwarden MCP left behind.
pub fn sweep() {
    places().for_each(|p| DIRS.sweep(&p));
}

impl Orca<'_> {
    /// Runs one command and returns its `result`. Nothing secret may be in `args`.
    async fn run(&self, args: &[&str]) -> Result<Value> {
        let gone = AgentError::BrowserUnavailable;
        let mut child = Command::new(self.0)
            .args(args)
            .arg("--json")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| gone)?;
        let out = child.stdout.take().ok_or(gone)?;
        let mut text = Vec::new();
        let read = async {
            out.take(MAX_OUTPUT).read_to_end(&mut text).await?;
            child.wait().await
        };
        match tokio::time::timeout(COMMAND, read).await {
            Ok(Ok(_)) => {}
            _ => return Err(gone),
        }
        let v: Value = serde_json::from_slice(&text).map_err(|_| gone)?;
        if v["ok"] == json!(true) {
            Ok(v["result"].clone())
        } else {
            Err(AgentError::BrowserCommand)
        }
    }

    /// The id of the profile with this name. Makes it when there is none: isolated, so it shares nothing with the user's own.
    ///
    /// # Errors
    /// [`AgentError::BrowserUnavailable`], [`AgentError::BrowserCommand`].
    pub async fn profile(&self, label: &str) -> Result<String> {
        let all = self.run(&["tab", "profile", "list"]).await?;
        let known = all["profiles"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p["label"] == json!(label) && p["scope"] == "isolated");
        if let Some(p) = known {
            return id(&p["id"]);
        }
        let new = [
            "tab", "profile", "create", "--label", label, "--scope", "isolated",
        ];
        id(&self.run(&new).await?["profile"]["id"])
    }

    /// Whether Orca answers, without changing anything.
    ///
    /// # Errors
    /// [`AgentError::BrowserUnavailable`], [`AgentError::BrowserCommand`].
    pub async fn ready(&self) -> Result<()> {
        self.run(&["tab", "profile", "list"]).await.map(|_| ())
    }

    /// Opens a tab with this session in a profile, within `limit`, and returns its id. `confirm` has the last word before the tab goes on
    /// to the site. When this fails or is stopped, [`Orca::take_back`] is still to be done with `tab`.
    ///
    /// # Errors
    /// [`AgentError::SessionNotTransferred`], [`AgentError::BrowserUnavailable`], [`AgentError::BrowserCommand`], [`AgentError::Timeout`],
    /// and those of `confirm`.
    pub async fn open(
        &self,
        profile: &str,
        s: &Session<'_>,
        limit: Duration,
        tab: &mut Tab,
        confirm: impl Future<Output = Result<()>>,
    ) -> Result<String> {
        let put = async {
            let page = self.try_open(profile, s, tab).await?;
            confirm.await?;
            Ok(page)
        };
        let page = tokio::time::timeout(limit, put)
            .await
            .unwrap_or(Err(AgentError::Timeout))?;
        // The session works. How long the site takes to show its first page does not matter.
        let go = ["goto", "--page", &page, "--url", s.home.as_str()];
        let _ = tokio::time::timeout(FIRST_PAGE, self.run(&go)).await;
        Ok(page)
    }

    /// Removes the session from a tab, if it may be there, and closes the tab.
    pub async fn take_back(&self, tab: &Tab, cookie: &str) {
        let Some(page) = &tab.page else {
            return;
        };
        if tab.filled {
            let _ = self
                .run(&["cookie", "delete", "--page", page, "--name", cookie])
                .await;
        }
        let _ = self.run(&["tab", "close", "--page", page]).await;
    }

    async fn try_open(&self, profile: &str, s: &Session<'_>, tab: &mut Tab) -> Result<String> {
        let mut end = Err(AgentError::BrowserUnavailable);
        // On a server the first way fails when no desktop shows its tabs.
        for headless in [false, true] {
            // `current`: the workspace this program runs in, or none. Without it Orca would take the one the user looks at.
            let mut args = vec!["tab", "create", "--worktree", "current"];
            args.extend(["--profile", profile, "--url", s.quiet.as_str()]);
            if headless {
                args.push("--headless");
            }
            let page = match self.run(&args).await {
                Ok(r) => match id(&r["browserPageId"]) {
                    Ok(page) => page,
                    Err(e) => {
                        // Nothing is in this tab yet. In this form the id cannot be taken for an option. Without an id, Orca would
                        // take the tab that the user looks at.
                        let odd = r["browserPageId"].as_str().unwrap_or("").replace('\0', "");
                        if !odd.trim().is_empty() {
                            let page = format!("--page={odd}");
                            let _ = self.run(&["tab", "close", &page]).await;
                        }
                        return Err(e);
                    }
                },
                Err(e) => {
                    end = Err(e);
                    continue;
                }
            };
            tab.page = Some(page.clone());
            match self.fill(&page, s, &mut tab.filled).await {
                Ok(()) => return Ok(page),
                Err(e) => end = Err(e),
            }
            self.take_back(tab, s.cookie.0).await;
            *tab = Tab::default();
        }
        end
    }

    async fn fill(&self, page: &str, s: &Session<'_>, filled: &mut bool) -> Result<()> {
        self.at(page, s.quiet).await?;
        let (name, value) = s.cookie;
        {
            let failed = AgentError::BrowserUnavailable;
            let made = places().find_map(|p| DIRS.make(&p).ok());
            let (dir, _lock) = made.ok_or(failed)?;
            // the path goes into a command line that Orca splits itself
            let path = dir.path().join(FILE);
            let plain = |b| u8::is_ascii_alphanumeric(&b) || b"/._-".contains(&b);
            let name_of = path
                .to_str()
                .filter(|p| p.bytes().all(plain))
                .ok_or(failed)?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| failed)?;
            write!(f, "{name}={value}").map_err(|_| failed)?;
            let command = format!("cookies set --curl {name_of} --url {}", s.quiet);
            *filled = true;
            self.run(&["exec", "--page", page, "--command", &command])
                .await?;
        } // the file is gone
        let ask = format!("({})()", s.question());
        let r = self
            .run(&["eval", "--page", page, "--expression", &ask])
            .await?;
        if r["result"] == GOOD {
            Ok(())
        } else {
            Err(AgentError::SessionNotTransferred)
        }
    }

    /// Checks that the tab is on this page: a site could send it somewhere else, and the cookie and the script are for this one.
    async fn at(&self, page: &str, url: &Url) -> Result<()> {
        let r = self
            .run(&["eval", "--page", page, "--expression", "location.href"])
            .await?;
        if r["result"] == json!(url.as_str()) {
            Ok(())
        } else {
            Err(AgentError::SessionNotTransferred)
        }
    }
}

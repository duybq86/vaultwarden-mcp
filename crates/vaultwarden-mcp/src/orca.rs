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

const COMMAND: Duration = Duration::from_secs(30);
const MAX_OUTPUT: u64 = 4 << 20;

/// What goes where.
pub struct Session<'a> {
    /// Name and value of the session cookie. Both are plain: letters, digits, `-` and `_`.
    pub cookie: (&'a str, &'a str),
    /// A page of the site without scripts.
    pub quiet: &'a Url,
    /// An address of the site that takes an empty JSON-RPC call, tells who is signed in as `result.uid`, and sets the cookie again.
    pub renew: &'a Url,
    /// Where the tab goes then.
    pub home: &'a Url,
}

/// The `orca` program.
pub struct Orca<'a>(pub &'a Path);

/// A tab that was opened.
#[derive(Debug)]
pub struct Tab {
    pub page: String,
    pub profile: String,
}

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

/// A directory for the cookie file: in memory where the system has such a place.
fn private_dir() -> std::io::Result<tempfile::TempDir> {
    let run = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let made = run
        .filter(|d| d.is_absolute())
        .and_then(|d| tempfile::tempdir_in(d).ok());
    made.map_or_else(tempfile::tempdir, Ok)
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

    /// Opens a tab with this session in a profile. When something fails, the session and the tab are taken away again.
    ///
    /// # Errors
    /// [`AgentError::SessionNotTransferred`], [`AgentError::BrowserUnavailable`], [`AgentError::BrowserCommand`].
    pub async fn open(&self, profile: &str, s: &Session<'_>) -> Result<Tab> {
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
                Ok(r) => id(&r["browserPageId"])?,
                Err(e) => {
                    end = Err(e);
                    continue;
                }
            };
            match self.fill(&page, s).await {
                Ok(()) => {
                    return Ok(Tab {
                        page,
                        profile: profile.into(),
                    });
                }
                Err(e) => end = Err(e),
            }
            let name = s.cookie.0;
            let _ = self
                .run(&["cookie", "delete", "--page", &page, "--name", name])
                .await;
            let _ = self.run(&["tab", "close", "--page", &page]).await;
        }
        end
    }

    async fn fill(&self, page: &str, s: &Session<'_>) -> Result<()> {
        self.at(page, s.quiet).await?;
        let (name, value) = s.cookie;
        {
            let failed = AgentError::BrowserUnavailable;
            let dir = private_dir().map_err(|_| failed)?;
            // the path goes into a command line that Orca splits itself
            let path = dir.path().join("cookie");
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
            self.run(&["exec", "--page", page, "--command", &command])
                .await?;
        } // the file is gone
        let script = format!(
            "(async()=>{{const r=await fetch({},{{method:'POST',headers:{{'Content-Type':'application/json'}},\
             body:'{{\"jsonrpc\":\"2.0\",\"method\":\"call\",\"params\":{{}}}}'}});const j=await r.json();\
             return [!!(j.result&&j.result.uid),document.cookie.split('; ').some(c=>c.startsWith({}))].join()}})()",
            json!(s.renew.path()),
            json!(format!("{name}="))
        );
        let r = self
            .run(&["eval", "--page", page, "--expression", &script])
            .await?;
        // signed in, and no script can read the cookie any more
        if r["result"] != "true,false" {
            return Err(AgentError::SessionNotTransferred);
        }
        self.run(&["goto", "--page", page, "--url", s.home.as_str()])
            .await?;
        Ok(())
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

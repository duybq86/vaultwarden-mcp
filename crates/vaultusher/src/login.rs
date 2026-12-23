//! The sign-in itself: a loop that looks at the page, decides one step, and checks the address again inside the page at
//! the moment it writes a value. The password and the code are each sent at most once.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::time::{Instant, sleep};
use url::Url;
use vwclient::ItemRef;

use crate::cdp::Page;
use crate::error::{AgentError, Result};
use crate::origin::Binding;
use crate::vault::Vault;

const PAGE_JS: &str = include_str!("page.js");
const POLL: Duration = Duration::from_millis(200);
/// How long a page may show nothing we recognise.
const LOOK: Duration = Duration::from_secs(10);
/// How long the same document may keep a form after it was sent.
const REACT: Duration = Duration::from_secs(8);
/// How long a page without a form must stay unchanged to count as signed in.
const CALM: Duration = Duration::from_millis(1200);

struct Seen {
    url: Option<Url>,
    ready: bool,
    user: bool,
    passwords: u64,
    otps: u64,
    /// This document is the one the last form was sent from.
    marked: bool,
}

pub(crate) struct Login<'a> {
    pub page: &'a Page<'a>,
    pub vault: &'a Vault,
    pub item: &'a ItemRef,
    pub binding: &'a Binding,
}

/// Waits when the current code is about to expire. Periods other than 30 s are multiples of it in practice.
async fn code_margin() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let left = 30_000 - u64::try_from(now.as_millis() % 30_000).unwrap_or(0);
    if left < 3_000 {
        sleep(Duration::from_millis(left + 200)).await;
    }
}

impl Login<'_> {
    async fn js(&self, op: &str, value: Value) -> Result<Value> {
        self.page
            .run(PAGE_JS, &[json!(op), json!(self.binding.origins()), value])
            .await
    }

    async fn look(&self) -> Result<Seen> {
        let v = self.js("probe", Value::Null).await?;
        Ok(Seen {
            url: v["href"].as_str().and_then(|h| Url::parse(h).ok()),
            ready: v["ready"] == json!(true),
            user: v["user"] == json!(true),
            passwords: v["passwords"].as_u64().unwrap_or(0),
            otps: v["otps"].as_u64().unwrap_or(0),
            marked: v["marked"].as_u64().unwrap_or(0) > 0,
        })
    }

    fn verdict(v: &Value) -> Result<()> {
        match v.as_str() {
            Some("ok" | "enter") => Ok(()),
            Some("origin") => Err(AgentError::OriginMismatch),
            Some("unsafe") => Err(AgentError::UnsafeForm),
            _ => Err(AgentError::NoLoginForm),
        }
    }

    async fn fill(&self, what: &str, value: &vwclient::Secret) -> Result<()> {
        let v = value.expose_str().ok_or(AgentError::BadVaultData)?;
        Self::verdict(&self.js(&format!("fill:{what}"), json!(v)).await?)
    }

    async fn submit(&self, what: &str) -> Result<()> {
        // frameworks update their state after the input event
        sleep(Duration::from_millis(100)).await;
        let v = match self.js(&format!("submit:{what}"), Value::Null).await {
            Ok(v) => v,
            // the click already took the document away
            Err(AgentError::BrowserCommand) => return Ok(()),
            Err(e) => return Err(e),
        };
        Self::verdict(&v)?;
        if v == json!("enter") {
            for kind in ["keyDown", "keyUp"] {
                self.page
                    .call(
                        "Input.dispatchKeyEvent",
                        json!({"type": kind, "key": "Enter", "code": "Enter", "text": "\r",
                            "windowsVirtualKeyCode": 13}),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    /// Empties the fields this code filled in. Best effort.
    pub(crate) async fn clear(&self) {
        let _ = self.js("clear", Value::Null).await;
    }

    /// Signs in and returns the address of the page after it.
    pub(crate) async fn run(&self, start: &Url) -> Result<Url> {
        if !self.binding.allows(start) {
            return Err(AgentError::OriginMismatch);
        }
        self.page.navigate(start.as_str()).await?;
        let (mut sent_user, mut sent_pass, mut sent_otp) = (false, false, false);
        let mut since = Instant::now(); // of the last step
        let mut calm: Option<(Url, Instant)> = None;
        loop {
            sleep(POLL).await;
            let s = match self.look().await {
                Ok(s) => s,
                Err(AgentError::BrowserCommand) => continue, // between two documents
                Err(e) => return Err(e),
            };
            let waited = since.elapsed();
            let Some(url) = s.url else { continue };
            if url.scheme() == "chrome-error" {
                return Err(AgentError::NavigationFailed);
            }
            if url.as_str() == "about:blank" || (!s.ready && waited < LOOK) {
                continue;
            }
            let here = self.binding.allows(&url);
            if !here && !sent_pass {
                // Nothing was filled in yet, or only the user name: this is not a page of the item.
                return Err(AgentError::OriginMismatch);
            }
            if here && s.otps > 0 && s.passwords == 0 && !sent_otp {
                if s.otps > 1 {
                    return Err(AgentError::AmbiguousForm); // one box per digit is not supported yet
                }
                code_margin().await;
                let code = self.vault.secret(self.item, "totp")?;
                self.fill("otp", &code).await?;
                self.submit("otp").await?;
                sent_otp = true;
                since = Instant::now();
                calm = None;
                continue;
            }
            if here && s.passwords > 0 && !sent_pass {
                if s.passwords > 1 {
                    return Err(AgentError::AmbiguousForm);
                }
                let password = self.vault.secret(self.item, "password")?;
                if s.user && !sent_user {
                    self.fill("username", &self.vault.username(self.item)?)
                        .await?;
                }
                self.fill("password", &password).await?;
                if s.otps == 1 {
                    code_margin().await;
                    let code = self.vault.secret(self.item, "totp")?;
                    self.fill("otp", &code).await?;
                    sent_otp = true;
                }
                self.submit("password").await?;
                sent_pass = true;
                since = Instant::now();
                calm = None;
                continue;
            }
            if here && s.user && s.passwords == 0 && !sent_user && !sent_pass {
                self.fill("username", &self.vault.username(self.item)?)
                    .await?;
                self.submit("username").await?;
                sent_user = true;
                since = Instant::now();
                continue;
            }
            if here && (s.passwords > 0 || s.otps > 0) {
                // A form we already answered. A new document with it is a refusal; the same one gets time to react.
                if !s.marked || waited > REACT {
                    return Err(if s.passwords > 0 {
                        AgentError::PasswordRejected
                    } else {
                        AgentError::OtpRejected
                    });
                }
                calm = None;
                continue;
            }
            if sent_pass || sent_otp {
                match &calm {
                    Some((u, t)) if *u == url => {
                        if t.elapsed() >= CALM {
                            return Ok(url);
                        }
                    }
                    _ => calm = Some((url, Instant::now())),
                }
                continue;
            }
            if waited > LOOK {
                return Err(AgentError::NoLoginForm);
            }
        }
    }
}

//! The sign-in itself: a loop that looks at the page, decides one step, and checks the address again inside the page at
//! the moment it writes a value. The password and the code are each sent at most once.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::time::{Instant, sleep};
use url::Url;
use vwclient::ItemRef;

use crate::cdp::Page;
use crate::error::{AgentError, Result};
use crate::gate::Gate;
use crate::guard::Guard;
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
    pub guard: &'a Guard,
    pub gate: &'a Gate<'a>,
}

async fn look(page: &Page<'_>, binding: &Binding) -> Result<Seen> {
    let v = page
        .run(PAGE_JS, &[json!("probe"), binding.for_page(), Value::Null])
        .await?;
    Ok(Seen {
        url: v["href"].as_str().and_then(|h| Url::parse(h).ok()),
        ready: v["ready"] == json!(true),
        user: v["user"] == json!(true),
        passwords: v["passwords"].as_u64().unwrap_or(0),
        otps: v["otps"].as_u64().unwrap_or(0),
        marked: v["marked"].as_u64().unwrap_or(0) > 0,
    })
}

/// Watches a page of the agent's browser, without touching it, until it either asks for a sign-in, has left the item's
/// origins, or stayed free of a login form for a moment.
pub(crate) async fn still_signed_out(
    page: &Page<'_>,
    binding: &Binding,
    start: &Url,
) -> Result<bool> {
    let begin = Instant::now();
    let mut calm: Option<Instant> = None;
    while begin.elapsed() < LOOK {
        sleep(POLL).await;
        let s = match look(page, binding).await {
            Ok(s) => s,
            Err(AgentError::BrowserCommand) => {
                calm = None;
                continue;
            }
            Err(e) => return Err(e),
        };
        let Some(url) = s.url.filter(|u| s.ready && u.as_str() != "about:blank") else {
            calm = None;
            continue;
        };
        if s.passwords > 0 || s.otps > 0 || !binding.at_home(&url) || (s.user && url == *start) {
            return Ok(true);
        }
        if calm.get_or_insert_with(Instant::now).elapsed() >= CALM {
            return Ok(false);
        }
    }
    Ok(true)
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
            .run(PAGE_JS, &[json!(op), self.binding.for_page(), value])
            .await
    }

    /// Decrypts a secret for the page. From here on the browser may talk to the item's origins only.
    fn secret(&self, field: &str) -> Result<vwclient::Secret> {
        self.gate.arm();
        self.vault.secret(self.item, field, self.guard)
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

    /// Signs in and returns when the page after it shows no login form any more.
    pub(crate) async fn run(&self, start: &Url) -> Result<()> {
        if !self.binding.allows(start) {
            return Err(AgentError::OriginMismatch);
        }
        self.page.navigate(start.as_str()).await?;
        let (mut sent_user, mut sent_pass, mut sent_otp) = (false, false, false);
        let mut since = Instant::now(); // of the last step
        let mut calm: Option<(Url, Instant)> = None;
        loop {
            sleep(POLL).await;
            if self.gate.tripped() {
                return Err(AgentError::RequestBlocked);
            }
            let s = match look(self.page, self.binding).await {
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
            let sent = sent_pass || sent_otp;
            let form = s.passwords > 0 || s.otps > 0;
            // Before anything secret was sent every page must match the rules of the item. Afterwards the site may show
            // another page of its own, but one that asks for something must match again.
            if !here && (!sent || !self.binding.at_home(&url) || (form && !s.marked)) {
                return Err(AgentError::OriginMismatch);
            }
            if here && s.otps > 0 && s.passwords == 0 && !sent_otp {
                if s.otps > 1 {
                    return Err(AgentError::AmbiguousForm); // one box per digit is not supported yet
                }
                code_margin().await;
                let code = self.secret("totp")?;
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
                let password = self.secret("password")?;
                if s.user && !sent_user {
                    self.fill("username", &self.vault.username(self.item)?)
                        .await?;
                }
                self.fill("password", &password).await?;
                if s.otps == 1 {
                    code_margin().await;
                    let code = self.secret("totp")?;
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
            if form {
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
            if sent {
                match &calm {
                    Some((u, t)) if *u == url => {
                        if t.elapsed() >= CALM {
                            return Ok(());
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

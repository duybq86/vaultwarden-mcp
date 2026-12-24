//! Sign-in to Odoo 19 and 20 over HTTP: password, one-time code, passkey. Written after the public behaviour of the login page; no
//! code of Odoo is in here.
//!
//! The page has to show that it is the login page of a known version before a secret is used. Every address a secret goes to is
//! fixed here and checked against the item; what the page names as the target of its form does not count.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use url::Url;
use vwclient::{ItemRef, Passkey};
use zeroize::Zeroizing;

use crate::error::{AgentError, Result};
use crate::guard::Guard;
use crate::origin::Binding;
use crate::passkey;
use crate::site::{Answer, Form, Site, forms};
use crate::vault::Vault;

const LOGIN: &str = "/web/login";
const CODE: &str = "/web/login/totp";
const VERSION: &str = "/web/webclient/version_info";
const CHALLENGE: &str = "/auth/passkey/start-auth";
const LOGOUT: &str = "/web/session/destroy";
/// Tells who is signed in. Every answer also sets the session cookie again, with `HttpOnly`.
pub const SESSION: &str = "/web/session/get_session_info";
/// A page without scripts that needs no session.
pub const QUIET: &str = "/web/health";
/// Where a signed-in user starts.
pub const HOME: &str = "/odoo";
pub const COOKIE: &str = "session_id";

/// The versions this was tried with.
const VERSIONS: [u64; 2] = [19, 20];
/// A code with less time left than this is not used.
const MARGIN: Duration = Duration::from_secs(3);

/// For each item, the period of the last one-time code that was sent: a site takes one code per period only.
#[derive(Default)]
pub struct Codes(Mutex<HashMap<String, u64>>);

impl Codes {
    /// Waits for a period whose code was not sent yet and that lasts long enough, and marks it as used.
    async fn next(&self, vault: &Vault, item: &ItemRef) -> Result<()> {
        loop {
            let (step, left) = vault.code_step(item)?;
            {
                let mut used = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                if left >= MARGIN && used.get(&item.id).is_none_or(|u| *u != step) {
                    used.insert(item.id.clone(), step);
                    return Ok(());
                }
            }
            tokio::time::sleep(left + Duration::from_millis(200)).await;
        }
    }
}

/// One sign-in.
pub struct Login<'a> {
    pub site: &'a mut Site,
    pub with: Means<'a>,
}

/// What a sign-in may use.
pub struct Means<'a> {
    pub vault: &'a Vault,
    pub item: &'a ItemRef,
    pub binding: &'a Binding,
    pub guard: &'a Guard,
    pub codes: &'a Codes,
    /// Sign in with this passkey, and never with the password.
    pub key: Option<&'a Passkey>,
}

fn call(params: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": "call", "params": params})
}

/// The `result` of a JSON-RPC answer.
fn result(a: &Answer) -> Option<Value> {
    if a.status != 200 || a.kind != "application/json" {
        return None;
    }
    let v: Value = serde_json::from_slice(&a.body).ok()?;
    v.get("result").cloned()
}

/// The token of a form against forged requests, if it looks like one of Odoo: 40 hexadecimal digits, `o`, a time.
fn token(f: &Form) -> Option<String> {
    let t = f.input("csrf_token")?.get("value");
    let (mac, time) = t.split_once('o')?;
    let fine = mac.len() == 40
        && mac.bytes().all(|b| b.is_ascii_hexdigit())
        && (1..=20).contains(&time.len())
        && time.bytes().all(|b| b.is_ascii_digit());
    fine.then(|| t.to_owned())
}

/// The one form on a page that has all of these inputs, and its token.
fn form_with(a: &Answer, inputs: &[&str]) -> Option<(Form, String)> {
    if a.status != 200 || a.kind != "text/html" {
        return None;
    }
    let page = std::str::from_utf8(&a.body).ok()?;
    let mut found = forms(page).into_iter().filter(|f| {
        f.attrs.get("method").eq_ignore_ascii_case("post")
            && inputs.iter().all(|i| f.input(i).is_some())
    });
    let f = found.next().filter(|_| found.next().is_none())?;
    let t = token(&f)?;
    Some((f, t))
}

/// Whether the page carries the key of a captcha. Odoo then wants its answer along with a password.
fn wants_captcha(a: &Answer) -> bool {
    let has = |k: &str| {
        let k = k.as_bytes();
        a.body.windows(k.len()).any(|w| w == k)
    };
    has("\"recaptcha_public_key\"") || has("\"turnstile_site_key\"")
}

impl Login<'_> {
    /// Signs in and returns the id of the session, the value of [`COOKIE`].
    ///
    /// # Errors
    /// See [`AgentError`].
    pub async fn run(&mut self) -> Result<Zeroizing<String>> {
        let login = self.site.at(LOGIN)?;
        if !self.with.binding.allows(&login) {
            return Err(AgentError::OriginMismatch);
        }
        let page = self.site.get(LOGIN).await?;
        let token = self.recognise(&page).await?;
        let token = token.as_bytes();
        let mut next = match self.with.key {
            Some(key) => {
                let answer = self.assertion(key, &login).await?.to_string();
                // The page sends its other fields along, empty, and parts of Odoo look for them.
                let fields: [(&str, &[u8]); 5] = [
                    ("csrf_token", token),
                    ("login", b""),
                    ("password", b""),
                    ("type", b"webauthn"),
                    ("webauthn_response", answer.as_bytes()),
                ];
                let a = self.site.post_form(LOGIN, &fields).await?;
                self.step(&a, AgentError::PasskeyRejected)?
            }
            None => {
                let user = self.with.vault.username(self.with.item)?;
                let password =
                    self.with
                        .vault
                        .secret(self.with.item, "password", self.with.guard)?;
                let fields: [(&str, &[u8]); 4] = [
                    ("csrf_token", token),
                    ("login", user.expose()),
                    ("password", password.expose()),
                    ("type", b"password"),
                ];
                let a = self.site.post_form(LOGIN, &fields).await?;
                self.step(&a, AgentError::PasswordRejected)?
            }
        };
        if next.path() == CODE {
            if self.with.key.is_some() {
                return Err(AgentError::PasskeyRejected); // a passkey counts as both factors
            }
            next = self.code().await?;
        }
        // Back at the login page: Odoo did not keep the sign-in.
        if next.path() == LOGIN || next.path() == CODE {
            return Err(AgentError::SessionNotTransferred);
        }
        self.session().await
    }

    /// Makes sure that this is the login page of a known version, before any secret is used. Returns the token of the form.
    async fn recognise(&mut self, page: &Answer) -> Result<String> {
        let (form, token) = form_with(page, &["login", "password", "type"])
            .filter(|(f, _)| {
                let class = f.attrs.get("class");
                class.split_ascii_whitespace().any(|c| c == "oe_login_form")
                    && f.attrs.get("action") == LOGIN
                    && f.input("password")
                        .is_some_and(|p| p.get("type") == "password")
            })
            .ok_or(AgentError::SiteUnsupported)?;
        let fits = match self.with.key {
            Some(_) => form.input("webauthn_response").is_some(),
            None => !wants_captcha(page),
        };
        if !fits {
            return Err(AgentError::SiteUnsupported);
        }
        let v = self.site.post_json(VERSION, &call(json!({}))).await?;
        let known = result(&v)
            .and_then(|v| v["server_version_info"][0].as_u64())
            .is_some_and(|v| VERSIONS.contains(&v));
        known.then_some(token).ok_or(AgentError::SiteUnsupported)
    }

    /// Reads the answer to a secret: a redirect on the same site goes on, the same page again is a refusal. No other redirect is
    /// followed: 307 and 308 ask to send the secret again.
    fn step(&mut self, a: &Answer, refused: AgentError) -> Result<Url> {
        match (a.status, &a.location) {
            (302 | 303, Some(to)) if self.site.owns(to) => {
                self.site.entered = true;
                Ok(to.clone())
            }
            (300..=399, _) => Err(AgentError::RequestBlocked),
            (200, _) => Err(refused),
            _ => Err(AgentError::NavigationFailed),
        }
    }

    async fn assertion(&mut self, key: &Passkey, login: &Url) -> Result<Value> {
        let a = self.site.post_json(CHALLENGE, &call(json!({}))).await?;
        let options = result(&a).ok_or(AgentError::NoPasskeyRequest)?;
        let rp = options["rpId"].as_str().unwrap_or("");
        if rp != key.rp_id || !self.with.binding.allows_passkey(login, rp) {
            return Err(AgentError::PasskeyMismatch);
        }
        let challenge = options["challenge"].as_str().unwrap_or("");
        passkey::sign(key, &login.origin().ascii_serialization(), challenge)
    }

    /// The second step: the one-time code, once.
    async fn code(&mut self) -> Result<Url> {
        if !self.with.binding.allows(&self.site.at(CODE)?) {
            return Err(AgentError::OriginMismatch);
        }
        let page = self.site.get(CODE).await?;
        let (_, token) = form_with(&page, &["totp_token"]).ok_or(AgentError::SiteUnsupported)?;
        self.with
            .codes
            .next(self.with.vault, self.with.item)
            .await?;
        let code = self
            .with
            .vault
            .secret(self.with.item, "totp", self.with.guard)?;
        let fields: [(&str, &[u8]); 2] = [
            ("csrf_token", token.as_bytes()),
            ("totp_token", code.expose()),
        ];
        let a = self.site.post_form(CODE, &fields).await?;
        self.step(&a, AgentError::OtpRejected)
    }

    /// Asks the site who is signed in, and returns the id of that session.
    async fn session(&mut self) -> Result<Zeroizing<String>> {
        let a = self.site.post_json(SESSION, &call(json!({}))).await?;
        let in_ = result(&a).is_some_and(|r| r["uid"].as_u64().is_some_and(|u| u > 0));
        let id = self.site.cookie(COOKIE).unwrap_or("");
        // A site could put what it was sent into its cookie.
        if !in_ || !plain(id) || self.with.guard.leaks(id) {
            return Err(AgentError::SessionNotTransferred);
        }
        self.with.guard.protect(id.as_bytes(), "session");
        Ok(Zeroizing::new(id.to_owned()))
    }
}

/// Ends the session at the site, when it cannot be handed over. Whether that worked does not matter to the caller.
pub async fn leave(site: &mut Site) {
    let _ = site.post_json(LOGOUT, &call(json!({}))).await;
}

/// Whether a session id looks like one of Odoo.
fn plain(id: &str) -> bool {
    (32..=256).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

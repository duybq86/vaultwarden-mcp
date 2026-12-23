//! What the tools do, independent of the transport.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use url::Url;
use vwclient::{ItemRef, ItemType};

use crate::browser;
use crate::cdp::{Cdp, Page};
use crate::config::{Action, AllowRule, BrowserMode, Config};
use crate::error::{AgentError, Result};
use crate::guard::Guard;
use crate::login::Login;
use crate::origin::{Binding, origin_of};
use crate::vault::Vault;

const MAX_FOUND: usize = 50;

pub struct Service {
    cfg: Config,
    vault: Vault,
    guard: Arc<Guard>,
    /// Uses per item in this run. Held during a sign-in: one at a time.
    uses: Mutex<HashMap<String, u32>>,
}

/// The address without query and fragment, which may carry tokens.
fn short(u: &Url) -> String {
    let mut u = u.clone();
    u.set_query(None);
    u.set_fragment(None);
    u.into()
}

impl Service {
    /// Checks the configuration.
    ///
    /// # Errors
    /// A text for the operator.
    pub fn new(cfg: Config, guard: Arc<Guard>) -> std::result::Result<Self, String> {
        if browser::endpoint(&cfg.browser).is_none() {
            return Err(
                "browser.cdp_endpoint must be http:// on loopback (or set allow_remote_cdp)".into(),
            );
        }
        if cfg.browser.mode == BrowserMode::Isolated && cfg.browser.executable.is_none() {
            return Err("browser.mode = \"isolated\" needs browser.executable".into());
        }
        if cfg.browser.mode == BrowserMode::Isolated && !cfg!(unix) {
            return Err("browser.mode = \"isolated\" is not available on this system yet".into());
        }
        let vault = Vault::new(cfg.vault.clone(), Arc::clone(&guard))?;
        Ok(Service {
            cfg,
            vault,
            guard,
            uses: Mutex::default(),
        })
    }

    #[must_use]
    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    pub fn lock(&self) {
        self.vault.lock();
    }

    /// State of the server, without touching the vault.
    #[must_use]
    pub fn status(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "vault_unlocked": self.vault.is_unlocked(),
            "browser_mode": match self.cfg.browser.mode {
                BrowserMode::Isolated => "isolated",
                BrowserMode::Shared => "shared",
            },
            "browser_endpoint": self.cfg.browser.cdp_endpoint,
            "allowed_items": self.cfg.allow.len(),
        })
    }

    fn binding(rule: &AllowRule, uris: &[vwclient::ItemUri]) -> Binding {
        Binding::new(uris, &rule.origins, rule.allow_http)
    }

    /// Metadata of the items that have a rule. Items without one are not mentioned, not even their number.
    ///
    /// # Errors
    /// Errors of the vault.
    pub async fn find_items(&self, query: &str) -> Result<Value> {
        let q = query.trim().to_lowercase();
        let mut found = Vec::new();
        for i in self.vault.items().await? {
            let Some(rule) = self.cfg.rule(&i.id) else {
                continue;
            };
            let origins = Self::binding(rule, &i.uri_rules).origins();
            if !i.name.to_lowercase().contains(&q) && !origins.iter().any(|o| o.contains(&q)) {
                continue;
            }
            let has = |f: &str| i.fields.iter().any(|x| x == f);
            found.push(json!({
                "id": i.id,
                "name": i.name,
                "type": if i.kind == ItemType::Login { "login" } else { "other" },
                "origins": origins,
                "has_password": has("password"),
                "has_totp": has("totp"),
                "passkeys": i.passkeys,
                "usable": !rule.expired(OffsetDateTime::now_utc()),
            }));
        }
        let more = found.len() > MAX_FOUND;
        found.truncate(MAX_FOUND);
        Ok(json!({"items": found, "more": more}))
    }

    /// Signs in to a web site with an item.
    ///
    /// # Errors
    /// See [`AgentError`].
    pub async fn web_login(&self, id: &str, url: Option<&str>) -> Result<Value> {
        let r = self.try_login(id, url).await;
        // Only an id that is in the configuration is logged: anything else is text chosen by the caller.
        let known = self.cfg.rule(id).map(|r| r.item.as_str());
        self.guard.log(
            "web_login",
            json!({"item": known, "result": r.as_ref().map_or_else(|e| e.code(), |_| "signed_in")}),
        );
        r
    }

    async fn try_login(&self, id: &str, url: Option<&str>) -> Result<Value> {
        let rule = self.cfg.rule(id).ok_or(AgentError::NotAllowed)?;
        if !rule.actions.contains(&Action::WebLogin) {
            return Err(AgentError::NotAllowed);
        }
        if rule.expired(OffsetDateTime::now_utc()) {
            return Err(AgentError::RuleExpired);
        }
        let mut uses = self.uses.lock().await;
        let used = uses.entry(rule.item.clone()).or_insert(0);
        if *used >= rule.max_uses {
            return Err(AgentError::NoUsesLeft);
        }
        let item = self.vault.item(id).await?.ok_or(AgentError::NotAllowed)?;
        let binding = Self::binding(rule, &item.uri_rules);
        let start = match url {
            Some(u) => Url::parse(u).map_err(|_| AgentError::BadArguments)?,
            None => binding.start().ok_or(AgentError::NoUsableUri)?.clone(),
        };
        if binding.is_empty() {
            return Err(AgentError::NoUsableUri);
        }
        if !binding.allows(&start) {
            return Err(AgentError::OriginMismatch);
        }
        *used += 1;
        let agent = browser::agent_browser(&self.cfg.browser).await?;
        match self.cfg.browser.mode {
            BrowserMode::Shared => self.shared(&agent, &item, &binding, &start).await,
            BrowserMode::Isolated => self.isolated(&agent, &item, &binding, &start).await,
        }
    }

    async fn drive(
        &self,
        page: &Page<'_>,
        item: &ItemRef,
        binding: &Binding,
        start: &Url,
    ) -> Result<Url> {
        let login = Login {
            page,
            vault: &self.vault,
            item,
            binding,
        };
        let r = tokio::time::timeout(self.cfg.browser.timeout(), login.run(start))
            .await
            .unwrap_or(Err(AgentError::Timeout));
        login.clear().await;
        r
    }

    async fn shared(
        &self,
        agent: &Cdp,
        item: &ItemRef,
        binding: &Binding,
        start: &Url,
    ) -> Result<Value> {
        let page = Page::open(agent).await?;
        match self.drive(&page, item, binding, start).await {
            Ok(url) => {
                page.detach().await;
                Ok(self.done(&page, &url, "shared"))
            }
            Err(e) => {
                page.close().await;
                Err(e)
            }
        }
    }

    #[cfg(unix)]
    async fn isolated(
        &self,
        agent: &Cdp,
        item: &ItemRef,
        binding: &Binding,
        start: &Url,
    ) -> Result<Value> {
        let ua = browser::user_agent(agent).await;
        let private = browser::Private::launch(&self.cfg.browser, &ua).await?;
        let from = Page::open(&private.cdp).await?;
        let url = self.drive(&from, item, binding, start).await?;
        // The address may carry a one-time token that the page already used, or a leaked value.
        let at = if self.guard.leaks(url.as_str()) || origin_of(&url).is_none() {
            start.clone()
        } else {
            url
        };
        let page =
            browser::hand_over(&private.cdp, &from, agent, &at, binding, &self.guard).await?;
        page.detach().await;
        Ok(self.done(&page, &at, "isolated"))
    }

    #[cfg(not(unix))]
    async fn isolated(&self, _: &Cdp, _: &ItemRef, _: &Binding, _: &Url) -> Result<Value> {
        Err(AgentError::BrowserUnavailable)
    }

    fn done(&self, page: &Page<'_>, url: &Url, mode: &str) -> Value {
        json!({
            "status": "signed_in",
            "target_id": page.target,
            "url": short(url),
            "browser_endpoint": self.cfg.browser.cdp_endpoint,
            "mode": mode,
            "next": "The signed-in tab is open in the browser at browser_endpoint. Continue there.",
        })
    }
}

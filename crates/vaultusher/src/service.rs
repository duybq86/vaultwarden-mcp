//! What the tools do, independent of the transport.

use std::collections::HashMap;

use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use url::Url;
use vwclient::ItemType;

use crate::browser;
use crate::cdp::Page;
use crate::config::{Action, AllowRule, Config};
use crate::error::{AgentError, Result};
use crate::gate::Gate;
use crate::guard::Guard;
use crate::login::Login;
use crate::origin::Binding;
use crate::passkey::{self, Authenticator};
use crate::vault::Vault;

const MAX_FOUND: usize = 50;

pub struct Service {
    cfg: Config,
    vault: Vault,
    /// Address of the agent's browser as agents see it: scheme, host and port.
    endpoint: String,
    /// Uses per item in this run. Held during a sign-in: one at a time.
    uses: Mutex<HashMap<String, u32>>,
}

impl Service {
    /// Checks the configuration.
    ///
    /// # Errors
    /// A text for the operator.
    pub fn new(cfg: Config) -> std::result::Result<Self, String> {
        let endpoint = browser::endpoint(&cfg.browser)
            .ok_or("browser.cdp_endpoint must be http://, a loopback address and a port, and nothing else, like http://127.0.0.1:9222")?
            .origin()
            .ascii_serialization();
        let vault = Vault::new(cfg.vault.clone())?;
        Ok(Service {
            cfg,
            vault,
            endpoint,
            uses: Mutex::default(),
        })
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
            "browser_endpoint": self.endpoint,
            "allowed_items": self.cfg.allow.len(),
        })
    }

    fn binding(rule: &AllowRule, uris: &[vwclient::ItemUri]) -> Binding {
        Binding::new(uris, &rule.origins)
    }

    /// Metadata of the items that have a rule. Items without one are not mentioned, not even their number.
    ///
    /// # Errors
    /// Errors of the vault.
    pub async fn find_items(&self, query: &str) -> Result<Value> {
        let q = query.trim().to_lowercase();
        let mut found = Vec::new();
        if self.cfg.allow.is_empty() {
            return Ok(json!({"items": [], "more": false})); // no reason to open the vault
        }
        let ids = self.cfg.allow.iter().map(|r| r.item.as_str());
        for i in self.vault.items(ids).await? {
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
                "has_passkey": i.passkeys > 0,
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
        // Lives as long as this call, and the secrets in it too.
        let guard = Guard::new();
        let r = self
            .try_login(id, url, &guard)
            .await
            .map(|v| guard.clean(v));
        // Only an id that is in the configuration is logged: anything else is text chosen by the caller.
        let known = self.cfg.rule(id).map(|r| r.item.as_str());
        guard.log(
            "web_login",
            json!({"item": known, "result": r.as_ref().map_or_else(|e| e.code(), |_| "signed_in")}),
        );
        r
    }

    async fn try_login(&self, id: &str, url: Option<&str>, guard: &Guard) -> Result<Value> {
        let rule = self.cfg.rule(id).ok_or(AgentError::NotAllowed)?;
        let by_passkey = rule.actions.contains(&Action::PasskeyLogin);
        if !by_passkey && !rule.actions.contains(&Action::WebLogin) {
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
        // Judged before a browser starts: a key that does not belong here never leaves this process.
        let key = if by_passkey {
            Some(passkey::choose(
                self.vault.passkeys(&item, guard)?,
                &binding,
            )?)
        } else {
            None
        };
        *used += 1;
        let agent = browser::agent_browser(&self.cfg.browser).await?;
        let ua = browser::user_agent(&agent).await;
        let private = browser::Private::launch(&self.cfg.browser, &ua).await?;
        Gate::install(&private.cdp, key.is_some()).await?;
        let page = Page::open(&private.cdp, Some(&private.context)).await?;
        let auth = match &key {
            Some(k) => Some(Authenticator::add(&private.cdp, &page, &binding, k).await?),
            None => None,
        };
        let gate = Gate::new(&binding, guard, auth.as_ref(), &page.target);
        let login = Login {
            page: &page,
            vault: &self.vault,
            item: &item,
            binding: &binding,
            guard,
            gate: &gate,
        };
        let sign_in = async {
            match &auth {
                Some(auth) => login.run_passkey(&start, auth).await,
                None => login.run(&start).await,
            }
        };
        // On any failure this returns at once. Dropping `private` kills the browser, and a key that is still in it was only
        // ever in its memory. A command to remove the key first could take longer than the time limit.
        tokio::select! {
            r = tokio::time::timeout(self.cfg.browser.timeout(), sign_in) =>
                r.unwrap_or(Err(AgentError::Timeout))?,
            () = gate.run(&private.cdp) => return Err(AgentError::BrowserUnavailable),
        }
        // Not the address the site ended on: it was made after the site knew the secret, and may carry it in a form
        // nobody can recognise.
        let at = start.join("/").map_err(|_| AgentError::BadArguments)?;
        let tab = browser::hand_over(&private, agent, &at, &start, &binding, guard).await?;
        Ok(json!({
            "status": "signed_in",
            "target_id": tab,
            "url": at.as_str(),
            "browser_endpoint": self.endpoint,
            "next": "The signed-in tab is open in the browser at browser_endpoint, in a private window of its own. \
                     Continue in that tab: tabs you open yourself do not share its session. The tab closes when this MCP server stops.",
        }))
    }
}

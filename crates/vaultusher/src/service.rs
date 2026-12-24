//! What the tools do, independent of the transport.

use std::collections::HashMap;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use url::Url;
use vwclient::ItemType;

use crate::browser;
use crate::cdp::Page;
use crate::config::{Action, AllowRule, Config};
use crate::confine::{Filter, Internal, Reach};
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
    activity: std::sync::Mutex<Activity>,
}

/// Calls that are running, and the end of the last one.
struct Activity {
    running: u32,
    last: Instant,
}

/// One running call.
struct Busy<'a>(&'a Service);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut a = self.0.activity();
        a.running -= 1;
        a.last = Instant::now();
    }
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
        let shared = cfg.daemon.as_ref().and_then(|d| d.url.clone());
        let endpoint = shared.unwrap_or(endpoint);
        let vault = Vault::new(cfg.vault.clone())?;
        Ok(Service {
            cfg,
            vault,
            endpoint,
            uses: Mutex::default(),
            activity: std::sync::Mutex::new(Activity {
                running: 0,
                last: Instant::now(),
            }),
        })
    }

    /// The agent's browser and the URL it is passed on at, if the configuration asks for that.
    #[must_use]
    pub fn shared_browser(&self) -> Option<(Url, String)> {
        let url = self.cfg.daemon.as_ref()?.url.clone()?;
        Some((browser::endpoint(&self.cfg.browser)?, url))
    }

    fn activity(&self) -> std::sync::MutexGuard<'_, Activity> {
        self.activity.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn busy(&self) -> Busy<'_> {
        self.activity().running += 1;
        Busy(self)
    }

    /// Locks the vault whenever no call ran for this long. Never returns.
    pub async fn lock_when_idle(&self, limit: Duration) {
        loop {
            let wait = {
                let a = self.activity(); // no call can start while this is held
                let left = limit.saturating_sub(a.last.elapsed());
                if a.running == 0 && left.is_zero() {
                    if self.vault.is_unlocked() {
                        self.lock();
                        eprintln!("{{\"event\":\"locked_when_idle\"}}");
                    }
                    limit
                } else {
                    left
                }
            };
            tokio::time::sleep(wait.clamp(Duration::from_millis(100), Duration::from_secs(5)))
                .await;
        }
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
            "network_filter": self.cfg.browser.confine_network,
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
        let _busy = self.busy();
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
        let _busy = self.busy();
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
        let origins = binding.origins();
        let internal = rule.internal.iter().filter_map(|i| Internal::parse(i));
        let reach = Reach::sign_in(&origins, &rule.load_from, internal.collect());
        let private = browser::Private::launch(&self.cfg.browser, &ua, reach).await?;
        Gate::install(&private.cdp, key.is_some()).await?;
        let page = Page::open(&private.cdp, Some(&private.context)).await?;
        let auth = match &key {
            Some(k) => Some(Authenticator::add(&private.cdp, &page, &binding, k).await?),
            None => None,
        };
        let gate = Gate::new(
            &binding,
            guard,
            auth.as_ref(),
            private.filter.as_ref(),
            &page.target,
        );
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
        let end = tokio::select! {
            r = tokio::time::timeout(self.cfg.browser.timeout(), sign_in) =>
                r.unwrap_or(Err(AgentError::Timeout)),
            () = gate.run(&private.cdp) => Err(AgentError::BrowserUnavailable),
        };
        let refused = private.filter.as_ref().map(Filter::refused);
        if let Some(hosts) = refused.filter(|h| !h.is_empty()) {
            guard.log("hosts_refused", json!({"item": rule.item, "hosts": hosts}));
        }
        end?;
        // Not the address the site ended on: it was made after the site knew the secret, and may carry it in a form
        // nobody can recognise.
        let at = start.join("/").map_err(|_| AgentError::BadArguments)?;
        let tab = browser::hand_over(&private, agent, &at, &start, &binding, guard).await?;
        let token = if self.shared_browser().is_some() {
            " The endpoint wants the same Authorization header as this server."
        } else {
            ""
        };
        Ok(json!({
            "status": "signed_in",
            "target_id": tab,
            "url": at.as_str(),
            "browser_endpoint": self.endpoint,
            "next": format!("The signed-in tab is open in the browser at browser_endpoint, in a private window of its own. \
                     Continue in that tab: tabs you open yourself do not share its session. The tab closes when this MCP server stops.{token}"),
        }))
    }
}

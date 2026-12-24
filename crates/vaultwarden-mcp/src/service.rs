//! What the tools do, independent of the transport.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{Mutex, OwnedSemaphorePermit, oneshot, watch};
use url::Url;
use vwclient::{ItemType, Secret};

use crate::accounts::{Chosen, Unsettled};
use crate::browser;
use crate::cdp::{Cdp, Page};
use crate::config::{
    Action, AllowRule, BrowserConfig, Config, SiteKind, default_timeout, read_checked,
};
use crate::confine::{Filter, Internal, Reach};
use crate::devtools;
use crate::error::{AgentError, Result};
use crate::gate::Gate;
use crate::guard::Guard;
use crate::handover::Handovers;
use crate::login::Login;
use crate::mcp::Wanted;
use crate::odoo;
use crate::orca::{Orca, Tab};
use crate::origin::is_loopback;
use crate::passkey::{self, Authenticator};
use crate::session::{self, Session as WebSession};
use crate::share::{self, Share};
use crate::site::{self, Site};
use crate::ssh::{self, Key, Public, Refusal, Request, Session};
use crate::tls::Pair;
use crate::vault::Vault;

/// For taking back what a sign-in has opened, when it fails or is stopped.
const TAKE_BACK: Duration = Duration::from_secs(10);
/// How long exported files stay.
const EXPORT_TIME: time::Duration = time::Duration::HOUR;

type Outcome = std::result::Result<Value, Value>;

pub struct Service {
    pub(crate) cfg: Config,
    pub(crate) vault: Vault,
    /// Address of the agent's browser as agents see it: scheme, host and port. None without a browser that has DevTools.
    endpoint: Option<String>,
    /// Uses per item in this run.
    uses: std::sync::Mutex<HashMap<String, u32>>,
    codes: odoo::Codes,
    /// By item: the certificates of `ca_file` in the rule.
    cas: HashMap<String, Vec<reqwest::Certificate>>,
    /// Those of `ca_file` in `all_items`.
    ca_of_all: Option<Vec<reqwest::Certificate>>,
    /// Held during a sign-in: one at a time.
    sign_in: Mutex<()>,
    /// Set at the end of the program.
    stopping: watch::Sender<bool>,
    handovers: Handovers,
    /// Set once the program runs, if a rule needs it.
    share: OnceLock<Share>,
    ssh: std::sync::Mutex<Known>,
    activity: std::sync::Mutex<Activity>,
}

/// What is known about the SSH keys, by item id. Only public parts, so it stays when the vault is locked.
#[derive(Default)]
struct Known {
    keys: HashMap<String, (Option<[u8; 32]>, Result<Public>)>,
    /// All rules were looked at once.
    complete: bool,
}

/// Where a session goes.
enum Target<'a> {
    DevTools(Cdp),
    /// The program, the id of the profile, and its name.
    Orca(Orca<'a>, String, String),
    /// `vaultwarden-mcp connect`, with a place among the sessions that wait for it.
    Connect(OwnedSemaphorePermit),
}

/// Who asked for a sign-in, and so where its session goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum For {
    /// An agent: the session goes into the browser of the configuration.
    Agent,
    /// `vaultwarden-mcp connect`: the session is in the answer.
    Connect,
}

/// What a sign-in over HTTP has opened. It outlives the sign-in, so that it can be taken back however that ends.
#[derive(Default)]
struct Opened {
    site: Option<Site>,
    tab: Tab,
}

/// Runs slow arithmetic away from the threads that serve connections.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| AgentError::BadVaultData)
}

/// Calls that are running, and when the vault was last used.
struct Activity {
    running: u32,
    last: Instant,
}

/// One running call. The vault stays open for the idle time after a call that had success, and after one that opened it. Refused
/// calls do not extend that, so nobody can keep the vault open with them.
pub(crate) struct Busy<'a> {
    service: &'a Service,
    was_open: bool,
    pub(crate) success: bool,
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let opened = !self.was_open && self.service.vault.is_unlocked();
        let mut a = self.service.activity();
        a.running -= 1;
        if self.success || opened {
            a.last = Instant::now();
        }
    }
}

impl Service {
    /// Checks the configuration.
    ///
    /// # Errors
    /// A text for the operator.
    pub fn new(cfg: Config) -> std::result::Result<Self, String> {
        let mut endpoint = None;
        if let Some(b) = cfg.browser.as_ref().filter(|b| b.orca.is_none()) {
            let own = devtools::endpoint(&b.cdp_endpoint).ok_or("browser.cdp_endpoint must be http://, a loopback address and a port, and nothing else, like http://127.0.0.1:9222")?;
            let shared = cfg.daemon.as_ref().and_then(|d| d.url.clone());
            endpoint = Some(shared.unwrap_or_else(|| own.origin().ascii_serialization()));
        }
        let vault = Vault::new(cfg.vault.clone())?;
        let read = |f: &PathBuf| {
            let pem = read_checked(f, 0o022).map_err(
                |_| "ca_file of a rule or of all_items is missing, or others can change it",
            )?;
            site::read_ca(&pem)
        };
        let mut cas = HashMap::new();
        for r in &cfg.allow {
            if let Some(f) = &r.ca_file {
                cas.insert(r.item.clone(), read(f)?);
            }
        }
        let of_all = cfg.all_items.as_ref().and_then(|a| a.ca_file.as_ref());
        let ca_of_all = of_all.map(read).transpose()?;
        let stopping = watch::Sender::new(false);
        Ok(Service {
            cfg,
            vault,
            endpoint,
            uses: std::sync::Mutex::default(),
            codes: odoo::Codes::default(),
            cas,
            ca_of_all,
            sign_in: Mutex::default(),
            handovers: Handovers::new(stopping.subscribe(), session::HOLD),
            stopping,
            share: OnceLock::new(),
            ssh: std::sync::Mutex::default(),
            activity: std::sync::Mutex::new(Activity {
                running: 0,
                last: Instant::now(),
            }),
        })
    }

    /// The settings of the browser that sessions go to.
    fn browser(&self) -> Result<&BrowserConfig> {
        self.cfg.browser.as_ref().ok_or(AgentError::NoBrowser)
    }

    /// Whether `vaultwarden-mcp connect` may ask for sessions.
    #[must_use]
    pub fn gives_sessions(&self) -> bool {
        self.cfg.daemon.as_ref().is_some_and(|d| d.connect)
    }

    /// The address that agents know this server by.
    #[must_use]
    pub fn public_url(&self) -> Option<&str> {
        self.cfg.daemon.as_ref()?.url.as_deref()
    }

    /// The agent's browser and the URL it is passed on at, if the configuration asks for that.
    #[must_use]
    pub fn shared_browser(&self) -> Option<(Url, String)> {
        let url = self.public_url()?.to_owned();
        Some((
            devtools::endpoint(&self.cfg.browser.as_ref()?.cdp_endpoint)?,
            url,
        ))
    }

    fn activity(&self) -> std::sync::MutexGuard<'_, Activity> {
        self.activity.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn busy(&self) -> Busy<'_> {
        self.activity().running += 1;
        Busy {
            service: self,
            was_open: self.vault.is_unlocked(),
            success: false,
        }
    }

    /// Locks the vault whenever it was not used for this long. Never returns.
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

    fn rules(&self, action: Action) -> impl Iterator<Item = &AllowRule> {
        self.cfg.allow.iter().filter(move |r| r.allows(action))
    }

    /// Makes the directory for the files of this run, if a rule needs it, and returns the socket for the SSH agent, if a rule
    /// needs that.
    ///
    /// # Errors
    /// A text for the operator.
    pub fn open_share(
        &self,
    ) -> std::result::Result<Option<std::os::unix::net::UnixListener>, String> {
        let wants = |a| self.rules(a).next().is_some();
        let Some(cfg) = &self.cfg.share else {
            return Ok(None);
        };
        if !wants(Action::SshSign) && !wants(Action::TlsExport) {
            share::sweep(&cfg.directory); // there may have been a rule before
            return Ok(None);
        }
        let failed = |e: std::io::Error| format!("cannot use share.directory: {e}");
        let share = Share::open(&cfg.directory).map_err(failed)?;
        let share = self.share.get_or_init(|| share);
        if !wants(Action::SshSign) {
            return Ok(None);
        }
        share.socket().map(Some).map_err(failed)
    }

    /// Removes exported files whose time is over. Never returns.
    pub async fn expire_files(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if let Some(s) = self.share.get()
                && s.expire(OffsetDateTime::now_utc()) > 0
            {
                eprintln!("{{\"event\":\"exported_files_removed\"}}");
            }
        }
    }

    /// Ends a sign-in that is under way and all sessions that nobody has taken over yet, and waits for that, but not for ever.
    pub async fn stop(&self) {
        self.stopping.send_replace(true);
        // Whoever waits for this lock comes first, and gives up at once.
        let limit = TAKE_BACK + Duration::from_secs(1);
        let _ = tokio::time::timeout(limit, async {
            let _one = self.sign_in.lock().await;
            self.handovers.finished().await;
        })
        .await;
    }

    /// The end of the program: forgets the vault and removes the socket and all files.
    pub fn close(&self) {
        self.lock();
        if let Some(s) = self.share.get() {
            s.close();
        }
    }

    fn uses(&self) -> std::sync::MutexGuard<'_, HashMap<String, u32>> {
        self.uses.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the rule can still be used now.
    pub(crate) fn usable(&self, rule: &AllowRule) -> Result<()> {
        if rule.expired(OffsetDateTime::now_utc()) {
            return Err(AgentError::RuleExpired);
        }
        if self.uses().get(&rule.item).copied().unwrap_or(0) >= rule.max_uses {
            return Err(AgentError::NoUsesLeft);
        }
        Ok(())
    }

    /// Counts one use, or refuses it. Looks at the time again: opening the vault may have taken a while.
    fn take_use(&self, rule: &AllowRule) -> Result<()> {
        if rule.expired(OffsetDateTime::now_utc()) {
            return Err(AgentError::RuleExpired);
        }
        let mut uses = self.uses();
        let used = uses.entry(rule.item.clone()).or_insert(0);
        if *used >= rule.max_uses {
            return Err(AgentError::NoUsesLeft);
        }
        *used += 1;
        Ok(())
    }

    /// State of the server, without touching the vault.
    #[must_use]
    pub fn status(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "vault_unlocked": self.vault.is_unlocked(),
            "browser": match &self.cfg.browser {
                None => "none",
                Some(b) if b.orca.is_some() => "orca",
                Some(_) => "devtools",
            },
            "browser_endpoint": self.endpoint,
            "gives_sessions_to_connect": self.gives_sessions(),
            "network_filter": self.cfg.confined(),
            "allowed_items": self.cfg.allow.len(),
            "all_items": self.cfg.all_items.is_some(),
        })
    }

    /// Signs in to a web site with an item. The work is done in a task of its own: when the caller goes away, that task stops and
    /// takes back what it has opened.
    ///
    /// # Errors
    /// See [`AgentError`].
    pub async fn web_login(self: &Arc<Self>, wanted: Wanted) -> Outcome {
        self.login(wanted, For::Agent).await
    }

    /// The same for `vaultwarden-mcp connect`, which gets the session with a ticket, and has to say with [`Service::settle`] that it is in
    /// the browser. Else the session is ended.
    ///
    /// # Errors
    /// See [`AgentError`].
    pub async fn login_for_connect(self: &Arc<Self>, wanted: Wanted) -> Outcome {
        self.login(wanted, For::Connect).await
    }

    /// Keeps the session of a ticket, or ends it.
    ///
    /// # Errors
    /// [`AgentError::HandoverOver`] when it has ended already.
    pub async fn settle(&self, ticket: &str, keep: bool) -> Result<()> {
        self.handovers.settle(ticket, keep).await
    }

    async fn login(self: &Arc<Self>, wanted: Wanted, who: For) -> Outcome {
        let (_here, gone) = oneshot::channel::<()>(); // the first half goes away with the caller
        let s = Arc::clone(self);
        tokio::spawn(async move { s.login_until(gone, &wanted, who).await })
            .await
            .unwrap_or(Err(AgentError::Stopped.into()))
            .map_err(Unsettled::body)
    }

    async fn login_until(
        &self,
        gone: oneshot::Receiver<()>,
        wanted: &Wanted,
        who: For,
    ) -> std::result::Result<Value, Unsettled> {
        let mut busy = self.busy();
        let mut stopping = self.stopping.subscribe();
        let stop = async {
            tokio::select! {
                _ = gone => {}
                _ = stopping.wait_for(|s| *s) => {}
            }
        };
        // Lives as long as this call, and the secrets in it too.
        let guard = Guard::new();
        // Only an id of the configuration or of the vault is logged: anything else is text chosen by the caller.
        let named = wanted.item_id.as_deref().and_then(|i| self.cfg.rule(i));
        let mut item = named.map(|r| r.item.clone());
        let r = self.try_login(wanted, who, &guard, stop, &mut item).await;
        busy.success = r.is_ok();
        let result = r.as_ref().map_or_else(|e| e.error.code(), |_| "signed_in");
        guard.log("web_login", json!({"item": item, "result": result}));
        let (mut v, username) = r?;
        if who == For::Agent {
            v = guard.clean(v);
        } // else it holds the session, and else only what was known before
        v["username"] = json!(username);
        Ok(v)
    }

    /// Gives the answer and the user name that was used. `item` becomes the id of the item, once it is known.
    async fn try_login(
        &self,
        wanted: &Wanted,
        who: For,
        guard: &Guard,
        stop: impl Future<Output = ()>,
        item: &mut Option<String>,
    ) -> std::result::Result<(Value, Option<String>), Unsettled> {
        if who == For::Agent {
            self.browser()?; // no reason to open the vault
        }
        let page = wanted.url.as_ref().ok_or(AgentError::UrlRequired)?;
        tokio::pin!(stop);
        // What cannot work is refused without waiting for other sign-ins. Nothing else of this choice is used.
        let first = tokio::select! {
            biased;
            () = &mut stop => Err(AgentError::Stopped.into()),
            r = self.choose_usable(wanted, who, item) => r,
        }?;
        drop(first);
        let _one = self.sign_in.lock().await;
        let mut opened = Opened::default();
        let end = tokio::select! {
            biased;
            () = stop => Err(AgentError::Stopped.into()),
            r = async {
                let now = self.choose_usable(wanted, who, item).await?;
                Ok(self.sign_in_with(now, page, who, guard, &mut opened).await?)
            } => r,
        };
        if end.is_err() {
            self.take_back(opened).await;
        }
        end
    }

    /// The account that is meant, if it can be used now. `item` becomes its id.
    async fn choose_usable(
        &self,
        wanted: &Wanted,
        who: For,
        item: &mut Option<String>,
    ) -> std::result::Result<Chosen<'_>, Unsettled> {
        let chosen = self.choose(wanted).await?;
        *item = Some(chosen.rule.item.clone());
        if who == For::Connect && chosen.rule.site.is_none() {
            return Err(AgentError::NoBrowser.into());
        }
        self.usable(&chosen.rule)?;
        Ok(chosen)
    }

    /// Ends the session at the site and removes it from the browser, side by side: either of them may hang.
    async fn take_back(&self, mut opened: Opened) {
        let leave = async {
            if let Some(site) = opened.site.as_mut().filter(|s| s.entered) {
                let _ = tokio::time::timeout(TAKE_BACK, odoo::leave(site)).await;
            }
        };
        let close = async {
            let program = self.browser().ok().and_then(|b| b.orca.as_ref());
            if let Some(program) = program {
                let orca = Orca(program);
                let close = orca.take_back(&opened.tab, odoo::COOKIE);
                let _ = tokio::time::timeout(TAKE_BACK, close).await;
            }
        };
        tokio::join!(leave, close);
    }

    /// Rule, addresses, user name and secrets all come from the state of the vault in which the account was chosen. Whatever changes in
    /// the vault from here on is for the next sign-in: an old password goes to the old address only.
    async fn sign_in_with(
        &self,
        chosen: Chosen<'_>,
        page: &Url,
        who: For,
        guard: &Guard,
        opened: &mut Opened,
    ) -> Result<(Value, Option<String>)> {
        let Chosen {
            view,
            rule,
            binding,
            username,
        } = chosen;
        let rule = &*rule;
        let by_passkey = rule.allows(Action::PasskeyLogin);
        let start = binding.start(page).ok_or(AgentError::OriginMismatch)?;
        let account = view.account(&rule.item, by_passkey)?;
        // Judged before a browser starts: a key that does not belong here never leaves this process.
        let key = if by_passkey {
            // Over HTTP only the first site is asked. In a browser the sign-in may move to another address of the item.
            let elsewhere = rule.site.is_none();
            let keys = view.passkeys(&rule.item, guard)?;
            Some(passkey::choose(keys, &binding, &start, elsewhere)?)
        } else {
            None
        };
        drop(view);
        if let Some(SiteKind::Odoo) = rule.site {
            let v = self
                .sign_in_to_odoo(
                    rule,
                    &start,
                    who,
                    odoo::Means {
                        account: &account,
                        binding: &binding,
                        guard,
                        codes: &self.codes,
                        key: key.as_ref(),
                    },
                    opened,
                )
                .await?;
            return Ok((v, username));
        }
        self.take_use(rule)?;
        let cfg = self.browser()?;
        let agent = browser::agent_browser(cfg).await?;
        let ua = browser::user_agent(&agent).await;
        let origins = binding.origins();
        let internal = rule.internal.iter().filter_map(|i| Internal::parse(i));
        let reach = Reach::sign_in(&origins, &rule.load_from, internal.collect());
        let private = browser::Private::launch(cfg, &ua, reach).await?;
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
            account: &account,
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
            r = tokio::time::timeout(cfg.timeout(), sign_in) =>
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
        Ok((self.in_devtools(&tab, &at), username))
    }

    /// What the agent hears about a tab in the browser it reaches through `DevTools`.
    fn in_devtools(&self, tab: &str, at: &Url) -> Value {
        let token = if self.shared_browser().is_some() {
            " The endpoint wants the same Authorization header as this server."
        } else {
            ""
        };
        session::in_devtools(tab, at, self.endpoint.as_deref(), token)
    }

    /// Signs in over HTTP, in this process, and puts nothing but the session cookie into the agent's browser, or into the answer for
    /// `connect`.
    async fn sign_in_to_odoo(
        &self,
        rule: &AllowRule,
        start: &Url,
        who: For,
        with: odoo::Means<'_>,
        opened: &mut Opened,
    ) -> Result<Value> {
        let browser = match who {
            For::Agent => Some(self.browser()?),
            For::Connect => None,
        };
        let limit = browser.map_or(
            Duration::from_secs(default_timeout()),
            BrowserConfig::timeout,
        );
        let Opened { site: made, tab } = opened;
        let at = |p| start.join(p).map_err(|_| AgentError::BadArguments);
        let (home, quiet, renew) = (at(odoo::HOME)?, at(odoo::QUIET)?, at(odoo::SESSION)?);
        let internal: Vec<_> = (rule.internal.iter())
            .filter_map(|i| Internal::parse(i))
            .collect();
        let named = self.cfg.rule(&rule.item).is_some();
        if !named && is_loopback(start) && !internal.iter().any(|i| i.is_for(start)) {
            return Err(AgentError::AddressRefused);
        }
        let ca = if named {
            self.cas.get(&rule.item)
        } else {
            self.ca_of_all.as_ref()
        };
        let ca = ca.cloned();
        let sign_in = async {
            // The browser first: without it, there is no reason to use a secret.
            let to = match browser.map(|b| (b, &b.orca)) {
                None => Target::Connect(self.handovers.place().await?),
                Some((_, Some(program))) => {
                    let orca = Orca(program);
                    let label = format!("vaultwarden-mcp {}", rule.item.to_lowercase());
                    let profile = orca.profile(&label).await?;
                    Target::Orca(orca, profile, label)
                }
                Some((b, None)) => Target::DevTools(browser::agent_browser(b).await?),
            };
            let site = made.insert(Site::new(start, internal, ca).await?);
            self.take_use(rule)?;
            let mut login = odoo::Login { site, with };
            Ok((to, login.run().await?))
        };
        let (to, session) = tokio::time::timeout(limit, sign_in)
            .await
            .unwrap_or(Err(AgentError::Timeout))?;
        let s = WebSession {
            cookie: (odoo::COOKIE, &session),
            quiet: &quiet,
            renew: &renew,
            home: &home,
        };
        // Waiting for the period of a one-time code can take most of the first limit, so this has one of its own.
        let fine = async { Ok(()) };
        match to {
            Target::DevTools(cdp) => devtools::open(cdp, &s, limit, fine)
                .await
                .map(|tab| self.in_devtools(&tab, &home)),
            Target::Orca(orca, profile, label) => {
                let page = orca.open(&profile, &s, limit, tab, fine).await?;
                Ok(session::in_orca(&page, &profile, &label, &home))
            }
            Target::Connect(place) => {
                let site = made.take().ok_or(AgentError::Stopped)?;
                let ticket = self.handovers.hold(&rule.item, site, place)?;
                Ok(s.give(&rule.item, &ticket))
            }
        }
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.ssh.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The public key of a stored key. Worked out once for each content, since that takes a signature.
    async fn public_key(&self, item: &str, pem: Result<Secret>) -> Result<Public> {
        let digest = pem
            .as_ref()
            .ok()
            .map(|p| <[u8; 32]>::from(Sha256::digest(p.expose())));
        if let Some((d, key)) = self.known().keys.get(item)
            && d.is_some()
            && *d == digest
        {
            return key.clone();
        }
        let key = match pem {
            Ok(p) => blocking(move || Key::read(p.expose())?.public()).await?,
            Err(e) => Err(e),
        };
        let entry = (digest, key.clone());
        self.known().keys.insert(item.to_owned(), entry);
        key
    }

    /// Each key with a rule for the SSH agent, or why it cannot be used.
    async fn read_ssh_keys(&self) -> Result<Vec<(&AllowRule, Result<Public>)>> {
        let mut out = Vec::new();
        let mut pems = Vec::new();
        let rules: Vec<_> = self.rules(Action::SshSign).collect();
        if !rules.is_empty() {
            let view = self.vault.view().await?;
            for rule in rules {
                pems.push((rule, view.item(&rule.item)?.map(|i| view.ssh_key(&i))));
            }
        } // else no reason to open the vault
        for (rule, pem) in pems {
            if let Some(pem) = pem {
                out.push((rule, self.public_key(&rule.item, pem).await));
            } else {
                self.known().keys.remove(&rule.item);
            }
        }
        self.known().complete = true;
        Ok(out)
    }

    /// The same for clients of the socket. While the vault is locked they get what was read last, so that asking does not open it.
    async fn ssh_keys(&self) -> Result<Vec<(&AllowRule, Public)>> {
        if !self.vault.is_unlocked() {
            let known = self.known();
            if known.complete {
                let key = |r: &AllowRule| known.keys.get(&r.item)?.1.clone().ok();
                let rules = self.rules(Action::SshSign);
                return Ok(rules.filter_map(|r| Some((r, key(r)?))).collect());
            }
        }
        let keys = self.read_ssh_keys().await?;
        Ok(keys
            .into_iter()
            .filter_map(|(r, k)| Some((r, k.ok()?)))
            .collect())
    }

    /// The public keys of the SSH agent, for `ssh_identities`.
    ///
    /// # Errors
    /// Errors of the vault.
    pub async fn ssh_identities(&self) -> Result<Value> {
        let mut busy = self.busy();
        let mut out = Vec::new();
        for (rule, key) in self.read_ssh_keys().await? {
            let line = key.and_then(|k| Ok((k.line()?, k.fingerprint())));
            out.push(match line {
                Ok((line, fingerprint)) => json!({
                    "item_id": rule.item,
                    "public_key": line,
                    "fingerprint": fingerprint,
                    "usable": self.usable(rule).is_ok(),
                }),
                Err(e) => json!({"item_id": rule.item, "usable": false, "error": e.code()}),
            });
        }
        busy.success = true;
        Ok(json!({"identities": out}))
    }

    /// Where the socket of the SSH agent is.
    ///
    /// # Errors
    /// [`AgentError::NoSshAgent`].
    pub fn ssh_agent_info(&self) -> Result<Value> {
        let no = AgentError::NoSshAgent;
        self.rules(Action::SshSign).next().ok_or(no)?;
        let path = self.share.get().and_then(Share::socket_path).ok_or(no)?;
        Ok(json!({
            "socket": path,
            "next": "Set the environment variable SSH_AUTH_SOCK to this path for ssh and git. The agent signs only sign-ins at the \
                     servers that the operator listed for the key; it does not sign files or commits, and agent forwarding does not work.",
        }))
    }

    /// The keys to offer to a client: item id and public key. In a session only those that may be used at its server.
    pub(crate) async fn ssh_offers(
        &self,
        session: Option<&Session>,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let _busy = self.busy();
        let keys = self.ssh_keys().await?;
        Ok(keys
            .into_iter()
            .filter(|(r, _)| self.usable(r).is_ok())
            .filter(|(r, _)| session.is_none_or(|s| lists(r, s)))
            .map(|(r, k)| (r.item.clone(), k.blob))
            .collect())
    }

    /// Signs the sign-in of an SSH session, or refuses. Writes one log line either way.
    pub(crate) async fn ssh_sign(
        &self,
        request: &Request<'_>,
        session: Option<&Session>,
    ) -> Option<Vec<u8>> {
        let mut busy = self.busy();
        let mut line =
            json!({"item": null, "host_key": session.map(|s| ssh::fingerprint(&s.host))});
        let r = self.try_ssh_sign(request, session, &mut line).await;
        busy.success = r.is_ok();
        line["result"] = json!(r.as_ref().map_or_else(|e| e.code(), |_| "signed"));
        Guard::new().log("ssh_sign", line);
        r.ok()
    }

    async fn try_ssh_sign(
        &self,
        request: &Request<'_>,
        session: Option<&Session>,
        line: &mut Value,
    ) -> std::result::Result<Vec<u8>, Refusal> {
        let session = session.ok_or(Refusal::NotBound)?; // no reason to open the vault
        let keys = self.ssh_keys().await?;
        let (rule, key) = keys
            .iter()
            .find(|(_, k)| k.blob == request.key)
            .ok_or(Refusal::NotAllowed)?;
        line["item"] = json!(rule.item);
        if !lists(rule, session) {
            return Err(Refusal::HostNotListed);
        }
        let algorithm = request.check(key, session)?;
        line["algorithm"] = json!(algorithm.as_str());
        self.usable(rule)?;
        // Only now the vault has to be open. The key in it may have changed since it was last read.
        let pem = {
            let view = self.vault.view().await?;
            let item = view.item(&rule.item)?.ok_or(Refusal::NotAllowed)?;
            view.ssh_key(&item)?
        };
        let copy = Secret::from_slice(pem.expose());
        if self.public_key(&rule.item, Ok(copy)).await?.blob != request.key {
            return Err(Refusal::NotAllowed);
        }
        self.take_use(rule)?;
        let data = request.data.to_vec();
        blocking(move || Key::read(pem.expose()).ok()?.sign(&algorithm, &data))
            .await?
            .ok_or(Refusal::Other(AgentError::UnsupportedSshKey))
    }

    /// Writes the certificate and the key of an item to files.
    ///
    /// # Errors
    /// See [`AgentError`].
    pub async fn tls_export(&self, id: &str) -> Result<Value> {
        let mut busy = self.busy();
        let guard = Guard::new();
        let r = self.try_export(id, &guard).await.map(|v| guard.clean(v));
        busy.success = r.is_ok();
        let known = self.cfg.rule(id).map(|r| r.item.as_str());
        guard.log(
            "tls_export",
            json!({"item": known, "result": r.as_ref().map_or_else(|e| e.code(), |_| "written")}),
        );
        r
    }

    async fn try_export(&self, id: &str, guard: &Guard) -> Result<Value> {
        let rule = self.cfg.rule(id).ok_or(AgentError::NotAllowed)?;
        if !rule.allows(Action::TlsExport) {
            return Err(AgentError::NotAllowed);
        }
        self.usable(rule)?;
        let notes = {
            let view = self.vault.view().await?;
            let item = view.item(&rule.item)?.ok_or(AgentError::NotAllowed)?;
            if item.kind != ItemType::Note {
                return Err(AgentError::BadTlsItem);
            }
            view.notes(&item, guard).map_err(|e| match e {
                AgentError::MissingField => AgentError::BadTlsItem,
                e => e,
            })?
        };
        let pair = blocking(move || Pair::parse(notes.expose())).await??;
        guard.protect(pair.key.as_bytes(), "tls key");
        let files_of_run = self.share.get().ok_or(AgentError::ExportFailed)?;
        let until = OffsetDateTime::now_utc() + EXPORT_TIME;
        let until = rule.expiry().map_or(until, |e| e.min(until));
        let until = until.replace_nanosecond(0).unwrap_or(until);
        self.take_use(rule)?;
        let files = [
            (share::CERTIFICATE, pair.certificates.as_bytes()),
            (share::KEY, pair.key.as_bytes()),
        ];
        let dir = files_of_run
            .write(&files, until)
            .map_err(|_| AgentError::ExportFailed)?;
        Ok(json!({
            "certificate_file": dir.join(share::CERTIFICATE),
            "key_file": dir.join(share::KEY),
            "removed_at": until.format(&Rfc3339).unwrap_or_default(),
        }))
    }
}

/// Whether the rule lists the server of the session.
fn lists(rule: &AllowRule, session: &Session) -> bool {
    rule.host_keys
        .iter()
        .any(|k| ssh::host_key(k).as_ref() == Some(&session.host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expired_rule_costs_no_use() {
        for (expires, want) in [
            ("2020-01-01T00:00:00Z", Err(AgentError::RuleExpired)),
            ("2999-01-01T00:00:00Z", Ok(())),
        ] {
            let text = format!(
                "[vault]\nurl = 'https://vault.example.test'\nemail = 'a@example.test'\nmaster_password_file = '/nowhere'\n\
                 [browser]\nexecutable = '/bin/false'\ncdp_endpoint = 'http://127.0.0.1:9'\n\
                 [[allow]]\nitem = '00000000-0000-4000-8000-00000000000a'\nactions = ['web_login']\nexpires = {expires:?}\n"
            );
            let s = Service::new(Config::parse(&text).unwrap()).unwrap();
            assert_eq!(s.take_use(&s.cfg.allow[0]), want);
            assert_eq!(s.uses().len(), usize::from(want.is_ok()));
        }
    }
}

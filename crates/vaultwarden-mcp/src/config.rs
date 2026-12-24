//! Operator configuration: one TOML file, read once at start. Nothing in it can be changed by an agent through MCP.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vwclient::Secret;
use zeroize::Zeroizing;

use crate::confine::Internal;
pub use crate::file::{Refused, read_checked};

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub vault: VaultConfig,
    /// Without it there is no browser, and no web sign-in.
    pub browser: Option<BrowserConfig>,
    /// For `vaultwarden-mcp daemon`.
    pub daemon: Option<DaemonConfig>,
    /// For `ssh_sign` and `tls_export`.
    pub share: Option<ShareConfig>,
    /// Items an agent may use. Without any, and without `all_items`, everything is denied.
    #[serde(default)]
    pub allow: Vec<AllowRule>,
    /// Opens every other item that the account can see, for web sign-ins. Off without this table.
    pub all_items: Option<AllItems>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    /// `https://...`; plain http is accepted for loopback only.
    pub url: String,
    pub email: String,
    pub master_password_file: Option<PathBuf>,
    /// Program and arguments that print the master password, for example a keyring client.
    pub master_password_command: Option<Vec<String>>,
    /// `user.<uuid>`: sign in with the personal API key (needed when the account has two-factor login).
    pub client_id: Option<String>,
    pub client_secret_file: Option<PathBuf>,
    pub client_secret_command: Option<Vec<String>>,
    /// Extra root certificate, PEM.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserConfig {
    /// DevTools endpoint of the browser the agent works in: `http://` and a loopback address with a port.
    #[serde(default = "default_endpoint")]
    pub cdp_endpoint: String,
    /// Path of the `orca` program, when the agent works in the browser that is built into Orca. Sessions then go there, and
    /// `cdp_endpoint` is not used.
    pub orca: Option<PathBuf>,
    /// Program for the private browser: Chrome or Chromium. Needed for rules without `site`.
    pub executable: Option<PathBuf>,
    /// Whether the private browser runs without a window.
    #[serde(default = "yes")]
    pub headless: bool,
    #[serde(default = "default_timeout")]
    pub login_timeout_seconds: u64,
    /// Puts the private browser into a network namespace whose only way out is a filter for the item's origins.
    #[serde(default)]
    pub confine_network: bool,
}

/// MCP over HTTP.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Holds the token every caller has to send.
    pub token_file: PathBuf,
    /// The address at which agents on other machines or in other containers reach this server, like `http://host:port`, or
    /// `https://host` when a TLS proxy is in front. Every address in an answer starts with it. With it, the DevTools of the
    /// agent's browser are passed on there as well.
    pub url: Option<String>,
    /// Gives sessions to `vaultwarden-mcp connect`, which opens them in a browser next to it. Then whoever has the token can get the
    /// session of every item with `site` in its rule, and with `all_items` of every item for such a site that the account can see.
    #[serde(default)]
    pub connect: bool,
    #[serde(default = "default_idle")]
    pub idle_lock_minutes: u32,
}

/// Where other programs find what this one makes for them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareConfig {
    /// Each run makes a private directory of its own in this one.
    pub directory: PathBuf,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8787))
}
fn default_idle() -> u32 {
    15
}
fn default_endpoint() -> String {
    "http://127.0.0.1:9222".into()
}
fn yes() -> bool {
    true
}
pub(crate) fn default_timeout() -> u64 {
    60
}

impl Default for BrowserConfig {
    fn default() -> Self {
        BrowserConfig {
            cdp_endpoint: default_endpoint(),
            orca: None,
            executable: None,
            headless: true,
            login_timeout_seconds: default_timeout(),
            confine_network: false,
        }
    }
}

impl BrowserConfig {
    #[must_use]
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.login_timeout_seconds.clamp(5, 600))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// `web_login` with the password and, if the site asks, the one-time code.
    WebLogin,
    /// `web_login` with the passkey, and never with the password.
    PasskeyLogin,
    /// Signatures of the SSH agent, for sign-ins at the servers in `host_keys`.
    SshSign,
    /// `tls_export`.
    TlsExport,
}

impl Action {
    /// Its name in the configuration.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::WebLogin => "web_login",
            Self::PasskeyLogin => "passkey_login",
            Self::SshSign => "ssh_sign",
            Self::TlsExport => "tls_export",
        }
    }
}

/// A kind of web site that Vaultwarden MCP signs in to by itself, over HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteKind {
    /// Odoo 19 and 20.
    Odoo,
}

/// One item and what may be done with it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    /// Item id (UUID). After reading always in lower case.
    pub item: String,
    /// Exactly one.
    pub actions: Vec<Action>,
    /// With `web_login` and `passkey_login`: what kind of site this is. Then the sign-in goes over HTTP, without a private browser.
    /// Nothing is guessed: a site that is something else is refused.
    pub site: Option<SiteKind>,
    /// With `site`: the only certificates that vouch for the site, PEM. Without it, those the system trusts.
    pub ca_file: Option<PathBuf>,
    /// Narrows the addresses of the item to these origins. It can never add one.
    #[serde(default)]
    pub origins: Vec<String>,
    /// Origins that login pages may load scripts and pictures from until the first secret goes in. Everything else is out of
    /// reach with `confine_network`.
    #[serde(default)]
    pub load_from: Vec<String>,
    /// Private addresses for hosts of the item or of `load_from`: `host=address` or `host:port=address/bits`, port 443 if none is
    /// given. With `site` or `confine_network` no other private address can be reached, and no loopback or link-local address
    /// but that of an item for `localhost` with `site`.
    #[serde(default)]
    pub internal: Vec<String>,
    /// With `ssh_sign`: the public keys of the servers the key may be used at.
    #[serde(default)]
    pub host_keys: Vec<String>,
    /// RFC 3339 instant after which the rule is void.
    pub expires: Option<String>,
    /// Uses per run of the server.
    #[serde(default = "default_uses")]
    pub max_uses: u32,
}

/// What may be done with the items that have no rule of their own: signing in to web sites, with the passkey of the item, or else with
/// its password. Which items these are is then decided in the vault, by what is shared with the account.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllItems {
    /// The kind of all these sites. No secret is sent to a site that is something else.
    pub site: SiteKind,
    /// Like `ca_file` of a rule.
    pub ca_file: Option<PathBuf>,
    /// Like `internal` of a rule. Here an item for `localhost` has to be listed too: whoever can edit an item could else lead the server
    /// to its own machine.
    #[serde(default)]
    pub internal: Vec<String>,
    /// RFC 3339 instant after which this table is void.
    pub expires: Option<String>,
    /// Uses of each item per run of the server.
    #[serde(default = "default_uses")]
    pub max_uses: u32,
}

impl AllItems {
    /// The rule for one item without a rule of its own.
    #[must_use]
    pub fn rule(&self, item: &str, action: Action) -> AllowRule {
        AllowRule {
            item: item.to_owned(),
            actions: vec![action],
            site: Some(self.site),
            ca_file: self.ca_file.clone(),
            origins: Vec::new(),
            load_from: Vec::new(),
            internal: self.internal.clone(),
            host_keys: Vec::new(),
            expires: self.expires.clone(),
            max_uses: self.max_uses,
        }
    }
}

fn default_uses() -> u32 {
    20
}

/// Problems with the file; shown to the operator at start, never to an agent.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}")]
    Read(PathBuf),
    #[error(
        "{0} must be a regular file of this user or root that no one else can change (chmod go-w)"
    )]
    Unsafe(PathBuf),
    /// Position only: the text of a TOML error quotes the line, and an operator may have put a secret there.
    #[error("the configuration is not valid TOML or has an unknown or wrong field near line {0}")]
    Parse(usize),
    #[error("configuration: {0}")]
    Invalid(&'static str),
}

impl Config {
    /// Reads and checks the file.
    ///
    /// # Errors
    /// See [`ConfigError`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = read_checked(path, 0o022).map_err(|e| match e {
            Refused::Missing => ConfigError::Read(path.into()),
            Refused::Unsafe => ConfigError::Unsafe(path.into()),
        })?;
        let text = std::str::from_utf8(&raw).map_err(|_| ConfigError::Read(path.into()))?;
        Self::parse(text)
    }

    /// Parses and checks the text of a configuration.
    ///
    /// # Errors
    /// See [`ConfigError`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut c: Config = toml::from_str(text).map_err(|e| {
            let at = e.span().map_or(0, |s| s.start).min(text.len());
            ConfigError::Parse(
                text.as_bytes()[..at]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count()
                    + 1,
            )
        })?;
        for r in &mut c.allow {
            r.item = crate::address::item_id(&r.item).ok_or(ConfigError::Invalid(
                "item must be the id of one item and nothing else, like 00000000-0000-4000-8000-000000000001",
            ))?;
        }
        c.check()?;
        Ok(c)
    }

    fn check(&self) -> Result<(), ConfigError> {
        let v = &self.vault;
        if v.master_password_file.is_some() == v.master_password_command.is_some() {
            return Err(ConfigError::Invalid(
                "set exactly one of master_password_file and master_password_command",
            ));
        }
        let secret = v.client_secret_file.is_some() || v.client_secret_command.is_some();
        if v.client_id.is_some() != secret {
            return Err(ConfigError::Invalid(
                "client_id needs client_secret_file or client_secret_command, and the reverse",
            ));
        }
        for r in &self.allow {
            let [action] = r.actions[..] else {
                return Err(ConfigError::Invalid("actions must name exactly one action"));
            };
            let web = matches!(action, Action::WebLogin | Action::PasskeyLogin);
            if !web && !(r.origins.is_empty() && r.load_from.is_empty() && r.internal.is_empty()) {
                return Err(ConfigError::Invalid(
                    "origins, load_from and internal are only for web_login and passkey_login",
                ));
            }
            if (action == Action::SshSign) == r.host_keys.is_empty() {
                return Err(ConfigError::Invalid(
                    "ssh_sign needs host_keys, and no other action has them",
                ));
            }
            if r.host_keys
                .iter()
                .any(|k| crate::ssh::host_key(k).is_none())
            {
                return Err(ConfigError::Invalid(
                    "host_keys must look like \"ssh-ed25519 AAAA...\"; the kinds are ssh-ed25519, ssh-rsa and ecdsa-sha2-nistp256",
                ));
            }
            if !web && self.share.is_none() {
                return Err(ConfigError::Invalid(
                    "ssh_sign and tls_export need [share] with a directory",
                ));
            }
            if r.site.is_some() && !(web && r.load_from.is_empty()) {
                return Err(ConfigError::Invalid(
                    "site is only for web_login and passkey_login, and has no use for load_from",
                ));
            }
            if r.site.is_none() && r.ca_file.is_some() {
                return Err(ConfigError::Invalid("ca_file in a rule needs site"));
            }
            if web && r.site.is_none() {
                let b = self.browser.as_ref();
                if !(r.load_from.is_empty() && r.internal.is_empty()
                    || b.is_some_and(|b| b.confine_network))
                {
                    return Err(ConfigError::Invalid(
                        "without site, load_from and internal need browser.confine_network = true",
                    ));
                }
                if !b.is_some_and(|b| b.executable.is_some() && b.orca.is_none()) {
                    return Err(ConfigError::Invalid(
                        "a web rule without site needs browser.executable, and does not work with browser.orca",
                    ));
                }
            }
            if r.origins
                .iter()
                .chain(&r.load_from)
                .any(|o| crate::origin::parse_origin(o).is_none())
            {
                return Err(ConfigError::Invalid(
                    "origins and load_from must look like https://host or https://host:port",
                ));
            }
        }
        let all = self.all_items.iter();
        for (expires, internal) in (self.allow.iter())
            .map(|r| (&r.expires, &r.internal))
            .chain(all.map(|a| (&a.expires, &a.internal)))
        {
            if let Some(e) = expires
                && OffsetDateTime::parse(e, &Rfc3339).is_err()
            {
                return Err(ConfigError::Invalid("expires must be an RFC 3339 instant"));
            }
            if internal.iter().any(|i| Internal::parse(i).is_none()) {
                return Err(ConfigError::Invalid(
                    "internal must look like host=10.1.2.3 or host:8443=10.1.0.0/16, with the host in lower case",
                ));
            }
        }
        if let Some(p) = self.browser.as_ref().and_then(|b| b.orca.as_ref()) {
            if !p.is_absolute() {
                return Err(ConfigError::Invalid(
                    "browser.orca must be an absolute path",
                ));
            }
            if self.daemon.is_some() {
                return Err(ConfigError::Invalid(
                    "browser.orca does not work with [daemon]: the tab opens in the workspace this program runs in",
                ));
            }
        }
        if let Some(d) = &self.daemon {
            if d.url.as_deref().is_some_and(|u| !is_plain_url(u)) {
                return Err(ConfigError::Invalid(
                    "daemon.url must look like https://host or http://host:port, in lower case, with nothing after it",
                ));
            }
            if d.url.is_none() && !d.listen.ip().is_loopback() {
                return Err(ConfigError::Invalid(
                    "daemon.listen is not a loopback address, so daemon.url must say how agents reach it",
                ));
            }
            if d.connect && self.browser.is_some() {
                return Err(ConfigError::Invalid(
                    "daemon.connect is for a server without [browser]: sessions go to one place only",
                ));
            }
            if !(1..=1440).contains(&d.idle_lock_minutes) {
                return Err(ConfigError::Invalid(
                    "daemon.idle_lock_minutes must be between 1 and 1440",
                ));
            }
        }
        if let Some(s) = &self.share
            && !(s.directory.is_absolute() && crate::share::fits(&s.directory))
        {
            return Err(ConfigError::Invalid(
                "share.directory must be an absolute path with at most 87 characters",
            ));
        }
        let mut ids: Vec<&str> = self.allow.iter().map(|r| r.item.as_str()).collect();
        ids.sort();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(ConfigError::Invalid("an item has more than one rule"));
        }
        Ok(())
    }

    /// Whether the private browser gets a network of its own.
    #[must_use]
    pub fn confined(&self) -> bool {
        self.browser.as_ref().is_some_and(|b| b.confine_network)
    }

    /// The rule that names an item, if there is one.
    #[must_use]
    pub fn rule(&self, item: &str) -> Option<&AllowRule> {
        let id = crate::address::item_id(item)?;
        self.allow.iter().find(|r| r.item == id)
    }
}

impl AllowRule {
    /// The one action of the rule.
    #[must_use]
    pub fn allows(&self, action: Action) -> bool {
        self.actions == [action]
    }

    /// Whether it is for `web_login`.
    #[must_use]
    pub fn signs_in(&self) -> bool {
        self.allows(Action::WebLogin) || self.allows(Action::PasskeyLogin)
    }

    #[must_use]
    pub fn expired(&self, now: OffsetDateTime) -> bool {
        self.expires.is_some() && self.expiry().is_none_or(|t| t <= now)
    }

    #[must_use]
    pub fn expiry(&self) -> Option<OffsetDateTime> {
        OffsetDateTime::parse(self.expires.as_deref()?, &Rfc3339).ok()
    }
}

/// Whether text is scheme, host and port the way a client writes them, so without the usual port of the scheme.
fn is_plain_url(s: &str) -> bool {
    url::Url::parse(s).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https") && u.origin().ascii_serialization() == s
    })
}

/// Reads a secret from a file, or from the standard output of a command. `None` when that fails; the cause is not
/// reported in detail because the output of the command may be the secret.
pub async fn read_secret(file: Option<&Path>, command: Option<&[String]>) -> Option<Secret> {
    let raw = if let Some(f) = file {
        // the group may read (Kubernetes), nobody else, and nobody may write
        read_checked(f, 0o027).ok()?
    } else {
        let (program, args) = command?.split_first()?;
        let out = tokio::process::Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output();
        let out = tokio::time::timeout(Duration::from_secs(120), out)
            .await
            .ok()?
            .ok()?;
        let text = Zeroizing::new(out.stdout);
        if !out.status.success() {
            return None;
        }
        text
    };
    let mut b: &[u8] = &raw;
    if let Some(x) = b.strip_suffix(b"\n") {
        b = x.strip_suffix(b"\r").unwrap_or(x);
    }
    (!b.is_empty()).then(|| Secret::from_slice(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "[vault]\nurl='https://v.test'\nemail='a@v.test'\nmaster_password_file='/x'\n[browser]\nexecutable='/b'\n";

    #[test]
    fn an_item_is_named_by_its_id_in_one_form() {
        const ID: &str = "abcdef01-0000-4000-8000-00000000000a";
        let rule = |id: &str| format!("[[allow]]\nitem={id:?}\nactions=['web_login']\n");
        for id in [ID.to_owned(), ID.to_uppercase()] {
            let c = Config::parse(&format!("{BASE}{}", rule(&id))).unwrap();
            assert_eq!(c.allow[0].item, ID);
            for asked in [ID.to_owned(), ID.to_uppercase()] {
                assert!(c.rule(&asked).is_some());
            }
            let twice = format!("{BASE}{}{}", rule(ID), rule(&id));
            assert!(Config::parse(&twice).is_err());
        }
        for id in [
            format!(" {ID}"),
            format!("{ID} "),
            format!("{ID}\n"),
            format!("{{{ID}}}"),
            ID.replace('-', ""),
            ID.replace('-', "_"),
            ID.replace('a', "g"),
            "abcdef010-000-4000-8000-00000000000a".into(),
            "*".into(),
            String::new(),
        ] {
            let r = Config::parse(&format!("{BASE}{}", rule(&id)));
            assert!(r.is_err(), "{id:?}");
        }
    }

    #[test]
    fn denies_everything_by_default() {
        let c = Config::parse(BASE).unwrap();
        assert!(c.allow.is_empty());
        assert!(c.rule("00000000-0000-4000-8000-000000000001").is_none());
    }

    #[test]
    fn sessions_are_handed_over_only_when_asked_for() {
        let daemon = "[daemon]\ntoken_file='/t'\n";
        let vault = &BASE[..BASE.find("[browser]").unwrap()];
        let connect = |t: &str| Config::parse(t).map(|c| c.daemon.unwrap().connect);
        assert!(!connect(&format!("{vault}{daemon}")).unwrap());
        assert!(connect(&format!("{vault}{daemon}connect=true\n")).unwrap());
        assert!(!connect(&format!("{BASE}{daemon}")).unwrap());
        assert!(connect(&format!("{BASE}{daemon}connect=true\n")).is_err());
    }

    #[test]
    fn parse_errors_do_not_quote_the_file() {
        let e = Config::parse(&format!("{BASE}master_password='hunter2-leak'\n")).unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[test]
    fn rejects_bad_rules() {
        let rule =
            "[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['web_login']\n";
        for bad in [
            format!("{BASE}{rule}{rule}"),
            format!("{BASE}{rule}expires='tomorrow'\n"),
            format!("{BASE}{rule}origins=['https://a.test/path']\n"),
            format!(
                "{BASE}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['reveal']\n"
            ),
            format!(
                "{BASE}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['web_login', 'passkey_login']\n"
            ),
            format!("{BASE}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=[]\n"),
            BASE.replace("master_password_file='/x'\n", ""),
            // choices that no longer exist must not pass silently
            format!("{BASE}[daemon]\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nlisten='0.0.0.0:8787'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\naddress='a:1'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nurl='a:1'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nurl='ws://a:1'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nurl='http://u@a:1'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nurl='http://a:1/'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nurl='https://a:443'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nurl='https://A.test'\n"),
            format!("{BASE}[daemon]\ntoken_file='/t'\nidle_lock_minutes=0\n"),
            format!("{BASE}{rule}load_from=['https://cdn.test']\n"),
            format!("{BASE}{rule}internal=['a.test=10.0.0.1']\n"),
            format!("{BASE}confine_network=true\n{rule}internal=['a.test']\n"),
            format!("{BASE}mode='shared'\n"),
            format!("{BASE}allow_remote_cdp=true\n"),
            format!("{BASE}extra_args=['--no-sandbox']\n"),
            format!("{BASE}{rule}allow_http=true\n"),
        ] {
            assert!(Config::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn accepts_public_urls_and_internal_addresses() {
        let rule = "[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['web_login']\ninternal=['a.test=10.0.0.1']\n";
        for url in ["https://a.test", "https://a.test:8443", "http://a:8787"] {
            let daemon = format!("[daemon]\ntoken_file='/t'\nlisten='0.0.0.0:8787'\nurl='{url}'\n");
            let text = format!("{BASE}confine_network=true\n{daemon}{rule}");
            assert!(Config::parse(&text).is_ok(), "{text}");
        }
    }

    #[test]
    fn rules_with_a_site_need_no_browser_program() {
        let base = BASE.replace("[browser]\nexecutable='/b'\n", "");
        let web = "[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['web_login']\n";
        let odoo = format!("{web}site='odoo'\n");
        let orca = "[browser]\norca='/bin/orca'\n";
        let ok = |t: &str| Config::parse(&format!("{base}{t}")).is_ok();
        assert!(ok(&odoo), "a server without a browser");
        assert!(ok(&format!("{orca}{odoo}")));
        let more = "internal=['a.test=10.0.0.1']\nca_file='/ca'\n";
        assert!(ok(&format!("{orca}{odoo}{more}")));
        for bad in [
            web.to_owned(),
            format!("{web}site='shop'\n"),
            format!("{odoo}load_from=['https://cdn.test']\n"),
            format!("[browser]\nexecutable='/b'\n{web}ca_file='/ca'\n"),
            format!("[browser]\nexecutable='/b'\norca='/bin/orca'\n{web}"),
            format!("[browser]\norca='orca'\n{odoo}"),
            format!("{orca}[daemon]\ntoken_file='/t'\n{odoo}"),
            "[share]\ndirectory='/run/x'\n[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['tls_export']\nsite='odoo'\n".into(),
        ] {
            assert!(!ok(&bad), "{bad}");
        }
    }

    #[test]
    fn ssh_and_tls_rules() {
        const HOST: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti git.test";
        let share = "[share]\ndirectory='/run/x'\n";
        let ssh = format!(
            "[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['ssh_sign']\nhost_keys=['{HOST}']\n"
        );
        let tls =
            "[[allow]]\nitem='00000000-0000-4000-8000-00000000000b'\nactions=['tls_export']\n";
        let ok = |t: &str| Config::parse(&format!("{BASE}{t}")).is_ok();
        assert!(ok(&format!("{share}{ssh}{tls}")));
        for bad in [
            ssh.clone(),
            tls.to_owned(),
            format!(
                "{share}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['ssh_sign']\n"
            ),
            format!(
                "{share}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['ssh_sign']\nhost_keys=[]\n"
            ),
            format!(
                "{share}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['ssh_sign']\nhost_keys=['git.test']\n"
            ),
            format!("{share}{tls}host_keys=['{HOST}']\n"),
            format!("{share}{tls}origins=['https://a.test']\n"),
            format!(
                "{share}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['web_login']\nhost_keys=['{HOST}']\n"
            ),
            format!("[share]\ndirectory='x'\n{tls}"),
            format!("[share]\ndirectory='/{}'\n{tls}", "x".repeat(87)),
        ] {
            assert!(!ok(&bad), "{bad}");
        }
    }

    #[test]
    fn all_items_is_a_table_of_its_own() {
        let parse = |t: &str| Config::parse(&format!("{BASE}{t}"));
        assert!(parse("").unwrap().all_items.is_none());
        let c = parse("[all_items]\nsite='odoo'\ninternal=['a.test=10.0.0.1']").unwrap();
        let r = c.all_items.unwrap().rule("x", Action::PasskeyLogin);
        assert!(r.signs_in() && r.site == Some(SiteKind::Odoo));
        assert_eq!((r.max_uses, r.internal.len()), (20, 1));
        for bad in [
            "[all_items]",
            "[[all_items]]\nsite='odoo'",
            "all_items = true",
            "[all_items]\nsite='odoo'\ninternal=['10.0.0.1']",
            "[all_items]\nsite='odoo'\nexpires='soon'",
            // only for web sign-ins, at the addresses of the items
            "[all_items]\nsite='odoo'\nactions=['ssh_sign']",
            "[all_items]\nsite='odoo'\norigins=['https://a.test']",
            "[[allow]]\nitem='*'\nsite='odoo'",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn expiry() {
        let c = Config::parse(&format!(
            "{BASE}[[allow]]\nitem='00000000-0000-4000-8000-00000000000a'\nactions=['web_login']\nexpires='2030-01-01T00:00:00Z'\n"
        ))
        .unwrap();
        let at = |s| OffsetDateTime::parse(s, &Rfc3339).unwrap();
        assert!(!c.allow[0].expired(at("2029-12-31T23:59:59Z")));
        assert!(c.allow[0].expired(at("2030-01-01T00:00:00Z")));
    }

    #[test]
    fn config_file_must_be_ours_and_not_group_writable() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("c");
        std::fs::write(&f, BASE).unwrap();
        for (mode, ok) in [(0o600, true), (0o644, true), (0o664, false), (0o646, false)] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(Config::load(&f).is_ok(), ok, "{mode:o}");
        }
        assert!(matches!(
            Config::load(d.path()),
            Err(ConfigError::Unsafe(_))
        ));
        // a link is judged by what it points to
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o664)).unwrap();
        let l = d.path().join("l");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(matches!(Config::load(&l), Err(ConfigError::Unsafe(_))));
        // a named pipe is refused at once instead of being waited for
        let p = d.path().join("p");
        let made = std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(read_checked(&p, 0).unwrap_err(), Refused::Unsafe);
    }

    #[tokio::test]
    async fn secret_files_must_be_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("s");
        std::fs::write(&f, "pw one\r\n").unwrap();
        for (mode, ok) in [(0o600, true), (0o440, true), (0o644, false), (0o620, false)] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            let s = read_secret(Some(&f), None).await;
            assert_eq!(s.is_some(), ok, "{mode:o}");
            if let Some(s) = s {
                assert_eq!(s.expose(), b"pw one");
            }
        }
        let cmd = ["printf".to_string(), "pw two\n".to_string()];
        assert_eq!(
            read_secret(None, Some(&cmd)).await.unwrap().expose(),
            b"pw two"
        );
        assert!(
            read_secret(None, Some(&["false".to_string()]))
                .await
                .is_none()
        );
    }
}

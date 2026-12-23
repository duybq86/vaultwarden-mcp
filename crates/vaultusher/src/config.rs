//! Operator configuration: one TOML file, read once at start. Nothing in it can be changed by an agent through MCP.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vwclient::Secret;
use zeroize::Zeroizing;

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub vault: VaultConfig,
    #[serde(default)]
    pub browser: BrowserConfig,
    /// Items an agent may use. Empty: everything is denied.
    #[serde(default)]
    pub allow: Vec<AllowRule>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserMode {
    /// Sign in inside a private browser the agent cannot reach, then hand over the session.
    #[default]
    Isolated,
    /// Sign in inside the agent's own browser. The agent can read the password there.
    Shared,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BrowserConfig {
    pub mode: BrowserMode,
    /// DevTools endpoint of the browser the agent works in.
    pub cdp_endpoint: String,
    /// Accept an endpoint that is not on loopback.
    pub allow_remote_cdp: bool,
    /// Program for the private browser.
    pub executable: Option<PathBuf>,
    pub headless: bool,
    /// Extra command line switches of the private browser.
    pub extra_args: Vec<String>,
    pub login_timeout_seconds: u64,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        BrowserConfig {
            mode: BrowserMode::default(),
            cdp_endpoint: "http://127.0.0.1:9222".into(),
            allow_remote_cdp: false,
            executable: None,
            headless: true,
            extra_args: Vec::new(),
            login_timeout_seconds: 60,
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
    WebLogin,
}

/// One item and what may be done with it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    /// Item id (UUID).
    pub item: String,
    pub actions: Vec<Action>,
    /// Narrows the addresses of the item to these origins. It can never add one.
    #[serde(default)]
    pub origins: Vec<String>,
    /// Accept plain http on hosts other than loopback.
    #[serde(default)]
    pub allow_http: bool,
    /// RFC 3339 instant after which the rule is void.
    pub expires: Option<String>,
    /// Uses per run of the server.
    #[serde(default = "default_uses")]
    pub max_uses: u32,
}

fn default_uses() -> u32 {
    20
}

/// Problems with the file; shown to the operator at start, never to an agent.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}")]
    Read(PathBuf),
    #[error("{0} can be changed by every user of this machine")]
    Writable(PathBuf),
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
        let text = std::fs::read_to_string(path).map_err(|_| ConfigError::Read(path.into()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let m = std::fs::metadata(path).map_err(|_| ConfigError::Read(path.into()))?;
            if m.permissions().mode() & 0o002 != 0 {
                return Err(ConfigError::Writable(path.into()));
            }
        }
        Self::parse(&text)
    }

    /// Parses and checks the text of a configuration.
    ///
    /// # Errors
    /// See [`ConfigError`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let c: Config = toml::from_str(text).map_err(|e| {
            let at = e.span().map_or(0, |s| s.start).min(text.len());
            ConfigError::Parse(
                text.as_bytes()[..at]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count()
                    + 1,
            )
        })?;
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
            if let Some(e) = &r.expires
                && OffsetDateTime::parse(e, &Rfc3339).is_err()
            {
                return Err(ConfigError::Invalid("expires must be an RFC 3339 instant"));
            }
            if r.origins
                .iter()
                .any(|o| crate::origin::parse_origin(o).is_none())
            {
                return Err(ConfigError::Invalid(
                    "origins must look like https://host or https://host:port",
                ));
            }
        }
        let mut ids: Vec<String> = self.allow.iter().map(|r| r.item.to_lowercase()).collect();
        ids.sort();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(ConfigError::Invalid("an item has more than one rule"));
        }
        Ok(())
    }

    /// The rule of an item, if there is one.
    #[must_use]
    pub fn rule(&self, item: &str) -> Option<&AllowRule> {
        self.allow
            .iter()
            .find(|r| r.item.eq_ignore_ascii_case(item))
    }
}

impl AllowRule {
    #[must_use]
    pub fn expired(&self, now: OffsetDateTime) -> bool {
        self.expires
            .as_deref()
            .is_some_and(|e| OffsetDateTime::parse(e, &Rfc3339).map_or(true, |t| t <= now))
    }
}

/// Reads a secret from a file, or from the standard output of a command. `None` when that fails; the cause is not
/// reported in detail because the output of the command may be the secret.
pub async fn read_secret(file: Option<&Path>, command: Option<&[String]>) -> Option<Secret> {
    let raw = if let Some(f) = file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // Readable by everyone, or writable by the group: not a place for a secret.
            if std::fs::metadata(f).ok()?.permissions().mode() & 0o027 != 0 {
                return None;
            }
        }
        Zeroizing::new(std::fs::read(f).ok()?)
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

    const BASE: &str =
        "[vault]\nurl='https://v.test'\nemail='a@v.test'\nmaster_password_file='/x'\n";

    #[test]
    fn denies_everything_by_default() {
        let c = Config::parse(BASE).unwrap();
        assert!(c.allow.is_empty());
        assert_eq!(c.browser.mode, BrowserMode::Isolated);
        assert!(c.rule("00000000-0000-4000-8000-000000000001").is_none());
    }

    #[test]
    fn parse_errors_do_not_quote_the_file() {
        let e = Config::parse(&format!("{BASE}master_password='hunter2-leak'\n")).unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[test]
    fn rejects_bad_rules() {
        let rule = "[[allow]]\nitem='a'\nactions=['web_login']\n";
        for bad in [
            format!("{BASE}{rule}{rule}"),
            format!("{BASE}{rule}expires='tomorrow'\n"),
            format!("{BASE}{rule}origins=['https://a.test/path']\n"),
            format!("{BASE}[[allow]]\nitem='a'\nactions=['reveal']\n"),
            BASE.replace("master_password_file='/x'\n", ""),
        ] {
            assert!(Config::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn expiry() {
        let c = Config::parse(&format!(
            "{BASE}[[allow]]\nitem='a'\nactions=['web_login']\nexpires='2030-01-01T00:00:00Z'\n"
        ))
        .unwrap();
        let at = |s| OffsetDateTime::parse(s, &Rfc3339).unwrap();
        assert!(!c.allow[0].expired(at("2029-12-31T23:59:59Z")));
        assert!(c.allow[0].expired(at("2030-01-01T00:00:00Z")));
    }

    #[cfg(unix)]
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

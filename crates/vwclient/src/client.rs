// Changed for Vaultwarden MCP in 2026 (see NOTICE): default device name, accounts of version 2, a client that is too old.

//! Client: configuration, login (KDF, token, two-factor), refresh, lock.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Method;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::account::{AccountKeys, is_v2};
use crate::encstring;
use crate::error::{Error, PromptError, Result, ServerErrorKind, TwoFactorProvider};
use crate::http::{Form, Request, Transport, TransportConfig};
use crate::kdf::{self, KdfParams, KdfType, normalize_email};
use crate::secret::{KeyCell, Secret};
use crate::session::{Session, Tokens};

/// Configuration of a [`Client`].
#[derive(Debug, Clone)]
pub struct Config {
    /// Server root, for example `https://vault.example.com`. Identity and API paths are appended.
    pub base_url: String,
    /// Overrides `base_url + "/identity"` for split deployments.
    pub identity_url: Option<String>,
    /// Overrides `base_url + "/api"` for split deployments.
    pub api_url: Option<String>,
    /// Per request, default 30 s.
    pub timeout: Duration,
    /// Extra trusted root certificate(s), PEM.
    pub root_ca_pem: Option<Vec<u8>>,
    /// Disables TLS verification: tests only.
    pub insecure_skip_verify: bool,
    /// Plain `http://` is accepted only for loopback unless this is set.
    pub allow_insecure_http: bool,
    /// Stable UUID of this installation; random per client when `None`.
    pub device_id: Option<String>,
    /// Device name shown in Vaultwarden, default `vaultwarden-mcp`.
    pub device_name: String,
    /// `Bitwarden-Client-Name` header, default `cli`.
    pub client_name: String,
    /// `Bitwarden-Client-Version` header. Servers let only clients that know version 2 of the encryption sign in to accounts that use
    /// it, and tell them by this number: from 2026.10.1.
    pub client_version: String,
    /// Largest accepted response body, default 128 MiB.
    pub max_response_bytes: u64,
    /// Clock, for tests; `SystemTime::now` when `None`.
    pub now: Option<fn() -> SystemTime>,
    /// Accept a server whose key derivation is below the floor (PBKDF2 under 100 000 passes, Argon2id under 2
    /// passes or 16 MiB). Off by default; an administrator's policy or a test turns it on.
    pub allow_weak_kdf: bool,
}

impl Config {
    /// Defaults for a server at `base_url`.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Config {
            base_url: base_url.into(),
            identity_url: None,
            api_url: None,
            timeout: Duration::from_secs(30),
            root_ca_pem: None,
            insecure_skip_verify: false,
            allow_insecure_http: false,
            device_id: None,
            device_name: "vaultwarden-mcp".into(),
            client_name: "cli".into(),
            client_version: "2026.11.0".into(),
            max_response_bytes: 128 << 20,
            now: None,
            allow_weak_kdf: false,
        }
    }
}

/// Answer of a two-factor prompt: the provider the user chose and the code they typed.
#[derive(Debug, Clone)]
pub struct TwoFactorAnswer {
    /// Provider of the code.
    pub provider: TwoFactorProvider,
    /// The code.
    pub code: Secret,
}

/// Handed to the prompt. `providers` lists only those the client supports (authenticator, e-mail). If the user
/// picks e-mail and the server did not send the code on its own, call [`TwoFactorChallenge::send_email`] first.
#[derive(Clone)]
pub struct TwoFactorChallenge {
    /// Supported providers the account has.
    pub providers: Vec<TwoFactorProvider>,
    mail: Arc<MailRequest>,
}

struct MailRequest {
    transport: Arc<Transport>,
    url: String,
    email: String,
    pw_hash: Zeroizing<String>,
}

impl std::fmt::Debug for TwoFactorChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoFactorChallenge")
            .field("providers", &self.providers)
            .finish_non_exhaustive()
    }
}

impl TwoFactorChallenge {
    /// Asks the server to e-mail a login code (`/api/two-factor/send-email-login`).
    ///
    /// # Errors
    /// [`Error::Server`] when the request fails.
    pub async fn send_email(&self) -> Result<()> {
        let m = &self.mail;
        let body = Zeroizing::new(
            serde_json::to_vec(
                &serde_json::json!({"email": m.email, "masterPasswordHash": m.pw_hash.as_str()}),
            )
            .map_err(|_| Error::malformed("send-email-login", "encode"))?,
        );
        let (st, _data) = m
            .transport
            .send(Request {
                op: "send-email-login",
                method: Method::POST,
                url: &m.url,
                token: None,
                content_type: Some("application/json"),
                body: Some(body),
                extra: Vec::new(),
            })
            .await?;
        if st != 200 {
            return Err(Error::status("send-email-login", st));
        }
        Ok(())
    }
}

type PromptFuture =
    Pin<Box<dyn Future<Output = std::result::Result<TwoFactorAnswer, PromptError>> + Send>>;

/// Callback that asks the user for a second-factor code (up to three times per login). An error it returns
/// aborts the unlock and comes back as [`Error::Prompt`].
#[derive(Clone)]
pub struct TwoFactorPrompt(Arc<dyn Fn(TwoFactorChallenge) -> PromptFuture + Send + Sync>);

impl TwoFactorPrompt {
    /// Wraps an async closure.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(TwoFactorChallenge) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::result::Result<TwoFactorAnswer, PromptError>> + Send + 'static,
    {
        TwoFactorPrompt(Arc::new(move |c| Box::pin(f(c))))
    }
}

impl std::fmt::Debug for TwoFactorPrompt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TwoFactorPrompt")
    }
}

/// Credentials for [`Client::unlock`]. The client keeps no copy of the master password beyond the call.
///
/// With an API key set, login goes through the personal API key (`client_credentials`) and the master password
/// only unlocks the user key; two-factor is not asked for in that mode.
#[derive(Clone, Debug)]
pub struct Credentials {
    /// Account e-mail.
    pub email: String,
    /// Master password.
    pub master_password: Secret,
    /// `user.<uuid>` for API-key login.
    pub client_id: Option<String>,
    /// API key secret.
    pub client_secret: Option<Secret>,
    /// Second-factor prompt; `None` gives [`Error::TwoFactorRequired`] when the server asks.
    pub two_factor: Option<TwoFactorPrompt>,
}

impl Credentials {
    /// Password login.
    #[must_use]
    pub fn new(email: impl Into<String>, master_password: impl Into<Secret>) -> Self {
        Credentials {
            email: email.into(),
            master_password: master_password.into(),
            client_id: None,
            client_secret: None,
            two_factor: None,
        }
    }

    /// Switches to API-key login.
    #[must_use]
    pub fn with_api_key(
        mut self,
        client_id: impl Into<String>,
        client_secret: impl Into<Secret>,
    ) -> Self {
        self.client_id = Some(client_id.into());
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Sets the second-factor prompt.
    #[must_use]
    pub fn with_two_factor(mut self, prompt: TwoFactorPrompt) -> Self {
        self.two_factor = Some(prompt);
        self
    }
}

/// A client for one Vaultwarden/Bitwarden server. Safe for concurrent use (`&self` methods).
pub struct Client {
    pub(crate) cfg: Config,
    pub(crate) transport: Arc<Transport>,
    pub(crate) identity: String,
    pub(crate) api: String,
    pub(crate) device_id: String,
    pub(crate) now: fn() -> SystemTime,
    state: RwLock<Option<Arc<Session>>>,
    /// Serializes `unlock` and `unlock_from_session`.
    op_gate: tokio::sync::Mutex<()>,
    /// Bumped by `lock`: an unlock that was running meanwhile discards its result.
    epoch: AtomicU64,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("identity", &self.identity)
            .field("api", &self.api)
            .finish_non_exhaustive()
    }
}

fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Validates a server URL: scheme, host, no user info; plain http only for loopback unless allowed.
fn check_url(raw: &str, allow_http: bool) -> Result<()> {
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or(Error::Config("bad server URL"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::Config("bad server URL"));
    }
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(()),
        "http" => {
            let host = if let Some(r) = authority.strip_prefix('[') {
                r.split(']').next().unwrap_or("")
            } else {
                authority.rsplit_once(':').map_or(authority, |(h, _)| h)
            };
            if allow_http || is_loopback(host) {
                Ok(())
            } else {
                Err(Error::Config("plain http is allowed for loopback only"))
            }
        }
        _ => Err(Error::Config("bad server URL scheme")),
    }
}

fn device_type() -> u8 {
    if cfg!(windows) {
        14 // WindowsCLI
    } else if cfg!(target_os = "macos") {
        15 // MacOsCLI
    } else {
        16 // LinuxCLI
    }
}

pub(crate) fn new_uuid() -> String {
    let mut b = [0u8; 16];
    // A failing OS RNG is not recoverable; fall back to a time-derived id: it is an identifier, not a secret.
    if getrandom::fill(&mut b).is_err() {
        let t = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        b.copy_from_slice(&t.to_be_bytes());
    }
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ---------------------------------------------------------------- wire types

#[derive(Deserialize, Default)]
struct PreloginResp {
    kdf: Option<i64>,
    #[serde(rename = "kdfIterations", default)]
    kdf_iterations: i64,
    #[serde(rename = "kdfMemory")]
    kdf_memory: Option<i64>,
    #[serde(rename = "kdfParallelism")]
    kdf_parallelism: Option<i64>,
    #[serde(rename = "kdfSettings")]
    kdf_settings: Option<KdfSettings>,
    salt: Option<String>,
}

#[derive(Deserialize)]
struct KdfSettings {
    #[serde(rename = "kdfType", default)]
    kdf_type: i64,
    #[serde(default)]
    iterations: i64,
}

#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    pub access_token: Zeroizing<String>,
    #[serde(default)]
    pub expires_in: i64,
    pub refresh_token: Option<Zeroizing<String>>,
    #[serde(rename = "Key", alias = "key")]
    pub key: Option<String>,
    #[serde(rename = "PrivateKey", alias = "privateKey")]
    pub private_key: Option<String>,
    #[serde(rename = "AccountKeys", alias = "accountKeys", default)]
    pub account_keys: Option<AccountKeys>,
    #[serde(rename = "UserDecryptionOptions", alias = "userDecryptionOptions")]
    pub user_decryption_options: Option<UserDecryptionOptions>,
}

#[derive(Deserialize)]
pub(crate) struct UserDecryptionOptions {
    #[serde(rename = "MasterPasswordUnlock", alias = "masterPasswordUnlock")]
    pub master_password_unlock: Option<MasterPasswordUnlock>,
}

#[derive(Deserialize)]
pub(crate) struct MasterPasswordUnlock {
    #[serde(
        rename = "MasterKeyEncryptedUserKey",
        alias = "masterKeyEncryptedUserKey"
    )]
    pub encrypted_user_key: Option<String>,
    #[serde(rename = "MasterKeyWrappedUserKey", alias = "masterKeyWrappedUserKey")]
    pub wrapped_user_key: Option<String>,
}

impl TokenResponse {
    fn user_key(&self) -> &str {
        if let Some(k) = self.key.as_deref().filter(|k| !k.is_empty()) {
            return k;
        }
        if let Some(m) = self
            .user_decryption_options
            .as_ref()
            .and_then(|u| u.master_password_unlock.as_ref())
        {
            if let Some(k) = m.wrapped_user_key.as_deref().filter(|k| !k.is_empty()) {
                return k;
            }
            return m.encrypted_user_key.as_deref().unwrap_or("");
        }
        ""
    }
}

#[derive(Deserialize, Default)]
struct TokenError {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
    /// The text of an error of Vaultwarden, which leaves `error` empty.
    #[serde(default)]
    message: Option<String>,
    #[serde(rename = "Message", default)]
    old_message: Option<String>,
    #[serde(rename = "TwoFactorProviders", default)]
    providers: Option<Vec<serde_json::Value>>,
    #[serde(rename = "TwoFactorProviders2", default)]
    providers2: Option<std::collections::HashMap<String, serde::de::IgnoredAny>>,
}

/// How Vaultwarden words a refusal that stays, in small letters and without the full stop: it has no code for these. Its other errors
/// look the same, also one of its database, so no other text may count.
const REFUSALS: [&str; 9] = [
    "username or password is incorrect. try again",
    "malformed client_id",
    "invalid client_id",
    "incorrect client_secret",
    "this user has been disabled",
    "this user has been disabled (api key login)",
    "please verify your email before trying again",
    "sso sign-in is required",
    "no enabled and usable two factor providers are available for this account",
];

impl TokenError {
    /// Whether this is an answer about the account. All else, like the page of a proxy, says nothing about it.
    fn known(&self) -> bool {
        let text = |t: &Option<String>| {
            t.as_deref().is_some_and(|t| {
                let t = t.trim().trim_end_matches('.').to_lowercase();
                REFUSALS.contains(&t.as_str())
            })
        };
        matches!(
            self.error.as_deref(),
            Some("invalid_grant" | "invalid_client")
        ) || self.too_old()
            || self.new_device()
            || text(&self.message)
            || text(&self.old_message)
    }

    fn providers(&self) -> Vec<TwoFactorProvider> {
        let mut out: Vec<TwoFactorProvider> = Vec::new();
        let mut add = |n: u32| {
            if !out.iter().any(|p| p.0 == n) {
                out.push(TwoFactorProvider(n));
            }
        };
        for v in self.providers.iter().flatten() {
            let n = match v {
                serde_json::Value::String(s) => s.trim().parse::<u32>().ok(),
                serde_json::Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
                _ => None,
            };
            if let Some(n) = n {
                add(n);
            }
        }
        if let Some(m) = &self.providers2 {
            let mut keys: Vec<u32> = m.keys().filter_map(|k| k.parse().ok()).collect();
            keys.sort_unstable();
            for n in keys {
                add(n);
            }
        }
        out
    }

    fn too_old(&self) -> bool {
        matches!(
            self.error.as_deref(),
            Some("invalid_client_version" | "version_header_missing")
        )
    }

    fn new_device(&self) -> bool {
        self.error_description
            .as_deref()
            .is_some_and(|d| d.to_lowercase().contains("new device verification"))
    }
}

pub(crate) enum TokenOutcome {
    Granted(Box<TokenResponse>),
    Rejected(Box<TokenRejection>),
}

pub(crate) struct TokenRejection {
    providers: Vec<TwoFactorProvider>,
    new_device: bool,
    too_old: bool,
    /// The status, when the answer says nothing about the account.
    unknown: Option<u16>,
}

impl TokenRejection {
    /// What a rejection means when no second factor can help.
    fn error(&self) -> Error {
        if let Some(st) = self.unknown {
            Error::status("token", st)
        } else if self.too_old {
            Error::ClientTooOld
        } else if self.new_device {
            Error::NewDeviceVerification
        } else {
            Error::AuthFailed
        }
    }
}

/// What a server is, judged by answers it gives without any login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerKind {
    /// Vaultwarden (`/api/config` names it).
    Vaultwarden,
    /// Another Bitwarden-compatible server (official Bitwarden, a fork).
    Bitwarden,
    /// Answers, but not like a Bitwarden-compatible server.
    Unknown,
}

/// The result of [`Client::probe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// What kind of server answered.
    pub kind: ServerKind,
    /// Server version, when it says so.
    pub version: Option<String>,
}

#[derive(Deserialize, Default)]
struct ConfigResp {
    version: Option<String>,
    server: Option<ConfigServer>,
    environment: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ConfigServer {
    name: Option<String>,
}

// ---------------------------------------------------------------- client

impl Client {
    /// Asks a server what it is without logging in and without sending any secret: `GET /api/config`, and when
    /// that is not answered the way Bitwarden-compatible servers do, `prelogin` with a made-up address.
    ///
    /// # Errors
    /// [`Error::Server`] when the server does not answer (address, network, certificate).
    pub async fn probe(&self) -> Result<Probe> {
        let url = format!("{}/config", self.api);
        let (st, data) = self
            .transport
            .send(Request {
                op: "probe",
                method: Method::GET,
                url: &url,
                token: None,
                content_type: None,
                body: None,
                extra: Vec::new(),
            })
            .await?;
        if st == 200
            && let Ok(c) = serde_json::from_slice::<ConfigResp>(&data)
        {
            let name = c
                .server
                .and_then(|s| s.name)
                .unwrap_or_default()
                .to_lowercase();
            if name.contains("vaultwarden") {
                return Ok(Probe {
                    kind: ServerKind::Vaultwarden,
                    version: c.version,
                });
            }
            if c.environment.is_some() || c.version.is_some() {
                return Ok(Probe {
                    kind: ServerKind::Bitwarden,
                    version: c.version,
                });
            }
        }
        let body = Zeroizing::new(br#"{"email":"probe@example.invalid"}"#.to_vec());
        let url = format!("{}/accounts/prelogin", self.identity);
        let (st, data) = self
            .transport
            .send(Request {
                op: "probe",
                method: Method::POST,
                url: &url,
                token: None,
                content_type: Some("application/json"),
                body: Some(body),
                extra: Vec::new(),
            })
            .await?;
        let looks_ok = st == 200
            && serde_json::from_slice::<PreloginResp>(&data)
                .is_ok_and(|r| r.kdf.is_some() || r.kdf_settings.is_some() || r.kdf_iterations > 0);
        Ok(Probe {
            kind: if looks_ok {
                ServerKind::Bitwarden
            } else {
                ServerKind::Unknown
            },
            version: None,
        })
    }

    /// Validates the configuration and builds a client. No network traffic.
    ///
    /// # Errors
    /// [`Error::Config`] for a bad URL, plain http to a non-loopback host, or a bad PEM.
    pub fn new(cfg: Config) -> Result<Self> {
        let base = cfg.base_url.trim_end_matches('/').to_owned();
        let identity = cfg
            .identity_url
            .as_deref()
            .map(|s| s.trim_end_matches('/').to_owned())
            .unwrap_or_else(|| format!("{base}/identity"));
        let api = cfg
            .api_url
            .as_deref()
            .map(|s| s.trim_end_matches('/').to_owned())
            .unwrap_or_else(|| format!("{base}/api"));
        for u in [&identity, &api] {
            check_url(u, cfg.allow_insecure_http)?;
        }
        let max = if cfg.max_response_bytes == 0 {
            128 << 20
        } else {
            cfg.max_response_bytes
        };
        let timeout = if cfg.timeout.is_zero() {
            Duration::from_secs(30)
        } else {
            cfg.timeout
        };
        let transport = Transport::new(&TransportConfig {
            timeout,
            root_ca_pem: cfg.root_ca_pem.as_deref(),
            insecure_skip_verify: cfg.insecure_skip_verify,
            max_response: max,
            client_name: &cfg.client_name,
            client_version: &cfg.client_version,
            device_type: device_type(),
        })?;
        let device_id = cfg
            .device_id
            .clone()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(new_uuid);
        let now = cfg.now.unwrap_or(SystemTime::now);
        Ok(Client {
            cfg,
            transport: Arc::new(transport),
            identity,
            api,
            device_id,
            now,
            state: RwLock::new(None),
            op_gate: tokio::sync::Mutex::new(()),
            epoch: AtomicU64::new(0),
        })
    }

    pub(crate) fn session(&self) -> Result<Arc<Session>> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(Error::Locked)
    }

    pub(crate) fn is_current(&self, s: &Arc<Session>) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(c, s))
    }

    /// Wipes keys, tokens and the item cache. Safe to call at any time and more than once. Values already
    /// handed out as [`Secret`] belong to the caller.
    pub fn lock(&self) {
        self.lock_epoch();
    }

    /// `lock`, returning the epoch it started. An operation that takes this value, not a later load, loses to every
    /// `lock` that runs after this one, including one that lands between the wipe and the first request.
    fn lock_epoch(&self) -> u64 {
        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let old = self
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(s) = old {
            s.wipe();
        }
        epoch
    }

    /// Whether a session is active.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Installs a session unless `lock` ran since `epoch` was read.
    pub(crate) fn install(&self, s: Arc<Session>, epoch: u64) -> Result<()> {
        let mut g = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if self.epoch.load(Ordering::SeqCst) != epoch {
            drop(g);
            s.wipe();
            return Err(Error::Locked);
        }
        *g = Some(s);
        Ok(())
    }

    pub(crate) async fn begin(&self) -> (tokio::sync::MutexGuard<'_, ()>, u64) {
        let g = self.op_gate.lock().await;
        let e = self.lock_epoch();
        (g, e)
    }

    // ------------------------------------------------------------ requests

    async fn prelogin(&self, email: &str) -> Result<(KdfParams, String)> {
        let body = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({ "email": email }))
                .map_err(|_| Error::malformed("prelogin", "encode"))?,
        );
        let url = format!("{}/accounts/prelogin", self.identity);
        let (st, data) = self
            .transport
            .send(Request {
                op: "prelogin",
                method: Method::POST,
                url: &url,
                token: None,
                content_type: Some("application/json"),
                body: Some(body),
                extra: Vec::new(),
            })
            .await?;
        if st != 200 {
            return Err(Error::status("prelogin", st));
        }
        let r: PreloginResp =
            serde_json::from_slice(&data).map_err(|_| Error::status("prelogin", st))?;
        let mut p = KdfParams {
            kind: KdfType::Pbkdf2,
            iterations: r.kdf_iterations,
            memory_mb: 0,
            parallelism: 0,
        };
        if let Some(k) = r.kdf {
            p.kind = KdfType::from_id(k);
        } else if let Some(s) = r.kdf_settings {
            p.kind = KdfType::from_id(s.kdf_type);
            p.iterations = s.iterations;
        }
        if let Some(m) = r.kdf_memory {
            p.memory_mb = m;
        }
        if let Some(m) = r.kdf_parallelism {
            p.parallelism = m;
        }
        let salt = match r.salt.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(s) => s.to_owned(),
            None => normalize_email(email),
        };
        p.validate()?;
        if !self.cfg.allow_weak_kdf {
            p.validate_strength()?;
        }
        Ok((p, salt))
    }

    /// Posts to `/connect/token`. HTTP 400, 401 and 403 give the rejection, not an error.
    pub(crate) async fn token_call(
        &self,
        form: &Form,
        email: Option<&str>,
    ) -> Result<TokenOutcome> {
        let mut extra = Vec::new();
        if let Some(e) = email.filter(|e| !e.is_empty()) {
            extra.push(("auth-email", URL_SAFE_NO_PAD.encode(e.as_bytes())));
        }
        let url = format!("{}/connect/token", self.identity);
        let (st, data) = self
            .transport
            .send(Request {
                op: "token",
                method: Method::POST,
                url: &url,
                token: None,
                content_type: Some("application/x-www-form-urlencoded"),
                body: Some(form.encode()),
                extra,
            })
            .await?;
        match st {
            200 => {
                let tr: TokenResponse =
                    serde_json::from_slice(&data).map_err(|_| Error::status("token", st))?;
                if tr.access_token.is_empty() {
                    return Err(Error::status("token", st));
                }
                Ok(TokenOutcome::Granted(Box::new(tr)))
            }
            400 | 401 | 403 => {
                let te: TokenError = serde_json::from_slice(&data).unwrap_or_default();
                Ok(TokenOutcome::Rejected(Box::new(TokenRejection {
                    providers: te.providers(),
                    new_device: te.new_device(),
                    too_old: te.too_old(),
                    unknown: (!te.known()).then_some(st),
                })))
            }
            _ => Err(Error::status("token", st)),
        }
    }

    fn device_form(&self, form: &mut Form) {
        form.set("scope", b"api offline_access");
        form.set("deviceType", device_type().to_string().as_bytes());
        form.set("deviceIdentifier", self.device_id.as_bytes());
        form.set("deviceName", self.cfg.device_name.as_bytes());
    }

    async fn login(
        &self,
        cr: &Credentials,
        email: &str,
        pw_hash: &Zeroizing<String>,
    ) -> Result<TokenResponse> {
        let mut form = Form::new();
        if let Some(id) = cr.client_id.as_deref().filter(|i| !i.is_empty()) {
            let secret = cr
                .client_secret
                .as_ref()
                .filter(|s| !s.is_empty())
                .ok_or(Error::AuthFailed)?;
            form.set("grant_type", b"client_credentials");
            form.set("client_id", id.as_bytes());
            form.set("client_secret", secret.expose());
            form.set("scope", b"api");
            form.set("deviceType", device_type().to_string().as_bytes());
            form.set("deviceIdentifier", self.device_id.as_bytes());
            form.set("deviceName", self.cfg.device_name.as_bytes());
        } else {
            form.set("grant_type", b"password");
            form.set("username", email.as_bytes());
            form.set("password", pw_hash.as_bytes());
            form.set("client_id", b"cli");
            self.device_form(&mut form);
        }
        let rej = match self.token_call(&form, Some(email)).await? {
            TokenOutcome::Granted(tr) => return Ok(*tr),
            TokenOutcome::Rejected(r) => r,
        };
        if rej.providers.is_empty() || rej.unknown.is_some() {
            return Err(rej.error());
        }
        let supported: Vec<TwoFactorProvider> = rej
            .providers
            .iter()
            .copied()
            .filter(|p| p.supported())
            .collect();
        let Some(prompt) = cr.two_factor.as_ref().filter(|_| !supported.is_empty()) else {
            return Err(Error::TwoFactorRequired {
                providers: rej.providers.clone(),
            });
        };
        let challenge = TwoFactorChallenge {
            providers: supported,
            mail: Arc::new(MailRequest {
                transport: Arc::clone(&self.transport),
                url: format!("{}/two-factor/send-email-login", self.api),
                email: email.to_owned(),
                pw_hash: pw_hash.clone(),
            }),
        };
        // A wrong code lets the user try again, a few times.
        for _ in 0..3 {
            let ans = (prompt.0)(challenge.clone()).await.map_err(Error::Prompt)?;
            form.set("twoFactorToken", ans.code.expose());
            form.set("twoFactorProvider", ans.provider.0.to_string().as_bytes());
            form.set("twoFactorRemember", b"0");
            match self.token_call(&form, Some(email)).await? {
                TokenOutcome::Granted(tr) => return Ok(*tr),
                TokenOutcome::Rejected(r) if r.too_old => return Err(r.error()),
                TokenOutcome::Rejected(_) => {}
            }
        }
        Err(Error::AuthFailed)
    }

    /// Logs in, decrypts the user key and keeps it in memory. A previous session is locked first. On any
    /// failure nothing stays in memory. Call [`Client::sync`] afterwards.
    ///
    /// The KDF runs on the blocking thread pool of the tokio runtime.
    ///
    /// # Errors
    /// [`Error::AuthFailed`], [`Error::TwoFactorRequired`], [`Error::NewDeviceVerification`], [`Error::Server`],
    /// [`Error::ClientTooOld`], [`Error::Unsupported`] (KDF type or encryption), [`Error::AccountKeys`], [`Error::Prompt`].
    pub async fn unlock(&self, cr: Credentials) -> Result<()> {
        let (_gate, epoch) = self.begin().await;
        let email = cr.email.trim().to_owned();
        if email.is_empty() || cr.master_password.is_empty() {
            return Err(Error::AuthFailed);
        }
        let (kdf, salt) = self.prelogin(&email).await?;
        let norm = normalize_email(&email);
        let pw = cr.master_password.clone();
        let (mk, pw_hash) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mk = kdf::derive_master_key(pw.expose(), &salt, &kdf)?;
            let h = kdf::hash_password(&mk, pw.expose());
            Ok((mk, h))
        })
        .await
        .map_err(|_| Error::malformed("kdf", "worker failed"))??;

        let tr = self.login(&cr, &norm, &pw_hash).await?;
        let tokens = Tokens {
            access: Some(Arc::new(KeyCell::new(tr.access_token.as_bytes().to_vec()))),
            refresh: tr
                .refresh_token
                .as_ref()
                .map(|t| Arc::new(KeyCell::new(t.as_bytes().to_vec()))),
            expires: (self.now)() + Duration::from_secs(u64::try_from(tr.expires_in).unwrap_or(0)),
            client_id: cr.client_id.clone().unwrap_or_default(),
            client_secret: if cr.client_id.is_some() {
                cr.client_secret
                    .as_ref()
                    .map(|s| Arc::new(KeyCell::new(s.expose().to_vec())))
            } else {
                None
            },
            dirty: false,
            dead: false,
        };
        // from here on `Tokens` owns the secrets; dropping it on an early return wipes them
        let guard = TokensGuard(Some(tokens));

        let mut enc_key = tr.user_key().to_owned();
        let mut enc_priv = tr.private_key.clone().unwrap_or_default();
        if enc_key.is_empty() || enc_priv.is_empty() {
            #[derive(Deserialize)]
            struct Profile {
                key: Option<String>,
                #[serde(rename = "privateKey")]
                private_key: Option<String>,
            }
            let token = Zeroizing::new(tr.access_token.as_bytes().to_vec());
            let prof: Profile = self
                .get_json_with("profile", &format!("{}/accounts/profile", self.api), &token)
                .await
                .map_err(|e| match e {
                    // the server has just accepted the password
                    Error::AuthFailed => Error::status("profile", 401),
                    e => e,
                })?;
            if enc_key.is_empty() {
                enc_key = prof.key.unwrap_or_default();
            }
            if enc_priv.is_empty() {
                enc_priv = prof.private_key.unwrap_or_default();
            }
        }
        if enc_key.is_empty() {
            return Err(Error::malformed("token", "no user key in the answer"));
        }
        let es = encstring::parse(&enc_key).map_err(|_| Error::malformed("token", "user key"))?;
        let uk = if es.is_aes_cbc_no_mac() {
            encstring::decrypt(&mk, &enc_key)
        } else {
            let wrap = kdf::stretch_master_key(&mk)?;
            encstring::decrypt(&wrap, &enc_key)
        }
        // wrong master password for the API-key flow, or a corrupt key
        .map_err(|_| Error::AuthFailed)?;
        encstring::check_key(&uk).map_err(|e| match e {
            Error::Unsupported(_) => e,
            _ => Error::malformed("token", "user key"),
        })?;
        let keys = tr.account_keys.unwrap_or_default();
        if is_v2(&uk) {
            enc_priv = keys.verify(&uk)?;
        } else if keys.claims_v2() {
            return Err(Error::AccountKeys("user key"));
        }
        let s = Arc::new(Session::new(
            norm,
            kdf,
            self.device_id.clone(),
            uk.to_vec(),
            enc_priv,
            guard.into_inner(),
        ));
        self.install(s, epoch)
    }

    // ------------------------------------------------------------ authenticated calls

    /// A valid access token (copied into a wiped buffer), refreshed when close to expiry or when `force`.
    pub(crate) async fn access_token(
        &self,
        s: &Arc<Session>,
        force: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let _gate = s.refresh_gate.lock().await;
        let mut form = Form::new();
        {
            let t = s.tokens();
            if t.dead {
                return Err(Error::Locked);
            }
            if !force
                && (self.now)()
                    < t.expires
                        .checked_sub(Duration::from_secs(60))
                        .unwrap_or(SystemTime::UNIX_EPOCH)
            {
                let a = t
                    .access
                    .as_ref()
                    .and_then(|a| a.bytes().map(|b| Zeroizing::new(b.to_vec())));
                return a.ok_or(Error::Locked);
            }
            if let Some(r) = t.refresh.as_ref() {
                let r = r.bytes().ok_or(Error::Locked)?;
                form.set("grant_type", b"refresh_token");
                form.set("client_id", b"cli");
                form.set("refresh_token", &r);
            } else if !t.client_id.is_empty() {
                let secret = t
                    .client_secret
                    .as_ref()
                    .and_then(|c| c.bytes().map(|b| Zeroizing::new(b.to_vec())))
                    .ok_or(Error::Locked)?;
                form.set("grant_type", b"client_credentials");
                form.set("client_id", t.client_id.as_bytes());
                form.set("client_secret", &secret);
                form.set("scope", b"api");
                form.set("deviceType", device_type().to_string().as_bytes());
                form.set("deviceIdentifier", s.device_id.as_bytes());
                form.set("deviceName", self.cfg.device_name.as_bytes());
            } else {
                return Err(Error::AuthFailed);
            }
        }
        let tr = match self.token_call(&form, None).await? {
            TokenOutcome::Granted(tr) => *tr,
            TokenOutcome::Rejected(r) if r.too_old => return Err(r.error()),
            TokenOutcome::Rejected(_) => return Err(Error::AuthFailed),
        };
        let mut t = s.tokens();
        if t.dead {
            return Err(Error::Locked); // locked while the request ran; the new tokens are dropped and wiped
        }
        let out = Zeroizing::new(tr.access_token.as_bytes().to_vec());
        if let Some(old) = t.access.replace(Arc::new(KeyCell::new(out.to_vec()))) {
            old.wipe();
        }
        if let Some(nr) = tr.refresh_token.as_ref().filter(|r| !r.is_empty()) {
            let changed = t
                .refresh
                .as_ref()
                .and_then(|r| r.bytes().map(|b| *b != *nr.as_bytes()))
                .unwrap_or(true);
            if changed {
                t.dirty = true; // Vaultwarden returns the same value; others may rotate
            }
            if let Some(old) = t
                .refresh
                .replace(Arc::new(KeyCell::new(nr.as_bytes().to_vec())))
            {
                old.wipe();
            }
        }
        t.expires = (self.now)() + Duration::from_secs(u64::try_from(tr.expires_in).unwrap_or(0));
        Ok(out)
    }

    /// GET with a given token; 401 is [`Error::AuthFailed`].
    pub(crate) async fn get_json_with<T: DeserializeOwned>(
        &self,
        op: &'static str,
        url: &str,
        token: &[u8],
    ) -> Result<T> {
        let (st, data) = self
            .transport
            .send(Request {
                op,
                method: Method::GET,
                url,
                token: Some(token),
                content_type: None,
                body: None,
                extra: Vec::new(),
            })
            .await?;
        if st == 401 {
            return Err(Error::AuthFailed);
        }
        if st != 200 {
            return Err(Error::status(op, st));
        }
        serde_json::from_slice(&data).map_err(|_| Error::server(op, ServerErrorKind::Status(st)))
    }

    /// Authenticated GET; a 401 triggers one token refresh and a retry.
    pub(crate) async fn api_get<T: DeserializeOwned>(
        &self,
        s: &Arc<Session>,
        op: &'static str,
        path: &str,
    ) -> Result<T> {
        let url = format!("{}{path}", self.api);
        let tok = self.access_token(s, false).await?;
        match self.get_json_with(op, &url, &tok).await {
            Err(Error::AuthFailed) => {
                let tok = self.access_token(s, true).await?;
                self.get_json_with(op, &url, &tok).await
            }
            other => other,
        }
    }
}

/// Wipes the tokens inside when dropped without being taken.
struct TokensGuard(Option<Tokens>);

impl TokensGuard {
    fn into_inner(mut self) -> Tokens {
        self.0.take().unwrap_or(Tokens {
            access: None,
            refresh: None,
            expires: SystemTime::UNIX_EPOCH,
            client_id: String::new(),
            client_secret: None,
            dirty: false,
            dead: true,
        })
    }
}

impl Drop for TokensGuard {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            for k in [t.access, t.refresh, t.client_secret].into_iter().flatten() {
                k.wipe();
            }
        }
    }
}

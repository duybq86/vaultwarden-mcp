//! Lazy unlock and sync on top of `vwclient`.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::sync::MutexGuard;
use vwclient::{
    Client, Config as ClientConfig, Credentials, Error, ItemInfo, ItemRef, Passkey, Secret,
};

use crate::config::{VaultConfig, read_checked, read_secret};
use crate::error::{AgentError, Result};
use crate::guard::Guard;

/// How old the copy of the vault may be when it is used. So long an item that was shared or taken away can go unnoticed.
const FRESH: Duration = Duration::from_secs(60);

/// How long the vault is left alone after it could not be opened or synced. Each failure in a row doubles it.
const PAUSE: Duration = Duration::from_secs(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// After a failure that can pass: what it was, and when to try again.
struct Paused {
    error: AgentError,
    since: Instant,
    wait: Duration,
}

#[derive(Default)]
struct State {
    synced: Option<Instant>,
    /// The sign-in failed for a reason that stays: trying again would not help, and could lock the account.
    refused: Option<AgentError>,
    paused: Option<Paused>,
}

/// The vault of the configured account. Read only.
pub struct Vault {
    cfg: VaultConfig,
    client: Client,
    state: tokio::sync::Mutex<State>,
}

/// A stable device id, so that the server does not see a new device at every start.
fn device_id(cfg: &VaultConfig) -> String {
    let h = Sha256::digest(format!("vaultwarden-mcp\n{}\n{}", cfg.url, cfg.email));
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = b[6] & 0x0f | 0x80; // UUID version 8: custom
    b[8] = b[8] & 0x3f | 0x80;
    let x: String = b.iter().map(|v| format!("{v:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &x[..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..]
    )
}

fn map(e: Error) -> AgentError {
    match e {
        Error::NotFound | Error::Ambiguous => AgentError::MissingField,
        Error::Decrypt(_) | Error::Unsupported(_) => AgentError::BadVaultData,
        Error::Server(_) | Error::NotSynced => AgentError::VaultUnavailable,
        _ => AgentError::UnlockFailed,
    }
}

/// What went wrong with the account as a whole: at the sign-in, or with the keys that open its items.
fn map_account(e: Error) -> AgentError {
    match e {
        Error::AuthFailed => AgentError::VaultLoginRefused,
        Error::ClientTooOld => AgentError::VaultClientTooOld,
        Error::TwoFactorRequired { .. } | Error::NewDeviceVerification => AgentError::VaultTwoStep,
        Error::Unsupported(_) => AgentError::VaultFormatUnsupported,
        Error::AccountKeys(_) => AgentError::VaultKeysRefused,
        e => map(e),
    }
}

impl Vault {
    /// Checks the address and the certificate file. No network traffic.
    ///
    /// # Errors
    /// The text of the configuration problem, for the operator.
    pub fn new(cfg: VaultConfig) -> std::result::Result<Self, String> {
        let mut c = ClientConfig::new(cfg.url.clone());
        c.device_id = Some(device_id(&cfg));
        if let Some(f) = &cfg.ca_file {
            let pem = read_checked(f, 0o022)
                .map_err(|_| "ca_file is missing, or others can change it".to_string())?;
            c.root_ca_pem = Some(pem.to_vec());
        }
        let client = Client::new(c).map_err(|e| e.to_string())?;
        Ok(Vault {
            cfg,
            client,
            state: tokio::sync::Mutex::new(State::default()),
        })
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.client.is_unlocked()
    }

    /// Forgets keys and items.
    pub fn lock(&self) {
        self.client.lock();
    }

    async fn unlock(&self) -> Result<()> {
        let c = &self.cfg;
        let password = read_secret(
            c.master_password_file.as_deref(),
            c.master_password_command.as_deref(),
        )
        .await
        .ok_or(AgentError::UnlockFailed)?;
        let mut cr = Credentials::new(c.email.clone(), password);
        if let Some(id) = &c.client_id {
            let s = read_secret(
                c.client_secret_file.as_deref(),
                c.client_secret_command.as_deref(),
            )
            .await
            .ok_or(AgentError::UnlockFailed)?;
            cr = cr.with_api_key(id.clone(), s);
        }
        self.client.unlock(cr).await.map_err(map_account)
    }

    /// Unlocks if needed and syncs when the copy is older than a minute. What goes wrong here is in the log, by its code.
    ///
    /// # Errors
    /// [`AgentError::VaultUnavailable`], [`AgentError::BadVaultData`], and the reasons why the account cannot be used.
    async fn ready(&self) -> Result<MutexGuard<'_, State>> {
        let mut st = self.state.lock().await;
        if let Some(e) = st.refused {
            return Err(e);
        }
        if let Some(p) = st.paused.as_ref().filter(|p| p.since.elapsed() < p.wait) {
            return Err(p.error);
        }
        let r = self.renew(&mut st).await;
        let last = st.paused.take();
        if let Err(error) = r {
            Guard::new().log("vault", json!({"result": error.code()}));
            st.paused = Some(Paused {
                error,
                since: Instant::now(),
                wait: last.map_or(PAUSE, |p| (p.wait * 2).min(LONGEST_PAUSE)),
            });
            return Err(error);
        }
        Ok(st)
    }

    async fn renew(&self, st: &mut State) -> Result<()> {
        // A session can have ended, and that shows only when it is used: then there is a new one, once.
        let mut may_have_ended = self.client.is_unlocked();
        loop {
            if !self.client.is_unlocked() {
                st.synced = None;
                if let Err(e) = self.unlock().await {
                    let passes =
                        matches!(e, AgentError::VaultUnavailable | AgentError::BadVaultData);
                    st.refused = (!passes).then_some(e);
                    return Err(e);
                }
            }
            if st.synced.is_some_and(|t| t.elapsed() <= FRESH) {
                return Ok(());
            }
            match self.client.sync().await {
                Ok(_) => {
                    st.synced = Some(Instant::now());
                    return Ok(());
                }
                Err(Error::AuthFailed | Error::Locked) => {
                    self.client.lock();
                    if !may_have_ended {
                        return Err(AgentError::VaultUnavailable);
                    }
                    may_have_ended = false;
                }
                Err(e) => return Err(map_account(e)),
            }
        }
    }

    /// The vault as it is now, for as long as the view is kept: it is synced only through here, one at a time. Everything that belongs
    /// together has to come from one view.
    ///
    /// # Errors
    /// See [`Vault::ready`].
    pub async fn view(&self) -> Result<View<'_>> {
        Ok(View {
            client: &self.client,
            _still: self.ready().await?,
        })
    }

    /// Makes the copy of the vault, and the last failure, look this much older.
    #[cfg(test)]
    pub async fn age(&self, by: Duration) {
        let mut st = self.state.lock().await;
        st.synced = st.synced.and_then(|t| t.checked_sub(by));
        if let Some(p) = &mut st.paused {
            p.since = p.since.checked_sub(by).unwrap();
        }
    }
}

/// One state of the vault. No other can take its place while this exists, so do not wait for a site or a browser with it.
pub struct View<'a> {
    client: &'a Client,
    _still: MutexGuard<'a, State>,
}

impl View<'_> {
    /// Metadata of the items with these ids. Other items are not decrypted, not even their names.
    pub fn items<'i>(&self, ids: impl Iterator<Item = &'i str>) -> Vec<ItemInfo> {
        ids.filter_map(|id| self.client.find_by_id(id).ok())
            .filter_map(|r| self.client.item_info(&r).ok())
            .collect()
    }

    /// Metadata of all items the account can see, except those in the trash and those that cannot be read here.
    ///
    /// # Errors
    /// [`AgentError::VaultUnavailable`].
    pub fn all_items(&self) -> Result<Vec<ItemInfo>> {
        let items = self.client.list_items().map_err(map)?;
        let all = self.client.stats();
        let unreadable = (all.items + all.skipped).saturating_sub(items.len());
        if unreadable > 0 {
            // nobody would notice otherwise that they are missing
            Guard::new().log("vault", json!({"unreadable_items": unreadable}));
        }
        Ok(items)
    }

    /// One item by id; `None` when it does not exist.
    ///
    /// # Errors
    /// [`AgentError::BadVaultData`].
    pub fn item(&self, id: &str) -> Result<Option<ItemRef>> {
        match self.client.find_by_id(id) {
            Ok(r) => Ok(Some(r)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(map(e)),
        }
    }

    /// The user name of an item, if it has one that can be read.
    #[must_use]
    pub fn username_of(&self, id: &str) -> Option<String> {
        let item = self.client.find_by_id(id).ok()?;
        let name = self.client.resolve(&item, "username").ok()?;
        Some(String::from_utf8_lossy(name.expose()).into_owned())
    }

    /// What a sign-in with this item needs, for use after the view is gone. With `by_passkey` the password and the codes are left out,
    /// else the passkeys.
    ///
    /// # Errors
    /// [`AgentError::NotAllowed`] when the item does not exist, [`AgentError::BadVaultData`].
    pub fn account(&self, id: &str, by_passkey: bool) -> Result<Account> {
        let item = self.item(id)?.ok_or(AgentError::NotAllowed)?;
        let hold = |get: &dyn Fn() -> vwclient::Result<Secret>| {
            Mutex::new((!by_passkey).then(|| get().map_err(map)))
        };
        Ok(Account {
            username: self.client.resolve(&item, "username").map_err(map),
            password: hold(&|| self.client.resolve(&item, "password")),
            seed: hold(&|| self.client.totp_seed(&item)),
            id: item.id,
        })
    }

    /// Decrypts the notes of an item and registers them with the guard before returning them.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn notes(&self, item: &ItemRef, guard: &Guard) -> Result<Secret> {
        let v = self.client.resolve(item, "notes").map_err(map)?;
        guard.protect(v.expose(), &format!("{}:notes", item.id));
        Ok(v)
    }

    /// Decrypts the passkeys and registers the private keys with the guard before returning them.
    ///
    /// # Errors
    /// [`AgentError::NoPasskey`], [`AgentError::BadVaultData`].
    pub fn passkeys(&self, id: &str, guard: &Guard) -> Result<Vec<Passkey>> {
        let item = self.item(id)?.ok_or(AgentError::NotAllowed)?;
        let keys = self.client.passkeys(&item).map_err(|e| match e {
            Error::NotFound => AgentError::NoPasskey,
            e => map(e),
        })?;
        for k in &keys {
            guard.protect(k.key_value.expose(), &format!("{}:passkey", item.id));
            // the same key as the browser gets it
            guard.protect(
                &crate::passkey::private_key(k)?,
                &format!("{}:passkey", item.id),
            );
        }
        Ok(keys)
    }

    /// The private key of an SSH key item, as it is stored.
    ///
    /// # Errors
    /// [`AgentError::UnsupportedSshKey`], [`AgentError::BadVaultData`].
    pub fn ssh_key(&self, item: &ItemRef) -> Result<Secret> {
        self.client.ssh_private_key(item).map_err(|e| match e {
            Error::NotFound => AgentError::UnsupportedSshKey,
            e => map(e),
        })
    }
}

type Once = Mutex<Option<Result<Secret>>>;

/// User name, password and seed of the codes of one item, all from the same [`View`] as the rule and the addresses they are used with. A
/// sign-in never reads the vault again: what changes there meanwhile counts for the next one. Password and seed are given out once, and
/// wiped when whoever took them is done, or with this.
pub struct Account {
    pub id: String,
    username: Result<Secret>,
    password: Once,
    seed: Once,
}

impl Account {
    /// The user name: filled into the form, but not treated as a secret.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn username(&self) -> Result<&Secret> {
        self.username.as_ref().map_err(|e| *e)
    }

    fn take(&self, from: &Once, what: &str, guard: &Guard) -> Result<Secret> {
        let held = from.lock().unwrap_or_else(PoisonError::into_inner).take();
        let v = held.unwrap_or(Err(AgentError::MissingField))?;
        guard.protect(v.expose(), &format!("{}:{what}", self.id));
        Ok(v)
    }

    /// The password, once. The guard knows it before this returns.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn password(&self, guard: &Guard) -> Result<Secret> {
        self.take(&self.password, "password", guard)
    }

    /// The source of the one-time codes, once.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn codes(&self, guard: &Guard) -> Result<Codes> {
        self.take(&self.seed, "totp", guard).map(Codes)
    }
}

/// Makes the one-time codes of an item.
pub struct Codes(Secret);

impl Codes {
    /// The current period and how long it still lasts.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn step(&self) -> Result<(u64, Duration)> {
        vwclient::totp_step(self.0.expose(), SystemTime::now()).map_err(map)
    }

    /// The code of now. The guard knows it before this returns.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn now(&self, guard: &Guard) -> Result<Secret> {
        let code = vwclient::totp(self.0.expose(), SystemTime::now()).map_err(map)?;
        guard.protect(code.expose(), "code");
        Ok(code)
    }
}

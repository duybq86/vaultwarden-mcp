//! Lazy unlock and sync on top of `vwclient`.

use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use vwclient::{
    Client, Config as ClientConfig, Credentials, Error, ItemInfo, ItemRef, Passkey, Secret,
};

use crate::config::{VaultConfig, read_checked, read_secret};
use crate::error::{AgentError, Result};
use crate::guard::Guard;

/// How old the copy of the vault may be when it is used. So long an item that was shared or taken away can go unnoticed.
const FRESH: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    synced: Option<Instant>,
    /// The server refused the credentials: trying again could lock the account.
    refused: bool,
}

/// The vault of the configured account. Read only.
pub struct Vault {
    cfg: VaultConfig,
    client: Client,
    state: Mutex<State>,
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
            state: Mutex::new(State::default()),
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
        self.client.unlock(cr).await.map_err(map)
    }

    /// Unlocks if needed and syncs when the copy is older than a minute.
    ///
    /// # Errors
    /// [`AgentError::UnlockFailed`], [`AgentError::VaultUnavailable`].
    pub async fn ready(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        if st.refused {
            return Err(AgentError::UnlockFailed);
        }
        if !self.client.is_unlocked() {
            st.synced = None;
            if let Err(e) = self.unlock().await {
                st.refused = e == AgentError::UnlockFailed;
                return Err(e);
            }
        }
        if st.synced.is_none_or(|t| t.elapsed() > FRESH) {
            if let Err(e) = self.client.sync().await {
                // An expired session: the next call unlocks again.
                if matches!(e, Error::AuthFailed | Error::Locked) {
                    self.client.lock();
                    return Err(AgentError::VaultUnavailable);
                }
                return Err(map(e));
            }
            st.synced = Some(Instant::now());
        }
        Ok(())
    }

    /// Metadata of the items with these ids. Other items are not decrypted, not even their names.
    ///
    /// # Errors
    /// See [`Vault::ready`].
    pub async fn items(&self, ids: impl Iterator<Item = &str>) -> Result<Vec<ItemInfo>> {
        self.ready().await?;
        Ok(ids
            .filter_map(|id| self.client.find_by_id(id).ok())
            .filter_map(|r| self.client.item_info(&r).ok())
            .collect())
    }

    /// Metadata of all items the account can see, except those in the trash.
    ///
    /// # Errors
    /// See [`Vault::ready`].
    pub async fn all_items(&self) -> Result<Vec<ItemInfo>> {
        self.ready().await?;
        self.client.list_items().map_err(map)
    }

    /// Makes the copy of the vault look this much older.
    #[cfg(test)]
    pub async fn age(&self, by: Duration) {
        let mut st = self.state.lock().await;
        st.synced = st.synced.and_then(|t| t.checked_sub(by));
    }

    /// One item by id; `None` when it does not exist.
    ///
    /// # Errors
    /// See [`Vault::ready`].
    pub async fn item(&self, id: &str) -> Result<Option<ItemRef>> {
        self.ready().await?;
        match self.client.find_by_id(id) {
            Ok(r) => Ok(Some(r)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(map(e)),
        }
    }

    /// Decrypts a field and registers it with the guard before returning it. `totp` gives the current code.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn secret(&self, item: &ItemRef, field: &str, guard: &Guard) -> Result<Secret> {
        let v = self.client.resolve(item, field).map_err(map)?;
        guard.protect(v.expose(), &format!("{}:{field}", item.id));
        Ok(v)
    }

    /// The current period of the item's one-time code and how long it still lasts.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn code_step(&self, item: &ItemRef) -> Result<(u64, Duration)> {
        self.client.code_step(item).map_err(map)
    }

    /// Decrypts the passkeys and registers the private keys with the guard before returning them.
    ///
    /// # Errors
    /// [`AgentError::NoPasskey`], [`AgentError::BadVaultData`].
    pub fn passkeys(&self, item: &ItemRef, guard: &Guard) -> Result<Vec<Passkey>> {
        let keys = self.client.passkeys(item).map_err(|e| match e {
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

    /// The user name of an item, if it has one that can be read.
    #[must_use]
    pub fn username_of(&self, id: &str) -> Option<String> {
        let item = self.client.find_by_id(id).ok()?;
        let name = self.username(&item).ok()?;
        Some(String::from_utf8_lossy(name.expose()).into_owned())
    }

    /// The user name: filled into the form, but not treated as a secret.
    ///
    /// # Errors
    /// [`AgentError::MissingField`], [`AgentError::BadVaultData`].
    pub fn username(&self, item: &ItemRef) -> Result<Secret> {
        self.client.resolve(item, "username").map_err(map)
    }
}

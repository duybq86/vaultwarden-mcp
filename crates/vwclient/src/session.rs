// Changed for Vaultwarden MCP in 2026 (see NOTICE): URI match rules, passkeys and SSH keys in the sync answer, items of version 2.

//! In-memory session: keys, tokens and the encrypted vault cache.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::SystemTime;

use serde::Deserialize;

use crate::kdf::KdfParams;
use crate::secret::KeyCell;

/// Numbers of the last `sync`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncStats {
    /// Ciphers kept (deleted ones excluded).
    pub items: usize,
    /// Organization keys decrypted.
    pub organizations: usize,
    /// Ciphers whose key could not be obtained (unknown organization key).
    pub skipped: usize,
}

#[derive(Deserialize)]
pub(crate) struct ApiUri {
    pub uri: Option<String>,
    /// Match detection: null, a number, or (some servers) a number in a string.
    #[serde(default, rename = "match")]
    pub match_type: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub(crate) struct ApiField {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(default, rename = "type")]
    pub kind: i64,
}

#[derive(Deserialize, Default)]
pub(crate) struct ApiLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Option<Vec<ApiUri>>,
    #[serde(default, rename = "fido2Credentials")]
    pub fido2: Option<Vec<ApiFido2>>,
}

/// A stored passkey; every field is encrypted.
#[derive(Deserialize)]
pub(crate) struct ApiFido2 {
    #[serde(rename = "credentialId")]
    pub credential_id: Option<String>,
    #[serde(rename = "keyAlgorithm")]
    pub key_algorithm: Option<String>,
    #[serde(rename = "keyCurve")]
    pub key_curve: Option<String>,
    #[serde(rename = "keyValue")]
    pub key_value: Option<String>,
    #[serde(rename = "rpId")]
    pub rp_id: Option<String>,
    #[serde(rename = "userHandle")]
    pub user_handle: Option<String>,
    pub counter: Option<String>,
    pub discoverable: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ApiSshKey {
    #[serde(default, rename = "privateKey")]
    pub private_key: Option<String>,
}

/// A cipher as the server sent it: names and values are still encrypted.
#[derive(Deserialize)]
pub(crate) struct ApiCipher {
    pub id: String,
    #[serde(rename = "organizationId")]
    pub organization_id: Option<String>,
    #[serde(default, rename = "folderId")]
    pub folder_id: Option<String>,
    #[serde(default, rename = "type")]
    pub kind: i64,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub key: Option<String>,
    /// The content of an item of version 2 (see [`crate::blob`]); then the fields below and the name are empty.
    #[serde(default, deserialize_with = "crate::blob::sealed")]
    pub data: Option<String>,
    #[serde(rename = "deletedDate")]
    pub deleted_date: Option<String>,
    pub fields: Option<Vec<ApiField>>,
    pub login: Option<ApiLogin>,
    #[serde(default, rename = "sshKey")]
    pub ssh_key: Option<ApiSshKey>,
}

pub(crate) struct VaultData {
    pub user_key: Option<Arc<KeyCell>>,
    pub enc_priv_key: String,
    pub org_keys: HashMap<String, Arc<KeyCell>>,
    /// Organization names (plain text in the sync answer), by organization id.
    pub org_names: HashMap<String, String>,
    /// Folder names (encrypted with the user key), by folder id.
    pub folders: HashMap<String, String>,
    pub ciphers: Vec<ApiCipher>,
    pub by_id: HashMap<String, usize>,
    pub synced: bool,
    pub stats: SyncStats,
    pub dead: bool,
}

pub(crate) struct Tokens {
    pub access: Option<Arc<KeyCell>>,
    pub refresh: Option<Arc<KeyCell>>,
    pub expires: SystemTime,
    pub client_id: String,
    pub client_secret: Option<Arc<KeyCell>>,
    /// Tokens changed since the last export of the session.
    pub dirty: bool,
    pub dead: bool,
}

pub(crate) struct Session {
    data: RwLock<VaultData>,
    tokens: Mutex<Tokens>,
    /// Serializes token refreshes: one request at a time, others reuse its result.
    pub refresh_gate: tokio::sync::Mutex<()>,
    pub email: String,
    pub kdf: KdfParams,
    pub device_id: String,
}

impl Session {
    pub(crate) fn new(
        email: String,
        kdf: KdfParams,
        device_id: String,
        user_key: Vec<u8>,
        enc_priv_key: String,
        tokens: Tokens,
    ) -> Self {
        Session {
            data: RwLock::new(VaultData {
                user_key: Some(Arc::new(KeyCell::new(user_key))),
                enc_priv_key,
                org_keys: HashMap::new(),
                org_names: HashMap::new(),
                folders: HashMap::new(),
                ciphers: Vec::new(),
                by_id: HashMap::new(),
                synced: false,
                stats: SyncStats::default(),
                dead: false,
            }),
            tokens: Mutex::new(tokens),
            refresh_gate: tokio::sync::Mutex::new(()),
            email,
            kdf,
            device_id,
        }
    }

    pub(crate) fn data(&self) -> RwLockReadGuard<'_, VaultData> {
        self.data.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn data_mut(&self) -> RwLockWriteGuard<'_, VaultData> {
        self.data.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn tokens(&self) -> MutexGuard<'_, Tokens> {
        self.tokens.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wipes every key and token and marks the session dead. Idempotent.
    pub(crate) fn wipe(&self) {
        {
            let mut t = self.tokens();
            t.dead = true;
            for k in [t.access.take(), t.refresh.take(), t.client_secret.take()]
                .into_iter()
                .flatten()
            {
                k.wipe();
            }
        }
        let mut d = self.data_mut();
        d.dead = true;
        if let Some(k) = d.user_key.take() {
            k.wipe();
        }
        for (_, k) in d.org_keys.drain() {
            k.wipe();
        }
        d.ciphers.clear();
        d.by_id.clear();
        d.org_names.clear();
        d.folders.clear();
        d.synced = false;
        d.enc_priv_key.clear();
    }
}

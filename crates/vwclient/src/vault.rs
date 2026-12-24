// Changed for Vaultwarden MCP in 2026 (see NOTICE): URI match rules, passkeys and SSH keys, the period of a code, items of version 2.

//! Sync, exact-name lookup and lazy decryption of item fields.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::account::is_v2;
use crate::blob::{self, Opened};
use crate::client::Client;
use crate::encstring;
use crate::error::{Error, Result};
use crate::secret::{KeyCell, Secret};
use crate::session::{ApiCipher, Session, SyncStats, VaultData};
use crate::totp::totp;

/// Bitwarden cipher type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemType {
    /// Login (1).
    Login,
    /// Secure note (2).
    Note,
    /// Card (3).
    Card,
    /// Identity (4).
    Identity,
    /// SSH key (5).
    SshKey,
    /// Any other id.
    Other(i64),
}

impl ItemType {
    fn from_id(n: i64) -> Self {
        match n {
            1 => ItemType::Login,
            2 => ItemType::Note,
            3 => ItemType::Card,
            4 => ItemType::Identity,
            5 => ItemType::SshKey,
            n => ItemType::Other(n),
        }
    }
}

/// How a login URI is meant to match a page (Bitwarden "match detection").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriMatch {
    /// Not set on the item: the account default applies in Bitwarden clients.
    Default,
    /// Base domain (0).
    Domain,
    /// Host and port (1).
    Host,
    /// Prefix of the address (2).
    StartsWith,
    /// The exact address (3).
    Exact,
    /// Regular expression (4).
    Regex,
    /// Never fill (5).
    Never,
    /// A value this version does not know.
    Unknown,
}

impl UriMatch {
    fn from_api(v: Option<&serde_json::Value>) -> Self {
        let n = match v {
            None | Some(serde_json::Value::Null) => return UriMatch::Default,
            Some(serde_json::Value::Number(n)) => n.as_i64(),
            Some(serde_json::Value::String(s)) => s.parse().ok(),
            Some(_) => None,
        };
        match n {
            Some(0) => UriMatch::Domain,
            Some(1) => UriMatch::Host,
            Some(2) => UriMatch::StartsWith,
            Some(3) => UriMatch::Exact,
            Some(4) => UriMatch::Regex,
            Some(5) => UriMatch::Never,
            _ => UriMatch::Unknown,
        }
    }
}

/// A decrypted login URI with its match rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemUri {
    /// The address as stored.
    pub uri: String,
    /// The match rule.
    pub match_type: UriMatch,
}

/// A passkey stored in a login item. Only the private key is secret; `Debug` never prints it.
#[derive(Debug, Clone)]
pub struct Passkey {
    /// Relying party id.
    pub rp_id: String,
    /// Credential id as stored: a UUID, or `b64.` followed by base64url.
    pub credential_id: String,
    /// `ECDSA` for the keys known to work.
    pub key_algorithm: String,
    /// `P-256` for the keys known to work.
    pub key_curve: String,
    /// PKCS#8 private key in base64url text.
    pub key_value: Secret,
    /// User handle in base64url text; may be empty.
    pub user_handle: String,
    /// Signature counter; 0 when the credential does not count.
    pub counter: u32,
    /// Whether the credential is discoverable (resident).
    pub discoverable: bool,
}

/// Identifies an item and carries the metadata needed to bind a secret to a host. Holds no secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRef {
    /// Item id (UUID).
    pub id: String,
    /// The decrypted name of the item (metadata, not a secret).
    pub name: String,
    /// Cipher type.
    pub kind: ItemType,
    /// Organization id; `None` for personal items.
    pub org_id: Option<String>,
    /// Login URIs, decrypted.
    pub uris: Vec<String>,
    /// The same URIs with their match rules.
    pub uri_rules: Vec<ItemUri>,
}

impl ItemRef {
    /// The host (with the port, if the URI has one), lower-cased, of each URI that has an authority.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        self.uris.iter().filter_map(|u| uri_host(u)).collect()
    }
}

/// Host of `scheme://[user@]host[:port]/...`, like Go's `url.Parse(...).Host`; `None` without an authority.
fn uri_host(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.split_once(':')?;
    let mut sc = scheme.chars();
    if !sc.next()?.is_ascii_alphabetic()
        || !sc.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let rest = rest.strip_prefix("//")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(host.to_lowercase())
}

/// What the lookup of items needs to know about one item: names and addresses, never a value. Built by
/// [`Client::list_items`] and [`Client::item_info`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemInfo {
    /// Item id (UUID).
    pub id: String,
    /// The decrypted name.
    pub name: String,
    /// Cipher type.
    pub kind: ItemType,
    /// Organization id; `None` for personal items.
    pub org_id: Option<String>,
    /// Organization name, when the server sent it.
    pub org_name: Option<String>,
    /// Folder name, for an item that is in a folder.
    pub folder: Option<String>,
    /// Login URIs, decrypted.
    pub uris: Vec<String>,
    /// The same URIs with their match rules.
    pub uri_rules: Vec<ItemUri>,
    /// How many passkeys the item holds.
    pub passkeys: usize,
    /// The names an agent can put after the item in a placeholder: the built-in fields that hold a value
    /// (`username`, `password`, `totp`, `notes`, `uri`) and the custom fields. A custom field named like a
    /// built-in one is listed as `field:<name>`, the way a placeholder spells it. Linked fields have no value
    /// and are left out.
    pub fields: Vec<String>,
}

#[derive(Deserialize)]
struct SyncResponse {
    profile: SyncProfile,
    #[serde(default)]
    ciphers: Option<Vec<ApiCipher>>,
    #[serde(default)]
    folders: Option<Vec<SyncFolder>>,
}

#[derive(Deserialize)]
struct SyncFolder {
    id: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct SyncProfile {
    #[serde(default)]
    organizations: Option<Vec<SyncOrg>>,
}

#[derive(Deserialize)]
struct SyncOrg {
    id: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

const CUSTOM_PREFIX: &str = "field:";

impl Client {
    /// Downloads the vault (ciphertext only) and decrypts organization keys. Item names and values stay
    /// encrypted in memory until they are asked for. A failed sync keeps the previous data.
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::AuthFailed`] (refresh refused), [`Error::Server`], [`Error::Decrypt`].
    pub async fn sync(&self) -> Result<()> {
        let s = self.session()?;
        let resp: SyncResponse = self
            .api_get(&s, "sync", "/sync?excludeDomains=true")
            .await?;

        let (user_key, enc_priv) = {
            let d = s.data();
            (d.user_key.clone(), d.enc_priv_key.clone())
        };
        let mut org_keys: HashMap<String, Arc<KeyCell>> = HashMap::new();
        let orgs = resp.profile.organizations.unwrap_or_default();
        if !orgs.is_empty()
            && !enc_priv.is_empty()
            && let Some(uk) = user_key.as_ref()
        {
            let mut rsa = None;
            for o in &orgs {
                let Some(k) = o.key.as_deref().filter(|k| !k.is_empty()) else {
                    continue;
                };
                if rsa.is_none() {
                    let ukb = uk.bytes().ok_or(Error::Locked)?;
                    let der = encstring::decrypt_private(&ukb, &enc_priv)?;
                    rsa = Some(encstring::parse_rsa_key(&der)?);
                }
                if let Some(key) = rsa.as_ref() {
                    let plain = encstring::decrypt_rsa(key, k)?;
                    if is_v2(&plain) {
                        encstring::check_key(&plain)?;
                    }
                    org_keys.insert(o.id.clone(), Arc::new(KeyCell::new(plain.to_vec())));
                }
            }
        }
        let wipe_all = |m: &HashMap<String, Arc<KeyCell>>| m.values().for_each(|k| k.wipe());

        let org_names: HashMap<String, String> = orgs
            .iter()
            .filter_map(|o| {
                o.name
                    .clone()
                    .filter(|n| !n.is_empty())
                    .map(|n| (o.id.clone(), n))
            })
            .collect();
        let folders: HashMap<String, String> = resp
            .folders
            .unwrap_or_default()
            .into_iter()
            .filter_map(|f| f.name.filter(|n| !n.is_empty()).map(|n| (f.id, n)))
            .collect();
        let mut stats = SyncStats {
            organizations: org_keys.len(),
            ..SyncStats::default()
        };
        let mut list = Vec::new();
        let mut by_id = HashMap::new();
        for ci in resp.ciphers.unwrap_or_default() {
            if ci.deleted_date.as_deref().is_some_and(|d| !d.is_empty()) {
                continue;
            }
            if let Some(org) = ci.organization_id.as_deref().filter(|o| !o.is_empty())
                && !org_keys.contains_key(org)
            {
                stats.skipped += 1;
                continue;
            }
            by_id.insert(ci.id.to_ascii_lowercase(), list.len());
            list.push(ci);
        }
        stats.items = list.len();

        let mut d = s.data_mut();
        if d.dead || !self.is_current(&s) || d.user_key.is_none() {
            drop(d);
            wipe_all(&org_keys);
            return Err(Error::Locked); // locked or re-unlocked while the request was running
        }
        for (_, k) in d.org_keys.drain() {
            k.wipe();
        }
        d.org_keys = org_keys;
        d.org_names = org_names;
        d.folders = folders;
        d.ciphers = list;
        d.by_id = by_id;
        d.synced = true;
        d.stats = stats;
        Ok(())
    }

    /// Numbers of the last [`Client::sync`]; zeros when locked.
    #[must_use]
    pub fn stats(&self) -> SyncStats {
        self.session().map(|s| s.data().stats).unwrap_or_default()
    }

    /// Items whose decrypted name equals `name` byte for byte (deleted items excluded). Names are decrypted one
    /// at a time and not retained.
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::NotSynced`], [`Error::NotFound`] when nothing matches.
    pub fn find_exact(&self, name: &str) -> Result<Vec<ItemRef>> {
        let s = self.session()?;
        let d = s.data();
        if d.dead {
            return Err(Error::Locked);
        }
        if !d.synced {
            return Err(Error::NotSynced);
        }
        let mut out = Vec::new();
        for ci in &d.ciphers {
            let Ok(container) = container_key(&d, ci) else {
                continue;
            };
            let Ok(it) = Body::open(&container, ci) else {
                continue;
            };
            let Ok(Some(n)) = it.read(it.cipher().name.as_deref()) else {
                continue;
            };
            if n.as_slice() != name.as_bytes() {
                continue;
            }
            out.push(item_ref(&it, name.to_string()));
        }
        if out.is_empty() {
            Err(Error::NotFound)
        } else {
            Ok(out)
        }
    }

    /// The item with this id (case does not matter; deleted items are not found).
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::NotSynced`], [`Error::NotFound`].
    pub fn find_by_id(&self, id: &str) -> Result<ItemRef> {
        let s = self.session()?;
        let d = s.data();
        if d.dead {
            return Err(Error::Locked);
        }
        if !d.synced {
            return Err(Error::NotSynced);
        }
        let ci = by_id(&d, id).ok_or(Error::NotFound)?;
        let container = container_key(&d, ci)?;
        let it = Body::open(&container, ci)?;
        let name = it.read(it.cipher().name.as_deref())?.unwrap_or_default();
        Ok(item_ref(&it, String::from_utf8_lossy(&name).into_owned()))
    }

    /// The metadata of every item the key opens (names, folders, addresses, field names; no value), for the
    /// lookup of an item by an inexact name and for `find_items`. Items whose key cannot be opened are left out.
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::NotSynced`].
    pub fn list_items(&self) -> Result<Vec<ItemInfo>> {
        let s = self.session()?;
        let d = s.data();
        if d.dead {
            return Err(Error::Locked);
        }
        if !d.synced {
            return Err(Error::NotSynced);
        }
        Ok(d.ciphers.iter().filter_map(|ci| info_of(&d, ci)).collect())
    }

    /// The metadata of one item (see [`Client::list_items`]).
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::NotSynced`], [`Error::NotFound`].
    pub fn item_info(&self, item: &ItemRef) -> Result<ItemInfo> {
        let s = self.session()?;
        let d = s.data();
        if d.dead {
            return Err(Error::Locked);
        }
        if !d.synced {
            return Err(Error::NotSynced);
        }
        by_id(&d, &item.id)
            .and_then(|ci| info_of(&d, ci))
            .ok_or(Error::NotFound)
    }

    /// [`Client::find_exact`] that insists on a single match.
    ///
    /// # Errors
    /// [`Error::Ambiguous`] for more than one match, plus the errors of `find_exact`.
    pub fn find_one(&self, name: &str) -> Result<ItemRef> {
        let mut refs = self.find_exact(name)?;
        if refs.len() > 1 {
            return Err(Error::Ambiguous);
        }
        refs.pop().ok_or(Error::NotFound)
    }

    /// Finds the single item with this exact name and returns the field.
    ///
    /// # Errors
    /// See [`Client::find_one`] and [`Client::resolve`].
    pub fn resolve_name(&self, name: &str, field: &str) -> Result<(Secret, ItemRef)> {
        let r = self.find_one(name)?;
        let v = self.resolve(&r, field)?;
        Ok((v, r))
    }

    /// Decrypts one field of the item. Fields: `password`, `username` (alias `login`), `notes`, `uri` (first
    /// non-empty), `totp` (the current code, computed now), or the exact name of a custom field. The prefix
    /// `field:` forces a custom field, for fields named like a built-in one. Linked fields have no value.
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::NotSynced`], [`Error::NotFound`] (no item, no such field, or an empty value),
    /// [`Error::Ambiguous`] (two custom fields with the name), [`Error::Decrypt`].
    pub fn resolve(&self, item: &ItemRef, field: &str) -> Result<Secret> {
        let s = self.session()?;
        resolve_in(&s, item, field)
    }

    /// Decrypts the seed of the item's one-time codes, for [`totp`] and [`crate::totp_step`].
    ///
    /// # Errors
    /// See [`Client::resolve`].
    pub fn totp_seed(&self, item: &ItemRef) -> Result<Secret> {
        let s = self.session()?;
        let d = s.data();
        if d.dead {
            return Err(Error::Locked);
        }
        if !d.synced {
            return Err(Error::NotSynced);
        }
        let ci = by_id(&d, &item.id).ok_or(Error::NotFound)?;
        let container = container_key(&d, ci)?;
        let it = Body::open(&container, ci)?;
        let seed = login_field(&it, |l| l.totp.as_deref())?;
        if seed.is_empty() {
            return Err(Error::NotFound);
        }
        Ok(Secret::from(seed))
    }

    /// Decrypts the private key of an SSH key item, as the client stored it: OpenSSH format.
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::NotSynced`], [`Error::NotFound`] (no item or no key), [`Error::Decrypt`].
    pub fn ssh_private_key(&self, item: &ItemRef) -> Result<Secret> {
        let s = self.session()?;
        let d = s.data();
        if d.dead {
            return Err(Error::Locked);
        }
        if !d.synced {
            return Err(Error::NotSynced);
        }
        let ci = by_id(&d, &item.id).ok_or(Error::NotFound)?;
        let container = container_key(&d, ci)?;
        let it = Body::open(&container, ci)?;
        let key = it.cipher().ssh_key.as_ref();
        let v = it
            .read(key.and_then(|k| k.private_key.as_deref()))?
            .unwrap_or_default();
        if v.is_empty() {
            return Err(Error::NotFound);
        }
        Ok(Secret::from(v))
    }

    /// Decrypts the passkeys of a login item.
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::NotSynced`], [`Error::NotFound`] (no item or no passkey), [`Error::Decrypt`].
    pub fn passkeys(&self, item: &ItemRef) -> Result<Vec<Passkey>> {
        let s = self.session()?;
        let d = s.data();
        if d.dead {
            return Err(Error::Locked);
        }
        if !d.synced {
            return Err(Error::NotSynced);
        }
        let ci = by_id(&d, &item.id).ok_or(Error::NotFound)?;
        let container = container_key(&d, ci)?;
        let it = Body::open(&container, ci)?;
        let text = |v: &Option<String>| -> Result<String> {
            let b = it.read(v.as_deref())?.unwrap_or_default();
            String::from_utf8(b.to_vec()).map_err(|_| Error::Decrypt("passkey field"))
        };
        let mut out = Vec::new();
        for f in it
            .cipher()
            .login
            .iter()
            .filter_map(|l| l.fido2.as_ref())
            .flatten()
        {
            out.push(Passkey {
                rp_id: text(&f.rp_id)?,
                credential_id: text(&f.credential_id)?,
                key_algorithm: text(&f.key_algorithm)?,
                key_curve: text(&f.key_curve)?,
                key_value: Secret::from(it.read(f.key_value.as_deref())?.unwrap_or_default()),
                user_handle: text(&f.user_handle)?,
                // missing or unreadable: nobody knows whether this key counts its uses
                counter: text(&f.counter)?
                    .parse()
                    .map_err(|_| Error::Decrypt("passkey counter"))?,
                discoverable: text(&f.discoverable)?.eq_ignore_ascii_case("true"),
            });
        }
        if out.is_empty() {
            return Err(Error::NotFound);
        }
        Ok(out)
    }
}

fn resolve_in(s: &Session, item: &ItemRef, field: &str) -> Result<Secret> {
    let d = s.data();
    if d.dead {
        return Err(Error::Locked);
    }
    if !d.synced {
        return Err(Error::NotSynced);
    }
    let ci = by_id(&d, &item.id).ok_or(Error::NotFound)?;
    let container = container_key(&d, ci)?;
    let it = &Body::open(&container, ci)?;
    let f = field.trim();
    let fl = f.to_lowercase();
    let value: Zeroizing<Vec<u8>> = if fl.starts_with(CUSTOM_PREFIX) {
        custom_field(it, &f[CUSTOM_PREFIX.len()..])?
    } else {
        match fl.as_str() {
            "password" => login_field(it, |l| l.password.as_deref())?,
            "username" | "login" => login_field(it, |l| l.username.as_deref())?,
            "notes" => it.read(it.cipher().notes.as_deref())?.unwrap_or_default(),
            "uri" => first_uri(it)?,
            "totp" => {
                let seed = login_field(it, |l| l.totp.as_deref())?;
                if seed.is_empty() {
                    return Err(Error::NotFound);
                }
                Zeroizing::new(totp(&seed, SystemTime::now())?.expose().to_vec())
            }
            _ => custom_field(it, f)?,
        }
    };
    if value.is_empty() {
        return Err(Error::NotFound);
    }
    Ok(Secret::from(value))
}

/// The cipher with this id; the id of the server is lower case, the one a person typed may not be.
fn by_id<'a>(d: &'a VaultData, id: &str) -> Option<&'a ApiCipher> {
    d.by_id
        .get(&id.to_ascii_lowercase())
        .and_then(|i| d.ciphers.get(*i))
}

fn item_ref(it: &Body<'_>, name: String) -> ItemRef {
    let ci = it.cipher();
    let mut uris = Vec::new();
    let mut uri_rules = Vec::new();
    if let Some(l) = &ci.login {
        for u in l.uris.iter().flatten() {
            if let Ok(Some(v)) = it.read(u.uri.as_deref())
                && !v.is_empty()
                && let Ok(t) = String::from_utf8(v.to_vec())
            {
                uri_rules.push(ItemUri {
                    uri: t.clone(),
                    match_type: UriMatch::from_api(u.match_type.as_ref()),
                });
                uris.push(t);
            }
        }
    }
    ItemRef {
        // in one spelling, whatever the server uses: ids are compared
        id: ci.id.to_ascii_lowercase(),
        name,
        kind: ItemType::from_id(ci.kind),
        org_id: ci.organization_id.clone().filter(|o| !o.is_empty()),
        uris,
        uri_rules,
    }
}

/// The built-in field names, in the order the lookup lists them.
const BUILTIN_FIELDS: [&str; 5] = ["username", "password", "totp", "notes", "uri"];

fn info_of(d: &VaultData, ci: &ApiCipher) -> Option<ItemInfo> {
    let container = container_key(d, ci).ok()?;
    let it = Body::open(&container, ci).ok()?;
    let ci = it.cipher();
    let name = it.read(ci.name.as_deref()).ok()??;
    let name = String::from_utf8_lossy(&name).into_owned();
    let r = item_ref(&it, name.clone());
    let has = |v: Option<&str>| v.is_some_and(|v| !v.is_empty());
    let login = ci.login.as_ref();
    let mut fields: Vec<String> = Vec::new();
    for b in BUILTIN_FIELDS {
        let present = match b {
            "username" => login.is_some_and(|l| has(l.username.as_deref())),
            "password" => login.is_some_and(|l| has(l.password.as_deref())),
            "totp" => login.is_some_and(|l| has(l.totp.as_deref())),
            "notes" => has(ci.notes.as_deref()),
            _ => !r.uris.is_empty(),
        };
        if present {
            fields.push(b.to_string());
        }
    }
    for f in ci.fields.as_deref().unwrap_or_default() {
        if f.kind == 3 {
            continue;
        }
        let Ok(Some(n)) = it.read(f.name.as_deref()) else {
            continue;
        };
        let n = String::from_utf8_lossy(&n).trim().to_string();
        if n.is_empty() {
            continue;
        }
        let lc = n.to_lowercase();
        // a custom field named like a built-in one (or like the prefix itself) is written with `field:`
        let shown = if BUILTIN_FIELDS.contains(&lc.as_str())
            || lc == "login"
            || lc.starts_with(CUSTOM_PREFIX)
        {
            format!("{CUSTOM_PREFIX}{n}")
        } else {
            n
        };
        if !fields.contains(&shown) {
            fields.push(shown);
        }
    }
    let folder = ci
        .folder_id
        .as_deref()
        .filter(|f| !f.is_empty())
        .and_then(|f| d.folders.get(f))
        .and_then(|enc| {
            let uk = d.user_key.as_ref()?.bytes()?;
            let v = encstring::decrypt(&uk, enc).ok()?;
            Some(String::from_utf8_lossy(&v).into_owned())
        })
        .filter(|f| !f.is_empty());
    let org_id = r.org_id.clone();
    let org_name = org_id.as_ref().and_then(|o| d.org_names.get(o)).cloned();
    Some(ItemInfo {
        id: r.id,
        name,
        kind: r.kind,
        org_id,
        org_name,
        folder,
        uris: r.uris,
        uri_rules: r.uri_rules,
        passkeys: login.and_then(|l| l.fido2.as_ref()).map_or(0, Vec::len),
        fields,
    })
}

/// The key that protects the item: the organization key or the user key.
fn container_key(d: &VaultData, ci: &ApiCipher) -> Result<Arc<KeyCell>> {
    if let Some(org) = ci.organization_id.as_deref().filter(|o| !o.is_empty()) {
        return d.org_keys.get(org).cloned().ok_or(Error::NotFound);
    }
    d.user_key.clone().ok_or(Error::Locked)
}

/// The key for the item fields: the per-item key when the cipher has one, else the container key.
enum ItemKey<'a> {
    Container(crate::secret::KeyRef<'a>),
    Own(Zeroizing<Vec<u8>>),
}

impl<'a> ItemKey<'a> {
    fn open(container: &'a Arc<KeyCell>, ci: &ApiCipher) -> Result<Self> {
        let ck = container.bytes().ok_or(Error::Locked)?;
        match ci.key.as_deref().filter(|k| !k.is_empty()) {
            None => Ok(ItemKey::Container(ck)),
            Some(k) => Ok(ItemKey::Own(encstring::decrypt_key(&ck, k)?)),
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            ItemKey::Container(k) => k,
            ItemKey::Own(v) => v,
        }
    }
}

/// An item that can be read.
enum Body<'a> {
    /// Every field is encrypted for itself with this key.
    Fields(&'a ApiCipher, ItemKey<'a>),
    /// The content was one encrypted value (version 2) and is open.
    Open(Box<Opened>),
}

impl<'a> Body<'a> {
    fn open(container: &'a Arc<KeyCell>, ci: &'a ApiCipher) -> Result<Self> {
        let key = ItemKey::open(container, ci)?;
        Ok(match &ci.data {
            Some(data) => Body::Open(Box::new(blob::open(key.bytes(), ci, data)?)),
            None => Body::Fields(ci, key),
        })
    }

    fn cipher(&self) -> &ApiCipher {
        match self {
            Body::Fields(ci, _) => ci,
            Body::Open(o) => o.cipher(),
        }
    }

    /// The value of a field of [`Body::cipher`].
    fn read(&self, field: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match (self, field) {
            (_, None | Some("")) => Ok(None),
            (Body::Fields(_, key), Some(s)) => encstring::decrypt(key.bytes(), s).map(Some),
            (Body::Open(_), Some(s)) => Ok(Some(Zeroizing::new(s.as_bytes().to_vec()))),
        }
    }
}

fn login_field(
    it: &Body<'_>,
    get: impl Fn(&crate::session::ApiLogin) -> Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    let l = it.cipher().login.as_ref().ok_or(Error::NotFound)?;
    Ok(it.read(get(l))?.unwrap_or_default())
}

fn first_uri(it: &Body<'_>) -> Result<Zeroizing<Vec<u8>>> {
    let l = it.cipher().login.as_ref().ok_or(Error::NotFound)?;
    for u in l.uris.iter().flatten() {
        if let Some(v) = it.read(u.uri.as_deref())?
            && !v.is_empty()
        {
            return Ok(v);
        }
    }
    Err(Error::NotFound)
}

/// Matches by exact decrypted name; two fields with the same name are ambiguous. Linked fields (type 3) carry
/// no value.
fn custom_field(it: &Body<'_>, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    if name.is_empty() {
        return Err(Error::NotFound);
    }
    let mut idx: Option<usize> = None;
    let fields = it.cipher().fields.as_deref().unwrap_or_default();
    for (i, f) in fields.iter().enumerate() {
        let eq =
            matches!(it.read(f.name.as_deref()), Ok(Some(n)) if n.as_slice() == name.as_bytes());
        if !eq {
            continue;
        }
        if idx.is_some() {
            return Err(Error::Ambiguous);
        }
        idx = Some(i);
    }
    let f = idx
        .and_then(|i| fields.get(i))
        .filter(|f| f.kind != 3)
        .ok_or(Error::NotFound)?;
    Ok(it.read(f.value.as_deref())?.unwrap_or_default())
}

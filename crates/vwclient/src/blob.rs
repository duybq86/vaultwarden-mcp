//! Items of version 2: the whole content of an item is one encrypted value in `data`, instead of one value for each field.
//!
//! `data` is JSON: the number of the format, a key made for this content only (encrypted with the key of the item) and the content
//! itself, CBOR in a `COSE_Encrypt0`.

use serde::{Deserialize, Deserializer};
use zeroize::Zeroize;

use crate::cbor::{Map, Value};
use crate::cose::{self, Content, Key};
use crate::encstring;
use crate::error::{Error, Result};
use crate::session::{ApiCipher, ApiFido2, ApiField, ApiLogin, ApiSshKey, ApiUri};

const BAD: Error = Error::Decrypt("item content");

/// The content of an item, not encrypted. It is zeroed when it is dropped.
pub(crate) struct Opened(ApiCipher);

impl Opened {
    pub(crate) fn cipher(&self) -> &ApiCipher {
        &self.0
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let c = &mut self.0;
        c.name.zeroize();
        c.notes.zeroize();
        for f in c.fields.iter_mut().flatten() {
            f.name.zeroize();
            f.value.zeroize();
        }
        if let Some(k) = &mut c.ssh_key {
            k.private_key.zeroize();
        }
        let Some(l) = &mut c.login else { return };
        l.username.zeroize();
        l.password.zeroize();
        l.totp.zeroize();
        for u in l.uris.iter_mut().flatten() {
            u.uri.zeroize();
        }
        for p in l.fido2.iter_mut().flatten() {
            p.key_value.zeroize();
            p.user_handle.zeroize();
        }
    }
}

/// Reads `data` of an item, and keeps it only when it is a content of this kind. Servers also use this name for the encrypted fields of
/// version 1, which come in fields of their own as well.
pub(crate) fn sealed<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.as_ref()
        .and_then(|v| v.as_str())
        .filter(|s| parse(s).is_some())
        .map(str::to_owned))
}

fn parse(data: &str) -> Option<serde_json::Value> {
    serde_json::from_str(data)
        .ok()
        .filter(|v: &serde_json::Value| v.get("format_version").is_some())
}

/// Opens the content of `ci` with the key of the item.
pub(crate) fn open(key: &[u8], ci: &ApiCipher, data: &str) -> Result<Opened> {
    let d = parse(data).ok_or(BAD)?;
    if d["format_version"] != 1 {
        return Err(Error::Unsupported("item format"));
    }
    let part = |name: &str| d[name].as_str().ok_or(BAD);
    let cek = encstring::decrypt_key(key, part("wrapped_cek")?)?;
    if cek.len() <= 64 {
        return Err(Error::Decrypt("key size"));
    }
    let msg = encstring::b64(part("envelope")?)?;
    let (_, content) = cose::decrypt(&Key::parse(&cek)?, &msg, &[Content::Item])?;
    let m = Value::parse_map(&content)?;
    if m.get("version").and_then(Value::text) != Some("1") {
        return Err(Error::Unsupported("item format"));
    }
    read(ci, m.get("content").and_then(Value::map).ok_or(BAD)?)
}

/// An optional text: missing and null are the same.
fn text(m: &Map<'_>, name: &str) -> Result<Option<String>> {
    match m.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(t)) => Ok(Some((*t).to_owned())),
        Some(_) => Err(BAD),
    }
}

fn maps<'a, 'b>(m: &'b Map<'a>, name: &str) -> Result<Vec<&'b Map<'a>>> {
    match m.get(name) {
        None => Ok(Vec::new()),
        Some(v) => v
            .list()
            .ok_or(BAD)?
            .iter()
            .map(|v| v.map().ok_or(BAD))
            .collect(),
    }
}

/// Puts the content into the form that the items of version 1 come in, so that everything after this is the same for both.
fn read(ci: &ApiCipher, m: &Map<'_>) -> Result<Opened> {
    let data = m.get("typeData").and_then(Value::map).ok_or(BAD)?;
    // The server says the type of the item too, and could say something else.
    let kind = match data.get("type").and_then(Value::text) {
        Some("login") => 1,
        Some("secureNote") => 2,
        Some("card") => 3,
        Some("identity") => 4,
        Some("sshKey") => 5,
        Some("bankAccount") => 6,
        Some("driversLicense") => 7,
        Some("passport") => 8,
        _ => return Err(Error::Unsupported("item type")),
    };
    if kind != ci.kind {
        return Err(BAD);
    }
    // from here on `Opened` holds what was read: an early return wipes it
    let mut out = Opened(ApiCipher {
        id: ci.id.clone(),
        organization_id: ci.organization_id.clone(),
        folder_id: ci.folder_id.clone(),
        kind,
        name: text(m, "name")?,
        notes: None,
        key: None,
        data: None,
        deleted_date: None,
        fields: Some(Vec::new()),
        login: None,
        ssh_key: None,
    });
    let c = &mut out.0;
    c.notes = text(m, "notes")?;
    for f in maps(m, "fields")? {
        let kind = f.get("type").and_then(Value::int).ok_or(BAD)?;
        c.fields.get_or_insert_default().push(ApiField {
            name: text(f, "name")?,
            value: text(f, "value")?,
            kind: i64::try_from(kind).map_err(|_| BAD)?,
        });
    }
    if kind == 5 {
        c.ssh_key = Some(ApiSshKey {
            private_key: text(data, "privateKey")?,
        });
    }
    if kind != 1 {
        return Ok(out);
    }
    let l = c.login.insert(ApiLogin::default());
    l.username = text(data, "username")?;
    l.password = text(data, "password")?;
    l.totp = text(data, "totp")?;
    for u in maps(data, "uris")? {
        let rule = match u.get("match") {
            None | Some(Value::Null) => serde_json::Value::Null,
            // a rule that is not a number is not known either, and is no reason to use the default one
            Some(v) => v
                .int()
                .and_then(|n| i64::try_from(n).ok())
                .unwrap_or(-1)
                .into(),
        };
        l.uris.get_or_insert_default().push(ApiUri {
            uri: text(u, "uri")?,
            match_type: Some(rule),
        });
    }
    for p in maps(data, "fido2Credentials")? {
        // What is not a number or a yes or no is left out, as if it could not be read: then only the passkey cannot be used.
        let counter = p.get("counter").and_then(Value::int);
        let discoverable = match p.get("discoverable") {
            Some(Value::Bool(b)) => Some(b.to_string()),
            _ => None,
        };
        l.fido2.get_or_insert_default().push(ApiFido2 {
            credential_id: text(p, "credentialId")?,
            key_algorithm: text(p, "keyAlgorithm")?,
            key_curve: text(p, "keyCurve")?,
            key_value: text(p, "keyValue")?,
            rp_id: text(p, "rpId")?,
            user_handle: text(p, "userHandle")?,
            counter: counter.map(|n| n.to_string()),
            discoverable,
        });
    }
    Ok(out)
}

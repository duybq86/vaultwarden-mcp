//! Passkeys stored in a login item, used through the virtual authenticator of the DevTools protocol. See `docs/design.md`.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use vwclient::Passkey;
use zeroize::Zeroizing;

use crate::cdp::{Cdp, Page};
use crate::error::{AgentError, Result};
use crate::origin::Binding;

fn from_b64url(s: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let end = s.iter().rposition(|c| *c != b'=').map_or(0, |i| i + 1);
    URL_SAFE_NO_PAD
        .decode(&s[..end])
        .map(Zeroizing::new)
        .map_err(|_| AgentError::BadVaultData)
}

/// Raw bytes of a stored credential id: a UUID, or `b64.` followed by base64url.
fn credential_id(s: &str) -> Result<Vec<u8>> {
    if let Some(b) = s.strip_prefix("b64.") {
        return from_b64url(b.as_bytes()).map(|v| v.to_vec());
    }
    let hex: Vec<u8> = s.bytes().filter(|c| *c != b'-').collect();
    if hex.len() != 32 || s.len() != 36 {
        return Err(AgentError::BadVaultData);
    }
    hex.chunks(2)
        .map(|p| {
            std::str::from_utf8(p)
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or(AgentError::BadVaultData)
        })
        .collect()
}

/// The private key as PKCS#8, unchecked.
pub(crate) fn private_key(p: &Passkey) -> Result<Zeroizing<Vec<u8>>> {
    from_b64url(p.key_value.expose())
}

/// The object identifier of the curve P-256 as it stands in a PKCS#8 key.
const P256: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The passkey of an item that may be used at its addresses.
///
/// # Errors
/// [`AgentError::PasskeyMismatch`] when none belongs to one of the addresses. [`AgentError::UnsupportedPasskey`] for
/// another kind of key, for one that counts its uses (the new count would have to go back into the vault, which is read
/// only here), and when it is not clear which one to use.
pub fn choose(keys: Vec<Passkey>, binding: &Binding) -> Result<Passkey> {
    let mut keys = keys.into_iter().filter(|k| binding.matches_rp(&k.rp_id));
    let key = keys.next().ok_or(AgentError::PasskeyMismatch)?;
    if keys.next().is_some()
        || key.key_algorithm != "ECDSA"
        || key.key_curve != "P-256"
        || key.counter != 0
        || !private_key(&key)?.windows(P256.len()).any(|w| w == P256)
    {
        return Err(AgentError::UnsupportedPasskey);
    }
    Ok(key)
}

/// The `credential` argument of `WebAuthn.addCredential`. It holds the private key: do not log it.
fn to_cdp(p: &Passkey) -> Result<Value> {
    let mut c = json!({
        "credentialId": STANDARD.encode(credential_id(&p.credential_id)?),
        "isResidentCredential": p.discoverable,
        "rpId": p.rp_id,
        "privateKey": STANDARD.encode(&*private_key(p)?),
        // The authenticator adds one before it signs, so this gives 0, as Bitwarden clients always send. A higher number
        // would make a strict site refuse the next sign-in with the same passkey.
        "signCount": -1,
        // What Bitwarden clients declare for a synced passkey. A site may refuse a change.
        "backupEligibility": true,
        "backupState": true,
    });
    if !p.user_handle.is_empty() {
        c["userHandle"] = json!(STANDARD.encode(&*from_b64url(p.user_handle.as_bytes())?));
    }
    Ok(c)
}

/// The virtual authenticator of one tab of the private browser. Whoever can speak to that browser can read the key back, so
/// it must never be a browser that others can reach.
pub struct Authenticator<'a> {
    cdp: &'a Cdp,
    page: &'a Page<'a>,
    id: Value,
}

impl<'a> Authenticator<'a> {
    /// Adds an empty authenticator. Many sites offer passkeys only when the browser has one.
    ///
    /// # Errors
    /// See [`Page::call`].
    pub async fn add(cdp: &'a Cdp, page: &'a Page<'a>) -> Result<Self> {
        page.call("WebAuthn.enable", json!({})).await?;
        let a = page
            .call(
                "WebAuthn.addVirtualAuthenticator",
                json!({"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": true,
                    "hasUserVerification": true, "isUserVerified": true, "automaticPresenceSimulation": true}}),
            )
            .await?;
        Ok(Authenticator {
            cdp,
            page,
            id: a["authenticatorId"].clone(),
        })
    }

    /// Its id in the DevTools protocol.
    #[must_use]
    pub fn id(&self) -> &Value {
        &self.id
    }

    /// Puts the key in. From here on it signs whatever a page of its relying party asks for.
    ///
    /// # Errors
    /// [`AgentError::BadVaultData`], or see [`Page::call`].
    pub async fn load(&self, key: &Passkey) -> Result<()> {
        self.page
            .call(
                "WebAuthn.addCredential",
                json!({"authenticatorId": self.id, "credential": to_cdp(key)?}),
            )
            .await
            .map(|_| ())
    }

    /// Waits for a signature.
    pub async fn signed(&self) {
        self.cdp.signed().await;
    }

    /// Removes the authenticator and the key in it. This also keeps a site from creating a new passkey in it once the
    /// user is signed in.
    ///
    /// # Errors
    /// See [`Page::call`].
    pub async fn remove(&self) -> Result<()> {
        self.page
            .call(
                "WebAuthn.removeVirtualAuthenticator",
                json!({"authenticatorId": self.id}),
            )
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(rp: &str) -> Passkey {
        Passkey {
            rp_id: rp.into(),
            credential_id: "00112233-4455-6677-8899-aabbccddeeff".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: URL_SAFE_NO_PAD.encode(P256).into_bytes().into(),
            user_handle: String::new(),
            counter: 0,
            discoverable: true,
        }
    }

    #[test]
    fn chooses_only_a_clear_and_supported_key() {
        let uri = vwclient::ItemUri {
            uri: "https://login.a.test".into(),
            match_type: vwclient::UriMatch::Default,
        };
        let b = Binding::new(&[uri], &[]);
        let pick = |k: Vec<Passkey>| choose(k, &b).map(|k| k.rp_id);
        assert_eq!(pick(vec![key("b.test"), key("a.test")]).unwrap(), "a.test");
        assert_eq!(
            pick(vec![key("b.test")]).unwrap_err(),
            AgentError::PasskeyMismatch
        );
        let changed = |f: fn(&mut Passkey)| {
            let mut k = key("a.test");
            f(&mut k);
            vec![k]
        };
        for bad in [
            vec![key("a.test"), key("login.a.test")],
            changed(|k| k.counter = 1),
            changed(|k| k.key_curve = "P-384".into()),
            changed(|k| k.key_algorithm = "ML-DSA".into()),
            changed(|k| k.key_value = b"AAAA".to_vec().into()),
        ] {
            assert_eq!(pick(bad).unwrap_err(), AgentError::UnsupportedPasskey);
        }
    }

    #[test]
    fn credential_ids() {
        let id = credential_id("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(id[..3], [0x00, 0x11, 0x22]);
        assert_eq!(id.len(), 16);
        assert_eq!(credential_id("b64._-8").unwrap(), [0xff, 0xef]);
        assert!(credential_id("nonsense").is_err());
    }
}

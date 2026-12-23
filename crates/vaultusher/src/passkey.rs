//! Turns a passkey stored in a login item into a credential for the virtual authenticator of the DevTools protocol.
//! Experimental: covered by a test, not reachable from any MCP tool. See `docs/design.md`.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use vwclient::Passkey;
use zeroize::Zeroizing;

use crate::error::{AgentError, Result};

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

/// The `credential` argument of `WebAuthn.addCredential`. It holds the private key: do not log it.
///
/// # Errors
/// [`AgentError::BadVaultData`] for a key type other than ECDSA P-256 or a malformed field.
pub fn to_cdp(p: &Passkey) -> Result<Value> {
    if p.key_algorithm != "ECDSA" || p.key_curve != "P-256" {
        return Err(AgentError::BadVaultData);
    }
    let key = from_b64url(p.key_value.expose())?;
    let mut c = json!({
        "credentialId": STANDARD.encode(credential_id(&p.credential_id)?),
        "isResidentCredential": p.discoverable,
        "rpId": p.rp_id,
        "privateKey": STANDARD.encode(&*key),
        "signCount": p.counter,
    });
    if !p.user_handle.is_empty() {
        c["userHandle"] = json!(STANDARD.encode(&*from_b64url(p.user_handle.as_bytes())?));
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_ids() {
        let id = credential_id("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(id[..3], [0x00, 0x11, 0x22]);
        assert_eq!(id.len(), 16);
        assert_eq!(credential_id("b64._-8").unwrap(), [0xff, 0xef]);
        assert!(credential_id("nonsense").is_err());
    }
}

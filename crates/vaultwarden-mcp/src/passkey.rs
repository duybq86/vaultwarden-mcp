//! Passkeys stored in a login item, used through the virtual authenticator of the DevTools protocol. See `docs/design.md`.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::SecretKey;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::DecodePrivateKey as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use url::Url;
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

/// The passkey of an item for a sign-in that starts at `start`. Only with `elsewhere` one for another address of the item may be taken, when
/// there is none for this one.
///
/// # Errors
/// [`AgentError::PasskeyMismatch`] when none belongs to one of the addresses. [`AgentError::UnsupportedPasskey`] for
/// another kind of key, for one that counts its uses (the new count would have to go back into the vault, which is read
/// only here), and when it is not clear which one to use.
pub fn choose(
    keys: Vec<Passkey>,
    binding: &Binding,
    start: &Url,
    elsewhere: bool,
) -> Result<Passkey> {
    let (here, others): (Vec<_>, Vec<_>) =
        (keys.into_iter()).partition(|k| binding.allows_passkey(start, &k.rp_id));
    let keys = if here.is_empty() && elsewhere {
        others
    } else {
        here
    };
    let mut keys = (keys.into_iter()).filter(|k| binding.matches_rp(&k.rp_id));
    let key = keys.next().ok_or(AgentError::PasskeyMismatch)?;
    if keys.next().is_some()
        || key.key_algorithm != "ECDSA"
        || key.key_curve != "P-256"
        || key.counter != 0
        || SecretKey::from_pkcs8_der(&private_key(&key)?).is_err()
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
        // Does not count: every signature carries 0, as those of Bitwarden clients do. A higher number would make a strict
        // site refuse the next sign-in with the same passkey.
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

/// Signs one challenge of the site at `origin`, as a browser does when a page asks for the passkey, and returns the answer in the JSON
/// form of WebAuthn. The key stays in this process.
///
/// # Errors
/// [`AgentError::NoPasskeyRequest`] for something that is not a challenge, [`AgentError::BadVaultData`].
pub fn sign(p: &Passkey, origin: &str, challenge: &str) -> Result<Value> {
    // 16 bytes are the least WebAuthn allows
    if URL_SAFE_NO_PAD
        .decode(challenge)
        .map_or(true, |c| !(16..=1024).contains(&c.len()))
    {
        return Err(AgentError::NoPasskeyRequest);
    }
    let client = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false})
        .to_string();
    let mut auth = Sha256::digest(p.rp_id.as_bytes()).to_vec();
    // User present and verified, eligible for backup and backed up, then a counter that stays 0: see `to_cdp`.
    auth.extend_from_slice(&[0x1d, 0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let key = SigningKey::from_pkcs8_der(&private_key(p)?).map_err(|_| AgentError::BadVaultData)?;
    let signature: DerSignature = key.sign(&signed);
    let id = URL_SAFE_NO_PAD.encode(credential_id(&p.credential_id)?);
    let user = if p.discoverable && !p.user_handle.is_empty() {
        json!(URL_SAFE_NO_PAD.encode(&*from_b64url(p.user_handle.as_bytes())?))
    } else {
        Value::Null
    };
    Ok(json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "clientExtensionResults": {},
        "response": {
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client),
            "authenticatorData": URL_SAFE_NO_PAD.encode(auth),
            "signature": URL_SAFE_NO_PAD.encode(signature.as_bytes()),
            "userHandle": user,
        },
    }))
}

/// How many reported signatures are let through. One sign-in gives one report or two (see [`Cdp::signatures`]), and the two
/// cases look the same. So a page that is quick enough can get a second signature out. This limits the requests the gate sees; it
/// does not limit how often the authenticator signs.
const SIGNATURES: u64 = 2;
const SETTLE: Duration = Duration::from_millis(20);

/// The virtual authenticator of one tab of the private browser. Whoever can speak to that browser can read the key back, so
/// it must never be a browser that others can reach.
///
/// While the key is in, the authenticator signs whatever the tab asks for, without a question. So the network gate reports
/// every request here before it lets it go: the key is taken out before a page outside the rules can load, and before
/// anything can be sent after a signature.
pub struct Authenticator<'a> {
    cdp: &'a Cdp,
    page: &'a Page<'a>,
    binding: &'a Binding,
    key: &'a Passkey,
    id: Value,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    loaded: bool,
    removed: bool,
    /// Top documents requested so far, and the number of loaded documents when the last one was requested.
    requested: u64,
    commits: u64,
}

/// A moment in the life of a tab. A key may go in only if the document that was looked at is still there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    requested: u64,
    commits: u64,
}

impl<'a> Authenticator<'a> {
    /// Adds an empty authenticator. Many sites offer passkeys only when the browser has one.
    ///
    /// # Errors
    /// See [`Page::call`].
    pub async fn add(
        cdp: &'a Cdp,
        page: &'a Page<'a>,
        binding: &'a Binding,
        key: &'a Passkey,
    ) -> Result<Self> {
        // A document that a service worker answers would not pass the gate. The setting works only with this domain on.
        page.call(
            "Network.enable",
            json!({"maxTotalBufferSize": 0, "maxResourceBufferSize": 0}),
        )
        .await?;
        page.call("Network.setBypassServiceWorker", json!({"bypass": true}))
            .await?;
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
            binding,
            key,
            id: a["authenticatorId"].clone(),
            state: Mutex::default(),
        })
    }

    /// Its id in the DevTools protocol.
    #[must_use]
    pub fn id(&self) -> &Value {
        &self.id
    }

    /// Whether a page at this address may ask for the key.
    #[must_use]
    pub fn may_ask(&self, page: &Url) -> bool {
        self.binding.allows_passkey(page, &self.key.rp_id)
    }

    /// Take this before looking at the page.
    pub async fn moment(&self) -> Moment {
        Moment {
            requested: self.state.lock().await.requested,
            commits: self.cdp.commits(),
        }
    }

    /// Puts the key in, unless the tab got or asked for another document since `seen`, or is waiting for one. Returns whether
    /// the key is in. From then on it signs whatever the page asks for.
    ///
    /// # Errors
    /// [`AgentError::BadVaultData`], or see [`Page::call`].
    pub async fn load(&self, seen: Moment) -> Result<bool> {
        let mut st = self.state.lock().await; // the gate waits: no document gets through meanwhile
        if st.loaded {
            return Ok(true);
        }
        let now = Moment {
            requested: st.requested,
            commits: self.cdp.commits(),
        };
        if st.removed || now != seen || (st.requested > 0 && st.commits == now.commits) {
            return Ok(false);
        }
        st.loaded = true; // also when the answer is an error: the key may be in
        self.page
            .call(
                "WebAuthn.addCredential",
                json!({"authenticatorId": self.id, "credential": to_cdp(self.key)?}),
            )
            .await?;
        Ok(true)
    }

    /// The gate calls this for every request and every document it is about to let go, and waits for the answer. `document` is
    /// the address if it is for the tab itself, `request` tells a request from its answer.
    ///
    /// # Errors
    /// [`AgentError::RequestBlocked`] after more than [`SIGNATURES`]: then none of them may leave. Any other error
    /// means that the key may still be in.
    pub async fn before(&self, document: Option<&Url>, request: bool) -> Result<()> {
        let mut st = self.state.lock().await;
        if self.cdp.signatures() > 0 {
            self.take_out(&mut st, true).await?;
        } else if st.loaded && document.is_some_and(|u| !self.may_ask(u)) {
            self.take_out(&mut st, false).await?;
        }
        // The key is out now, so this number is final.
        if self.cdp.signatures() > SIGNATURES {
            return Err(AgentError::RequestBlocked);
        }
        if document.is_some() && request {
            st.requested += 1;
            st.commits = self.cdp.commits();
        }
        Ok(())
    }

    /// Removes the key, and for good also the authenticator: a signed-in site could otherwise create a new passkey in it.
    async fn take_out(&self, st: &mut State, for_good: bool) -> Result<()> {
        if st.removed || !(for_good || st.loaded) {
            return Ok(());
        }
        if self.cdp.signatures() == 1 {
            // It may have been the try before the signature, which follows at once.
            tokio::time::sleep(SETTLE).await;
        }
        let id = json!({"authenticatorId": self.id});
        if st.loaded {
            self.page
                .call("WebAuthn.clearCredentials", id.clone())
                .await?;
            st.loaded = false;
            // Chrome does not report a signature that ends while its authenticator is being removed. So the empty
            // authenticator stays for a moment, and the number of signatures is final after that.
            tokio::time::sleep(SETTLE).await;
        }
        if for_good {
            self.page
                .call("WebAuthn.removeVirtualAuthenticator", id)
                .await?;
            st.removed = true;
        }
        Ok(())
    }

    /// Waits for a signature.
    pub async fn signed(&self) {
        self.cdp.signed().await;
    }

    /// Removes the authenticator and the key in it, if that has not happened yet.
    ///
    /// # Errors
    /// See [`Page::call`].
    pub async fn remove(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        self.take_out(&mut st, true).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid key: the number 7.
    fn der() -> Vec<u8> {
        use p256::pkcs8::EncodePrivateKey as _;
        let mut n = [0u8; 32];
        n[31] = 7;
        let k = SecretKey::from_slice(&n).unwrap();
        k.to_pkcs8_der().unwrap().as_bytes().to_vec()
    }

    fn key(rp: &str) -> Passkey {
        Passkey {
            rp_id: rp.into(),
            credential_id: "00112233-4455-6677-8899-aabbccddeeff".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: URL_SAFE_NO_PAD.encode(der()).into_bytes().into(),
            user_handle: String::new(),
            counter: 0,
            discoverable: true,
        }
    }

    fn with(f: fn(&mut Vec<u8>)) -> vwclient::Secret {
        let mut d = der();
        f(&mut d);
        URL_SAFE_NO_PAD.encode(d).into_bytes().into()
    }

    #[test]
    fn chooses_only_a_clear_and_supported_key() {
        let uri = vwclient::ItemUri {
            uri: "https://login.a.test".into(),
            match_type: vwclient::UriMatch::Default,
        };
        let b = Binding::new(&[uri], &[]);
        let start = "https://login.a.test/".parse().unwrap();
        let pick = |k: Vec<Passkey>| choose(k, &b, &start, false).map(|k| k.rp_id);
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
            changed(|k| k.key_value = with(|d| d.truncate(d.len() - 1))),
            changed(|k| k.key_value = with(|d| d.push(0))),
            // the right curve only as a text somewhere inside
            changed(|k| {
                k.key_value = with(|d| {
                    let oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
                    *d = [&[0x04, 0x0a][..], &oid].concat();
                });
            }),
        ] {
            assert_eq!(pick(bad).unwrap_err(), AgentError::UnsupportedPasskey);
        }
    }

    /// An item for several sites, with a key for each.
    #[test]
    fn chooses_the_key_of_the_site_where_it_starts() {
        let uris =
            ["https://a.test", "https://b.test", "https://c.test"].map(|u| vwclient::ItemUri {
                uri: u.into(),
                match_type: vwclient::UriMatch::Default,
            });
        let b = Binding::new(&uris, &[]);
        let pick = |start: &str, elsewhere| {
            let keys = vec![key("a.test"), key("b.test")];
            choose(keys, &b, &start.parse().unwrap(), elsewhere).map(|k| k.rp_id)
        };
        for elsewhere in [false, true] {
            assert_eq!(pick("https://a.test/", elsewhere).unwrap(), "a.test");
            assert_eq!(pick("https://b.test/", elsewhere).unwrap(), "b.test");
        }
        let c = |elsewhere| pick("https://c.test/", elsewhere).unwrap_err();
        assert_eq!(c(false), AgentError::PasskeyMismatch);
        assert_eq!(
            c(true),
            AgentError::UnsupportedPasskey,
            "two to choose from"
        );
        let one = choose(
            vec![key("a.test")],
            &b,
            &"https://c.test/".parse().unwrap(),
            true,
        );
        assert_eq!(one.unwrap().rp_id, "a.test");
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

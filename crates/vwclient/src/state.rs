// Changed for Vaultwarden MCP in 2026 (see NOTICE): keys of version 2.

//! `export_session` / `unlock_from_session`: a versioned unlock state that lets a restart skip the KDF.
//!
//! Format (version 1, identical to the Go client): JSON; fields holding bytes are standard base64 with padding.
//! It carries the user key in the clear: keep it only under OS protection (DPAPI, Keychain) and wipe it after
//! use. It holds neither the master password nor the master key.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::client::Client;
use crate::encstring;
use crate::error::{Error, Result};
use crate::kdf::{KdfParams, KdfType};
use crate::secret::{KeyCell, Secret};
use crate::session::{Session, Tokens};

/// Format version written by [`Client::export_session`].
pub const SESSION_VERSION: u32 = 1;

/// Base64 field that decodes straight into a wiped buffer.
struct B64(Zeroizing<Vec<u8>>);

impl<'de> Deserialize<'de> for B64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = B64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("base64 string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<B64, E> {
                STANDARD
                    .decode(v)
                    .map(|b| B64(Zeroizing::new(b)))
                    .map_err(|_| E::custom("bad base64"))
            }
            fn visit_string<E: de::Error>(self, mut v: String) -> std::result::Result<B64, E> {
                let r = self.visit_str(&v);
                v.zeroize();
                r
            }
        }
        d.deserialize_str(V)
    }
}

fn ser_b64<S: Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    let mut buf = Zeroizing::new(vec![0u8; bytes.len().div_ceil(3) * 4]);
    let n = STANDARD
        .encode_slice(bytes, &mut buf)
        .map_err(|_| serde::ser::Error::custom("encode"))?;
    s.serialize_str(
        std::str::from_utf8(&buf[..n]).map_err(|_| serde::ser::Error::custom("encode"))?,
    )
}

fn ser_b64_opt<S: Serializer>(bytes: &Option<&[u8]>, s: S) -> std::result::Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => ser_b64(b, s),
        None => s.serialize_none(),
    }
}

#[derive(Serialize, Deserialize, Default)]
struct KdfJson {
    #[serde(rename = "type", default)]
    kind: i64,
    #[serde(default)]
    iterations: i64,
    #[serde(default)]
    memory_mb: i64,
    #[serde(default)]
    parallelism: i64,
}

#[derive(Serialize)]
struct StateOut<'a> {
    version: u32,
    identity_url: &'a str,
    api_url: &'a str,
    email: &'a str,
    kdf: KdfJson,
    device_id: &'a str,
    #[serde(serialize_with = "ser_b64")]
    user_key: &'a [u8],
    #[serde(skip_serializing_if = "str::is_empty")]
    private_key: &'a str,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_b64_opt"
    )]
    refresh_token: Option<&'a [u8]>,
    #[serde(skip_serializing_if = "str::is_empty")]
    client_id: &'a str,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_b64_opt"
    )]
    client_secret: Option<&'a [u8]>,
    exported_at: String,
}

#[derive(Deserialize)]
struct StateIn {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    identity_url: String,
    #[serde(default)]
    api_url: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    kdf: Option<KdfJson>,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    user_key: Option<B64>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    refresh_token: Option<B64>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<B64>,
}

impl Client {
    /// Serializes the unlock state so that [`Client::unlock_from_session`] can restore it without the master
    /// password. A server may rotate the refresh token (the Vaultwarden version tested does not): once
    /// [`Client::session_dirty`] reports true, export again and replace the stored copy. The result is wiped on
    /// drop.
    ///
    /// # Errors
    /// [`Error::Locked`]; [`Error::Unsupported`] when there is nothing to renew the session with.
    pub fn export_session(&self) -> Result<Secret> {
        let s = self.session()?;
        let d = s.data();
        let uk = d
            .user_key
            .as_ref()
            .and_then(|k| k.bytes())
            .ok_or(Error::Locked)?;
        let mut t = s.tokens();
        if t.dead {
            return Err(Error::Locked);
        }
        let refresh = t.refresh.as_ref().and_then(|r| r.bytes());
        let secret = t.client_secret.as_ref().and_then(|r| r.bytes());
        if refresh.is_none() && t.client_id.is_empty() {
            return Err(Error::Unsupported("nothing to renew the session with"));
        }
        let st = StateOut {
            version: SESSION_VERSION,
            identity_url: &self.identity,
            api_url: &self.api,
            email: &s.email,
            kdf: KdfJson {
                kind: s.kdf.kind.id(),
                iterations: s.kdf.iterations,
                memory_mb: s.kdf.memory_mb,
                parallelism: s.kdf.parallelism,
            },
            device_id: &s.device_id,
            user_key: &uk,
            private_key: &d.enc_priv_key,
            refresh_token: refresh.as_deref().filter(|r| !r.is_empty()),
            client_id: &t.client_id,
            client_secret: secret.as_deref().filter(|r| !r.is_empty()),
            exported_at: rfc3339((self.now)()),
        };
        // Reserve the final size: a growing buffer would leave unwiped copies of the key behind.
        let cap = 2048
            + st.identity_url.len()
            + st.api_url.len()
            + st.private_key.len()
            + (uk.len()
                + refresh.as_ref().map_or(0, |r| r.len())
                + secret.as_ref().map_or(0, |r| r.len()))
                * 2;
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        serde_json::to_writer(&mut *out, &st).map_err(|_| Error::BadSession)?;
        drop((refresh, secret));
        t.dirty = false;
        Ok(Secret::from(out))
    }

    /// True when tokens were renewed after the last [`Client::export_session`], so the stored copy is stale.
    #[must_use]
    pub fn session_dirty(&self) -> bool {
        self.session().map(|s| s.tokens().dirty).unwrap_or(false)
    }

    /// Restores a session from [`Client::export_session`] output: no KDF, no password. The server is asked for a
    /// fresh access token right away, which both renews the token and proves the state is still accepted.
    /// Call [`Client::sync`] afterwards. In every failure case nothing stays in memory.
    ///
    /// # Errors
    /// [`Error::BadSession`] for damaged or foreign state (the server is not contacted);
    /// [`Error::AuthFailed`] when the server refuses (expired or revoked refresh token, changed master password,
    /// rotated API key); [`Error::Server`] when it cannot be reached (the stored copy stays valid).
    pub async fn unlock_from_session(&self, blob: &[u8]) -> Result<()> {
        let (_gate, epoch) = self.begin().await;
        let st: StateIn = serde_json::from_slice(blob).map_err(|_| Error::BadSession)?;
        if st.version != SESSION_VERSION {
            return Err(Error::BadSession);
        }
        if st.identity_url != self.identity || st.api_url != self.api {
            // a refresh token must never go to another server
            return Err(Error::BadSession);
        }
        let user_key = st.user_key.map(|k| k.0).unwrap_or_default();
        let refresh = st.refresh_token.map(|k| k.0).filter(|k| !k.is_empty());
        let client_id = st.client_id.unwrap_or_default();
        if encstring::check_key(&user_key).is_err() || (refresh.is_none() && client_id.is_empty()) {
            return Err(Error::BadSession);
        }
        let enc_priv = st.private_key.unwrap_or_default();
        if !enc_priv.is_empty() {
            // The key must open what the server issued for it: catches a damaged or foreign key. The other keys of an account of
            // version 2 were checked when this state was made.
            encstring::decrypt_private(&user_key, &enc_priv).map_err(|_| Error::BadSession)?;
        }
        let kdf = st.kdf.map_or(KdfParams::pbkdf2(0), |k| KdfParams {
            kind: KdfType::from_id(k.kind),
            iterations: k.iterations,
            memory_mb: k.memory_mb,
            parallelism: k.parallelism,
        });
        let tokens = Tokens {
            access: None,
            refresh: refresh.map(|r| Arc::new(KeyCell::new(r.to_vec()))),
            expires: UNIX_EPOCH,
            client_id,
            client_secret: st
                .client_secret
                .map(|c| c.0)
                .filter(|c| !c.is_empty())
                .map(|c| Arc::new(KeyCell::new(c.to_vec()))),
            dirty: false,
            dead: false,
        };
        let device_id = if st.device_id.is_empty() {
            self.device_id.clone()
        } else {
            st.device_id
        };
        let s = Arc::new(Session::new(
            st.email,
            kdf,
            device_id,
            user_key.to_vec(),
            enc_priv,
            tokens,
        ));
        #[cfg(test)]
        LAST_RESTORED.with(|c| *c.borrow_mut() = Some(Arc::clone(&s)));
        if let Err(e) = self.access_token(&s, true).await {
            s.wipe();
            return Err(e);
        }
        self.install(s, epoch)
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook: the session built by the last `unlock_from_session` on this thread.
    pub(crate) static LAST_RESTORED: std::cell::RefCell<Option<Arc<Session>>> = const { std::cell::RefCell::new(None) };
}

/// RFC 3339 UTC with up to nanosecond precision and no trailing zeros, like Go's `time.Time` JSON.
fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = i64::try_from(d.as_secs()).unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let mut s = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    );
    let nanos = d.subsec_nanos();
    if nanos > 0 {
        let frac = format!("{nanos:09}");
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    s.push('Z');
    s
}

#[cfg(test)]
mod tests {
    use super::rfc3339;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn rfc3339_format() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::new(1_709_210_096, 120_000_000)),
            "2024-02-29T12:34:56.12Z"
        );
    }
}

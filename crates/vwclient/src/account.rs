//! The keys of an account of version 2, as the server sends them, and the checks that they need.
//!
//! The server only stores these keys. All of them hang on the user key, which the master password opens: the private key and the signing key
//! are encrypted with it, and the signing key signs the public key and the security state. A key that is missing, does not fit the others or
//! has a wrong signature ends the sign-in, as Bitwarden's documentation demands.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsa::pkcs8::EncodePublicKey as _;
use serde::Deserialize;

use crate::cbor::Value;
use crate::cose::{Signed, Verifying};
use crate::encstring;
use crate::error::{Error, Result};

/// The only version of the security state that is known.
const SECURITY_VERSION: i128 = 2;

/// The signed public key says that it is for RSA-OAEP with SHA-1, and is stored as a `SubjectPublicKeyInfo`.
const RSA_OAEP_SHA1: i128 = 0;
const SPKI: i128 = 0;

/// `AccountKeys` of the token answer, `accountKeys` of the profile. An account of version 1 has only the first pair, without a signature.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct AccountKeys {
    public_key_encryption_key_pair: Option<EncryptionPair>,
    signature_key_pair: Option<SignaturePair>,
    security_state: Option<SecurityState>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptionPair {
    wrapped_private_key: Option<String>,
    public_key: Option<String>,
    signed_public_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignaturePair {
    wrapped_signing_key: Option<String>,
    verifying_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecurityState {
    security_state: Option<String>,
    security_version: Option<i64>,
}

/// Whether a user key is one of version 2.
pub(crate) fn is_v2(user_key: &[u8]) -> bool {
    user_key.len() > 64
}

fn need(v: Option<&String>) -> Result<&str> {
    v.map(String::as_str)
        .filter(|v| !v.is_empty())
        .ok_or(Error::AccountKeys("one is missing"))
}

fn b64(v: Option<&String>) -> Result<Vec<u8>> {
    STANDARD
        .decode(need(v)?)
        .map_err(|_| Error::AccountKeys("bad base64"))
}

/// What is not supported stays that; everything else means that the keys are not what the account made.
fn wrong(what: &'static str) -> impl Fn(Error) -> Error {
    move |e| match e {
        Error::Unsupported(_) => e,
        _ => Error::AccountKeys(what),
    }
}

impl AccountKeys {
    /// Whether the server says that this is an account of version 2.
    pub(crate) fn claims_v2(&self) -> bool {
        self.security_state.is_some()
    }

    /// Checks the keys of an account of version 2 against its user key; returns the encrypted private key.
    pub(crate) fn verify(&self, user_key: &[u8]) -> Result<String> {
        let (Some(enc), Some(sig), Some(state)) = (
            &self.public_key_encryption_key_pair,
            &self.signature_key_pair,
            &self.security_state,
        ) else {
            return Err(Error::AccountKeys("one is missing"));
        };

        let verifying =
            Verifying::parse(&b64(sig.verifying_key.as_ref())?).map_err(wrong("verifying key"))?;
        let signing = encstring::decrypt_signing(user_key, need(sig.wrapped_signing_key.as_ref())?)
            .map_err(wrong("signing key"))?;
        if !verifying
            .belongs_to(&signing)
            .map_err(wrong("signing key"))?
        {
            return Err(Error::AccountKeys("signing key"));
        }

        let signed = b64(state.security_state.as_ref())?;
        let payload = verifying
            .verify(&signed, Signed::SecurityState)
            .map_err(wrong("security state"))?;
        let m = Value::parse_map(payload).map_err(wrong("security state"))?;
        let version = m.get("version").and_then(Value::int);
        if version != state.security_version.map(i128::from) {
            return Err(Error::AccountKeys("security state"));
        }
        if m.len() != 1 || version != Some(SECURITY_VERSION) {
            return Err(Error::Unsupported("security version"));
        }

        let private = need(enc.wrapped_private_key.as_ref())?;
        let der = encstring::decrypt_private(user_key, private).map_err(wrong("private key"))?;
        let own = encstring::parse_rsa_key(&der)
            .ok()
            .and_then(|k| k.to_public_key().to_public_key_der().ok())
            .ok_or(Error::AccountKeys("private key"))?;
        let signed = b64(enc.signed_public_key.as_ref())?;
        let payload = verifying
            .verify(&signed, Signed::PublicKey)
            .map_err(wrong("public key"))?;
        let m = Value::parse_map(payload).map_err(wrong("public key"))?;
        let int = |n| m.get(n).and_then(Value::int);
        if m.len() != 3
            || int("algorithm") != Some(RSA_OAEP_SHA1)
            || int("contentFormat") != Some(SPKI)
        {
            return Err(Error::Unsupported("public key"));
        }
        if m.get("publicKey").and_then(Value::bytes) != Some(own.as_bytes())
            || b64(enc.public_key.as_ref())? != own.as_bytes()
        {
            return Err(Error::AccountKeys("public key"));
        }
        Ok(private.to_owned())
    }
}

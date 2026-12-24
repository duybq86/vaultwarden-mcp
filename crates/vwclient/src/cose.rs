//! COSE (RFC 9052) the way the version 2 encryption of Bitwarden uses it: `COSE_Key`, `COSE_Encrypt0` and `COSE_Sign1`.
//!
//! Written from the published format. Everything a message says about itself is checked before it is decrypted, and a header that is not
//! known here is refused: it could change what the message means.

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_dsa::signature::Verifier;
use ml_dsa::{MlDsa44, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::cbor::{self, Map, Value};
use crate::error::{Error, Result};

const BAD: Error = Error::Decrypt("bad cose message");

// header labels
const ALG: i128 = 1;
const CONTENT_TYPE: i128 = 3;
const KID: i128 = 4;
const IV: i128 = 5;
const SIGNING_NAMESPACE: i128 = -80000;
const CONTENT_NAMESPACE: i128 = -80001;
const OBJECT_NAMESPACE: i128 = -80002;

// key labels
const KEY_TYPE: i128 = 1;
const KEY_ID: i128 = 2;
const KEY_ALG: i128 = 3;
const KEY_OPS: i128 = 4;
const KEY_K: i128 = -1;
const KEY_PRIVATE: i128 = -2;
const SYMMETRIC: i128 = 4;
const AKP: i128 = 7;

const ML_DSA_44: i128 = -48;

const OP_SIGN: i128 = 1;
const OP_VERIFY: i128 = 2;
const OP_DECRYPT: i128 = 4;
const OP_UNWRAP: i128 = 6;

/// The ciphers of version 2, by the number that a key and a message carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    Aes256Gcm,
    XAes256Gcm,
    XChaCha20Poly1305,
}

impl Alg {
    fn from_id(n: i128) -> Result<Self> {
        Ok(match n {
            3 => Alg::Aes256Gcm,
            -70010 => Alg::XAes256Gcm,
            -70000 => Alg::XChaCha20Poly1305,
            _ => return Err(Error::Unsupported("cipher")),
        })
    }

    fn open(self, key: &[u8; 32], iv: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let gcm = |key: &[u8; 32], n: &[u8]| {
            let n: &[u8; 12] = n.try_into().map_err(|_| BAD)?;
            Aes256Gcm::new(key.into())
                .decrypt(&Nonce::from(*n), Payload { msg: ct, aad })
                .map_err(|_| Error::Decrypt("mac mismatch"))
        };
        match self {
            Alg::Aes256Gcm => gcm(key, iv),
            Alg::XAes256Gcm => {
                let (a, b) = iv.split_at_checked(12).ok_or(BAD)?;
                let a: &[u8; 12] = a.try_into().map_err(|_| BAD)?;
                gcm(&xaes_key(key, a), b)
            }
            Alg::XChaCha20Poly1305 => {
                let n: &[u8; 24] = iv.try_into().map_err(|_| BAD)?;
                XChaCha20Poly1305::new(key.into())
                    .decrypt(&XNonce::from(*n), Payload { msg: ct, aad })
                    .map_err(|_| Error::Decrypt("mac mismatch"))
            }
        }
    }
}

/// The key of one message with XAES-256-GCM (<https://c2sp.org/XAES-256-GCM>): two blocks of CMAC over the first half of the nonce.
pub(crate) fn xaes_key(key: &[u8; 32], nonce: &[u8; 12]) -> Zeroizing<[u8; 32]> {
    let aes = Aes256::new(key.into());
    let mut k1 = aes::Block::default();
    aes.encrypt_block(&mut k1);
    let k1 = Zeroizing::new(u128::from_be_bytes(k1.into()));
    let k1 = Zeroizing::new((*k1 << 1) ^ ((*k1 >> 127) * 0x87));
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, half) in out.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let mut m = [
            0,
            1 + u8::from(i > 0),
            b'X',
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        m[4..].copy_from_slice(nonce);
        let mut b = aes::Block::from((u128::from_be_bytes(m) ^ *k1).to_be_bytes());
        aes.encrypt_block(&mut b);
        half.copy_from_slice(&b);
    }
    out
}

/// Takes the padding away that version 2 puts after a content: the last byte says how many bytes it has, itself included.
pub(crate) fn unpad(b: &[u8]) -> Result<&[u8]> {
    let n = usize::from(*b.last().ok_or(BAD)?);
    let (body, pad) = b
        .len()
        .checked_sub(n)
        .and_then(|at| b.split_at_checked(at))
        .ok_or(BAD)?;
    if n == 0 || pad.iter().any(|p| usize::from(*p) != n) {
        return Err(BAD);
    }
    Ok(body)
}

/// Pads a `COSE_Key` for storage: longer than any key of version 1, so that its length says what it is.
pub(crate) fn pad_key(key: &[u8]) -> Zeroizing<Vec<u8>> {
    let n = 65usize.saturating_sub(key.len()).max(1);
    let mut out = Zeroizing::new(Vec::with_capacity(key.len() + n));
    out.extend_from_slice(key);
    out.resize(key.len() + n, u8::try_from(n).unwrap_or(1));
    out
}

/// A symmetric key of version 2.
pub(crate) struct Key<'a> {
    alg: Alg,
    kid: &'a [u8; 16],
    k: &'a [u8; 32],
}

impl<'a> Key<'a> {
    /// Reads a key the way it is stored: a padded `COSE_Key`.
    pub(crate) fn parse(padded: &'a [u8]) -> Result<Self> {
        let bad = Error::Decrypt("key");
        let m = Value::parse_map(unpad(padded)?)?;
        let ops = m.at(KEY_OPS).and_then(Value::list).unwrap_or_default();
        if m.len() != 5 || m.at(KEY_TYPE).and_then(Value::int) != Some(SYMMETRIC) {
            return Err(bad);
        }
        if !ops
            .iter()
            .any(|o| matches!(o.int(), Some(OP_DECRYPT | OP_UNWRAP)))
        {
            return Err(bad);
        }
        let bytes = |l| m.at(l).and_then(Value::bytes);
        match (
            m.at(KEY_ALG).and_then(Value::int),
            bytes(KEY_ID).and_then(|b| b.try_into().ok()),
            bytes(KEY_K).and_then(|b| b.try_into().ok()),
        ) {
            (Some(alg), Some(kid), Some(k)) => Ok(Key {
                alg: Alg::from_id(alg)?,
                kid,
                k,
            }),
            _ => Err(bad),
        }
    }
}

/// What an encrypted content says it is. Every use expects exactly one, so that the server cannot put one value in the place of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Content {
    /// A text, padded.
    Text,
    /// A key of version 1.
    LegacyKey,
    /// A `COSE_Key`.
    CoseKey,
    /// A private key in PKCS#8.
    Pkcs8,
    /// The whole content of an item, padded.
    Item,
}

impl Content {
    fn is(self, v: Option<&Value<'_>>) -> bool {
        match (self, v) {
            (Content::Text, Some(Value::Text(t))) => *t == "application/x.bitwarden.utf8-padded",
            (Content::LegacyKey, Some(Value::Text(t))) => {
                *t == "application/x.bitwarden.legacy-key"
            }
            (Content::Item, Some(Value::Text(t))) => *t == "application/x.bitwarden.cbor-padded",
            (Content::CoseKey, Some(Value::Int(n))) => *n == 101,
            (Content::Pkcs8, Some(Value::Int(n))) => *n == 284,
            _ => false,
        }
    }

    fn padded(self) -> bool {
        matches!(self, Content::Text | Content::Item)
    }
}

/// Whether the labels of a header are exactly these.
fn only(m: &Map<'_>, labels: &[i128]) -> bool {
    m.len() == labels.len() && labels.iter().all(|l| m.at(*l).is_some())
}

/// Decrypts a `COSE_Encrypt0` whose content is one of `expected`; says which.
pub(crate) fn decrypt(
    key: &Key<'_>,
    msg: &[u8],
    expected: &[Content],
) -> Result<(Content, Zeroizing<Vec<u8>>)> {
    let v = Value::parse(msg)?;
    let Some([Value::Bytes(protected), Value::Map(open), Value::Bytes(ct)]) = v.list() else {
        return Err(BAD);
    };
    let h = Value::parse_map(protected)?;
    let content = *expected
        .iter()
        .find(|c| c.is(h.at(CONTENT_TYPE)))
        .ok_or(Error::Unsupported("content type"))?;
    // Only the content of an item says what kind of object it is: (2) data, (1) an item of the vault.
    let int = |l| h.at(l).and_then(Value::int);
    let known = if content == Content::Item {
        only(
            &h,
            &[ALG, CONTENT_TYPE, KID, CONTENT_NAMESPACE, OBJECT_NAMESPACE],
        ) && int(OBJECT_NAMESPACE) == Some(2)
            && int(CONTENT_NAMESPACE) == Some(1)
    } else {
        only(&h, &[ALG, CONTENT_TYPE, KID])
    };
    if !known || !only(open, &[IV]) {
        return Err(Error::Unsupported("header"));
    }
    if Alg::from_id(int(ALG).ok_or(BAD)?)? != key.alg
        || h.at(KID).and_then(Value::bytes) != Some(key.kid)
    {
        return Err(Error::Decrypt("another key"));
    }
    let iv = open.at(IV).and_then(Value::bytes).ok_or(BAD)?;
    let mut aad = vec![0x83];
    cbor::put_text(&mut aad, "Encrypt0");
    cbor::put_bytes(&mut aad, protected);
    cbor::put_bytes(&mut aad, &[]);
    let mut out = Zeroizing::new(key.alg.open(key.k, iv, ct, &aad)?);
    if content.padded() {
        let n = unpad(&out)?.len();
        out.truncate(n); // the tail stays in the spare capacity and is zeroed with the buffer
    }
    Ok((content, out))
}

/// What a signature is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signed {
    PublicKey = 1,
    SecurityState = 2,
}

/// The public half of the signing key of an account: ML-DSA-44.
pub(crate) struct Verifying {
    kid: [u8; 16],
    key: Box<VerifyingKey<MlDsa44>>,
}

impl Verifying {
    pub(crate) fn parse(cose_key: &[u8]) -> Result<Self> {
        let m = Value::parse_map(cose_key)?;
        let (kid, public) = akp(&m, 5, OP_VERIFY)?;
        Ok(Verifying {
            kid,
            key: Box::new(VerifyingKey::decode(&public.try_into().map_err(|_| BAD)?)),
        })
    }

    /// Whether this belongs to a signing key: the same id, and the public key that comes out of the private one.
    pub(crate) fn belongs_to(&self, cose_key: &[u8]) -> Result<bool> {
        let m = Value::parse_map(cose_key)?;
        let (kid, public) = akp(&m, 6, OP_SIGN)?;
        let seed = m.at(KEY_PRIVATE).and_then(Value::bytes).ok_or(BAD)?;
        let own = SigningKey::<MlDsa44>::from_seed(seed.try_into().map_err(|_| BAD)?)
            .expanded_key()
            .verifying_key()
            .encode();
        Ok(kid == self.kid && *own == *public && own == self.key.encode())
    }

    /// The signed content of a `COSE_Sign1` that this key made for this purpose.
    pub(crate) fn verify<'a>(&self, msg: &'a [u8], purpose: Signed) -> Result<&'a [u8]> {
        let v = Value::parse(msg)?;
        let Some(
            [
                Value::Bytes(protected),
                Value::Map(open),
                Value::Bytes(payload),
                Value::Bytes(sig),
            ],
        ) = v.list()
        else {
            return Err(BAD);
        };
        let h = Value::parse_map(protected)?;
        let int = |l| h.at(l).and_then(Value::int);
        if !only(&h, &[ALG, CONTENT_TYPE, KID, SIGNING_NAMESPACE]) || open.len() != 0 {
            return Err(Error::Unsupported("header"));
        }
        if int(ALG) != Some(ML_DSA_44) || int(CONTENT_TYPE) != Some(60) {
            return Err(Error::Unsupported("signature"));
        }
        if h.at(KID).and_then(Value::bytes) != Some(&self.kid)
            || int(SIGNING_NAMESPACE) != Some(purpose as i128)
        {
            return Err(Error::Decrypt("signature"));
        }
        let mut tbs = vec![0x84];
        cbor::put_text(&mut tbs, "Signature1");
        cbor::put_bytes(&mut tbs, protected);
        cbor::put_bytes(&mut tbs, &[]);
        cbor::put_bytes(&mut tbs, payload);
        Signature::<MlDsa44>::try_from(*sig)
            .and_then(|s| self.key.verify(&tbs, &s))
            .map_err(|_| Error::Decrypt("signature"))?;
        Ok(payload)
    }
}

/// The id and the public key of an ML-DSA-44 key with this many entries and this one use.
fn akp<'a>(m: &Map<'a>, entries: usize, op: i128) -> Result<([u8; 16], &'a [u8])> {
    let int = |l| m.at(l).and_then(Value::int);
    if int(KEY_TYPE) != Some(AKP) || int(KEY_ALG) != Some(ML_DSA_44) {
        return Err(Error::Unsupported("signing key"));
    }
    let ops = m.at(KEY_OPS).and_then(Value::list).unwrap_or_default();
    let kid = m.at(KEY_ID).and_then(Value::bytes).ok_or(BAD)?;
    let public = m.at(KEY_K).and_then(Value::bytes).ok_or(BAD)?;
    if m.len() != entries || !matches!(ops, [Value::Int(o)] if *o == op) {
        return Err(BAD);
    }
    Ok((kid.try_into().map_err(|_| BAD)?, public))
}

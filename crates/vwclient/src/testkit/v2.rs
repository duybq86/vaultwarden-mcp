//! What a client of version 2 does when it registers and saves items: `COSE` with XAES-256-GCM and ML-DSA-44, items as one value.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_dsa::signature::Signer;
use ml_dsa::{MlDsa44, SigningKey};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use serde_json::{Value, json};

use super::{Item, b64, enc_bytes, rand, shared_rsa};
use crate::cbor::{head, put_bytes, put_text};
use crate::cose::{pad_key, xaes_key};

pub const A256GCM: i64 = 3;
pub const XCHACHA20: i64 = -70000;
pub const XAES256GCM: i64 = -70010;

/// CBOR to write.
#[derive(Clone, Debug)]
pub enum W {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    List(Vec<W>),
    Map(Vec<(W, W)>),
    Bool(bool),
    Null,
}

impl W {
    pub fn text(s: &str) -> W {
        W::Text(s.into())
    }

    /// A text, or null for an empty one.
    pub fn opt(s: &str) -> W {
        if s.is_empty() { W::Null } else { W::text(s) }
    }

    /// A map with numbers as keys.
    pub fn labels(m: Vec<(i64, W)>) -> W {
        W::Map(m.into_iter().map(|(k, v)| (W::Int(k), v)).collect())
    }

    /// A map with names as keys.
    pub fn names(m: Vec<(&str, W)>) -> W {
        W::Map(m.into_iter().map(|(k, v)| (W::text(k), v)).collect())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.put(&mut out);
        out
    }

    fn put(&self, out: &mut Vec<u8>) {
        match self {
            W::Int(n) if *n >= 0 => head(out, 0, n.unsigned_abs()),
            W::Int(n) => head(out, 1, n.unsigned_abs() - 1),
            W::Bytes(b) => put_bytes(out, b),
            W::Text(t) => put_text(out, t),
            W::List(l) => {
                head(out, 4, l.len() as u64);
                l.iter().for_each(|v| v.put(out));
            }
            W::Map(m) => {
                head(out, 5, m.len() as u64);
                for (k, v) in m {
                    k.put(out);
                    v.put(out);
                }
            }
            W::Bool(b) => out.push(0xf4 + u8::from(*b)),
            W::Null => out.push(0xf6),
        }
    }
}

/// A symmetric key of version 2.
#[derive(Clone)]
pub struct Key {
    pub alg: i64,
    pub kid: Vec<u8>,
    pub k: [u8; 32],
}

impl Key {
    pub fn new(alg: i64) -> Key {
        Key {
            alg,
            kid: rand(16),
            k: rand(32).try_into().expect("32 bytes"),
        }
    }

    pub fn cose(&self) -> Vec<u8> {
        W::labels(vec![
            (1, W::Int(4)),
            (2, W::Bytes(self.kid.clone())),
            (3, W::Int(self.alg)),
            (4, W::List((3..=6).map(W::Int).collect())),
            (-1, W::Bytes(self.k.to_vec())),
        ])
        .encode()
    }

    /// The form that keys are stored and passed around in.
    pub fn stored(&self) -> Vec<u8> {
        pad_key(&self.cose()).to_vec()
    }

    /// The key in a stored form.
    pub fn of(stored: &[u8]) -> Key {
        // our own encoding: 1 + 2 + (1 + 17) bytes, the cipher, 1 + 1 + 4 bytes, 1 + 34 bytes, padding
        let body = &stored[..stored.len() - usize::from(stored[stored.len() - 1])];
        let alg = match body[22] {
            3 => A256GCM,
            _ if body[23..27] == 69_999u32.to_be_bytes() => XCHACHA20,
            _ => XAES256GCM,
        };
        Key {
            alg,
            kid: body[5..21].to_vec(),
            k: body[body.len() - 32..].try_into().expect("32 bytes"),
        }
    }

    fn seal(&self, iv: &[u8], msg: &[u8], aad: &[u8]) -> Vec<u8> {
        let p = Payload { msg, aad };
        let gcm = |k: &[u8; 32], n: &[u8]| {
            let n: [u8; 12] = n.try_into().expect("nonce");
            Aes256Gcm::new(k.into())
                .encrypt(&Nonce::from(n), Payload { msg, aad })
                .expect("seal")
        };
        match self.alg {
            A256GCM => gcm(&self.k, iv),
            XCHACHA20 => XChaCha20Poly1305::new((&self.k).into())
                .encrypt(&XNonce::from(<[u8; 24]>::try_from(iv).expect("nonce")), p)
                .expect("seal"),
            _ => gcm(
                &xaes_key(&self.k, iv[..12].try_into().expect("nonce")),
                &iv[12..],
            ),
        }
    }

    /// A `COSE_Encrypt0` with this content type; `extra` goes into the protected header, `open` next to the nonce.
    pub fn message(
        &self,
        content: W,
        extra: Vec<(i64, W)>,
        open: Vec<(i64, W)>,
        plain: &[u8],
    ) -> Vec<u8> {
        let mut h = vec![
            (1, W::Int(self.alg)),
            (3, content),
            (4, W::Bytes(self.kid.clone())),
        ];
        h.extend(extra);
        let h = W::labels(h).encode();
        let iv = rand(if self.alg == A256GCM { 12 } else { 24 });
        let aad = W::List(vec![
            W::text("Encrypt0"),
            W::Bytes(h.clone()),
            W::Bytes(vec![]),
        ]);
        let ct = self.seal(&iv, plain, &aad.encode());
        let mut u = vec![(5, W::Bytes(iv))];
        u.extend(open);
        W::List(vec![W::Bytes(h), W::labels(u), W::Bytes(ct)]).encode()
    }
}

/// Pads the way version 2 pads contents: to full blocks, at least one byte.
pub fn pad(plain: &[u8], block: usize) -> Vec<u8> {
    let n = block - plain.len() % block;
    let mut out = plain.to_vec();
    out.resize(plain.len() + n, u8::try_from(n).expect("small block"));
    out
}

pub fn type7(msg: &[u8]) -> String {
    format!("7.{}", b64(msg))
}

/// A text under a stored key of either version.
pub fn enc_text(key: &[u8], plain: &str) -> String {
    if key.len() <= 64 {
        return enc_bytes(key, plain.as_bytes());
    }
    type7(&Key::of(key).message(
        W::text("application/x.bitwarden.utf8-padded"),
        vec![],
        vec![],
        &pad(plain.as_bytes(), 32),
    ))
}

/// A stored key of either version under a stored key of either version.
pub fn wrap_key(key: &[u8], inner: &[u8]) -> String {
    if key.len() <= 64 {
        return enc_bytes(key, inner);
    }
    let (content, plain) = if inner.len() <= 64 {
        (
            W::text("application/x.bitwarden.legacy-key"),
            inner.to_vec(),
        )
    } else {
        (W::Int(101), Key::of(inner).cose())
    };
    type7(&Key::of(key).message(content, vec![], vec![], &plain))
}

/// The signing key of an account.
pub struct Signing {
    pub kid: Vec<u8>,
    pub seed: [u8; 32],
}

impl Signing {
    pub fn random() -> Signing {
        Signing {
            kid: rand(16),
            seed: rand(32).try_into().expect("32 bytes"),
        }
    }

    fn key(&self) -> SigningKey<MlDsa44> {
        SigningKey::from_seed(&self.seed.into())
    }

    fn cose(&self, op: i64) -> Vec<(i64, W)> {
        let public = self.key().expanded_key().verifying_key().encode().to_vec();
        vec![
            (1, W::Int(7)),
            (2, W::Bytes(self.kid.clone())),
            (3, W::Int(-48)),
            (4, W::List(vec![W::Int(op)])),
            (-1, W::Bytes(public)),
        ]
    }

    pub fn verifying(&self) -> Vec<u8> {
        W::labels(self.cose(2)).encode()
    }

    pub fn private(&self) -> Vec<u8> {
        let mut m = self.cose(1);
        m.push((-2, W::Bytes(self.seed.to_vec())));
        W::labels(m).encode()
    }

    /// A `COSE_Sign1` for this purpose (1 public key, 2 security state).
    pub fn sign(&self, purpose: i64, payload: &W) -> Vec<u8> {
        let h = W::labels(vec![
            (1, W::Int(-48)),
            (3, W::Int(60)),
            (4, W::Bytes(self.kid.clone())),
            (-80000, W::Int(purpose)),
        ])
        .encode();
        let payload = payload.encode();
        let tbs = W::List(vec![
            W::text("Signature1"),
            W::Bytes(h.clone()),
            W::Bytes(vec![]),
            W::Bytes(payload.clone()),
        ]);
        let sig = self.key().sign(&tbs.encode()).encode().to_vec();
        W::List(vec![
            W::Bytes(h),
            W::labels(vec![]),
            W::Bytes(payload),
            W::Bytes(sig),
        ])
        .encode()
    }
}

/// The content of a signed public key.
pub fn public_key(der: &[u8]) -> W {
    W::names(vec![
        ("algorithm", W::Int(0)),
        ("contentFormat", W::Int(0)),
        ("publicKey", W::Bytes(der.to_vec())),
    ])
}

/// The keys of an account, the way the server sends them.
pub fn account_keys(user_key: &[u8], s: &Signing) -> Value {
    let rsa = shared_rsa();
    let public = rsa.to_public_key().to_public_key_der().expect("spki");
    let private = rsa.to_pkcs8_der().expect("pkcs8");
    let k = Key::of(user_key);
    let state = W::names(vec![("version", W::Int(2))]);
    json!({
        "publicKeyEncryptionKeyPair": {
            "wrappedPrivateKey": type7(&k.message(W::Int(284), vec![], vec![], private.as_bytes())),
            "publicKey": b64(public.as_bytes()),
            "signedPublicKey": b64(&s.sign(1, &public_key(public.as_bytes()))),
        },
        "signatureKeyPair": {
            "wrappedSigningKey": type7(&k.message(W::Int(101), vec![], vec![], &s.private())),
            "verifyingKey": b64(&s.verifying()),
            "signatureAlgorithm": "mldsa44",
        },
        "securityState": {"securityState": b64(&s.sign(2, &state)), "securityVersion": 2},
    })
}

/// The namespaces of the content of an item.
pub fn item_namespaces() -> Vec<(i64, W)> {
    vec![(-80002, W::Int(2)), (-80001, W::Int(1))]
}

/// `data` of an item: this content under the key of the item.
pub fn sealed(item_key: &[u8], content: &W) -> String {
    let cek = Key::new(A256GCM);
    let msg = cek.message(
        W::text("application/x.bitwarden.cbor-padded"),
        item_namespaces(),
        vec![],
        &pad(&content.encode(), 64),
    );
    json!({"format_version": 1, "wrapped_cek": wrap_key(item_key, &cek.stored()), "envelope": b64(&msg)})
        .to_string()
}

/// An item as the content of version 2.
pub fn content(it: &Item) -> W {
    let list = |l: Vec<W>| W::List(l);
    let mut data = Vec::new();
    match it.kind {
        0 | 1 => {
            let uris = it.uris.iter().map(|u| {
                W::names(vec![
                    ("uri", W::text(u)),
                    ("match", it.uri_match.map_or(W::Null, W::Int)),
                ])
            });
            let keys = it.passkeys.iter().map(|p| {
                W::names(
                    p.iter()
                        .map(|(k, v)| {
                            let v = match *k {
                                // one that is not a number stays wrong
                                "counter" => v.parse().map_or_else(|_| W::text(v), W::Int),
                                "discoverable" => W::Bool(v == "true"),
                                _ => W::text(v),
                            };
                            (*k, v)
                        })
                        .collect(),
                )
            });
            data.extend([
                ("type", W::text("login")),
                ("username", W::opt(&it.user)),
                ("password", W::opt(&it.pass)),
                ("uris", list(uris.collect())),
                ("totp", W::opt(&it.totp)),
                ("fido2Credentials", list(keys.collect())),
            ]);
        }
        5 => data.extend([
            ("type", W::text("sshKey")),
            ("privateKey", W::text(&it.ssh_key[0])),
            ("publicKey", W::text(&it.ssh_key[1])),
            ("fingerprint", W::text(&it.ssh_key[2])),
        ]),
        _ => data.extend([
            ("type", W::text("secureNote")),
            ("secureNoteType", W::Int(0)),
        ]),
    }
    let fields = it.fields.iter().map(|f| {
        W::names(vec![
            ("name", W::text(&f.name)),
            ("value", W::opt(&f.value)),
            ("type", W::Int(f.kind)),
            ("linkedId", W::Null),
        ])
    });
    W::names(vec![
        ("version", W::text("1")),
        (
            "content",
            W::names(vec![
                ("name", W::text(&it.name)),
                ("notes", W::opt(&it.notes)),
                ("typeData", W::names(data)),
                ("fields", list(fields.collect())),
            ]),
        ),
    ])
}

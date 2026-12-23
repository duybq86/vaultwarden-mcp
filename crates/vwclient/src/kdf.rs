//! Key derivation: master key (PBKDF2-SHA256 / Argon2id), master password hash, HKDF stretching.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Key derivation function of the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfType {
    /// PBKDF2-HMAC-SHA256 (id 0).
    Pbkdf2,
    /// Argon2id (id 1).
    Argon2id,
    /// Any other id: rejected by validation.
    Other(i64),
}

impl KdfType {
    /// Numeric id used by the protocol.
    #[must_use]
    pub fn id(self) -> i64 {
        match self {
            KdfType::Pbkdf2 => 0,
            KdfType::Argon2id => 1,
            KdfType::Other(n) => n,
        }
    }

    #[must_use]
    pub(crate) fn from_id(n: i64) -> Self {
        match n {
            0 => KdfType::Pbkdf2,
            1 => KdfType::Argon2id,
            n => KdfType::Other(n),
        }
    }
}

/// Account KDF settings as returned by `prelogin`. `memory_mb` is in megabytes (Argon2id only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Function.
    pub kind: KdfType,
    /// PBKDF2 iterations or Argon2id passes.
    pub iterations: i64,
    /// Argon2id memory in MiB.
    pub memory_mb: i64,
    /// Argon2id lanes.
    pub parallelism: i64,
}

impl KdfParams {
    /// PBKDF2 with `iterations`.
    #[must_use]
    pub fn pbkdf2(iterations: i64) -> Self {
        KdfParams {
            kind: KdfType::Pbkdf2,
            iterations,
            memory_mb: 0,
            parallelism: 0,
        }
    }

    /// Argon2id with the given cost.
    #[must_use]
    pub fn argon2id(iterations: i64, memory_mb: i64, parallelism: i64) -> Self {
        KdfParams {
            kind: KdfType::Argon2id,
            iterations,
            memory_mb,
            parallelism,
        }
    }
}

// Bounds follow the Bitwarden clients. A hostile server must not be able to lower the cost (to harvest a cheap
// hash of the password) or raise it (to exhaust memory).
const MIN_PBKDF2_ITER: i64 = 5000;
/// What the client accepts from the server unless the administrator allows weak parameters: the floor that
/// Bitwarden has recommended since 2023 (OWASP: 600 000; 100 000 is the lowest a current client still offers).
/// A server that announces less may be trying to get a cheap hash of the master password.
pub const MIN_PBKDF2_ITER_STRONG: i64 = 100_000;
/// Argon2id: fewest passes accepted by default.
pub const MIN_ARGON_ITER_STRONG: i64 = 2;
/// Argon2id: least memory accepted by default, in MiB.
pub const MIN_ARGON_MEM_MB_STRONG: i64 = 16;
const MAX_PBKDF2_ITER: i64 = 10_000_000;
const MIN_ARGON_ITER: i64 = 1;
const MAX_ARGON_ITER: i64 = 100;
const MIN_ARGON_MEM_MB: i64 = 15;
const MAX_ARGON_MEM_MB: i64 = 1024;
const MIN_ARGON_PAR: i64 = 1;
const MAX_ARGON_PAR: i64 = 16;

impl KdfParams {
    /// Whether the parameters are at least as costly as the default floor: PBKDF2 from 100 000 passes, Argon2id
    /// from 2 passes and 16 MiB. [`KdfParams::validate`] (the protocol range) is separate.
    ///
    /// # Errors
    /// [`Error::WeakKdf`] when the cost is below the floor.
    pub fn validate_strength(&self) -> Result<()> {
        let ok = match self.kind {
            KdfType::Pbkdf2 => self.iterations >= MIN_PBKDF2_ITER_STRONG,
            KdfType::Argon2id => {
                self.iterations >= MIN_ARGON_ITER_STRONG
                    && self.memory_mb >= MIN_ARGON_MEM_MB_STRONG
            }
            KdfType::Other(_) => true,
        };
        if ok { Ok(()) } else { Err(Error::WeakKdf) }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        match self.kind {
            KdfType::Pbkdf2 => {
                if !(MIN_PBKDF2_ITER..=MAX_PBKDF2_ITER).contains(&self.iterations) {
                    return Err(Error::malformed("prelogin", "kdf iterations out of range"));
                }
            }
            KdfType::Argon2id => {
                if !(MIN_ARGON_ITER..=MAX_ARGON_ITER).contains(&self.iterations)
                    || !(MIN_ARGON_MEM_MB..=MAX_ARGON_MEM_MB).contains(&self.memory_mb)
                    || !(MIN_ARGON_PAR..=MAX_ARGON_PAR).contains(&self.parallelism)
                {
                    return Err(Error::malformed("prelogin", "kdf parameters out of range"));
                }
            }
            KdfType::Other(_) => return Err(Error::Unsupported("kdf type")),
        }
        Ok(())
    }
}

/// Default KDF salt: trimmed and lower-cased e-mail.
pub(crate) fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// The 32-byte master key. `salt` is the normalized e-mail (or the server-provided salt).
/// Argon2id salt is SHA-256(salt), as in the Bitwarden clients.
pub(crate) fn derive_master_key(
    password: &[u8],
    salt: &str,
    p: &KdfParams,
) -> Result<Zeroizing<Vec<u8>>> {
    p.validate()?;
    let mut out = Zeroizing::new(vec![0u8; 32]);
    match p.kind {
        KdfType::Pbkdf2 => {
            // validate() bounded the iterations to u32 range
            let rounds = u32::try_from(p.iterations)
                .map_err(|_| Error::malformed("prelogin", "kdf iterations out of range"))?;
            pbkdf2::pbkdf2_hmac::<Sha256>(password, salt.as_bytes(), rounds, &mut out);
        }
        _ => {
            let salt_hash = Sha256::digest(salt.as_bytes());
            let conv = |v: i64| {
                u32::try_from(v)
                    .map_err(|_| Error::malformed("prelogin", "kdf parameters out of range"))
            };
            let params = Params::new(
                conv(p.memory_mb)? * 1024,
                conv(p.iterations)?,
                conv(p.parallelism)?,
                Some(32),
            )
            .map_err(|_| Error::malformed("prelogin", "kdf parameters out of range"))?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password, &salt_hash, &mut out)
                .map_err(|_| Error::malformed("prelogin", "kdf parameters out of range"))?;
        }
    }
    Ok(out)
}

/// The "master password hash" sent to the server: PBKDF2-SHA256(masterKey, salt = password, 1), base64.
pub(crate) fn hash_password(master_key: &[u8], password: &[u8]) -> Zeroizing<String> {
    let mut h = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(master_key, password, 1, &mut *h);
    Zeroizing::new(STANDARD.encode(*h))
}

/// HKDF-Expand (RFC 5869) with SHA-256; `prk` is used as is (Bitwarden skips Extract).
pub(crate) fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| Error::Decrypt("hkdf key size"))?;
    let mut out = Zeroizing::new(vec![0u8; length]);
    hk.expand(info, &mut out)
        .map_err(|_| Error::Decrypt("hkdf length"))?;
    Ok(out)
}

/// Turns the 32-byte master key into enc||mac (64 bytes).
pub(crate) fn stretch_master_key(master_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let enc = hkdf_expand(master_key, b"enc", 32)?;
    let mac = hkdf_expand(master_key, b"mac", 32)?;
    let mut out = Zeroizing::new(Vec::with_capacity(64));
    out.extend_from_slice(&enc);
    out.extend_from_slice(&mac);
    Ok(out)
}

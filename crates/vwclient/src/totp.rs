// Changed for Vaultwarden MCP in 2026 (see NOTICE): one lint setting, the number of the current period.

//! TOTP (RFC 6238) from an `otpauth://` URI or a bare base32 secret.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::Secret;

#[derive(Clone, Copy)]
enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

struct Spec {
    secret: Zeroizing<Vec<u8>>,
    algo: Algo,
    digits: u32,
    period: u64,
}

/// Computes the current code from an `otpauth://` URI or a bare base32 secret (RFC 6238) for the instant `now`.
///
/// Supports SHA1/SHA256/SHA512, 6 to 8 digits, any period from 1 to 3600 s. The seed is parsed from bytes and
/// never turned into a `String`. Steam Guard seeds (`steam://`) are not supported.
///
/// # Errors
/// [`Error::Unsupported`] for unknown parameters, [`Error::Decrypt`] for a malformed seed,
/// [`Error::NotFound`] for an empty one.
pub fn totp(seed: &[u8], now: SystemTime) -> Result<Secret> {
    let spec = parse_seed(seed)?;
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unsupported("time before epoch"))?
        .as_secs();
    Ok(spec.code(secs))
}

/// The number of the period that `now` falls into, and how long it still lasts. A site takes one code per period only.
///
/// # Errors
/// See [`totp`].
pub fn totp_step(seed: &[u8], now: SystemTime) -> Result<(u64, Duration)> {
    let period = parse_seed(seed)?.period;
    let t = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unsupported("time before epoch"))?;
    let step = t.as_secs() / period;
    Ok((step, Duration::from_secs((step + 1) * period) - t))
}

fn hmac_with<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Zeroizing<Vec<u8>> {
    // HMAC accepts a key of any length, so new_from_slice cannot fail here
    match <M as KeyInit>::new_from_slice(key) {
        Ok(mut m) => {
            m.update(msg);
            Zeroizing::new(m.finalize().into_bytes().to_vec())
        }
        Err(_) => Zeroizing::new(Vec::new()),
    }
}

impl Spec {
    fn code(&self, unix: u64) -> Secret {
        let ctr = (unix / self.period).to_be_bytes();
        let sum = match self.algo {
            Algo::Sha1 => hmac_with::<Hmac<Sha1>>(&self.secret, &ctr),
            Algo::Sha256 => hmac_with::<Hmac<Sha256>>(&self.secret, &ctr),
            Algo::Sha512 => hmac_with::<Hmac<Sha512>>(&self.secret, &ctr),
        };
        let off = usize::from(sum[sum.len() - 1] & 0x0f);
        let mut v =
            u32::from_be_bytes([sum[off], sum[off + 1], sum[off + 2], sum[off + 3]]) & 0x7fff_ffff;
        let modulus = 10u32.pow(self.digits);
        v %= modulus;
        let mut out = vec![b'0'; self.digits as usize];
        for slot in out.iter_mut().rev() {
            *slot = b'0' + u8::try_from(v % 10).unwrap_or(0);
            v /= 10;
        }
        Secret::new(out)
    }
}

fn has_prefix_fold(b: &[u8], p: &str) -> bool {
    b.len() >= p.len() && b[..p.len()].eq_ignore_ascii_case(p.as_bytes())
}

fn parse_seed(seed: &[u8]) -> Result<Spec> {
    let seed = seed.trim_ascii();
    let mut algo = Algo::Sha1;
    let mut digits = 6u32;
    let mut period = 30u64;
    #[allow(clippy::needless_late_init)] // kept as upstream
    let b32: Zeroizing<Vec<u8>>;
    if has_prefix_fold(seed, "otpauth://") {
        let q = match seed.iter().position(|c| *c == b'?') {
            Some(i) => &seed[i + 1..],
            None => return Err(Error::Decrypt("totp uri")),
        };
        let mut found = Zeroizing::new(Vec::new());
        for kv in q.split(|c| *c == b'&') {
            let (k, v) = match kv.iter().position(|c| *c == b'=') {
                Some(i) => (&kv[..i], &kv[i + 1..]),
                None => (kv, &kv[kv.len()..]),
            };
            let k = k.to_ascii_lowercase();
            match k.as_slice() {
                b"secret" => found = pct_decode(v),
                b"algorithm" => {
                    algo = match v.to_ascii_uppercase().as_slice() {
                        b"SHA1" => Algo::Sha1,
                        b"SHA256" => Algo::Sha256,
                        b"SHA512" => Algo::Sha512,
                        _ => return Err(Error::Unsupported("totp algorithm")),
                    }
                }
                b"digits" => {
                    digits = parse_uint(v)
                        .filter(|d| (6..=8).contains(d))
                        .ok_or(Error::Unsupported("totp digits"))?;
                }
                b"period" => {
                    period = parse_uint(v)
                        .filter(|p| (1..=3600).contains(p))
                        .map(u64::from)
                        .ok_or(Error::Unsupported("totp period"))?;
                }
                _ => {}
            }
        }
        b32 = found;
    } else if has_prefix_fold(seed, "steam://") {
        return Err(Error::Unsupported("steam totp"));
    } else {
        b32 = Zeroizing::new(seed.to_vec());
    }
    // normalize: drop spaces, dashes and padding, upper-case
    let mut norm = Zeroizing::new(Vec::with_capacity(b32.len()));
    for &c in b32.iter() {
        match c {
            b' ' | b'-' | b'=' | b'\t' | b'\n' | b'\r' => {}
            b'a'..=b'z' => norm.push(c - 32),
            _ => norm.push(c),
        }
    }
    if norm.is_empty() {
        return Err(Error::NotFound);
    }
    let secret = base32_decode(&norm).ok_or(Error::Decrypt("totp secret is not base32"))?;
    if secret.is_empty() {
        return Err(Error::Decrypt("totp secret is not base32"));
    }
    Ok(Spec {
        secret,
        algo,
        digits,
        period,
    })
}

fn parse_uint(v: &[u8]) -> Option<u32> {
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// RFC 4648 base32 without padding; trailing bits that do not fill a byte are ignored.
fn base32_decode(s: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8 + 1));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).ok()?);
            buf &= (1 << bits) - 1;
        }
    }
    // a lone 1, 3 or 6 trailing characters cannot come from a whole number of bytes
    if matches!(s.len() % 8, 1 | 3 | 6) {
        return None;
    }
    Some(out)
}

/// Decodes `%XX` and `+` in a query value.
fn pct_decode(v: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(v.len()));
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'%'
            && i + 2 < v.len()
            && let (Some(h), Some(l)) = (unhex(v[i + 1]), unhex(v[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(if v[i] == b'+' { b' ' } else { v[i] });
        i += 1;
    }
    out
}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

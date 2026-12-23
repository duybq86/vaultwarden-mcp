//! Bitwarden EncString: AES-256-CBC (types 0 and 2) and RSA-OAEP SHA-1 (type 4).

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, PrivateKey as RsaPrivateKey};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const AES_CBC_256: u8 = 0; // iv|ct, no MAC, 32-byte key
const AES_CBC_256_HMAC_SHA256: u8 = 2; // iv|ct|mac, 64-byte key (enc||mac)
const RSA_2048_OAEP_SHA1: u8 = 4; // ct

const BLOCK: usize = 16;

#[derive(Default)]
pub(crate) struct EncString {
    typ: u8,
    iv: Vec<u8>,
    ct: Vec<u8>,
    mac: Vec<u8>,
}

fn b64(s: &str) -> Result<Vec<u8>> {
    STANDARD.decode(s).map_err(|_| Error::Decrypt("bad base64"))
}

/// Parses `T.iv|ct|mac`. A string without the `T.` prefix is the legacy form: two parts mean type 0, three
/// parts mean type 2.
pub(crate) fn parse(s: &str) -> Result<EncString> {
    let raw = s.as_bytes();
    let (typ, body) = if raw.len() > 2 && raw[1] == b'.' && raw[0].is_ascii_digit() {
        (Some(raw[0] - b'0'), &s[2..])
    } else {
        (None, s)
    };
    let parts: Vec<&str> = body.split('|').collect();
    let typ = match typ {
        Some(t) => t,
        None => match parts.len() {
            2 => AES_CBC_256,
            3 => AES_CBC_256_HMAC_SHA256,
            _ => return Err(Error::Decrypt("bad format")),
        },
    };
    let mut es = EncString {
        typ,
        ..EncString::default()
    };
    match typ {
        AES_CBC_256 => {
            if parts.len() != 2 {
                return Err(Error::Decrypt("bad format"));
            }
            es.iv = b64(parts[0])?;
            es.ct = b64(parts[1])?;
        }
        AES_CBC_256_HMAC_SHA256 => {
            if parts.len() != 3 {
                return Err(Error::Decrypt("bad format"));
            }
            es.iv = b64(parts[0])?;
            es.ct = b64(parts[1])?;
            es.mac = b64(parts[2])?;
        }
        RSA_2048_OAEP_SHA1 => {
            if parts.is_empty() || parts.len() > 2 {
                // a second part, if any, is not used
                return Err(Error::Decrypt("bad format"));
            }
            es.ct = b64(parts[0])?;
        }
        _ => return Err(Error::Unsupported("enc string type")),
    }
    Ok(es)
}

impl EncString {
    pub(crate) fn is_aes_cbc_no_mac(&self) -> bool {
        self.typ == AES_CBC_256
    }
}

/// Decrypts an AES EncString (types 0 and 2). The MAC is checked in constant time before decryption.
pub(crate) fn decrypt(key: &[u8], s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let es = parse(s)?;
    let enc_key: &[u8] = match es.typ {
        AES_CBC_256 => {
            if key.len() != 32 {
                return Err(Error::Decrypt("key size"));
            }
            key
        }
        AES_CBC_256_HMAC_SHA256 => {
            if key.len() != 64 {
                return Err(Error::Decrypt("key size"));
            }
            let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&key[32..])
                .map_err(|_| Error::Decrypt("key size"))?;
            m.update(&es.iv);
            m.update(&es.ct);
            // verify_slice compares in constant time
            m.verify_slice(&es.mac)
                .map_err(|_| Error::Decrypt("mac mismatch"))?;
            &key[..32]
        }
        _ => return Err(Error::Unsupported("enc string type")),
    };
    if es.iv.len() != BLOCK || es.ct.is_empty() || es.ct.len() % BLOCK != 0 {
        return Err(Error::Decrypt("bad block size"));
    }
    let mut buf = Zeroizing::new(es.ct.clone());
    let dec = cbc::Decryptor::<Aes256>::new_from_slices(enc_key, &es.iv)
        .map_err(|_| Error::Decrypt("key"))?;
    let n = dec
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| Error::Decrypt("padding"))?
        .len();
    buf.truncate(n); // the tail stays in the spare capacity and is zeroed with the buffer
    Ok(buf)
}

/// RSA private key from PKCS#8 DER; zeroed on drop by the `rsa` crate.
pub(crate) fn parse_rsa_key(pkcs8: &[u8]) -> Result<RsaPrivateKey> {
    RsaPrivateKey::from_pkcs8_der(pkcs8).map_err(|_| Error::Decrypt("private key"))
}

/// Decrypts a type 4 EncString (RSA-OAEP SHA-1) with a parsed private key.
pub(crate) fn decrypt_rsa(key: &RsaPrivateKey, s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let es = parse(s)?;
    if es.typ != RSA_2048_OAEP_SHA1 {
        return Err(Error::Unsupported("enc string type"));
    }
    key.decrypt(Oaep::<Sha1>::new(), &es.ct)
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt("rsa"))
}

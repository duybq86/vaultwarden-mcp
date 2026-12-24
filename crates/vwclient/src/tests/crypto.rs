// Changed for Vaultwarden MCP in 2026 (see NOTICE): one test uses vectors made for this project.

//! Unit tests of the crypto layer on fixed vectors (port of crypto_test.go).

use std::time::{Duration, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::vectors::*;
use crate::kdf::{self, KdfParams, KdfType};
use crate::{Error, Secret, encstring, totp};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Vectors made for this project with Python (hashlib, argon2-cffi): the e-mail is normalized for PBKDF2, and Argon2id
/// takes a salt that is not an e-mail.
#[test]
fn password_hash_and_email_normalization() {
    let pw = b"vaultwarden-mcp made-up password";
    for email in [
        "made.up@example.test",
        "Made.UP@example.test",
        " made.up@example.test ",
    ] {
        let mk = kdf::derive_master_key(
            pw,
            &kdf::normalize_email(email),
            &KdfParams::pbkdf2(120_000),
        )
        .expect("kdf");
        assert_eq!(
            kdf::hash_password(&mk, pw).as_str(),
            "eDzsFMGBV7/cNXgrcnAvAWVqjotcsgLfXHWev3b6qGs=",
            "pbkdf2 {email:?}"
        );
    }
    let mk =
        kdf::derive_master_key(pw, "made-up salt", &KdfParams::argon2id(5, 48, 3)).expect("kdf");
    assert_eq!(
        kdf::hash_password(&mk, pw).as_str(),
        "oJnVz2F+D62w7n36DmOcM75uUFiQGGV0N+EJHMAmx4o="
    );
}

#[test]
fn kdf_independent_vectors() {
    let pw = b"correct horse battery staple";
    let email = kdf::normalize_email("Vector.User@Example.com ");
    let mk = kdf::derive_master_key(pw, &email, &KdfParams::pbkdf2(600_000)).expect("kdf");
    assert_eq!(*mk, hex(PBKDF2_MASTER_KEY), "pbkdf2 master key");
    assert_eq!(kdf::hash_password(&mk, pw).as_str(), PBKDF2_HASH);
    assert_eq!(
        *kdf::stretch_master_key(&mk).expect("stretch"),
        hex(STRETCHED),
        "hkdf stretch"
    );
    let amk = kdf::derive_master_key(pw, &email, &KdfParams::argon2id(3, 64, 4)).expect("kdf");
    assert_eq!(*amk, hex(ARGON_MASTER_KEY), "argon2id master key");
    assert_eq!(kdf::hash_password(&amk, pw).as_str(), ARGON_HASH);
}

/// RFC 5869 test case 1 (the Expand step only: Bitwarden uses the master key as PRK).
#[test]
fn hkdf_expand_rfc5869() {
    let prk = hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let want =
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
    assert_eq!(
        to_hex(&kdf::hkdf_expand(&prk, &info, 42).expect("hkdf")),
        want
    );
}

#[test]
fn kdf_bounds() {
    let bad = [
        KdfParams::pbkdf2(1),
        KdfParams::pbkdf2(500_000_000),
        KdfParams::pbkdf2(-5),
        KdfParams::argon2id(3, 4096, 4),
        KdfParams::argon2id(0, 64, 4),
        KdfParams::argon2id(3, 64, 0),
        KdfParams::argon2id(3, 64, 17),
        KdfParams {
            kind: KdfType::Other(7),
            iterations: 600_000,
            memory_mb: 0,
            parallelism: 0,
        },
    ];
    for p in bad {
        assert!(
            kdf::derive_master_key(b"x", "a@b", &p).is_err(),
            "{p:?} accepted"
        );
    }
    // the edges of the allowed range are accepted
    assert!(KdfParams::pbkdf2(5000).validate().is_ok());
    assert!(KdfParams::pbkdf2(10_000_000).validate().is_ok());
    assert!(KdfParams::argon2id(100, 1024, 16).validate().is_ok());
}

fn k64() -> Vec<u8> {
    (0..64u8).collect()
}

#[test]
fn enc_string_decrypt() {
    let k = k64();
    let got = encstring::decrypt(&k, ENC2).expect("type 2");
    assert_eq!(got.as_slice(), PLAIN.as_bytes());
    let got = encstring::decrypt(&k[32..], ENC0).expect("type 0");
    assert_eq!(got.as_slice(), PLAIN.as_bytes());

    // wrong key: MAC fails
    let mut wrong = k.clone();
    wrong[40] ^= 1;
    assert!(matches!(
        encstring::decrypt(&wrong, ENC2),
        Err(Error::Decrypt(_))
    ));

    // tampered ciphertext, iv, mac: each is a MAC failure
    let body = ENC2.strip_prefix("2.").expect("prefix");
    let parts: Vec<&str> = body.split('|').collect();
    for i in 0..3 {
        let mut raw = STANDARD.decode(parts[i]).expect("b64");
        raw[0] ^= 0x80;
        let mut p: Vec<String> = parts.iter().map(|s| (*s).to_owned()).collect();
        p[i] = STANDARD.encode(raw);
        let s = format!("2.{}", p.join("|"));
        assert!(
            matches!(encstring::decrypt(&k, &s), Err(Error::Decrypt(_))),
            "tamper part {i}"
        );
    }

    // malformed input never panics and never decrypts
    for s in [
        "",
        "2.",
        "2.a|b",
        "2.!!!|!!!|!!!",
        "9.abc",
        "x",
        "2.AAAA|AAAA|AAAA",
        "0.AAAA",
        "2.\u{0}|",
        "é.a|b|c",
    ] {
        assert!(encstring::decrypt(&k, s).is_err(), "{s:?} accepted");
    }
    // key size mismatch
    assert!(matches!(
        encstring::decrypt(&k[..32], ENC2),
        Err(Error::Decrypt(_))
    ));
    assert!(matches!(
        encstring::decrypt(&k, ENC0),
        Err(Error::Decrypt(_))
    ));
    // legacy form without the "T." prefix
    let legacy = encstring::decrypt(&k, body).expect("legacy 3-part");
    assert_eq!(legacy.as_slice(), PLAIN.as_bytes());
    // a bad padding byte behind a valid MAC does not decrypt either: ENC0 has no MAC, flip the last ct byte
    let mut raw0: Vec<&str> = ENC0
        .strip_prefix("0.")
        .expect("prefix")
        .split('|')
        .collect();
    let mut ct = STANDARD.decode(raw0[1]).expect("b64");
    let last = ct.len() - 1;
    ct[last] ^= 0xff;
    let tampered = STANDARD.encode(ct);
    raw0[1] = &tampered;
    let _ = encstring::decrypt(&k[32..], &format!("0.{}", raw0.join("|")))
        .map(|v| assert_ne!(v.as_slice(), PLAIN.as_bytes()));
}

#[test]
fn rsa_enc_string() {
    let der = STANDARD.decode(RSA_PRIV).expect("b64");
    let key = encstring::parse_rsa_key(&der).expect("pkcs8");
    let got = encstring::decrypt_rsa(&key, RSA_CT).expect("rsa");
    assert_eq!(to_hex(&got), RSA_PLAIN);
    assert!(
        encstring::decrypt_rsa(&key, "4.AAAA").is_err(),
        "garbage accepted"
    );
    assert!(
        encstring::decrypt_rsa(&key, ENC2).is_err(),
        "wrong type accepted"
    );
    assert!(encstring::parse_rsa_key(b"not der").is_err());
}

fn b32(s: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &c in s {
        buf = buf << 8 | u32::from(c);
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub(super) fn b32_of(s: &str) -> String {
    b32(s.as_bytes())
}

fn at(unix: u64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_secs(unix)
}

/// RFC 6238 appendix B vectors (8 digits) for all three algorithms.
#[test]
fn totp_rfc6238() {
    let seeds = [
        ("SHA1", "12345678901234567890"),
        ("SHA256", "12345678901234567890123456789012"),
        (
            "SHA512",
            "1234567890123456789012345678901234567890123456789012345678901234",
        ),
    ];
    let cases: [(u64, &str, &str); 12] = [
        (59, "SHA1", "94287082"),
        (59, "SHA256", "46119246"),
        (59, "SHA512", "90693936"),
        (1_111_111_109, "SHA1", "07081804"),
        (1_111_111_109, "SHA256", "68084774"),
        (1_111_111_109, "SHA512", "25091201"),
        (1_234_567_890, "SHA1", "89005924"),
        (1_234_567_890, "SHA256", "91819424"),
        (1_234_567_890, "SHA512", "93441116"),
        (20_000_000_000, "SHA1", "65353130"),
        (20_000_000_000, "SHA256", "77737706"),
        (20_000_000_000, "SHA512", "47863826"),
    ];
    for (unix, algo, want) in cases {
        let seed = seeds.iter().find(|s| s.0 == algo).expect("seed").1;
        let uri = format!(
            "otpauth://totp/x:y?secret={}&algorithm={algo}&digits=8&period=30&issuer=x",
            b32_of(seed).to_lowercase()
        );
        let got = totp(uri.as_bytes(), at(unix)).expect("totp");
        assert_eq!(got.expose(), want.as_bytes(), "{algo} @{unix}");
    }
}

#[test]
fn totp_forms() {
    let seed = b32_of("12345678901234567890");
    // bare base32: lower case, spaces, padding are tolerated; default 6 digits, SHA1, 30 s
    let spaced = format!("{} {}====", &seed[..4], &seed[4..]);
    let uri = format!("otpauth://totp/a?secret={seed}");
    for input in [seed.clone(), seed.to_lowercase(), spaced, uri] {
        let got = totp(input.as_bytes(), at(59)).expect("totp");
        assert_eq!(got.expose(), b"287082", "{input:?}");
    }
    // period 60: T=59 falls into counter 0, the same code as at second 0
    let u60 = format!("otpauth://totp/a?secret={seed}&period=60");
    assert_eq!(
        totp(u60.as_bytes(), at(0)).expect("a"),
        totp(u60.as_bytes(), at(59)).expect("b"),
        "period 60 ignored"
    );
    for input in [
        String::new(),
        "steam://ABC".into(),
        "otpauth://totp/a".into(),
        "otpauth://totp/a?secret=!!!".into(),
        format!("otpauth://totp/a?secret={seed}&digits=9"),
        format!("otpauth://totp/a?secret={seed}&algorithm=MD5"),
        format!("otpauth://totp/a?secret={seed}&period=0"),
        "A".into(),
    ] {
        assert!(
            totp(input.as_bytes(), at(59)).is_err(),
            "{input:?} accepted"
        );
    }
    // percent-encoded secret in the URI, upper-case scheme
    let enc = format!("OTPAUTH://totp/a?SECRET={}%3D%3D", seed);
    assert_eq!(
        totp(enc.as_bytes(), at(59)).expect("pct").expose(),
        b"287082"
    );
}

#[test]
fn secret_never_prints() {
    #[derive(serde::Serialize, Debug)]
    struct Boxed {
        s: Secret,
    }
    let s = Secret::from("hunter2-VALUE");
    let b = Boxed { s: s.clone() };
    let mut out = vec![
        format!("{s}"),
        format!("{s:?}"),
        format!("{s:#?}"),
        format!("{b:?}"),
        format!("{b:#?}"),
    ];
    out.push(serde_json::to_string(&b).expect("json"));
    out.push(serde_json::to_string(&s).expect("json"));
    for o in &out {
        assert!(
            !o.contains("hunter2") && !o.to_lowercase().contains("68756e74"),
            "leak: {o}"
        );
        assert!(o.contains("REDACTED"), "{o}");
    }
    let mut s = s;
    s.wipe();
    assert!(s.is_empty());
    // equality does not need the value to be exposed
    assert_eq!(Secret::from("a"), Secret::from("a"));
    assert_ne!(Secret::from("a"), Secret::from("b"));
}

#[test]
fn errors_have_no_values() {
    use crate::{ServerError, ServerErrorKind};
    let errs: Vec<Error> = vec![
        Error::Locked,
        Error::NotSynced,
        Error::NotFound,
        Error::Ambiguous,
        Error::TwoFactorRequired {
            providers: vec![crate::TwoFactorProvider::AUTHENTICATOR],
        },
        Error::AuthFailed,
        Error::Server(ServerError {
            op: "sync",
            kind: ServerErrorKind::Status(500),
        }),
        Error::Decrypt("mac mismatch"),
        Error::BadSession,
    ];
    for e in &errs {
        let t = format!("{e} {e:?}");
        assert!(!t.contains("sample-item"), "{t}");
    }
    assert_eq!(
        ServerError {
            op: "sync",
            kind: ServerErrorKind::Status(502)
        }
        .status(),
        Some(502)
    );
}

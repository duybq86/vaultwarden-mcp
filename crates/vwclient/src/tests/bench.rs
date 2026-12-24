// Changed for Vaultwarden MCP in 2026 (see NOTICE): new field.

//! Simple measurements. Run: `cargo test -p vwclient --release -- --ignored --nocapture bench_`
//!
//! Unlock cost is the KDF: it is what the user waits for. Network time comes on top.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use super::kit::*;
use crate::kdf::{self, KdfParams};
use crate::session::{ApiCipher, ApiField, ApiLogin, Session, Tokens};
use crate::{Client, Config, encstring};

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    v[v.len() / 2]
}

fn time<F: FnMut()>(label: &str, runs: usize, mut f: F) {
    f(); // warm-up
    let mut t = Vec::new();
    for _ in 0..runs {
        let t0 = Instant::now();
        f();
        t.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let min = t.iter().copied().fold(f64::MAX, f64::min);
    eprintln!(
        "BENCH {label}: median {:.3} ms, min {min:.3} ms ({runs} runs)",
        median(t)
    );
}

fn bench_unlock_kdf(label: &str, kdf: KdfParams) {
    let a = Account::new("bench@example.test", "bench-master-pw", kdf);
    time(label, 5, || {
        let mk = kdf::derive_master_key(&a.password, "bench@example.test", &kdf).expect("kdf");
        let _ = kdf::hash_password(&mk, &a.password);
        let k = kdf::stretch_master_key(&mk).expect("stretch");
        let uk = encstring::decrypt(&k, &a.enc_key).expect("decrypt");
        assert_eq!(uk.len(), 64);
    });
}

#[test]
#[ignore = "benchmark"]
fn bench_unlock_kdf_pbkdf2_600k() {
    bench_unlock_kdf("Unlock KDF PBKDF2 600000", KdfParams::pbkdf2(600_000));
}

#[test]
#[ignore = "benchmark"]
fn bench_unlock_kdf_argon2id() {
    bench_unlock_kdf(
        "Unlock KDF Argon2id 64MiB t3 p4",
        KdfParams::argon2id(3, 64, 4),
    );
}

/// A synced client with `n` personal items, every tenth with an item key.
fn vault_with(n: usize) -> (Client, crate::ItemRef) {
    let a = Account::new(
        "bench@example.test",
        "bench-master-pw",
        KdfParams::pbkdf2(5000),
    );
    let c = Client::new(Config::new("http://127.0.0.1:1")).expect("client");
    let s = Arc::new(Session::new(
        "bench@example.test".into(),
        a.kdf,
        "dev".into(),
        a.user_key.clone(),
        String::new(),
        Tokens {
            access: None,
            refresh: None,
            expires: std::time::UNIX_EPOCH,
            client_id: String::new(),
            client_secret: None,
            dirty: false,
            dead: false,
        },
    ));
    {
        let mut guard = s.data_mut();
        let d = &mut *guard;
        for i in 0..n {
            let it = Item {
                name: format!("item-{i:04}"),
                user: "u".into(),
                pass: "p-VALUE".into(),
                uris: vec!["https://x.example.test".into()],
                fields: vec![field("token", "t-VALUE", 1)],
                item_key: i % 10 == 0,
                ..Item::default()
            };
            let m = it.json(&a.user_key);
            let sv = |v: &serde_json::Value| v.as_str().map(str::to_owned);
            let fields = m["fields"]
                .as_array()
                .expect("fields")
                .iter()
                .map(|f| ApiField {
                    name: sv(&f["name"]),
                    value: sv(&f["value"]),
                    kind: 1,
                })
                .collect();
            let ci = ApiCipher {
                id: i.to_string(),
                organization_id: None,
                folder_id: None,
                kind: 1,
                name: sv(&m["name"]),
                notes: None,
                key: sv(&m["key"]),
                data: None,
                deleted_date: None,
                fields: Some(fields),
                ssh_key: None,
                login: Some(ApiLogin {
                    fido2: None,
                    username: None,
                    password: sv(&m["login"]["password"]),
                    totp: None,
                    uris: None,
                }),
            };
            d.by_id.insert(ci.id.clone(), d.ciphers.len());
            d.ciphers.push(ci);
        }
        d.synced = true;
        d.org_keys = HashMap::new();
    }
    let e = 0;
    c.install(s, e).expect("install");
    let r = c.find_one(&format!("item-{:04}", n - 1)).expect("find");
    (c, r)
}

/// Resolve on a known ref: decrypts the item key (if any), the field names and one value.
#[test]
#[ignore = "benchmark"]
fn bench_resolve() {
    let (c, r) = vault_with(1000);
    time("Resolve (known ref, 1000-item vault)", 2000, || {
        let s = c.resolve(&r, "token").expect("resolve");
        assert!(!s.is_empty());
    });
}

/// resolve_name in a vault of 1000 items: the lookup decrypts every name (nothing is cached in plaintext).
#[test]
#[ignore = "benchmark"]
fn bench_resolve_name_1000_items() {
    let (c, _) = vault_with(1000);
    time("ResolveName (1000 items)", 200, || {
        let (s, _) = c.resolve_name("item-0999", "password").expect("resolve");
        assert!(!s.is_empty());
    });
}

#[test]
#[ignore = "benchmark"]
fn bench_totp() {
    let seed = b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    time("TOTP", 20000, || {
        let s = crate::totp(seed, std::time::SystemTime::now()).expect("totp");
        assert_eq!(s.len(), 6);
    });
}

// Changed for Vaultwarden MCP in 2026 (see NOTICE): two more refusals.

//! Integration tests against a real Vaultwarden in a throwaway instance (port of integration_test.go). They run
//! only when `VWCLIENT_TEST_URL` is set (for example `http://127.0.0.1:18080` through `kubectl port-forward` to a
//! temporary pod with `SIGNUPS_ALLOWED=true` and no SMTP); otherwise they are skipped. Each test registers its
//! own accounts with random e-mail addresses, so the same instance can be reused. Start the instance with
//! `LOGIN_RATELIMIT_MAX_BURST=100000 LOGIN_RATELIMIT_SECONDS=1`, or the tests run into 429.

use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value, json};

use super::kit::*;
use crate::{
    Client, Config, Credentials, Error, KdfParams, TwoFactorAnswer, TwoFactorPrompt,
    TwoFactorProvider,
};

fn client(srv: &Real) -> Client {
    let mut cfg = Config::new(srv.base.clone());
    cfg.timeout = Duration::from_secs(60);
    Client::new(cfg).expect("client")
}

/// The data set used by the end-to-end and the differential tests; names and values are fixed.
pub fn standard_items(org_id: &str, coll: &str) -> Vec<Item> {
    vec![
        Item {
            name: "test-item".into(),
            notes: "note-VALUE ✓".into(),
            user: "alice@example.test".into(),
            pass: "pw-VALUE-1 \"quoted\" ü".into(),
            uris: vec![
                "https://app.example.test:8443/login".into(),
                "https://other.example.test".into(),
            ],
            fields: vec![
                field("token", "tok-VALUE", 1),
                field("password", "custom-pw-VALUE", 0),
                field("flag", "true", 2),
                field("dup", "a", 0),
                field("dup", "b", 0),
            ],
            ..Item::default()
        },
        Item {
            name: "with-item-key".into(),
            user: "bob".into(),
            pass: "pw-ik".into(),
            item_key: true,
            fields: vec![field("api", "ik-VALUE", 1)],
            ..Item::default()
        },
        Item {
            totp:
                "otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&algorithm=SHA256"
                    .into(),
            ..Item::login("totp-item", "x")
        },
        Item {
            totp: "gezd gnbv gy3t qojq".into(),
            ..Item::login("totp-bare", "x")
        },
        Item {
            kind: 2,
            name: "a-note".into(),
            notes: "secure note body".into(),
            ..Item::default()
        },
        Item::login("dup-name", "1"),
        Item::login("dup-name", "2"),
        Item {
            deleted: true,
            ..Item::login("trashed", "gone")
        },
        Item {
            org_id: org_id.into(),
            collection_ids: vec![coll.into()],
            fields: vec![field("k", "org-field", 1)],
            ..Item::login("org-item", "org-pw")
        },
        Item {
            org_id: org_id.into(),
            collection_ids: vec![coll.into()],
            item_key: true,
            ..Item::login("org-item-key", "org-pw-ik")
        },
    ]
}

/// (item, field, value) triples every correct client must read from `standard_items`.
pub const EXPECTED: &[(&str, &str, &str)] = &[
    ("test-item", "password", "pw-VALUE-1 \"quoted\" ü"),
    ("test-item", "username", "alice@example.test"),
    ("test-item", "notes", "note-VALUE ✓"),
    ("test-item", "uri", "https://app.example.test:8443/login"),
    ("test-item", "token", "tok-VALUE"),
    ("test-item", "field:password", "custom-pw-VALUE"),
    ("test-item", "flag", "true"),
    ("with-item-key", "password", "pw-ik"),
    ("with-item-key", "api", "ik-VALUE"),
    ("a-note", "notes", "secure note body"),
    ("org-item", "password", "org-pw"),
    ("org-item", "k", "org-field"),
    ("org-item-key", "password", "org-pw-ik"),
];

/// Registers an account with the standard items and an organization; returns the account.
pub async fn seed(srv: &Real, kdf: KdfParams, pw: &str) -> (Account, String) {
    let mut a = Account::new(&rand_email(), pw, kdf);
    srv.register(&a).await;
    let tok = srv.token(&mut a).await;
    let (org_id, org_key, coll) = srv.create_org(&tok, &a, "Test Org").await;
    for it in standard_items(&org_id, &coll) {
        srv.create_item(&tok, &a, &it, &org_key).await;
    }
    (a, org_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn integration_end_to_end() {
    let Some(srv) = real_server() else {
        eprintln!("skipped: VWCLIENT_TEST_URL is not set");
        return;
    };
    for (name, kdf) in [
        ("pbkdf2", KdfParams::pbkdf2(600_000)),
        ("argon2id", KdfParams::argon2id(3, 64, 4)),
    ] {
        let (a, org_id) = seed(&srv, kdf, "integration-master-pw-ß-é").await;

        // fresh client: the real scenario
        let c = client(&srv);
        let t0 = Instant::now();
        c.unlock(a.creds()).await.expect("unlock");
        eprintln!("[{name}] unlock: {:?}", t0.elapsed());
        let t0 = Instant::now();
        c.sync().await.expect("sync");
        eprintln!("[{name}] sync: {:?}, {:?}", t0.elapsed(), c.stats());
        let st = c.stats();
        assert_eq!(
            (st.items, st.organizations, st.skipped),
            (9, 1, 0),
            "{name}: stats {st:?}"
        );

        let t0 = Instant::now();
        for (n, f, v) in EXPECTED {
            assert_eq!(resolve(&c, n, f), *v, "{name}: {n}/{f}");
        }
        eprintln!(
            "[{name}] resolve x{} (find+decrypt): {:?}",
            EXPECTED.len(),
            t0.elapsed()
        );

        for (n, f, want) in [
            ("test", "password", "NotFound"),
            ("trashed", "password", "NotFound"),
            ("dup-name", "password", "Ambiguous"),
            ("test-item", "dup", "Ambiguous"),
            ("test-item", "absent", "NotFound"),
        ] {
            let e = c.resolve_name(n, f).expect_err(n);
            assert_eq!(format!("{e:?}"), want, "{name}: {n}/{f}");
        }
        assert_eq!(c.find_one("org-item").expect("org").org_id, Some(org_id));
        let sref = c.find_one("test-item").expect("find");
        assert_eq!(
            sref.hosts(),
            vec![
                "app.example.test:8443".to_owned(),
                "other.example.test".to_owned()
            ]
        );

        // TOTP codes from the server-side stored seeds; the SHA256/8-digit form and the bare form
        assert_eq!(resolve(&c, "totp-item", "totp").len(), 8);
        assert_eq!(resolve(&c, "totp-bare", "totp").len(), 6);

        // token refresh against the real server
        let s = c.session().expect("session");
        c.access_token(&s, true).await.expect("refresh");
        c.sync().await.expect("sync after refresh");

        // Lock: keys wiped, everything answers Locked
        let uk = s.data().user_key.clone().expect("uk");
        c.lock();
        assert!(uk.is_all_zero_and_wiped(), "user key not wiped");
        assert!(matches!(
            c.resolve_name("test-item", "password"),
            Err(Error::Locked)
        ));

        // wrong master password on the real server
        let bad = Credentials::new(a.email.clone(), "wrong");
        assert!(
            matches!(c.unlock(bad).await, Err(Error::AuthFailed)),
            "{name}: wrong password"
        );
        let nobody = Credentials::new(format!("no-{}", a.email), "wrong");
        assert!(
            matches!(c.unlock(nobody).await, Err(Error::AuthFailed)),
            "{name}: no such account"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn integration_two_factor_and_api_key() {
    let Some(srv) = real_server() else {
        eprintln!("skipped: VWCLIENT_TEST_URL is not set");
        return;
    };
    let mut a = Account::new(
        &rand_email(),
        "integration-2fa-pw",
        KdfParams::pbkdf2(600_000),
    );
    srv.register(&a).await;
    let tok = srv.token(&mut a).await;
    srv.create_item(&tok, &a, &Item::login("test-item", "pw-2fa"), &[])
        .await;

    // API key first (before 2FA is on)
    let ak: Value = serde_json::from_str(
        &srv.ok(
            "POST",
            "/api/accounts/api-key",
            &tok,
            Some(&json!({"masterPasswordHash": a.hash})),
        )
        .await,
    )
    .expect("json");
    let api_key = ak["apiKey"].as_str().expect("api key").to_owned();

    // enable the authenticator
    let raw: Value = serde_json::from_str(
        &srv.ok(
            "POST",
            "/api/two-factor/get-authenticator",
            &tok,
            Some(&json!({"masterPasswordHash": a.hash})),
        )
        .await,
    )
    .expect("json");
    // Vaultwarden 1.37: {"authenticator":{"enabled","key"},"userVerificationToken":...}
    let key = raw["authenticator"]["key"]
        .as_str()
        .or_else(|| raw["key"].as_str())
        .expect("authenticator key")
        .to_owned();
    let uvt = raw["userVerificationToken"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let code = crate::totp(key.as_bytes(), SystemTime::now()).expect("totp");
    srv.ok("PUT", "/api/two-factor/authenticator", &tok, Some(&json!({"key": key, "token": code.expose_str().expect("utf8"), "userVerificationToken": uvt}))).await;

    let c = client(&srv);
    let err = c.unlock(a.creds()).await.expect_err("without prompt");
    assert!(matches!(err, Error::TwoFactorRequired { .. }), "{err:?}");
    let k2 = key.clone();
    let prompt = TwoFactorPrompt::new(move |_| {
        let k = k2.clone();
        async move {
            // Vaultwarden rejects a code of an already used time step; the next step is inside its drift window
            let code = crate::totp(k.as_bytes(), SystemTime::now() + Duration::from_secs(30))
                .map_err(|e| Box::new(e) as crate::PromptError)?;
            Ok(TwoFactorAnswer {
                provider: TwoFactorProvider::AUTHENTICATOR,
                code,
            })
        }
    });
    c.unlock(a.creds().with_two_factor(prompt))
        .await
        .expect("with prompt");
    c.sync().await.expect("sync");
    assert_eq!(resolve(&c, "test-item", "password"), "pw-2fa");
    c.lock();
    let wrong = TwoFactorPrompt::new(|_| async {
        Ok(TwoFactorAnswer {
            provider: TwoFactorProvider::AUTHENTICATOR,
            code: "000000".into(),
        })
    });
    assert!(
        matches!(
            c.unlock(a.creds().with_two_factor(wrong)).await,
            Err(Error::AuthFailed)
        ),
        "wrong code"
    );

    // API-key login with 2FA enabled
    let ck = a
        .creds()
        .with_api_key(format!("user.{}", a.id), api_key.clone());
    c.unlock(ck.clone()).await.expect("api key login");
    c.sync().await.expect("sync");
    assert_eq!(
        resolve(&c, "test-item", "password"),
        "pw-2fa",
        "api key resolve"
    );
    c.session().expect("session").tokens().expires = SystemTime::now() - Duration::from_secs(60);
    c.sync().await.expect("api key re-login");
    c.lock();
    let bad = a.creds().with_api_key(format!("user.{}", a.id), "wrong");
    assert!(
        matches!(c.unlock(bad).await, Err(Error::AuthFailed)),
        "wrong api key"
    );
    for id in ["user.00000000-0000-4000-8000-000000000000", "user"] {
        let r = c.unlock(a.creds().with_api_key(id, "wrong")).await;
        assert!(matches!(r, Err(Error::AuthFailed)), "client id {id}: {r:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn integration_session_export_restore() {
    let Some(srv) = real_server() else {
        eprintln!("skipped: VWCLIENT_TEST_URL is not set");
        return;
    };
    let mut a = Account::new(
        &rand_email(),
        "integration-session-pw",
        KdfParams::pbkdf2(600_000),
    );
    srv.register(&a).await;
    let tok = srv.token(&mut a).await;
    srv.create_item(
        &tok,
        &a,
        &Item {
            fields: vec![field("token", "tok-session", 1)],
            ..Item::login("test-item", "pw-session")
        },
        &[],
    )
    .await;

    let c = client(&srv);
    c.unlock(a.creds()).await.expect("unlock");
    let blob = c.export_session().expect("export");
    c.lock();

    // a new client, no password, no KDF
    let c2 = client(&srv);
    let t0 = Instant::now();
    c2.unlock_from_session(blob.expose())
        .await
        .expect("restore");
    eprintln!("unlock_from_session: {:?}", t0.elapsed());
    c2.sync().await.expect("sync");
    assert_eq!(resolve(&c2, "test-item", "token"), "tok-session");
    eprintln!(
        "refresh token rotated by the server: {}",
        c2.session_dirty()
    );
    c2.lock();

    // whether the first blob still works depends on refresh-token rotation of the server (logged, not asserted)
    let c3 = client(&srv);
    let r = c3.unlock_from_session(blob.expose()).await;
    eprintln!("second restore from the same blob: {r:?}");
    assert!(
        r.is_ok() || matches!(r, Err(Error::AuthFailed)),
        "unexpected: {r:?}"
    );
    c3.lock();

    // master password changed on the server: any older state must be refused
    let c4 = client(&srv);
    c4.unlock(a.creds()).await.expect("unlock");
    let blob4 = c4.export_session().expect("export");
    let tok4 = {
        let s = c4.session().expect("session");
        let t = s.tokens();
        String::from_utf8(
            t.access
                .as_ref()
                .expect("access")
                .bytes()
                .expect("alive")
                .to_vec(),
        )
        .expect("utf8")
    };
    let mk_new = crate::kdf::derive_master_key(
        b"changed-password",
        &crate::kdf::normalize_email(&a.email),
        &a.kdf,
    )
    .expect("kdf");
    srv.ok(
        "POST",
        "/api/accounts/password",
        &tok4,
        Some(&json!({
            "masterPasswordHash": a.hash,
            "newMasterPasswordHash": crate::kdf::hash_password(&mk_new, b"changed-password").as_str(),
            "masterPasswordHint": null,
            "key": enc_bytes(&crate::kdf::stretch_master_key(&mk_new).expect("stretch"), &a.user_key),
        })),
    )
    .await;
    c4.lock();
    let c5 = client(&srv);
    let r = c5.unlock_from_session(blob4.expose()).await;
    assert!(
        matches!(r, Err(Error::AuthFailed)),
        "after password change: {r:?}"
    );
    assert!(!c5.is_unlocked(), "unlocked after password change");
}

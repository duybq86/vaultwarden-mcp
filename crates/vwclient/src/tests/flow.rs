// Changed for Vaultwarden MCP in 2026 (see NOTICE): new field.

//! Client scenarios against the in-process fake server (port of client_test.go and session_test.go).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

use super::kit::*;
use crate::{
    Client, Config, Credentials, Error, ItemType, KdfParams, ServerErrorKind, SyncStats,
    TwoFactorAnswer, TwoFactorPrompt, TwoFactorProvider,
};

fn is_server(e: &Error) -> bool {
    matches!(e, Error::Server(_))
}

#[tokio::test]
async fn flow_and_fields() {
    let (f, a) = fake_with_data().await;
    let c = unlock_sync(&f, &a).await;
    assert_eq!(
        c.stats(),
        SyncStats {
            items: 9,
            organizations: 1,
            skipped: 0
        }
    );
    let want = [
        ("test-item", "password", "pw-VALUE-1"),
        ("test-item", "username", "alice"),
        ("test-item", "login", "alice"),
        ("test-item", "Password ", "pw-VALUE-1"),
        ("test-item", "notes", "note-VALUE"),
        ("test-item", "uri", "https://app.example.test:8443/login"),
        ("test-item", "token", "tok-VALUE"),
        ("test-item", "field:token", "tok-VALUE"),
        ("test-item", "field:password", "custom-pw-VALUE"),
        ("test-item", "flag", "true"),
        ("with-item-key", "password", "pw-ik"),
        ("with-item-key", "api", "ik-VALUE"),
        ("a-note", "notes", "secure note body"),
        ("org-item", "password", "org-pw"),
        ("org-item", "k", "org-field"),
        ("Spike-Broker-Test", "password", "case-different"),
    ];
    for (n, fld, v) in want {
        assert_eq!(resolve(&c, n, fld), v, "{n}/{fld}");
    }
    // metadata
    let r = c.find_one("test-item").expect("find");
    assert_eq!(
        (r.kind, r.org_id.clone(), r.uris.len()),
        (ItemType::Login, None, 2)
    );
    assert_eq!(
        r.hosts(),
        vec![
            "app.example.test:8443".to_owned(),
            "other.example.test".to_owned()
        ]
    );
    let org_id = f.st().orgs[0].id.clone();
    assert_eq!(c.find_one("org-item").expect("org").org_id, Some(org_id));
    assert_eq!(c.find_one("a-note").expect("note").kind, ItemType::Note);
    // exactness, deleted, ambiguity
    assert!(
        matches!(c.find_exact("test"), Err(Error::NotFound)),
        "substring matched"
    );
    assert!(
        matches!(c.find_exact("trashed"), Err(Error::NotFound)),
        "deleted item found"
    );
    assert_eq!(c.find_exact("dup-name").expect("dup").len(), 2);
    assert!(matches!(c.find_one("dup-name"), Err(Error::Ambiguous)));
    // field errors
    for (n, fld, err) in [
        ("test-item", "dup", "Ambiguous"),
        ("test-item", "linked", "NotFound"),
        ("test-item", "nope", "NotFound"),
        ("test-item", "field:", "NotFound"),
        ("a-note", "password", "NotFound"),
        ("a-note", "totp", "NotFound"),
        ("with-item-key", "uri", "NotFound"),
    ] {
        let e = c.resolve_name(n, fld).expect_err(&format!("{n}/{fld}"));
        assert_eq!(format!("{e:?}"), err, "{n}/{fld}");
    }
    // stale ref
    let stale = crate::ItemRef {
        id: "x".into(),
        name: "x".into(),
        kind: ItemType::Login,
        org_id: None,
        uris: vec![],
        uri_rules: vec![],
    };
    assert!(matches!(
        c.resolve(&stale, "password"),
        Err(Error::NotFound)
    ));
    // TOTP: 8 digits, equals the independent computation for the same instant (window may roll over: retry once)
    let mut ok = false;
    for _ in 0..2 {
        let got = resolve(&c, "totp-item", "totp");
        let ex = crate::totp(
            b"otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
            SystemTime::now(),
        )
        .expect("totp");
        if got.as_bytes() == ex.expose() && got.len() == 8 {
            ok = true;
            break;
        }
    }
    assert!(ok, "totp mismatch");
}

#[tokio::test]
async fn lock_wipes_everything() {
    let (f, a) = fake_with_data().await;
    let c = unlock_sync(&f, &a).await;
    let s = c.session().expect("session");
    let org_id = f.st().orgs[0].id.clone();
    let (uk, ok, acc, rt) = {
        let d = s.data();
        let t = s.tokens();
        (
            d.user_key.clone().expect("uk"),
            d.org_keys.get(&org_id).cloned().expect("org key"),
            t.access.clone().expect("access"),
            t.refresh.clone().expect("refresh"),
        )
    };
    let (sec, _) = c.resolve_name("test-item", "password").expect("resolve");
    c.lock();
    for (name, k) in [
        ("user key", &uk),
        ("org key", &ok),
        ("access token", &acc),
        ("refresh token", &rt),
    ] {
        assert!(k.is_all_zero_and_wiped(), "{name} not wiped");
    }
    assert!(!c.is_unlocked());
    assert_eq!(c.stats(), SyncStats::default());
    assert!(s.data().ciphers.is_empty());
    assert!(matches!(c.find_exact("x"), Err(Error::Locked)));
    assert!(matches!(
        c.resolve(&c_ref(), "password"),
        Err(Error::Locked)
    ));
    assert!(matches!(c.sync().await, Err(Error::Locked)));
    assert!(matches!(c.export_session(), Err(Error::Locked)));
    assert_eq!(sec.expose(), b"pw-VALUE-1", "caller secret damaged by Lock"); // a Secret the caller holds is the caller's to wipe
    c.lock(); // idempotent
}

fn c_ref() -> crate::ItemRef {
    crate::ItemRef {
        id: "1".into(),
        name: "1".into(),
        kind: ItemType::Login,
        org_id: None,
        uris: vec![],
        uri_rules: vec![],
    }
}

#[tokio::test]
async fn unlock_replaces_and_wipes_previous_session() {
    let (f, a) = fake_with_data().await;
    let c = unlock_sync(&f, &a).await;
    let old = c.session().expect("session");
    let uk = old.data().user_key.clone().expect("uk");
    c.unlock(a.creds()).await.expect("second unlock");
    assert!(uk.is_all_zero_and_wiped(), "previous session not wiped");
    assert!(
        matches!(c.find_exact("x"), Err(Error::NotSynced)),
        "new session has no vault yet"
    );
}

#[tokio::test]
async fn auth_failures() {
    let (f, a) = fake_with_data().await;
    let c = f.client();
    let bad = Credentials::new(a.email.clone(), "wrong");
    assert!(
        matches!(c.unlock(bad).await, Err(Error::AuthFailed)),
        "wrong password"
    );
    assert!(!c.is_unlocked());
    assert!(
        matches!(
            c.unlock(Credentials::new(a.email.clone(), "")).await,
            Err(Error::AuthFailed)
        ),
        "empty password"
    );
    assert!(
        matches!(
            c.unlock(Credentials::new("  ", "x")).await,
            Err(Error::AuthFailed)
        ),
        "empty e-mail"
    );
    assert!(matches!(c.sync().await, Err(Error::Locked)));
    // find before sync
    c.unlock(a.creds()).await.expect("unlock");
    assert!(matches!(c.find_exact("x"), Err(Error::NotSynced)));
    c.lock();
    // upper-case and padded e-mail logs in the same account
    c.unlock(Credentials::new(
        format!("  {}  ", a.email.to_uppercase()),
        a.password.clone(),
    ))
    .await
    .expect("normalized e-mail");
}

#[tokio::test]
async fn two_factor() {
    let (f, a) = fake_with_data().await;
    f.st().totp_code = Some("123456".into());
    let c = f.client();

    let err = c.unlock(a.creds()).await.expect_err("no prompt");
    assert!(
        matches!(&err, Error::TwoFactorRequired { providers } if providers.len() == 1),
        "{err:?}"
    );

    // wrong code twice, then the right one: the prompt is asked again
    let asked = Arc::new(AtomicU32::new(0));
    let n = Arc::clone(&asked);
    let prompt = TwoFactorPrompt::new(move |ch| {
        let n = Arc::clone(&n);
        async move {
            let i = n.fetch_add(1, Ordering::SeqCst) + 1;
            assert_eq!(ch.providers, vec![TwoFactorProvider::AUTHENTICATOR]);
            Ok(TwoFactorAnswer {
                provider: TwoFactorProvider::AUTHENTICATOR,
                code: if i < 3 {
                    "000000".into()
                } else {
                    "123456".into()
                },
            })
        }
    });
    c.unlock(a.creds().with_two_factor(prompt))
        .await
        .expect("with prompt");
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    c.lock();

    // never the right code: gives up with AuthFailed after 3 tries
    let asked = Arc::new(AtomicU32::new(0));
    let n = Arc::clone(&asked);
    let prompt = TwoFactorPrompt::new(move |_| {
        let n = Arc::clone(&n);
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            Ok(TwoFactorAnswer {
                provider: TwoFactorProvider::AUTHENTICATOR,
                code: "999999".into(),
            })
        }
    });
    assert!(matches!(
        c.unlock(a.creds().with_two_factor(prompt)).await,
        Err(Error::AuthFailed)
    ));
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    assert!(!c.is_unlocked());

    // the prompt's own error is passed through (user cancelled)
    let prompt = TwoFactorPrompt::new(|_| async { Err("cancelled by user".into()) });
    let err = c
        .unlock(a.creds().with_two_factor(prompt))
        .await
        .expect_err("cancelled");
    let src = std::error::Error::source(&err).map(ToString::to_string);
    assert!(
        matches!(err, Error::Prompt(_)) && src.as_deref() == Some("cancelled by user"),
        "{err:?}"
    );

    // only unsupported providers (WebAuthn, Duo): the prompt is not called
    f.st().provider_list = Some("[7,2]".into());
    let called = Arc::new(AtomicU32::new(0));
    let n = Arc::clone(&called);
    let prompt = TwoFactorPrompt::new(move |_| {
        let n = Arc::clone(&n);
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            Err("must not be called".into())
        }
    });
    let err = c
        .unlock(a.creds().with_two_factor(prompt))
        .await
        .expect_err("unsupported");
    assert!(
        matches!(&err, Error::TwoFactorRequired { providers } if providers == &[TwoFactorProvider::WEBAUTHN, TwoFactorProvider::DUO]),
        "{err:?}"
    );
    assert_eq!(called.load(Ordering::SeqCst), 0);

    // provider ids given as strings are understood too
    f.st().provider_list = Some(r#"["0","1"]"#.into());
    let prompt = TwoFactorPrompt::new(|ch| async move {
        assert_eq!(ch.providers.len(), 2);
        Err("stop".into())
    });
    assert!(matches!(
        c.unlock(a.creds().with_two_factor(prompt)).await,
        Err(Error::Prompt(_))
    ));

    // e-mail provider: send_email reaches the server
    f.st().provider_list = Some("[0,1]".into());
    let prompt = TwoFactorPrompt::new(|ch| async move {
        assert_eq!(ch.providers.len(), 2);
        ch.send_email()
            .await
            .map_err(|e| Box::new(e) as crate::PromptError)?;
        Ok(TwoFactorAnswer {
            provider: TwoFactorProvider::AUTHENTICATOR,
            code: "123456".into(),
        })
    });
    c.unlock(a.creds().with_two_factor(prompt))
        .await
        .expect("email flow");
    assert_eq!(f.st().email_sent, 1);
    c.lock();
}

#[tokio::test]
async fn token_refresh_and_retry() {
    let (f, a) = fake_with_data().await;
    // expires_in below the 60 s safety margin: every call refreshes first
    f.st().expires_in = 30;
    let c = unlock_sync(&f, &a).await;
    assert!(
        f.calls("/identity/connect/token") >= 2,
        "no refresh before sync"
    );
    // access token revoked on the server: 401, refresh, retry
    f.st().expires_in = 3600;
    f.expire_access();
    c.session().expect("session").tokens().expires = SystemTime::now() + Duration::from_secs(3600);
    c.sync().await.expect("retry after 401");
    // refresh token revoked too: AuthFailed, cached data still readable
    f.expire_access();
    f.st().refresh = "other".into();
    c.session().expect("session").tokens().expires = SystemTime::now() + Duration::from_secs(3600);
    assert!(
        matches!(c.sync().await, Err(Error::AuthFailed)),
        "dead session"
    );
    assert_eq!(
        resolve(&c, "test-item", "password"),
        "pw-VALUE-1",
        "cache unreadable after failed refresh"
    );
}

#[tokio::test]
async fn concurrent_refresh_is_single_flight() {
    let (f, a) = fake_with_data().await;
    f.st().expires_in = 30; // always inside the safety margin
    let c = Arc::new(unlock_sync(&f, &a).await);
    let before = f.calls("/identity/connect/token");
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let c = Arc::clone(&c);
        tasks.push(tokio::spawn(async move { c.sync().await }));
    }
    for t in tasks {
        t.await.expect("join").expect("sync");
    }
    // every sync refreshes (expires_in 30 s < margin), but never two refreshes at once: the server's refresh
    // token is single-use in this fake, so a concurrent duplicate would have been refused
    assert!(f.calls("/identity/connect/token") - before >= 5);
}

#[tokio::test]
async fn api_key_login() {
    let (f, a) = fake_with_data().await;
    {
        let mut st = f.st();
        st.api_key_id = "user.00000000-0000-4000-8000-000000000001".into();
        st.api_key_secret = "api-secret".into();
    }
    let c = f.client();
    let cr = a
        .creds()
        .with_api_key("user.00000000-0000-4000-8000-000000000001", "api-secret");
    c.unlock(cr.clone()).await.expect("api key unlock");
    c.sync().await.expect("sync");
    assert_eq!(resolve(&c, "test-item", "password"), "pw-VALUE-1");
    // no refresh token in this mode: re-login with the key when the token expires
    c.session().expect("session").tokens().expires = SystemTime::now() - Duration::from_secs(1);
    c.sync().await.expect("re-login");
    c.lock();
    let bad = a
        .creds()
        .with_api_key("user.00000000-0000-4000-8000-000000000001", "bad");
    assert!(
        matches!(c.unlock(bad).await, Err(Error::AuthFailed)),
        "bad key"
    );
    // good key, wrong master password: the user key does not decrypt
    let wrong = Credentials::new(a.email.clone(), "nope")
        .with_api_key("user.00000000-0000-4000-8000-000000000001", "api-secret");
    assert!(
        matches!(c.unlock(wrong).await, Err(Error::AuthFailed)),
        "wrong master with api key"
    );
    assert!(!c.is_unlocked());
    // key id without a secret
    let mut half = cr;
    half.client_secret = None;
    assert!(matches!(c.unlock(half).await, Err(Error::AuthFailed)));
}

#[tokio::test]
async fn server_errors_leak_nothing() {
    let (mut f, a) = fake_with_data().await;
    let c = unlock_sync(&f, &a).await;
    f.st().sync_status = 500;
    let err = c.sync().await.expect_err("500");
    let Error::Server(se) = &err else {
        panic!("{err:?}")
    };
    assert_eq!(se.status(), Some(500));
    let text = format!("{err} {err:?}");
    assert!(
        !text.contains("test-item") && !text.contains("secret-ish"),
        "body leaked: {text}"
    );
    // old data survives a failed sync
    assert_eq!(resolve(&c, "test-item", "password"), "pw-VALUE-1");
    // transport failure
    f.srv.close().await;
    let err = c.sync().await.expect_err("closed");
    assert!(
        matches!(&err, Error::Server(s) if s.kind == ServerErrorKind::Transport),
        "{err:?}"
    );
    assert!(
        !format!("{err}").contains("127.0.0.1"),
        "address in the text"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_future_and_timeout() {
    let (f, a) = fake_with_data().await;
    let c = unlock_sync(&f, &a).await;
    f.st().sync_delay_ms = 400;
    // dropping the future (cancellation) leaves the client usable
    let r = tokio::time::timeout(Duration::from_millis(50), c.sync()).await;
    assert!(r.is_err(), "sync finished too early");
    f.st().sync_delay_ms = 0;
    c.sync().await.expect("sync after cancelled one");
    assert_eq!(resolve(&c, "test-item", "password"), "pw-VALUE-1");
    // the configured request timeout is a transport failure
    let mut cfg = Config::new(f.srv.url.clone());
    cfg.allow_weak_kdf = true;
    cfg.timeout = Duration::from_millis(150);
    let c2 = Client::new(cfg).expect("client");
    c2.unlock(a.creds()).await.expect("unlock");
    f.st().sync_delay_ms = 600;
    let err = c2.sync().await.expect_err("timeout");
    assert!(
        matches!(&err, Error::Server(s) if s.kind == ServerErrorKind::Transport),
        "{err:?}"
    );
}

#[tokio::test]
async fn hostile_server() {
    let (f, a) = fake_with_data().await;
    let c = f.client();
    f.st().kdf_override = Some(KdfParams::pbkdf2(1));
    assert!(
        is_server(&c.unlock(a.creds()).await.expect_err("weak kdf")),
        "weak kdf accepted"
    );
    f.st().kdf_override = Some(KdfParams::argon2id(3, 1 << 20, 4));
    assert!(
        is_server(&c.unlock(a.creds()).await.expect_err("huge kdf")),
        "huge kdf accepted"
    );
    f.st().kdf_override = Some(KdfParams {
        kind: crate::KdfType::Other(9),
        iterations: 600_000,
        memory_mb: 0,
        parallelism: 0,
    });
    assert!(
        matches!(c.unlock(a.creds()).await, Err(Error::Unsupported(_))),
        "unknown kdf accepted"
    );

    // redirects are not followed (the Authorization header would travel)
    let target = f.srv.url.clone();
    let contacted = f.calls("/identity/accounts/prelogin");
    let redir = Server::start(move |r| Resp {
        status: 307,
        headers: vec![("Location".into(), format!("{target}{}", r.path))],
        body: vec![],
    })
    .await;
    let c2 = Client::new(Config::new(redir.url.clone())).expect("client");
    let err = c2.unlock(a.creds()).await.expect_err("redirect");
    assert!(
        matches!(&err, Error::Server(s) if s.status() == Some(307)),
        "redirect followed: {err:?}"
    );
    assert_eq!(
        f.calls("/identity/accounts/prelogin"),
        contacted,
        "the redirect target was contacted"
    );

    // size limit: announced and streamed
    let big = Server::start(|_| Resp::raw(200, &"a".repeat(2000))).await;
    let mut cfg = Config::new(big.url.clone());
    cfg.max_response_bytes = 1000;
    let c3 = Client::new(cfg).expect("client");
    let err = c3.unlock(a.creds()).await.expect_err("oversize");
    assert!(
        matches!(&err, Error::Server(s) if s.kind == ServerErrorKind::TooLarge),
        "oversize accepted: {err:?}"
    );

    // garbage instead of JSON, and an empty access token
    let junk = Server::start(|_| Resp::raw(200, "<html>not json</html>")).await;
    let c4 = Client::new(Config::new(junk.url.clone())).expect("client");
    assert!(is_server(&c4.unlock(a.creds()).await.expect_err("junk")));
    let no_token = Server::start(|r| {
        if r.path.ends_with("/prelogin") {
            Resp::json(200, &json!({"kdf": 0, "kdfIterations": 5000}))
        } else {
            Resp::json(200, &json!({"access_token": "", "expires_in": 3600}))
        }
    })
    .await;
    let mut cfg5 = Config::new(no_token.url.clone());
    cfg5.allow_weak_kdf = true;
    let c5 = Client::new(cfg5).expect("client");
    assert!(is_server(
        &c5.unlock(a.creds()).await.expect_err("no token")
    ));

    // a user key of the wrong size is refused
    let acct = Account::new("short@example.test", "pw", KdfParams::pbkdf2(5000));
    let mk = crate::kdf::derive_master_key(&acct.password, "short@example.test", &acct.kdf)
        .expect("kdf");
    let short = enc_bytes(
        &crate::kdf::stretch_master_key(&mk).expect("stretch"),
        &[7u8; 16],
    );
    let priv_key = acct.enc_priv.clone();
    let srv = Server::start(move |r| {
        if r.path.ends_with("/prelogin") {
            Resp::json(200, &json!({"kdf": 0, "kdfIterations": 5000}))
        } else {
            Resp::json(200, &json!({"access_token": "t", "expires_in": 3600, "refresh_token": "r", "Key": short, "PrivateKey": priv_key}))
        }
    })
    .await;
    let mut cfg6 = Config::new(srv.url.clone());
    cfg6.allow_weak_kdf = true;
    let c6 = Client::new(cfg6).expect("client");
    let err = c6
        .unlock(Credentials::new("short@example.test", "pw"))
        .await
        .expect_err("short key");
    assert!(is_server(&err), "{err:?}");
    assert!(!c6.is_unlocked());
}

#[test]
fn config_validation() {
    for u in [
        "http://vault.example.com",
        "ftp://x",
        "",
        "https://",
        "https://user:pw@vault.example.com",
        "vault.example.com",
        "https://a b",
    ] {
        assert!(
            matches!(Client::new(Config::new(u)), Err(Error::Config(_))),
            "{u:?} accepted"
        );
    }
    for u in [
        "http://127.0.0.1:8080",
        "http://localhost",
        "http://[::1]:80",
        "https://vault.example.com/vw",
        "http://LOCALHOST:1/",
    ] {
        assert!(Client::new(Config::new(u)).is_ok(), "{u:?} rejected");
    }
    let mut c = Config::new("http://vault.example.com");
    c.allow_insecure_http = true;
    assert!(Client::new(c).is_ok());
    let mut c = Config::new("https://x.example.com");
    c.root_ca_pem = Some(b"not pem".to_vec());
    assert!(
        matches!(Client::new(c), Err(Error::Config(_))),
        "bad PEM accepted"
    );
    // split identity/api URLs
    let mut c = Config::new("https://base.example.com");
    c.identity_url = Some("https://id.example.com/identity/".into());
    c.api_url = Some("http://example.com/api".into());
    assert!(Client::new(c).is_err(), "plain http api accepted");
}

#[test]
fn credentials_debug_hides_values() {
    let cr = Credentials::new("a@example.test", "very-secret-pw")
        .with_api_key("user.1", "api-secret-value");
    let t = format!("{cr:?} {cr:#?}");
    assert!(
        !t.contains("very-secret") && !t.contains("api-secret-value"),
        "{t}"
    );
}

#[tokio::test]
async fn concurrent_resolve_and_lock() {
    let (f, a) = fake_with_data().await;
    let c = Arc::new(unlock_sync(&f, &a).await);
    let mut tasks = Vec::new();
    for i in 0..8 {
        let c = Arc::clone(&c);
        tasks.push(std::thread::spawn(move || {
            let mut ok = 0;
            for _ in 0..30 {
                match c.resolve_name("test-item", "password") {
                    Ok((s, _)) => {
                        assert_eq!(s.expose(), b"pw-VALUE-1");
                        ok += 1;
                    }
                    Err(Error::Locked) => {}
                    Err(e) => panic!("{e:?}"),
                }
                if i == 0 {
                    std::thread::yield_now();
                }
            }
            ok
        }));
    }
    c.lock();
    for t in tasks {
        t.join().expect("thread");
    }
    assert!(matches!(
        c.resolve_name("test-item", "password"),
        Err(Error::Locked)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_races_with_lock() {
    let (f, a) = fake_with_data().await;
    let c = Arc::new(f.client());
    c.unlock(a.creds()).await.expect("unlock");
    f.st().sync_delay_ms = 300;
    let c2 = Arc::clone(&c);
    let h = tokio::task::spawn(async move { c2.sync().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    c.lock();
    let r = h.await.expect("join");
    assert!(matches!(r, Err(Error::Locked)), "{r:?}");
    assert!(!c.is_unlocked());
    assert!(matches!(c.find_exact("x"), Err(Error::Locked)));
}

// ---------------------------------------------------------------- session export / restore

async fn export_from(f: &Fake, a: &Account) -> (Client, crate::Secret) {
    let c = unlock_sync(f, a).await;
    let blob = c.export_session().expect("export");
    (c, blob)
}

#[tokio::test]
async fn session_round_trip() {
    let (f, a) = fake_with_data().await;
    let (c, blob) = export_from(&f, &a).await;
    // no master password, no master key, no password hash in the blob
    let mk =
        crate::kdf::derive_master_key(&a.password, &crate::kdf::normalize_email(&a.email), &a.kdf)
            .expect("kdf");
    let has = |needle: &[u8]| blob.expose().windows(needle.len()).any(|w| w == needle);
    assert!(
        !has(&a.password) && !has(&mk) && !has(b64(&mk).as_bytes()) && !has(a.hash.as_bytes()),
        "secret material in the blob"
    );
    let st: Value = serde_json::from_slice(blob.expose()).expect("json");
    assert_eq!(st["version"], json!(crate::SESSION_VERSION));
    assert!(has(b64(&a.user_key).as_bytes()), "user key missing");
    for k in [
        "identity_url",
        "api_url",
        "email",
        "kdf",
        "device_id",
        "private_key",
        "refresh_token",
        "exported_at",
    ] {
        assert!(st.get(k).is_some(), "field {k}");
    }
    assert!(
        st.get("client_id").is_none() && st.get("client_secret").is_none(),
        "empty optional fields are omitted"
    );
    c.lock();
    assert!(matches!(c.export_session(), Err(Error::Locked)));
    // a different client object, as after a restart; no KDF is run: a wrong-KDF server would not matter
    f.st().kdf_override = Some(KdfParams::pbkdf2(1));
    let c2 = f.client();
    c2.unlock_from_session(blob.expose())
        .await
        .expect("restore");
    assert_eq!(
        f.calls("/identity/accounts/prelogin"),
        1,
        "prelogin on restore"
    ); // only the first unlock
    assert!(matches!(c2.find_exact("x"), Err(Error::NotSynced)));
    c2.sync().await.expect("sync");
    assert_eq!(resolve(&c2, "test-item", "password"), "pw-VALUE-1");
    assert_eq!(resolve(&c2, "org-item", "password"), "org-pw");
    // the refresh token rotated: the stored copy is stale until exported again
    assert!(c2.session_dirty(), "not dirty after refresh");
    let blob2 = c2.export_session().expect("re-export");
    assert!(!c2.session_dirty());
    c2.lock();
    // the old blob no longer works (its refresh token was replaced), the new one does
    let c3 = f.client();
    assert!(
        matches!(
            c3.unlock_from_session(blob.expose()).await,
            Err(Error::AuthFailed)
        ),
        "stale blob"
    );
    c3.unlock_from_session(blob2.expose())
        .await
        .expect("fresh blob");
    c3.lock();
}

#[tokio::test]
async fn session_api_key() {
    let (f, a) = fake_with_data().await;
    {
        let mut st = f.st();
        st.api_key_id = "user.00000000-0000-4000-8000-000000000001".into();
        st.api_key_secret = "api-secret".into();
    }
    let c = f.client();
    c.unlock(
        a.creds()
            .with_api_key("user.00000000-0000-4000-8000-000000000001", "api-secret"),
    )
    .await
    .expect("unlock");
    let blob = c.export_session().expect("export");
    let st: Value = serde_json::from_slice(blob.expose()).expect("json");
    assert_eq!(
        st["client_id"],
        json!("user.00000000-0000-4000-8000-000000000001")
    );
    assert!(st.get("refresh_token").is_none());
    c.lock();
    c.unlock_from_session(blob.expose()).await.expect("restore");
    c.sync().await.expect("sync");
    c.lock();
    f.st().api_key_secret = "rotated".into();
    assert!(
        matches!(
            c.unlock_from_session(blob.expose()).await,
            Err(Error::AuthFailed)
        ),
        "rotated api key"
    );
}

#[tokio::test]
async fn session_damaged() {
    let (f, a) = fake_with_data().await;
    let (c, blob) = export_from(&f, &a).await;
    c.lock();
    let orig: Value = serde_json::from_slice(blob.expose()).expect("json");
    let mutate = |fun: &dyn Fn(&mut Value)| -> Vec<u8> {
        let mut m = orig.clone();
        fun(&mut m);
        serde_json::to_vec(&m).expect("json")
    };
    let flip_key = |m: &mut Value| {
        let mut raw = base64_decode(m["user_key"].as_str().expect("key"));
        raw[5] ^= 1;
        m["user_key"] = json!(b64(&raw));
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("garbage", b"not json".to_vec()),
        ("truncated", blob.expose()[..blob.len() / 2].to_vec()),
        ("future", mutate(&|m| m["version"] = json!(2))),
        (
            "version 0",
            mutate(&|m| {
                m.as_object_mut().expect("obj").remove("version");
            }),
        ),
        (
            "other server",
            mutate(&|m| m["api_url"] = json!("https://evil.example.test/api")),
        ),
        (
            "other ident",
            mutate(&|m| m["identity_url"] = json!("https://evil.example.test/identity")),
        ),
        ("flipped key", mutate(&flip_key)),
        (
            "short key",
            mutate(&|m| m["user_key"] = json!(b64(b"short"))),
        ),
        (
            "bad base64",
            mutate(&|m| m["user_key"] = json!("!!!not-base64!!!")),
        ),
        ("key not a string", mutate(&|m| m["user_key"] = json!(5))),
        (
            "no tokens",
            mutate(&|m| {
                m.as_object_mut().expect("obj").remove("refresh_token");
            }),
        ),
    ];
    let before = f.calls("/identity/connect/token");
    let cl = f.client();
    for (name, b) in &cases {
        let e = cl.unlock_from_session(b).await.expect_err(name);
        assert!(matches!(e, Error::BadSession), "{name}: {e:?}");
        assert!(!cl.is_unlocked(), "{name}: unlocked");
    }
    // a damaged blob never reaches the server: the refresh token is not sent anywhere
    assert_eq!(
        f.calls("/identity/connect/token"),
        before,
        "token endpoint was called for a damaged session"
    );
    let e = cl
        .unlock_from_session(&cases[7].1)
        .await
        .expect_err("flipped");
    assert!(!format!("{e} {e:?}").contains("ref-"));
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("b64")
}

#[tokio::test]
async fn session_refresh_refused_wipes() {
    let (f, a) = fake_with_data().await;
    let (c, blob) = export_from(&f, &a).await;
    c.lock();
    // expired / revoked refresh token, or the master password was changed on the server (devices dropped)
    f.st().refresh = "something-else".into();
    let cl = f.client();
    assert!(matches!(
        cl.unlock_from_session(blob.expose()).await,
        Err(Error::AuthFailed)
    ));
    assert!(!cl.is_unlocked());
    let built = super::last_restored().expect("session was built");
    {
        let d = built.data();
        assert!(d.user_key.is_none() && d.dead, "restored session not wiped");
        let t = built.tokens();
        assert!(t.refresh.is_none() && t.dead);
    }
    assert!(matches!(cl.export_session(), Err(Error::Locked)));
    assert!(matches!(cl.sync().await, Err(Error::Locked)));
    // server down: also nothing stays in memory, and the error is Server
    let mut f = f;
    f.srv.close().await;
    let r = cl.unlock_from_session(blob.expose()).await;
    assert!(
        matches!(&r, Err(Error::Server(s)) if s.kind == ServerErrorKind::Transport)
            && !cl.is_unlocked(),
        "{r:?}"
    );
    assert!(
        super::last_restored()
            .expect("built")
            .data()
            .user_key
            .is_none(),
        "not wiped after transport failure"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_lock_during_restore_discards_it() {
    let (f, a) = fake_with_data().await;
    let (c, blob) = export_from(&f, &a).await;
    c.lock();
    // the restore's token request is held in the fake until the lock has run: no timing involved, and nothing but
    // the restore's own refresh grant can trigger the hold (the exporting client has locked and is idle)
    let (hold, held, release) = RefreshHold::new();
    f.st().refresh_hold = Some(hold);
    let cl = Arc::new(f.client());
    let cl2 = Arc::clone(&cl);
    let h = tokio::spawn(async move { cl2.unlock_from_session(blob.expose()).await });
    tokio::time::timeout(Duration::from_secs(30), held)
        .await
        .expect("the restore never reached the token endpoint")
        .expect("hold dropped");
    cl.lock(); // the restore is waiting for the token endpoint
    release.send(()).expect("release");
    let r = h.await.expect("join");
    assert!(matches!(r, Err(Error::Locked)), "{r:?}");
    assert!(!cl.is_unlocked());
    assert!(matches!(cl.find_exact("x"), Err(Error::Locked)));
}

#[tokio::test]
async fn item_without_login_or_fields_does_not_break() {
    // a cipher with `null` lists and a login without URIs (as other clients write them)
    let acct = Account::new("nulls@example.test", "pw", KdfParams::pbkdf2(5000));
    let f = Fake::start(acct).await;
    let a = Arc::clone(&f.acct);
    let id = f.add_item(&Item::login("bare", "p"));
    {
        let mut st = f.st();
        let c = st
            .ciphers
            .iter_mut()
            .find(|c| c["id"] == json!(id))
            .expect("cipher");
        c["fields"] = Value::Null;
        c["login"]["uris"] = Value::Null;
    }
    let c = unlock_sync(&f, &a).await;
    assert_eq!(resolve(&c, "bare", "password"), "p");
    assert!(matches!(
        c.resolve_name("bare", "uri"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        c.resolve_name("bare", "anything"),
        Err(Error::NotFound)
    ));
    assert_eq!(c.find_one("bare").expect("find").uris.len(), 0);
}

/// A server that announces a cheap key derivation is refused unless the configuration allows it.
#[tokio::test]
async fn weak_kdf_is_refused_by_default() {
    let (f, a) = fake_with_data().await;
    // the test account derives with 5000 passes: below the floor of 100 000
    let strict = Client::new(Config::new(f.srv.url.clone())).expect("client");
    assert!(
        matches!(strict.unlock(a.creds()).await, Err(Error::WeakKdf)),
        "PBKDF2 5000 accepted by a strict client"
    );
    assert_eq!(
        f.calls("/identity/connect/token"),
        0,
        "the password hash must not be sent"
    );
    // the administrator's switch
    let mut cfg = Config::new(f.srv.url.clone());
    cfg.allow_weak_kdf = true;
    let lenient = Client::new(cfg).expect("client");
    lenient.unlock(a.creds()).await.expect("allowed by policy");
    // the floors, announced by the server
    for (kdf, weak) in [
        (KdfParams::pbkdf2(99_999), true),
        (KdfParams::argon2id(1, 64, 4), true),
        (KdfParams::argon2id(3, 15, 4), true),
        (KdfParams::argon2id(2, 16, 1), false),
    ] {
        let c = Client::new(Config::new(f.srv.url.clone())).expect("client");
        f.st().kdf_override = Some(kdf);
        let r = c.unlock(a.creds()).await;
        if weak {
            assert!(matches!(r, Err(Error::WeakKdf)), "{kdf:?}: {r:?}");
        } else {
            assert!(
                !matches!(r, Err(Error::WeakKdf)),
                "{kdf:?} is at the floor: {r:?}"
            );
        }
    }
}

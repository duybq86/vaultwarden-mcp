//! Accounts and items of version 2 of the encryption. `v2-account.json` holds the answers of Vaultwarden 1.38.0 about an account that its own
//! web vault (2026.11.5) made: made-up data, with the items of an organization and items of its own.

use serde_json::{Value, json};

use super::kit::v2::{self, Key, Signing, W};
use super::kit::{self, Account, Fake, Item, Org, Resp, Server, field};
use crate::cose::{self, Content};
use crate::{Client, Config, Credentials, Error, KdfParams};

const RECORDED: &str = include_str!("v2-account.json");
const EMAIL: &str = "v2-agent@example.test";
const PASSWORD: &str = "Fake-Master-Pass-9137";

/// A server that gives the recorded answers, after `change`.
async fn recorded(change: impl FnOnce(&mut Value)) -> (Server, Client) {
    let mut v: Value = serde_json::from_str(RECORDED).expect("json");
    change(&mut v);
    let srv = Server::start(move |r| match r.path.as_str() {
        "/identity/accounts/prelogin" => {
            Resp::json(200, &json!({"kdf": 0, "kdfIterations": 600_000}))
        }
        "/identity/connect/token" => Resp::json(200, &v["token"]),
        "/api/sync" => Resp::json(200, &v["sync"]),
        _ => Resp::empty(404),
    })
    .await;
    let c = Client::new(Config::new(srv.url.clone())).expect("client");
    (srv, c)
}

fn creds() -> Credentials {
    Credentials::new(EMAIL, PASSWORD)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_a_recorded_account_of_the_web_vault() {
    let (_srv, c) = recorded(|_| {}).await;
    c.unlock(creds()).await.expect("unlock");
    c.sync().await.expect("sync");
    assert_eq!((c.stats().items, c.stats().organizations), (8, 1));

    let mut all = c.list_items().expect("list");
    all.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<&str> = all.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "My Note",
            "My Passkey",
            "My Server",
            "Note",
            "Passkey",
            "Personal",
            "Server",
            "Shop"
        ]
    );
    for i in &all {
        let own = i.name.starts_with("My ") || i.name == "Personal";
        assert_eq!(i.org_name.as_deref(), (!own).then_some("Company"), "{i:?}");
        assert_eq!(
            i.folder.as_deref(),
            (i.name == "Personal").then_some("Mine")
        );
    }

    // the same items, encrypted field by field for the organization and in one piece in the own vault
    for prefix in ["", "My "] {
        let passkey = format!("{prefix}Passkey");
        for (name, field, value) in [
            (&passkey, "username", "shopper"),
            (&passkey, "password", "Fake-Passkey"),
            (&passkey, "notes", "note of Passkey"),
            (&passkey, "uri", "https://shop.example.test"),
            (&format!("{prefix}Note"), "notes", "Fake secure note"),
            (&format!("{prefix}Note"), "pin", "4711"),
        ] {
            assert_eq!(kit::resolve(&c, name, field), value, "{name} {field}");
        }
        assert_eq!(kit::resolve(&c, &passkey, "totp").len(), 6);
        let item = c.find_one(&passkey).expect("item");
        assert_eq!(
            c.totp_seed(&item).expect("seed").expose(),
            b"JBSWY3DPEHPK3PXP"
        );
        let keys = c.passkeys(&item).expect("passkeys");
        let k = &keys[0];
        assert_eq!(keys.len(), 1);
        assert_eq!(
            (k.rp_id.as_str(), k.counter, k.discoverable),
            ("shop.example.test", 0, true)
        );
        assert_eq!(
            k.credential_id, "6d9ca67a-9c3f-4a0a-9e8b-3c0b1d6b1a11",
            "{prefix}"
        );
        assert_eq!(
            (k.key_algorithm.as_str(), k.key_curve.as_str()),
            ("ECDSA", "P-256")
        );
        assert!(k.key_value.expose().starts_with(b"MIGHAgEAMBMGByqGSM49"));
        assert_eq!(k.user_handle, "aGFuZGxlLTE");
        let ssh = c.find_one(&format!("{prefix}Server")).expect("item");
        let ssh = c.ssh_private_key(&ssh).expect("ssh key");
        assert!(
            ssh.expose()
                .starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n")
        );
    }
    assert_eq!(kit::resolve(&c, "Personal", "password"), "Fake-Personal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_master_password_is_no_other_error() {
    let (_srv, c) = recorded(|_| {}).await;
    let r = c.unlock(Credentials::new(EMAIL, "wrong")).await;
    assert!(matches!(r, Err(Error::AuthFailed)), "{r:?}");
}

/// The keys of another account, or a change of one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuses_account_keys_that_do_not_fit() {
    let a = Account::new_v2(EMAIL, "pw", KdfParams::pbkdf2(5000));
    let s = Signing::random();
    let good = v2::account_keys(&a.user_key, &s);
    let foreign = v2::account_keys(&a.user_key, &Signing::random());
    let der = kit::shared_rsa_public();
    let mut other_der = der.clone();
    *other_der.last_mut().expect("der") ^= 1;
    let k = Key::of(&a.user_key);
    let state = |n| W::names(vec![("version", W::Int(n))]);
    let sig = |purpose, w: &W| json!(kit::b64(&s.sign(purpose, w)));
    let mut same_id = Signing::random();
    same_id.kid.clone_from(&s.kid);
    let other_id = Signing {
        kid: kit::rand(16),
        seed: s.seed,
    };
    let wrapped = |s: &Signing| {
        json!(v2::type7(&k.message(
            W::Int(101),
            vec![],
            vec![],
            &s.private()
        )))
    };

    let enc = "publicKeyEncryptionKeyPair";
    let sign = "signatureKeyPair";
    let cases: Vec<(&str, &str, &str, Value, bool)> = vec![
        // name, part, field, value, whether it is a format that is not supported (else keys that are refused)
        ("no signature pair", sign, "", Value::Null, false),
        ("no state", "securityState", "", Value::Null, false),
        ("no signed key", enc, "signedPublicKey", Value::Null, false),
        (
            "state of another key",
            "securityState",
            "securityState",
            foreign["securityState"]["securityState"].clone(),
            false,
        ),
        (
            "state signed by another key under this id",
            "securityState",
            "securityState",
            json!(kit::b64(&same_id.sign(2, &state(2)))),
            false,
        ),
        (
            "state signed by this key under another id",
            "securityState",
            "securityState",
            json!(kit::b64(&other_id.sign(2, &state(2)))),
            false,
        ),
        (
            "state signed for another purpose",
            "securityState",
            "securityState",
            sig(1, &state(2)),
            false,
        ),
        (
            "another version than the signed one",
            "securityState",
            "securityVersion",
            json!(3),
            false,
        ),
        (
            "older version than the signed one",
            "securityState",
            "securityState",
            sig(2, &state(1)),
            false,
        ),
        (
            "public key signed for another purpose",
            enc,
            "signedPublicKey",
            sig(2, &v2::public_key(&der)),
            false,
        ),
        (
            "signed public key of somebody else",
            enc,
            "signedPublicKey",
            sig(1, &v2::public_key(&other_der)),
            false,
        ),
        (
            "signed public key for another algorithm",
            enc,
            "signedPublicKey",
            sig(
                1,
                &W::names(vec![
                    ("algorithm", W::Int(1)),
                    ("contentFormat", W::Int(0)),
                    ("publicKey", W::Bytes(der.clone())),
                ]),
            ),
            true,
        ),
        (
            "public key of somebody else",
            enc,
            "publicKey",
            json!(kit::b64(&other_der)),
            false,
        ),
        (
            "private key of version 1",
            enc,
            "wrappedPrivateKey",
            json!(a.enc_key),
            false,
        ),
        (
            "signing key in the place of the private key",
            enc,
            "wrappedPrivateKey",
            good[sign]["wrappedSigningKey"].clone(),
            true,
        ),
        (
            "verifying key of another pair",
            sign,
            "verifyingKey",
            foreign[sign]["verifyingKey"].clone(),
            false,
        ),
        (
            "signing key of another pair",
            sign,
            "wrappedSigningKey",
            foreign[sign]["wrappedSigningKey"].clone(),
            false,
        ),
        (
            "signing key of another pair with this id",
            sign,
            "wrappedSigningKey",
            wrapped(&same_id),
            false,
        ),
        (
            "signing key of this pair with another id",
            sign,
            "wrappedSigningKey",
            wrapped(&other_id),
            false,
        ),
        (
            "signing key under another key",
            sign,
            "wrappedSigningKey",
            json!(v2::type7(&Key::new(v2::XAES256GCM).message(
                W::Int(101),
                vec![],
                vec![],
                &s.private()
            ))),
            false,
        ),
        (
            "content type of the signing key",
            sign,
            "wrappedSigningKey",
            json!(v2::type7(&k.message(
                W::Int(60),
                vec![],
                vec![],
                &s.private()
            ))),
            true,
        ),
    ];
    let run = async |keys: Value| {
        // the server of the same account, with these keys
        let mut b = Account::new_v2(EMAIL, "pw", KdfParams::pbkdf2(5000));
        b.enc_key.clone_from(&a.enc_key);
        b.keys = Some(keys);
        Fake::start(b).await.client().unlock(a.creds()).await
    };
    run(good.clone()).await.expect("the unchanged keys");
    for (name, part, field, value, unsupported) in cases {
        let mut keys = good.clone();
        if field.is_empty() {
            keys[part] = value;
        } else {
            keys[part][field] = value;
        }
        let r = run(keys).await;
        let ok = match r {
            Err(Error::Unsupported(_)) => unsupported,
            Err(Error::AccountKeys(_)) => !unsupported,
            _ => false,
        };
        assert!(ok, "{name}: {r:?}");
    }
    // both say 3, with a good signature: a version that is not known
    let mut keys = good.clone();
    keys["securityState"] = json!({"securityState": sig(2, &state(3)), "securityVersion": 3});
    let r = run(keys).await;
    assert!(matches!(r, Err(Error::Unsupported(_))), "{r:?}");
    let r = run(Value::Null).await;
    assert!(matches!(r, Err(Error::AccountKeys(_))), "{r:?}");
}

/// The server cannot pass an account of version 1 off as one of version 2, or the other way round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_a_mix_of_versions() {
    let mut a = Account::new(EMAIL, "pw", KdfParams::pbkdf2(5000));
    let v2 = Account::new_v2(EMAIL, "pw", KdfParams::pbkdf2(5000));
    a.keys.clone_from(&v2.keys);
    let f = Fake::start(a).await;
    let r = f.client().unlock(f.acct.creds()).await;
    assert!(matches!(r, Err(Error::AccountKeys(_))), "{r:?}");

    // what servers send about an account of version 1
    let mut a = Account::new(EMAIL, "pw", KdfParams::pbkdf2(5000));
    a.keys = Some(json!({
        "publicKeyEncryptionKeyPair": {"wrappedPrivateKey": a.enc_priv, "publicKey": a.pub_b64, "signedPublicKey": null},
        "securityState": null, "signatureKeyPair": null,
    }));
    let f = Fake::start(a).await;
    f.client().unlock(f.acct.creds()).await.expect("version 1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_is_too_old_is_told_apart() {
    let a = Account::new_v2(EMAIL, "pw", KdfParams::pbkdf2(5000));
    let f = Fake::start(a).await;
    let mut cfg = Config::new(f.srv.url.clone());
    cfg.allow_weak_kdf = true;
    cfg.client_version = "2025.11.0".into();
    let c = Client::new(cfg).expect("client");
    let r = c.unlock(f.acct.creds()).await;
    assert!(matches!(r, Err(Error::ClientTooOld)), "{r:?}");
    // the password is looked at first
    let r = c.unlock(Credentials::new(EMAIL, "wrong")).await;
    assert!(matches!(r, Err(Error::AuthFailed)), "{r:?}");
    f.client().unlock(f.acct.creds()).await.expect("unlock");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_of_version_2_can_be_restored() {
    let f = Fake::start(Account::new_v2(EMAIL, "pw", KdfParams::pbkdf2(5000))).await;
    f.add_item(&Item::login("mine", "pw-1"));
    f.st().folders.push(("f1".into(), "Folder".into()));
    f.add_item(&Item {
        folder_id: "f1".into(),
        ..Item::login("filed", "pw-2")
    });
    // organizations keep keys of version 1, but one of version 2 works as well
    for (n, key) in [
        ("1", kit::rand(64)),
        ("2", Key::new(v2::XAES256GCM).stored()),
        ("3", Key::new(v2::XCHACHA20).stored()),
    ] {
        f.st().orgs.push(Org {
            id: format!("org-{n}"),
            key,
            name: n.into(),
        });
        f.add_item(&Item {
            org_id: format!("org-{n}"),
            fields: vec![field("k", n, 1)],
            ..Item::login(&format!("shared-{n}"), "pw-3")
        });
    }
    let c = kit::unlock_sync(&f, &f.acct).await;
    let state = c.export_session().expect("export");
    let c2 = f.client();
    c2.unlock_from_session(state.expose())
        .await
        .expect("restore");
    c2.sync().await.expect("sync");
    for c in [&c, &c2] {
        assert_eq!(kit::resolve(c, "mine", "password"), "pw-1");
        for n in ["1", "2", "3"] {
            assert_eq!(kit::resolve(c, &format!("shared-{n}"), "k"), n);
        }
        let filed = c.find_one("filed").expect("item");
        let info = c.item_info(&filed).expect("info");
        assert_eq!(info.folder.as_deref(), Some("Folder"));
    }
}

/// Every cipher and content type that is supported, and what a message may not be.
#[test]
fn messages() {
    let text = || W::text("application/x.bitwarden.utf8-padded");
    for alg in [v2::A256GCM, v2::XAES256GCM, v2::XCHACHA20] {
        let k = Key::new(alg);
        let stored = k.stored();
        let key = cose::Key::parse(&stored).expect("key");
        let open = |m: &[u8]| cose::decrypt(&key, m, &[Content::Text]);
        for plain in ["", "x", &"y".repeat(31), &"z".repeat(32)] {
            let m = k.message(text(), vec![], vec![], &v2::pad(plain.as_bytes(), 32));
            assert_eq!(open(&m).expect("open").1.as_slice(), plain.as_bytes());
            for i in 0..m.len() {
                let mut bad = m.clone();
                bad[i] ^= 1;
                assert!(open(&bad).is_err(), "byte {i} of {} for {alg}", m.len());
            }
            assert!(open(&m[..m.len() - 1]).is_err());
            assert!(open(&[&m[..], &[0xf6]].concat()).is_err());
        }
        let pad = v2::pad(b"v", 32);
        let refused = [
            (
                "another content",
                k.message(W::Int(101), vec![], vec![], &pad),
            ),
            ("no padding", k.message(text(), vec![], vec![], b"v")),
            (
                "padding that is not the same all over",
                k.message(text(), vec![], vec![], b"value\x02\x03\x03"),
            ),
            (
                "padding of no bytes",
                k.message(text(), vec![], vec![], b"value\0"),
            ),
            (
                "more padding than there is",
                k.message(text(), vec![], vec![], b"v\x09"),
            ),
            (
                "a header more",
                k.message(text(), vec![(2, W::Int(1))], vec![], &pad),
            ),
            (
                "a namespace",
                k.message(text(), v2::item_namespaces(), vec![], &pad),
            ),
            (
                "an open header more",
                k.message(text(), vec![], vec![(1, W::Int(3))], &pad),
            ),
            (
                "another key id",
                Key {
                    kid: kit::rand(16),
                    ..k.clone()
                }
                .message(text(), vec![], vec![], &pad),
            ),
        ];
        for (name, m) in refused {
            assert!(open(&m).is_err(), "{name} for {alg}");
        }
    }
    // another cipher with the same key and id
    let k = Key::new(v2::XAES256GCM);
    let other = Key {
        alg: v2::XCHACHA20,
        ..k.clone()
    };
    let stored = k.stored();
    let m = other.message(text(), vec![], vec![], &v2::pad(b"v", 32));
    let r = cose::decrypt(
        &cose::Key::parse(&stored).expect("key"),
        &m,
        &[Content::Text],
    );
    assert!(r.is_err());
}

/// The first two vectors of <https://c2sp.org/XAES-256-GCM>.
#[test]
fn xaes_256_gcm() {
    let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
    for (byte, aad, want) in [
        (
            1,
            &b""[..],
            "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
        ),
        (
            3,
            &b"c2sp.org/XAES-256-GCM"[..],
            "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
        ),
    ] {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let key = cose::xaes_key(&[byte; 32], nonce[..12].try_into().expect("nonce"));
        let n: [u8; 12] = nonce[12..].try_into().expect("nonce");
        let ct = aes_gcm::Aes256Gcm::new((&*key).into())
            .encrypt(
                &n.into(),
                Payload {
                    msg: b"XAES-256-GCM",
                    aad,
                },
            )
            .expect("seal");
        let hex: String = ct.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, want);
    }
}

/// Items as one value: what the server could change about them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_an_item_content_that_does_not_fit() {
    let f = Fake::start(Account::new_v2(EMAIL, "pw", KdfParams::pbkdf2(5000))).await;
    let user_key = f.acct.user_key.clone();
    let item = Item::login("it", "pw-1");
    let mut ids = Vec::new();
    let mut put = |change: &dyn Fn(&mut Value, &[u8])| {
        let id = f.add_item(&item);
        let key = kit::rand(64);
        let mut st = f.st();
        let m = st.ciphers.last_mut().expect("item");
        m["key"] = json!(v2::wrap_key(&user_key, &key));
        m["data"] = json!(v2::sealed(&key, &v2::content(&item)));
        change(m, &key);
        ids.push(id);
    };
    let part = |m: &mut Value, name: &str, v: Value| {
        let mut d: Value = serde_json::from_str(m["data"].as_str().expect("data")).expect("json");
        d[name] = v;
        m["data"] = json!(d.to_string());
    };
    let wrap = |key: &[u8], content: &W, extra: Vec<(i64, W)>, kind: &str| {
        let cek = Key::new(v2::A256GCM);
        let msg = cek.message(
            W::text(kind),
            extra,
            vec![],
            &v2::pad(&content.encode(), 64),
        );
        json!({"format_version": 1, "wrapped_cek": v2::wrap_key(key, &cek.stored()), "envelope": kit::b64(&msg)}).to_string()
    };
    let cbor = "application/x.bitwarden.cbor-padded";
    put(&|_, _| {});
    put(&|m, _| m["type"] = json!(2));
    put(&|m, _| part(m, "format_version", json!(2)));
    put(&|m, _| part(m, "envelope", json!("AAAA")));
    put(&|m, k| m["data"] = json!(wrap(k, &v2::content(&item), vec![], cbor)));
    for (object, content) in [(2, 9), (9, 1)] {
        put(&|m, k| {
            let ns = vec![(-80002, W::Int(object)), (-80001, W::Int(content))];
            m["data"] = json!(wrap(k, &v2::content(&item), ns, cbor));
        });
    }
    put(&|m, k| {
        let text = "application/x.bitwarden.utf8-padded";
        m["data"] = json!(wrap(k, &v2::content(&item), v2::item_namespaces(), text));
    });
    put(&|m, k| {
        let W::Map(mut w) = v2::content(&item) else {
            unreachable!()
        };
        w[0].1 = W::text("2");
        m["data"] = json!(v2::sealed(k, &W::Map(w)));
    });
    // a key of the item that belongs to another item
    put(&|m, _| m["key"] = json!(v2::wrap_key(&user_key, &kit::rand(64))));
    // the key of an item in another organization cannot be used either
    put(&|m, k| m["key"] = json!(kit::enc_bytes(&kit::rand(64), k)));

    let c = kit::unlock_sync(&f, &f.acct).await;
    let r = c.find_by_id(&ids[0]).expect("the unchanged item");
    assert_eq!(c.resolve(&r, "password").expect("pw").expose(), b"pw-1");
    for (i, id) in ids.iter().enumerate().skip(1) {
        let r = c.find_by_id(id);
        assert!(
            matches!(r, Err(Error::Decrypt(_) | Error::Unsupported(_))),
            "{i}: {r:?}"
        );
    }
    assert_eq!(c.list_items().expect("list").len(), 1);
}

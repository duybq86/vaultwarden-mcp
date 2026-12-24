//! The SSH agent and the TLS export of the real program. All keys are made here and thrown away.

mod common;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::keys::{Client, blob, line, make_key, note, pem, sign_in, ssh_item, string};
use common::{MASTER, Server, TestVault};
use serde_json::json;
use signature::Verifier as _;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, Command};
use vaultwarden_mcp::config::Config;
use vaultwarden_mcp::mcp::Wanted;
use vaultwarden_mcp::service::Service;
use vwclient::testkit::field;

const NOWHERE: &str = "http://127.0.0.1:9";
const RSA: Algorithm = Algorithm::Rsa { hash: None };

/// A directory that nobody else can write to, whatever the umask is.
fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::Permissions::from_mode(0o700);
    tempfile::Builder::new()
        .permissions(mode)
        .tempdir()
        .unwrap()
}

fn share(dir: &Path) -> String {
    format!("[share]\ndirectory = {dir:?}\n")
}

fn ssh_rule(id: &str, hosts: &[&PrivateKey], more: &str) -> String {
    let hosts: Vec<String> = hosts.iter().map(|h| line(h)).collect();
    format!("[[allow]]\nitem = {id:?}\nactions = [\"ssh_sign\"]\nhost_keys = {hosts:?}\n{more}\n")
}

fn tls_rule(id: &str, more: &str) -> String {
    format!("[[allow]]\nitem = {id:?}\nactions = [\"tls_export\"]\n{more}\n")
}

/// The parts of a private key that would show it in an output: every full line, and the seed or the primes.
fn parts(pem: &str) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = pem
        .lines()
        .filter(|l| l.len() >= 60 && !l.starts_with('-'))
        // the first lines hold the public key
        .skip(2)
        .map(|l| l.as_bytes().to_vec())
        .collect();
    out.push(pem.as_bytes().to_vec());
    out
}

fn results(log: &str, event: &str) -> Vec<String> {
    log.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|l| l["event"] == event)
        .map(|l| l["data"]["result"].as_str().unwrap().to_owned())
        .collect()
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

fn entries(p: &Path) -> usize {
    std::fs::read_dir(p).unwrap().count()
}

#[tokio::test(flavor = "multi_thread")]
async fn signs_only_sign_ins_at_listed_servers() {
    const ID: &[u8] = b"session-1-session-1-session-1-32";
    const ED: &str = "ssh-ed25519";
    let (ed, rsa, other) = (
        make_key(Algorithm::Ed25519),
        make_key(RSA),
        make_key(Algorithm::Ed25519),
    );
    let ecdsa = make_key(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    });
    let (host, host2, foreign) = (
        make_key(Algorithm::Ed25519),
        make_key(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        }),
        make_key(Algorithm::Ed25519),
    );
    let vault = TestVault::with(&[
        // the public key in the item is wrong on purpose: it is not used
        ssh_item("ed", &pem(&ed), &line(&other)),
        ssh_item("rsa", &pem(&rsa), &line(&rsa)),
        ssh_item("ecdsa", &pem(&ecdsa), &line(&ecdsa)),
        ssh_item("without a rule", &pem(&other), &line(&other)),
        note("not a key", "hello"),
        ssh_item("late", &pem(&other), &line(&other)),
    ])
    .await;
    let dir = private_dir();
    let ids = &vault.ids;
    let rules = [
        share(dir.path()),
        ssh_rule(&ids[0], &[&host], "max_uses = 2"),
        ssh_rule(&ids[1], &[&host, &host2], ""),
        ssh_rule(&ids[2], &[&host], ""),
        ssh_rule(&ids[4], &[&host], ""),
        ssh_rule(&ids[5], &[&host], "expires = \"2020-01-01T00:00:00Z\""),
    ]
    .concat();
    let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
    for k in [&ed, &rsa, &ecdsa, &other] {
        s.secrets.extend(parts(&pem(k)));
    }

    let r = s.tool("ssh_identities", json!({})).await.unwrap();
    let finger = |k: &PrivateKey| k.fingerprint(HashAlg::Sha256).to_string();
    let good = |i: usize, k: &PrivateKey, usable: bool| json!({"item_id": ids[i], "public_key": line(k), "fingerprint": finger(k), "usable": usable});
    let bad =
        |i: usize| json!({"item_id": ids[i], "usable": false, "error": "unsupported_ssh_key"});
    let want = json!({"identities": [good(0, &ed, true), good(1, &rsa, true), bad(2), bad(4), good(5, &other, false)]});
    assert_eq!(r, want);
    let info = s.tool("ssh_agent_info", json!({})).await.unwrap();
    let socket = info["socket"].as_str().unwrap().to_owned();
    assert_eq!(mode(Path::new(&socket)), 0o600);
    assert_eq!(mode(Path::new(&socket).parent().unwrap()), 0o700);
    // a rule for SSH allows nothing else
    let site = json!({"item_id": vault.ids[0], "url": "https://site.example.test"});
    for (tool, args) in [
        ("web_login", site),
        ("tls_export", json!({"item_id": vault.ids[0]})),
    ] {
        let r = s.tool(tool, args).await;
        assert_eq!(r.unwrap_err(), "not_allowed", "{tool}");
    }

    let mut refused = Vec::new();
    // without a binding
    let mut c = Client::new(&socket).await;
    assert_eq!(c.keys().await, [blob(&ed), blob(&rsa)]);
    assert!(c.sign(&ed, &sign_in(ID, &ed, ED, None), 0).await.is_none());
    refused.push("not_bound");
    // bindings that are not accepted, also not when a good one follows
    for (signer, forwarded) in [(&foreign, 0), (&host, 1), (&host, 2)] {
        let mut c = Client::new(&socket).await;
        assert!(!c.bind(&host, signer, ID, forwarded).await);
        assert!(!c.bind(&host, &host, ID, 0).await);
        assert_eq!(c.keys().await, Vec::<Vec<u8>>::new());
        assert!(c.sign(&ed, &sign_in(ID, &ed, ED, None), 0).await.is_none());
        refused.push("not_bound");
    }
    // a second binding makes the first one void
    let mut c = Client::new(&socket).await;
    assert!(c.bind(&host, &host, ID, 0).await);
    assert!(!c.bind(&host2, &host2, b"another", 0).await);
    assert!(c.sign(&ed, &sign_in(ID, &ed, ED, None), 0).await.is_none());
    refused.push("not_bound");
    // servers that are not listed, or not for this key
    let mut c = Client::new(&socket).await;
    assert!(c.bind(&foreign, &foreign, ID, 0).await);
    assert_eq!(c.keys().await, Vec::<Vec<u8>>::new());
    assert!(c.sign(&ed, &sign_in(ID, &ed, ED, None), 0).await.is_none());
    let mut c = Client::new(&socket).await;
    assert!(c.bind(&host2, &host2, ID, 0).await);
    assert_eq!(c.keys().await, [blob(&rsa)]);
    assert!(c.sign(&ed, &sign_in(ID, &ed, ED, None), 0).await.is_none());
    refused.extend(["host_not_listed"; 2]);

    let mut c = Client::new(&socket).await;
    assert!(c.bind(&host, &host, ID, 0).await);
    assert_eq!(c.keys().await, [blob(&ed), blob(&rsa)]);
    // anything but the sign-in with this key in this session
    let good = sign_in(ID, &ed, ED, None);
    let mut file = b"SSHSIG".to_vec();
    string(&mut file, b"git");
    let mut unsigned = good.clone();
    let at = unsigned.windows(9).position(|w| w == b"publickey").unwrap() + 9;
    assert_eq!(std::mem::replace(&mut unsigned[at], 0), 1);
    let mut other_service = good.clone();
    let at = other_service
        .windows(14)
        .position(|w| w == b"ssh-connection")
        .unwrap();
    other_service[at..at + 14].copy_from_slice(b"ssh-otherthing");
    for data in [
        sign_in(b"session-2-session-2-session-2-32", &ed, ED, None), // passed on by another server
        sign_in(ID, &other, ED, None),
        sign_in(ID, &ed, "rsa-sha2-512", None),
        sign_in(ID, &ed, ED, Some(&host2)),
        [&good[..], b"x"].concat(),
        good[..good.len() - 1].to_vec(),
        other_service,
        unsigned,
        file,
        b"text".to_vec(),
        Vec::new(),
    ] {
        assert!(c.sign(&ed, &data, 0).await.is_none(), "{data:?}");
        refused.push("not_a_sign_in");
    }
    // keys without a rule, of a kind that is not supported, and with an expired rule
    for k in [&foreign, &ecdsa] {
        assert!(c.sign(k, &sign_in(ID, k, ED, None), 0).await.is_none());
        refused.push("not_allowed");
    }
    assert!(
        c.sign(&other, &sign_in(ID, &other, ED, None), 0)
            .await
            .is_none()
    );
    refused.push("rule_expired");
    // RSA with SHA-1
    for (flags, name) in [
        (0, "ssh-rsa"),
        (1, "ssh-rsa"),
        (0, "rsa-sha2-256"),
        (6, "rsa-sha2-512"),
    ] {
        assert!(
            c.sign(&rsa, &sign_in(ID, &rsa, name, None), flags)
                .await
                .is_none()
        );
        refused.push("sha1_refused");
    }
    assert!(
        c.sign(&rsa, &sign_in(ID, &rsa, "ssh-rsa", None), 4)
            .await
            .is_none()
    );
    refused.push("not_a_sign_in");

    // what is allowed; nothing above was counted
    let mut signed = 0;
    for (flags, name) in [(2, "rsa-sha2-256"), (4, "rsa-sha2-512")] {
        for h in [None, Some(&host)] {
            let data = sign_in(ID, &rsa, name, h);
            let sig = c.sign(&rsa, &data, flags).await.expect(name);
            assert_eq!(sig.algorithm().as_str(), name);
            rsa.public_key().key_data().verify(&data, &sig).unwrap();
            signed += 1;
        }
    }
    for h in [None, Some(&host)] {
        let data = sign_in(ID, &ed, ED, h);
        let sig = c.sign(&ed, &data, 0).await.unwrap();
        ed.public_key().key_data().verify(&data, &sig).unwrap();
        signed += 1;
    }
    assert!(c.sign(&ed, &good, 0).await.is_none());
    refused.push("no_uses_left");
    assert_eq!(c.keys().await, [blob(&rsa)]);

    // other messages: add, remove, remove all, lock, an unknown extension, nonsense
    for m in [
        &[17u8, 0, 0, 0, 0][..],
        &[18],
        &[19],
        &[22, 0, 0, 0, 0],
        &[27, 0, 0, 0, 1, b'x'],
        &[11, 1],
        &[0],
    ] {
        assert_eq!(c.ask(m).await, [5], "{m:?}");
    }
    // sign requests that are cut off, or have something behind them
    let mut long = vec![13];
    for part in [&blob(&ed)[..], &good] {
        string(&mut long, part);
    }
    long.extend([0; 5]);
    for m in [&[13u8][..], &[13, 9], &long[..long.len() - 2], &long] {
        assert_eq!(c.ask(m).await, [5]);
        refused.push("malformed");
    }
    // a message that is too long ends the connection
    c.0.write_all(&(1u32 << 20).to_be_bytes()).await.unwrap();
    let mut rest = [0; 8];
    let end = tokio::time::timeout(Duration::from_secs(5), c.0.read(&mut rest)).await;
    assert_eq!(end.expect("in time").unwrap(), 0);
    refused.push("bad_length");

    let log = s.finish().await;
    refused.sort_unstable();
    let mut got = results(&log, "ssh_sign");
    got.retain(|r| r != "signed");
    got.sort_unstable();
    assert_eq!(got, refused);
    assert_eq!(results(&log, "ssh_sign").len(), refused.len() + signed);
    assert!(
        log.contains(&finger(&host)) && log.contains("rsa-sha2-256"),
        "{log}"
    );
    assert_eq!(entries(dir.path()), 0, "the socket is gone");
}

#[tokio::test(flavor = "multi_thread")]
async fn signatures_at_the_same_time_do_not_exceed_max_uses() {
    const ID: &[u8] = b"session-1-session-1-session-1-32";
    let (key, host) = (make_key(RSA), make_key(Algorithm::Ed25519));
    let vault = TestVault::with(&[ssh_item("rsa", &pem(&key), &line(&key))]).await;
    let dir = private_dir();
    let rules = share(dir.path()) + &ssh_rule(&vault.ids[0], &[&host], "max_uses = 5");
    let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
    let info = s.tool("ssh_agent_info", json!({})).await.unwrap();
    let socket = info["socket"].as_str().unwrap();
    let mut clients = Vec::new();
    for _ in 0..15 {
        let mut c = Client::new(socket).await;
        assert!(c.bind(&host, &host, ID, 0).await);
        clients.push(c);
    }
    let data = sign_in(ID, &key, "rsa-sha2-512", None);
    // The vault is still closed. All requests are written before the first one can be answered.
    let all = clients.iter_mut().map(|c| c.sign(&key, &data, 4));
    let signed = futures_util::future::join_all(all).await;
    assert_eq!(signed.iter().flatten().count(), 5);
    drop(clients);
    let log = s.finish().await;
    let got = results(&log, "ssh_sign");
    let count = |r: &str| got.iter().filter(|g| *g == r).count();
    assert_eq!(
        (count("signed"), count("no_uses_left"), got.len()),
        (5, 10, 15)
    );
}

/// The service in this process. While a file `wait` is in `dir`, the vault does not get its password; `asked` says that it waits.
fn service(vault: &TestVault, dir: &Path, rules: &str) -> Arc<Service> {
    std::fs::write(dir.join("master"), MASTER).unwrap();
    let script = "cd \"$0\"; : >asked; while [ -e wait ]; do sleep 0.05; done; cat master";
    let text = format!(
        "[vault]\nurl = {:?}\nemail = {:?}\nmaster_password_command = ['/bin/sh', '-c', '{script}', {dir:?}]\n[browser]\n\
         executable = '/bin/false'\ncdp_endpoint = {NOWHERE:?}\n{}{rules}",
        vault.url,
        vault.email,
        share(&dir.join("share")),
    );
    Arc::new(Service::new(Config::parse(&text).unwrap()).unwrap())
}

fn serve_agent(s: &Arc<Service>) -> tokio::task::JoinHandle<()> {
    let listener = s.open_share().unwrap().unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
    tokio::spawn(vaultwarden_mcp::ssh::serve(Arc::clone(s), listener))
}

/// Only what succeeds keeps the vault open: not listing keys, and not requests that are refused.
#[tokio::test(flavor = "multi_thread")]
async fn refused_requests_do_not_keep_the_vault_open() {
    const ID: &[u8] = b"session-1-session-1-session-1-32";
    let (key, host) = (make_key(Algorithm::Ed25519), make_key(Algorithm::Ed25519));
    let vault = TestVault::with(&[
        ssh_item("ed", &pem(&key), &line(&key)),
        note("not a certificate", "hello"),
    ])
    .await;
    let dir = private_dir();
    let rules = ssh_rule(&vault.ids[0], &[&host], "") + &tls_rule(&vault.ids[1], "");
    let s = service(&vault, dir.path(), &rules);
    let agent = serve_agent(&s);
    // looks once whether the vault was idle for this long, and locks it then
    let check = |limit| tokio::time::timeout(Duration::ZERO, s.lock_when_idle(limit));
    let unlocked = || s.status()["vault_unlocked"] == true;
    let socket = s.ssh_agent_info().unwrap()["socket"]
        .as_str()
        .unwrap()
        .to_owned();

    let since = Instant::now();
    let mut silent = Client::new(&socket).await;
    let mut c = Client::new(&socket).await;
    assert!(c.bind(&host, &host, ID, 0).await);
    let good = sign_in(ID, &key, "ssh-ed25519", None);
    // the first question opens the vault
    assert_eq!(c.keys().await, [blob(&key)]);
    assert!(unlocked());
    let opened = Instant::now();
    for _ in 0..3 {
        assert!(s.tls_export(&vault.ids[1]).await.is_err());
        assert!(c.sign(&host, &good, 0).await.is_none());
        assert!(c.sign(&key, b"text", 0).await.is_none());
        assert_eq!(c.keys().await, [blob(&key)]);
    }
    assert!(unlocked());
    // The last use was before `opened`, unless one of the requests above counted.
    let _ = check(opened.elapsed()).await;
    assert!(!unlocked(), "refused requests kept it open");
    // while it is locked, none of these opens it
    assert!(c.sign(&host, &good, 0).await.is_none());
    assert!(c.sign(&key, b"text", 0).await.is_none());
    assert_eq!(c.keys().await, [blob(&key)]);
    assert!(!unlocked());
    // a good request does, and keeps it open
    let limit = Duration::from_secs(1);
    let mut judged = false;
    for _ in 0..20 {
        assert!(c.sign(&key, &good, 0).await.is_some());
        assert!(unlocked());
        tokio::time::sleep(limit).await;
        let used = Instant::now();
        assert!(c.sign(&key, &good, 0).await.is_some());
        let _ = check(limit).await;
        // On a machine so slow that the limit has passed since this use, the vault may be locked: try again.
        if used.elapsed() < limit {
            assert!(unlocked(), "in use");
            judged = true;
            break;
        }
    }
    assert!(judged, "the machine is too slow for this test");
    // a client that says nothing is sent away
    let end = tokio::time::timeout(Duration::from_secs(20), silent.0.read_u8()).await;
    assert!(end.expect("in time").is_err());
    assert!(since.elapsed() >= Duration::from_secs(4));
    agent.abort();
    s.close();
}

/// A rule that expires while the vault is being opened is not used any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_can_expire_while_the_vault_opens() {
    const ID: &[u8] = b"session-1-session-1-session-1-32";
    let (key, host) = (make_key(Algorithm::Ed25519), make_key(Algorithm::Ed25519));
    // An account for each: the fake server knows one session at a time.
    let vault = TestVault::with(&[ssh_item("ed", &pem(&key), &line(&key))]).await;
    let web_vault = TestVault::with(&[common::login_item("login", "https://a.test")]).await;
    let ends = time::OffsetDateTime::now_utc() + time::Duration::seconds(10);
    let expires = ends
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let ssh = ssh_rule(&vault.ids[0], &[&host], &format!("expires = {expires:?}"));
    let web = common::allow(&web_vault.ids[0]) + &format!("\nexpires = {expires:?}\n");
    let (one, two) = (private_dir(), private_dir());

    // SSH: the keys are known and the vault is locked again
    let s = service(&vault, one.path(), &ssh);
    let agent = serve_agent(&s);
    let socket = s.ssh_agent_info().unwrap()["socket"].clone();
    let mut c = Client::new(socket.as_str().unwrap()).await;
    assert!(c.bind(&host, &host, ID, 0).await);
    assert_eq!(c.keys().await, [blob(&key)]);
    s.lock();
    let w = service(&web_vault, two.path(), &web);
    for dir in [&one, &two] {
        let _ = std::fs::remove_file(dir.path().join("asked"));
        std::fs::write(dir.path().join("wait"), "").unwrap();
    }
    let data = sign_in(ID, &key, "ssh-ed25519", None);
    let expire = async {
        // The password is asked for, so both have passed the first look at the rule.
        while [&one, &two]
            .iter()
            .any(|d| !d.path().join("asked").exists())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        while time::OffsetDateTime::now_utc() <= ends {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for dir in [&one, &two] {
            std::fs::remove_file(dir.path().join("wait")).unwrap();
        }
    };
    let wanted = Wanted {
        url: Some(web_vault.uris[0].parse().unwrap()),
        item_id: Some(web_vault.ids[0].clone()),
        username: None,
    };
    let all = async { tokio::join!(c.sign(&key, &data, 0), w.web_login(wanted), expire) };
    let (signed, login, ()) = tokio::time::timeout(Duration::from_secs(60), all)
        .await
        .expect("in time");
    for s in [&s, &w] {
        assert!(s.status()["vault_unlocked"] == true, "it was opened");
    }
    assert!(signed.is_none());
    // any later step would fail in another way: there is no browser
    assert_eq!(login.unwrap_err()["error"], "rule_expired");
    agent.abort();
    s.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_rule_there_is_no_socket_and_no_file() {
    let vault = TestVault::with(&[note("n", "hello")]).await;
    let dir = private_dir();
    let mut s = Server::start_with(&vault, NOWHERE, &share(dir.path()), "Wrong-Master-5512").await;
    assert_eq!(entries(dir.path()), 0);
    let r = s.tool("ssh_agent_info", json!({})).await;
    assert_eq!(r.unwrap_err(), "no_ssh_agent");
    // the wrong password is not noticed: the vault stays closed
    let r = s.tool("ssh_identities", json!({})).await.unwrap();
    assert_eq!(r, json!({"identities": []}));
    let r = s.tool("tls_export", json!({"item_id": vault.ids[0]})).await;
    assert_eq!(r.unwrap_err(), "not_allowed");
    s.finish().await;
}

// ------------------------------------------------------------------------------------- TLS files

struct Issuer {
    pem: String,
    der: rustls::pki_types::CertificateDer<'static>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

fn issuer(name: &str) -> Issuer {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name.push(rcgen::DnType::CommonName, name);
    let cert = p.self_signed(&key).unwrap();
    Issuer {
        pem: cert.pem(),
        der: cert.der().clone(),
        issuer: rcgen::Issuer::new(p, key),
    }
}

impl Issuer {
    fn make(&self, name: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().unwrap();
        let p = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
        (p.signed_by(&key, &self.issuer).unwrap(), key)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn exports_go_away_and_never_show_the_key() {
    let ca = issuer("Test CA");
    let (cert, key) = ca.make("agent.test");
    let notes = format!("{}{}{}", cert.pem(), ca.pem, key.serialize_pem());
    let mut in_a_field = note("in a field", "see the field");
    in_a_field.fields = vec![field("key", &notes, 1)];
    let mut login = common::login_item("login", "https://a.test");
    login.notes = notes.clone();
    let vault = TestVault::with(&[
        note("good", &notes),
        note("no key", &cert.pem()),
        in_a_field,
        login,
        note("short", &notes),
        note("expired", &notes),
    ])
    .await;
    let ids = vault.ids.clone();
    let dir = private_dir();
    let soon = time::OffsetDateTime::now_utc() + time::Duration::seconds(12);
    let soon = soon
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let rules = [
        share(dir.path()),
        tls_rule(&ids[0], "max_uses = 3"),
        tls_rule(&ids[1], ""),
        tls_rule(&ids[2], ""),
        tls_rule(&ids[3], ""),
        tls_rule(&ids[4], &format!("expires = {soon:?}")),
        tls_rule(&ids[5], "expires = \"2020-01-01T00:00:00Z\""),
    ]
    .concat();
    let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
    s.secrets.push(key.serialize_pem().into_bytes());
    s.secrets.push(key.serialize_der());
    s.secrets.extend(
        key.serialize_pem()
            .lines()
            .filter(|l| l.len() == 64)
            .map(|l| l.as_bytes().to_vec()),
    );
    // the one with little time first
    let short = s
        .tool("tls_export", json!({"item_id": ids[4]}))
        .await
        .unwrap();
    let short = PathBuf::from(short["key_file"].as_str().unwrap());
    assert!(short.exists());

    let r = s
        .tool("tls_export", json!({"item_id": ids[0]}))
        .await
        .unwrap();
    let mut names: Vec<_> = r.as_object().unwrap().keys().cloned().collect();
    names.sort();
    assert_eq!(names, ["certificate_file", "key_file", "removed_at"]);
    let file = |k: &str| PathBuf::from(r[k].as_str().unwrap());
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap().replace('\r', "");
    assert_eq!(mode(&file("key_file")), 0o600);
    assert_eq!(mode(&file("certificate_file")), 0o600);
    assert_eq!(mode(file("key_file").parent().unwrap()), 0o700);
    assert_eq!(
        read(file("key_file")),
        key.serialize_pem().replace('\r', "")
    );
    assert_eq!(
        read(file("certificate_file")),
        format!("{}{}", cert.pem(), ca.pem).replace('\r', "")
    );
    // again: another place
    let again = s
        .tool("tls_export", json!({"item_id": ids[0]}))
        .await
        .unwrap();
    assert_ne!(again["key_file"], r["key_file"]);
    for (id, want) in [
        (&ids[1], "bad_tls_item"),
        (&ids[2], "bad_tls_item"),
        (&ids[3], "bad_tls_item"),
        (&ids[5], "rule_expired"),
    ] {
        let r = s.tool("tls_export", json!({"item_id": id})).await;
        assert_eq!(r.unwrap_err(), want);
    }
    let r = s
        .tool("tls_export", json!({"item_id": ids[0], "path": "/tmp/x"}))
        .await;
    assert_eq!(r.unwrap_err(), "bad_arguments");
    for _ in 0..200 {
        if !short.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!short.parent().unwrap().exists(), "the rule has expired");
    assert!(file("key_file").exists());
    // the path that was given out for one item never leads to the key of another
    let later = s
        .tool("tls_export", json!({"item_id": ids[0]}))
        .await
        .unwrap();
    assert_ne!(later["key_file"].as_str(), short.to_str());
    assert!(!short.exists());
    let r = s.tool("tls_export", json!({"item_id": ids[0]})).await;
    assert_eq!(r.unwrap_err(), "no_uses_left");
    let log = s.finish().await;
    assert!(log.contains("exported_files_removed"), "{log}");
    assert_eq!(entries(dir.path()), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signal_removes_the_files_and_so_does_the_next_start_after_a_kill() {
    let ca = issuer("Test CA");
    let (cert, key) = ca.make("agent.test");
    let vault =
        TestVault::with(&[note("n", &format!("{}{}", cert.pem(), key.serialize_pem()))]).await;
    let id = &vault.ids[0];
    let dir = private_dir();
    let rules = format!("{}{}", share(dir.path()), tls_rule(id, ""));
    for signal in ["TERM", "INT", "HUP"] {
        let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
        s.tool("tls_export", json!({"item_id": id})).await.unwrap();
        assert_eq!(entries(dir.path()), 1);
        s.signal(signal).await;
        assert_eq!(entries(dir.path()), 0, "{signal}");
    }
    let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
    let r = s.tool("tls_export", json!({"item_id": id})).await.unwrap();
    s.kill_hard().await;
    assert!(
        Path::new(r["key_file"].as_str().unwrap()).exists(),
        "this is a known limit"
    );
    s.run_again("check").await;
    assert_eq!(entries(dir.path()), 1, "check removes nothing");
    s.run_again("serve").await;
    assert_eq!(entries(dir.path()), 0);

    // the rule is gone at the next start, and somebody put a file next to the key
    let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
    let r = s.tool("tls_export", json!({"item_id": id})).await.unwrap();
    let key_file = PathBuf::from(r["key_file"].as_str().unwrap());
    let foreign = key_file.with_file_name("note");
    std::fs::write(&foreign, "x").unwrap();
    s.kill_hard().await;
    let text = std::fs::read_to_string(s.config_file()).unwrap();
    let (before, _) = text.split_once("[[allow]]").unwrap();
    std::fs::write(s.config_file(), before).unwrap();
    s.run_again("serve").await;
    assert!(!key_file.exists() && foreign.exists());
    assert_eq!(entries(key_file.parent().unwrap()), 1);
}

/// A server that asks for a certificate of `ca` and answers with "hello".
async fn mtls(ca: &Issuer) -> u16 {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der.clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let (cert, key) = ca.make("localhost");
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(mut c) = tls.accept(tcp).await else {
                    return;
                };
                let mut buf = [0; 4096];
                if c.read(&mut buf).await.is_ok_and(|n| n > 0) {
                    let _ = c
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                        .await;
                    let _ = c.shutdown().await;
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs curl"]
async fn curl_signs_in_with_an_exported_certificate() {
    let (ca, stranger) = (issuer("Test CA"), issuer("Another CA"));
    let item = |i: &Issuer| {
        let (cert, key) = i.make("agent.test");
        note("n", &format!("{}{}", cert.pem(), key.serialize_pem()))
    };
    let vault = TestVault::with(&[item(&ca), item(&stranger)]).await;
    let dir = private_dir();
    let rules = [
        share(dir.path()),
        tls_rule(&vault.ids[0], ""),
        tls_rule(&vault.ids[1], ""),
    ]
    .concat();
    let port = mtls(&ca).await;
    let own = tempfile::tempdir().unwrap();
    let ca_file = own.path().join("ca.pem");
    std::fs::write(&ca_file, &ca.pem).unwrap();
    let curl = |more: Vec<String>| {
        let mut c = Command::new("curl");
        c.args([
            "-sS",
            "-q",
            "--noproxy",
            "*",
            "--max-time",
            "20",
            "--cacert",
        ])
        .arg(&ca_file)
        .args(more)
        .arg(format!("https://localhost:{port}/"));
        async move { c.output().await.unwrap() }
    };
    let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
    let mut outputs = Vec::new();
    for id in &vault.ids {
        let r = s.tool("tls_export", json!({"item_id": id})).await.unwrap();
        let path = |k: &str| r[k].as_str().unwrap().to_owned();
        let args = [
            "--cert".into(),
            path("certificate_file"),
            "--key".into(),
            path("key_file"),
        ];
        outputs.push(curl(args.into()).await);
    }
    assert_eq!(outputs[0].stdout, b"hello", "{:?}", outputs[0]);
    assert!(
        outputs[1].stdout.is_empty(),
        "a certificate of another issuer"
    );
    assert!(curl(Vec::new()).await.stdout.is_empty(), "no certificate");
    s.finish().await;
}

// ------------------------------------------------------------------------------------- OpenSSH

/// `sshd` of the current user on loopback, which lets these keys in.
struct Sshd {
    port: u16,
    _process: Child,
    _dir: tempfile::TempDir,
}

impl Sshd {
    async fn start(host: &PrivateKey, users: &[&PrivateKey]) -> Self {
        let dir = private_dir();
        let file = |name: &str, text: &str| {
            let p = dir.path().join(name);
            let mut f = std::fs::File::create(&p).unwrap();
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .unwrap();
            f.write_all(text.as_bytes()).unwrap();
            p
        };
        let host = file("host", &pem(host));
        let keys: String = users.iter().map(|k| line(k) + "\n").collect();
        let keys = file("keys", &keys);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let cfg = file(
            "config",
            &format!(
                "ListenAddress 127.0.0.1:{port}\nHostKey {}\nAuthorizedKeysFile {}\nPidFile none\nStrictModes no\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nAllowAgentForwarding yes\n",
                host.display(),
                keys.display()
            ),
        );
        let process = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(cfg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("sshd");
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Sshd {
            port,
            _process: process,
            _dir: dir,
        }
    }
}

/// `ssh` that uses nothing of the person who runs the test: no configuration, no key, no agent but ours.
fn ssh_options(known: &Path) -> Vec<String> {
    let mut v = vec!["-F".to_owned(), "none".to_owned()];
    for o in [
        "IdentityFile=none",
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "GlobalKnownHostsFile=/dev/null",
        "ConnectTimeout=20",
        &format!("UserKnownHostsFile={}", known.display()),
    ] {
        v.extend(["-o".to_owned(), o.to_owned()]);
    }
    v
}

async fn run(c: &mut Command) -> (bool, String) {
    let o = tokio::time::timeout(Duration::from_secs(40), c.kill_on_drop(true).output())
        .await
        .expect("in time")
        .unwrap();
    let text = [o.stdout, o.stderr].concat();
    (
        o.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs sshd, ssh and git"]
async fn ssh_and_git_sign_in() {
    let (ed, rsa) = (make_key(Algorithm::Ed25519), make_key(RSA));
    let (host, foreign) = (make_key(Algorithm::Ed25519), make_key(Algorithm::Ed25519));
    let work = tempfile::tempdir().unwrap();
    // a key with a passphrase, and one of a kind that is not supported, as ssh-keygen makes them
    let mut made = Vec::new();
    for (name, args) in [
        ("locked", ["-t", "ed25519", "-N", "made-up phrase"]),
        ("ecdsa", ["-t", "ecdsa", "-N", ""]),
        ("weak", ["-trsa", "-b1024", "-N", ""]),
    ] {
        let f = work.path().join(name);
        let mut c = Command::new("ssh-keygen");
        let (ok, out) = run(c.args(["-q", "-f"]).arg(&f).args(args)).await;
        assert!(ok, "{out}");
        let public = std::fs::read_to_string(f.with_extension("pub")).unwrap();
        made.push(ssh_item(
            name,
            &std::fs::read_to_string(&f).unwrap(),
            public.trim(),
        ));
    }
    let mut items = vec![
        ssh_item("ed", &pem(&ed), &line(&ed)),
        ssh_item("rsa", &pem(&rsa), &line(&rsa)),
    ];
    items.extend(made);
    let vault = TestVault::with(&items).await;
    let ids = &vault.ids;
    let both = [&ed, &rsa];
    let listed = Sshd::start(&host, &both).await;
    let unlisted = Sshd::start(&foreign, &both).await;
    let only_rsa = Sshd::start(&host, &[&rsa]).await;
    let known = work.path().join("known_hosts");
    let entry = |s: &Sshd, k: &PrivateKey| format!("[127.0.0.1]:{} {}\n", s.port, line(k));
    std::fs::write(
        &known,
        entry(&listed, &host) + &entry(&unlisted, &foreign) + &entry(&only_rsa, &host),
    )
    .unwrap();

    let dir = private_dir();
    let mut rules = share(dir.path());
    rules += &ssh_rule(&ids[0], &[&host], "max_uses = 5");
    for id in &ids[1..] {
        rules += &ssh_rule(id, &[&host], "");
    }
    let mut s = Server::start_with(&vault, NOWHERE, &rules, MASTER).await;
    for k in both {
        s.secrets.extend(parts(&pem(k)));
    }
    let r = s.tool("ssh_identities", json!({})).await.unwrap();
    let errors: Vec<_> = r["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["error"].clone())
        .collect();
    let no = json!("unsupported_ssh_key");
    assert_eq!(
        errors,
        [json!(null), json!(null), no.clone(), no.clone(), no]
    );
    let info = s.tool("ssh_agent_info", json!({})).await.unwrap();
    let socket = info["socket"].as_str().unwrap().to_owned();
    let ssh = |to: &Sshd, more: &[&str], command: &str| {
        let mut c = Command::new("ssh");
        c.args(ssh_options(&known))
            .args(more)
            .args(["-p", &to.port.to_string(), "127.0.0.1", command])
            .env("SSH_AUTH_SOCK", &socket)
            .stdin(Stdio::null());
        c
    };

    // ed25519 (1), RSA
    let (ok, out) = run(&mut ssh(&listed, &[], "echo in")).await;
    assert!(ok && out.contains("in"), "{out}");
    let (ok, out) = run(&mut ssh(&only_rsa, &[], "echo in")).await;
    assert!(ok, "{out}"); // offers ed25519 first, which is not signed for: the server says no before
    // a server that would let the key in, but is not listed
    let (ok, out) = run(&mut ssh(&unlisted, &[], "echo in")).await;
    assert!(!ok && out.contains("Permission denied"), "{out}");
    // forwarding: the other side sees an agent without keys (2)
    let (ok, out) = run(&mut ssh(&listed, &["-A"], "ssh-add -L; echo done")).await;
    assert!(
        ok && out.contains("no identities") && out.contains("done"),
        "{out}"
    );
    // files are not signed
    let text = work.path().join("text");
    std::fs::write(&text, "x").unwrap();
    let public = work.path().join("ed.pub");
    std::fs::write(&public, line(&ed)).unwrap();
    let mut c = Command::new("ssh-keygen");
    c.args(["-Y", "sign", "-n", "file", "-f"])
        .args([&public, &text])
        .env("SSH_AUTH_SOCK", &socket)
        .stdin(Stdio::null());
    let (ok, out) = run(&mut c).await;
    assert!(!ok, "{out}");
    assert!(!work.path().join("text.sig").exists());
    // nor does it take keys, or give any away
    let mut c = Command::new("ssh-add");
    c.arg("-D")
        .env("SSH_AUTH_SOCK", &socket)
        .stdin(Stdio::null());
    assert!(!run(&mut c).await.0);

    // git: clone (3), push (4)
    let git = |args: &[&str]| {
        let mut c = Command::new("git");
        c.args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.test",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_SSH_COMMAND",
            format!("ssh {}", ssh_options(&known).join(" ")),
        )
        .env("SSH_AUTH_SOCK", &socket)
        .current_dir(work.path())
        .stdin(Stdio::null());
        c
    };
    let (ok, out) = run(&mut git(&["init", "-q", "--bare", "origin.git"])).await;
    assert!(ok, "{out}");
    let address = |s: &Sshd| {
        format!(
            "ssh://127.0.0.1:{}{}/origin.git",
            s.port,
            work.path().display()
        )
    };
    let (ok, out) = run(&mut git(&["clone", "-q", &address(&listed), "copy"])).await;
    assert!(ok, "{out}");
    let (ok, out) = run(&mut git(&[
        "-C",
        "copy",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "one",
    ]))
    .await;
    assert!(ok, "{out}");
    let (ok, out) = run(&mut git(&[
        "-C",
        "copy",
        "push",
        "-q",
        "origin",
        "HEAD:main",
    ]))
    .await;
    assert!(ok, "{out}");
    let (ok, out) = run(&mut git(&[
        "-C",
        "origin.git",
        "log",
        "--format=%s",
        "main",
    ]))
    .await;
    assert!(ok && out.trim() == "one", "{out}");
    let (ok, out) = run(&mut git(&["clone", "-q", &address(&unlisted), "copy2"])).await;
    assert!(!ok && out.contains("Permission denied"), "{out}");

    // the fifth use is the last one of this key; then the other one is left
    let only_ed = Sshd::start(&host, &[&ed]).await;
    let mut all = std::fs::read_to_string(&known).unwrap();
    all += &entry(&only_ed, &host);
    std::fs::write(&known, all).unwrap();
    assert!(run(&mut ssh(&only_ed, &[], "true")).await.0);
    let (ok, out) = run(&mut ssh(&only_ed, &[], "true")).await;
    assert!(!ok && out.contains("Permission denied"), "{out}");
    assert!(run(&mut ssh(&listed, &[], "true")).await.0);

    let log = s.finish().await;
    let signed = results(&log, "ssh_sign")
        .iter()
        .filter(|r| *r == "signed")
        .count();
    assert_eq!(signed, 7, "{log}"); // five with ed25519, two with RSA
    assert!(log.contains("not_bound"), "{log}");
}

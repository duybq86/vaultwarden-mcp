//! The daemon: the real program, spoken to over HTTP.

mod common;

use std::process::Stdio;
use std::time::Duration;

use common::{AgentBrowser, MASTER, TestVault, allow, assert_clean, login_item};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest as _};
use vaultwarden_mcp::config::Config;
use vaultwarden_mcp::service::Service;

const TOKEN: &str = "test-token-0123456789abcdef-0123456789abcdef";

fn private(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A configuration with its files in `dir`. `daemon` is added to the section of that name.
fn configure(dir: &std::path::Path, v: &TestVault, cdp: &str, daemon: &str) -> String {
    private(&dir.join("master"), MASTER);
    private(&dir.join("token"), TOKEN);
    format!(
        "[vault]\nurl = {:?}\nemail = {:?}\nmaster_password_file = {:?}\n[browser]\nexecutable = '/bin/false'\n\
         cdp_endpoint = {cdp:?}\n[daemon]\nlisten = '127.0.0.1:0'\n{daemon}\n{}",
        v.url,
        v.email,
        dir.join("master"),
        allow(&v.ids[0])
    )
}

struct Daemon {
    child: tokio::process::Child,
    log: BufReader<tokio::process::ChildStderr>,
    at: String,
    _dir: tempfile::TempDir,
}

fn run(config: &std::path::Path) -> tokio::process::Child {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_vaultwarden-mcp"))
        .args(["daemon", "--config"])
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

impl Daemon {
    async fn start(v: &TestVault, cdp: &str, daemon: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let token = format!("token_file = {:?}\n{daemon}", dir.path().join("token"));
        let file = dir.path().join("c.toml");
        private(&file, &configure(dir.path(), v, cdp, &token));
        let mut child = run(&file);
        let mut log = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        log.read_line(&mut line).await.unwrap();
        let l: Value = serde_json::from_str(&line).expect(&line);
        assert_eq!(l["event"], "listening");
        Daemon {
            child,
            log,
            at: l["at"].as_str().unwrap().to_owned(),
            _dir: dir,
        }
    }

    /// Sends a request as it stands and gives status and body.
    async fn raw(&self, text: &str) -> (u16, String) {
        let mut c = TcpStream::connect(&self.at).await.unwrap();
        c.write_all(text.as_bytes()).await.unwrap();
        let mut a = String::new();
        c.read_to_string(&mut a).await.unwrap();
        let (head, body) = a.split_once("\r\n\r\n").expect(&a);
        let code = head.split(' ').nth(1).unwrap().parse().unwrap();
        (code, body.to_owned())
    }

    async fn post(&self, headers: &[(&str, &str)], body: &str) -> (u16, String) {
        let mut all = vec![
            ("Host", self.at.as_str()),
            ("Content-Type", "application/json"),
            ("Connection", "close"),
        ];
        all.retain(|(k, _)| !headers.iter().any(|(h, _)| h == k));
        all.extend_from_slice(headers);
        let h: String = all.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
        let n = body.len();
        self.raw(&format!(
            "POST /mcp HTTP/1.1\r\n{h}Content-Length: {n}\r\n\r\n{body}"
        ))
        .await
    }

    async fn stop(mut self) -> String {
        let id = self.child.id().unwrap().to_string();
        let k = std::process::Command::new("kill").arg(id).status().unwrap();
        assert!(k.success());
        let mut log = String::new();
        self.log.read_to_string(&mut log).await.unwrap();
        assert!(self.child.wait().await.unwrap().success());
        log
    }
}

async fn vault() -> TestVault {
    TestVault::with(&[login_item("Fake site", "https://site.example.test")]).await
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_only_clients_with_the_token() {
    let v = vault().await;
    let d = Daemon::start(&v, "http://127.0.0.1:9", "").await;
    let b = bearer();
    let auth = ("Authorization", b.as_str());
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let port = d.at.rsplit_once(':').unwrap().1;
    let (local, evil) = (format!("localhost:{port}"), format!("evil.test:{port}"));
    let own = format!("http://{}", d.at);
    for (headers, code) in [
        (vec![], 401),
        (vec![("Authorization", "Bearer wrong")], 401),
        (vec![auth], 200),
        (vec![auth, ("Host", &local)], 200),
        (vec![auth, ("Host", &evil)], 403),
        (vec![auth, ("Host", "127.0.0.1")], 403),
        // no web page may call, not even one from here
        (vec![auth, ("Origin", &own)], 403),
        (vec![auth, ("Origin", "null")], 403),
        (vec![("Origin", "https://evil.test")], 403),
        (vec![auth, ("Content-Type", "text/plain")], 415),
        (vec![auth, ("Mcp-Protocol-Version", "2025-06-18")], 200),
        (vec![auth, ("Mcp-Protocol-Version", "1999-01-01")], 400),
    ] {
        assert_eq!(d.post(&headers, ping).await.0, code, "{headers:?}");
    }
    let (code, body) = d.post(&[auth], ping).await;
    assert_eq!(
        (code, body.as_str()),
        (200, r#"{"id":1,"jsonrpc":"2.0","result":{}}"#)
    );
    let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert_eq!(d.post(&[auth], note).await, (202, String::new()));
    assert_eq!(d.post(&[auth], &" ".repeat((1 << 20) + 1)).await.0, 413);
    // no event stream, and no DevTools without a URL to share them at
    for (path, code) in [("/mcp", 405), ("/json/version", 404), ("/", 404)] {
        let r = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {b}\r\nConnection: close\r\n\r\n",
            d.at
        );
        assert_eq!(d.raw(&r).await.0, code, "{path}");
    }

    let find = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"find_items"}}"#;
    let (_, body) = d.post(&[auth], find).await;
    let r: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        r["result"]["structuredContent"]["items"][0]["name"],
        "Fake site"
    );
    let log = d.stop().await;
    assert_clean("log", &log);
    assert!(!log.contains(TOKEN) && !body.contains(TOKEN));
}

#[tokio::test]
async fn does_not_start_without_a_token() {
    let v = vault().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("c.toml");
    let token = dir.path().join("token");
    let missing = dir.path().join("none");
    for (name, content) in [(&missing, TOKEN), (&token, ""), (&token, "short")] {
        let line = format!("token_file = {name:?}");
        private(
            &file,
            &configure(dir.path(), &v, "http://127.0.0.1:9", &line),
        );
        private(&token, content);
        let out = run(&file).wait_with_output().await.unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("token_file"));
    }
    let text = configure(dir.path(), &v, "http://127.0.0.1:9", "");
    let text = text.replace("[daemon]\nlisten = '127.0.0.1:0'\n", "");
    private(&file, &text);
    assert_eq!(run(&file).wait().await.unwrap().code(), Some(2));
}

/// The proxy of the agent's browser and the configuration have to name the same vault.
#[tokio::test]
async fn does_not_start_with_another_vault_host() {
    let v = vault().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("c.toml");
    let token = dir.path().join("token");
    let daemon = format!("token_file = {token:?}\nurl = 'https://{PUBLIC}'");
    let text = configure(dir.path(), &v, "http://127.0.0.1:9", &daemon);
    let text = text
        .replace("[browser]\n", "[browser]\nconfine_network = true\n")
        .replace(&v.url, "https://vault.example.test");
    private(&file, &text);
    let start = async |host: Option<&str>| {
        let mut c = tokio::process::Command::new(env!("CARGO_BIN_EXE_vaultwarden-mcp"));
        c.args(["daemon", "--config"]).arg(&file);
        if let Some(h) = host {
            c.args(["--vault-host", h]);
        }
        let out = c.kill_on_drop(true).output();
        let out = tokio::time::timeout(Duration::from_secs(5), out).await;
        let out = out.unwrap().unwrap();
        assert_eq!(out.status.code(), Some(2));
        String::from_utf8(out.stderr).unwrap()
    };
    for host in [
        None,
        Some("other.example.test"),
        Some("vault.example.test:443"),
    ] {
        assert!(start(host).await.contains("--vault-host"), "{host:?}");
    }
    // the right one gets past this check, and stops at the next problem
    std::fs::remove_file(&token).unwrap();
    assert!(
        start(Some("vault.example.test"))
            .await
            .contains("token_file")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn locks_when_idle_and_not_during_a_call() {
    let v = vault().await;
    let dir = tempfile::tempdir().unwrap();
    let token = format!("token_file = {:?}", dir.path().join("token"));
    let text = configure(dir.path(), &v, "http://127.0.0.1:9", &token);
    let s = std::sync::Arc::new(Service::new(Config::parse(&text).unwrap()).unwrap());
    let l = std::sync::Arc::clone(&s);
    let limit = Duration::from_millis(1500);
    let task = tokio::spawn(async move { l.lock_when_idle(limit).await });
    let unlocked = || s.status()["vault_unlocked"] == true;
    for _ in 0..2 {
        // takes longer than nothing, and unlocks again after the lock
        assert_eq!(
            s.find_items("").await.unwrap()["items"][0]["name"],
            "Fake site"
        );
        assert!(unlocked());
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            s.find_items("").await.unwrap();
            assert!(unlocked(), "in use");
        }
        tokio::time::sleep(limit * 2).await;
        assert!(!unlocked());
    }
    task.abort();
}

/// Terminates TLS in front of the daemon, like a reverse proxy. Gives its address and how to connect to it.
async fn tls_front(to: String) -> (String, tokio_rustls::TlsConnector) {
    use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![PUBLIC.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap().to_string();
    let accept = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let (accept, to) = (accept.clone(), to.clone());
            tokio::spawn(async move {
                let Ok(mut c) = accept.accept(c).await else {
                    return;
                };
                let mut d = TcpStream::connect(to).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut c, &mut d).await;
            });
        }
    });
    (at, std::sync::Arc::new(client).into())
}

const PUBLIC: &str = "agent.example.test";

/// An agent in another container drives its browser through the daemon behind a TLS proxy, and only with the token. No answer
/// leads it to an address without TLS, where it would send the token again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn passes_devtools_of_the_agents_browser_on() {
    let v = vault().await;
    let agent = AgentBrowser::start().await;
    let d = Daemon::start(&v, &agent.endpoint, &format!("url = 'https://{PUBLIC}'")).await;
    let b = bearer();
    let get = |path: &str, auth: &str| {
        format!("GET {path} HTTP/1.1\r\nHost: {PUBLIC}\r\n{auth}Connection: close\r\n\r\n")
    };
    let auth = format!("Authorization: {b}\r\n");
    assert_eq!(d.raw(&get("/json/version", "")).await.0, 401);
    assert_eq!(d.raw(&get("/json/new", &auth)).await.0, 404);
    assert_eq!(d.raw(&get("/devtools/browser/x", &auth)).await.0, 400);
    let (code, body) = d.raw(&get("/json/version/", &auth)).await;
    assert_eq!(code, 200);
    let ws: Value = serde_json::from_str(&body).unwrap();
    let ws = ws["webSocketDebuggerUrl"].as_str().unwrap().to_owned();
    assert!(
        ws.starts_with(&format!("wss://{PUBLIC}/devtools/browser/")),
        "{ws}"
    );
    let (_, tabs) = d.raw(&get("/json/list", &auth)).await;
    let status = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"status"}}"#;
    let (_, status) = d
        .post(&[("Authorization", &b), ("Host", PUBLIC)], status)
        .await;
    assert!(status.contains(&format!("https://{PUBLIC}")), "{status}");
    for a in [&body, &tabs, &status] {
        for bad in ["127.0.0.1", "localhost", "http://", "ws://"] {
            assert!(!a.contains(bad), "{bad}: {a}");
        }
    }

    // follows the address it was given, as a client does
    let (front, tls) = tls_front(d.at.clone()).await;
    let connect = async |auth: Option<&str>| {
        let mut r = ws.as_str().into_client_request().unwrap();
        if let Some(a) = auth {
            r.headers_mut().insert("Authorization", a.parse().unwrap());
        }
        let c = TcpStream::connect(&front).await.unwrap();
        let c = tls.connect(PUBLIC.try_into().unwrap(), c).await.unwrap();
        tokio_tungstenite::client_async(r, c).await
    };
    assert!(connect(None).await.is_err());
    assert!(connect(Some("Bearer wrong")).await.is_err());
    let (mut s, _) = connect(Some(&b)).await.unwrap();
    // large enough for several reads
    let big = "x".repeat(300_000);
    let ask = json!({"id": 1, "method": "Target.createTarget", "params": {"url": format!("data:text/html,{big}")}});
    s.send(Message::text(ask.to_string())).await.unwrap();
    let Some(Ok(Message::Text(t))) = s.next().await else {
        panic!("no answer")
    };
    assert!(t.contains("targetId"), "{t}");
    assert_eq!(agent.tabs().await, 2);

    // these connections are limited, and a place is free again when one ends
    let mut open = vec![s];
    while let Ok((s, _)) = connect(Some(&b)).await {
        open.push(s);
        assert!(open.len() <= 16);
    }
    assert_eq!(open.len(), 16);
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let auth = [("Authorization", b.as_str()), ("Host", PUBLIC)];
    assert_eq!(d.post(&auth, ping).await.0, 200, "others still work");
    drop(open);
    let begin = std::time::Instant::now();
    while connect(Some(&b)).await.is_err() {
        assert!(begin.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    d.stop().await;
}

/// Callers that send nothing, or only a part, do not keep a place.
#[tokio::test(flavor = "multi_thread")]
async fn does_not_wait_for_ever() {
    let v = vault().await;
    let d = Daemon::start(&v, "http://127.0.0.1:9", "").await;
    let head = |auth: &str| {
        format!(
            "POST /mcp HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: application/json\r\nContent-Length: 40\r\n\r\n{{",
            d.at
        )
    };
    let limit = Duration::from_secs(15);
    // without the token: closed at once, although it did not ask for that
    let refused = head("");
    let r = tokio::time::timeout(Duration::from_secs(3), d.raw(&refused)).await;
    assert_eq!(r.unwrap().0, 401);
    let half = head(&format!("Authorization: {}\r\n", bearer()));
    let begin = std::time::Instant::now();
    let slow = tokio::time::timeout(limit, d.raw(&half));
    let silent = async {
        let mut c = TcpStream::connect(&d.at).await.unwrap();
        let mut b = Vec::new();
        tokio::time::timeout(limit, c.read_to_end(&mut b)).await
    };
    let (slow, silent) = tokio::join!(slow, silent);
    assert_eq!(slow.unwrap().0, 408, "{:?}", begin.elapsed());
    silent.unwrap().unwrap();
}

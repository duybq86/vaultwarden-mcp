//! The daemon: the real program, spoken to over HTTP.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{AgentBrowser, MASTER, TestVault, allow, assert_clean, login_item};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest as _};
use vaultwarden_mcp::config::Config;
use vaultwarden_mcp::mcp::Search;
use vaultwarden_mcp::service::Service;
use vwclient::testkit::{Resp, Server as Web};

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
        Self::start_with(v, cdp, daemon, |text| text).await
    }

    /// `edit` changes the text of the configuration.
    async fn start_with(
        v: &TestVault,
        cdp: &str,
        daemon: &str,
        edit: impl Fn(String) -> String,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let token = format!("token_file = {:?}\n{daemon}", dir.path().join("token"));
        let file = dir.path().join("c.toml");
        private(&file, &edit(configure(dir.path(), v, cdp, &token)));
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

    /// Sends a request as it stands and gives the whole answer.
    async fn exchange(&self, text: &str) -> String {
        let mut c = TcpStream::connect(&self.at).await.unwrap();
        c.write_all(text.as_bytes()).await.unwrap();
        let mut a = String::new();
        c.read_to_string(&mut a).await.unwrap();
        a
    }

    /// The same as status and body.
    async fn raw(&self, text: &str) -> (u16, String) {
        let a = self.exchange(text).await;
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
            s.find_items(&Search::default()).await.unwrap()["items"][0]["name"],
            "Fake site"
        );
        assert!(unlocked());
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            s.find_items(&Search::default()).await.unwrap();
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
    // also when nothing is left to read
    let whole = format!("GET /mcp HTTP/1.1\r\nHost: {}\r\n\r\n", d.at);
    let r = tokio::time::timeout(Duration::from_secs(3), d.raw(&whole)).await;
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

/// The address of the vault, which the daemon shares: an ingress sends one path of it here.
const SHARED: &str = "vault.example.test";

/// A daemon without a browser behind such an ingress, with a rule for a site that counts its requests.
async fn behind_an_ingress() -> (Daemon, TestVault, Arc<AtomicUsize>, Web) {
    let asked = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&asked);
    let site = Web::start(move |_| {
        n.fetch_add(1, Ordering::SeqCst);
        Resp::empty(404)
    })
    .await;
    let v = TestVault::with(&[login_item("Fake site", &site.url)]).await;
    let d = Daemon::start_with(&v, "", &format!("url = 'https://{SHARED}'"), |text| {
        let (a, b) = text.split_once("[browser]").unwrap();
        let b = b.split_once("[daemon]").unwrap().1;
        format!("{a}[daemon]{b}site = 'odoo'\n")
    })
    .await;
    (d, v, asked, site)
}

fn request(line: &str, headers: &[(&str, &str)], body: &str) -> String {
    let h: String = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    let n = body.len();
    format!("{line} HTTP/1.1\r\n{h}Connection: close\r\nContent-Length: {n}\r\n\r\n{body}")
}

fn call(tool: &str, arguments: &Value) -> String {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}).to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn works_without_a_browser() {
    let (d, v, asked, _site) = behind_an_ingress().await;
    let b = bearer();
    let auth = [("Host", SHARED), ("Authorization", &b)];
    let tool = async |name: &str, arguments: Value| {
        let (code, body) = d.post(&auth, &call(name, &arguments)).await;
        assert_eq!(code, 200);
        serde_json::from_str::<Value>(&body).unwrap()["result"]["structuredContent"].clone()
    };
    let login = tool("web_login", v.ask(0)).await;
    assert_eq!(login["error"], "no_browser");
    let status = tool("status", json!({})).await;
    assert_eq!(
        (&status["browser"], &status["browser_endpoint"]),
        (&json!("none"), &Value::Null)
    );
    assert_eq!(
        status["vault_unlocked"], false,
        "there was no reason to open it"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    for (name, arguments, code) in [
        ("tls_export", json!({"item_id": v.ids[0]}), "not_allowed"),
        ("ssh_agent_info", json!({}), "no_ssh_agent"),
    ] {
        assert_eq!(tool(name, arguments).await["error"], code);
    }
    let items = tool("find_items", json!({})).await;
    assert_eq!(items["items"][0]["name"], "Fake site");
    for path in [
        "/json",
        "/json/version",
        "/json/list",
        "/devtools/browser/x",
        "/",
        "/mcp/x",
    ] {
        let r = d.raw(&request(&format!("GET {path}"), &auth, "")).await;
        assert_eq!(r, (404, String::new()), "{path}");
    }
    assert_clean("log", &d.stop().await);
}

/// `/mcp` has the same origin as the web vault. So no answer may be something that a browser would run or show there.
#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_of_use_to_a_web_page() {
    let (d, _v, _asked, _site) = behind_an_ingress().await;
    let b = bearer();
    let kind = ("Content-Type", "application/json");
    let auth = [("Host", SHARED), ("Authorization", &b), kind];
    let ping = r#"{"jsonrpc":"2.0","id":"<script>alert(1)</script>","method":"ping"}"#;
    let with = |k: &'static str, v: &'static str| [&auth[..], &[(k, v)]].concat();
    let mut seen = Vec::new();
    for (line, headers, body) in [
        ("POST /mcp", auth.to_vec(), ping),
        ("POST /mcp", auth.to_vec(), "<html>"),
        (
            "POST /mcp",
            auth.to_vec(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        ),
        ("POST /mcp", vec![("Host", SHARED), kind], ping),
        ("POST /mcp", vec![("Host", "evil.test"), kind], ping),
        (
            "POST /mcp",
            with("Origin", "https://vault.example.test"),
            ping,
        ),
        ("POST /mcp", with("Mcp-Protocol-Version", "x"), ping),
        (
            "POST /mcp",
            vec![
                ("Host", SHARED),
                ("Authorization", &b),
                ("Content-Type", "text/html"),
            ],
            ping,
        ),
        ("GET /mcp", with("Accept", "text/html"), ""),
        (
            "OPTIONS /mcp",
            with("Access-Control-Request-Method", "POST"),
            "",
        ),
        ("GET /%3Cscript%3E", auth.to_vec(), ""),
        ("GET /", auth.to_vec(), ""),
    ] {
        let a = d.exchange(&request(line, &headers, body)).await;
        let (head, body) = a.split_once("\r\n\r\n").unwrap();
        let head = head.to_lowercase();
        for h in [
            "x-content-type-options: nosniff",
            "cache-control: no-store",
            "content-security-policy: default-src 'none'; frame-ancestors 'none'; sandbox",
        ] {
            assert_eq!(head.matches(h).count(), 1, "{line}: {head}");
        }
        for h in ["access-control-", "set-cookie", "location:", "text/html"] {
            assert!(!head.contains(h), "{line}: {head}");
        }
        let json = head.contains("content-type: application/json");
        let empty = head.contains("content-type: text/plain") && body.is_empty();
        assert!(json || empty, "{line}: {a}");
        seen.push(head[9..12].to_owned());
    }
    assert_eq!(
        seen,
        [
            "200", "200", "202", "401", "403", "403", "400", "415", "405", "405", "404", "404"
        ]
    );
    // What is no HTTP never gets that far: the library refuses it, without a word.
    for bad in [
        "GET\r\n\r\n",
        "<html>\r\n\r\n",
        "GET / HTTP/1.1\r\n<b>\r\n\r\n",
    ] {
        let a = d.exchange(bad).await;
        assert!(
            a.is_empty() || a.starts_with("HTTP/1.1 400 ") && a.ends_with("\r\n\r\n"),
            "{a}"
        );
        assert!(!a.to_lowercase().contains("html") && !a.contains("<b>"));
    }
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_learn_nothing_and_are_in_nobodys_way() {
    let (d, v, _asked, _site) = behind_an_ingress().await;
    let b = bearer();
    let find = call("find_items", &json!({}));
    let kind = ("Content-Type", "application/json");
    let dateless = |a: String| {
        let lines = a.lines().filter(|l| !l.to_lowercase().starts_with("date:"));
        lines.collect::<Vec<_>>().join("\n")
    };
    // the same answer, whatever is asked for and whatever is wrong with the token
    let mut answers = std::collections::HashSet::new();
    let long = format!("Bearer {}", "x".repeat(4000));
    let near = b[..b.len() - 1].to_owned();
    for auth in [
        None,
        Some("Bearer wrong"),
        Some("Basic eDp5"),
        Some(&near),
        Some(&long),
    ] {
        for line in ["POST /mcp", "GET /mcp", "GET /json/version", "GET /nothing"] {
            let mut h = vec![("Host", SHARED), kind];
            h.extend(auth.map(|a| ("Authorization", a)));
            answers.insert(dateless(d.exchange(&request(line, &h, &find)).await));
        }
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    let one = answers.into_iter().next().unwrap();
    assert!(one.starts_with("HTTP/1.1 401 ") && !one.contains(&v.ids[0]));
    let auth = [("Host", SHARED), ("Authorization", b.as_str())];
    let (_, status) = d.post(&auth, &call("status", &json!({}))).await;
    assert!(status.contains(r#""vault_unlocked":false"#), "{status}");

    // many of them at once, among them some that hold their connection, and one who works
    let wrong = request(
        "POST /mcp",
        &[("Host", SHARED), ("Authorization", "Bearer wrong"), kind],
        &find,
    );
    let strangers = futures_util::stream::iter(0..3000)
        .map(|_| d.raw(&wrong))
        .buffer_unordered(800)
        .map(|a| assert_eq!(a.0, 401))
        .collect::<Vec<()>>();
    let user = async {
        let mut worst = Duration::ZERO;
        for _ in 0..30 {
            let begin = std::time::Instant::now();
            assert_eq!(d.post(&auth, &call("status", &json!({}))).await.0, 200);
            worst = worst.max(begin.elapsed());
        }
        worst
    };
    let (_, worst) = tokio::join!(strangers, user);
    assert!(worst < Duration::from_secs(3), "{worst:?}");
    d.stop().await;
}

/// Connections that never finish a request do not take the place of somebody with the token, however many there are.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_who_hold_on_are_the_ones_to_go() {
    let (d, _v, _asked, _site) = behind_an_ingress().await;
    let b = bearer();
    let auth = [("Host", SHARED), ("Authorization", b.as_str())];
    let status = call("status", &json!({}));
    let mut held = Vec::new();
    let begin = std::time::Instant::now();
    for i in 0..700 {
        let mut c = TcpStream::connect(&d.at).await.unwrap();
        // nothing, a part of a head, and a head whose length is never reached
        let part = [
            "",
            "POST /mcp HTTP/1.1\r\nHost: x",
            "POST /mcp HTTP/1.1\r\nX: ",
        ][i % 3];
        c.write_all(part.as_bytes()).await.unwrap();
        held.push(c);
        if i % 70 == 69 {
            let call = std::time::Instant::now();
            assert_eq!(d.post(&auth, &status).await.0, 200);
            assert!(call.elapsed() < Duration::from_secs(2), "after {i}");
        }
    }
    // those that have had their time go when others come
    tokio::time::sleep(Duration::from_millis(1100)).await;
    held.push(TcpStream::connect(&d.at).await.unwrap());
    let still = |c: &TcpStream| {
        let r = c.try_read(&mut [0]);
        r.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
    };
    // On a busy machine the last ones take a moment to go. But after 10 seconds all of them have to go anyway, for want of a head: what is
    // seen then says nothing about the limit.
    let mut open;
    loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        open = held.iter().filter(|c| still(c)).count();
        if open <= 512 || begin.elapsed() > Duration::from_secs(8) {
            break;
        }
    }
    assert!(begin.elapsed() < Duration::from_secs(9), "too slow to tell");
    assert!((1..=512).contains(&open), "{open} are still there");
    d.stop().await;
}

/// The limit is for calls with the token. Calls without it neither count nor get past it.
#[tokio::test(flavor = "multi_thread")]
async fn too_many_calls_have_to_wait() {
    let (d, _v, _asked, _site) = behind_an_ingress().await;
    let b = bearer();
    let kind = ("Content-Type", "application/json");
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let right = request(
        "POST /mcp",
        &[("Host", SHARED), ("Authorization", &b), kind],
        ping,
    );
    let many = async |text: &str, n: usize| {
        futures_util::stream::iter(0..n)
            .map(|_| d.exchange(text))
            .buffer_unordered(20)
            .collect::<Vec<_>>()
            .await
    };
    let count = |a: &[String], code: &str| {
        a.iter()
            .filter(|a| a.starts_with(&format!("HTTP/1.1 {code} ")))
            .count()
    };
    // two tokens in one request, in either order, are no token
    for two in [[b.as_str(), "Bearer x"], ["Bearer x", b.as_str()]] {
        let h = [
            ("Host", SHARED),
            ("Authorization", two[0]),
            ("Authorization", two[1]),
            kind,
        ];
        let a = many(&request("POST /mcp", &h, ping), 100).await;
        assert_eq!(count(&a, "401"), 100);
    }
    let a = many(&right, 150).await;
    let (fine, late) = (count(&a, "200"), count(&a, "429"));
    assert!(
        fine >= 50 && late > 0 && fine + late == 150,
        "{fine} {late}"
    );
    let one = a
        .iter()
        .find(|a| a.starts_with("HTTP/1.1 429 "))
        .unwrap()
        .to_lowercase();
    assert!(
        one.contains("retry-after: 1\r\n") && one.contains("nosniff") && one.ends_with("\r\n\r\n")
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(count(&many(&right, 5).await, "200"), 5);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_host_header_says_where_a_call_goes() {
    let (d, _v, _asked, _site) = behind_an_ingress().await;
    let b = bearer();
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    for (host, more, code) in [
        (SHARED, None, 200),
        ("vault.example.test:443", None, 200),
        ("VAULT.example.test", None, 200),
        ("vault.example.test:80", None, 403),
        ("vault.example.test.evil.test", None, 403),
        ("evil.test", None, 403),
        ("evil.test", Some(("X-Forwarded-Host", SHARED)), 403),
        (
            "evil.test",
            Some(("Forwarded", "host=vault.example.test;proto=https")),
            403,
        ),
        (SHARED, Some(("X-Forwarded-Host", "evil.test")), 200),
        (SHARED, Some(("X-Forwarded-For", "127.0.0.1")), 200),
        (SHARED, Some(("Host", "evil.test")), 403),
    ] {
        let mut h = vec![
            ("Host", host),
            ("Authorization", &b),
            ("Content-Type", "application/json"),
        ];
        h.extend(more);
        assert_eq!(
            d.raw(&request("POST /mcp", &h, ping)).await.0,
            code,
            "{host} {more:?}"
        );
    }
    // these headers are no way around the token either
    for h in [
        ("X-Forwarded-For", "127.0.0.1"),
        ("X-Real-Ip", "127.0.0.1"),
        ("X-Forwarded-User", "admin"),
    ] {
        let h = [("Host", SHARED), ("Content-Type", "application/json"), h];
        assert_eq!(d.raw(&request("POST /mcp", &h, ping)).await.0, 401);
    }
    d.stop().await;
}

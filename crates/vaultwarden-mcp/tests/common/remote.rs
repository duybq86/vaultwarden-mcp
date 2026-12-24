//! A daemon that hands over sessions, for `connect`, with a TLS proxy in between.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use vwclient::testkit::{Req, Resp, Server as Web};

use super::{Server, TestVault};

/// An authority, and a site with a certificate of it.
pub fn tls_site() -> (String, tokio_rustls::TlsAcceptor) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = p.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(p, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let c = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key)
    .unwrap();
    (ca.pem(), Arc::new(c).into())
}

pub const TOKEN: &str = "test-token-0123456789abcdef-0123456789abcdef";

/// A daemon without a browser, and a TLS proxy in front of it that can lose messages.
pub struct Remote {
    child: tokio::process::Child,
    dir: tempfile::TempDir,
    pub at: String,
    front: Web,
    /// The authority of the proxy.
    ca: String,
    /// Methods and fates of requests: `request` is lost on its way, `answer` comes back lost. Each entry counts once.
    losses: Arc<Mutex<Vec<(&'static str, &'static str)>>>,
    /// Methods of all requests that came.
    asked: Arc<Mutex<Vec<String>>>,
}

pub fn private(path: &std::path::Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Sends a request to the daemon and gives its answer.
pub fn pass_on(at: &str, r: &Req) -> Resp {
    use std::io::{Read as _, Write as _};
    let mut c = std::net::TcpStream::connect(at).unwrap();
    let h = |k: &str| r.headers.get(k).map_or("", String::as_str);
    let (auth, kind, n) = (h("authorization"), h("content-type"), r.body.len());
    let head = format!(
        "{} {} HTTP/1.1\r\nHost: {at}\r\nAuthorization: {auth}\r\nContent-Type: {kind}\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n",
        r.method, r.path
    );
    c.write_all(&[head.as_bytes(), &r.body].concat()).unwrap();
    let mut a = String::new();
    c.read_to_string(&mut a).unwrap();
    let (head, body) = a.split_once("\r\n\r\n").unwrap();
    let code = head.split(' ').nth(1).unwrap().parse().unwrap();
    Resp::raw(code, body)
}

impl Remote {
    pub async fn start(v: &TestVault, rules: &str, connect: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        private(&p("master"), super::MASTER);
        private(&p("token"), TOKEN);
        let text = format!(
            "[vault]\nurl = {:?}\nemail = {:?}\nmaster_password_file = {:?}\n[daemon]\nlisten = '127.0.0.1:0'\ntoken_file = {:?}\nconnect = {connect}\n{rules}",
            v.url,
            v.email,
            p("master"),
            p("token")
        );
        private(&p("c.toml"), &text);
        let log = std::fs::File::create(p("log")).unwrap();
        let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_vaultwarden-mcp"))
            .args(["daemon", "--config"])
            .arg(p("c.toml"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut line = String::new();
        for _ in 0..200 {
            line = std::fs::read_to_string(p("log")).unwrap();
            if line.ends_with('\n') {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let l: Value = serde_json::from_str(&line).expect(&line);
        let at = l["at"].as_str().unwrap().to_owned();
        let (ca, tls) = tls_site();
        let losses = Arc::new(Mutex::new(Vec::<(&str, &str)>::new()));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (l, a, to) = (Arc::clone(&losses), Arc::clone(&asked), at.clone());
        let front = Web::start_with(Some(tls), move |r| {
            let v: Value = serde_json::from_slice(&r.body).unwrap_or_default();
            let method = v["method"].as_str().unwrap_or("").to_owned();
            let fate = {
                let mut l = l.lock().unwrap();
                let i = l.iter().position(|(m, _)| *m == method);
                i.map(|i| l.remove(i).1)
            };
            a.lock().unwrap().push(method);
            if fate == Some("request") {
                return Resp::empty(502);
            }
            let answer = pass_on(&to, &r);
            if fate == Some("answer") {
                return Resp::empty(502);
            }
            answer
        })
        .await;
        Remote {
            child,
            dir,
            at,
            front,
            ca,
            losses,
            asked,
        }
    }

    /// `connect` for this site, with this browser: an option and its value.
    pub async fn connect(
        &self,
        site: &str,
        browser: [&OsStr; 2],
        env: &[(String, PathBuf)],
    ) -> Server {
        let dir = tempfile::tempdir().unwrap();
        private(&dir.path().join("token"), &format!("{TOKEN}\n"));
        std::fs::write(dir.path().join("ca"), &self.ca).unwrap();
        let url = format!("{}/mcp", self.front.url.replace("127.0.0.1", "localhost"));
        let token = dir.path().join("token");
        let args = [
            "connect".as_ref(),
            "--server".as_ref(),
            url.as_ref(),
            "--token-file".as_ref(),
            token.as_os_str(),
            "--site".as_ref(),
            site.as_ref(),
            browser[0],
            browser[1],
        ];
        let mut env = env.to_vec();
        env.push(("SSL_CERT_FILE".to_owned(), dir.path().join("ca")));
        let mut s = Server::spawn(dir, &args, &env).await;
        s.secrets.push(TOKEN.into());
        s
    }

    pub fn asked(&self, method: &str) -> usize {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|m| *m == method)
            .count()
    }

    pub fn lose(&self, method: &'static str, fate: &'static str) {
        self.losses.lock().unwrap().push((method, fate));
    }

    /// Ends the daemon and gives its log, in which no secret is.
    pub async fn stop(mut self) -> String {
        let pid = self.child.id().unwrap().to_string();
        std::process::Command::new("kill")
            .arg(pid)
            .status()
            .unwrap();
        assert!(self.child.wait().await.unwrap().success());
        let log = std::fs::read_to_string(self.dir.path().join("log")).unwrap();
        for s in [TOKEN, super::MASTER, super::PASSWORD] {
            assert!(!log.contains(s), "{log}");
        }
        log
    }
}

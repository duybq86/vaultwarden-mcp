// Changed for Vaultwarden MCP in 2026 (see NOTICE): URI match rules, passkeys and SSH keys in test items; the query of a request; accounts and items of version 2.

//! Test kit: client-side crypto for building accounts and items (what a Bitwarden client does when it registers
//! and saves items), a small in-process fake of the server endpoints the client uses, and helpers to drive a
//! real Vaultwarden. Test code only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::{Oaep, PrivateKey as RsaPrivateKey};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::kdf::{self, KdfParams};
use crate::{Client, Config, Credentials};

pub mod v2;

pub fn rand(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("os rng");
    b
}

pub fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

/// Type 2 EncString of `plain` under a 64-byte key.
pub fn enc(key: &[u8], plain: &str) -> String {
    enc_bytes(key, plain.as_bytes())
}

pub fn enc_bytes(key: &[u8], plain: &[u8]) -> String {
    let iv = rand(16);
    let mut buf = vec![0u8; plain.len() + 16];
    buf[..plain.len()].copy_from_slice(plain);
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(&key[..32], &iv)
        .expect("key")
        .encrypt_padded::<Pkcs7>(&mut buf, plain.len())
        .expect("pad")
        .to_vec();
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&key[32..]).expect("mac key");
    m.update(&iv);
    m.update(&ct);
    format!(
        "2.{}|{}|{}",
        b64(&iv),
        b64(&ct),
        b64(&m.finalize().into_bytes())
    )
}

pub fn rsa_enc(public: &rsa::PublicKey, data: &[u8]) -> String {
    let ct = public
        .encrypt(&mut getrandom::SysRng, Oaep::<Sha1>::new(), data)
        .expect("rsa encrypt");
    format!("4.{}", b64(&ct))
}

/// One RSA key for every test account: key generation is the slow part.
pub fn shared_rsa() -> &'static RsaPrivateKey {
    static K: OnceLock<RsaPrivateKey> = OnceLock::new();
    K.get_or_init(|| RsaPrivateKey::new(&mut getrandom::SysRng, 2048).expect("rsa keygen"))
}

/// The public half of [`shared_rsa`], as clients send it.
pub fn shared_rsa_public() -> Vec<u8> {
    let public = shared_rsa().to_public_key().to_public_key_der();
    public.expect("spki").into_vec()
}

pub struct Account {
    pub email: String,
    pub password: Vec<u8>,
    pub kdf: KdfParams,
    pub user_key: Vec<u8>,
    pub hash: String,
    pub enc_key: String,
    pub pub_b64: String,
    pub id: String,
    pub enc_priv: String,
    /// the keys of an account of version 2, as the server sends them
    pub keys: Option<Value>,
}

impl Account {
    pub fn new(email: &str, password: &str, kdf: KdfParams) -> Account {
        Self::with_key(email, password, kdf, rand(64))
    }

    /// An account of version 2, like the ones that current clients make.
    pub fn new_v2(email: &str, password: &str, kdf: KdfParams) -> Account {
        let mut a = Self::with_key(email, password, kdf, v2::Key::new(v2::XAES256GCM).stored());
        let keys = v2::account_keys(&a.user_key, &v2::Signing::random());
        a.enc_priv = keys["publicKeyEncryptionKeyPair"]["wrappedPrivateKey"]
            .as_str()
            .expect("private key")
            .to_owned();
        a.keys = Some(keys);
        a
    }

    fn with_key(email: &str, password: &str, kdf: KdfParams, user_key: Vec<u8>) -> Account {
        let pw = password.as_bytes().to_vec();
        let mk = kdf::derive_master_key(&pw, &kdf::normalize_email(email), &kdf).expect("kdf");
        let hash = kdf::hash_password(&mk, &pw).to_string();
        let enc_key = enc_bytes(&kdf::stretch_master_key(&mk).expect("stretch"), &user_key);
        let rsa = shared_rsa();
        let pub_der = rsa.to_public_key().to_public_key_der().expect("spki");
        let priv_der = rsa.to_pkcs8_der().expect("pkcs8");
        Account {
            email: email.to_owned(),
            password: pw,
            kdf,
            hash,
            enc_key,
            pub_b64: b64(pub_der.as_bytes()),
            id: String::new(),
            enc_priv: enc_bytes(&user_key[..64], priv_der.as_bytes()),
            user_key,
            keys: None,
        }
    }

    pub fn creds(&self) -> Credentials {
        Credentials::new(self.email.clone(), self.password.clone())
    }

    pub fn public(&self) -> rsa::PublicKey {
        shared_rsa().to_public_key()
    }
}

#[derive(Clone, Default)]
pub struct Field {
    pub name: String,
    pub value: String,
    /// 0 text, 1 hidden, 2 boolean, 3 linked
    pub kind: i64,
}

pub fn field(name: &str, value: &str, kind: i64) -> Field {
    Field {
        name: name.into(),
        value: value.into(),
        kind,
    }
}

#[derive(Clone, Default)]
pub struct Item {
    /// 1 login (default), 2 note, 5 SSH key
    pub kind: i64,
    pub name: String,
    pub notes: String,
    pub user: String,
    pub pass: String,
    pub totp: String,
    pub uris: Vec<String>,
    /// match detection of every URI; `None` for the account default
    pub uri_match: Option<i64>,
    /// passkeys: plain values by API field name, encrypted by [`Item::json`]
    pub passkeys: Vec<Vec<(&'static str, String)>>,
    /// SSH key: private key, public key, fingerprint
    pub ssh_key: [String; 3],
    pub fields: Vec<Field>,
    /// encrypt with a per-item key stored in "key"
    pub item_key: bool,
    pub org_id: String,
    pub collection_ids: Vec<String>,
    pub deleted: bool,
    /// id of a folder of the fake (`FakeState::folders`); empty for none
    pub folder_id: String,
}

impl Item {
    pub fn login(name: &str, pass: &str) -> Item {
        Item {
            name: name.into(),
            pass: pass.into(),
            ..Item::default()
        }
    }

    /// The cipher the way a client sends it. `container` is the user key or the organization key.
    pub fn json(&self, container: &[u8]) -> Value {
        let mut key = container.to_vec();
        let kind = if self.kind == 0 { 1 } else { self.kind };
        let folder = if self.folder_id.is_empty() {
            Value::Null
        } else {
            json!(self.folder_id)
        };
        let mut m = json!({"type": kind, "favorite": false, "folderId": folder});
        if container.len() > 64 {
            // clients of version 2 give every item a key, of version 1 still
            key = rand(64);
            m["key"] = json!(v2::wrap_key(container, &key));
            m["data"] = json!(v2::sealed(&key, &v2::content(self)));
            if !self.org_id.is_empty() {
                m["organizationId"] = json!(self.org_id);
            }
            return m;
        }
        if self.item_key {
            key = rand(64);
            m["key"] = json!(enc_bytes(container, &key));
        }
        let e = |s: &str| {
            if s.is_empty() {
                Value::Null
            } else {
                json!(enc(&key, s))
            }
        };
        m["name"] = json!(enc(&key, &self.name));
        m["notes"] = e(&self.notes);
        if kind == 1 {
            let uris: Vec<Value> = self
                .uris
                .iter()
                .map(|u| json!({"uri": enc(&key, u), "match": self.uri_match}))
                .collect();
            m["login"] = json!({"username": e(&self.user), "password": e(&self.pass), "totp": e(&self.totp), "uris": uris});
            if !self.passkeys.is_empty() {
                let list: Vec<Value> = self
                    .passkeys
                    .iter()
                    .map(|p| {
                        let mut o = serde_json::Map::new();
                        for (k, v) in p {
                            o.insert((*k).to_owned(), json!(enc(&key, v)));
                        }
                        // the one field clients leave in the clear
                        o.insert("creationDate".into(), json!("2026-01-01T00:00:00.000Z"));
                        Value::Object(o)
                    })
                    .collect();
                m["login"]["fido2Credentials"] = json!(list);
            }
        } else if kind == 5 {
            let [private, public, fingerprint] = &self.ssh_key;
            m["sshKey"] = json!({"privateKey": e(private), "publicKey": e(public), "keyFingerprint": e(fingerprint)});
        } else {
            m["secureNote"] = json!({"type": 0});
        }
        let fields: Vec<Value> = self
            .fields
            .iter()
            .map(|f| json!({"name": enc(&key, &f.name), "value": if f.kind == 3 { Value::Null } else { e(&f.value) }, "type": f.kind}))
            .collect();
        m["fields"] = json!(fields);
        if !self.org_id.is_empty() {
            m["organizationId"] = json!(self.org_id);
        }
        m
    }
}

// ---------------------------------------------------------------- tiny HTTP/1.1 server

#[allow(dead_code)]
pub struct Req {
    pub method: String,
    pub path: String,
    /// what follows the question mark
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn form(&self) -> HashMap<String, String> {
        let s = String::from_utf8_lossy(&self.body).into_owned();
        s.split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (url_decode(k), url_decode(v))
            })
            .collect()
    }
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(status: u16, v: &Value) -> Resp {
        Resp {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(v).expect("json"),
        }
    }
    pub fn raw(status: u16, body: &str) -> Resp {
        Resp {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }
    /// Closes the connection without an answer (a transport failure for the client).
    pub fn drop_connection() -> Resp {
        Resp::empty(0)
    }
    pub fn empty(status: u16) -> Resp {
        Resp {
            status,
            headers: vec![],
            body: vec![],
        }
    }
}

pub struct Server {
    pub url: String,
    task: Option<JoinHandle<()>>,
}

impl Server {
    pub async fn start<F>(handler: F) -> Server
    where
        F: Fn(Req) -> Resp + Send + Sync + 'static,
    {
        Self::start_with(None, handler).await
    }

    /// Plain HTTP, or HTTPS when `tls` is given.
    pub async fn start_with<F>(tls: Option<tokio_rustls::TlsAcceptor>, handler: F) -> Server
    where
        F: Fn(Req) -> Resp + Send + Sync + 'static,
    {
        Self::start_on(0, tls, handler).await
    }

    /// Like [`Server::start_with`], on a given loopback port (`0` - any free one).
    pub async fn start_on<F>(
        port: u16,
        tls: Option<tokio_rustls::TlsAcceptor>,
        handler: F,
    ) -> Server
    where
        F: Fn(Req) -> Resp + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
        let scheme = if tls.is_some() { "https" } else { "http" };
        let url = format!("{scheme}://{}", listener.local_addr().expect("addr"));
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let h = Arc::clone(&handler);
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        Some(acc) => {
                            if let Ok(stream) = acc.accept(sock).await {
                                serve_conn(stream, h).await;
                            }
                        }
                        None => serve_conn(sock, h).await,
                    }
                });
            }
        });
        Server {
            url,
            task: Some(task),
        }
    }

    /// Stops listening: later connections are refused.
    pub async fn close(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
            let _ = t.await;
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

async fn serve_conn<S>(mut sock: S, h: Arc<dyn Fn(Req) -> Resp + Send + Sync>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if let Some(req) = read_req(&mut sock).await {
        // a handler may block (a delayed answer): on a multi-thread runtime the worker hands its queue over, so
        // that a held request does not stall the tasks that were scheduled behind it
        let resp = if matches!(
            tokio::runtime::Handle::current().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        ) {
            tokio::task::block_in_place(|| h(req))
        } else {
            h(req)
        };
        if resp.status == 0 {
            let _ = sock.shutdown().await;
            return;
        }
        let mut head = format!(
            "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
            resp.status,
            resp.body.len()
        );
        for (k, v) in &resp.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let _ = sock.write_all(head.as_bytes()).await;
        let _ = sock.write_all(&resp.body).await;
    }
    let _ = sock.shutdown().await;
}

async fn read_req<S: tokio::io::AsyncRead + Unpin>(sock: &mut S) -> Option<Req> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let (path, query) = (path.to_owned(), query.to_owned());
    Some(Req {
        method,
        path,
        query,
        headers,
        body,
    })
}

// ---------------------------------------------------------------- fake Vaultwarden

pub struct Org {
    pub id: String,
    pub key: Vec<u8>,
    /// Shown in the sync answer when not empty.
    pub name: String,
}

#[derive(Default)]
pub struct FakeState {
    pub ciphers: Vec<Value>,
    pub orgs: Vec<Org>,
    /// folders of the account: (id, name); the sync answer carries the names encrypted
    pub folders: Vec<(String, String)>,
    /// when set, a 2FA code is demanded
    pub totp_code: Option<String>,
    /// JSON for TwoFactorProviders, default `[0]`
    pub provider_list: Option<String>,
    pub api_key_id: String,
    pub api_key_secret: String,
    pub expires_in: i64,
    pub kdf_override: Option<KdfParams>,
    pub access: String,
    pub refresh: String,
    pub issued: u32,
    pub calls: HashMap<String, u32>,
    /// requests that have arrived, counted before any delay (`calls` counts after it)
    pub arrived: HashMap<String, u32>,
    pub email_sent: u32,
    pub sync_status: u16,
    pub sync_delay_ms: u64,
    /// holds every request at the token endpoint this long before it is handled
    pub token_delay_ms: u64,
    /// the next this many requests to the token endpoint and to sync answer 503 (a server that is not ready)
    pub fail_next: u32,
    /// what the token endpoint answers instead of looking at the request: status and body
    pub token_answer: Option<(u16, String)>,
    /// the next this many requests to the token endpoint and to sync are cut off without an answer (a transport error)
    pub drop_next: u32,
    /// holds the next `refresh_token` grant at the token endpoint until the test lets it go
    pub refresh_hold: Option<RefreshHold>,
    /// every Authorization header seen on /api/sync
    pub last_sync_auth: String,
    /// a refresh keeps the refresh token (the server hands out a new access token only), as Vaultwarden does
    pub keep_refresh: bool,
}

/// A `refresh_token` request held inside the fake until released. Lets a test act while exactly that request is in
/// flight, with no timing guess: `arrived` fires when the request has reached the handler.
pub struct RefreshHold {
    pub arrived: tokio::sync::oneshot::Sender<()>,
    pub release: std::sync::mpsc::Receiver<()>,
}

impl RefreshHold {
    /// Returns the hold, a receiver that fires when the request is held, and the sender that releases it.
    pub fn new() -> (
        RefreshHold,
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (arrived, held) = tokio::sync::oneshot::channel();
        let (go, release) = std::sync::mpsc::channel();
        (RefreshHold { arrived, release }, held, go)
    }
}

pub struct Fake {
    pub srv: Server,
    pub state: Arc<Mutex<FakeState>>,
    pub acct: Arc<Account>,
}

impl Fake {
    pub async fn start(acct: Account) -> Fake {
        Self::start_on(acct, 0).await
    }

    /// Like [`Fake::start`], on a given loopback port (`0` - any free one).
    pub async fn start_on(acct: Account, port: u16) -> Fake {
        let acct = Arc::new(acct);
        let state = Arc::new(Mutex::new(FakeState {
            expires_in: 3600,
            ..FakeState::default()
        }));
        let (a, s) = (Arc::clone(&acct), Arc::clone(&state));
        let srv = Server::start_on(port, None, move |r| handle(&a, &s, &r)).await;
        Fake { srv, state, acct }
    }

    pub fn st(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().expect("state")
    }

    pub fn client(&self) -> Client {
        let mut cfg = Config::new(self.srv.url.clone());
        cfg.timeout = Duration::from_secs(10);
        // the test accounts use a cheap derivation
        cfg.allow_weak_kdf = true;
        Client::new(cfg).expect("client")
    }

    pub fn calls(&self, path: &str) -> u32 {
        self.st().calls.get(path).copied().unwrap_or(0)
    }

    pub fn expire_access(&self) {
        self.st().access = "revoked".into();
    }

    pub fn add_item(&self, it: &Item) -> String {
        let mut st = self.st();
        let container = st
            .orgs
            .iter()
            .find(|o| o.id == it.org_id)
            .map_or_else(|| self.acct.user_key.clone(), |o| o.key.clone());
        let mut m = it.json(&container);
        let id = format!("00000000-0000-4000-8000-{:012}", st.ciphers.len() + 1);
        m["id"] = json!(id);
        m["deletedDate"] = if it.deleted {
            json!("2026-01-01T00:00:00Z")
        } else {
            Value::Null
        };
        st.ciphers.push(m);
        id
    }
}

fn handle(acct: &Account, state: &Mutex<FakeState>, r: &Req) -> Resp {
    let (delay, hold) = {
        let mut st = state.lock().expect("state");
        *st.arrived.entry(r.path.clone()).or_insert(0) += 1;
        let hold = (r.path == "/identity/connect/token"
            && r.form().get("grant_type").map(String::as_str) == Some("refresh_token"))
        .then(|| st.refresh_hold.take())
        .flatten();
        let delay = match r.path.as_str() {
            "/api/sync" => st.sync_delay_ms,
            "/identity/connect/token" => st.token_delay_ms,
            _ => 0,
        };
        (delay, hold)
    };
    if let Some(h) = hold {
        // the state lock is not held here; a worker thread waits, the test decides when it goes on
        let _ = h.arrived.send(());
        let _ = h.release.recv_timeout(Duration::from_secs(30));
    }
    if delay > 0 {
        std::thread::sleep(Duration::from_millis(delay));
    }
    let mut f = state.lock().expect("state");
    *f.calls.entry(r.path.clone()).or_insert(0) += 1;
    if f.drop_next > 0 && matches!(r.path.as_str(), "/identity/connect/token" | "/api/sync") {
        f.drop_next -= 1;
        return Resp::drop_connection();
    }
    if f.fail_next > 0 && matches!(r.path.as_str(), "/identity/connect/token" | "/api/sync") {
        f.fail_next -= 1;
        return Resp::empty(503);
    }
    match r.path.as_str() {
        "/api/config" => Resp::json(
            200,
            &json!({"version": "2025.12.0", "gitHash": "test", "server": {"name": "Vaultwarden", "url": "https://github.com/dani-garcia/vaultwarden"}, "environment": {"vault": "http://127.0.0.1"}}),
        ),
        "/identity/accounts/prelogin" => {
            let k = f.kdf_override.unwrap_or(acct.kdf);
            Resp::json(
                200,
                &json!({"kdf": k.kind.id(), "kdfIterations": k.iterations, "kdfMemory": k.memory_mb, "kdfParallelism": k.parallelism}),
            )
        }
        "/identity/connect/token" => {
            if let Some((status, body)) = &f.token_answer {
                return Resp::raw(*status, body);
            }
            let form = r.form();
            let new_tokens = |f: &mut FakeState| {
                f.issued += 1;
                f.access = format!("acc-{}", f.issued);
                f.refresh = format!("ref-{}", f.issued);
            };
            match form.get("grant_type").map(String::as_str) {
                Some("password") => {
                    if form.get("username").map(String::as_str)
                        != Some(kdf::normalize_email(&acct.email).as_str())
                        || form.get("password").map(String::as_str) != Some(acct.hash.as_str())
                    {
                        return Resp::json(
                            400,
                            &json!({"error": "invalid_grant", "error_description": "invalid_username_or_password"}),
                        );
                    }
                    let version = r.headers.get("bitwarden-client-version");
                    if acct.keys.is_some() && version.is_none_or(|v| v.as_str() < "2026.10.1") {
                        return Resp::json(
                            400,
                            &json!({"error": "invalid_client_version", "error_description": "Please update your app to continue using Bitwarden"}),
                        );
                    }
                    if let Some(code) = f.totp_code.clone() {
                        match form.get("twoFactorToken").map(String::as_str) {
                            None | Some("") => {
                                let p = f.provider_list.clone().unwrap_or_else(|| "[0]".into());
                                return Resp::raw(
                                    400,
                                    &format!(
                                        r#"{{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":{p}}}"#
                                    ),
                                );
                            }
                            Some(t) => {
                                if t != code
                                    || form.get("twoFactorProvider").map(String::as_str)
                                        != Some("0")
                                {
                                    return Resp::json(
                                        400,
                                        &json!({"error": "invalid_grant", "error_description": "Invalid TOTP code!"}),
                                    );
                                }
                            }
                        }
                    }
                    new_tokens(&mut f);
                    Resp::json(
                        200,
                        &json!({"access_token": f.access, "expires_in": f.expires_in, "refresh_token": f.refresh, "token_type": "Bearer",
                        "Key": acct.enc_key, "PrivateKey": acct.enc_priv, "AccountKeys": acct.keys, "Kdf": acct.kdf.kind.id()}),
                    )
                }
                Some("refresh_token") => {
                    if form.get("refresh_token").map(String::as_str) != Some(f.refresh.as_str())
                        || f.refresh.is_empty()
                    {
                        return Resp::json(400, &json!({"error": "invalid_grant"}));
                    }
                    if f.keep_refresh {
                        f.issued += 1;
                        f.access = format!("acc-{}", f.issued);
                    } else {
                        new_tokens(&mut f);
                    }
                    Resp::json(
                        200,
                        &json!({"access_token": f.access, "expires_in": f.expires_in, "refresh_token": f.refresh, "token_type": "Bearer"}),
                    )
                }
                Some("client_credentials") => {
                    if f.api_key_id.is_empty()
                        || form.get("client_id").map(String::as_str) != Some(f.api_key_id.as_str())
                        || form.get("client_secret").map(String::as_str)
                            != Some(f.api_key_secret.as_str())
                    {
                        return Resp::json(400, &json!({"error": "invalid_client"}));
                    }
                    new_tokens(&mut f);
                    Resp::json(
                        200,
                        &json!({"access_token": f.access, "expires_in": f.expires_in, "token_type": "Bearer",
                        "Key": acct.enc_key, "PrivateKey": acct.enc_priv, "AccountKeys": acct.keys}),
                    )
                }
                _ => Resp::empty(400),
            }
        }
        "/api/two-factor/send-email-login" => {
            f.email_sent += 1;
            Resp::empty(200)
        }
        "/api/sync" => {
            let auth = r.headers.get("authorization").cloned().unwrap_or_default();
            f.last_sync_auth = auth.clone();
            if auth != format!("Bearer {}", f.access) {
                return Resp::empty(401);
            }
            if f.sync_status != 0 {
                return Resp::raw(f.sync_status, "secret-ish internal detail test-item");
            }
            let public = acct.public();
            let orgs: Vec<Value> = f
                .orgs
                .iter()
                .map(|o| {
                    let mut v = json!({"id": o.id, "key": rsa_enc(&public, &o.key)});
                    if !o.name.is_empty() {
                        v["name"] = json!(o.name);
                    }
                    v
                })
                .collect();
            let folders: Vec<Value> = f
                .folders
                .iter()
                .map(|(id, name)| json!({"id": id, "name": v2::enc_text(&acct.user_key, name)}))
                .collect();
            Resp::json(
                200,
                &json!({"profile": {"key": acct.enc_key, "privateKey": acct.enc_priv, "organizations": orgs}, "ciphers": f.ciphers, "folders": folders}),
            )
        }
        _ => Resp::empty(404),
    }
}

/// Fake with the standard data set used by most tests.
pub async fn fake_with_data() -> (Fake, Arc<Account>) {
    let acct = Account::new(
        "Fake.User@example.test",
        "fake-master-pw",
        KdfParams::pbkdf2(5000),
    );
    let f = Fake::start(acct).await;
    let a = Arc::clone(&f.acct);
    f.st().orgs.push(Org {
        id: "11111111-1111-4111-8111-111111111111".into(),
        key: rand(64),
        name: String::new(),
    });
    let org_id = f.st().orgs[0].id.clone();
    f.add_item(&Item {
        name: "test-item".into(),
        notes: "note-VALUE".into(),
        user: "alice".into(),
        pass: "pw-VALUE-1".into(),
        uris: vec![
            "https://app.example.test:8443/login".into(),
            "https://other.example.test".into(),
        ],
        fields: vec![
            field("token", "tok-VALUE", 1),
            field("password", "custom-pw-VALUE", 0),
            field("flag", "true", 2),
            field("linked", "", 3),
            field("dup", "a", 0),
            field("dup", "b", 0),
        ],
        ..Item::default()
    });
    f.add_item(&Item {
        name: "with-item-key".into(),
        user: "bob".into(),
        pass: "pw-ik".into(),
        item_key: true,
        fields: vec![field("api", "ik-VALUE", 1)],
        ..Item::default()
    });
    f.add_item(&Item {
        totp: "otpauth://totp/a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8".into(),
        ..Item::login("totp-item", "x")
    });
    f.add_item(&Item {
        kind: 2,
        name: "a-note".into(),
        notes: "secure note body".into(),
        ..Item::default()
    });
    f.add_item(&Item {
        org_id,
        fields: vec![field("k", "org-field", 1)],
        ..Item::login("org-item", "org-pw")
    });
    f.add_item(&Item::login("dup-name", "1"));
    f.add_item(&Item::login("dup-name", "2"));
    f.add_item(&Item {
        deleted: true,
        ..Item::login("trashed", "gone")
    });
    f.add_item(&Item::login("Spike-Broker-Test", "case-different"));
    f.add_item(&Item::login("test-item-2", "prefix-different"));
    (f, a)
}

/// Fake with a small, tidy set of made-up items for screenshots and demos (`dev_stack --demo`). The values are
/// obviously fake and exist only inside the fake server.
pub async fn fake_demo() -> (Fake, Arc<Account>) {
    let acct = Account::new(
        "maria@example.com",
        "demo-vault-pw",
        KdfParams::pbkdf2(5000),
    );
    let f = Fake::start(acct).await;
    let a = Arc::clone(&f.acct);
    // no address in the item: every use is a question (the card offers "always" for the host of the request)
    f.add_item(&Item {
        user: "maria".into(),
        ..Item::login("GitHub token", "ghp_demo_not_a_real_token")
    });
    f.add_item(&Item {
        uris: vec!["https://staging.example.com".into()],
        user: "deploy-bot".into(),
        ..Item::login("Staging API", "staging-demo-secret")
    });
    f.add_item(&Item {
        user: "ci".into(),
        ..Item::login("CI deploy key", "deploy-demo-key")
    });
    (f, a)
}

pub async fn unlock_sync(f: &Fake, a: &Account) -> Client {
    let c = f.client();
    c.unlock(a.creds()).await.expect("unlock");
    c.sync().await.expect("sync");
    c
}

pub fn resolve(c: &Client, name: &str, field: &str) -> String {
    let (s, _) = c
        .resolve_name(name, field)
        .unwrap_or_else(|e| panic!("{name}/{field}: {e}"));
    String::from_utf8(s.expose().to_vec()).expect("utf8")
}

// ---------------------------------------------------------------- real Vaultwarden helpers

pub struct Real {
    pub base: String,
    pub http: reqwest::Client,
}

pub fn real_server() -> Option<Real> {
    let base = std::env::var("VWCLIENT_TEST_URL")
        .ok()
        .filter(|b| !b.is_empty())?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .expect("http");
    Some(Real {
        base: base.trim_end_matches('/').to_owned(),
        http,
    })
}

pub fn rand_email() -> String {
    let r: String = rand(6).iter().map(|b| format!("{b:02x}")).collect();
    format!("it-{r}@example.test")
}

impl Real {
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<&Value>,
    ) -> (u16, String) {
        let m = reqwest::Method::from_bytes(method.as_bytes()).expect("method");
        let mut rq = self
            .http
            .request(m, format!("{}{path}", self.base))
            .header("Content-Type", "application/json")
            .header("Bitwarden-Client-Version", "2026.11.0");
        if !token.is_empty() {
            rq = rq.bearer_auth(token);
        }
        if let Some(b) = body {
            rq = rq.body(serde_json::to_vec(b).expect("json"));
        }
        let resp = rq
            .send()
            .await
            .unwrap_or_else(|e| panic!("{method} {path}: {e}"));
        let st = resp.status().as_u16();
        (st, resp.text().await.expect("body"))
    }

    pub async fn ok(&self, method: &str, path: &str, token: &str, body: Option<&Value>) -> String {
        let (st, text) = self.call(method, path, token, body).await;
        assert!(st < 300, "{method} {path}: status {st}: {:.300}", text);
        text
    }

    /// Account registration of Vaultwarden 1.34+ (mail disabled: the verification token is in the response).
    pub async fn register(&self, a: &Account) {
        let tok = self
            .ok("POST", "/identity/accounts/register/send-verification-email", "", Some(&json!({"email": a.email, "name": "vwclient test", "receiveMarketingEmails": false})))
            .await;
        let tok = tok.trim().trim_matches('"').to_owned();
        let mut body = json!({
            "email": a.email, "emailVerificationToken": tok, "masterPasswordHash": a.hash, "masterPasswordHint": null,
            "userSymmetricKey": a.enc_key, "userAsymmetricKeys": {"publicKey": a.pub_b64, "encryptedPrivateKey": a.enc_priv},
            "kdf": a.kdf.kind.id(), "kdfIterations": a.kdf.iterations,
        });
        if let Some(keys) = &a.keys {
            let kdf = json!({"kdfType": a.kdf.kind.id(), "iterations": a.kdf.iterations, "memory": a.kdf.memory_mb, "parallelism": a.kdf.parallelism});
            let salt = kdf::normalize_email(&a.email);
            let kid: String = v2::Key::of(&a.user_key)
                .kid
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let mut keys = keys.clone();
            keys["userKeyEncryptedAccountPrivateKey"] = json!(a.enc_priv);
            keys["accountPublicKey"] = json!(a.pub_b64);
            body = json!({
                "email": a.email, "emailVerificationToken": tok, "masterPasswordHint": "", "accountKeys": keys,
                "masterPasswordAuthentication": {"kdf": kdf, "masterPasswordAuthenticationHash": a.hash, "salt": salt},
                "masterPasswordUnlock": {"kdf": kdf, "masterKeyWrappedUserKey": a.enc_key, "salt": salt, "containedKeyId": kid},
            });
        } else if a.kdf.kind == crate::KdfType::Argon2id {
            body["kdfMemory"] = json!(a.kdf.memory_mb);
            body["kdfParallelism"] = json!(a.kdf.parallelism);
        }
        self.ok(
            "POST",
            "/identity/accounts/register/finish",
            "",
            Some(&body),
        )
        .await;
    }

    /// Logs in with the library itself; returns the bearer token for helper calls and fills `a.id`.
    pub async fn token(&self, a: &mut Account) -> String {
        let mut cfg = Config::new(self.base.clone());
        cfg.allow_weak_kdf = true;
        let c = Client::new(cfg).expect("client");
        c.unlock(a.creds()).await.expect("helper login");
        let tok = {
            let s = c.session().expect("session");
            let t = s.tokens();
            let b = t
                .access
                .as_ref()
                .expect("access")
                .bytes()
                .expect("alive")
                .to_vec();
            String::from_utf8(b).expect("utf8")
        };
        c.lock();
        let prof: Value =
            serde_json::from_str(&self.ok("GET", "/api/accounts/profile", &tok, None).await)
                .expect("json");
        a.id = prof["id"].as_str().expect("profile id").to_owned();
        tok
    }

    pub async fn create_item(&self, token: &str, a: &Account, it: &Item, org_key: &[u8]) -> String {
        let out: Value = if it.org_id.is_empty() {
            let mut m = it.json(&a.user_key);
            m["encryptedFor"] = json!(a.id);
            serde_json::from_str(&self.ok("POST", "/api/ciphers", token, Some(&m)).await)
                .expect("json")
        } else {
            let mut m = it.json(org_key);
            m["encryptedFor"] = json!(a.id);
            serde_json::from_str(
                &self
                    .ok(
                        "POST",
                        "/api/ciphers/create",
                        token,
                        Some(&json!({"cipher": m, "collectionIds": it.collection_ids})),
                    )
                    .await,
            )
            .expect("json")
        };
        let id = out["id"].as_str().expect("cipher id").to_owned();
        if it.deleted {
            self.ok("PUT", &format!("/api/ciphers/{id}/delete"), token, None)
                .await;
        }
        id
    }

    /// Creates an organization with a default collection; returns (id, key, collection id).
    pub async fn create_org(
        &self,
        token: &str,
        a: &Account,
        name: &str,
    ) -> (String, Vec<u8>, String) {
        let key = rand(64);
        let rsa = shared_rsa();
        let pub_der = rsa.to_public_key().to_public_key_der().expect("spki");
        let priv_der = rsa.to_pkcs8_der().expect("pkcs8");
        let out: Value = serde_json::from_str(
            &self
                .ok("POST", "/api/organizations", token, Some(&json!({
                    "name": name, "billingEmail": a.email, "key": rsa_enc(&a.public(), &key), "collectionName": enc(&key, "Default"),
                    "planType": 0, "keys": {"publicKey": b64(pub_der.as_bytes()), "encryptedPrivateKey": enc_bytes(&key, priv_der.as_bytes())},
                })))
                .await,
        )
        .expect("json");
        let id = out["id"].as_str().expect("org id").to_owned();
        let cols: Value =
            serde_json::from_str(&self.ok("GET", "/api/collections", token, None).await)
                .expect("json");
        let collection = cols["data"]
            .as_array()
            .and_then(|d| d.iter().find(|c| c["organizationId"] == json!(id)))
            .and_then(|c| c["id"].as_str())
            .expect("organization collection not found")
            .to_owned();
        (id, key, collection)
    }
}

//! Harness of the end-to-end tests. All names, passwords and seeds here are made up.
#![allow(dead_code)]

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime};

use scrub::Scrubber;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use url::Url;
use vaultusher::browser::Reaper;
use vaultusher::cdp::Cdp;
use vwclient::testkit::{Account, Fake, Item, rand_email, real_server};
use vwclient::{KdfParams, KdfType};

pub const MASTER: &str = "Fake-Master-Pass-9137";
pub const USER: &str = "agent-user@example.test";
pub const PASSWORD: &str = "Fake&Site \"Pass\"<4821>";
pub const SEED: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

pub fn code_at(offset: i64) -> String {
    let now = SystemTime::now();
    let d = Duration::from_secs(30 * offset.unsigned_abs());
    let t = if offset < 0 { now - d } else { now + d };
    let c = vwclient::totp(SEED.as_bytes(), t).expect("totp");
    c.expose_str().expect("digits").to_owned()
}

/// Panics when the text holds any test secret in any encoding the scrubber knows.
pub fn assert_clean(what: &str, text: &str) {
    let mut secrets = vec![MASTER.to_owned(), PASSWORD.to_owned(), SEED.to_owned()];
    secrets.extend((-4..=2).map(code_at));
    for s in secrets {
        let one = Scrubber::new();
        one.add(s.as_bytes(), "secret");
        assert!(
            !one.contains(text.as_bytes()),
            "{what} holds {s:?}:\n{text}"
        );
    }
}

pub fn browser_program() -> PathBuf {
    if let Some(p) = std::env::var_os("VAULTUSHER_TEST_BROWSER") {
        return p.into();
    }
    [
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
    .expect("no browser: set VAULTUSHER_TEST_BROWSER")
}

/// The browser of the pretended agent.
pub struct AgentBrowser {
    pub endpoint: String,
    pub cdp: Cdp,
    _process: Reaper,
}

impl AgentBrowser {
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let mut cmd = Command::new(browser_program());
        cmd
            // without the basic store Chrome may wait for a desktop keyring before it opens its cookies
            .args([
                "--headless=new",
                "--remote-debugging-port=0",
                "--no-first-run",
                "--password-store=basic",
                "about:blank",
            ])
            .arg(format!("--user-data-dir={}", dir.path().display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let file = dir.path().join("DevToolsActivePort");
        let process = Reaper::spawn(&mut cmd, dir).expect("browser");
        let mut port = None;
        for _ in 0..200 {
            port = std::fs::read_to_string(&file)
                .ok()
                .and_then(|t| t.lines().next().and_then(|l| l.parse::<u16>().ok()));
            if port.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let endpoint = format!("http://127.0.0.1:{}", port.expect("browser port"));
        let cdp = Cdp::connect(&Url::parse(&endpoint).unwrap())
            .await
            .expect("cdp");
        AgentBrowser {
            endpoint,
            cdp,
            _process: process,
        }
    }

    /// Text and address of a tab, read the way an agent would.
    pub async fn read_tab(&self, target: &str) -> (String, String) {
        let s = self
            .cdp
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
            )
            .await
            .expect("tab");
        let s = s["sessionId"].as_str().unwrap().to_owned();
        for _ in 0..50 {
            let r = self
                .cdp
                .call(
                    Some(&s),
                    "Runtime.evaluate",
                    json!({"expression": "document.readyState === 'complete' ? [document.body.innerText, location.href, JSON.stringify(localStorage) + document.cookie].join('\\n@@') : ''"}),
                )
                .await;
            if let Ok(r) = r
                && let Some(t) = r["result"]["value"].as_str().filter(|t| !t.is_empty())
            {
                let mut p = t.splitn(2, "\n@@");
                return (p.next().unwrap().into(), p.next().unwrap().into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("tab did not load");
    }

    pub async fn cookies(&self) -> String {
        self.cdp
            .call(None, "Storage.getCookies", json!({}))
            .await
            .expect("cookies")["cookies"]
            .to_string()
    }

    pub async fn tabs(&self) -> usize {
        let t = self
            .cdp
            .call(None, "Target.getTargets", json!({}))
            .await
            .expect("targets");
        t["targetInfos"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["type"] == "page")
            .count()
    }
}

/// An account with items on the Vaultwarden named by VWCLIENT_TEST_URL, or on an in-process fake without it.
pub struct TestVault {
    pub url: String,
    pub email: String,
    pub ids: Vec<String>,
    _fake: Option<Fake>,
}

impl TestVault {
    pub async fn with(items: &[Item]) -> Self {
        let kdf = KdfParams {
            kind: KdfType::Pbkdf2,
            iterations: 600_000,
            memory_mb: 0,
            parallelism: 0,
        };
        let mut acct = Account::new(&rand_email(), MASTER, kdf);
        let email = acct.email.clone();
        let mut ids = Vec::new();
        if let Some(real) = real_server() {
            real.register(&acct).await;
            let token = real.token(&mut acct).await;
            for i in items {
                ids.push(real.create_item(&token, &acct, i, &[]).await);
            }
            return TestVault {
                url: real.base,
                email,
                ids,
                _fake: None,
            };
        }
        let fake = Fake::start(acct).await;
        for i in items {
            ids.push(fake.add_item(i));
        }
        TestVault {
            url: fake.srv.url.clone(),
            email,
            ids,
            _fake: Some(fake),
        }
    }
}

pub fn login_item(name: &str, uri: &str) -> Item {
    Item {
        name: name.into(),
        user: USER.into(),
        pass: PASSWORD.into(),
        totp: SEED.into(),
        uris: vec![uri.into()],
        item_key: true,
        ..Item::default()
    }
}

/// The real program, spoken to over its standard input and output.
pub struct Server {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    transcript: String,
    next: u64,
    dir: tempfile::TempDir,
}

impl Server {
    pub async fn start(v: &TestVault, b: &AgentBrowser, mode: &str, rules: &str) -> Self {
        Self::start_with(v, &b.endpoint, mode, rules, MASTER).await
    }

    pub async fn start_with(
        v: &TestVault,
        endpoint: &str,
        mode: &str,
        rules: &str,
        master: &str,
    ) -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let pw = dir.path().join("master");
        std::fs::write(&pw, format!("{master}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cfg = format!(
            "[vault]\nurl = {:?}\nemail = {:?}\nmaster_password_file = {:?}\n\
             [browser]\nmode = {mode:?}\ncdp_endpoint = {endpoint:?}\nexecutable = {:?}\nlogin_timeout_seconds = 40\n{rules}",
            v.url,
            v.email,
            pw,
            browser_program(),
        );
        let file = dir.path().join("config.toml");
        std::fs::write(&file, cfg).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_vaultusher"))
            .args(["serve", "--config"])
            .arg(&file)
            .env("TMPDIR", dir.path())
            .env("RUST_LOG", "trace")
            .env("RUST_BACKTRACE", "full")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("vaultusher");
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut s = Server {
            child,
            input,
            output,
            transcript: String::new(),
            next: 1,
            dir,
        };
        let r = s
            .request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}))
            .await;
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        s.input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        s
    }

    /// Sends a request without waiting for its answer.
    pub async fn send(&mut self, method: &str, params: Value) {
        let m = json!({"jsonrpc": "2.0", "id": "x", "method": method, "params": params});
        self.input
            .write_all(format!("{m}\n").as_bytes())
            .await
            .unwrap();
    }

    /// Waits until the private browser is running.
    pub async fn wait_for_profile(&self) {
        for _ in 0..100 {
            let running = std::fs::read_dir(self.dir.path())
                .unwrap()
                .any(|e| e.unwrap().path().join("Default").exists());
            if running {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no private browser");
    }

    pub async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let m = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.input
            .write_all(format!("{m}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(60), self.output.read_line(&mut line))
            .await
            .expect("answer in time")
            .unwrap();
        self.transcript.push_str(&line);
        let v: Value = serde_json::from_str(&line).expect("json line");
        assert_eq!(v["id"], id);
        v
    }

    /// Calls a tool: `Ok(body)` or `Err(error code)`.
    pub async fn tool(&mut self, name: &str, args: Value) -> Result<Value, String> {
        let r = self
            .request("tools/call", json!({"name": name, "arguments": args}))
            .await;
        let body = r["result"]["structuredContent"].clone();
        if r["result"]["isError"] == json!(true) {
            return Err(body["error"].as_str().expect("code").to_owned());
        }
        assert!(body.is_object(), "{r}");
        Ok(body)
    }

    /// Ends the server and checks everything it ever wrote.
    pub async fn finish(mut self) -> String {
        drop(self.input);
        let mut rest = String::new();
        self.output.read_to_string(&mut rest).await.unwrap();
        let mut log = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .await
            .unwrap();
        let st = self.child.wait().await.unwrap();
        assert!(st.success(), "exit {st}: {log}");
        let left: Vec<_> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().starts_with("vaultusher-"))
            .collect();
        assert!(
            left.is_empty(),
            "a private profile was left behind: {left:?}"
        );
        assert_clean("MCP output", &(self.transcript + &rest));
        assert_clean("log", &log);
        log
    }
}

pub fn allow(id: &str) -> String {
    format!("[[allow]]\nitem = {id:?}\nactions = [\"web_login\"]\n")
}

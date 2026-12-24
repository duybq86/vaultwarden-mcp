//! Harness of the end-to-end tests. All names, passwords and seeds here are made up.
#![allow(dead_code)]

pub mod keys;
pub mod remote;

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime};

use scrub::Scrubber;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use url::Url;
use vaultwarden_mcp::browser::Reaper;
use vaultwarden_mcp::cdp::Cdp;
use vaultwarden_mcp::config::Config;
use vaultwarden_mcp::service::Service;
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
    if let Some(p) = std::env::var_os("VAULTWARDEN_MCP_TEST_BROWSER") {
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
    .expect("no browser: set VAULTWARDEN_MCP_TEST_BROWSER")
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
        let process = Reaper::spawn(&mut cmd, dir, None).expect("browser");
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
        // a new Odoo makes its scripts and styles when the first page is opened
        for _ in 0..400 {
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

    /// Every browser context besides the default one.
    pub async fn contexts(&self) -> Vec<String> {
        let c = self
            .cdp
            .call(None, "Target.getBrowserContexts", json!({}))
            .await
            .expect("contexts");
        c["browserContextIds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect()
    }

    /// The cookies of a context (`None`: the default one) as `name=value@domain`, sorted.
    pub async fn cookies(&self, context: Option<&str>) -> Vec<String> {
        let p = context.map_or_else(|| json!({}), |c| json!({"browserContextId": c}));
        let c = self
            .cdp
            .call(None, "Storage.getCookies", p)
            .await
            .expect("cookies");
        let mut out: Vec<String> = c["cookies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let s = |k: &str| c[k].as_str().unwrap().to_owned();
                format!("{}={}@{}", s("name"), s("value"), s("domain"))
            })
            .collect();
        out.sort();
        out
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
    /// The first address of each item, or nothing.
    pub uris: Vec<String>,
    fake: Option<Fake>,
}

impl TestVault {
    pub async fn with(items: &[Item]) -> Self {
        let kdf = KdfParams {
            kind: KdfType::Pbkdf2,
            iterations: 600_000,
            memory_mb: 0,
            parallelism: 0,
        };
        // An account the way current clients make it, or of version 1 of the encryption.
        let old = std::env::var_os("VWCLIENT_TEST_V1").is_some_and(|v| v == "1");
        let new = if old { Account::new } else { Account::new_v2 };
        let mut acct = new(&rand_email(), MASTER, kdf);
        let email = acct.email.clone();
        let mut ids = Vec::new();
        let first = |i: &Item| i.uris.first().cloned().unwrap_or_default();
        let uris = items.iter().map(first).collect();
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
                uris,
                fake: None,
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
            uris,
            fake: Some(fake),
        }
    }
}

impl TestVault {
    /// An account that is there already, with the master password [`MASTER`].
    pub fn existing(url: &str, email: &str) -> Self {
        TestVault {
            url: url.into(),
            email: email.into(),
            ids: Vec::new(),
            uris: Vec::new(),
            fake: None,
        }
    }

    /// Whether a test can change it.
    pub fn is_made_up(&self) -> bool {
        self.fake.is_some()
    }

    /// Puts something else in the place of an item, under the same id, or removes it. Only for the made-up vault.
    pub fn change(&self, item: usize, to: Option<&Item>) {
        let fake = self.fake.as_ref().expect("a made-up vault");
        let id = json!(self.ids[item]);
        let new = to.map(|i| {
            fake.add_item(i);
            let mut new = fake.st().ciphers.pop().unwrap();
            new["id"] = id.clone();
            new
        });
        let mut st = fake.st();
        st.ciphers.retain(|c| c["id"] != id);
        st.ciphers.extend(new);
    }

    /// A service in this process, whose copy of the vault a test can renew.
    pub fn service(&self, dir: &std::path::Path, rules: &str) -> std::sync::Arc<Service> {
        let file = dir.join("master");
        std::fs::write(&file, MASTER).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let text = format!(
            "[vault]\nurl = {:?}\nemail = {:?}\nmaster_password_file = {file:?}\n{rules}",
            self.url, self.email
        );
        std::sync::Arc::new(Service::new(Config::parse(&text).unwrap()).unwrap())
    }

    /// The arguments of `web_login` for an item, at its own address.
    pub fn ask(&self, item: usize) -> Value {
        json!({"item_id": self.ids[item], "url": self.uris[item]})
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

/// A program that stands in for the browser and runs this script.
pub fn stand_in(dir: &std::path::Path, script: &str) -> PathBuf {
    let program = dir.join("browser");
    std::fs::write(&program, format!("#!/bin/bash\n{script}\n")).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    program
}

/// A program that stands in for the browser. It runs the browser and copies every command it gets into `log`.
pub fn recording_browser(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let log = dir.join("commands");
    let script = format!(
        "exec '{}' \"$@\" 3< <(exec tee '{}' <&3)",
        browser_program().display(),
        log.display()
    );
    (stand_in(dir, &script), log)
}

/// The real program, spoken to over its standard input and output.
pub struct Server {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    transcript: String,
    next: u64,
    dir: tempfile::TempDir,
    env: Vec<(String, PathBuf)>,
    /// Further values that must not appear in anything the server writes.
    pub secrets: Vec<Vec<u8>>,
}

impl Server {
    pub async fn start(v: &TestVault, b: &AgentBrowser, rules: &str) -> Self {
        Self::start_with(v, &b.endpoint, rules, MASTER).await
    }

    pub async fn start_with(v: &TestVault, endpoint: &str, rules: &str, master: &str) -> Self {
        Self::start_program(v, endpoint, rules, master, &browser_program(), 40).await
    }

    /// `program` is what it starts as the private browser, `limit` the time limit of a sign-in in seconds.
    pub async fn start_program(
        v: &TestVault,
        endpoint: &str,
        rules: &str,
        master: &str,
        program: &std::path::Path,
        limit: u64,
    ) -> Self {
        Self::start_env(v, endpoint, rules, master, program, limit, &[]).await
    }

    /// The same with more environment variables.
    pub async fn start_env(
        v: &TestVault,
        endpoint: &str,
        rules: &str,
        master: &str,
        program: &std::path::Path,
        limit: u64,
        env: &[(String, PathBuf)],
    ) -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let pw = dir.path().join("master");
        std::fs::write(&pw, format!("{master}\n")).unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = format!(
            "[vault]\nurl = {:?}\nemail = {:?}\nmaster_password_file = {:?}\n\
             [browser]\ncdp_endpoint = {endpoint:?}\nexecutable = {:?}\nlogin_timeout_seconds = {limit}\n{rules}",
            v.url, v.email, pw, program,
        );
        let file = dir.path().join("config.toml");
        std::fs::write(&file, cfg).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self::spawn(
            dir,
            &["serve".as_ref(), "--config".as_ref(), file.as_os_str()],
            env,
        )
        .await
    }

    /// The program with these arguments. Its files are in `dir`.
    pub async fn spawn(
        dir: tempfile::TempDir,
        args: &[&std::ffi::OsStr],
        env: &[(String, PathBuf)],
    ) -> Self {
        // Nothing listens there: a server that obeyed these would reach nothing.
        let proxy = "http://127.0.0.1:9";
        let mut child = Command::new(env!("CARGO_BIN_EXE_vaultwarden-mcp"))
            .args(args)
            .env("TMPDIR", dir.path())
            .env("http_proxy", proxy)
            .env("https_proxy", proxy)
            .env("all_proxy", proxy)
            .env_remove("no_proxy")
            .env_remove("NO_PROXY")
            .env("SSLKEYLOGFILE", dir.path().join("tls-keys"))
            .env("RUST_LOG", "trace")
            .env("RUST_BACKTRACE", "full")
            .envs(env.iter().cloned())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("vaultwarden-mcp");
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut s = Server {
            child,
            input,
            output,
            transcript: String::new(),
            next: 1,
            dir,
            env: env.to_vec(),
            secrets: Vec::new(),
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

    /// Directories of private browsers that exist now.
    pub fn profiles(&self) -> Vec<PathBuf> {
        Self::profiles_in(self.dir.path())
    }

    fn profiles_in(dir: &std::path::Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("vaultwarden-mcp-")
            })
            .collect()
    }

    /// Processes whose command line names the directory of this server: the private browser and its helpers.
    pub fn browser_processes(&self) -> usize {
        Self::processes_in(self.dir.path())
    }

    fn processes_in(dir: &std::path::Path) -> usize {
        let dir = dir.to_string_lossy().into_owned() + "/vaultwarden-mcp-";
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| std::fs::read(e.unwrap().path().join("cmdline")).ok())
            .filter(|c| String::from_utf8_lossy(c).contains(&dir))
            .count()
    }

    /// Waits until the private browser is running.
    pub async fn wait_for_browser(&self) {
        for _ in 0..300 {
            let ready = self
                .profiles()
                .iter()
                .any(|p| p.join("profile/Default").exists());
            if ready && self.browser_processes() > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no private browser");
    }

    /// Waits until every process of the private browser has ended.
    pub async fn wait_for_no_browser(&self) {
        for _ in 0..100 {
            if self.browser_processes() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{} browser processes still run", self.browser_processes());
    }

    /// `kill -9`: no destructor runs.
    pub async fn kill_hard(&mut self) {
        self.child.start_kill().unwrap();
        self.child.wait().await.unwrap();
    }

    /// Sends a signal and waits for a clean end.
    pub async fn signal(&mut self, name: &str) {
        let pid = self.child.id().unwrap().to_string();
        let st = Command::new("kill").args(["-s", name, &pid]).status().await;
        assert!(st.unwrap().success());
        let end = tokio::time::timeout(Duration::from_secs(10), self.child.wait()).await;
        assert!(end.expect("in time").unwrap().success());
    }

    /// The configuration, for the next run.
    pub fn config_file(&self) -> PathBuf {
        self.dir.path().join("config.toml")
    }

    /// Runs the program again in the same place, with nothing to do: `check` or `serve`.
    pub async fn run_again(&self, command: &str) {
        let st = Command::new(env!("CARGO_BIN_EXE_vaultwarden-mcp"))
            .args([command, "--config"])
            .arg(self.dir.path().join("config.toml"))
            .env("TMPDIR", self.dir.path())
            .envs(self.env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .await
            .unwrap();
        assert!(st.success());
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
        let left = Self::profiles_in(self.dir.path());
        // Killed processes end when the kernel gets to it; the server does not wait for that.
        let mut processes = Self::processes_in(self.dir.path());
        for _ in 0..100 {
            if processes == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            processes = Self::processes_in(self.dir.path());
        }
        assert!(st.success(), "exit {st}: {log}");
        assert_eq!(processes, 0, "the private browser outlived the server");
        assert!(
            left.is_empty(),
            "a private profile was left behind: {left:?}"
        );
        let output = self.transcript + &rest;
        assert_clean("MCP output", &output);
        // The nanoseconds of the time can look like a one-time code by chance.
        let mut parts = log.split("\"time\":\"");
        let mut timeless = parts.next().unwrap_or("").to_owned();
        for p in parts {
            timeless += p.split_once('"').expect("the end of the time").1;
        }
        assert_clean("log", &timeless);
        for s in self.secrets {
            let one = Scrubber::new();
            one.add(&s, "secret");
            assert!(!one.contains(output.as_bytes()) && !one.contains(log.as_bytes()));
        }
        log
    }
}

pub fn allow(id: &str) -> String {
    format!("[[allow]]\nitem = {id:?}\nactions = [\"web_login\"]\n")
}

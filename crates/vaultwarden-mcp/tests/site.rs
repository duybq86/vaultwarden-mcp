//! Sign-in over HTTP at a made-up Odoo, with a stand-in for the `orca` program as the agent's browser. No browser is needed. The same
//! with real Odoo servers is in `odoo.rs`.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::remote::{Remote, TOKEN, pass_on, tls_site};
use common::{PASSWORD, SEED, Server, TestVault, USER, login_item, stand_in};
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::{Value, json};
use vwclient::testkit::{Item, Req, Resp, Server as Web};

const CSRF: &str = "0123456789abcdef0123456789abcdef01234567o1800000000";
const SID: &str = "sessionAAAABBBBCCCCDDDDEEEEFFFF0000111122223333_-xyz";

/// Method, path and body of every request.
type Log = Arc<Mutex<Vec<(String, Req)>>>;

fn html(body: &str) -> Resp {
    Resp {
        status: 200,
        headers: vec![
            ("Content-Type".into(), "text/html; charset=utf-8".into()),
            ("Set-Cookie".into(), "session_id=before; Path=/".into()),
        ],
        body: format!("<!doctype html><title>t</title><body>{body}").into_bytes(),
    }
}

fn to(status: u16, place: &str) -> Resp {
    Resp {
        status,
        headers: vec![
            ("Location".into(), place.into()),
            (
                "Set-Cookie".into(),
                format!("session_id={SID}; HttpOnly; Path=/"),
            ),
            ("Set-Cookie".into(), "other=1; Path=/".into()),
        ],
        body: vec![],
    }
}

fn login_page(extra: &str) -> Resp {
    html(&format!(
        "<form class=\"oe_login_form d-none\" role=\"form\" action=\"/web/login\" method=\"post\" data-captcha=\"login\">
         <input type=\"hidden\" name=\"csrf_token\" value=\"{CSRF}\"/><input type=\"text\" name=\"login\"/>
         <input type=\"password\" name=\"password\"/><input type=\"hidden\" name=\"webauthn_response\"/>
         <input type=\"hidden\" name=\"type\" value=\"password\"/></form>{extra}"
    ))
}

/// The made-up site. `kind` is what is special about it, `evil` another site.
fn odoo(kind: &str, r: &Req, evil: &str) -> Resp {
    let f = r.form();
    let has = |k: &str, v: &str| f.get(k).is_some_and(|x| x == v);
    let rpc = |v: Value| Resp::json(200, &json!({"jsonrpc": "2.0", "id": null, "result": v}));
    match (r.method.as_str(), r.path.as_str()) {
        ("GET", "/web/login") => match kind {
            "elsewhere" => to(303, &format!("{evil}/web/login")),
            "databases" => to(303, "/web/database/selector"),
            "shop" => html("<form action=/login method=post><input name=user><input name=pass type=password></form>"),
            "captcha" => login_page("<script>odoo.__session_info__ = {\"recaptcha_public_key\": \"k\"}</script>"),
            "two forms" => {
                let two = login_page("").body;
                login_page(&String::from_utf8(two).unwrap())
            }
            "slow" => {
                std::thread::sleep(Duration::from_secs(7));
                login_page("")
            }
            "huge" => login_page(&"x".repeat(3 << 20)),
            _ => login_page(""),
        },
        ("POST", "/web/webclient/version_info") => match kind {
            "old" => rpc(json!({"server_version_info": [18, 0, 0, "final", 0, ""]})),
            "no version" => Resp::empty(404),
            _ => rpc(json!({"server_version_info": [19, 0, 0, "final", 0, ""]})),
        },
        ("POST", "/auth/passkey/start-auth") => {
            let rp = if kind == "other party" { "evil.test" } else { "localhost" };
            let challenge = if kind == "no challenge" { "x" } else { "AAECAwQFBgcICQoLDA0ODw" };
            rpc(json!({"challenge": challenge, "rpId": rp, "allowCredentials": []}))
        }
        ("POST", "/web/login") => {
            if kind == "307" || kind == "308" {
                return to(kind.parse().unwrap(), &format!("{evil}/web/login"));
            }
            if kind == "307 here" {
                return to(307, "/web/login");
            }
            if kind == "303 away" {
                return to(303, &format!("{evil}/odoo"));
            }
            let password = has("login", USER) && has("password", PASSWORD) && has("type", "password");
            let passkey = has("type", "webauthn") && has("password", "") && has("login", "");
            if !has("csrf_token", CSRF) || !(password || passkey) || kind == "refuse" {
                return login_page("<p class='alert alert-danger'>Wrong login/password</p>");
            }
            if kind == "code" { to(303, "/web/login/totp") } else { to(303, "/odoo") }
        }
        ("GET", "/web/login/totp") => html(&format!(
            "<form method='POST' action=''><input type='hidden' name='csrf_token' value='{CSRF}'/><input name='totp_token'/></form>
             <form method='POST' action='/web/session/logout'><input type='hidden' name='csrf_token' value='{CSRF}'/></form>"
        )),
        ("POST", "/web/login/totp") => to(303, "/odoo"),
        ("POST", "/web/session/get_session_info") => {
            if kind == "slow session" {
                std::thread::sleep(Duration::from_secs(7));
            }
            let mut a = rpc(if kind == "nobody" { json!({"uid": null}) } else { json!({"uid": 5}) });
            let id = if kind == "echo" {
                B64.encode(PASSWORD.repeat(3))
            } else {
                SID.to_owned()
            };
            a.headers.push(("Set-Cookie".into(), format!("session_id={id}; HttpOnly; Path=/")));
            a
        }
        ("POST", "/web/session/destroy") => rpc(Value::Null),
        _ => Resp::empty(404),
    }
}

fn keep(log: &Log, r: Req) -> Req {
    let copy = Req {
        method: r.method.clone(),
        path: r.path.clone(),
        query: r.query.clone(),
        headers: r.headers.clone(),
        body: r.body.clone(),
    };
    log.lock()
        .unwrap()
        .push((format!("{} {}", r.method, r.path), copy));
    r
}

/// Stands in for `orca`: writes down its arguments, the cookie file and its mode, and answers like Orca. `answer` is what the page
/// says after it has asked for the session again. Other values: with `hang` the command that sets the cookie never ends, with `odd id` and
/// `no id` the new tab has a strange id or none, and with `moved` it is soon at another address.
fn fake_orca(dir: &std::path::Path, answer: &str) -> (PathBuf, PathBuf) {
    let log = dir.join("orca.log");
    let hang = if answer == "hang" {
        "exec sleep 60 9>&-"
    } else {
        ""
    };
    let tab = match answer {
        "odd id" => "--all x",
        "no id" => " ",
        _ => "t-1",
    };
    let place = if answer == "moved" { "moved" } else { "url" };
    let script = format!(
        r#"exec 9>>'{log}'; flock 9; echo "$*" >&9
ok() {{ echo "{{\"id\":\"x\",\"ok\":true,\"result\":$1}}"; }}
case "$*" in
  "tab profile list"*) ok '{{"profiles":[{{"id":"default","scope":"default","label":"Default"}}]}}';;
  "tab profile create"*) ok '{{"profile":{{"id":"p-1","scope":"isolated"}}}}';;
  *--headless*|"tab create"*) echo "$*" | sed 's/.*--url \([^ ]*\).*/\1/' >'{dir}/url'; ok '{{"browserPageId":"{tab}"}}';;
  *"--expression location.href "*) ok "{{\"result\":\"$(cat '{dir}/{place}')\"}}";;
  *"cookies set --curl"*) f=$(echo "$*" | sed 's/.*--curl \([^ ]*\).*/\1/'); echo "FILE $(stat -c %a "$f") $(cat "$f")" >&9; {hang}
    ok '{{"set":true}}';;
  eval*) ok '{{"result":"{answer}"}}';;
  *) ok '{{}}';;
esac"#,
        log = log.display(),
        dir = dir.display(),
    );
    std::fs::write(dir.join("moved"), "http://elsewhere.test/").unwrap();
    let program = stand_in(dir, &script);
    (program, log)
}

struct World {
    vault: TestVault,
    log: Log,
    evil_log: Log,
    dir: tempfile::TempDir,
    url: String,
    /// For a sign-in, in seconds.
    limit: u64,
    /// The authorities that the system trusts, if not the real ones.
    trusted: Option<PathBuf>,
    _webs: [Web; 2],
}

fn passkey_item(url: &str, rp: &str) -> Item {
    let key = p256::SecretKey::from_slice(&vwclient::testkit::rand(32)).unwrap();
    let mut i = login_item("Passkey", url);
    i.passkeys = vec![vec![
        (
            "credentialId",
            "0f1e2d3c-4b5a-4678-9abc-def012345678".into(),
        ),
        ("keyType", "public-key".into()),
        ("keyAlgorithm", "ECDSA".into()),
        ("keyCurve", "P-256".into()),
        (
            "keyValue",
            B64.encode(key.to_pkcs8_der().unwrap().as_bytes()),
        ),
        ("rpId", rp.into()),
        ("rpName", "Fake".into()),
        ("userHandle", "NQ".into()),
        ("userName", "fake".into()),
        ("userDisplayName", "Fake".into()),
        ("counter", "0".into()),
        ("discoverable", "true".into()),
    ]];
    i
}

/// Items: 0 the site, 1 the site with a code of a short period, 2 bound to exactly the login page, 3 with a passkey.
async fn world(kind: &'static str) -> World {
    let evil_log = Log::default();
    let l = Arc::clone(&evil_log);
    let evil = Web::start(move |r| odoo("", &keep(&l, r), "")).await;
    let (log, e) = (Log::default(), evil.url.clone());
    let l = Arc::clone(&log);
    let web = Web::start(move |r| odoo(kind, &keep(&l, r), &e)).await;
    let url = web.url.replace("127.0.0.1", "localhost");
    let vault = TestVault::with(&[
        login_item("Odoo", &url),
        Item {
            totp: format!("otpauth://totp/a?secret={SEED}&period=8"),
            ..login_item("Short", &url)
        },
        Item {
            uri_match: Some(3),
            ..login_item("Exact", &format!("{url}/web/login"))
        },
        passkey_item(&url, "localhost"),
    ])
    .await;
    World {
        vault,
        log,
        evil_log,
        dir: tempfile::tempdir().unwrap(),
        url,
        limit: if kind.starts_with("slow") { 5 } else { 20 },
        trusted: None,
        _webs: [web, evil],
    }
}

fn rule(id: &str, action: &str, more: &str) -> String {
    format!("[[allow]]\nitem = {id:?}\nactions = [{action:?}]\nsite = \"odoo\"\n{more}\n")
}

impl World {
    /// A server that uses the stand-in, with this answer of the page.
    async fn server_with(&self, answer: &str, rules: &str) -> Server {
        let (orca, _) = fake_orca(self.dir.path(), answer);
        let rules = format!("orca = {orca:?}\n{rules}");
        // the endpoint and the program of the private browser lead nowhere
        let runtime = self.dir.path().join("run");
        let _ = std::fs::create_dir(&runtime);
        let mut env = vec![("XDG_RUNTIME_DIR".to_owned(), runtime)];
        env.extend(
            self.trusted
                .clone()
                .map(|f| ("SSL_CERT_FILE".to_owned(), f)),
        );
        let mut s = Server::start_env(
            &self.vault,
            "http://127.0.0.1:9",
            &rules,
            common::MASTER,
            "/nonexistent".as_ref(),
            self.limit,
            &env,
        )
        .await;
        s.secrets.push(SID.into());
        s
    }
    async fn server(&self, item: usize) -> Server {
        let action = if item == 3 {
            "passkey_login"
        } else {
            "web_login"
        };
        let rules = rule(&self.vault.ids[item], action, "");
        self.server_with("ok", &rules).await
    }
    async fn login(&self, s: &mut Server, item: usize) -> Result<Value, String> {
        s.tool("web_login", json!({"item_id": self.vault.ids[item]}))
            .await
    }
    fn lines(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|l| l.0.clone())
            .collect()
    }
    fn count(&self, line: &str) -> usize {
        self.lines().iter().filter(|l| *l == line).count()
    }
    /// Everything the stand-in was told.
    fn orca(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("orca.log")).unwrap_or_default()
    }
    /// What is left where the cookie file is made.
    fn runtime_files(&self) -> usize {
        let dir = std::fs::read_dir(self.dir.path().join("run"));
        dir.unwrap().count()
    }
    /// Starts a sign-in whose cookie never gets into the tab, and waits until its file is there.
    async fn stuck(&self) -> Server {
        let rules = rule(&self.vault.ids[0], "web_login", "");
        let mut s = self.server_with("hang", &rules).await;
        let call = json!({"name": "web_login", "arguments": {"item_id": self.vault.ids[0]}});
        s.send("tools/call", call).await;
        for _ in 0..200 {
            if self.orca().contains("FILE") {
                assert_eq!(self.runtime_files(), 1);
                return s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no cookie file");
    }
    /// Waits until the site has got this request.
    async fn wait_for(&self, line: &str) {
        for _ in 0..200 {
            if self.count(line) > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no {line}: {:?}", self.lines());
    }
    /// The one session that was made is gone from the site and from Orca.
    fn assert_taken_back(&self) {
        let told = self.orca();
        assert!(told.contains("cookie delete --page t-1 --name session_id"));
        assert!(told.contains("tab close --page t-1"), "{told}");
        assert!(!told.contains("goto"));
        assert_eq!(self.count("POST /web/login"), 1);
        assert_eq!(self.count("POST /web/session/destroy"), 1);
        assert_eq!(self.runtime_files(), 0);
    }
    /// No tab was opened, and the other site heard nothing.
    fn assert_nothing_opened(&self) {
        assert!(!self.orca().contains("tab create"), "{}", self.orca());
        assert!(self.evil_log.lock().unwrap().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_session_goes_to_orca() {
    let w = world("").await;
    let mut s = w.server(0).await;
    let r = w.login(&mut s, 0).await.unwrap();
    assert_eq!(r["session_in"], "orca");
    assert_eq!(
        (&r["page_id"], &r["profile_id"]),
        (&json!("t-1"), &json!("p-1"))
    );
    assert_eq!(r["url"], json!(format!("{}/odoo", w.url)));
    let st = s.tool("status", json!({})).await.unwrap();
    assert_eq!(
        (&st["browser"], &st["browser_endpoint"]),
        (&json!("orca"), &Value::Null)
    );
    assert_eq!(
        w.lines(),
        [
            "GET /web/login",
            "POST /web/webclient/version_info",
            "POST /web/login",
            "POST /web/session/get_session_info"
        ]
    );
    let told = w.orca();
    let file: Vec<_> = told.lines().filter(|l| l.starts_with("FILE")).collect();
    assert_eq!(file, [format!("FILE 600 session_id={SID}")]);
    // no argument of any command holds the session, and the file is gone
    let arguments: String = told.lines().filter(|l| !l.starts_with("FILE")).collect();
    assert!(
        !arguments.contains(SID) && !arguments.contains("other"),
        "{told}"
    );
    common::assert_clean("commands of Orca", &told);
    let path = arguments
        .split("--curl ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    assert!(!PathBuf::from(path).exists());
    assert!(arguments.contains("--worktree current --profile p-1 --url"));
    assert!(
        told.trim_end()
            .ends_with(&format!("goto --page t-1 --url {}/odoo --json", w.url))
    );
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_is_sent_once_in_its_period() {
    let w = world("code").await;
    let mut s = w.server(1).await;
    for _ in 0..2 {
        w.login(&mut s, 1).await.unwrap();
    }
    let codes: Vec<String> = w
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.0 == "POST /web/login/totp")
        .map(|l| l.1.form()["totp_token"].clone())
        .collect();
    assert_eq!(codes.len(), 2);
    assert_ne!(codes[0], codes[1]);
    for c in codes {
        s.secrets.push(c.into_bytes());
    }
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_password_is_sent_once() {
    let w = world("refuse").await;
    let mut s = w.server(0).await;
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "password_rejected");
    assert_eq!(w.count("POST /web/login"), 1);
    w.assert_nothing_opened();
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_redirect_takes_a_secret_along() {
    for (kind, item) in [
        ("307", 0),
        ("308", 0),
        ("307 here", 0),
        ("303 away", 0),
        ("307", 3),
    ] {
        let w = world(kind).await;
        let mut s = w.server(item).await;
        assert_eq!(
            w.login(&mut s, item).await.unwrap_err(),
            "request_blocked",
            "{kind}"
        );
        assert_eq!(w.count("POST /web/login"), 1);
        w.assert_nothing_opened();
        s.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_is_not_known_gets_no_secret() {
    for kind in [
        "elsewhere",
        "databases",
        "shop",
        "captcha",
        "two forms",
        "old",
        "no version",
    ] {
        let w = world(kind).await;
        let mut s = w.server(0).await;
        assert_eq!(
            w.login(&mut s, 0).await.unwrap_err(),
            "site_unsupported",
            "{kind}"
        );
        assert_eq!(w.count("POST /web/login"), 0, "{kind}");
        w.assert_nothing_opened();
        s.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_have_limits() {
    for (kind, code) in [("slow", "timeout"), ("huge", "navigation_failed")] {
        let w = world(kind).await;
        let mut s = w.server(0).await;
        assert_eq!(w.login(&mut s, 0).await.unwrap_err(), code);
        assert_eq!(w.count("POST /web/login"), 0);
        w.assert_nothing_opened();
        s.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_address_rule_holds_for_every_step() {
    // The item is for the login page only, so the code has nowhere to go.
    let w = world("code").await;
    let mut s = w.server(2).await;
    assert_eq!(w.login(&mut s, 2).await.unwrap_err(), "origin_mismatch");
    assert_eq!(w.count("POST /web/login"), 1);
    assert_eq!(w.count("GET /web/login/totp"), 0);
    let other = json!({"item_id": w.vault.ids[2], "url": w._webs[1].url});
    assert_eq!(
        s.tool("web_login", other).await.unwrap_err(),
        "origin_mismatch"
    );
    w.assert_nothing_opened();
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_goes_without_a_password() {
    let w = world("").await;
    let mut s = w.server(3).await;
    w.login(&mut s, 3).await.unwrap();
    let sent = w
        .log
        .lock()
        .unwrap()
        .iter()
        .find(|l| l.0 == "POST /web/login")
        .unwrap()
        .1
        .form();
    let answer: Value = serde_json::from_str(&sent["webauthn_response"]).unwrap();
    let client = B64
        .decode(answer["response"]["clientDataJSON"].as_str().unwrap())
        .unwrap();
    let client: Value = serde_json::from_slice(&client).unwrap();
    assert_eq!(client["origin"], json!(w.url));
    assert_eq!(client["challenge"], "AAECAwQFBgcICQoLDA0ODw");
    s.finish().await;
    for (kind, code) in [
        ("other party", "passkey_mismatch"),
        ("no challenge", "no_passkey_request"),
        ("refuse", "passkey_rejected"),
        ("code", "passkey_rejected"),
    ] {
        let w = world(kind).await;
        let mut s = w.server(3).await;
        assert_eq!(w.login(&mut s, 3).await.unwrap_err(), code);
        assert!(w.count("POST /web/login") <= 1);
        assert_eq!(w.count("POST /web/login/totp"), 0);
        w.assert_nothing_opened();
        s.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_is_none_opens_nothing() {
    for kind in ["nobody", "echo"] {
        let w = world(kind).await;
        let mut s = w.server(0).await;
        assert_eq!(
            w.login(&mut s, 0).await.unwrap_err(),
            "session_not_transferred"
        );
        w.assert_nothing_opened();
        s.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_orca_does_not_keep_safe_is_taken_back() {
    // signed out, or a script can still read the cookie
    for answer in ["signed out", "readable"] {
        let w = world("").await;
        let rules = rule(&w.vault.ids[0], "web_login", "");
        let mut s = w.server_with(answer, &rules).await;
        assert_eq!(
            w.login(&mut s, 0).await.unwrap_err(),
            "session_not_transferred"
        );
        let told = w.orca();
        assert!(!told.contains("goto"));
        let count = |t: &str| told.matches(t).count();
        assert_eq!(count("tab create"), 2, "with and without --headless");
        assert_eq!(count("cookie delete --page t-1 --name session_id"), 2);
        assert_eq!(count("tab close --page t-1"), 2);
        assert_eq!(w.count("POST /web/login"), 1);
        assert_eq!(w.count("POST /web/session/destroy"), 1);
        s.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_that_is_stopped_takes_everything_back() {
    let w = world("").await;
    let mut s = w.stuck().await;
    s.signal("TERM").await;
    w.assert_taken_back();
    assert!(s.finish().await.contains("\"stopped\""));

    // the client goes away
    let w = world("").await;
    let s = w.stuck().await;
    assert!(s.finish().await.contains("\"stopped\""));
    w.assert_taken_back();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_run_removes_the_file_of_a_killed_one() {
    let w = world("").await;
    let mut s = w.stuck().await;
    s.kill_hard().await;
    assert_eq!(w.runtime_files(), 1);
    let foreign = w.dir.path().join("run/vaultwarden-mcp-session-foreign");
    std::fs::create_dir(&foreign).unwrap();
    std::fs::write(foreign.join("cookie"), "x").unwrap();
    s.run_again("serve").await;
    assert_eq!(w.runtime_files(), 1);
    assert!(foreign.join("cookie").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_orca_that_hangs_ends_in_time() {
    let mut w = world("").await;
    w.limit = 5;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let mut s = w.server_with("hang", &rules).await;
    let begin = std::time::Instant::now();
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "timeout");
    assert!(begin.elapsed() < Duration::from_secs(15));
    w.assert_taken_back();
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_comes_too_late_is_ended() {
    let w = world("slow session").await;
    let mut s = w.server(0).await;
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "timeout");
    assert_eq!(w.count("POST /web/login"), 1);
    assert_eq!(w.count("POST /web/session/destroy"), 1);
    w.assert_nothing_opened();
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tab_with_a_strange_id_is_closed() {
    let w = world("").await;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let mut s = w.server_with("odd id", &rules).await;
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "browser_unavailable");
    let told = w.orca();
    assert!(told.contains("tab close --page=--all x"), "{told}");
    assert!(!told.contains("FILE"));
    assert_eq!(w.count("POST /web/session/destroy"), 1);
    s.finish().await;
}

/// Orca would close the tab that the user looks at.
#[tokio::test(flavor = "multi_thread")]
async fn a_tab_without_an_id_is_left_alone() {
    let w = world("").await;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let mut s = w.server_with("no id", &rules).await;
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "browser_unavailable");
    let told = w.orca();
    assert!(told.contains("tab create"), "{told}");
    assert!(
        !told.contains("tab close") && !told.contains("cookie"),
        "{told}"
    );
    assert_eq!(w.count("POST /web/session/destroy"), 1);
    s.finish().await;
}

/// The profile may still have the session of the last sign-in. As long as the new one is not in it, there is nothing to remove.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_session_stays_when_the_new_one_never_got_there() {
    let w = world("").await;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let mut s = w.server_with("moved", &rules).await;
    let e = w.login(&mut s, 0).await.unwrap_err();
    assert_eq!(e, "session_not_transferred");
    let told = w.orca();
    assert!(told.contains("tab close --page t-1"), "{told}");
    assert!(!told.contains("cookie") && !told.contains("FILE"), "{told}");
    assert_eq!(w.count("POST /web/session/destroy"), 1);
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_still_count_and_private_addresses_are_closed() {
    let w = world("refuse").await;
    let mut s = w
        .server_with("ok", &rule(&w.vault.ids[0], "web_login", "max_uses = 1"))
        .await;
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "password_rejected");
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "no_uses_left");
    s.finish().await;

    let vault = TestVault::with(&[login_item("Private", "https://10.1.2.3")]).await;
    let w = World { vault, ..w };
    let mut s = w.server(0).await;
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "address_refused");
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_certificate_has_to_be_vouched_for() {
    let (ca, tls) = tls_site();
    let (other, _) = tls_site();
    let log = Log::default();
    let l = Arc::clone(&log);
    let web = Web::start_with(Some(tls), move |r| odoo("", &keep(&l, r), "")).await;
    let w = world("").await;
    let url = web.url.replace("127.0.0.1", "localhost");
    let vault = TestVault::with(&[login_item("Odoo", &url)]).await;
    let mut w = World {
        vault,
        url,
        log,
        ..w
    };
    let system = w.dir.path().join("system");
    std::fs::write(&system, &ca).unwrap();
    for (name, pem) in [
        ("none", None),
        ("other", Some(&other)),
        ("right", Some(&ca)),
        // with an authority in the rule, those of the system do not count
        ("other, not system", Some(&other)),
        ("system", None),
    ] {
        w.trusted = name.contains("system").then(|| system.clone());
        let more = pem.map_or(String::new(), |pem| {
            let f = w.dir.path().join(name);
            std::fs::write(&f, pem).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
            format!("ca_file = {f:?}")
        });
        let mut s = w
            .server_with("ok", &rule(&w.vault.ids[0], "web_login", &more))
            .await;
        let r = w.login(&mut s, 0).await;
        let keys = s.config_file().with_file_name("tls-keys");
        assert!(!keys.exists(), "SSLKEYLOGFILE has no effect");
        if ["right", "system"].contains(&name) {
            r.unwrap();
        } else {
            assert_eq!(r.unwrap_err(), "certificate_refused", "{name}");
            assert!(w.lines().is_empty());
        }
        w.log.lock().unwrap().clear();
        s.finish().await;
    }
}

/// `connect`, next to the stand-in for Orca with this answer of the page.
async fn orca_connect(d: &Remote, w: &World, answer: &str) -> Server {
    orca_connect_for(&w.url, d, w, answer).await
}

/// The same, for another site than that of the item.
async fn orca_connect_for(site: &str, d: &Remote, w: &World, answer: &str) -> Server {
    let (orca, _) = fake_orca(w.dir.path(), answer);
    let runtime = w.dir.path().join("run");
    let _ = std::fs::create_dir(&runtime);
    let env = [("XDG_RUNTIME_DIR".to_owned(), runtime)];
    let mut s = d
        .connect(site, ["--orca".as_ref(), orca.as_os_str()], &env)
        .await;
    s.secrets.push(SID.into());
    s
}

const KEEP: &str = "vaultwarden-mcp/keep";
const DROP: &str = "vaultwarden-mcp/drop";

#[tokio::test(flavor = "multi_thread")]
async fn connect_opens_a_session_that_the_server_made() {
    let w = world("code").await;
    let d = Remote::start(&w.vault, &rule(&w.vault.ids[0], "web_login", ""), true).await;
    let mut s = orca_connect(&d, &w, "ok").await;
    let st = s.tool("status", json!({})).await.unwrap();
    assert_eq!(
        (&st["browser"], &st["server"]["browser"]),
        (&json!("orca"), &json!("none"))
    );
    let found = s
        .tool("find_items", json!({"query": "odoo"}))
        .await
        .unwrap();
    assert_eq!(found["items"][0]["id"], json!(w.vault.ids[0]));
    let r = w.login(&mut s, 0).await.unwrap();
    assert_eq!(
        (&r["session_in"], &r["page_id"]),
        (&json!("orca"), &json!("t-1"))
    );
    let told = w.orca();
    assert_eq!(
        told.matches(SID).count(),
        1,
        "only in the private file: {told}"
    );
    assert!(
        told.contains(&format!("FILE 600 session_id={SID}")) && told.contains("goto"),
        "{told}"
    );
    assert!(!told.contains(TOKEN));
    // the other tools of the server and its own requests are not there
    let list = s.request("tools/list", json!({})).await.to_string();
    assert!(!list.contains("vaultwarden-mcp/") && !list.contains("tls_export"));
    let no = s.request("tools/call", json!({"name": KEEP})).await;
    assert_eq!(no["error"]["code"], -32602);
    let no = s
        .request("vaultwarden-mcp/login", json!({"item_id": w.vault.ids[0]}))
        .await;
    assert_eq!(no["error"]["code"], -32601);
    // errors of the server come through
    let e = s
        .tool("web_login", json!({"item_id": w.vault.ids[1]}))
        .await;
    assert_eq!(e.unwrap_err(), "not_allowed");
    let log = s.finish().await;
    assert!(log.contains("\"result\":\"signed_in\""), "{log}");
    let log = d.stop().await;
    assert!(
        log.contains("\"result\":\"kept\"") && !log.contains("\"result\":\"ended\""),
        "{log}"
    );
    assert_eq!(w.count("POST /web/session/destroy"), 0);
}

/// An agent whose client speaks to the server itself gets no session, whatever it calls.
#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_client_gets_no_session() {
    let w = world("").await;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let d = Remote::start(&w.vault, &rules, true).await;
    let ask = |d: &Remote, method: &str, params: Value| {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let headers = [
            ("authorization", format!("Bearer {TOKEN}")),
            ("content-type", "application/json".into()),
        ];
        let r = Req {
            method: "POST".into(),
            path: "/mcp".into(),
            query: String::new(),
            headers: headers.map(|(k, v)| (k.to_owned(), v)).into(),
            body: body.to_string().into_bytes(),
        };
        String::from_utf8(pass_on(&d.at, &r).body).unwrap()
    };
    let id = json!({"item_id": w.vault.ids[0]});
    let r = ask(
        &d,
        "tools/call",
        json!({"name": "web_login", "arguments": id}),
    );
    assert!(r.contains("no_browser"), "{r}");
    for name in ["vaultwarden-mcp/login", "login"] {
        let r = ask(&d, "tools/call", json!({"name": name, "arguments": id}));
        assert!(r.contains("unknown tool"), "{r}");
    }
    assert!(!ask(&d, "tools/list", json!({})).contains("vaultwarden-mcp/"));
    assert!(w.lines().is_empty());
    // the limit that the documents name: with the token, and with a program that asks as `connect` does, one gets it
    let r = ask(&d, "vaultwarden-mcp/login", id.clone());
    assert!(r.contains(SID));
    d.stop().await;
    assert_eq!(w.count("POST /web/session/destroy"), 1, "nobody kept it");

    // and without `connect` not even so
    let d = Remote::start(&w.vault, &rules, false).await;
    let r = ask(&d, "vaultwarden-mcp/login", id);
    assert!(r.contains("-32601"), "{r}");
    let mut s = orca_connect(&d, &w, "ok").await;
    assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "connect_off");
    s.finish().await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_connect_cannot_place_is_ended() {
    let w = world("").await;
    let d = Remote::start(&w.vault, &rule(&w.vault.ids[0], "web_login", ""), true).await;
    let mut s = orca_connect(&d, &w, "readable").await;
    assert_eq!(
        w.login(&mut s, 0).await.unwrap_err(),
        "session_not_transferred"
    );
    // both ways, with a desktop and without, and then the word to the server
    let told = w.orca();
    assert_eq!(
        told.matches("cookie delete --page t-1").count(),
        2,
        "{told}"
    );
    assert!(!told.contains("goto"));
    assert_eq!((d.asked(KEEP), d.asked(DROP)), (0, 1));
    assert_eq!(w.count("POST /web/session/destroy"), 1);
    assert_eq!(w.runtime_files(), 0);
    s.finish().await;
    assert!(d.stop().await.contains("\"result\":\"ended\""));
}

/// The server makes a session for a site that was not named beside the browser: Orca hears nothing of it, and the session ends at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_of_a_site_that_was_not_named_is_ended() {
    let w = world("").await;
    let d = Remote::start(&w.vault, &rule(&w.vault.ids[0], "web_login", ""), true).await;
    // the same host at another port, and with another scheme
    let port = w._webs[1].url.rsplit(':').next().unwrap();
    for (n, site) in [
        format!("http://localhost:{port}"),
        w.url.replace("http:", "https:"),
    ]
    .iter()
    .enumerate()
    {
        let mut s = orca_connect_for(site, &d, &w, "ok").await;
        assert_eq!(w.login(&mut s, 0).await.unwrap_err(), "site_not_listed");
        assert_eq!((d.asked(KEEP), d.asked(DROP)), (0, n + 1));
        assert_eq!(w.count("POST /web/session/destroy"), n + 1);
        s.finish().await;
    }
    let told = w.orca();
    assert!(
        told.lines().all(|l| l.starts_with("tab profile list")),
        "{told}"
    );
    d.stop().await;
}

/// The three messages of a hand-over, each lost in each direction.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_is_lost_never_leaves_a_session_behind() {
    let one = async |lost: Vec<(&'static str, &'static str)>, want: Result<(), &str>| {
        let w = world("").await;
        let d = Remote::start(&w.vault, &rule(&w.vault.ids[0], "web_login", ""), true).await;
        lost.iter().for_each(|(m, f)| d.lose(m, f));
        let mut s = orca_connect(&d, &w, "ok").await;
        let r = w.login(&mut s, 0).await.map(|_| ());
        assert_eq!(r, want.map_err(str::to_owned), "{lost:?}");
        s.finish().await;
        let made = w.count("POST /web/login");
        let early = w.count("POST /web/session/destroy");
        d.stop().await; // what nobody has kept ends now, and else when its time is over
        let ended = w.count("POST /web/session/destroy");
        assert_eq!(ended, if want.is_ok() { 0 } else { made }, "{lost:?}");
        let removed = w.orca().contains("cookie delete");
        let put = w.orca().contains("FILE");
        assert!(want.is_ok() || put == removed, "{lost:?}");
        (made, early)
    };
    let (login, gone) = ("vaultwarden-mcp/login", Err("server_unavailable"));
    let (a, b, c, d, e, f) = tokio::join!(
        one(vec![(login, "request")], gone),
        one(vec![(login, "answer")], gone),
        // asked again, and the server does not mind
        one(vec![(KEEP, "request")], Ok(())),
        one(vec![(KEEP, "answer"), (KEEP, "answer")], Ok(())),
        // kept by the server, but never confirmed: the server hears that it is not wanted
        one(vec![(KEEP, "answer"); 3], gone),
        one(
            vec![
                (KEEP, "request"),
                (KEEP, "request"),
                (KEEP, "request"),
                (DROP, "request")
            ],
            gone
        ),
    );
    assert_eq!(
        [a, b, c, d, e, f],
        [(0, 0), (1, 0), (1, 0), (1, 0), (1, 1), (1, 1)]
    );
}

/// Waits until `connect` has the session and Orca hangs with it.
async fn stuck_connect(w: &World, d: &Remote) -> Server {
    let mut s = orca_connect(d, w, "hang").await;
    let call = json!({"name": "web_login", "arguments": {"item_id": w.vault.ids[0]}});
    s.send("tools/call", call).await;
    for _ in 0..200 {
        if w.orca().contains("FILE") {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no cookie file");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connect_that_ends_midway_leaves_no_session() {
    let w = world("").await;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let d = Remote::start(&w.vault, &rules, true).await;
    // asked to end, or left by its client: it cleans up itself
    let mut s = stuck_connect(&w, &d).await;
    s.signal("TERM").await;
    w.assert_taken_back();
    assert_eq!(d.asked(DROP), 1);
    d.stop().await;

    let w = world("").await;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let d = Remote::start(&w.vault, &rules, true).await;
    let s = stuck_connect(&w, &d).await;
    s.finish().await;
    w.assert_taken_back();

    // killed: the server does it, here because it ends itself
    let w = world("").await;
    let rules = rule(&w.vault.ids[0], "web_login", "");
    let d = Remote::start(&w.vault, &rules, true).await;
    let mut s = stuck_connect(&w, &d).await;
    s.kill_hard().await;
    assert_eq!(w.count("POST /web/session/destroy"), 0);
    d.stop().await;
    w.wait_for("POST /web/session/destroy").await;
}

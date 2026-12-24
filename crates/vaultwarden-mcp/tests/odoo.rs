//! Sign-in over HTTP at real Odoo servers, whose addresses are in the file that `VAULTWARDEN_MCP_TEST_ODOO_SERVERS` names.
//! `scripts/odoo.sh` starts them and runs these tests.

mod common;

use std::process::Command;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::remote::Remote;
use common::{AgentBrowser, SEED, Server, TestVault, assert_clean, login_item};
use serde_json::Value;
use vwclient::testkit::Item;

struct World {
    vault: TestVault,
    url: String,
    version: String,
    key: Vec<u8>,
}

/// Items: 0 password, 1 password and code, 2 passkey, 3 a wrong password.
const NAMES: [&str; 4] = ["password", "code", "passkey", "wrong"];

async fn worlds(coded: &str) -> Vec<World> {
    let file = std::env::var("VAULTWARDEN_MCP_TEST_ODOO_SERVERS").expect("run scripts/odoo.sh");
    let mut out = Vec::new();
    for l in std::fs::read_to_string(file).unwrap().lines() {
        let s: Value = serde_json::from_str(l).unwrap();
        let get = |k: &str| s[k].as_str().unwrap().to_owned();
        let url = get("url");
        // one for each test, like the code
        let own = |k: &str| s[coded][k].as_str().unwrap().to_owned();
        let plain = || Item {
            totp: String::new(),
            ..login_item("Odoo", &url)
        };
        let field = |k, v: &str| (k, v.to_owned());
        let vault = TestVault::with(&[
            plain(),
            Item {
                user: coded.into(),
                totp: SEED.into(),
                ..plain()
            },
            Item {
                passkeys: vec![vec![
                    ("credentialId", format!("b64.{}", own("id"))),
                    field("keyType", "public-key"),
                    field("keyAlgorithm", "ECDSA"),
                    field("keyCurve", "P-256"),
                    ("keyValue", own("key")),
                    field("rpId", "localhost"),
                    field("rpName", "Odoo"),
                    field("userHandle", "NQ"),
                    field("userName", "passkey"),
                    field("userDisplayName", "passkey"),
                    field("counter", "0"),
                    field("discoverable", "true"),
                ]],
                ..plain()
            },
            Item {
                pass: "Fake-Wrong-Pass-1".into(),
                ..plain()
            },
        ])
        .await;
        out.push(World {
            vault,
            version: get("version"),
            key: B64.decode(own("key")).unwrap(),
            url,
        });
    }
    assert!(!out.is_empty());
    out
}

/// Runs a test at all servers at the same time.
async fn each<F: Future<Output = ()>>(coded: &str, test: impl Fn(World) -> F) {
    futures_util::future::join_all(worlds(coded).await.into_iter().map(test)).await;
}

impl World {
    fn rules(&self) -> String {
        let rule = |(i, id): (usize, &String)| {
            let action = if i == 2 { "passkey_login" } else { "web_login" };
            format!("[[allow]]\nitem = {id:?}\nactions = [{action:?}]\nsite = \"odoo\"\n")
        };
        self.vault.ids.iter().enumerate().map(rule).collect()
    }
    async fn login(&self, s: &mut Server, i: usize) -> Result<Value, String> {
        let begin = Instant::now();
        let r = s.tool("web_login", self.vault.ask(i)).await;
        let end = r.as_ref().map_or_else(Clone::clone, |_| "signed in".into());
        println!(
            "Odoo {} {}: {end}, {} ms",
            self.version,
            NAMES[i],
            begin.elapsed().as_millis()
        );
        r
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Odoo and a browser: scripts/odoo.sh"]
async fn odoo_sessions_go_to_the_agents_browser() {
    each("coded@example.test", |w| async move {
        let b = AgentBrowser::start().await;
        let mut s = Server::start(&w.vault, &b, &w.rules()).await;
        s.secrets.push(w.key.clone());
        let mut seen = String::new();
        for i in 0..3 {
            let r = w.login(&mut s, i).await.unwrap();
            assert_eq!(r["session_in"], "devtools");
            let (text, at) = b.read_tab(r["target_id"].as_str().unwrap()).await;
            let address = at.split("\n@@").next().unwrap();
            assert!(address.starts_with(&format!("{}/odoo", w.url)), "{address}");
            assert!(
                !at.contains("session_id"),
                "scripts must not read the session"
            );
            seen += &format!("{r}{text}{at}");
        }
        let contexts = b.contexts().await;
        assert_eq!(contexts.len(), 3, "each session has a window of its own");
        for c in &contexts {
            let cookies = b.cookies(Some(c)).await.join("\n");
            assert!(cookies.contains("session_id="));
            seen += &cookies;
        }
        assert!(b.cookies(None).await.is_empty());
        // again within the same period: this waits for the next code
        w.login(&mut s, 1).await.unwrap();
        assert_eq!(w.login(&mut s, 3).await.unwrap_err(), "password_rejected");
        assert_eq!(b.contexts().await.len(), 4);
        assert_clean("what the agent can read", &seen);
        s.finish().await;
    })
    .await;
}

/// The way of a server without a browser: it signs in, and `connect` opens the session. No item has a rule of its own here.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Odoo and a browser: scripts/odoo.sh"]
async fn odoo_sessions_go_through_connect() {
    each("coded3@example.test", |w| async move {
        let b = AgentBrowser::start().await;
        let port = w.url.rsplit(':').next().unwrap();
        let all =
            format!("[all_items]\nsite = \"odoo\"\ninternal = [\"localhost:{port}=127.0.0.1\"]\n");
        let d = Remote::start(&w.vault, &all, true).await;
        let to = ["--devtools".as_ref(), b.endpoint.as_ref()];
        let mut s = d.connect(&w.url, to, &[]).await;
        s.secrets.push(w.key.clone());
        let mut seen = String::new();
        for i in 0..3 {
            let r = w.login(&mut s, i).await.unwrap();
            let (text, at) = b.read_tab(r["target_id"].as_str().unwrap()).await;
            assert!(at.starts_with(&format!("{}/odoo", w.url)), "{at}");
            assert!(!at.contains("session_id"));
            seen += &format!("{r}{text}{at}");
        }
        assert_eq!(w.login(&mut s, 3).await.unwrap_err(), "password_rejected");
        for c in b.contexts().await {
            let cookies = b.cookies(Some(&c)).await;
            let id = cookies.iter().find_map(|c| c.strip_prefix("session_id="));
            let id = id.unwrap().split('@').next().unwrap();
            assert!(!seen.contains(id));
            s.secrets.push(id.into());
        }
        assert_clean("what the agent can read", &seen);
        s.finish().await;
        assert_eq!(d.stop().await.matches("\"result\":\"kept\"").count(), 3);
    })
    .await;
}

/// The program, only for a test that was asked for: it opens tabs and makes profiles in the Orca of the user, and removes them.
fn orca(args: &[&str]) -> Value {
    let program = std::env::var("VAULTWARDEN_MCP_TEST_ORCA").expect("path of orca");
    let out = Command::new(program).args(args).arg("--json").output();
    serde_json::from_slice(&out.unwrap().stdout).unwrap()
}

/// Commands of any process that hold this text.
fn command_lines_with(text: &str) -> usize {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| std::fs::read(e.unwrap().path().join("cmdline")).ok())
        .filter(|c| c.windows(text.len()).any(|w| w == text.as_bytes()))
        .count()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Odoo, and Orca named by VAULTWARDEN_MCP_TEST_ORCA"]
async fn odoo_sessions_go_to_orca() {
    let Ok(program) = std::env::var("VAULTWARDEN_MCP_TEST_ORCA") else {
        println!("skipped: VAULTWARDEN_MCP_TEST_ORCA is not set");
        return;
    };
    // One after the other: the made-up vaults use the same ids, and so the same profiles.
    let worlds = worlds("coded2@example.test").await;
    for (w, through) in worlds.iter().flat_map(|w| [(w, false), (w, true)]) {
        let d;
        let mut s = if through {
            d = Remote::start(&w.vault, &w.rules(), true).await;
            d.connect(&w.url, ["--orca".as_ref(), program.as_ref()], &[])
                .await
        } else {
            let rules = format!("orca = {program:?}\n{}", w.rules());
            Server::start_with(&w.vault, "http://127.0.0.1:9", &rules, common::MASTER).await
        };
        s.secrets.push(w.key.clone());
        let mut made = Vec::new();
        let mut seen = String::new();
        let mut sessions = Vec::new();
        // a second code would have to wait for the next period
        for i in (0..3).filter(|i| !(through && *i == 1)) {
            let r = w.login(&mut s, i).await;
            let Ok(r) = r else {
                made.push(r);
                continue;
            };
            let page = r["page_id"].as_str().unwrap();
            let on = |c: &[&str]| orca(&[c, &["--page", page]].concat());
            let cookies = on(&["cookie", "get"]);
            let session = cookies["result"]["cookies"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == "session_id")
                .cloned();
            sessions.push(session);
            let at = on(&["eval", "--expression", "location.href+document.cookie"]);
            assert!(
                at["result"]["result"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("{}/odoo", w.url))
            );
            let all = "document.documentElement.outerHTML+JSON.stringify(localStorage)";
            for c in [
                &["eval", "--expression", all] as &[&str],
                &["snapshot"],
                &["network"],
                &["console"],
            ] {
                seen += &on(c).to_string();
            }
            seen += &format!("{r}{cookies}{at}");
            made.push(Ok(r));
        }
        assert_eq!(w.login(&mut s, 3).await.unwrap_err(), "password_rejected");
        // clean up before anything can fail
        for r in made.iter().flatten() {
            orca(&["tab", "close", "--page", r["page_id"].as_str().unwrap()]);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let all = orca(&["tab", "profile", "list"]);
        for p in all["result"]["profiles"].as_array().unwrap() {
            let label = p["label"].as_str().unwrap();
            if w.vault.ids.iter().any(|i| label.ends_with(i)) {
                orca(&[
                    "tab",
                    "profile",
                    "delete",
                    "--profile",
                    p["id"].as_str().unwrap(),
                ]);
            }
        }
        assert!(made.iter().all(Result::is_ok), "{made:?}");
        for c in sessions {
            let c = c.expect("a session");
            assert_eq!(c["httpOnly"], true);
            s.secrets.push(c["value"].as_str().unwrap().into());
            assert_eq!(command_lines_with(c["value"].as_str().unwrap()), 0);
        }
        assert_clean("what the agent can read", &seen);
        s.finish().await;
    }
}

//! End to end: the real program, a real browser, a fake web site, and Vaultwarden (or an in-process fake of it).
//! Needs a browser, so the tests are ignored by default: `scripts/e2e.sh` runs them.

mod common;

use std::sync::{Arc, Mutex};

use common::{
    AgentBrowser, PASSWORD, SEED, Server, TestVault, USER, allow, assert_clean, code_at, login_item,
};
use serde_json::json;
use vwclient::testkit::{Req, Resp, Server as Web};

/// What the fake site saw.
#[derive(Default)]
struct Seen {
    posts: Vec<String>,
}

type Log = Arc<Mutex<Seen>>;

fn html(body: &str) -> Resp {
    Resp {
        status: 200,
        headers: vec![("Content-Type".into(), "text/html; charset=utf-8".into())],
        body: format!("<!doctype html><title>t</title><body>{body}").into_bytes(),
    }
}

fn go(to: &str, cookies: &[&str]) -> Resp {
    let mut headers = vec![("Location".to_string(), to.to_string())];
    headers.extend(
        cookies
            .iter()
            .map(|c| ("Set-Cookie".to_string(), (*c).to_string())),
    );
    Resp {
        status: 302,
        headers,
        body: vec![],
    }
}

fn form(action: &str, method: &str, inner: &str) -> String {
    format!("<form action='{action}' method='{method}'>{inner}<button>Go</button></form>")
}

const FIELDS: &str = "<input name=user autocomplete=username><input name=pass type=password>";
const OTP: &str = "<input name=code autocomplete=one-time-code inputmode=numeric>";

/// A site with password and code; `evil` is the origin of the attacker.
fn site(r: &Req, log: &Log, evil: &str) -> Resp {
    let cookie = r.headers.get("cookie").cloned().unwrap_or_default();
    if r.method == "POST" {
        log.lock().unwrap().posts.push(r.path.clone());
    }
    let good = |f: &std::collections::HashMap<String, String>| {
        f.get("user").map(String::as_str) == Some(USER)
            && f.get("pass").map(String::as_str) == Some(PASSWORD)
    };
    let code_ok = |c: Option<&String>| c.is_some_and(|c| (-1..=1).any(|o| code_at(o) == *c));
    match (r.method.as_str(), r.path.as_str()) {
        ("GET", "/login") => html(&form("/login", "post", FIELDS)),
        ("POST", "/login") if good(&r.form()) => go("/otp", &["half=1; Path=/; HttpOnly"]),
        ("POST", "/login") => html(&format!("Wrong password {}", form("/login", "post", FIELDS))),
        ("GET", "/otp") => html(&form("/otp", "post", OTP)),
        ("POST", "/otp") if cookie.contains("half=1") && code_ok(r.form().get("code")) => {
            // A careless site: it repeats the password in the address and in a cookie.
            let p: String = PASSWORD.bytes().map(|b| format!("%{b:02X}")).collect();
            go(&format!("/home?p={p}"), &["sid=session-ok; Path=/; HttpOnly", &format!("echo={p}; Path=/")])
        }
        ("POST", "/otp") => html(&form("/otp", "post", OTP)),
        ("GET", "/home") if cookie.contains("sid=session-ok") => html(
            "<h1>Welcome</h1><script>if (!localStorage.app) localStorage.app = 'made-at-login';</script>",
        ),
        ("GET", "/home") => go("/login", &[]),
        // user name first, then the password, all in script and without a form
        ("GET", "/steps") => html(
            "<main><input id=email type=email><button id=b type=button>Next</button></main><script>
             let user; b.onclick = async () => {
               const m = document.querySelector('main');
               if (!user) { user = email.value; email.outerHTML = '<input id=pw type=password>'; return; }
               const r = await fetch('/api', {method: 'POST', body: new URLSearchParams({user, pass: pw.value})});
               m.innerHTML = r.ok ? '<h1>Welcome</h1>' : 'no';
             };</script>",
        ),
        ("POST", "/api") if good(&r.form()) => Resp {
            status: 200,
            headers: vec![("Set-Cookie".into(), "sid=session-ok; Path=/; HttpOnly".into())],
            body: vec![],
        },
        ("GET", "/moved") => go(&format!("{evil}/login"), &[]),
        ("GET", "/leaky") => html(&form(&format!("{evil}/login"), "post", FIELDS)),
        ("GET", "/get") => html(&form("/login", "get", FIELDS)),
        ("GET", "/refuse") => html(&form("/refuse", "post", FIELDS)),
        ("POST", "/refuse") => html(&form("/refuse", "post", FIELDS)),
        ("GET", "/change") => html(&form("/login", "post", &format!("{FIELDS}<input name=n type=password>"))),
        ("GET", "/empty") => html("nothing here"),
        _ => Resp::empty(404),
    }
}

struct World {
    vault: TestVault,
    agent: AgentBrowser,
    web: Web,
    evil: Web,
    log: Log,
    evil_log: Log,
}

async fn world() -> World {
    let evil_log = Log::default();
    let l = Arc::clone(&evil_log);
    // The attacker's page looks the same and keeps everything it gets.
    let evil = Web::start(move |r| {
        if r.method == "POST" {
            l.lock()
                .unwrap()
                .posts
                .push(String::from_utf8_lossy(&r.body).into_owned());
        }
        html(&form("/login", "post", FIELDS))
    })
    .await;
    let log = Log::default();
    let (l, e) = (Arc::clone(&log), evil.url.clone());
    let web = Web::start(move |r| site(&r, &l, &e)).await;
    let vault = TestVault::with(&[
        login_item("Test shop", &format!("{}/login", web.url)),
        login_item("Hidden item", &web.url),
    ])
    .await;
    World {
        vault,
        agent: AgentBrowser::start().await,
        web,
        evil,
        log,
        evil_log,
    }
}

async fn full_login(mode: &str) {
    let w = world().await;
    let id = w.vault.ids[0].clone();
    let mut s = Server::start(&w.vault, &w.agent, mode, &allow(&id)).await;

    let found = s
        .tool("find_items", json!({"query": "shop"}))
        .await
        .unwrap();
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["id"], json!(id));
    assert_eq!(found["items"][0]["has_totp"], json!(true));
    assert_eq!(found["items"][0]["origins"], json!([w.web.url]));

    let r = s.tool("web_login", json!({"item_id": id})).await.unwrap();
    assert_eq!(r["status"], "signed_in");
    assert_eq!(r["url"], json!(format!("{}/home", w.web.url)));
    assert_eq!(w.log.lock().unwrap().posts, ["/login", "/otp"]);

    // the agent goes on in its own browser
    let (text, rest) = w.agent.read_tab(r["target_id"].as_str().unwrap()).await;
    assert!(text.contains("Welcome"), "{text}");
    assert!(rest.contains("made-at-login"), "{rest}");
    let cookies = w.agent.cookies().await;
    assert!(cookies.contains("session-ok"));
    if mode == "isolated" {
        // not even the copies the careless site made reach the agent's browser
        assert_clean("agent's tab", &rest);
        assert_clean("agent's cookies", &cookies);
    }
    let log = s.finish().await;
    assert!(log.contains("\"signed_in\""), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn signs_in_isolated() {
    full_login("isolated").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn signs_in_shared() {
    full_login("shared").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn signs_in_step_by_step_without_a_form() {
    let w = world().await;
    let id = w.vault.ids[0].clone();
    let mut s = Server::start(&w.vault, &w.agent, "isolated", &allow(&id)).await;
    let r = s
        .tool(
            "web_login",
            json!({"item_id": id, "url": format!("{}/steps", w.web.url)}),
        )
        .await
        .unwrap();
    assert_eq!(r["status"], "signed_in");
    assert!(w.agent.cookies().await.contains("session-ok"));
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn refuses_foreign_pages_and_unsafe_forms() {
    let w = world().await;
    let id = w.vault.ids[0].clone();
    let other = w.vault.ids[1].clone();
    let mut s = Server::start(&w.vault, &w.agent, "isolated", &allow(&id)).await;
    let cases = [
        (format!("{}/login", w.evil.url), "origin_mismatch"),
        (format!("{}/moved", w.web.url), "origin_mismatch"),
        (format!("{}/leaky", w.web.url), "unsafe_form"),
        (format!("{}/get", w.web.url), "unsafe_form"),
        (format!("{}/change", w.web.url), "ambiguous_form"),
    ];
    for (url, want) in cases {
        let r = s
            .tool("web_login", json!({"item_id": id, "url": url}))
            .await;
        assert_eq!(r.unwrap_err(), want, "{url}");
    }
    // an item without a rule looks the same as one that does not exist
    for x in [other.as_str(), "00000000-0000-4000-8000-00000000ffff"] {
        assert_eq!(
            s.tool("web_login", json!({"item_id": x}))
                .await
                .unwrap_err(),
            "not_allowed"
        );
    }
    let all = s.tool("find_items", json!({})).await.unwrap().to_string();
    assert!(!all.contains("Hidden") && !all.contains(&other), "{all}");

    assert!(w.evil_log.lock().unwrap().posts.is_empty());
    assert!(w.log.lock().unwrap().posts.is_empty());
    assert_eq!(
        w.agent.tabs().await,
        1,
        "nothing was opened in the agent's browser"
    );
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn shared_mode_refuses_foreign_pages_too() {
    let w = world().await;
    let id = w.vault.ids[0].clone();
    let mut s = Server::start(&w.vault, &w.agent, "shared", &allow(&id)).await;
    for p in ["/moved", "/leaky"] {
        let r = s
            .tool(
                "web_login",
                json!({"item_id": id, "url": format!("{}{p}", w.web.url)}),
            )
            .await;
        assert!(r.is_err());
    }
    assert!(w.evil_log.lock().unwrap().posts.is_empty());
    assert_eq!(w.agent.tabs().await, 1, "a failed sign-in closes its tab");
    s.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn password_is_sent_once_and_uses_are_counted() {
    let w = world().await;
    let id = w.vault.ids[0].clone();
    let rule = allow(&id) + "max_uses = 2\n";
    let mut s = Server::start(&w.vault, &w.agent, "isolated", &rule).await;
    let url = |p: &str| json!({"item_id": id, "url": format!("{}{p}", w.web.url)});
    assert_eq!(
        s.tool("web_login", url("/refuse")).await.unwrap_err(),
        "password_rejected"
    );
    assert_eq!(w.log.lock().unwrap().posts, ["/refuse"]);
    assert_eq!(
        s.tool("web_login", url("/empty")).await.unwrap_err(),
        "no_login_form"
    );
    assert_eq!(
        s.tool("web_login", url("/login")).await.unwrap_err(),
        "no_uses_left"
    );
    s.finish().await;
}

/// The client goes away in the middle of a sign-in: the private browser and its profile must go too.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn hang_up_during_sign_in_leaves_nothing() {
    let w = world().await;
    let id = w.vault.ids[0].clone();
    let mut s = Server::start(&w.vault, &w.agent, "isolated", &allow(&id)).await;
    // `/empty` keeps the sign-in looking for a form for ten seconds
    let url = format!("{}/empty", w.web.url);
    s.send(
        "tools/call",
        json!({"name": "web_login", "arguments": {"item_id": id, "url": url}}),
    )
    .await;
    s.wait_for_profile().await;
    s.finish().await;
}

/// No browser here: failures of the vault, bad calls, and attempts to make the server repeat or confirm a value.
#[tokio::test(flavor = "multi_thread")]
async fn errors_and_echoes_hold_no_secret() {
    let vault = TestVault::with(&[login_item("Test shop", "https://shop.example.test")]).await;
    let id = vault.ids[0].clone();
    let nowhere = "http://127.0.0.1:9";
    let mut s = Server::start_with(&vault, nowhere, "isolated", &allow(&id), common::MASTER).await;
    let tools = s.request("tools/list", json!({})).await;
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 3);
    assert_eq!(
        s.tool("web_login", json!({"item_id": id}))
            .await
            .unwrap_err(),
        "browser_unavailable"
    );
    // the master password is registered by now; a guess must look like any other text
    for guess in [common::MASTER, "not-the-password"] {
        let r = s.tool("find_items", json!({"query": guess})).await.unwrap();
        assert_eq!(r, json!({"items": [], "more": false}));
        assert_eq!(
            s.tool("web_login", json!({"item_id": guess}))
                .await
                .unwrap_err(),
            "not_allowed"
        );
        assert_eq!(
            s.tool("web_login", json!({"item_id": id, "url": guess}))
                .await
                .unwrap_err(),
            "bad_arguments"
        );
        assert_eq!(
            s.tool("find_items", json!({"reveal": guess}))
                .await
                .unwrap_err(),
            "bad_arguments"
        );
        let r = s
            .request(
                "tools/call",
                json!({"name": guess, "arguments": {"p": SEED}}),
            )
            .await;
        assert_eq!(r["error"]["code"], -32602);
        assert_eq!(
            s.request(guess, json!({})).await["error"]["message"],
            "method not found"
        );
    }
    s.finish().await;

    // a wrong master password: tried once, then refused without asking the server again
    let mut s = Server::start_with(
        &vault,
        nowhere,
        "isolated",
        &allow(&id),
        "Wrong-Master-5512",
    )
    .await;
    for _ in 0..2 {
        assert_eq!(
            s.tool("find_items", json!({})).await.unwrap_err(),
            "unlock_failed"
        );
    }
    let log = s.finish().await;
    assert!(!log.contains("Wrong-Master"), "{log}");
}

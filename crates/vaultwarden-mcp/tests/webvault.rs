//! An account the way the web vault of Vaultwarden makes it: both accounts, the organization, the items and the invitation come out of the
//! pages of a real server, whose address is in `VWCLIENT_TEST_URL`. The rest of the tests make their accounts themselves, and so would not
//! notice when clients begin to make other ones. `scripts/e2e.sh` runs this.

mod common;

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::{AgentBrowser, MASTER, PASSWORD, SEED, Server, TestVault, USER, assert_clean};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use vaultwarden_mcp::cdp::Cdp;
use vwclient::testkit::{rand, rand_email};
use vwclient::{Client, Config, Credentials, Error};

const SITE: &str = "https://shop.example.test";

/// The web vault wants https: a proxy with a certificate in front of the server.
async fn with_tls(server: &str) -> String {
    let to = server.strip_prefix("http://").unwrap().to_owned();
    let (_, tls) = common::remote::tls_site();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("https://localhost:{}", l.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let (tls, to) = (tls.clone(), to.clone());
            tokio::spawn(async move {
                let mut c = tls.accept(c).await.ok()?;
                let mut s = TcpStream::connect(to).await.ok()?;
                tokio::io::copy_bidirectional(&mut c, &mut s).await.ok()
            });
        }
    });
    at
}

/// A person at the web vault, in a browser context of their own.
struct Person<'a> {
    cdp: &'a Cdp,
    session: String,
    base: String,
}

/// Visible controls with this text, label or id; the last one is in the dialog that is on top.
const FIND: &str = "t => [...document.querySelectorAll('button, a, input, label, [role=menuitem], [role=option], [role=tab]')].filter(e =>
  (e.innerText?.trim() === t || e.getAttribute('aria-label') === t || e.id === t) && !e.disabled && e.getClientRects().length).pop()";

impl<'a> Person<'a> {
    async fn new(b: &'a AgentBrowser, base: &str) -> Self {
        let call = async |m, p| b.cdp.call(None, m, p).await.unwrap();
        let c = call("Target.createBrowserContext", json!({})).await;
        let t = json!({"url": "about:blank", "browserContextId": c["browserContextId"]});
        let t = call("Target.createTarget", t).await;
        let t = json!({"targetId": t["targetId"], "flatten": true});
        let s = call("Target.attachToTarget", t).await;
        let p = Person {
            cdp: &b.cdp,
            session: s["sessionId"].as_str().unwrap().to_owned(),
            base: base.to_owned(),
        };
        p.call(
            "Security.setIgnoreCertificateErrors",
            json!({"ignore": true}),
        )
        .await;
        p
    }

    async fn call(&self, method: &str, params: Value) -> Value {
        self.cdp
            .call(Some(&self.session), method, params)
            .await
            .unwrap()
    }

    async fn js(&self, expression: &str) -> Value {
        let p = json!({"expression": expression, "returnByValue": true, "awaitPromise": true});
        // a page that is about to change has no answer
        self.cdp
            .call(Some(&self.session), "Runtime.evaluate", p)
            .await
            .map_or(Value::Null, |r| r["result"]["value"].clone())
    }

    /// Waits until this gives something, and gives it.
    async fn until(&self, what: &str, expression: &str) -> Value {
        for _ in 0..300 {
            let v = self.js(expression).await;
            if !matches!(v, Value::Null | Value::Bool(false)) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let page = self
            .js("location.href + '\\n' + document.body.innerText")
            .await;
        panic!("{what}: {}", page.as_str().unwrap_or_default());
    }

    async fn go(&self, path: &str) {
        let url = format!("{}/#{path}", self.base);
        self.call("Page.navigate", json!({"url": url})).await;
    }

    async fn click(&self, text: &str) {
        let js = format!(
            "(() => {{ const e = ({FIND})({}); e?.click(); return !!e }})()",
            json!(text)
        );
        self.until(&format!("click {text}"), &js).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    async fn has(&self, text: &str) {
        let js = format!("document.body.innerText.includes({})", json!(text));
        self.until(&format!("text {text}"), &js).await;
    }

    async fn fill(&self, selector: &str, text: &str) {
        let js = format!(
            "(() => {{ const e = document.querySelector({}); e?.focus(); e?.select?.(); return !!e && document.activeElement === e }})()",
            json!(selector)
        );
        self.until(&format!("field {selector}"), &js).await;
        self.call("Input.insertText", json!({"text": text})).await;
    }

    /// Presses the mouse button there: some controls do not listen to clicks that scripts make.
    async fn press(&self, selector: &str) {
        let js = format!(
            "(() => {{ const e = document.querySelector({}); if (!e) return null; e.scrollIntoView({{block: 'center'}});
             const r = e.getBoundingClientRect(); return r.width ? [r.x + r.width / 2, r.y + r.height / 2] : null }})()",
            json!(selector)
        );
        self.until(&format!("control {selector}"), &js).await;
        tokio::time::sleep(Duration::from_millis(300)).await; // for a dialog that is still moving
        let at = self.until(&format!("control {selector}"), &js).await;
        for t in ["mousePressed", "mouseReleased"] {
            let p = json!({"type": t, "x": at[0], "y": at[1], "button": "left", "clickCount": 1});
            self.call("Input.dispatchMouseEvent", p).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    async fn register(&self, email: &str) {
        self.go("/signup").await;
        self.fill("#register-start_form_input_email", email).await;
        self.fill("#register-start_form_input_name", "Somebody")
            .await;
        self.click("Continue").await;
        self.fill("#input-password-form_new-password", MASTER).await;
        self.fill("#input-password-form_new-password-confirm", MASTER)
            .await;
        // it would ask a service on the internet about the password
        self.click("input-password-form_check-for-breaches").await;
        self.click("Create account").await;
        self.click("Add it later").await;
        self.click("Skip to web app").await;
        self.click("Skip").await; // the tour
    }

    /// Imports this text in the format of Bitwarden, on the page for it.
    async fn import(&self, page: &str, items: &Value) {
        self.go(page).await;
        self.press("bit-select[formcontrolname=source] ng-select")
            .await;
        self.click("Bitwarden (json)").await;
        self.fill("#import_textarea_fileContents", &items.to_string())
            .await;
        self.click("Import").await;
    }
}

/// One item of each kind that can be used, with `prefix` before its name.
fn items(prefix: &str, more: &Value, passkey: &str, ssh: &str) -> Vec<Value> {
    let item = |kind: i64, name: &str, own: Value| {
        let mut i = json!({"id": null, "type": kind, "name": format!("{prefix}{name}"), "notes": null, "folderId": null, "organizationId": null,
            "favorite": false, "reprompt": 0, "fields": [], "collectionIds": null, "passwordHistory": null});
        for o in [&own, more] {
            i.as_object_mut()
                .unwrap()
                .extend(o.as_object().unwrap().clone());
        }
        i
    };
    let login = |passkeys: Value| json!({"uris": [{"match": null, "uri": SITE}], "username": USER, "password": PASSWORD, "totp": SEED, "fido2Credentials": passkeys});
    let key = json!({"credentialId": "6d9ca67a-9c3f-4a0a-9e8b-3c0b1d6b1a11", "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
        "keyValue": passkey, "rpId": "shop.example.test", "userHandle": "NQ", "userName": USER, "counter": "0", "rpName": "Shop",
        "userDisplayName": "Somebody", "discoverable": "true", "creationDate": "2026-01-02T03:04:05.000Z"});
    vec![
        item(1, "login", json!({"login": login(json!([]))})),
        item(1, "passkey", json!({"login": login(json!([key]))})),
        item(
            5,
            "key",
            json!({"sshKey": {"privateKey": ssh, "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "SHA256:x"}}),
        ),
        item(
            2,
            "note",
            json!({"secureNote": {"type": 0}, "notes": "Fake secure note", "fields": [{"name": "pin", "value": "4711", "type": 1, "linkedId": null}]}),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser and a real server: scripts/e2e.sh"]
async fn an_account_of_the_web_vault_works() {
    let Ok(server) = std::env::var("VWCLIENT_TEST_URL") else {
        eprintln!("skipped: VWCLIENT_TEST_URL is not set");
        return;
    };
    let base = with_tls(&server).await;
    let b = AgentBrowser::start().await;
    let (owner, agent) = (Person::new(&b, &base).await, Person::new(&b, &base).await);
    let emails = (rand_email(), rand_email());
    tokio::join!(owner.register(&emails.0), agent.register(&emails.1));

    let passkey = SigningKey::try_from(&rand(32)[..]).unwrap();
    let passkey = B64.encode(passkey.to_pkcs8_der().unwrap().as_bytes());
    let ssh = common::keys::pem(&common::keys::make_key(ssh_key::Algorithm::Ed25519));
    let ssh = ssh.as_str();
    let c = |n: u8| format!("00000000-0000-4000-8000-0000000000a{n}");
    let org = "00000000-0000-4000-8000-000000000001";
    let collection =
        |n, name| json!({"id": c(n), "organizationId": org, "name": name, "externalId": null});
    let in_org = |n: u8| json!({"organizationId": org, "collectionIds": [c(n)]});
    let mut shared = items("", &in_org(1), &passkey, ssh);
    shared.extend(items("hidden ", &in_org(2), &passkey, ssh));
    let shared = json!({"encrypted": false, "collections": [collection(1, "Agents"), collection(2, "Private")], "items": shared});

    let own = async {
        let folder = c(3);
        let list = items("own ", &json!({"folderId": folder}), &passkey, ssh);
        let own =
            json!({"encrypted": false, "folders": [{"id": folder, "name": "Mine"}], "items": list});
        agent.import("/tools/import", &own).await;
        agent.has("A total of 4 items were imported.").await;
    };
    let organization = async {
        owner.go("/create-organization").await;
        owner.fill("input[formcontrolname=name]", "Company").await;
        owner
            .fill("input[formcontrolname=billingEmail]", &emails.0)
            .await;
        owner.click("Submit").await;
        let id = "location.hash.match(/organizations\\/([0-9a-f-]{36})\\/vault/)?.[1]";
        let id = owner.until("organization", id).await;
        let page = format!("/organizations/{}", id.as_str().unwrap());
        owner
            .import(&format!("{page}/settings/tools/import"), &shared)
            .await;
        owner.click("Yes").await;
        owner.has("A total of 8 items were imported.").await;
        owner.click("Ok").await;

        // to look only, in one collection
        owner.go(&format!("{page}/members")).await;
        owner.has(&emails.0).await; // the button does nothing before the list is there
        owner.click("Invite member").await;
        owner.fill("#emails", &emails.1).await;
        owner.click("More settings").await;
        owner.has("View items").await;
        owner.press("bit-multi-select input").await;
        owner
            .call("Input.insertText", json!({"text": "Agents"}))
            .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        for t in ["rawKeyDown", "keyUp"] {
            let p =
                json!({"type": t, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13});
            owner.call("Input.dispatchKeyEvent", p).await;
        }
        // the choice counts when the list is closed
        owner.press("#emails").await;
        owner
            .until(
                "the collection",
                "!document.body.innerText.includes('No collections added')",
            )
            .await;
        owner.click("Invite").await;
        owner.has("User(s) invited").await;

        let menu = format!(
            "(() => {{ const r = [...document.querySelectorAll('tr')].find(r => r.innerText.includes({}));
             const b = r?.innerText.includes('Needs confirmation') && r.querySelector('td:last-child button'); b && b.click(); return !!b }})()",
            json!(emails.1)
        );
        owner.until("the member", &menu).await;
        owner.click("Confirm").await;
        owner.has("fingerprint phrase").await;
        owner.click("Confirm").await;
        owner
            .until(
                "confirmed",
                "!document.body.innerText.includes('Needs confirmation')",
            )
            .await;
    };
    tokio::join!(own, organization);

    // everything can be read, and nothing else is there
    let mut cfg = Config::new(server.clone());
    cfg.device_name = "web vault test".into();
    let client = Client::new(cfg).unwrap();
    client
        .unlock(Credentials::new(emails.1.clone(), MASTER))
        .await
        .unwrap();
    client.sync().await.unwrap();
    assert!(
        client.export_session().unwrap().len() > 2600,
        "this is not an account of version 2"
    );
    let mut names: Vec<String> = Vec::new();
    for i in client.list_items().unwrap() {
        let own = i.name.starts_with("own ");
        assert_eq!(i.folder.as_deref(), own.then_some("Mine"), "{i:?}");
        assert_eq!(i.org_name.as_deref(), (!own).then_some("Company"), "{i:?}");
        names.push(i.name);
    }
    names.sort();
    let mut want = ["key", "login", "note", "passkey"]
        .map(str::to_owned)
        .to_vec();
    want.extend(want.clone().iter().map(|n| format!("own {n}")));
    want.sort();
    assert_eq!(names, want);
    for p in ["", "own "] {
        let get = |item: &str, field: &str| {
            let (v, _) = client.resolve_name(&format!("{p}{item}"), field).unwrap();
            v.expose_str().unwrap().to_owned()
        };
        assert_eq!(get("login", "username"), USER);
        assert_eq!(get("login", "password"), PASSWORD);
        assert_eq!(get("login", "uri"), SITE);
        assert_eq!(get("note", "notes"), "Fake secure note");
        assert_eq!(get("note", "pin"), "4711");
        let login = client.find_one(&format!("{p}login")).unwrap();
        assert_eq!(client.totp_seed(&login).unwrap().expose(), SEED.as_bytes());
        let r = client.passkeys(&login);
        assert!(matches!(r, Err(Error::NotFound)), "{r:?}");
        let k = client.find_one(&format!("{p}passkey")).unwrap();
        let k = client.passkeys(&k).unwrap();
        assert_eq!(k[0].key_value.expose_str(), Some(&*passkey));
        assert_eq!((k[0].counter, k[0].discoverable), (0, true));
        let k = client.find_one(&format!("{p}key")).unwrap();
        let k = client.ssh_private_key(&k).unwrap();
        assert_eq!(k.expose_str().unwrap().trim(), ssh.trim());
    }

    // and the program lists them, all of them and those of the site
    let vault = TestVault::existing(&server, &emails.1);
    let mut s = Server::start(&vault, &b, "[all_items]\nsite = \"odoo\"\n").await;
    let of_site = ["login", "own login", "own passkey", "passkey"].map(str::to_owned);
    for (ask, expected) in [
        (json!({}), want.as_slice()),
        (json!({"url": SITE}), of_site.as_slice()),
    ] {
        let r = s.tool("find_items", ask).await.unwrap();
        let items = r["items"].as_array().unwrap();
        let mut found: Vec<&str> = items.iter().map(|i| i["name"].as_str().unwrap()).collect();
        found.sort_unstable();
        assert_eq!(found, expected);
        assert_clean("the answer", &r.to_string());
    }
    let log = s.finish().await;
    assert!(!log.contains("\"event\":\"vault\""), "{log}");
}

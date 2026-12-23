//! Experiment: does a passkey stored the way Bitwarden clients store it sign in through the virtual authenticator of the
//! DevTools protocol? The relying party here checks the assertion itself. Result: docs/design.md, "Passkeys".

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::{AgentBrowser, MASTER, TestVault, login_item};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use vaultusher::cdp::Page;
use vaultusher::passkey::to_cdp;
use vwclient::testkit::{Resp, Server as Web, rand};
use vwclient::{Client, Config, Credentials};

const HANDLE: &[u8] = b"fake-user-handle-1";

struct Party {
    key: VerifyingKey,
    challenge: String,
    credential: Vec<u8>,
    /// An authenticator reports the user only for a discoverable credential.
    user: &'static [u8],
}

/// The checks of a relying party (WebAuthn level 2, section 7.2) that matter here.
fn check(p: &Party, origin: &str, a: &Value) -> Result<(), &'static str> {
    let get = |k: &str| {
        B64.decode(a[k].as_str().unwrap_or(""))
            .map_err(|_| "encoding")
    };
    let (client, auth, sig) = (get("client")?, get("auth")?, get("sig")?);
    let c: Value = serde_json::from_slice(&client).map_err(|_| "client data")?;
    if c["type"] != "webauthn.get"
        || c["challenge"] != json!(p.challenge)
        || c["origin"] != json!(origin)
    {
        return Err("client data");
    }
    if get("id")? != p.credential || get("user")? != p.user {
        return Err("identity");
    }
    if auth.len() < 37 || auth[..32] != Sha256::digest(b"localhost")[..] {
        return Err("relying party");
    }
    if auth[32] & 0x05 != 0x05 {
        return Err("presence or verification flag");
    }
    let mut signed = auth;
    signed.extend_from_slice(&Sha256::digest(&client));
    let sig = DerSignature::from_bytes(&sig).map_err(|_| "signature format")?;
    p.key.verify(&signed, &sig).map_err(|_| "signature")
}

const PAGE: &str = "<!doctype html><body>wait<script>
const b = (u) => btoa(String.fromCharCode(...new Uint8Array(u))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const d = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
async function signIn() {
  try {
    const c = await navigator.credentials.get({publicKey: {challenge: d('CHALLENGE'), rpId: 'localhost',
      allowCredentials: ALLOW, userVerification: 'required', timeout: 5000}});
    const r = await fetch('/assert', {method: 'POST', body: JSON.stringify({id: b(c.rawId), client: b(c.response.clientDataJSON),
      auth: b(c.response.authenticatorData), sig: b(c.response.signature), user: b(c.response.userHandle || new ArrayBuffer(0))})});
    return await r.text();
  } catch (e) { return 'browser: ' + e.name; }
}</script>";

/// Runs one sign-in; returns the verdict of the relying party.
async fn attempt(
    credential_id: &str,
    raw_id: Vec<u8>,
    discoverable: bool,
    right_key: bool,
) -> String {
    let key = loop {
        if let Ok(k) = SigningKey::from_slice(&rand(32)) {
            break k;
        }
    };
    let pkcs8 = key.to_pkcs8_der().expect("pkcs8");
    assert!(SigningKey::from_pkcs8_der(pkcs8.as_bytes()).is_ok());
    let registered = if right_key {
        *key.verifying_key()
    } else {
        *SigningKey::from_slice(&[7u8; 32]).unwrap().verifying_key()
    };
    let party = Party {
        key: registered,
        challenge: B64.encode(rand(32)),
        credential: raw_id.clone(),
        user: if discoverable { HANDLE } else { b"" },
    };
    let origin = Arc::new(Mutex::new(String::new()));
    let o = Arc::clone(&origin);
    let allow = if discoverable {
        "[]".to_owned()
    } else {
        format!("[{{type: 'public-key', id: d('{}')}}]", B64.encode(&raw_id))
    };
    let html = PAGE
        .replace("CHALLENGE", &party.challenge)
        .replace("ALLOW", &allow);
    let web = Web::start(move |r| {
        if r.path == "/assert" {
            let a = serde_json::from_slice(&r.body).unwrap_or_default();
            let v = check(&party, &o.lock().unwrap(), &a);
            return Resp::raw(
                200,
                &v.map_or_else(|e| format!("refused: {e}"), |()| "signed in".into()),
            );
        }
        Resp {
            status: 200,
            headers: vec![("Content-Type".into(), "text/html".into())],
            body: html.clone().into_bytes(),
        }
    })
    .await;
    let url = web.url.replace("127.0.0.1", "localhost");
    *origin.lock().unwrap() = url.clone();

    // The passkey goes into the vault encrypted, and comes back through the client.
    let mut item = login_item("Passkey site", &url);
    item.passkeys = vec![vec![
        ("credentialId", credential_id.to_owned()),
        ("keyType", "public-key".into()),
        ("keyAlgorithm", "ECDSA".into()),
        ("keyCurve", "P-256".into()),
        ("keyValue", B64.encode(pkcs8.as_bytes())),
        ("rpId", "localhost".into()),
        ("rpName", "Fake".into()),
        ("userHandle", B64.encode(HANDLE)),
        ("userName", "fake".into()),
        ("userDisplayName", "Fake".into()),
        ("counter", "0".into()),
        ("discoverable", discoverable.to_string()),
    ]];
    let vault = TestVault::with(&[item]).await;
    let client = Client::new(Config::new(vault.url.clone())).unwrap();
    client
        .unlock(Credentials::new(vault.email.clone(), MASTER))
        .await
        .unwrap();
    client.sync().await.unwrap();
    let r = client.find_by_id(&vault.ids[0]).unwrap();
    let keys = client.passkeys(&r).unwrap();
    assert!(!format!("{keys:?}").contains(&B64.encode(pkcs8.as_bytes())));

    let browser = AgentBrowser::start().await;
    let page = Page::open(&browser.cdp, None).await.unwrap();
    page.navigate(&url).await.unwrap();
    page.call("WebAuthn.enable", json!({})).await.unwrap();
    let a = page
        .call(
            "WebAuthn.addVirtualAuthenticator",
            json!({"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": true,
                "hasUserVerification": true, "isUserVerified": true, "automaticPresenceSimulation": true}}),
        )
        .await
        .unwrap()["authenticatorId"]
        .clone();
    page.call(
        "WebAuthn.addCredential",
        json!({"authenticatorId": a, "credential": to_cdp(&keys[0]).unwrap()}),
    )
    .await
    .unwrap();

    // Can someone else on the same DevTools port read the private key back?
    let s2 = browser
        .cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({"targetId": page.target, "flatten": true}),
        )
        .await
        .unwrap()["sessionId"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = browser
        .cdp
        .call(Some(&s2), "WebAuthn.enable", json!({}))
        .await
        .is_ok();
    let read = browser
        .cdp
        .call(
            Some(&s2),
            "WebAuthn.getCredentials",
            json!({"authenticatorId": a}),
        )
        .await;
    let own = page
        .call("WebAuthn.getCredentials", json!({"authenticatorId": a}))
        .await
        .unwrap();
    println!(
        "private key readable: same session {}, second session {} (enable {other})",
        own["credentials"][0]["privateKey"].is_string(),
        read.is_ok_and(|v| v["credentials"][0]["privateKey"].is_string()),
    );

    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = page
        .call(
            "Runtime.evaluate",
            json!({"expression": "signIn()", "awaitPromise": true, "returnByValue": true, "userGesture": true}),
        )
        .await
        .unwrap();
    let verdict = r["result"]["value"]
        .as_str()
        .unwrap_or("no answer")
        .to_owned();
    println!("discoverable {discoverable}, right key {right_key}: {verdict}");
    verdict
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a browser"]
async fn stored_passkey_signs_in() {
    let uuid = "0f1e2d3c-4b5a-4678-9abc-def012345678";
    let raw: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&uuid.replace('-', "")[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let long = rand(48);
    let b64 = format!("b64.{}", B64.encode(&long));
    let (a, b, c) = tokio::join!(
        attempt(uuid, raw.clone(), true, true),
        attempt(&b64, long, false, true),
        attempt(uuid, raw, true, false),
    );
    assert_eq!(a, "signed in");
    assert_eq!(b, "signed in");
    assert_eq!(
        c, "refused: signature",
        "control: another key must not pass"
    );
}

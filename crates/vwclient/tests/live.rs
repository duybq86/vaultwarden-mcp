// Changed for Vaultwarden MCP in 2026 (see NOTICE): device name.

//! Live test against the real Vaultwarden. Built only with `--features live`.
//!
//! ```text
//! VW_URL=https://<vaultwarden> VW_EMAIL=<login e-mail> \
//!   cargo test -p vwclient --features live --test live -- --nocapture
//! ```
//!
//! PowerShell: `$env:VW_URL='https://...'; $env:VW_EMAIL='...'; cargo test -p vwclient --features live --test live -- --nocapture`
//!
//! The master password and the two-factor code are typed on the console with echo off (`--nocapture` is needed
//! to see the prompts). The test reads only the item named exactly `test-item` (dummy data: custom field
//! `token`, a note, a URI) and prints lengths, never values. Nothing is written to the vault.

use std::time::{Duration, Instant};

use vwclient::{
    Client, Config, Credentials, Error, Secret, TwoFactorAnswer, TwoFactorPrompt, TwoFactorProvider,
};

fn read_hidden(prompt: &str) -> std::io::Result<Secret> {
    // rpassword switches the console echo off; the line comes back as a String that is moved into a Secret
    rpassword::prompt_password(prompt).map(Secret::from)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live() {
    let (Ok(url), Ok(email)) = (std::env::var("VW_URL"), std::env::var("VW_EMAIL")) else {
        eprintln!("skipped: set VW_URL and VW_EMAIL");
        return;
    };
    let password =
        read_hidden("Master password: ").expect("read the master password from a real terminal");

    let mut cfg = Config::new(url);
    cfg.timeout = Duration::from_secs(60);
    cfg.device_name = "vaultwarden-mcp live test".into();
    let client = Client::new(cfg).expect("client");

    let prompt = TwoFactorPrompt::new(|ch| async move {
        let provider = ch
            .providers
            .first()
            .copied()
            .unwrap_or(TwoFactorProvider::AUTHENTICATOR);
        if provider == TwoFactorProvider::EMAIL {
            ch.send_email()
                .await
                .map_err(|e| Box::new(e) as vwclient::PromptError)?;
        }
        let code = tokio::task::spawn_blocking(move || {
            read_hidden(&format!("Two-factor code (provider {}): ", provider.0))
        })
        .await
        .map_err(|e| Box::new(e) as vwclient::PromptError)?
        .map_err(|e| Box::new(e) as vwclient::PromptError)?;
        Ok(TwoFactorAnswer { provider, code })
    });

    let t0 = Instant::now();
    client
        .unlock(Credentials::new(email, password).with_two_factor(prompt))
        .await
        .expect("unlock");
    eprintln!("Unlock: {:?}", t0.elapsed());
    client.sync().await.expect("sync");
    eprintln!("Sync: {:?}", client.stats());

    // ErrNotFound / Ambiguous texts name nothing
    let item = client.find_one("test-item").expect("find_one");
    eprintln!(
        "item: type={:?} org={} uris={} hosts={:?}",
        item.kind,
        item.org_id.is_some(),
        item.uris.len(),
        item.hosts()
    );
    for field in ["token", "notes", "uri"] {
        let value = client
            .resolve(&item, field)
            .unwrap_or_else(|e| panic!("{field}: {e}"));
        eprintln!("{field}: {} bytes", value.len());
    }
    assert!(
        matches!(
            client.resolve(&item, "no-such-field-xyz"),
            Err(Error::NotFound)
        ),
        "absent field"
    );
    client.lock();
    assert!(
        matches!(client.resolve(&item, "token"), Err(Error::Locked)),
        "after lock"
    );
}

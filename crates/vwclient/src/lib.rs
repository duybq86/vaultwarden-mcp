// Changed for Vaultwarden MCP in 2026 (see NOTICE): exports of the new types.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Client for the Vaultwarden/Bitwarden protocol without the `bw` CLI: login (KDF, token, two-factor),
//! client-side decryption of vault items, sync, exact-name lookup and a TOTP generator.
//!
//! Secrets live in buffers that are wiped when released ([`Secret`], keys and tokens of the session); nothing
//! prints a value, and error texts never contain secret values, item names or response bodies.
//!
//! ```no_run
//! # async fn demo() -> vwclient::Result<()> {
//! use vwclient::{Client, Config, Credentials};
//!
//! let client = Client::new(Config::new("https://vault.example.com"))?;
//! client.unlock(Credentials::new("user@example.com", "master password")).await?;
//! client.sync().await?;
//! let (token, _item) = client.resolve_name("my item", "token")?;
//! assert!(!token.is_empty());
//! client.lock();
//! # Ok(()) }
//! ```

mod account;
mod blob;
mod cbor;
mod client;
mod cose;
mod encstring;
mod error;
mod http;
mod kdf;
mod secret;
mod session;
mod state;
mod totp;
mod vault;

#[cfg(any(test, feature = "testkit"))]
#[allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::must_use_candidate,
    dead_code
)]
#[doc(hidden)]
pub mod testkit;

#[cfg(test)]
mod tests;

pub use client::{
    Client, Config, Credentials, Probe, ServerKind, TwoFactorAnswer, TwoFactorChallenge,
    TwoFactorPrompt,
};
pub use error::{Error, PromptError, Result, ServerError, ServerErrorKind, TwoFactorProvider};
pub use kdf::{KdfParams, KdfType};
pub use secret::Secret;
pub use session::SyncStats;
pub use state::SESSION_VERSION;
pub use totp::{totp, totp_step};
pub use vault::{ItemInfo, ItemRef, ItemType, ItemUri, Passkey, UriMatch};

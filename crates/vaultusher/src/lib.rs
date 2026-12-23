//! Vaultusher: an MCP server that signs in with credentials from a Vaultwarden vault and never returns their values.
//! The design and its limits are in `docs/design.md`.

pub mod browser;
pub mod cdp;
pub mod config;
pub mod error;
pub mod guard;
pub mod login;
pub mod mcp;
pub mod origin;
pub mod passkey;
pub mod service;
pub mod vault;

//! Vaultwarden MCP: an MCP server that signs in with credentials from a Vaultwarden vault and never returns their values.
//! The design and its limits are in `docs/design.md`.

#[cfg(not(unix))]
compile_error!(
    "Vaultwarden MCP runs on Unix systems only so far: the private browser needs inherited pipes"
);

pub mod agent;
pub mod browser;
pub mod cdp;
pub mod config;
pub mod confine;
pub mod error;
pub mod gate;
pub mod guard;
pub mod http;
pub mod login;
pub mod mcp;
pub mod odoo;
pub mod orca;
pub mod origin;
pub mod owndir;
pub mod passkey;
pub mod service;
pub mod share;
pub mod site;
pub mod ssh;
pub mod tls;
pub mod vault;

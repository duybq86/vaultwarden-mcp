//! Vaultwarden MCP: an MCP server that signs in with credentials from a Vaultwarden vault and never returns their values.
//! The design and its limits are in `docs/design.md`.

// What `vaultwarden-mcp connect` needs. This part runs on Windows too.
mod address;
mod answers;
pub mod cdp;
mod client;
pub mod connect;
pub mod devtools;
pub mod error;
pub mod file;
pub mod guard;
pub mod mcp;
pub mod session;
mod stop;

// The server.
#[cfg(unix)]
mod accounts;
#[cfg(unix)]
pub mod agent;
#[cfg(unix)]
pub mod browser;
#[cfg(unix)]
pub mod cli;
#[cfg(unix)]
pub mod config;
#[cfg(unix)]
pub mod confine;
#[cfg(unix)]
pub mod gate;
#[cfg(unix)]
pub mod handover;
#[cfg(unix)]
pub mod http;
#[cfg(unix)]
pub mod login;
#[cfg(unix)]
pub mod odoo;
#[cfg(unix)]
pub mod orca;
#[cfg(unix)]
pub mod origin;
#[cfg(unix)]
pub mod owndir;
#[cfg(unix)]
pub mod passkey;
#[cfg(unix)]
pub mod service;
#[cfg(unix)]
pub mod share;
#[cfg(unix)]
pub mod site;
#[cfg(unix)]
pub mod ssh;
#[cfg(unix)]
pub mod tls;
#[cfg(unix)]
pub mod tools;
#[cfg(unix)]
pub mod vault;

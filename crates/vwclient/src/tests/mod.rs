// Changed for Vaultwarden MCP in 2026 (see NOTICE): one more group of tests.

//! Tests. `kit` holds the shared test kit (crypto of a Bitwarden client, a fake server, helpers for a real
//! Vaultwarden); the rest are scenario groups.

mod bench;
mod crypto;
mod flow;
use crate::testkit as kit;
mod lookup;
mod real;
mod tls;
mod v2;
mod vectors;

use std::sync::Arc;

use crate::session::Session;

/// The session built by the last `unlock_from_session` on this thread.
pub(crate) fn last_restored() -> Option<Arc<Session>> {
    crate::state::LAST_RESTORED.with(|c| c.borrow().clone())
}

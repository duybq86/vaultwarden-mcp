//! Output scrubbing taken from `vaultwarden-mcp-broker` (crate `engine`, files `scrub.rs` and `encode.rs`).
//! See the NOTICE file at the root of the repository.

pub mod encode;
mod scrub;

pub use scrub::{MIN_SCRUB_LEN, Scrubber, Stream};

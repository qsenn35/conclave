//! Conclave's state and rules: identities, the signed event log, membership, servers and their
//! sync, invites, signing in on other devices, and finding peers through trackers.
//!
//! It has no interface and plays no media. In a browser it runs in a worker (see `ui/src/core`),
//! takes the person's actions through `Core::act`, and hands the page what to show through
//! `Core::tick`. Natively it builds for `cargo test`.

pub mod app;
pub mod core;
pub mod devices;
pub mod net;
pub mod view;

#[cfg(target_family = "wasm")]
mod api;
#[cfg(test)]
mod bench;

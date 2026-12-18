//! The interface's real service client (`qingzhou_app_lib::service`: session, supervisor, quit)
//! against the real service (`qz_service::start`) with fake core, probes and system parts,
//! over named pipes with random names.
//!
//! Some scenarios put a relay between the two (see `relay`): it forwards frames unchanged and
//! only steps in where a scenario needs something the real service never does by itself
//! (a different protocol version, silence, an oversized frame, an unknown event type).

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../qz-service/tests/common/mod.rs"]
mod common;
mod relay;
mod support;

mod access;
mod connection;
mod link;
mod protocol;
mod state;

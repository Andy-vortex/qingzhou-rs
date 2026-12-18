//! Test support: loopback fake servers, throwaway certificates, a resolver and a connector that only change where
//! names and documentation addresses point. Nothing here contacts anything but 127.0.0.1.

pub mod fakes;
pub mod pki;
pub mod server;

mod controller_tests;
mod dns_tests;
mod probe_tests;
mod rules_tests;
mod server_tests;
mod subscription_tests;

use std::time::{Duration, Instant};

/// Serializes the tests that use the operating system's resolver (they share the process-wide lookup counter).
pub static SYSTEM_DNS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Polls `cond` every 10 ms until it holds or `within` elapses.
pub async fn eventually(within: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if cond() {
            return true;
        }
        if start.elapsed() > within {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Tokio tasks alive on the current runtime (the test body itself is not a task).
pub fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// The product identifier the tests send.
pub const TEST_PRODUCT: &str = "Qingzhou/0.0.0-test";

pub fn agent() -> crate::http::ProductId {
    crate::http::ProductId::new(TEST_PRODUCT).unwrap()
}

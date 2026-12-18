//! Outbound network access of the Qingzhou background service.
//!
//! Five independent parts:
//!
//! - [`HttpProbeTransport`]: qz-engine's [`ProbeTransport`](qz_engine::verify::ProbeTransport) for the exit check
//!   (HTTPS GET of small text resources and system DNS lookups).
//! - [`SubscriptionFetcher`]: downloads a subscription URL as untrusted bytes, with protection against being used
//!   as a stepping stone into the local network.
//! - [`ControllerClient`]: the four requests the session's `Command::Controller` needs, sent to sing-box's Clash
//!   API on the loopback interface.
//! - [`ServerResolver`]: resolves a line server's domain to the IPv4 addresses the tunnel excludes from its routes.
//! - [`RuleSetFetcher`]: downloads the two binary rule sets from a fixed list of hosts and checks their format.
//!
//! # Common rules
//!
//! - No proxy is ever used: connections are opened with plain sockets and HTTP is spoken with hyper's
//!   connection-level client, which neither reads proxy settings nor environment variables. There is no connection
//!   pool, no cookie store and no automatic redirect handling.
//! - Every outbound target is judged by qz-node's address policy after resolution, and the connection is made to
//!   exactly the addresses that were judged ("pinned"); the name is never resolved a second time for the same
//!   request.
//! - TLS is rustls (TLS 1.2 and 1.3, aws-lc-rs provider) with certificates verified against the Windows certificate
//!   store through `rustls-platform-verifier`. There is no switch that skips verification.
//! - Cancellation is by dropping a future. Nothing here spawns tokio tasks; the only work that can outlive a dropped
//!   future is an operating-system resolver call, which runs on a short-lived thread and is capped (see
//!   [`os_lookups_in_flight`]).
//! - Errors carry fixed categories and at most a host name, never a full URL, a secret or a response body.
//! - Probes and downloads send the caller's product identifier as `User-Agent` (the service passes
//!   `Qingzhou/<version>`); there is no default. The controller requests send none.
//!
//! # Build requirements
//!
//! The TLS provider is aws-lc-rs, whose `aws-lc-sys` dependency compiles the AWS-LC C library from source:
//!
//! - Windows x86-64 with the MSVC toolchain: the MSVC C compiler (`cl.exe`, from Visual Studio or the Visual Studio
//!   Build Tools with the "Desktop development with C++" workload and a Windows SDK; the same installation Rust's
//!   MSVC target already needs for `link.exe`). NASM is not required: rustls enables aws-lc-rs' `prebuilt-nasm`
//!   feature, which uses the assembly objects shipped in the crate (set `AWS_LC_SYS_PREBUILT_NASM=0` and install
//!   NASM to assemble them from source instead). CMake is only used as a fallback when the default `cc`-based build
//!   cannot find a compiler, or when `AWS_LC_SYS_CMAKE_BUILDER=1` is set.
//! - Prebuilt assembly objects exist only for x86-64; other Windows targets (32-bit x86, ARM64) need their own
//!   assembler set-up as described in the aws-lc-sys documentation. Only x86-64 MSVC has been built.
//! - No `bindgen` or libclang is needed: the crate ships pregenerated bindings for these targets.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        missing_docs
    )
)]

mod connect;
mod controller;
mod dns;
mod fetch;
mod http;
mod limits;
mod probe;
mod rules;
mod server;
mod subscription;
mod tls;
mod url;

#[cfg(test)]
mod testing;

pub use controller::{ControllerClient, ControllerError, ControllerSecret};
pub use dns::{BACKGROUND_LOOKUP_SLOTS, MAX_OS_LOOKUPS, PROBE_LOOKUP_SLOTS, os_lookups_in_flight};
pub use limits::{
    CONTROLLER_TIMEOUTS, MAX_CONTROLLER_BODY, MAX_CONTROLLER_LIST_BODY, MAX_PROBE_BODY,
    MAX_REDIRECTS, MAX_SERVER_ADDRESSES, MAX_SUBSCRIPTION_BODY, PROBE_RESOLVE_TIMEOUT,
    PROBE_TIMEOUTS, SERVER_RESOLVE_TIMEOUT, SUBSCRIPTION_TIMEOUTS, Timeouts,
};
pub use probe::{HttpProbeTransport, SetupError};
pub use rules::{
    MAX_RULE_SET_BYTES, MAX_RULE_SET_VERSION, MIN_RULE_SET_BYTES, RULE_SET_HOSTS, RULE_SET_SOURCES,
    RULE_SET_TIMEOUTS, RuleSet, RuleSetError, RuleSetErrorKind, RuleSetFetcher, RuleSetFile,
    check_rule_set, plausible_replacement,
};
pub use server::{
    AcceptedAddress, BatchEntry, ServerAddresses, ServerLookup, ServerResolveError, ServerResolver,
};
pub use subscription::{
    Subscription, SubscriptionError, SubscriptionErrorKind, SubscriptionFetcher, SubscriptionMeta,
    SubscriptionUsage,
};

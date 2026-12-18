//! Integration tests that join the two halves of Qingzhou: the interface's service client
//! (`qingzhou_app_lib::service`) talks to the background service's request handling
//! (`qz_service`) over real named pipes with random names, in one test process.
//!
//! The service side runs with the fake network core, probes and system actions of the
//! service's own test harness (`crates/qz-service/tests/common`), so nothing touches the
//! machine's network. The tests are in `tests/`; this library is empty.

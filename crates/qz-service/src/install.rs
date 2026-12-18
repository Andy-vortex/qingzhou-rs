//! The installation directory check (see the crate documentation, "Installation directory").
//!
//! The service runs as SYSTEM. If ordinary users could change the directory it was installed in,
//! the core or the bundled rule sets, starting the core would hand them SYSTEM rights. So the
//! directory is checked when the service starts and again right before every core start; while
//! it fails, the core is never run (not even for `check` or `version`), connecting fails with
//! `core_failed`, and the interface gets a danger alert.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use qz_diag::{EventLevel, EventLog};

use crate::deps::{InstallCheck, InstallVerdict};

/// Event kind of the findings.
pub(crate) const EVENT_KIND: &str = "install";

/// Detail of the failed connection and message of the alert.
pub(crate) const UNSAFE: &str =
    "安装位置不安全，后台服务不会建立连接。请卸载轻舟，再安装到默认目录。";
/// Alert title.
pub(crate) const UNSAFE_TITLE: &str = "安装位置不安全";
/// Alert code.
pub(crate) const ALERT_CODE: &str = "INSTALL_DIR_UNSAFE";
/// Event: not checked in console mode.
pub(crate) const SKIPPED_CONSOLE: &str = "未核对安装目录（控制台方式）";

/// Event for one finding.
pub(crate) fn finding(path: &str, reason: &str) -> String {
    format!("安装目录检查未通过：{path}：{reason}")
}

/// Runs the check and remembers whether it failed.
pub(crate) struct InstallGuard {
    check: Arc<dyn InstallCheck>,
    events: Arc<EventLog>,
    rejected: AtomicBool,
}

impl std::fmt::Debug for InstallGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallGuard")
            .field("rejected", &self.rejected.load(Ordering::SeqCst))
            .finish()
    }
}

impl InstallGuard {
    pub fn new(check: Arc<dyn InstallCheck>, events: Arc<EventLog>) -> Self {
        Self {
            check,
            events,
            rejected: AtomicBool::new(false),
        }
    }

    /// Checks now; records every finding in the activity when it fails. `true` when the core
    /// may run.
    pub fn verify(&self) -> bool {
        self.verify_inner(true)
    }

    /// Checks now without recording findings.
    pub fn verify_quiet(&self) -> bool {
        self.verify_inner(false)
    }

    fn verify_inner(&self, record: bool) -> bool {
        match self.check.verify() {
            InstallVerdict::Passed | InstallVerdict::Skipped(_) => {
                self.rejected.store(false, Ordering::SeqCst);
                true
            }
            InstallVerdict::Rejected(findings) => {
                if record {
                    for (path, reason) in &findings {
                        let _ = self.events.write(
                            EVENT_KIND,
                            &finding(path, reason),
                            None,
                            EventLevel::Danger,
                        );
                    }
                }
                self.rejected.store(true, Ordering::SeqCst);
                false
            }
        }
    }

    /// Whether the last check failed.
    pub fn rejected(&self) -> bool {
        self.rejected.load(Ordering::SeqCst)
    }

    /// The first check at start-up: records a skipped check too.
    pub fn startup(&self) -> bool {
        if let InstallVerdict::Skipped(why) = self.check.verify() {
            let _ = self.events.write(EVENT_KIND, &why, None, EventLevel::Warn);
        }
        self.verify()
    }
}

/// Explains failures for the session; the installation message is kept as it is.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Explainer;

impl qz_engine::session::FailureExplainer for Explainer {
    fn explain(&self, raw: &str) -> String {
        if raw.contains(UNSAFE) {
            UNSAFE.to_owned()
        } else {
            qz_engine::text::explain_failure(raw)
        }
    }
}

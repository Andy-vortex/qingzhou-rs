//! Rule sets (`geoip-cn.srs`, `geosite-cn.srs`) used by the core configuration.
//!
//! # Where they live
//!
//! The configuration always refers to `<data>\rules`. When the service starts, every file there
//! that is missing or does not pass qz-net's shape check (`check_rule_set`) is replaced by the copy
//! that came with the installation (`rules\` next to the service program), so a first start, or a
//! damaged file, falls back to the bundled rules.
//!
//! # Updating
//!
//! Only while connected and with the exit confirmed by the latest check (also when the user asks:
//! the service does not send requests on the user's behalf while the exit may be wrong); the
//! download host is on the configuration's force-exit list and so goes
//! through the selected line; without the tunnel it is often unreachable from the mainland. Each
//! file is handled on its own:
//!
//! 1. downloaded (qz-net's `RuleSetFetcher`, which checks size, magic, version and zlib header);
//! 2. skipped when it equals the current file, refused when its size is implausible
//!    (`plausible_replacement`: half to three times the current size);
//! 3. written to a staging directory next to a copy of the other current file;
//! 4. checked with the real `sing-box check` on a configuration (current lines) that refers to the
//!    staging directory, run through the process supervisor's one-shot run;
//! 5. moved over the current file (a rename in the same volume, which replaces it in one step).
//!
//! A failure at any step keeps the current file. The time of the last successful update is kept in
//! `<data>\rules\updated-at` and reported as `rules_updated_at`.
//!
//! # When the running core uses new files
//!
//! The configuration declares the rule sets as `type: local` files. sing-box's own documentation
//! of rule sets (section "Local Fields", field `path`) states: "The rule-set file is automatically
//! reloaded when it changes." So a running core picks up a replaced file without a restart. What
//! has not been tried is that its file watcher notices a replacement done by renaming over the
//! file (as here) rather than by writing into it; new rules are in any case in use from the next
//! connection (or automatic restart) on.
//!
//! # Automatic updates
//!
//! While connected with the exit confirmed by the latest check, when the last success is older
//! than 24 hours; after a failed attempt, not
//! again for 6 hours.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use qz_config::constants::{GEOIP_CN_SET, GEOSITE_CN_SET};
use qz_diag::EventLevel;
use qz_engine::session::Stage;
use qz_proto::{ErrorCode, ErrorInfo};
use zeroize::Zeroizing;

use crate::activity::kinds;
use crate::hub::Hub;
use crate::util::{lock, one_line, random_secret};

/// Directory name inside the data directory.
pub const RULES_DIR: &str = "rules";
/// Staging directory name inside the data directory.
const STAGING_DIR: &str = "rules-staging";
/// File holding the time of the last successful update (Unix milliseconds).
const UPDATED_AT_FILE: &str = "updated-at";
/// The rule sets the configuration uses.
pub const RULE_SETS: [&str; 2] = [GEOIP_CN_SET, GEOSITE_CN_SET];

/// User-facing: updating needs a connection.
pub const NEED_CONNECTION: &str = "连接后才能更新国内网站名单。";

fn file_name(tag: &str) -> String {
    format!("{tag}.srs")
}

fn valid(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|b| qz_net::check_rule_set(&b).is_ok())
}

/// Makes sure every rule-set file in `active` is present and well-formed, copying the bundled
/// one where it is not. Returns the files that were restored.
pub fn prepare(active: &Path, bundled: &Path) -> Vec<String> {
    let _ = std::fs::create_dir_all(active);
    let mut restored = Vec::new();
    for tag in RULE_SETS {
        let name = file_name(tag);
        let target = active.join(&name);
        if valid(&target) {
            continue;
        }
        let source = bundled.join(&name);
        if valid(&source) && std::fs::copy(&source, &target).is_ok() {
            restored.push(name);
        }
    }
    if !restored.is_empty() {
        let _ = std::fs::remove_file(active.join(UPDATED_AT_FILE));
    }
    restored
}

/// The time of the last successful update.
pub(crate) fn read_updated_at(active: &Path) -> Option<i64> {
    std::fs::read_to_string(active.join(UPDATED_AT_FILE))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// State of automatic updates.
#[derive(Debug, Default)]
pub(crate) struct RulesState {
    pub updated_at: AtomicI64,
    pub last_failure: AtomicI64,
    pub running: tokio::sync::Mutex<()>,
}

impl RulesState {
    pub fn new(active: &Path) -> Self {
        let s = Self::default();
        s.updated_at
            .store(read_updated_at(active).unwrap_or(0), Ordering::SeqCst);
        s
    }
}

pub(crate) fn scratch_endpoint() -> Result<qz_config::ControllerEndpoint, String> {
    Ok(qz_config::ControllerEndpoint {
        port: 9,
        secret: random_secret().ok_or_else(|| "无法取得系统随机数".to_owned())?,
    })
}

impl Hub {
    fn rules_active(&self) -> PathBuf {
        self.cfg.rules_dir()
    }

    /// When the rule sets were last updated (protocol time), `None` while the bundled ones are in use.
    pub(crate) fn rules_updated_at(&self) -> Option<qz_proto::Timestamp> {
        let ms = self.rules.updated_at.load(Ordering::SeqCst);
        (ms > 0).then(|| qz_proto::Timestamp(ms.clamp(0, qz_proto::limits::MAX_TIMESTAMP_MS)))
    }

    /// Updates the rule sets now. Only while connected.
    pub(crate) async fn update_rules(self: &Arc<Self>) -> Result<(), ErrorInfo> {
        let (_, desired, stage) = self.lines_in_use();
        let (line, mode) = {
            let s = lock(&self.session);
            (desired, s.loaded_mode().unwrap_or(s.mode()))
        };
        let Some(line) = line.filter(|_| stage == Stage::Running) else {
            return Err(ErrorInfo::with_message(
                ErrorCode::NotConnected,
                NEED_CONNECTION,
            ));
        };
        // Also when the user asks: with the exit not confirmed the download could leave through
        // the wrong place, and the service does not send requests on the user's behalf then.
        if !self.exit_confirmed() {
            return Err(ErrorInfo::with_message(
                ErrorCode::NotConnected,
                crate::text::RULES_NEED_CHECKED_EXIT,
            ));
        }
        // One update at a time: a second request while one (automatic or manual) runs is answered
        // `busy` at once instead of waiting behind it, so one manual update takes at most one
        // download round.
        let Ok(_running) = self.rules.running.try_lock() else {
            return Err(ErrorInfo::with_message(
                ErrorCode::Busy,
                crate::text::RULES_BUSY,
            ));
        };
        let downloads = self.deps.rules.fetch_all().await;
        let mut replaced = Vec::new();
        let mut problems = Vec::new();
        for download in downloads {
            match download {
                Err(e) => problems.push(e),
                Ok(d) => match self.replace_rule_set(&line, mode, &d.tag, d.bytes).await {
                    Ok(true) => replaced.push(file_name(&d.tag)),
                    Ok(false) => {}
                    Err(e) => problems.push(format!("{}：{e}", file_name(&d.tag))),
                },
            }
        }
        let now = self.now_ms();
        if problems.is_empty() {
            self.rules.updated_at.store(now, Ordering::SeqCst);
            let _ = std::fs::write(self.rules_active().join(UPDATED_AT_FILE), now.to_string());
            let message = if replaced.is_empty() {
                "国内网站名单已是最新".to_owned()
            } else {
                format!("国内网站名单已更新：{}", replaced.join("、"))
            };
            self.event(kinds::RULES, &message, EventLevel::Ok);
            Ok(())
        } else {
            self.rules.last_failure.store(now, Ordering::SeqCst);
            let detail = one_line(
                &self.sanitizer.clean(&problems.join("；")),
                qz_proto::limits::MAX_DETAIL_CHARS,
                "-",
            );
            self.event(
                kinds::RULES,
                &format!("国内网站名单更新失败：{detail}"),
                EventLevel::Warn,
            );
            Err(ErrorInfo::with_message(
                ErrorCode::FetchFailed,
                "国内网站名单更新失败，已保留现有名单。",
            )
            .detail(detail))
        }
    }

    /// Checks and installs one downloaded file. `Ok(false)` when it equals the current one.
    async fn replace_rule_set(
        &self,
        line: &str,
        mode: qz_engine::session::SwitchMode,
        tag: &str,
        bytes: Vec<u8>,
    ) -> Result<bool, String> {
        if !RULE_SETS.contains(&tag) {
            return Err("未知的名单文件".to_owned());
        }
        qz_net::check_rule_set(&bytes).map_err(|k| k.message())?;
        let active = self.rules_active();
        let name = file_name(tag);
        let current = std::fs::read(active.join(&name)).unwrap_or_default();
        if current == bytes {
            return Ok(false);
        }
        if !qz_net::plausible_replacement(bytes.len(), current.len()) {
            return Err("新文件的大小与现有文件相差太大，已放弃".to_owned());
        }
        let staging = self.cfg.data_dir.join(STAGING_DIR);
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(&staging).map_err(|_| "无法写入临时文件".to_owned())?;
        for other in RULE_SETS {
            let other_name = file_name(other);
            if other_name != name {
                std::fs::copy(active.join(&other_name), staging.join(&other_name))
                    .map_err(|_| "无法写入临时文件".to_owned())?;
            }
        }
        std::fs::write(staging.join(&name), &bytes).map_err(|_| "无法写入临时文件".to_owned())?;
        let builder = crate::core::Builder {
            store: self.store.clone(),
            resolved: self.resolved.clone(),
            unresolved: self.unresolved.clone(),
            rules_dir: String::new(),
            endpoint: Arc::new(std::sync::Mutex::new(None)),
            sanitizer: self.sanitizer.clone(),
            events: None,
            programs: None,
            loaded: None,
        };
        let checked = async {
            if !self.install.verify_quiet() {
                return Err(crate::install::UNSAFE.to_owned());
            }
            let config = builder
                .build_with(
                    line,
                    mode,
                    &staging.to_string_lossy(),
                    scratch_endpoint()?,
                    &[],
                )?
                .bytes;
            let out = self.deps.runner.check(Zeroizing::new(config)).await?;
            if out.exit_code == 0 {
                Ok(())
            } else {
                Err(format!(
                    "新的国内网站名单没有通过检查：{}",
                    one_line(&self.sanitizer.clean(&out.output.join(" ")), 200, "-")
                ))
            }
        }
        .await;
        let result = checked.and_then(|()| {
            std::fs::rename(staging.join(&name), active.join(&name))
                .map_err(|_| "替换国内网站名单失败".to_owned())
        });
        let _ = std::fs::remove_dir_all(&staging);
        if result.is_ok() {
            // The activity view's abroad mark follows the new list at once.
            self.reload_mainland();
        }
        result.map(|()| true)
    }

    /// Starts an automatic update when one is due.
    pub(crate) fn rules_due(self: &Arc<Self>) {
        if !self.exit_confirmed() {
            return;
        }
        let now = self.now_ms();
        let age = i64::try_from(self.cfg.rules_max_age.as_millis()).unwrap_or(i64::MAX);
        let retry = i64::try_from(self.cfg.rules_retry.as_millis()).unwrap_or(i64::MAX);
        let last_ok = self.rules.updated_at.load(Ordering::SeqCst);
        let last_fail = self.rules.last_failure.load(Ordering::SeqCst);
        if now.saturating_sub(last_ok) < age || now.saturating_sub(last_fail) < retry {
            return;
        }
        if self.rules.running.try_lock().is_err() {
            return;
        }
        let hub = self.clone();
        self.rt.spawn(async move {
            let _ = hub.update_rules().await;
        });
    }
}

//! The read-only self-test (`run_self_test`).
//!
//! Modelled on the earlier version's `--self-test`, mapped onto this architecture. "Read-only"
//! means exactly this: no system setting is changed (no adapter, no route, no DNS setting, no
//! DNS cache flush, no service), no user data is changed (lines, routing, settings, the data
//! directory: only a probe file there, removed at once), and an existing connection is not
//! affected. The core is asked for `version` and `check`; it runs only in the trial run and the
//! exit check, and only while nothing is connected, with a loopback-only configuration (no
//! virtual adapter, nothing routed), under the connection lock so no connection starts meanwhile.
//! The file check starts nothing at all. One self-test runs at a time; each check has its own
//! time limit and the whole test one more ([`TOTAL_LIMIT`], the sum of the steps' limits, four
//! minutes). The last result goes into diagnostics packages,
//! cleaned like everything else there.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qz_proto::{
    ErrorCode, ErrorInfo, Response, SelfTestCheck, SelfTestItem, SelfTestOutcome, SelfTestReport,
};
use zeroize::Zeroizing;

use qz_proto::selftest::MAX_CONFIG_CHECK_LINES;

use crate::deps::{InstallVerdict, Lookup, VpnCheck};
use crate::hub::Hub;
use crate::requests::err_msg;
use crate::text;
use crate::util::{lock, one_line};

/// Time limit of one check.
const STEP_LIMIT: Duration = Duration::from_secs(30);
/// Time limit of the whole self-test: the sum of the step limits ([`STEP_LIMITS`]).
pub(crate) const TOTAL_LIMIT: Duration = Duration::from_secs(240);
/// Time limit of the configuration check (every line in both modes).
const CONFIG_LIMIT: Duration = Duration::from_secs(60);
/// Time limit of the file check.
const TAMPER_LIMIT: Duration = Duration::from_secs(10);
/// Time limit of the exit check.
const CRASH_LIMIT: Duration = Duration::from_secs(20);
/// How long the exit check waits for the core to end.
const CRASH_WAIT: Duration = Duration::from_secs(10);
/// Each step with a time limit (the quick checks take no time worth counting): version, other
/// VPN and connectivity 30 s each, the configuration 60 s, the trial run 60 s, the file check
/// 10 s, the exit check 20 s.
#[cfg(test)]
pub(crate) const STEP_LIMITS: [Duration; 7] = [
    STEP_LIMIT,
    CONFIG_LIMIT,
    STEP_LIMIT,
    TRIAL_LIMIT,
    STEP_LIMIT,
    TAMPER_LIMIT,
    CRASH_LIMIT,
];
/// Time limit of the trial run (two rounds).
const TRIAL_LIMIT: Duration = Duration::from_secs(60);
/// A configuration every core must refuse: proves `check` really checks.
const BROKEN_CONFIG: &[u8] = br#"{"inbounds":[{"type":"tun","bogus_field":1}]}"#;
/// A configuration the core cannot load, for the exit check: a loopback inbound with a field the
/// core does not know, so it ends while reading it, before it listens on anything.
const CRASH_CONFIG: &[u8] =
    br#"{"log":{"level":"error"},"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":0,"bogus_field":1}]}"#;

fn item(check: SelfTestCheck, outcome: SelfTestOutcome, summary: &str) -> SelfTestItem {
    SelfTestItem {
        check,
        name: check.name().to_owned(),
        outcome,
        summary: one_line(summary, qz_proto::limits::MAX_TEXT_CHARS, "-"),
        details: Vec::new(),
    }
}

fn with_details(mut item: SelfTestItem, details: impl IntoIterator<Item = String>) -> SelfTestItem {
    item.details = details
        .into_iter()
        .take(qz_proto::selftest::MAX_SELF_TEST_DETAILS)
        .map(|d| one_line(&d, qz_proto::limits::MAX_DETAIL_CHARS, "-"))
        .collect();
    item
}

use SelfTestOutcome::{Failed, Passed, Skipped};

impl Hub {
    /// `run_self_test`.
    pub(crate) async fn run_self_test(self: &Arc<Self>) -> Result<Response, ErrorInfo> {
        let Ok(_running) = self.self_test_gate.try_lock() else {
            return Err(err_msg(ErrorCode::Busy, text::SELF_TEST_BUSY));
        };
        let started_at = self.now();
        let mut items = Vec::new();
        let all = async {
            items.push(self.check_install());
            items.push(self.check_core_file());
            let safe = self.install.verify_quiet();
            items.push(
                step_for(
                    TAMPER_LIMIT,
                    SelfTestCheck::CoreTamper,
                    self.check_core_tamper(safe),
                )
                .await,
            );
            items.push(step(SelfTestCheck::CoreVersion, self.check_core_version(safe)).await);
            // Has its own limit inside, item by item; this one only catches a hang.
            match tokio::time::timeout(CONFIG_LIMIT + STEP_LIMIT, self.check_config(safe)).await {
                Ok(config) => items.extend(config),
                Err(_) => items.push(item(
                    SelfTestCheck::Config,
                    Failed,
                    text::SELF_TEST_STEP_TIMED_OUT,
                )),
            }
            items.push(self.check_rule_sets());
            items.push(self.check_data_dir());
            items.push(self.check_foreign_core().await);
            items.push(step(SelfTestCheck::OtherVpn, self.check_other_vpn()).await);
            items.push(self.check_access());
            items.push(self.check_programs().await);
            items.push(
                step_for(
                    TRIAL_LIMIT,
                    SelfTestCheck::CoreTrialRun,
                    self.check_trial_run(safe),
                )
                .await,
            );
            items.push(
                step_for(
                    CRASH_LIMIT,
                    SelfTestCheck::CoreCrash,
                    self.check_core_crash(safe),
                )
                .await,
            );
            items.push(step(SelfTestCheck::Connectivity, self.check_connectivity()).await);
        };
        if tokio::time::timeout(TOTAL_LIMIT, all).await.is_err() {
            items.push(item(
                SelfTestCheck::Config,
                Failed,
                text::SELF_TEST_TIMED_OUT,
            ));
        }
        let mut seen = Vec::new();
        items.retain(|i| {
            let new = i.check == SelfTestCheck::Config || !seen.contains(&i.check);
            seen.push(i.check);
            new
        });
        let passed = items.iter().all(|i| i.outcome != Failed);
        let report = SelfTestReport {
            started_at,
            finished_at: self.now(),
            items,
            passed,
            os_version: crate::util::os_version(),
            run_as: Some(qz_proto::SelfTestRunAs::Service),
        };
        *lock(&self.last_self_test) = Some(report.clone());
        Ok(Response::SelfTest { report })
    }

    fn check_install(&self) -> SelfTestItem {
        match self.deps.install.verify() {
            InstallVerdict::Passed => item(
                SelfTestCheck::InstallDir,
                Passed,
                text::SELF_TEST_INSTALL_OK,
            ),
            InstallVerdict::Skipped(why) => {
                with_details(item(SelfTestCheck::InstallDir, Skipped, &why), [])
            }
            InstallVerdict::Rejected(findings) => with_details(
                item(SelfTestCheck::InstallDir, Failed, crate::install::UNSAFE),
                findings.into_iter().map(|(p, why)| format!("{p}：{why}")),
            ),
        }
    }

    fn check_core_file(&self) -> SelfTestItem {
        match self.deps.runner.integrity() {
            Ok(()) => item(
                SelfTestCheck::CoreFile,
                Passed,
                if self.deps.runner.pinned_to_release() {
                    text::SELF_TEST_CORE_FILE_RELEASED
                } else {
                    text::SELF_TEST_CORE_FILE_OK
                },
            ),
            Err(e) => with_details(
                item(
                    SelfTestCheck::CoreFile,
                    Failed,
                    text::SELF_TEST_CORE_FILE_BAD,
                ),
                [e],
            ),
        }
    }

    async fn check_core_version(&self, safe: bool) -> SelfTestItem {
        if !safe {
            return item(
                SelfTestCheck::CoreVersion,
                Skipped,
                text::SELF_TEST_UNSAFE_SKIP,
            );
        }
        match self.deps.runner.version().await {
            Ok(v) => {
                let first = v.lines().next().unwrap_or_default().to_owned();
                with_details(
                    item(
                        SelfTestCheck::CoreVersion,
                        Passed,
                        &text::self_test_version(&first),
                    ),
                    [],
                )
            }
            Err(e) => with_details(
                item(
                    SelfTestCheck::CoreVersion,
                    Failed,
                    text::SELF_TEST_VERSION_BAD,
                ),
                [self.sanitizer.clean(&e)],
            ),
        }
    }

    /// The configuration check: every ready line (at most [`MAX_CONFIG_CHECK_LINES`], the chosen
    /// one first) in both modes, each built as a connection would build it and handed to the
    /// core's `check`, within [`CONFIG_LIMIT`] in all; then a broken configuration the core must
    /// refuse, or its answers mean nothing.
    async fn check_config(&self, safe: bool) -> Vec<SelfTestItem> {
        let deadline = tokio::time::Instant::now() + CONFIG_LIMIT;
        let mut ready = crate::core::ready_lines(&self.store);
        if ready.is_empty() {
            return vec![item(
                SelfTestCheck::Config,
                Skipped,
                text::SELF_TEST_NO_LINE,
            )];
        }
        if let Some(chosen) = self.store.selected_line()
            && let Some(i) = ready.iter().position(|v| v.id == chosen)
        {
            let first = ready.remove(i);
            ready.insert(0, first);
        }
        let more = ready.len().saturating_sub(MAX_CONFIG_CHECK_LINES);
        ready.truncate(MAX_CONFIG_CHECK_LINES);
        // Server addresses: what is known, plus a fresh lookup of the rest, in a copy (the
        // service's own state is not changed).
        let mut known = lock(&self.resolved).clone();
        let missing: Vec<String> = ready
            .iter()
            .filter_map(|v| match &v.profile.spec.server().host {
                qz_node::Host::Domain(d) if !known.contains_key(d.as_str()) => {
                    Some(d.as_str().to_owned())
                }
                _ => None,
            })
            .collect();
        if !missing.is_empty() {
            for (name, outcome) in self
                .deps
                .resolver
                .resolve_batch(missing, self.cfg.resolve_timeout)
                .await
            {
                if let Lookup::Resolved(ips) = outcome
                    && let Some(ip) = ips.first()
                {
                    known.insert(name, *ip);
                } else if let Some(ip) = self.store.server_address(&name) {
                    known.insert(name, ip);
                }
            }
        }
        let builder = crate::core::Builder {
            store: self.store.clone(),
            resolved: Arc::new(Mutex::new(known)),
            unresolved: Arc::new(Mutex::new(HashMap::new())),
            rules_dir: String::new(),
            endpoint: Arc::new(Mutex::new(None)),
            sanitizer: self.sanitizer.clone(),
            events: None,
            programs: None,
            loaded: None,
        };
        let rules_dir = self.cfg.rules_dir().to_string_lossy().into_owned();
        let mut items = Vec::new();
        let mut checked_any = false;
        for view in &ready {
            for hot in [true, false] {
                let name = view.name();
                let mode = if hot {
                    qz_engine::session::SwitchMode::Hot
                } else {
                    qz_engine::session::SwitchMode::Single
                };
                if tokio::time::Instant::now() >= deadline {
                    items.push(item(
                        SelfTestCheck::Config,
                        Skipped,
                        &text::self_test_config_line_late(name, hot),
                    ));
                    continue;
                }
                let endpoint = match crate::rules::scratch_endpoint() {
                    Ok(e) => e,
                    Err(e) => {
                        items.push(with_details(
                            item(
                                SelfTestCheck::Config,
                                Failed,
                                &text::self_test_config_line_unbuilt(name, hot),
                            ),
                            [e],
                        ));
                        continue;
                    }
                };
                let built =
                    match builder.build_with(view.id.as_str(), mode, &rules_dir, endpoint, &[]) {
                        Ok(b) => b,
                        Err(e) => {
                            items.push(with_details(
                                item(
                                    SelfTestCheck::Config,
                                    Failed,
                                    &text::self_test_config_line_unbuilt(name, hot),
                                ),
                                [self.sanitizer.clean(&e)],
                            ));
                            continue;
                        }
                    };
                let loaded = built.loaded.len();
                if !safe {
                    items.push(with_details(
                        item(SelfTestCheck::Config, Skipped, text::SELF_TEST_UNSAFE_SKIP),
                        [text::self_test_config_built(loaded)],
                    ));
                    continue;
                }
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                let checked =
                    tokio::time::timeout(left, self.deps.runner.check(Zeroizing::new(built.bytes)))
                        .await;
                checked_any = true;
                items.push(match checked {
                    Err(_) => item(
                        SelfTestCheck::Config,
                        Skipped,
                        &text::self_test_config_line_late(name, hot),
                    ),
                    Ok(Err(e)) => with_details(
                        item(
                            SelfTestCheck::Config,
                            Failed,
                            &text::self_test_config_line_bad(name, hot),
                        ),
                        [self.sanitizer.clean(&e)],
                    ),
                    Ok(Ok(out)) if out.exit_code != 0 => with_details(
                        item(
                            SelfTestCheck::Config,
                            Failed,
                            &text::self_test_config_line_bad(name, hot),
                        ),
                        out.output.iter().map(|l| self.sanitizer.clean(l)),
                    ),
                    Ok(Ok(_)) => with_details(
                        item(
                            SelfTestCheck::Config,
                            Passed,
                            &text::self_test_config_line_ok(name, hot),
                        ),
                        [text::self_test_config_built(loaded)],
                    ),
                });
            }
        }
        if more > 0 {
            items.push(item(
                SelfTestCheck::Config,
                Skipped,
                &text::self_test_config_more(more, MAX_CONFIG_CHECK_LINES),
            ));
        }
        // The core must also refuse a broken configuration, or the checks above mean nothing.
        if checked_any {
            let refuses = matches!(
                tokio::time::timeout(
                    STEP_LIMIT,
                    self.deps.runner.check(Zeroizing::new(BROKEN_CONFIG.to_vec()))
                )
                .await,
                Ok(Ok(o)) if o.exit_code != 0
            );
            if !refuses {
                items.push(item(
                    SelfTestCheck::Config,
                    Failed,
                    text::SELF_TEST_CHECK_LAX,
                ));
            }
        }
        items
    }

    /// Whether a core file with unexpected content is refused: asks the runner to start one
    /// while expecting a deliberately wrong value. Nothing is started when it works.
    async fn check_core_tamper(&self, safe: bool) -> SelfTestItem {
        if !safe {
            return item(
                SelfTestCheck::CoreTamper,
                Skipped,
                text::SELF_TEST_UNSAFE_SKIP,
            );
        }
        if self.connected_or_busy() {
            return item(
                SelfTestCheck::CoreTamper,
                Skipped,
                text::SELF_TEST_TAMPER_CONNECTED,
            );
        }
        match self.deps.runner.refuses_unexpected_file().await {
            Ok(()) => item(SelfTestCheck::CoreTamper, Passed, text::SELF_TEST_TAMPER_OK),
            Err(e) => with_details(
                item(
                    SelfTestCheck::CoreTamper,
                    Failed,
                    text::SELF_TEST_TAMPER_BAD,
                ),
                [self.sanitizer.clean(&e)],
            ),
        }
    }

    /// Whether a core that ends at once is noticed: a trial with a configuration the core cannot
    /// load (loopback only, no adapter: it ends while reading it), whose end and exit code must
    /// be seen within [`CRASH_LIMIT`]. Not while connected.
    async fn check_core_crash(self: &Arc<Self>, safe: bool) -> SelfTestItem {
        if !safe {
            return item(
                SelfTestCheck::CoreCrash,
                Skipped,
                text::SELF_TEST_UNSAFE_SKIP,
            );
        }
        if self.connected_or_busy() {
            return item(
                SelfTestCheck::CoreCrash,
                Skipped,
                text::SELF_TEST_TRIAL_CONNECTED,
            );
        }
        let _gate = self.connect_gate.lock().await;
        if self.connected_or_busy() {
            return item(
                SelfTestCheck::CoreCrash,
                Skipped,
                text::SELF_TEST_TRIAL_CONNECTED,
            );
        }
        let _trial = TrialFlag::set(self);
        let started = self
            .deps
            .runner
            .start(Zeroizing::new(CRASH_CONFIG.to_vec()))
            .await;
        let core = match started {
            Ok(core) => core,
            // Ended before it was up: noticed at the start already.
            Err(e) => {
                return with_details(
                    item(
                        SelfTestCheck::CoreCrash,
                        Passed,
                        &text::self_test_crash_ok(None),
                    ),
                    [self.sanitizer.clean(&e)],
                );
            }
        };
        self.trial_pid
            .store(core.pid(), std::sync::atomic::Ordering::SeqCst);
        let ended = tokio::time::timeout(CRASH_WAIT, core.wait_exit()).await;
        self.trial_pid.store(0, std::sync::atomic::Ordering::SeqCst);
        match ended {
            Ok(exit) if exit.code != Some(0) => item(
                SelfTestCheck::CoreCrash,
                Passed,
                &text::self_test_crash_ok(exit.code),
            ),
            Ok(_) => item(SelfTestCheck::CoreCrash, Failed, text::SELF_TEST_CRASH_BAD),
            Err(_) => {
                core.kill_now();
                item(SelfTestCheck::CoreCrash, Failed, text::SELF_TEST_CRASH_BAD)
            }
        }
    }

    /// Connected, connecting, or a core of the service running.
    fn connected_or_busy(&self) -> bool {
        self.core.pid().is_some()
            || !matches!(
                self.stage(),
                qz_engine::session::Stage::Idle | qz_engine::session::Stage::Failed
            )
    }

    fn check_rule_sets(&self) -> SelfTestItem {
        let dir = self.cfg.rules_dir();
        let mut problems = Vec::new();
        for tag in crate::rules::RULE_SETS {
            let name = format!("{tag}.srs");
            match std::fs::read(dir.join(&name)) {
                Ok(bytes) => {
                    if qz_net::check_rule_set(&bytes).is_err() {
                        problems.push(text::self_test_rule_set_bad(&name));
                    }
                }
                Err(_) => problems.push(text::self_test_rule_set_missing(&name)),
            }
        }
        if problems.is_empty() {
            item(SelfTestCheck::RuleSets, Passed, text::SELF_TEST_RULES_OK)
        } else {
            with_details(
                item(SelfTestCheck::RuleSets, Failed, text::SELF_TEST_RULES_BAD),
                problems,
            )
        }
    }

    fn check_data_dir(&self) -> SelfTestItem {
        let mut problems = Vec::new();
        let probe = self.cfg.data_dir.join(format!(
            ".self-test-{}.tmp",
            crate::util::random_id().unwrap_or_default()
        ));
        if std::fs::write(&probe, b"probe").is_err() {
            problems.push(text::SELF_TEST_DATA_READ_ONLY.to_owned());
        }
        let _ = std::fs::remove_file(&probe);
        let state = self.cfg.data_dir.join(crate::app::STATE_DIR);
        if let Ok(entries) = std::fs::read_dir(&state) {
            for entry in entries.flatten() {
                let path = entry.path();
                // The data files (the lock file is held open by the store on purpose).
                let data_file = path.extension().is_some_and(|e| {
                    e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("bin")
                });
                if data_file && path.is_file() && std::fs::read(&path).is_err() {
                    problems.push(text::self_test_unreadable(
                        &entry.file_name().to_string_lossy(),
                    ));
                }
            }
        }
        for name in [crate::auth::ACCESS_FILE, crate::program_checks::FILE] {
            let path = self.cfg.data_dir.join(name);
            if let Ok(bytes) = std::fs::read(&path)
                && serde_json::from_slice::<serde_json::Value>(&bytes).is_err()
            {
                problems.push(text::self_test_unreadable(name));
            }
        }
        if problems.is_empty() {
            item(SelfTestCheck::DataDir, Passed, text::SELF_TEST_DATA_OK)
        } else {
            with_details(
                item(SelfTestCheck::DataDir, Failed, text::SELF_TEST_DATA_BAD),
                problems,
            )
        }
    }

    async fn check_foreign_core(&self) -> SelfTestItem {
        match self.foreign_core_running(self.core.pid()).await {
            Some(true) => item(SelfTestCheck::ForeignCore, Failed, text::SELF_TEST_FOREIGN),
            Some(false) => item(
                SelfTestCheck::ForeignCore,
                Passed,
                text::SELF_TEST_NO_FOREIGN,
            ),
            None => item(
                SelfTestCheck::ForeignCore,
                Skipped,
                text::SELF_TEST_FOREIGN_UNKNOWN,
            ),
        }
    }

    async fn check_other_vpn(&self) -> SelfTestItem {
        let detector = self.deps.other_vpn.clone();
        let found = tokio::task::spawn_blocking(move || detector.check()).await;
        match found {
            Ok(VpnCheck::Clear) => item(SelfTestCheck::OtherVpn, Passed, text::SELF_TEST_NO_VPN),
            Ok(VpnCheck::OtherVpn { adapter }) => with_details(
                item(SelfTestCheck::OtherVpn, Failed, text::SELF_TEST_VPN),
                [adapter],
            ),
            Ok(VpnCheck::Error(e)) => with_details(
                item(
                    SelfTestCheck::OtherVpn,
                    Skipped,
                    text::SELF_TEST_VPN_UNKNOWN,
                ),
                [e],
            ),
            Err(_) => item(
                SelfTestCheck::OtherVpn,
                Skipped,
                text::SELF_TEST_VPN_UNKNOWN,
            ),
        }
    }

    fn check_access(&self) -> SelfTestItem {
        let (managed, shared) = self.access.summary();
        let summary = match (managed, shared) {
            (false, _) => text::SELF_TEST_NO_MANAGER,
            (true, false) => text::SELF_TEST_MANAGED,
            (true, true) => text::SELF_TEST_MANAGED_SHARED,
        };
        item(SelfTestCheck::Access, Passed, summary)
    }
}

/// Runs one check within [`STEP_LIMIT`].
async fn step(
    check: SelfTestCheck,
    f: impl std::future::Future<Output = SelfTestItem>,
) -> SelfTestItem {
    step_for(STEP_LIMIT, check, f).await
}

/// Runs one check within `limit`.
async fn step_for(
    limit: Duration,
    check: SelfTestCheck,
    f: impl std::future::Future<Output = SelfTestItem>,
) -> SelfTestItem {
    match tokio::time::timeout(limit, f).await {
        Ok(i) => i,
        Err(_) => item(check, Failed, text::SELF_TEST_STEP_TIMED_OUT),
    }
}

/// Where the connectivity check goes (the earlier version's targets).
const PROBE_URLS: [&str; 3] = [
    "https://1.1.1.1/cdn-cgi/trace",
    "https://chatgpt.com/cdn-cgi/trace",
    "https://4.ipw.cn",
];
/// The name resolved through the system resolver.
const PROBE_NAME: &str = "www.baidu.com";
/// Limit of one probe.
const PROBE_LIMIT: Duration = Duration::from_secs(8);

/// Line ids of the trial configuration's two members.
const TRIAL_LINES: [&str; 2] = ["selftesta", "selftestb"];

impl Hub {
    async fn check_programs(&self) -> SelfTestItem {
        let names = self.deps.names.clone();
        let found = tokio::time::timeout(
            self.cfg.system_check_timeout,
            tokio::task::spawn_blocking(move || names.awesun()),
        )
        .await;
        let awesun = match found {
            Ok(Ok(Ok(Some(programs)))) => text::self_test_awesun(&programs.join("、")),
            Ok(Ok(Ok(None))) => text::SELF_TEST_NO_AWESUN.to_owned(),
            _ => text::SELF_TEST_AWESUN_UNKNOWN.to_owned(),
        };
        let direct = self.store.routing().routing.direct_programs;
        let direct = if direct.is_empty() {
            text::SELF_TEST_NO_DIRECT.to_owned()
        } else {
            text::self_test_direct(&direct.join("、"))
        };
        with_details(
            item(SelfTestCheck::Programs, Passed, text::SELF_TEST_PROGRAMS),
            [awesun, direct],
        )
    }

    async fn check_trial_run(self: &Arc<Self>, safe: bool) -> SelfTestItem {
        let connected = |hub: &Hub| {
            hub.core.pid().is_some()
                || !matches!(
                    hub.stage(),
                    qz_engine::session::Stage::Idle | qz_engine::session::Stage::Failed
                )
        };
        if connected(self) {
            return item(
                SelfTestCheck::CoreTrialRun,
                Skipped,
                text::SELF_TEST_TRIAL_CONNECTED,
            );
        }
        if !safe {
            return item(
                SelfTestCheck::CoreTrialRun,
                Skipped,
                text::SELF_TEST_UNSAFE_SKIP,
            );
        }
        // No connection may start while the trial core runs: the lock keeps them out, a restored
        // one waits for it. Once the trial run is certain (lock held, still not connected), the
        // ones the user asks for are refused at once instead of waiting (`trial_running`); while
        // the self-test still waits for a connection attempt to finish, they are not.
        let _gate = self.connect_gate.lock().await;
        if connected(self) {
            return item(
                SelfTestCheck::CoreTrialRun,
                Skipped,
                text::SELF_TEST_TRIAL_CONNECTED,
            );
        }
        let _trial = TrialFlag::set(self);
        let mut details = Vec::new();
        for round in 1..=2 {
            match self.trial_round().await {
                Ok(d) => details.push(text::self_test_trial_round(round, &d)),
                Err(e) => {
                    details.push(text::self_test_trial_round(
                        round,
                        &self.sanitizer.clean(&e),
                    ));
                    return with_details(
                        item(
                            SelfTestCheck::CoreTrialRun,
                            Failed,
                            text::SELF_TEST_TRIAL_BAD,
                        ),
                        details,
                    );
                }
            }
        }
        with_details(
            item(
                SelfTestCheck::CoreTrialRun,
                Passed,
                text::SELF_TEST_TRIAL_OK,
            ),
            details,
        )
    }

    /// One trial round: start the core with a loopback-only configuration (no virtual adapter,
    /// no routes), use its controller, stop it.
    async fn trial_round(&self) -> Result<String, String> {
        let proxy = crate::core::free_loopback_port()?;
        let api = crate::core::free_loopback_port()?;
        let secret = crate::util::random_secret().ok_or_else(|| "无法取得系统随机数".to_owned())?;
        let [a, b] = TRIAL_LINES;
        let tag_a = qz_config::line_tag(a).map_err(|e| e.to_string())?;
        let tag_b = qz_config::line_tag(b).map_err(|e| e.to_string())?;
        let selector = qz_config::constants::SELECTOR_TAG;
        let config = serde_json::json!({
            "log": { "level": "info" },
            "inbounds": [{ "type": "mixed", "tag": "trial-in", "listen": "127.0.0.1", "listen_port": proxy }],
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "direct", "tag": tag_a },
                { "type": "direct", "tag": tag_b },
                { "type": "selector", "tag": selector, "outbounds": [tag_a, tag_b], "default": tag_a }
            ],
            "route": { "final": selector },
            "experimental": { "clash_api": { "external_controller": format!("127.0.0.1:{api}"), "secret": secret } }
        });
        let bytes = serde_json::to_vec(&config).map_err(|e| e.to_string())?;
        let mut core = self.deps.runner.start(Zeroizing::new(bytes)).await?;
        self.trial_pid
            .store(core.pid(), std::sync::atomic::Ordering::SeqCst);
        // The output is not kept; draining it keeps the pipe from filling.
        if let Some(mut logs) = core.take_logs() {
            tokio::spawn(async move { while logs.recv().await.is_some() {} });
        }
        let used = self.trial_use(&*core, api, &secret, proxy).await;
        let stopped = core.stop().await;
        if stopped.is_err() {
            core.kill_now();
        }
        self.trial_pid.store(0, std::sync::atomic::Ordering::SeqCst);
        used?;
        match stopped {
            Ok(true) => Ok(text::SELF_TEST_TRIAL_STOPPED.to_owned()),
            Ok(false) => Ok(text::SELF_TEST_TRIAL_KILLED.to_owned()),
            Err(e) => Err(e),
        }
    }

    async fn trial_use(
        &self,
        core: &dyn crate::deps::RunningCore,
        api: u16,
        secret: &str,
        proxy: u16,
    ) -> Result<(), String> {
        use qz_engine::session::{ControllerReply as R, ControllerRequest as Q};
        let [a, b] = TRIAL_LINES;
        core.wait_ready(Duration::from_secs(10)).await?;
        let ctl = self.deps.controller.client(api, secret)?;
        let mut answered = false;
        for _ in 0..30 {
            if ctl.ping().await.is_ok() {
                answered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !answered {
            return Err(text::SELF_TEST_TRIAL_NO_CONTROLLER.to_owned());
        }
        let wrong = crate::util::random_secret().ok_or_else(|| "无法取得系统随机数".to_owned())?;
        if self
            .deps
            .controller
            .client(api, &wrong)?
            .ping()
            .await
            .is_ok()
        {
            return Err(text::SELF_TEST_TRIAL_WRONG_SECRET.to_owned());
        }
        let _traffic = self.deps.trial.connect_through(proxy).await?;
        let mut found = None;
        for _ in 0..30 {
            if let R::Connections(list) = ctl.perform(&Q::ListConnections).await? {
                found = list.into_iter().find(|c| c.chains.iter().any(|x| x == a));
            }
            if found.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let conn = found.ok_or_else(|| text::SELF_TEST_TRIAL_NO_CONNECTION.to_owned())?;
        ctl.perform(&Q::Select {
            line: qz_engine::LineId::new(b),
        })
        .await?;
        match ctl.perform(&Q::ReadSelected).await? {
            R::Selected(Some(now)) if now == b => {}
            _ => return Err(text::SELF_TEST_TRIAL_NOT_SWITCHED.to_owned()),
        }
        match ctl.perform(&Q::Close { id: conn.id }).await? {
            R::Closed(true) => Ok(()),
            _ => Err(text::SELF_TEST_TRIAL_NOT_CLOSED.to_owned()),
        }
    }

    async fn check_connectivity(&self) -> SelfTestItem {
        let transport = match self.deps.probes.transport() {
            Ok(t) => t,
            Err(e) => {
                return with_details(
                    item(
                        SelfTestCheck::Connectivity,
                        Skipped,
                        text::SELF_TEST_NET_UNKNOWN,
                    ),
                    [e],
                );
            }
        };
        let mut details = Vec::new();
        let mut reached = 0;
        for url in PROBE_URLS {
            match tokio::time::timeout(PROBE_LIMIT, transport.get(url, None)).await {
                Ok(Ok(body)) => {
                    reached += 1;
                    let ip = qz_engine::verify::trace_ip(&body)
                        .or_else(|| qz_engine::verify::first_ipv4(&body));
                    details.push(text::self_test_probe_ok(
                        url,
                        ip.as_deref().map(qz_engine::text::mask_ip).as_deref(),
                    ));
                }
                Ok(Err(e)) => details.push(text::self_test_probe_failed(url, &e.to_string())),
                Err(_) => details.push(text::self_test_probe_failed(url, "超时")),
            }
        }
        let dns = tokio::time::timeout(PROBE_LIMIT, transport.resolve(PROBE_NAME)).await;
        match dns {
            Ok(r) if !r.addresses.is_empty() => details.push(text::self_test_dns_ok(
                PROBE_NAME,
                &r.addresses
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
            Ok(r) => details.push(text::self_test_dns_failed(
                PROBE_NAME,
                r.error.as_deref().unwrap_or("-"),
                r.elapsed.as_millis(),
            )),
            Err(_) => details.push(text::self_test_dns_failed(
                PROBE_NAME,
                "超时",
                PROBE_LIMIT.as_millis(),
            )),
        }
        // For information, as in the earlier version: a failure may be the network itself.
        let (outcome, summary) = if reached == PROBE_URLS.len() {
            (Passed, text::SELF_TEST_NET_OK)
        } else {
            (Skipped, text::SELF_TEST_NET_PARTIAL)
        };
        with_details(item(SelfTestCheck::Connectivity, outcome, summary), details)
    }
}

/// Sets [`Hub::trial_running`] while it lives.
struct TrialFlag<'a>(&'a Hub);

impl<'a> TrialFlag<'a> {
    fn set(hub: &'a Hub) -> Self {
        hub.trial_running
            .store(true, std::sync::atomic::Ordering::SeqCst);
        hub.trial_started.notify_waiters();
        TrialFlag(hub)
    }
}

impl Drop for TrialFlag<'_> {
    fn drop(&mut self) {
        self.0
            .trial_running
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    /// The whole self-test's limit is the sum of its steps' limits: a change to one of them has
    /// to change the total too (and the interface's copy of it).
    #[test]
    fn the_total_limit_is_the_sum_of_the_steps() {
        let sum: Duration = STEP_LIMITS.iter().sum();
        assert_eq!(sum, TOTAL_LIMIT);
        assert_eq!(TOTAL_LIMIT, Duration::from_secs(4 * 60));
    }
}

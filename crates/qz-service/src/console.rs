//! `QingzhouService.exe self-test`: the checks that need neither the running background service
//! nor administrator rights, run from a console.
//!
//! It checks the installation directory, the core file (its digest) and version, a sample
//! configuration against the core's own `check` (and that the core refuses a broken one), the
//! bundled domestic-site lists, whether the data directory can be read (it usually needs
//! administrator rights; then the item is skipped), another sing-box, another VPN, and whether
//! the background service is registered and running (read-only query). The core is only asked
//! for `version` and `check`: nothing is started, no virtual adapter is created and no system
//! setting is changed.
//!
//! The report is printed and written to `%LOCALAPPDATA%\轻舟\自检报告.txt` (or the path given with
//! `--out <path>`). Exit code: 0 when nothing failed, 1 when a check failed, 2 for a usage error.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use qz_proto::{SelfTestCheck, SelfTestItem, SelfTestOutcome};
use zeroize::Zeroizing;

use crate::deps::{
    CoreRunner, ForeignCoreDetector, InstallCheck, InstallVerdict, OtherVpnDetector, VpnCheck,
};
use crate::text;

/// The subcommand.
pub const SELF_TEST_SWITCH: &str = "self-test";
/// Exit code: nothing failed.
pub const EXIT_PASSED: i32 = 0;
/// Exit code: a check failed.
pub const EXIT_FAILED: i32 = 1;
/// Exit code: the command line was not understood.
pub const EXIT_USAGE: i32 = 2;

/// Time limit of one check.
const CHECK_LIMIT: Duration = Duration::from_secs(30);
/// A configuration every core must refuse.
const BROKEN_CONFIG: &[u8] = br#"{"inbounds":[{"type":"tun","bogus_field":1}]}"#;
/// The line of the sample configuration (fake credentials, documentation address).
const SAMPLE_LINK: &str =
    "trojan://fake-password-self-test-0001@203.0.113.10:443?sni=example.com#selftest";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleCommand {
    /// Not the self-test: run as a service (or with `--console`).
    Service,
    /// Run the self-test, writing the report to `out` (default location when `None`).
    SelfTest {
        /// Report path.
        out: Option<PathBuf>,
    },
    /// The self-test was asked for with arguments it does not understand.
    Usage(String),
}

/// Reads the command line (the program name first, as `std::env::args_os` gives it).
pub fn parse_args<I, S>(args: I) -> ConsoleCommand
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).skip(1).collect();
    if args.first().map(OsString::as_os_str) != Some(std::ffi::OsStr::new(SELF_TEST_SWITCH)) {
        return ConsoleCommand::Service;
    }
    let mut out = None;
    let mut rest = args.into_iter().skip(1);
    while let Some(arg) = rest.next() {
        if arg == "--out" {
            match rest.next() {
                Some(path) => out = Some(PathBuf::from(path)),
                None => return ConsoleCommand::Usage(text::CONSOLE_USAGE.to_owned()),
            }
        } else {
            return ConsoleCommand::Usage(text::CONSOLE_USAGE.to_owned());
        }
    }
    ConsoleCommand::SelfTest { out }
}

/// Whether and how the background service is registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceState {
    /// Registered and running (process id).
    Running(u32),
    /// Registered, not running.
    Stopped,
    /// Not registered, or the query failed (the text says why).
    Unknown(String),
}

/// What the console self-test uses; production parts in [`ConsoleEnv::production`].
pub struct ConsoleEnv {
    /// The core (only `version`, `check` and the digest are used).
    pub runner: Arc<dyn CoreRunner>,
    /// The installation check.
    pub install: Arc<dyn InstallCheck>,
    /// Another sing-box.
    pub foreign: Arc<dyn ForeignCoreDetector>,
    /// Another VPN.
    pub other_vpn: Arc<dyn OtherVpnDetector>,
    /// The bundled domestic-site lists.
    pub rules_dir: PathBuf,
    /// The service's data directory, when its location is known.
    pub data_dir: Option<PathBuf>,
    /// The service registration.
    pub service: Arc<dyn Fn() -> ServiceState + Send + Sync>,
}

impl std::fmt::Debug for ConsoleEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleEnv")
            .field("rules_dir", &self.rules_dir)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl ConsoleEnv {
    /// The parts of the installation this program belongs to.
    pub fn production(install_dir: &Path) -> Result<Self, String> {
        let layout = crate::prod::InstallLayout::new(install_dir);
        Ok(Self {
            runner: match crate::prod::ProdRunner::new(layout.core_exe.clone()) {
                Ok(r) => Arc::new(r),
                // Reported as a failed core-file item; the other checks still run.
                Err(e) => Arc::new(MissingCore(e.to_string())),
            },
            install: Arc::new(crate::prod::ProdInstall::new(&layout)),
            foreign: Arc::new(crate::prod::ProdForeign {
                owner: crate::prod::CoreOwner::InstalledService,
            }),
            other_vpn: Arc::new(crate::prod::ProdVpn),
            rules_dir: layout.rules_dir.clone(),
            data_dir: qz_winsvc::datadir::service_data_dir().ok(),
            service: Arc::new(|| {
                match qz_winsvc::host::service_process_id(qz_winsvc::host::DEFAULT_SERVICE_NAME) {
                    Ok(Some(pid)) => ServiceState::Running(pid),
                    Ok(None) => ServiceState::Stopped,
                    Err(e) => ServiceState::Unknown(e.to_string()),
                }
            }),
        })
    }
}

fn item(check: SelfTestCheck, outcome: SelfTestOutcome, summary: &str) -> SelfTestItem {
    SelfTestItem {
        check,
        name: check.name().to_owned(),
        outcome,
        summary: summary.to_owned(),
        details: Vec::new(),
    }
}

fn with(mut i: SelfTestItem, details: impl IntoIterator<Item = String>) -> SelfTestItem {
    i.details = details.into_iter().collect();
    i
}

use SelfTestOutcome::{Failed, Passed, Skipped};

async fn limited<T>(f: impl std::future::Future<Output = T>) -> Option<T> {
    tokio::time::timeout(CHECK_LIMIT, f).await.ok()
}

/// Runs every check, in a fixed order.
pub async fn run_checks(env: &ConsoleEnv) -> Vec<SelfTestItem> {
    let mut items = Vec::new();
    // Installation.
    let install = env.install.clone();
    let verdict = tokio::task::spawn_blocking(move || install.verify())
        .await
        .unwrap_or_else(|_| InstallVerdict::Skipped(text::CONSOLE_CANNOT_TELL.to_owned()));
    let safe = matches!(verdict, InstallVerdict::Passed);
    items.push(match verdict {
        InstallVerdict::Passed => item(
            SelfTestCheck::InstallDir,
            Passed,
            text::SELF_TEST_INSTALL_OK,
        ),
        InstallVerdict::Skipped(why) => item(SelfTestCheck::InstallDir, Skipped, &why),
        InstallVerdict::Rejected(findings) => with(
            item(SelfTestCheck::InstallDir, Failed, crate::install::UNSAFE),
            findings.into_iter().map(|(p, why)| format!("{p}：{why}")),
        ),
    });
    // Core file and version.
    items.push(match env.runner.integrity() {
        Ok(()) => item(
            SelfTestCheck::CoreFile,
            Passed,
            if env.runner.pinned_to_release() {
                text::CONSOLE_CORE_FILE_RELEASED
            } else {
                text::CONSOLE_CORE_FILE_UNPINNED
            },
        ),
        Err(e) => with(
            item(
                SelfTestCheck::CoreFile,
                Failed,
                text::SELF_TEST_CORE_FILE_BAD,
            ),
            [e],
        ),
    });
    items.push(if !safe {
        item(
            SelfTestCheck::CoreVersion,
            Skipped,
            text::SELF_TEST_UNSAFE_SKIP,
        )
    } else {
        match limited(env.runner.version()).await {
            Some(Ok(v)) => item(
                SelfTestCheck::CoreVersion,
                Passed,
                &text::self_test_version(v.lines().next().unwrap_or_default()),
            ),
            Some(Err(e)) => with(
                item(
                    SelfTestCheck::CoreVersion,
                    Failed,
                    text::SELF_TEST_VERSION_BAD,
                ),
                [e],
            ),
            None => item(
                SelfTestCheck::CoreVersion,
                Failed,
                text::SELF_TEST_STEP_TIMED_OUT,
            ),
        }
    });
    // A sample configuration.
    items.push(if !safe {
        item(SelfTestCheck::Config, Skipped, text::SELF_TEST_UNSAFE_SKIP)
    } else {
        check_sample(env).await
    });
    // Bundled lists.
    items.push(check_rules(&env.rules_dir));
    // Data directory.
    items.push(check_data_dir(env.data_dir.as_deref()));
    // Another core, another VPN.
    let foreign = env.foreign.clone();
    items.push(
        match limited(tokio::task::spawn_blocking(move || {
            foreign.foreign_core_running(None)
        }))
        .await
        {
            Some(Ok(true)) => item(SelfTestCheck::ForeignCore, Failed, text::SELF_TEST_FOREIGN),
            Some(Ok(false)) => item(
                SelfTestCheck::ForeignCore,
                Passed,
                text::SELF_TEST_NO_FOREIGN,
            ),
            _ => item(
                SelfTestCheck::ForeignCore,
                Skipped,
                text::SELF_TEST_FOREIGN_UNKNOWN,
            ),
        },
    );
    let vpn = env.other_vpn.clone();
    items.push(
        match limited(tokio::task::spawn_blocking(move || vpn.check())).await {
            Some(Ok(VpnCheck::Clear)) => {
                item(SelfTestCheck::OtherVpn, Passed, text::SELF_TEST_NO_VPN)
            }
            Some(Ok(VpnCheck::OtherVpn { adapter })) => with(
                item(SelfTestCheck::OtherVpn, Failed, text::SELF_TEST_VPN),
                [adapter],
            ),
            _ => item(
                SelfTestCheck::OtherVpn,
                Skipped,
                text::SELF_TEST_VPN_UNKNOWN,
            ),
        },
    );
    // The background service.
    items.push(match (env.service)() {
        ServiceState::Running(pid) => item(
            SelfTestCheck::Service,
            Passed,
            &text::console_service_running(pid),
        ),
        ServiceState::Stopped => item(
            SelfTestCheck::Service,
            Failed,
            text::CONSOLE_SERVICE_STOPPED,
        ),
        ServiceState::Unknown(why) => with(
            item(
                SelfTestCheck::Service,
                Failed,
                text::CONSOLE_SERVICE_UNKNOWN,
            ),
            [why],
        ),
    });
    items
}

async fn check_sample(env: &ConsoleEnv) -> SelfTestItem {
    let built = (|| -> Result<Vec<u8>, String> {
        let report = qz_node::import_text(SAMPLE_LINK, &qz_node::ImportOptions::manual());
        let draft = report
            .into_nodes()
            .into_iter()
            .next()
            .ok_or_else(|| "样例线路无法读取".to_owned())?
            .draft;
        let id = qz_node::NodeId::parse("selftest").map_err(|e| e.to_string())?;
        let node = draft.into_node(id);
        let tag = qz_config::line_tag("selftest").map_err(|e| e.to_string())?;
        let line =
            qz_config::line_from_node(&node, &tag, None, &qz_node::AddressPolicy::default(), false)
                .map_err(|e| e.to_string())?;
        let mut options = qz_config::BuildOptions::new(
            vec![line],
            tag,
            env.rules_dir.to_string_lossy().into_owned(),
        );
        options.controller = Some(crate::rules::scratch_endpoint()?);
        options.direct_programs = vec!["example.exe".to_owned()];
        qz_config::build_and_emit(&options).map_err(|e| e.to_string())
    })();
    let bytes = match built {
        Ok(b) => b,
        Err(e) => {
            return with(
                item(
                    SelfTestCheck::Config,
                    Failed,
                    text::SELF_TEST_CONFIG_BUILD_BAD,
                ),
                [e],
            );
        }
    };
    match limited(env.runner.check(Zeroizing::new(bytes))).await {
        Some(Ok(out)) if out.exit_code == 0 => {}
        Some(Ok(out)) => {
            return with(
                item(SelfTestCheck::Config, Failed, text::SELF_TEST_CONFIG_BAD),
                out.output,
            );
        }
        Some(Err(e)) => {
            return with(
                item(SelfTestCheck::Config, Failed, text::SELF_TEST_CONFIG_BAD),
                [e],
            );
        }
        None => {
            return item(
                SelfTestCheck::Config,
                Failed,
                text::SELF_TEST_STEP_TIMED_OUT,
            );
        }
    }
    match limited(env.runner.check(Zeroizing::new(BROKEN_CONFIG.to_vec()))).await {
        Some(Ok(out)) if out.exit_code != 0 => {
            item(SelfTestCheck::Config, Passed, text::CONSOLE_SAMPLE_OK)
        }
        _ => item(SelfTestCheck::Config, Failed, text::SELF_TEST_CHECK_LAX),
    }
}

fn check_rules(dir: &Path) -> SelfTestItem {
    let mut problems = Vec::new();
    for tag in crate::rules::RULE_SETS {
        let name = format!("{tag}.srs");
        match std::fs::read(dir.join(&name)) {
            Ok(bytes) if qz_net::check_rule_set(&bytes).is_ok() => {}
            Ok(_) => problems.push(text::self_test_rule_set_bad(&name)),
            Err(_) => problems.push(text::self_test_rule_set_missing(&name)),
        }
    }
    if problems.is_empty() {
        item(SelfTestCheck::RuleSets, Passed, text::SELF_TEST_RULES_OK)
    } else {
        with(
            item(SelfTestCheck::RuleSets, Failed, text::SELF_TEST_RULES_BAD),
            problems,
        )
    }
}

fn check_data_dir(dir: Option<&Path>) -> SelfTestItem {
    let Some(dir) = dir else {
        return item(SelfTestCheck::DataDir, Skipped, text::CONSOLE_DATA_UNKNOWN);
    };
    match std::fs::read_dir(dir) {
        Ok(_) => item(SelfTestCheck::DataDir, Passed, text::CONSOLE_DATA_READABLE),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            item(SelfTestCheck::DataDir, Skipped, text::CONSOLE_DATA_MISSING)
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            item(SelfTestCheck::DataDir, Skipped, text::CONSOLE_DATA_ADMIN)
        }
        Err(e) => with(
            item(SelfTestCheck::DataDir, Failed, text::SELF_TEST_DATA_BAD),
            [e.to_string()],
        ),
    }
}

fn outcome_word(o: SelfTestOutcome) -> &'static str {
    match o {
        Passed => "通过",
        Failed => "失败",
        Skipped => "跳过",
    }
}

/// The report as plain text, and the exit code.
pub fn render_report(items: &[SelfTestItem], at: &str) -> (String, i32) {
    let failures = items.iter().filter(|i| i.outcome == Failed).count();
    let mut out = String::new();
    out.push_str(&format!("{}\r\n", text::console_report_title(at)));
    out.push_str(&if failures == 0 {
        format!("{}\r\n\r\n", text::CONSOLE_ALL_PASSED)
    } else {
        format!("{}\r\n\r\n", text::console_failures(failures))
    });
    for i in items {
        out.push_str(&format!("{}  {}\r\n", outcome_word(i.outcome), i.summary));
        for d in &i.details {
            out.push_str(&format!("      {d}\r\n"));
        }
    }
    (
        out,
        if failures == 0 {
            EXIT_PASSED
        } else {
            EXIT_FAILED
        },
    )
}

/// Where the report goes by default.
pub fn default_report_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("轻舟").join("自检报告.txt")
}

/// Runs the console self-test with `env`, prints and writes the report; returns the exit code.
pub async fn run(env: &ConsoleEnv, out: &Path) -> i32 {
    let items = run_checks(env).await;
    let at = time::OffsetDateTime::now_local()
        .unwrap_or_else(|_| time::OffsetDateTime::now_utc())
        .format(time::macros::format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second]"
        ))
        .unwrap_or_default();
    let (report, code) = render_report(&items, &at);
    println!("{report}");
    let written = out
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| {
            // UTF-8 with a byte order mark, so Notepad shows it right.
            let mut bytes = vec![0xEF, 0xBB, 0xBF];
            bytes.extend_from_slice(report.as_bytes());
            std::fs::write(out, bytes)
        });
    match written {
        Ok(()) => println!("{}", text::console_written(&out.display().to_string())),
        Err(e) => println!("{}", text::console_not_written(&e.to_string())),
    }
    code
}

/// The core file could not be read: every core question fails with the reason.
struct MissingCore(String);

#[async_trait::async_trait]
impl CoreRunner for MissingCore {
    async fn version(&self) -> Result<String, String> {
        Err(self.0.clone())
    }
    async fn check(&self, _config: Zeroizing<Vec<u8>>) -> Result<crate::deps::CheckOutput, String> {
        Err(self.0.clone())
    }
    async fn start(
        &self,
        _config: Zeroizing<Vec<u8>>,
    ) -> Result<Box<dyn crate::deps::RunningCore>, String> {
        Err(self.0.clone())
    }
    fn integrity(&self) -> Result<(), String> {
        Err(self.0.clone())
    }
}

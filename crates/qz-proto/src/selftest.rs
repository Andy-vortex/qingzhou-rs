//! The read-only self-test: a list of checks the service runs on request, each with a result
//! and a short explanation. It never changes the connection or any setting.

use serde::{Deserialize, Serialize};

use crate::ids::Timestamp;
use crate::limits::{MAX_DETAIL_CHARS, MAX_LABEL_CHARS, MAX_NAME_CHARS, MAX_TEXT_CHARS};
use crate::validate::{Problem, TextRule, Validate, ValidationError, nested, text, unique};

/// Most details of one check.
pub const MAX_SELF_TEST_DETAILS: usize = 16;
/// Most items of one report: every check once, and the configuration check once per line and mode
/// (at most [`MAX_CONFIG_CHECK_LINES`] lines).
pub const MAX_SELF_TEST_ITEMS: usize = 64;
/// Most lines the configuration check covers, each in both modes; further lines are named in one
/// item as not checked.
pub const MAX_CONFIG_CHECK_LINES: usize = 20;

/// One check of the self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SelfTestCheck {
    /// The installation directory and its files are protected.
    InstallDir,
    /// The core file is present and unchanged since the service started.
    CoreFile,
    /// The core reports its version.
    CoreVersion,
    /// A configuration built from the current lines and routing passes the core's check.
    Config,
    /// The rule sets are present and well formed.
    RuleSets,
    /// The data directory is writable and its files can be read.
    DataDir,
    /// No other copy of the core is running.
    ForeignCore,
    /// No other VPN is active.
    OtherVpn,
    /// Who manages Qingzhou on this computer.
    Access,
    /// The core runs with a loopback-only configuration: its controller answers, the selector
    /// switches, a connection is listed and closed, and it stops (two rounds). Skipped while
    /// connected.
    CoreTrialRun,
    /// HTTPS probes and a system DNS lookup (for information: a failure may be the network).
    Connectivity,
    /// The AweSun install found and the programs on the direct list (for information).
    Programs,
    /// Whether the background service is registered and running (the console self-test only).
    Service,
    /// The service refuses to start a core file that is not the expected one (checked with a
    /// deliberately wrong expectation; the core is never started).
    CoreTamper,
    /// The service notices when the core ends at once: a loopback trial with a broken
    /// configuration, whose exit and exit code must be seen. Skipped while connected.
    CoreCrash,
    /// A check this version does not know (from a newer service): read only, never sent. The
    /// item's `name` and `summary` say what it is.
    #[serde(other, skip_serializing)]
    #[cfg_attr(test, ts(skip))]
    Other,
}

impl SelfTestCheck {
    /// Every check, in report order.
    pub const ALL: [SelfTestCheck; 15] = [
        Self::InstallDir,
        Self::CoreFile,
        Self::CoreTamper,
        Self::CoreVersion,
        Self::Config,
        Self::RuleSets,
        Self::DataDir,
        Self::ForeignCore,
        Self::OtherVpn,
        Self::Access,
        Self::Programs,
        Self::CoreTrialRun,
        Self::CoreCrash,
        Self::Connectivity,
        Self::Service,
    ];

    /// The name the interface shows for the check (also sent with every item, so an interface
    /// that does not know a newer check still names it).
    pub const fn name(self) -> &'static str {
        match self {
            Self::InstallDir => "安装目录",
            Self::CoreFile => "核心文件",
            Self::CoreTamper => "核心文件防替换",
            Self::CoreVersion => "核心版本",
            Self::Config => "配置检查",
            Self::RuleSets => "国内网站名单",
            Self::DataDir => "数据目录",
            Self::ForeignCore => "其他代理核心",
            Self::OtherVpn => "其他 VPN",
            Self::Access => "管理权限",
            Self::Programs => "直连程序",
            Self::CoreTrialRun => "核心试运行",
            Self::CoreCrash => "核心意外退出识别",
            Self::Connectivity => "网络连通",
            Self::Service => "后台服务",
            Self::Other => "其他检查",
        }
    }
}

/// Who ran the self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SelfTestRunAs {
    /// The background service (the self-test the interface asks for).
    Service,
    /// The command-line self-test, run as an administrator.
    Administrator,
    /// The command-line self-test, run as an ordinary user.
    User,
}

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SelfTestOutcome {
    /// Passed.
    Passed,
    /// Failed; the summary says what is wrong.
    Failed,
    /// Not run (for example: no line to build a configuration from).
    Skipped,
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SelfTestItem {
    /// Which check.
    pub check: SelfTestCheck,
    /// The check's name for display ([`SelfTestCheck::name`]; added in 1.0, empty from older
    /// services).
    #[serde(default)]
    pub name: String,
    /// Outcome.
    pub outcome: SelfTestOutcome,
    /// One sentence for the user.
    pub summary: String,
    /// Further lines, shown when expanded.
    pub details: Vec<String>,
}

impl Validate for SelfTestItem {
    fn validate(&self) -> Result<(), ValidationError> {
        text("name", &self.name, TextRule::line(MAX_NAME_CHARS))?;
        text("summary", &self.summary, TextRule::required(MAX_TEXT_CHARS))?;
        if self.details.len() > MAX_SELF_TEST_DETAILS {
            return Err(ValidationError::new(Problem::TooMany {
                max: MAX_SELF_TEST_DETAILS,
                actual: self.details.len(),
            })
            .at("details"));
        }
        for (index, d) in self.details.iter().enumerate() {
            text("", d, TextRule::line(MAX_DETAIL_CHARS)).map_err(|e| {
                ValidationError::new(e.problem)
                    .at_index(index)
                    .at("details")
            })?;
        }
        Ok(())
    }
}

/// The whole self-test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SelfTestReport {
    /// When it started.
    pub started_at: Timestamp,
    /// When it finished.
    pub finished_at: Timestamp,
    /// Every check, in a fixed order. Each check appears once, except [`SelfTestCheck::Config`],
    /// which appears once per line and mode checked (its summary names the line and the mode).
    pub items: Vec<SelfTestItem>,
    /// Every check passed or was skipped.
    pub passed: bool,
    /// The Windows version, such as "Windows 10.0.26100" (added in 1.0; absent from older
    /// services or when it cannot be read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub os_version: Option<String>,
    /// Who ran it (added in 1.0; absent from older services; a value this version does not know
    /// reads as absent).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::message::lenient"
    )]
    #[cfg_attr(test, ts(optional))]
    pub run_as: Option<SelfTestRunAs>,
}

impl Validate for SelfTestReport {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("started_at", &self.started_at)?;
        nested("finished_at", &self.finished_at)?;
        crate::validate::list("items", &self.items, MAX_SELF_TEST_ITEMS)?;
        unique(
            "items",
            self.items
                .iter()
                .filter(|i| !matches!(i.check, SelfTestCheck::Config | SelfTestCheck::Other))
                .map(|i| i.check),
        )?;
        crate::validate::opt_text(
            "os_version",
            self.os_version.as_ref(),
            TextRule::required(MAX_LABEL_CHARS * 2),
        )
    }
}

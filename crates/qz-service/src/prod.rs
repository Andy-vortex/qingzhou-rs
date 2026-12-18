//! Production implementations of [`crate::deps`]: thin adapters over qz-winsvc, qz-net and
//! qz-winsys. None of this is exercised by the tests (they replace every part); it is only
//! compiled.

use std::ffi::{OsStr, OsString};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use qz_engine::session::{ControllerReply, ControllerRequest};
use qz_engine::verify::ProbeTransport;
use qz_proto::PortProtocol;
use qz_winsvc::{
    CoreCommand, CoreProcess, CoreSupervisor, ExitKind, LogEvent, Sha256Digest, StopOptions,
    SupervisorOptions,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::deps::{
    CheckOutput, Controller, ControllerFactory, CoreExitInfo, CoreRunner, Deps, Downloaded,
    FetchFailure, ForeignCoreDetector, Held, InstallCheck, InstallVerdict, Lookup, NameState,
    NetworkEvents, OtherVpnDetector, PortMonitor, PortReport, ProbeFactory, ProcessLister,
    ProgramNames, ProgramPlace, RuleDownload, RuleSource, RunningCore, ServerLookup,
    SubscriptionSource, SystemActions, TrialTraffic, VpnCheck,
};

/// Sub-directory of the install directory holding the core.
pub const CORE_DIR: &str = "core";
/// Sub-directory of the install directory holding the bundled rule sets.
pub const RULES_DIR: &str = "rules";

/// Where the installed files are, derived from the service program's own location only.
#[derive(Debug, Clone)]
pub struct InstallLayout {
    /// The directory of the service program.
    pub install_dir: PathBuf,
    /// The core executable.
    pub core_exe: PathBuf,
    /// The bundled rule sets.
    pub rules_dir: PathBuf,
}

impl InstallLayout {
    /// The layout next to `install_dir` (the directory of the service program).
    pub fn new(install_dir: &Path) -> Self {
        Self {
            install_dir: install_dir.to_path_buf(),
            core_exe: install_dir
                .join(CORE_DIR)
                .join(qz_config::constants::CORE_PROGRAM),
            rules_dir: install_dir.join(RULES_DIR),
        }
    }

    /// The files of [`INSTALL_MANIFEST`] the check covers now, relative to the installation
    /// directory: every required file, and the optional ones that are present (a missing
    /// optional file is fine; one that is present is checked like the others and is allowed by
    /// the check for files outside the manifest).
    pub fn checked_files(&self) -> Vec<PathBuf> {
        INSTALL_MANIFEST
            .iter()
            .filter(|f| {
                f.required || std::fs::symlink_metadata(self.install_dir.join(f.relative())).is_ok()
            })
            .map(ManifestFile::relative)
            .collect()
    }
}

/// One file the installer places in the installation directory.
#[derive(Debug, Clone, Copy)]
pub struct ManifestFile {
    /// Path relative to the installation directory, components separated by `/`.
    pub path: &'static str,
    /// The service refuses to run the core when it is missing. Optional files (the interface,
    /// the uninstaller, the licence texts, the user guide, the self-test batch file) may be
    /// missing, but are checked when present.
    pub required: bool,
}

impl ManifestFile {
    /// The relative path.
    pub fn relative(&self) -> PathBuf {
        self.path.split('/').collect()
    }
}

/// Everything the installer places in the installation directory, and nothing else; any other
/// executable-type file in the directories holding these is refused by the service's check.
///
/// The installer checks the same rule itself: `packaging/installer/qz-setup.ps1`
/// (`$ManifestFiles`, `Test-Manifest`), documented in `packaging/README.md`, section 2,
/// "安装目录文件清单". These are two implementations of one rule: change one, change the other.
pub const INSTALL_MANIFEST: [ManifestFile; 15] = [
    ManifestFile {
        path: "Qingzhou.exe",
        required: false,
    },
    ManifestFile {
        path: "QingzhouService.exe",
        required: true,
    },
    ManifestFile {
        path: "uninstall.exe",
        required: false,
    },
    ManifestFile {
        path: "core/sing-box.exe",
        required: true,
    },
    ManifestFile {
        path: "rules/geoip-cn.srs",
        required: true,
    },
    ManifestFile {
        path: "rules/geosite-cn.srs",
        required: true,
    },
    ManifestFile {
        path: "licenses/THIRD-PARTY-NOTICES.txt",
        required: false,
    },
    ManifestFile {
        path: "licenses/SING-BOX-NOTICE.txt",
        required: false,
    },
    ManifestFile {
        path: "licenses/LICENSE-sing-box.txt",
        required: false,
    },
    ManifestFile {
        path: "licenses/GPL-3.0.txt",
        required: false,
    },
    ManifestFile {
        path: "licenses/RULES-NOTICE.txt",
        required: false,
    },
    // Qingzhou's own licence (Apache-2.0) and NOTICE, from `LICENSE` and `NOTICE` at the
    // repository root, placed by `packaging/build.ps1`.
    ManifestFile {
        path: "licenses/LICENSE-qingzhou.txt",
        required: false,
    },
    ManifestFile {
        path: "licenses/NOTICE-qingzhou.txt",
        required: false,
    },
    // The user guide: `docs/使用说明.md` in the repository, installed as a .txt by
    // `packaging/build.ps1`.
    ManifestFile {
        path: "使用说明.txt",
        required: false,
    },
    // The command-line self-test (`QingzhouService.exe self-test`), placed by
    // `packaging/build.ps1` from `packaging/installer/self-test.cmd`. Not needed to run the core,
    // so optional like the uninstaller; an executable-type file, so it must be listed here.
    ManifestFile {
        path: "运行自检.cmd",
        required: false,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_agrees_with_the_layout_and_the_installer() {
        // The layout's own paths are in the manifest, as required files.
        let layout = InstallLayout::new(Path::new("install"));
        let required: Vec<PathBuf> = INSTALL_MANIFEST
            .iter()
            .filter(|f| f.required)
            .map(ManifestFile::relative)
            .collect();
        assert!(required.contains(&PathBuf::from(crate::EXECUTABLE)));
        for path in [layout.core_exe.clone()].into_iter().chain(
            crate::rules::RULE_SETS
                .iter()
                .map(|t| layout.rules_dir.join(format!("{t}.srs"))),
        ) {
            let rel = path
                .strip_prefix(&layout.install_dir)
                .unwrap()
                .to_path_buf();
            assert!(required.contains(&rel), "{rel:?}");
        }
        // A missing optional file is left out; required ones are always listed.
        assert_eq!(layout.checked_files(), required);
        // Every entry appears in the installer's list and in the packaging table.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let script =
            std::fs::read_to_string(root.join("packaging/installer/qz-setup.ps1")).unwrap();
        let table = std::fs::read_to_string(root.join("packaging/README.md")).unwrap();
        for f in INSTALL_MANIFEST {
            let windows = f.path.replace('/', "\\");
            assert!(
                table.contains(&format!("`{windows}`")),
                "{windows} not in the table"
            );
            let name = windows.rsplit('\\').next().unwrap();
            assert!(script.contains(name), "{name} not in the installer");
        }
    }
}

/// The network core's SHA-256 recorded when this program was built: the build environment's
/// `QZ_CORE_SHA256` (64 hexadecimal characters, read by `build.rs`; the packaging passes the
/// value from its lock file). `None` in a development build without it.
pub fn release_core_digest() -> Option<Sha256Digest> {
    option_env!("QZ_EXPECTED_CORE_SHA256").and_then(|hex| Sha256Digest::from_hex(hex).ok())
}

/// Why the core file cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreFileError {
    /// Missing or unreadable (the reason).
    Unreadable(String),
    /// Not the file this version was built with.
    Mismatch,
}

impl std::fmt::Display for CoreFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(e) => write!(f, "{}（{e}）", crate::text::CORE_UNREADABLE),
            Self::Mismatch => f.write_str(crate::text::CORE_NOT_RELEASED),
        }
    }
}

/// Runs the installed sing-box through qz-winsvc's supervisor. The executable's SHA-256 is
/// pinned when the service starts: to the value recorded when this program was built
/// ([`release_core_digest`]; a different file is refused), or in a development build to the
/// file found then. Every start and check verifies it again with the file locked.
#[derive(Debug)]
pub struct ProdRunner {
    program: PathBuf,
    digest: Sha256Digest,
    released: bool,
}

impl ProdRunner {
    /// Pins the core at `program` (see the type).
    pub fn new(program: PathBuf) -> Result<Self, CoreFileError> {
        Self::pinned(program, release_core_digest())
    }

    /// Pins the core at `program` to `expected` when given, else to the file as it is now.
    pub fn pinned(program: PathBuf, expected: Option<Sha256Digest>) -> Result<Self, CoreFileError> {
        let found = qz_winsvc::sha256_file(&program)
            .map_err(|e| CoreFileError::Unreadable(e.to_string()))?;
        match expected {
            Some(want) if want != found => Err(CoreFileError::Mismatch),
            Some(want) => Ok(Self {
                program,
                digest: want,
                released: true,
            }),
            None => Ok(Self {
                program,
                digest: found,
                released: false,
            }),
        }
    }

    fn command(&self, args: &[&str]) -> CoreCommand {
        CoreCommand {
            program: self.program.clone(),
            expected_sha256: self.digest,
            working_dir: self
                .program
                .parent()
                .map_or_else(|| self.program.clone(), Path::to_path_buf),
            args: args.iter().map(OsString::from).collect(),
        }
    }

    async fn once(
        &self,
        args: &[&str],
        stdin: Zeroizing<Vec<u8>>,
    ) -> Result<qz_winsvc::RunOutput, String> {
        CoreSupervisor::new(SupervisorOptions::default())
            .run_to_completion(
                &self.command(args),
                stdin,
                Duration::from_secs(30),
                &CancellationToken::new(),
            )
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl CoreRunner for ProdRunner {
    fn integrity(&self) -> Result<(), String> {
        let now = qz_winsvc::sha256_file(&self.program).map_err(|e| e.to_string())?;
        if now == self.digest {
            Ok(())
        } else {
            Err(if self.released {
                crate::text::CORE_NOT_RELEASED
            } else {
                crate::text::CORE_CHANGED
            }
            .to_owned())
        }
    }

    fn pinned_to_release(&self) -> bool {
        self.released
    }

    async fn refuses_unexpected_file(&self) -> Result<(), String> {
        let mut wrong = self.digest;
        wrong.0[0] ^= 0xFF;
        let mut command = self.command(&["version"]);
        command.expected_sha256 = wrong;
        let ran = CoreSupervisor::new(SupervisorOptions::default())
            .run_to_completion(
                &command,
                Zeroizing::new(Vec::new()),
                Duration::from_secs(10),
                &CancellationToken::new(),
            )
            .await;
        match ran {
            Err(qz_winsvc::CoreError::Integrity(_)) => Ok(()),
            Err(e) => Err(e.to_string()),
            Ok(_) => Err(crate::text::TAMPER_NOT_REFUSED.to_owned()),
        }
    }

    async fn version(&self) -> Result<String, String> {
        let out = self.once(&["version"], Zeroizing::new(Vec::new())).await?;
        Ok(out.stdout.join("\n"))
    }

    async fn check(&self, config: Zeroizing<Vec<u8>>) -> Result<CheckOutput, String> {
        let out = self.once(&["check", "-c", "stdin"], config).await?;
        let mut output = out.stderr;
        output.extend(out.stdout);
        Ok(CheckOutput {
            exit_code: out.exit_code,
            output,
        })
    }

    async fn start(&self, config: Zeroizing<Vec<u8>>) -> Result<Box<dyn RunningCore>, String> {
        let supervisor = CoreSupervisor::new(SupervisorOptions {
            ready_marker: Some("sing-box started".to_owned()),
            ..SupervisorOptions::default()
        });
        let mut process = supervisor
            .start(
                &self.command(&["run", "-c", "stdin"]),
                config,
                &CancellationToken::new(),
            )
            .await
            .map_err(|e| e.to_string())?;
        let logs = process.take_logs().map(|mut rx| {
            let (tx, out) = mpsc::channel(1024);
            tokio::spawn(async move {
                while let Some(event) = rx.recv().await {
                    let line = match event {
                        LogEvent::Line(l) => l.text,
                        LogEvent::Dropped { count } => {
                            format!("WARN 网络核心输出过多，{count} 行未记录")
                        }
                    };
                    if tx.try_send(line).is_err() && tx.is_closed() {
                        break;
                    }
                }
            });
            out
        });
        Ok(Box::new(ProdCore { process, logs }))
    }
}

struct ProdCore {
    process: CoreProcess,
    logs: Option<mpsc::Receiver<String>>,
}

#[async_trait]
impl RunningCore for ProdCore {
    fn pid(&self) -> u32 {
        self.process.pid()
    }

    fn take_logs(&mut self) -> Option<mpsc::Receiver<String>> {
        self.logs.take()
    }

    async fn wait_ready(&self, timeout: Duration) -> Result<(), String> {
        self.process
            .wait_ready(timeout)
            .await
            .map_err(|e| e.to_string())
    }

    async fn wait_exit(&self) -> CoreExitInfo {
        let exit = self.process.wait().await;
        CoreExitInfo {
            code: i32::try_from(exit.code).ok(),
        }
    }

    async fn stop(&self) -> Result<bool, String> {
        let exit = self
            .process
            .stop(StopOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        Ok(matches!(exit.kind, ExitKind::Requested { graceful: true }))
    }

    fn kill_now(&self) {
        self.process.kill_now();
    }
}

/// qz-net's controller client.
#[derive(Debug, Default)]
pub struct ProdControllers;

struct ProdController(qz_net::ControllerClient);

#[async_trait]
impl Controller for ProdController {
    async fn perform(&self, request: &ControllerRequest) -> Result<ControllerReply, String> {
        self.0.perform(request).await
    }

    async fn ping(&self) -> Result<(), String> {
        self.0
            .connections()
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

impl ControllerFactory for ProdControllers {
    fn client(&self, port: u16, secret: &str) -> Result<Arc<dyn Controller>, String> {
        let secret = qz_net::ControllerSecret::new(secret.to_owned()).map_err(|e| e.to_string())?;
        let client = qz_net::ControllerClient::new(port, secret).map_err(|e| e.to_string())?;
        Ok(Arc::new(ProdController(client)))
    }
}

/// qz-net's probe transport, a fresh one per round.
#[derive(Debug)]
pub struct ProdProbes {
    product: String,
}

impl ProbeFactory for ProdProbes {
    fn transport(&self) -> Result<Arc<dyn ProbeTransport>, String> {
        qz_net::HttpProbeTransport::new(&self.product)
            .map(|t| Arc::new(t) as Arc<dyn ProbeTransport>)
            .map_err(|e| e.to_string())
    }
}

/// qz-net's subscription fetcher.
#[derive(Debug)]
pub struct ProdSubscriptions(qz_net::SubscriptionFetcher);

#[async_trait]
impl SubscriptionSource for ProdSubscriptions {
    async fn fetch(&self, url: &str) -> Result<Downloaded, FetchFailure> {
        use qz_net::SubscriptionErrorKind as K;
        match self.0.fetch(url).await {
            Ok(s) => Ok(Downloaded {
                body: Zeroizing::new(s.body),
                update_interval_hours: s.meta.update_interval_hours,
            }),
            Err(e) => Err(FetchFailure {
                code: match e.kind {
                    K::TooLarge => qz_store::SubscriptionErrorCode::TooLarge,
                    K::HttpStatus(_) => qz_store::SubscriptionErrorCode::HttpStatus,
                    _ => qz_store::SubscriptionErrorCode::Network,
                },
                // The kind's message only: no URL, and no host either.
                detail: e.kind.message(),
            }),
        }
    }
}

/// qz-net's server resolver.
#[derive(Debug, Default)]
pub struct ProdResolver(qz_net::ServerResolver);

#[async_trait]
impl ServerLookup for ProdResolver {
    async fn resolve_batch(&self, hosts: Vec<String>, within: Duration) -> Vec<(String, Lookup)> {
        use qz_net::ServerLookup as Q;
        self.0
            .resolve_ipv4_batch(&hosts, &qz_node::AddressPolicy::default(), within)
            .await
            .into_iter()
            .map(|entry| {
                let outcome = match entry.lookup {
                    Q::Resolved(found) => {
                        let ips: Vec<Ipv4Addr> = found.accepted.into_iter().map(|a| a.ip).collect();
                        if ips.is_empty() {
                            Lookup::Failed(crate::text::NO_USABLE_ADDRESS.to_owned())
                        } else {
                            Lookup::Resolved(ips)
                        }
                    }
                    Q::Failed(e) => Lookup::Failed(e.to_string()),
                    // No slot in time, or not answered in time: nothing is known about the name.
                    Q::NoSlot | Q::Unfinished => Lookup::OutOfTime,
                };
                (entry.host, outcome)
            })
            .collect()
    }
}

/// Whose network-core processes count as Qingzhou's own: every `sing-box.exe` started by the
/// background service (the connection's core, its trial runs, and the one-off `version` and
/// `check` runs), told apart from another program's by its parent process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CoreOwner {
    /// This process is the background service (the service itself).
    #[default]
    ThisProcess,
    /// The installed background service, found through the service control manager (the
    /// command-line self-test, run while the service may be connected).
    InstalledService,
}

/// Another sing-box process, by executable name; those the background service started are not
/// counted.
#[derive(Debug, Default)]
pub struct ProdForeign {
    /// Whose processes are left out.
    pub owner: CoreOwner,
}

impl ProdForeign {
    /// The owner's process id and start time (the time when it can be read).
    fn owner(&self) -> Option<(u32, Option<u64>)> {
        let pid = match self.owner {
            CoreOwner::ThisProcess => std::process::id(),
            CoreOwner::InstalledService => {
                qz_winsvc::host::service_process_id(qz_winsvc::host::DEFAULT_SERVICE_NAME)
                    .ok()
                    .flatten()?
            }
        };
        Some((pid, qz_winsys::process::start_time(pid).ok()))
    }

    /// The other cores: pid and path. `None` when the process list cannot be read.
    fn scan(&self, own_pid: Option<u32>) -> Option<Vec<(u32, Option<String>)>> {
        let core = OsStr::new(qz_config::constants::CORE_PROGRAM);
        let candidates: Vec<(u32, u32)> = qz_winsys::process::snapshot()
            .ok()?
            .into_iter()
            .filter(|e| e.pid != 0 && qz_winsys::process::eq_ignore_case(&e.exe_name, core))
            .map(|e| (e.pid, e.parent_pid))
            .collect();
        if candidates.is_empty() {
            return Some(Vec::new());
        }
        let owner = self.owner();
        let start_of = |pid: u32| qz_winsys::process::start_time(pid).ok();
        Some(
            foreign_pids(&candidates, own_pid, owner, &start_of)
                .into_iter()
                .map(|pid| {
                    let path = qz_winsys::process::image_path(pid)
                        .ok()
                        .map(|p| p.display().to_string());
                    (pid, path)
                })
                .collect(),
        )
    }
}

/// Which of the core processes (`(pid, parent pid)`) belong to someone else: not `own_pid`, and
/// not started by `owner` (`(pid, start time)`). A process whose parent id is the owner's but
/// which started before the owner did had another parent whose id the owner later reused: it is
/// someone else's. When a start time cannot be read, the parent id alone decides.
pub(crate) fn foreign_pids(
    candidates: &[(u32, u32)],
    own_pid: Option<u32>,
    owner: Option<(u32, Option<u64>)>,
    start_of: &dyn Fn(u32) -> Option<u64>,
) -> Vec<u32> {
    candidates
        .iter()
        .filter(|(pid, _)| Some(*pid) != own_pid)
        .filter(|(pid, parent)| {
            let Some((owner_pid, owner_start)) = owner else {
                return true;
            };
            if *parent != owner_pid {
                return true;
            }
            match (owner_start, start_of(*pid)) {
                (Some(owner_start), Some(started)) => started < owner_start,
                _ => false,
            }
        })
        .map(|(pid, _)| *pid)
        .collect()
}

impl ForeignCoreDetector for ProdForeign {
    fn foreign_core_running(&self, own_pid: Option<u32>) -> bool {
        self.scan(own_pid).is_some_and(|found| !found.is_empty())
    }

    fn foreign_core_process(&self, own_pid: Option<u32>) -> Option<(u32, Option<String>)> {
        self.scan(own_pid)?.into_iter().next()
    }
}

/// qz-winsys's VPN detection. The own tunnel adapter (its fixed name and network) is always
/// declared, so a check made while connected (the self-test, the command-line self-test) or right
/// after the core ended does not take it for another VPN.
#[derive(Debug, Default)]
pub struct ProdVpn;

/// The adapter the core creates.
pub(crate) fn own_adapter() -> qz_winsys::vpn::OwnAdapter {
    qz_winsys::vpn::OwnAdapter {
        names: vec![qz_config::constants::TUN_INTERFACE_NAME.to_owned()],
        networks: qz_winsys::vpn::Ipv4Net::parse(qz_config::constants::TUN_IPV4_NETWORK)
            .into_iter()
            .collect(),
    }
}

impl OtherVpnDetector for ProdVpn {
    fn check(&self) -> VpnCheck {
        match qz_winsys::vpn::detect(&own_adapter()) {
            Ok(a) if a.verdict == qz_winsys::vpn::Verdict::OtherVpn => VpnCheck::OtherVpn {
                adapter: a
                    .holder
                    .map(|h| h.friendly_name)
                    .unwrap_or_else(|| "未知网卡".to_owned()),
            },
            Ok(_) => VpnCheck::Clear,
            Err(e) => VpnCheck::Error(e.to_string()),
        }
    }
}

/// qz-net's rule-set fetcher.
#[derive(Debug)]
pub struct ProdRules(qz_net::RuleSetFetcher);

#[async_trait]
impl RuleSource for ProdRules {
    async fn fetch_all(&self) -> Vec<Result<RuleDownload, String>> {
        self.0
            .fetch_all()
            .await
            .into_iter()
            .map(|r| {
                r.map(|f| RuleDownload {
                    tag: f.set.tag().to_owned(),
                    bytes: f.bytes,
                })
                .map_err(|e| e.to_string())
            })
            .collect()
    }
}

/// qz-winsys's program-name helpers.
#[derive(Debug, Default)]
pub struct ProdNames;

fn place_of(location: qz_winsys::programs::ImageLocation) -> ProgramPlace {
    use qz_winsys::programs::ImageLocation as L;
    match location {
        L::WindowsDirectory => ProgramPlace::Windows,
        L::Network => ProgramPlace::Network,
        L::OtherLocal => ProgramPlace::Local,
        _ => ProgramPlace::Unknown,
    }
}

impl ProgramNames for ProdNames {
    fn awesun(&self) -> Result<Option<Vec<String>>, String> {
        qz_winsys::program_names::detect_awesun()
            .map(|found| found.map(|i| i.programs))
            .map_err(|e| e.to_string())
    }

    fn correct_case(&self, names: &[String]) -> Result<Vec<(String, String)>, String> {
        qz_winsys::program_names::correct_case(names)
            .map(|list| list.into_iter().map(|c| (c.name, c.running_as)).collect())
            .map_err(|e| e.to_string())
    }

    fn locations(&self, names: &[String]) -> Result<Vec<(String, NameState)>, String> {
        use qz_winsys::program_names::RunningState as R;
        qz_winsys::program_names::program_locations(names)
            .map(|list| {
                list.into_iter()
                    .map(|l| {
                        let state = match l.state {
                            R::Running { location, .. } => NameState::Running(place_of(location)),
                            R::NotRunning => NameState::NotRunning,
                            _ => NameState::Running(ProgramPlace::Unknown),
                        };
                        (l.name, state)
                    })
                    .collect()
            })
            .map_err(|e| e.to_string())
    }
}

/// Running programs from the process list.
#[derive(Debug, Default)]
pub struct ProdPrograms;

impl ProcessLister for ProdPrograms {
    fn running_programs(&self) -> Result<Vec<(String, ProgramPlace)>, String> {
        use qz_winsys::programs::ImageLocation as L;
        qz_winsys::programs::running_programs()
            .map(|list| {
                list.into_iter()
                    .map(|p| {
                        let place = match p.location {
                            L::WindowsDirectory => ProgramPlace::Windows,
                            L::Network => ProgramPlace::Network,
                            L::OtherLocal => ProgramPlace::Local,
                            _ => ProgramPlace::Unknown,
                        };
                        (p.exe_name.to_string_lossy().into_owned(), place)
                    })
                    .collect()
            })
            .map_err(|e| e.to_string())
    }
}

/// Port exhaustion from the System log, with the port tables read on demand.
#[derive(Debug, Default)]
pub struct ProdPorts;

fn table_rows(
    table: qz_winsys::ports::PortTable,
    layout: qz_diag::TableLayout,
    missing: &mut Vec<String>,
) -> Vec<qz_diag::PortRow> {
    match qz_winsys::ports::read_table(table) {
        Ok(bytes) => qz_diag::ports::rows(bytes.as_bytes(), layout),
        Err(_) => {
            missing.push(table.name().to_owned());
            Vec::new()
        }
    }
}

impl PortMonitor for ProdPorts {
    fn subscribe(&self, tx: mpsc::UnboundedSender<PortProtocol>) -> Result<Box<dyn Held>, String> {
        use qz_winsys::eventlog::{TcpipNotice, TcpipSubscription, Transport};
        let sub = TcpipSubscription::start_with_timeout(
            move |notice| {
                if let TcpipNotice::PortsExhausted(t) = notice {
                    let _ = tx.send(match t {
                        Transport::Udp => PortProtocol::Udp,
                        Transport::Tcp => PortProtocol::Tcp,
                    });
                }
            },
            Duration::from_secs(10),
        )
        .map_err(|e| e.to_string())?;
        Ok(Box::new(sub))
    }

    fn report(&self, protocol: PortProtocol, core_pid: Option<u32>) -> Result<PortReport, String> {
        use qz_winsys::ports::PortTable;
        let mut missing = Vec::new();
        let mut udp = table_rows(PortTable::Udp4, qz_diag::ports::UDP4, &mut missing);
        udp.extend(table_rows(
            PortTable::Udp6,
            qz_diag::ports::UDP6,
            &mut missing,
        ));
        let mut tcp = table_rows(PortTable::Tcp4, qz_diag::ports::TCP4, &mut missing);
        tcp.extend(table_rows(
            PortTable::Tcp6,
            qz_diag::ports::TCP6,
            &mut missing,
        ));
        let names = qz_winsys::process::names_by_pid().unwrap_or_default();
        let event_id = match protocol {
            PortProtocol::Udp => qz_diag::ports::UDP_EXHAUSTED,
            PortProtocol::Tcp => qz_diag::ports::TCP_EXHAUSTED,
        };
        let snapshot = qz_diag::ports::summarize(
            event_id,
            &udp,
            &tcp,
            |pid| names.get(&pid).map(|n| n.to_string_lossy().into_owned()),
            core_pid,
            &missing,
        );
        let top_program = snapshot
            .top
            .iter()
            .find(|p| match protocol {
                PortProtocol::Udp => p.udp > 0,
                PortProtocol::Tcp => p.tcp > 0,
            })
            .map(|p| p.program.clone())
            .filter(|p| p != qz_diag::ports::UNKNOWN);
        Ok(PortReport {
            top_program,
            event_data: qz_diag::ports::to_event_data(&snapshot),
        })
    }
}

/// System actions: DNS cache flush and boot time, from qz-winsys.
#[derive(Debug, Default)]
pub struct ProdSystem;

impl SystemActions for ProdSystem {
    fn flush_dns(&self) -> Result<(), String> {
        qz_winsys::dns::flush_resolver_cache_with_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())
    }

    fn boot_time_ms(&self) -> Option<i64> {
        let boot = qz_winsys::sysinfo::boot_time()?;
        let ms = boot.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis();
        i64::try_from(ms).ok()
    }
}

/// Network changes from qz-winsys's watcher, with its default debounce (1.5 s quiet, 10 s
/// ceiling): one notice per burst; the session adds its own short wait before checking again.
#[derive(Debug, Default)]
pub struct ProdNetwork;

impl NetworkEvents for ProdNetwork {
    fn watch(&self, tx: mpsc::UnboundedSender<()>) -> Result<Box<dyn Held>, String> {
        let watcher = qz_winsys::netchange::NetworkWatcher::start(
            qz_winsys::netchange::DebounceConfig::default(),
            move |_| {
                let _ = tx.send(());
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(Box::new(watcher))
    }
}

/// qz-winsvc's strict installation directory check over [`INSTALL_MANIFEST`]: owners and
/// permissions of the listed files and the directories on the way, and no executable-type file
/// outside the manifest. Which optional files are present is looked at on every check.
#[derive(Debug)]
pub struct ProdInstall {
    layout: InstallLayout,
}

impl ProdInstall {
    /// The check for an installation.
    pub fn new(layout: &InstallLayout) -> Self {
        Self {
            layout: layout.clone(),
        }
    }
}

impl InstallCheck for ProdInstall {
    fn verify(&self) -> InstallVerdict {
        let owned = self.layout.checked_files();
        let files: Vec<&Path> = owned.iter().map(PathBuf::as_path).collect();
        match qz_winsvc::installdir::verify_install_dir_strict(&self.layout.install_dir, &files) {
            Ok(()) => InstallVerdict::Passed,
            Err(rejected) => InstallVerdict::Rejected(
                rejected
                    .findings
                    .iter()
                    .map(|f| (f.path.display().to_string(), f.problem.to_string()))
                    .collect(),
            ),
        }
    }
}

/// Console mode during development: the check is skipped, and says so.
#[derive(Debug, Default)]
pub struct ConsoleInstall;

impl InstallCheck for ConsoleInstall {
    fn verify(&self) -> InstallVerdict {
        InstallVerdict::Skipped(crate::install::SKIPPED_CONSOLE.to_owned())
    }
}

/// The production parts for an installation.
/// `console` (development only) skips the installation directory check; as a service it always runs.
pub fn production_deps(layout: &InstallLayout, console: bool) -> Result<Deps, crate::StartError> {
    use qz_proto::ServiceStartFailure as Why;
    let product = crate::product_id();
    let runner = ProdRunner::new(layout.core_exe.clone()).map_err(|e| {
        let why = match e {
            CoreFileError::Unreadable(_) => Why::CoreMissing,
            CoreFileError::Mismatch => Why::CoreMismatch,
        };
        crate::StartError::new(why, e.to_string())
    })?;
    let other = |e: String| crate::StartError::new(Why::Other, e);
    Ok(Deps {
        clock: Arc::new(qz_engine::SystemClock),
        runner: Arc::new(runner),
        controller: Arc::new(ProdControllers),
        probes: Arc::new(ProdProbes {
            product: product.clone(),
        }),
        subscriptions: Arc::new(ProdSubscriptions(
            qz_net::SubscriptionFetcher::new(&product).map_err(|e| other(e.to_string()))?,
        )),
        resolver: Arc::new(ProdResolver::default()),
        foreign: Arc::new(ProdForeign::default()),
        other_vpn: Arc::new(ProdVpn),
        rules: Arc::new(ProdRules(
            qz_net::RuleSetFetcher::new(&product).map_err(|e| other(e.to_string()))?,
        )),
        programs: Arc::new(ProdPrograms),
        ports: Arc::new(ProdPorts),
        system: Arc::new(ProdSystem),
        network: Arc::new(ProdNetwork),
        install: if console {
            Arc::new(ConsoleInstall)
        } else {
            Arc::new(ProdInstall::new(layout))
        },
        names: Arc::new(ProdNames),
        trial: Arc::new(ProdTrial),
    })
}

/// Loopback traffic for the self-test's trial run: a listener on 127.0.0.1 and an HTTP
/// `CONNECT` to it through the trial core's loopback inbound.
#[derive(Debug, Default)]
pub struct ProdTrial;

#[async_trait]
impl TrialTraffic for ProdTrial {
    async fn connect_through(&self, proxy_port: u16) -> Result<Box<dyn Held>, String> {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let target = listener.local_addr().map_err(|e| e.to_string())?.port();
        let mut client =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, proxy_port))
                .await
                .map_err(|e| e.to_string())?;
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .map_err(|e| e.to_string())?;
        let (accepted, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .map_err(|_| "回环连接没有在 5 秒内到达".to_owned())?
            .map_err(|e| e.to_string())?;
        Ok(Box::new((listener, client, accepted)))
    }
}

#[cfg(test)]
mod own_adapter_tests {
    use std::net::Ipv4Addr;

    use qz_winsys::vpn::{AdapterInfo, Ipv4Net, RouteInfo, Verdict, assess};

    fn adapter(luid: u64, name: &str, address: Ipv4Addr) -> AdapterInfo {
        AdapterInfo {
            luid,
            friendly_name: name.into(),
            description: "Example Tunnel Adapter".into(),
            if_type: 53,
            tunnel_type: 0,
            up: true,
            ipv4_metric: 5,
            ipv4_addresses: vec![address],
        }
    }

    fn default_routes(luid: u64) -> Vec<RouteInfo> {
        ["0.0.0.0/1", "128.0.0.0/1"]
            .iter()
            .map(|n| RouteInfo {
                luid,
                destination: Ipv4Net::parse(n).unwrap(),
                metric: 0,
            })
            .collect()
    }

    #[test]
    fn the_own_tunnel_is_not_another_vpn_while_connected() {
        let own = super::own_adapter();
        // The adapter the core creates: fixed name, address in the tunnel network.
        let ours = adapter(
            7,
            qz_config::constants::TUN_INTERFACE_NAME,
            Ipv4Addr::new(172, 30, 0, 1),
        );
        let a = assess(std::slice::from_ref(&ours), &default_routes(7), &own);
        assert_ne!(a.verdict, Verdict::OtherVpn);
        // Without the declaration it would have been reported.
        let a = assess(
            std::slice::from_ref(&ours),
            &default_routes(7),
            &qz_winsys::vpn::OwnAdapter::default(),
        );
        assert_eq!(a.verdict, Verdict::OtherVpn);
        // Another VPN's adapter still is.
        let theirs = adapter(8, "Example VPN", Ipv4Addr::new(10, 8, 0, 2));
        let a = assess(&[theirs], &default_routes(8), &own);
        assert_eq!(a.verdict, Verdict::OtherVpn);
    }
}

#[cfg(test)]
mod foreign_core_tests {
    use super::foreign_pids;

    #[test]
    fn cores_the_service_started_are_its_own() {
        let starts = |pid: u32| match pid {
            // Started after the service (pid 100, started at 1000).
            11 | 12 => Some(2000),
            // Started before the service: its parent id was reused by the service.
            13 => Some(500),
            _ => None,
        };
        let candidates = [(11, 100), (12, 100), (13, 100), (20, 300), (21, 100)];
        // 11 and 12: the service's (its connection core and a one-off check); 13: reused parent
        // id; 20: someone else's; 21: start time unreadable, parent decides (ours).
        assert_eq!(
            foreign_pids(&candidates, None, Some((100, Some(1000))), &starts),
            vec![13, 20]
        );
        // The running core is excluded by its pid even when its parent is unknown.
        assert_eq!(
            foreign_pids(&[(11, 999)], Some(11), Some((100, Some(1000))), &starts),
            Vec::<u32>::new()
        );
        // Service start time unknown: the parent id alone decides.
        assert_eq!(
            foreign_pids(&candidates, None, Some((100, None)), &starts),
            vec![20]
        );
        // No service found (the command-line self-test with the service stopped): every one
        // counts.
        assert_eq!(
            foreign_pids(&candidates, None, None, &starts),
            vec![11, 12, 13, 20, 21]
        );
    }
}

#[cfg(test)]
mod release_digest_tests {
    use super::{CoreFileError, ProdRunner};
    use crate::deps::CoreRunner;
    use qz_winsvc::Sha256Digest;

    fn file(dir: &std::path::Path, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.join("sing-box.exe");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn a_core_file_that_is_not_the_released_one_is_refused() {
        let dir = std::env::temp_dir().join(format!("qz-service-it-digest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = file(&dir, b"fake core program");
        let right = qz_winsvc::sha256_file(&path).unwrap();
        let wrong = Sha256Digest::from_hex(&"0".repeat(64)).unwrap();
        // The released value: accepted, and said so.
        let runner = ProdRunner::pinned(path.clone(), Some(right)).unwrap();
        assert!(runner.pinned_to_release());
        runner.integrity().unwrap();
        // Another value (the file was replaced before the service started): refused at once.
        assert_eq!(
            ProdRunner::pinned(path.clone(), Some(wrong)).unwrap_err(),
            CoreFileError::Mismatch
        );
        // Replaced while the service runs: the check says so.
        std::fs::write(&path, b"another program").unwrap();
        let e = runner.integrity().unwrap_err();
        assert!(e.contains("发布时"), "{e}");
        // Development build: pinned to what is found.
        let dev = ProdRunner::pinned(path.clone(), None).unwrap();
        assert!(!dev.pinned_to_release());
        // Missing.
        assert!(matches!(
            ProdRunner::pinned(dir.join("missing.exe"), None),
            Err(CoreFileError::Unreadable(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod start_failure_tests {
    #[test]
    fn a_missing_core_file_is_named() {
        let dir = std::env::temp_dir().join(format!("qz-service-it-nocore-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let layout = super::InstallLayout::new(&dir);
        let e = super::production_deps(&layout, true).err().unwrap();
        assert_eq!(e.1, qz_proto::ServiceStartFailure::CoreMissing, "{}", e.0);
        assert_eq!(e.1.code(), 101);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

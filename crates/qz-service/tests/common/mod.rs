//! Test harness: a service with fake core supervision, fake probes, a fake controller and fake
//! network parts, in a temporary data directory, behind a randomly named pipe, driven through
//! the real pipe client with protocol messages.
//!
//! Nothing here starts a real network core, creates an adapter or touches the system's network
//! settings.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use qz_engine::session::{ControllerReply, ControllerRequest, CoreConnection, SessionOptions};
use qz_engine::verify::{PROBE_ANSWER, ProbeError, ProbeTransport, ResolveResult};
use qz_proto::{
    ClientMessage, ErrorInfo, Event, Hello, PortProtocol, ProtocolVersion, Request, RequestId,
    Response, ServerMessage, StatusSnapshot,
};
use qz_service::deps::*;
use qz_service::{ClientLimits, RunningService, ServiceConfig};
use qz_winsvc::pipe::security::CLIENT_ACCESS_MASK;
use qz_winsvc::pipe::{
    ClientConnection, ConnectionLimits, LengthPrefixed, PipeClientConfig, PipeSecurity,
    ServerPolicy, connect,
};
use qz_winsvc::{Sid, current_user_sid};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

pub const PASSWORD_ONE: &str = "fake-password-one-0123";
pub const PASSWORD_TWO: &str = "fake-password-two-4567";
pub const PASSWORD_THREE: &str = "fake-password-three-89ab";
pub const SUB_TOKEN: &str = "faketokenabcdef0123456789xyz";
pub const EXIT_IP: &str = "203.0.113.50";
pub const REAL_IP: &str = "198.51.100.77";

pub fn link_one() -> String {
    format!("trojan://{PASSWORD_ONE}@203.0.113.10:443?sni=line-one.example.com#LineOne")
}
pub fn link_two() -> String {
    format!("trojan://{PASSWORD_TWO}@203.0.113.11:443?sni=line-two.example.com#LineTwo")
}
pub fn link_insecure() -> String {
    format!(
        "trojan://{PASSWORD_THREE}@203.0.113.12:443?allowInsecure=1&sni=line-three.example.com#LineThree"
    )
}
pub fn sub_url() -> String {
    format!("https://sub.example.com/{SUB_TOKEN}")
}

/// A well-formed (fake) rule-set file: magic, version, zlib header, padding.
pub fn fake_rule_set(fill: u8) -> Vec<u8> {
    let mut v = b"SRS\x01\x78\x9c".to_vec();
    v.resize(2048, fill);
    v
}

// ------------------------------------------------------------------------------------------
// The fake world
// ------------------------------------------------------------------------------------------

pub struct CoreCtl {
    pub exit: watch::Sender<Option<i32>>,
    pub logs: mpsc::Sender<String>,
    pub pid: u32,
}

#[derive(Default)]
pub struct World {
    pub check_fails: AtomicBool,
    pub check_calls: AtomicUsize,
    pub start_fails: AtomicBool,
    pub exit_on_start: AtomicBool,
    pub starts: AtomicUsize,
    pub cores: Mutex<Vec<Arc<CoreCtl>>>,
    pub selected: Mutex<Option<String>>,
    pub select_fails: AtomicBool,
    pub open_connections: Mutex<Vec<CoreConnection>>,
    pub closed: AtomicUsize,
    pub controller_secrets: Mutex<Vec<String>>,
    pub exit_ip: Mutex<String>,
    pub real_ip: Mutex<String>,
    pub probe_fails: AtomicBool,
    pub subscription: Mutex<Option<Result<Vec<u8>, FetchFailure>>>,
    pub fetches: AtomicUsize,
    pub foreign: AtomicBool,
    /// The other core's process id and path, when `foreign` is set.
    pub foreign_process: Mutex<Option<(u32, Option<String>)>>,
    pub vpn: Mutex<Option<String>>,
    pub programs: Mutex<Vec<(String, ProgramPlace)>>,
    pub ports_tx: Mutex<Option<mpsc::UnboundedSender<PortProtocol>>>,
    /// How long subscribing to and reading the port tables take (a hanging event log service).
    pub ports_delay: Mutex<Option<Duration>>,
    /// Reading the port tables fails.
    pub ports_fail: AtomicBool,
    /// How long the DNS cache flush takes.
    pub flush_delay: Mutex<Option<Duration>>,
    /// The core ignores the request to stop gracefully.
    pub stop_hangs: AtomicBool,
    /// A core with an unexpected file is started anyway (the file check fails).
    pub tamper_ignored: AtomicBool,
    /// A core given a configuration it cannot load keeps running (the exit check fails).
    pub broken_keeps_running: AtomicBool,
    /// Port-table reads made.
    pub port_reads: AtomicUsize,
    pub rules: Mutex<Vec<Result<RuleDownload, String>>>,
    pub resolved: Mutex<HashMap<String, Ipv4Addr>>,
    pub next_pid: AtomicU32,
    pub boot_ms: AtomicI64,
    pub flushes: AtomicUsize,
    pub network_tx: Mutex<Option<mpsc::UnboundedSender<()>>>,
    pub configs: Mutex<Vec<Vec<u8>>>,
    pub slow_hosts: Mutex<HashMap<String, Duration>>,
    pub install: Mutex<Option<InstallVerdict>>,
    pub versions: AtomicUsize,
    /// Lookups the fake resolver runs at once (qz-net has 8, with 4 kept for verification).
    pub resolver_slots: AtomicUsize,
    pub lookups_running: AtomicUsize,
    pub lookups_peak: AtomicUsize,
    pub batches: AtomicUsize,
    /// Identities (user SID, elevated) for the next connections; afterwards the test's own
    /// account, not elevated.
    pub identities: Mutex<std::collections::VecDeque<(String, bool)>>,
    /// AweSun as the fake system reports it.
    pub awesun: Mutex<Option<Vec<String>>>,
    /// Running programs (spelling, place) for the program-name checks.
    pub running: Mutex<Vec<(String, ProgramPlace)>>,
    /// The core file no longer matches.
    pub core_tampered: AtomicBool,
    /// The core file is checked against a value recorded when the program was built.
    pub core_released: AtomicBool,
    /// How long a rule-set download takes.
    pub rules_delay: Mutex<Option<Duration>>,
    /// How long the other-sing-box and other-VPN checks take.
    pub foreign_delay: Mutex<Option<Duration>>,
    pub vpn_delay: Mutex<Option<Duration>>,
    /// Controller secret of the last started configuration.
    pub core_secret: Mutex<Option<String>>,
    /// Every configuration a core was started with.
    pub started_configs: Mutex<Vec<Vec<u8>>>,
    /// Trial connections opened by the self-test.
    pub trial_connections: AtomicUsize,
    /// How long a started core takes to become ready.
    pub ready_delay: Mutex<Option<Duration>>,
    /// Text a failing core check repeats in its output (as a real core may quote a value).
    pub check_echo: Mutex<Option<String>>,
    /// A failing core check also quotes every password of the configuration.
    pub check_echo_passwords: AtomicBool,
    /// How long a core check takes.
    pub check_delay: Mutex<Option<Duration>>,
    /// How long an exit probe takes to answer.
    pub probe_delay: Mutex<Option<Duration>>,
}

impl World {
    pub fn new() -> Arc<Self> {
        let w = World::default();
        *w.exit_ip.lock().unwrap() = EXIT_IP.to_owned();
        *w.real_ip.lock().unwrap() = REAL_IP.to_owned();
        w.next_pid.store(4_000_000, Ordering::SeqCst);
        w.boot_ms.store(1_700_000_000_000, Ordering::SeqCst);
        w.resolver_slots.store(4, Ordering::SeqCst);
        Arc::new(w)
    }

    pub fn current_core(&self) -> Option<Arc<CoreCtl>> {
        self.cores.lock().unwrap().last().cloned()
    }

    /// Makes the running core exit unexpectedly.
    pub fn crash(&self) {
        if let Some(c) = self.current_core() {
            let _ = c.exit.send(Some(2));
        }
    }
}

struct FakeRunner(Arc<World>);

#[async_trait]
impl CoreRunner for FakeRunner {
    fn integrity(&self) -> Result<(), String> {
        if self.0.core_tampered.load(Ordering::SeqCst) {
            Err("changed".to_owned())
        } else {
            Ok(())
        }
    }

    fn pinned_to_release(&self) -> bool {
        self.0.core_released.load(Ordering::SeqCst)
    }

    async fn refuses_unexpected_file(&self) -> Result<(), String> {
        if self.0.tamper_ignored.load(Ordering::SeqCst) {
            Err("started anyway".to_owned())
        } else {
            Ok(())
        }
    }

    async fn version(&self) -> Result<String, String> {
        self.0.versions.fetch_add(1, Ordering::SeqCst);
        Ok("sing-box version 1.14.2".to_owned())
    }

    async fn check(&self, config: Zeroizing<Vec<u8>>) -> Result<CheckOutput, String> {
        self.0.check_calls.fetch_add(1, Ordering::SeqCst);
        // The configuration must be what qz-config emits: valid JSON.
        assert!(serde_json::from_slice::<serde_json::Value>(&config).is_ok());
        // Like the real core, a configuration with an unknown field is refused.
        if String::from_utf8_lossy(&config).contains("bogus_field") {
            return Ok(CheckOutput {
                exit_code: 1,
                output: vec!["FATAL decode config: unknown field bogus_field".to_owned()],
            });
        }
        self.0.configs.lock().unwrap().push(config.to_vec());
        let delay = *self.0.check_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        if self.0.check_fails.load(Ordering::SeqCst) {
            let mut echo = self
                .0
                .check_echo
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_default();
            // Like a real core quoting what it refuses: every password of the configuration.
            if self.0.check_echo_passwords.load(Ordering::SeqCst) {
                let v: serde_json::Value = serde_json::from_slice(&config).unwrap();
                for o in v["outbounds"].as_array().into_iter().flatten() {
                    if let Some(p) = o["password"].as_str() {
                        echo.push_str(&format!(" value {p} refused"));
                    }
                }
            }
            Ok(CheckOutput {
                exit_code: 1,
                output: vec![format!("FATAL decode config: unknown field {echo}")],
            })
        } else {
            Ok(CheckOutput::default())
        }
    }

    async fn start(&self, config: Zeroizing<Vec<u8>>) -> Result<Box<dyn RunningCore>, String> {
        self.0.starts.fetch_add(1, Ordering::SeqCst);
        let parsed: serde_json::Value = serde_json::from_slice(&config).unwrap_or_default();
        *self.0.core_secret.lock().unwrap() = parsed["experimental"]["clash_api"]["secret"]
            .as_str()
            .map(str::to_owned);
        self.0.started_configs.lock().unwrap().push(config.to_vec());
        if self.0.start_fails.load(Ordering::SeqCst) {
            return Err("无法启动连接：测试设定的失败".to_owned());
        }
        let (exit, exit_rx) = watch::channel(None);
        let (logs, logs_rx) = mpsc::channel(256);
        let ctl = Arc::new(CoreCtl {
            exit,
            logs,
            pid: self.0.next_pid.fetch_add(1, Ordering::SeqCst),
        });
        self.0.cores.lock().unwrap().push(ctl.clone());
        // Like a real core, one that cannot read its configuration ends at once.
        let unreadable = String::from_utf8_lossy(&config).contains("bogus_field")
            && !self.0.broken_keeps_running.load(Ordering::SeqCst);
        if self.0.exit_on_start.load(Ordering::SeqCst) || unreadable {
            let _ = ctl.exit.send(Some(1));
        } else {
            let _ = ctl
                .logs
                .try_send("+0000 2026-01-01 00:00:00 INFO sing-box started (0.01s)".to_owned());
        }
        Ok(Box::new(FakeCore {
            ready_delay: Arc::new(Mutex::new(*self.0.ready_delay.lock().unwrap())),
            stop_hangs: self.0.stop_hangs.load(Ordering::SeqCst),
            ctl,
            exit_rx,
            logs: Some(logs_rx),
        }))
    }
}

struct FakeCore {
    ready_delay: Arc<Mutex<Option<Duration>>>,
    stop_hangs: bool,
    ctl: Arc<CoreCtl>,
    exit_rx: watch::Receiver<Option<i32>>,
    logs: Option<mpsc::Receiver<String>>,
}

#[async_trait]
impl RunningCore for FakeCore {
    fn pid(&self) -> u32 {
        self.ctl.pid
    }

    fn take_logs(&mut self) -> Option<mpsc::Receiver<String>> {
        self.logs.take()
    }

    async fn wait_ready(&self, _timeout: Duration) -> Result<(), String> {
        let delay = *self.ready_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        if self.exit_rx.borrow().is_some() {
            Err("exited".to_owned())
        } else {
            Ok(())
        }
    }

    async fn wait_exit(&self) -> CoreExitInfo {
        let mut rx = self.exit_rx.clone();
        loop {
            if let Some(code) = *rx.borrow_and_update() {
                return CoreExitInfo { code: Some(code) };
            }
            if rx.changed().await.is_err() {
                return CoreExitInfo { code: None };
            }
        }
    }

    async fn stop(&self) -> Result<bool, String> {
        if self.stop_hangs {
            std::future::pending::<()>().await;
        }
        let _ = self.ctl.exit.send(Some(0));
        Ok(true)
    }

    fn kill_now(&self) {
        let _ = self.ctl.exit.send(Some(1));
    }
}

struct FakeControllers(Arc<World>);
struct FakeController(Arc<World>, String);

impl ControllerFactory for FakeControllers {
    fn client(&self, _port: u16, secret: &str) -> Result<Arc<dyn Controller>, String> {
        let mut s = self.0.controller_secrets.lock().unwrap();
        if !s.iter().any(|x| x == secret) {
            s.push(secret.to_owned());
        }
        Ok(Arc::new(FakeController(self.0.clone(), secret.to_owned())))
    }
}

#[async_trait]
impl Controller for FakeController {
    async fn perform(&self, request: &ControllerRequest) -> Result<ControllerReply, String> {
        match request {
            ControllerRequest::Select { line } => {
                if self.0.select_fails.load(Ordering::SeqCst) {
                    return Err("网络核心的控制接口拒绝了请求".to_owned());
                }
                *self.0.selected.lock().unwrap() = Some(line.as_str().to_owned());
                Ok(ControllerReply::Done)
            }
            ControllerRequest::ReadSelected => Ok(ControllerReply::Selected(
                self.0.selected.lock().unwrap().clone(),
            )),
            ControllerRequest::ListConnections => Ok(ControllerReply::Connections(
                self.0.open_connections.lock().unwrap().clone(),
            )),
            ControllerRequest::Close { .. } => {
                self.0.closed.fetch_add(1, Ordering::SeqCst);
                Ok(ControllerReply::Closed(true))
            }
        }
    }

    async fn ping(&self) -> Result<(), String> {
        // Like the real controller: only the secret of the running configuration is accepted.
        match self.0.core_secret.lock().unwrap().as_deref() {
            Some(s) if s != self.1 => Err("401".to_owned()),
            _ => Ok(()),
        }
    }
}

struct FakeProbes(Arc<World>);
struct FakeTransport(Arc<World>);

impl ProbeFactory for FakeProbes {
    fn transport(&self) -> Result<Arc<dyn ProbeTransport>, String> {
        Ok(Arc::new(FakeTransport(self.0.clone())))
    }
}

#[async_trait]
impl ProbeTransport for FakeTransport {
    async fn get(&self, url: &str, _accept: Option<&str>) -> Result<String, ProbeError> {
        if url.contains("cdn-cgi/trace") {
            let delay = *self.0.probe_delay.lock().unwrap();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            if self.0.probe_fails.load(Ordering::SeqCst) {
                return Err(ProbeError("请求超时".to_owned()));
            }
            return Ok(format!(
                "fl=1\nip={}\nts=1\n",
                self.0.exit_ip.lock().unwrap()
            ));
        }
        if url.contains("dns-query") {
            return Ok("{}".to_owned());
        }
        if url.contains("ipw.cn") || url.contains("ipip.net") {
            return Ok(self.0.real_ip.lock().unwrap().clone());
        }
        Ok("ok".to_owned())
    }

    async fn resolve(&self, _host: &str) -> ResolveResult {
        ResolveResult::of(vec![PROBE_ANSWER.to_owned()], Duration::from_millis(1))
    }
}

struct FakeSubscriptions(Arc<World>);

#[async_trait]
impl SubscriptionSource for FakeSubscriptions {
    async fn fetch(&self, _url: &str) -> Result<Downloaded, FetchFailure> {
        self.0.fetches.fetch_add(1, Ordering::SeqCst);
        match self.0.subscription.lock().unwrap().clone() {
            Some(Ok(body)) => Ok(Downloaded {
                body: Zeroizing::new(body),
                update_interval_hours: None,
            }),
            Some(Err(e)) => Err(e),
            None => Err(FetchFailure {
                code: qz_store::SubscriptionErrorCode::Network,
                detail: "无法连接到订阅服务器".to_owned(),
            }),
        }
    }
}

struct FakeResolver(Arc<World>);

#[async_trait]
impl ServerLookup for FakeResolver {
    /// Like qz-net's batch: at most `resolver_slots` lookups at once, one overall deadline; a name
    /// that never got a slot or was not answered in time is "out of time".
    async fn resolve_batch(&self, hosts: Vec<String>, within: Duration) -> Vec<(String, Lookup)> {
        let world = self.0.clone();
        world.batches.fetch_add(1, Ordering::SeqCst);
        let deadline = tokio::time::Instant::now() + within;
        // Names wait in line, in the order given, for one of the slots.
        let queue: Arc<Mutex<std::collections::VecDeque<usize>>> =
            Arc::new(Mutex::new((0..hosts.len()).collect()));
        let results: Arc<Mutex<Vec<Lookup>>> =
            Arc::new(Mutex::new(vec![Lookup::OutOfTime; hosts.len()]));
        let hosts = Arc::new(hosts);
        let mut workers = Vec::new();
        for _ in 0..world.resolver_slots.load(Ordering::SeqCst).max(1) {
            let (world, queue, results, hosts) =
                (world.clone(), queue.clone(), results.clone(), hosts.clone());
            workers.push(tokio::spawn(async move {
                loop {
                    if tokio::time::Instant::now() >= deadline {
                        return;
                    }
                    let Some(i) = queue.lock().unwrap().pop_front() else {
                        return;
                    };
                    let host = hosts[i].clone();
                    let now = world.lookups_running.fetch_add(1, Ordering::SeqCst) + 1;
                    world.lookups_peak.fetch_max(now, Ordering::SeqCst);
                    let delay = world.slow_hosts.lock().unwrap().get(&host).copied();
                    let answer = tokio::time::timeout_at(deadline, async {
                        if let Some(d) = delay {
                            tokio::time::sleep(d).await;
                        }
                        world.resolved.lock().unwrap().get(&host).copied()
                    })
                    .await;
                    world.lookups_running.fetch_sub(1, Ordering::SeqCst);
                    results.lock().unwrap()[i] = match answer {
                        Ok(Some(ip)) => Lookup::Resolved(vec![ip]),
                        Ok(None) => Lookup::Failed("服务器域名没有 IPv4 地址".to_owned()),
                        Err(_) => Lookup::OutOfTime,
                    };
                }
            }));
        }
        for w in workers {
            let _ = w.await;
        }
        let results = results.lock().unwrap().clone();
        hosts.iter().cloned().zip(results).collect()
    }
}

struct FakeForeign(Arc<World>);

impl ForeignCoreDetector for FakeForeign {
    fn foreign_core_running(&self, _own: Option<u32>) -> bool {
        let delay = *self.0.foreign_delay.lock().unwrap();
        if let Some(d) = delay {
            std::thread::sleep(d);
        }
        self.0.foreign.load(Ordering::SeqCst)
    }

    fn foreign_core_process(&self, _own: Option<u32>) -> Option<(u32, Option<String>)> {
        self.0.foreign_process.lock().unwrap().clone()
    }
}

struct FakeVpn(Arc<World>);

impl OtherVpnDetector for FakeVpn {
    fn check(&self) -> VpnCheck {
        let delay = *self.0.vpn_delay.lock().unwrap();
        if let Some(d) = delay {
            std::thread::sleep(d);
        }
        match self.0.vpn.lock().unwrap().clone() {
            Some(adapter) => VpnCheck::OtherVpn { adapter },
            None => VpnCheck::Clear,
        }
    }
}

struct FakeRules(Arc<World>);

#[async_trait]
impl RuleSource for FakeRules {
    async fn fetch_all(&self) -> Vec<Result<RuleDownload, String>> {
        let delay = *self.0.rules_delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        self.0
            .rules
            .lock()
            .unwrap()
            .iter()
            .map(|r| match r {
                Ok(d) => Ok(RuleDownload {
                    tag: d.tag.clone(),
                    bytes: d.bytes.clone(),
                }),
                Err(e) => Err(e.clone()),
            })
            .collect()
    }
}

struct FakePrograms(Arc<World>);

impl ProcessLister for FakePrograms {
    fn running_programs(&self) -> Result<Vec<(String, ProgramPlace)>, String> {
        Ok(self.0.programs.lock().unwrap().clone())
    }
}

struct FakePorts(Arc<World>);

impl PortMonitor for FakePorts {
    fn subscribe(&self, tx: mpsc::UnboundedSender<PortProtocol>) -> Result<Box<dyn Held>, String> {
        if let Some(d) = *self.0.ports_delay.lock().unwrap() {
            std::thread::sleep(d);
        }
        *self.0.ports_tx.lock().unwrap() = Some(tx);
        Ok(Box::new(()))
    }

    fn report(&self, _p: PortProtocol, _core: Option<u32>) -> Result<PortReport, String> {
        self.0.port_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(d) = *self.0.ports_delay.lock().unwrap() {
            std::thread::sleep(d);
        }
        if self.0.ports_fail.load(Ordering::SeqCst) {
            return Err("测试：读不了端口表".to_owned());
        }
        Ok(PortReport {
            top_program: Some("example.exe".to_owned()),
            event_data: serde_json::json!({ "event": 4266, "udp": 16000 }),
        })
    }
}

struct FakeSystem(Arc<World>);

impl SystemActions for FakeSystem {
    fn flush_dns(&self) -> Result<(), String> {
        self.0.flushes.fetch_add(1, Ordering::SeqCst);
        if let Some(d) = *self.0.flush_delay.lock().unwrap() {
            std::thread::sleep(d);
        }
        Err("测试：刷新失败".to_owned())
    }

    fn boot_time_ms(&self) -> Option<i64> {
        let ms = self.0.boot_ms.load(Ordering::SeqCst);
        (ms > 0).then_some(ms)
    }
}

struct FakeNetwork(Arc<World>);

impl NetworkEvents for FakeNetwork {
    fn watch(&self, tx: mpsc::UnboundedSender<()>) -> Result<Box<dyn Held>, String> {
        *self.0.network_tx.lock().unwrap() = Some(tx);
        Ok(Box::new(()))
    }
}

pub fn deps(world: &Arc<World>) -> Deps {
    Deps {
        clock: Arc::new(qz_engine::SystemClock),
        runner: Arc::new(FakeRunner(world.clone())),
        controller: Arc::new(FakeControllers(world.clone())),
        probes: Arc::new(FakeProbes(world.clone())),
        subscriptions: Arc::new(FakeSubscriptions(world.clone())),
        resolver: Arc::new(FakeResolver(world.clone())),
        foreign: Arc::new(FakeForeign(world.clone())),
        other_vpn: Arc::new(FakeVpn(world.clone())),
        rules: Arc::new(FakeRules(world.clone())),
        programs: Arc::new(FakePrograms(world.clone())),
        ports: Arc::new(FakePorts(world.clone())),
        system: Arc::new(FakeSystem(world.clone())),
        network: Arc::new(FakeNetwork(world.clone())),
        install: Arc::new(FakeInstall(world.clone())),
        names: Arc::new(FakeNames(world.clone())),
        trial: Arc::new(FakeTrial(world.clone())),
    }
}

struct FakeNames(Arc<World>);

impl ProgramNames for FakeNames {
    fn awesun(&self) -> Result<Option<Vec<String>>, String> {
        Ok(self.0.awesun.lock().unwrap().clone())
    }

    fn correct_case(&self, names: &[String]) -> Result<Vec<(String, String)>, String> {
        let running = self.0.running.lock().unwrap().clone();
        let mut out = Vec::new();
        for name in names {
            let spellings: Vec<&String> = running
                .iter()
                .map(|(n, _)| n)
                .filter(|n| n.eq_ignore_ascii_case(name) && *n != name)
                .collect();
            if let [one] = spellings.as_slice()
                && !names.contains(one)
            {
                out.push((name.clone(), (*one).clone()));
            }
        }
        Ok(out)
    }

    fn locations(&self, names: &[String]) -> Result<Vec<(String, NameState)>, String> {
        let running = self.0.running.lock().unwrap().clone();
        Ok(names
            .iter()
            .map(|name| {
                let state = running
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map_or(NameState::NotRunning, |(_, p)| NameState::Running(*p));
                (name.clone(), state)
            })
            .collect())
    }
}

// ------------------------------------------------------------------------------------------
// Service and client
// ------------------------------------------------------------------------------------------

static COUNTER: AtomicU32 = AtomicU32::new(0);

pub fn unique(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// The production DACL plus full control for the test user, owned by the test user.
fn test_sddl(me: &Sid) -> String {
    format!(
        "O:{me}D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})(A;;0x{CLIENT_ACCESS_MASK:x};;;IU)S:(ML;;NW;;;ME)"
    )
}

pub fn test_session() -> SessionOptions {
    SessionOptions {
        ready_timeout: Duration::from_secs(3),
        check_timeout: Duration::from_secs(3),
        verify_interval: Duration::from_secs(60),
        verify_retry: vec![
            Duration::from_millis(150),
            Duration::from_millis(150),
            Duration::from_millis(300),
        ],
        network_debounce: Duration::from_millis(50),
        restart_delays: vec![Duration::from_millis(150), Duration::from_millis(250)],
        restart_window: Duration::from_secs(60),
        unreachable_after: Duration::from_millis(400),
        alert_cooldown: Duration::from_millis(1),
        switch_timeout: Duration::from_secs(2),
        verify_timeout: Duration::from_secs(5),
    }
}

pub struct Harness {
    pub svc: Option<RunningService>,
    pub world: Arc<World>,
    pub pipe: String,
    pub dir: PathBuf,
    pub me: Sid,
}

pub fn config(dir: &std::path::Path, pipe: &str, me: &Sid) -> ServiceConfig {
    let bundled = dir.join("install-rules");
    std::fs::create_dir_all(&bundled).unwrap();
    std::fs::write(bundled.join("geoip-cn.srs"), fake_rule_set(1)).unwrap();
    std::fs::write(bundled.join("geosite-cn.srs"), fake_rule_set(2)).unwrap();
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let mut cfg = ServiceConfig::production(data, bundled);
    cfg.pipe_name = pipe.to_owned();
    cfg.pipe_security = PipeSecurity::Sddl(test_sddl(me));
    cfg.session = test_session();
    cfg.tick = Duration::from_millis(20);
    // All test connections come from one Windows account, so the per-account limit is raised
    // to the overall one (a test that checks the per-account limit sets it back).
    cfg.clients = ClientLimits {
        requests_per_second: 1000,
        request_burst: 1000,
        max_connections_per_account: ClientLimits::default().max_connections,
        ..ClientLimits::default()
    };
    cfg.foreign_check = Duration::from_millis(100);
    cfg.stop_wait = Duration::from_secs(10);
    cfg
}

impl Harness {
    pub async fn start() -> Harness {
        Self::start_with(|_| {}).await
    }

    pub async fn start_with(tune: impl FnOnce(&mut ServiceConfig)) -> Harness {
        Self::start_in(World::new(), tune).await
    }

    pub async fn start_in(world: Arc<World>, tune: impl FnOnce(&mut ServiceConfig)) -> Harness {
        let me = current_user_sid().unwrap();
        let dir = std::env::temp_dir().join(unique("qz-service-it"));
        std::fs::create_dir_all(&dir).unwrap();
        let pipe = format!(r"\\.\pipe\{}", unique("qz-service-test"));
        let mut cfg = config(&dir, &pipe, &me);
        cfg.identity = Some(identity_hook(world.clone()));
        tune(&mut cfg);
        let svc = qz_service::start(cfg, deps(&world)).await.unwrap();
        Harness {
            svc: Some(svc),
            world,
            pipe,
            dir,
            me,
        }
    }

    pub fn data(&self) -> PathBuf {
        self.dir.join("data")
    }

    pub async fn raw_client(&self) -> Client {
        let conn = connect(
            &PipeClientConfig {
                name: self.pipe.clone(),
                policy: ServerPolicy::owned_by(self.me.clone()),
                connect_timeout: Duration::from_secs(10),
                limits: ConnectionLimits {
                    max_frame_len: qz_proto::MAX_FRAME_LEN,
                    idle_timeout: Some(Duration::from_secs(60)),
                    io_timeout: Duration::from_secs(30),
                },
            },
            Arc::new(LengthPrefixed),
        )
        .await
        .unwrap();
        Client {
            conn,
            next: 0,
            events: Vec::new(),
            seen: Vec::new(),
        }
    }

    pub async fn client(&self) -> Client {
        let mut c = self.raw_client().await;
        match c.hello(qz_proto::PROTOCOL_VERSION.major).await {
            ServerMessage::Welcome(_) => {}
            other => panic!("handshake failed: {other:?}"),
        }
        c
    }

    pub async fn stop_within(mut self, limit: Duration) {
        if let Some(svc) = self.svc.take() {
            svc.stop_within(limit).await;
        }
    }

    pub async fn stop(mut self) {
        if let Some(svc) = self.svc.take() {
            svc.stop().await;
        }
        // The directory goes when the harness is dropped (see `Drop`).
    }
}

pub struct Client {
    pub conn: ClientConnection,
    next: u32,
    /// Events not yet consumed by `wait_event`.
    pub events: Vec<Event>,
    /// Every payload received, as text (for leak checks).
    pub seen: Vec<String>,
}

impl Client {
    pub async fn send_raw(&mut self, payload: &[u8]) {
        self.conn.send(payload).await.unwrap();
    }

    pub async fn send(&mut self, message: &ClientMessage) {
        let frame = message.to_frame().unwrap();
        self.conn.send(&frame[4..]).await.unwrap();
    }

    pub async fn recv(&mut self) -> Option<ServerMessage> {
        let frame = tokio::time::timeout(Duration::from_secs(20), self.conn.recv())
            .await
            .ok()?
            .ok()??;
        let text = std::str::from_utf8(&frame).unwrap().to_owned();
        self.seen.push(text.clone());
        Some(ServerMessage::from_json(&text).unwrap())
    }

    pub async fn hello(&mut self, major: u16) -> ServerMessage {
        self.send(&ClientMessage::Hello(Hello {
            protocol: ProtocolVersion { major, minor: 0 },
            client_version: "0.1.0-test".to_owned(),
        }))
        .await;
        self.recv().await.expect("an answer to hello")
    }

    pub async fn request(&mut self, request: Request) -> Result<Response, ErrorInfo> {
        self.next += 1;
        let id = RequestId(self.next);
        self.send(&ClientMessage::Request { id, request }).await;
        loop {
            match self.recv().await.expect("an answer") {
                ServerMessage::Response { id: got, response } if got == id => return Ok(response),
                ServerMessage::Failure {
                    id: Some(got),
                    error,
                } if got == id => return Err(error),
                ServerMessage::Event { event } => self.events.push(event),
                _ => {}
            }
        }
    }

    pub async fn ok(&mut self, request: Request) -> Response {
        match self.request(request.clone()).await {
            Ok(r) => r,
            Err(e) => panic!("{request:?} failed: {e:?}"),
        }
    }

    pub async fn status(&mut self) -> StatusSnapshot {
        match self.ok(Request::GetStatus).await {
            Response::Status { snapshot } => *snapshot,
            other => panic!("{other:?}"),
        }
    }

    /// Polls the status until `pred` holds.
    pub async fn wait_status(
        &mut self,
        what: &str,
        pred: impl Fn(&StatusSnapshot) -> bool,
    ) -> StatusSnapshot {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let s = self.status().await;
            if pred(&s) {
                return s;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}; last status {s:?}"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    /// Waits for an event matching `pred` (already received or arriving).
    pub async fn wait_event(&mut self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
        if let Some(pos) = self.events.iter().position(&pred) {
            return self.events.remove(pos);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!left.is_zero(), "timed out waiting for {what}");
            let frame = tokio::time::timeout(left, self.conn.recv()).await;
            let Ok(Ok(Some(frame))) = frame else {
                panic!("no event {what}");
            };
            let text = std::str::from_utf8(&frame).unwrap().to_owned();
            self.seen.push(text.clone());
            if let ServerMessage::Event { event } = ServerMessage::from_json(&text).unwrap() {
                if pred(&event) {
                    return event;
                }
                self.events.push(event);
            }
        }
    }

    /// Imports text in two steps, accepting everything (and allowing every insecure entry).
    pub async fn import_text(&mut self, text: &str) -> qz_proto::ImportResult {
        let preview = match self
            .ok(Request::PreviewImport {
                source: qz_proto::ImportSource::Text {
                    text: qz_proto::SecretText::new(text),
                },
            })
            .await
        {
            Response::ImportPreview { preview } => preview,
            other => panic!("{other:?}"),
        };
        let accept: Vec<u32> = preview
            .entries
            .iter()
            .filter(|e| e.rejection.is_none())
            .map(|e| e.index)
            .collect();
        let allow: Vec<u32> = preview
            .entries
            .iter()
            .filter(|e| e.insecure_tls)
            .map(|e| e.index)
            .collect();
        match self
            .ok(Request::ConfirmImport(qz_proto::ImportConfirmation {
                preview_id: preview.preview_id,
                accept,
                allow_insecure: allow,
                group_name: None,
            }))
            .await
        {
            Response::ImportResult { result } => result,
            other => panic!("{other:?}"),
        }
    }

    pub async fn lines(&mut self) -> qz_proto::LineList {
        match self.ok(Request::ListLines).await {
            Response::Lines { list } => list,
            other => panic!("{other:?}"),
        }
    }

    /// Imports two lines, selects the first and connects until checked.
    pub async fn connect_two(&mut self) -> (qz_proto::LineId, qz_proto::LineId) {
        let result = self
            .import_text(&format!("{}\n{}", link_one(), link_two()))
            .await;
        assert_eq!(result.added.len(), 2, "{result:?}");
        let (a, b) = (result.added[0].clone(), result.added[1].clone());
        self.ok(Request::SelectLine { line_id: a.clone() }).await;
        self.ok(Request::Connect).await;
        self.wait_status("connected and checked", |s| {
            s.stage == qz_proto::Stage::Connected
                && s.verification
                    .as_ref()
                    .is_some_and(|v| v.overall <= qz_proto::Verdict::Info)
        })
        .await;
        (a, b)
    }
}

impl Client {
    /// The next failure, skipping events.
    pub async fn next_failure(&mut self) -> (Option<RequestId>, ErrorInfo) {
        loop {
            match self.recv().await.expect("a message") {
                ServerMessage::Failure { id, error } => return (id, error),
                ServerMessage::Event { event } => self.events.push(event),
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

impl Harness {
    /// Simulates an unexpected exit (no orderly stop) and starts a new instance on the same
    /// data directory, behind a new pipe name.
    pub async fn crash_and_restart(&mut self) {
        let svc = self.svc.take().unwrap();
        drop(svc);
        // A dead service process takes its core with it (job object).
        self.world.kill_all_cores();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(self.data().join("running.marker").exists());
        let pipe = format!("{}-r{}", self.pipe, COUNTER.fetch_add(1, Ordering::SeqCst));
        let mut cfg = config(&self.dir, &pipe, &self.me);
        cfg.identity = Some(identity_hook(self.world.clone()));
        cfg.data_dir = self.data();
        self.svc = Some(qz_service::start(cfg, deps(&self.world)).await.unwrap());
        self.pipe = pipe;
    }
}

/// Tags of the line outbounds and endpoints in a configuration.
pub fn line_tags(config: &[u8]) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_slice(config).unwrap();
    let mut tags = Vec::new();
    for key in ["outbounds", "endpoints"] {
        for o in v[key].as_array().cloned().unwrap_or_default() {
            if let Some(t) = o["tag"].as_str()
                && qz_config::line_id_of_tag(t).is_some()
            {
                tags.push(t.to_owned());
            }
        }
    }
    tags
}

/// Activity messages of one kind, newest first.
pub async fn activity_messages(c: &mut Client, kind: qz_proto::ActivityKind) -> Vec<String> {
    match c
        .ok(Request::ListActivity {
            before: None,
            limit: 200,
            kinds: vec![kind],
        })
        .await
    {
        Response::Activity { page } => page.entries.into_iter().map(|e| e.message).collect(),
        other => panic!("{other:?}"),
    }
}

/// Waits until an activity entry of `kind` contains `text`.
pub async fn wait_activity_text(c: &mut Client, kind: qz_proto::ActivityKind, text: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if activity_messages(c, kind)
            .await
            .iter()
            .any(|m| m.contains(text))
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no {kind:?} activity containing {text}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

struct FakeInstall(Arc<World>);

impl InstallCheck for FakeInstall {
    fn verify(&self) -> InstallVerdict {
        self.0
            .install
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(InstallVerdict::Passed)
    }
}

/// An installation check that fails on the core file.
pub fn unsafe_install() -> InstallVerdict {
    InstallVerdict::Rejected(vec![(
        r"install\core\sing-box.exe".to_owned(),
        "不可信账户 S-1-5-32-545 有修改权限（0x2）".to_owned(),
    )])
}

impl World {
    /// Ends every fake core, as the death of the service process would.
    pub fn kill_all_cores(&self) {
        for core in self.cores.lock().unwrap().iter() {
            let _ = core.exit.send(Some(1));
        }
    }
}

impl Drop for Harness {
    /// Removes the temporary directory. A failed test keeps it (its path is printed) for a look.
    fn drop(&mut self) {
        if let Some(svc) = self.svc.take() {
            drop(svc);
            self.world.kill_all_cores();
        }
        if std::thread::panicking() {
            eprintln!("test data kept in {}", self.dir.display());
            return;
        }
        // Tasks of a dropped instance may still hold files for a moment.
        for _ in 0..100 {
            if std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        eprintln!("could not remove test data in {}", self.dir.display());
    }
}

impl Harness {
    /// Stops the service in order and starts a new instance on the same data directory.
    pub async fn restart(&mut self) {
        if let Some(svc) = self.svc.take() {
            svc.stop().await;
        }
        let pipe = format!("{}-s{}", self.pipe, COUNTER.fetch_add(1, Ordering::SeqCst));
        let mut cfg = config(&self.dir, &pipe, &self.me);
        cfg.identity = Some(identity_hook(self.world.clone()));
        cfg.data_dir = self.data();
        self.svc = Some(qz_service::start(cfg, deps(&self.world)).await.unwrap());
        self.pipe = pipe;
    }
}

impl Harness {
    /// Like [`Harness::restart`], with `servers.json` damaged in between.
    pub async fn restart_with_damaged_servers(&mut self) {
        if let Some(svc) = self.svc.take() {
            svc.stop().await;
        }
        std::fs::write(self.data().join("state").join("servers.json"), b"{ damaged").unwrap();
        let pipe = format!("{}-d{}", self.pipe, COUNTER.fetch_add(1, Ordering::SeqCst));
        let mut cfg = config(&self.dir, &pipe, &self.me);
        cfg.identity = Some(identity_hook(self.world.clone()));
        cfg.data_dir = self.data();
        self.svc = Some(qz_service::start(cfg, deps(&self.world)).await.unwrap());
        self.pipe = pipe;
    }
}

/// Gives each new connection the next queued identity, or the test's own account, not elevated
/// (so tests do not depend on whether they run elevated).
fn identity_hook(world: Arc<World>) -> qz_service::IdentityHook {
    qz_service::IdentityHook(Arc::new(move |mut real| {
        match world.identities.lock().unwrap().pop_front() {
            Some((sid, elevated)) => {
                real.user = qz_winsvc::Sid::parse(&sid).unwrap();
                real.elevated = elevated;
            }
            None => real.elevated = false,
        }
        real
    }))
}

/// A second Windows account (fake SID).
pub const OTHER_ACCOUNT: &str = "S-1-5-21-1000-2000-3000-1105";

impl Harness {
    /// A client that connects as `sid`.
    pub async fn client_as(&self, sid: &str, elevated: bool) -> Client {
        self.world
            .identities
            .lock()
            .unwrap()
            .push_back((sid.to_owned(), elevated));
        self.client().await
    }
}

impl Harness {
    /// Like [`Harness::restart`], with `between` run on the data directory while the service is
    /// stopped.
    pub async fn restart_with(&mut self, between: impl FnOnce(&std::path::Path)) {
        if let Some(svc) = self.svc.take() {
            svc.stop().await;
        }
        between(&self.data());
        let pipe = format!("{}-w{}", self.pipe, COUNTER.fetch_add(1, Ordering::SeqCst));
        let mut cfg = config(&self.dir, &pipe, &self.me);
        cfg.identity = Some(identity_hook(self.world.clone()));
        cfg.data_dir = self.data();
        self.svc = Some(qz_service::start(cfg, deps(&self.world)).await.unwrap());
        self.pipe = pipe;
    }
}

struct FakeTrial(Arc<World>);

#[async_trait]
impl TrialTraffic for FakeTrial {
    async fn connect_through(&self, _proxy_port: u16) -> Result<Box<dyn Held>, String> {
        self.0.trial_connections.fetch_add(1, Ordering::SeqCst);
        self.0
            .open_connections
            .lock()
            .unwrap()
            .push(qz_engine::session::CoreConnection {
                id: "4d2c9a6e-0b1f-4f3a-9c5d-7e8f9a0b1c2d".to_owned(),
                chains: vec!["selftesta".to_owned()],
            });
        Ok(Box::new(()))
    }
}

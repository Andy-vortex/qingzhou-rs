//! The session's view of the outside world: the core process ([`CoreHandle`]), the configuration
//! builder ([`Builder`]) and the line catalog ([`Catalog`]).
//!
//! The engine calls these synchronously while the session is locked, so nothing here blocks:
//! starting the core is handed to a task, and the configuration builder only reads the store and
//! the server addresses resolved beforehand (see [`resolve_servers`]).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use qz_config::{BuildOptions, ControllerEndpoint, ProgramRoute};
use qz_diag::{Sanitizer, SensitiveKind};
use qz_engine::session::{
    BuiltConfig, ConfigBuilder, ConfigText, CoreProcess, LineCatalog, SwitchMode as EMode,
};
use qz_node::{AddressPolicy, Host, NodeId};
use qz_store::{LineStatus, Store};
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};
use zeroize::Zeroizing;

use crate::deps::{CoreRunner, Lookup, RunningCore, ServerLookup};
use crate::util::{lock, random_secret};

/// Lines of core output kept to explain failures.
const TAIL_LINES: usize = 40;
/// The configuration builder accepts at most this many lines.
const MAX_LOADED: usize = qz_config::constants::MAX_LINES;

/// Where the core process is in its life.
#[derive(Clone)]
pub(crate) enum Phase {
    /// Never started in this session.
    Idle,
    /// Being started.
    Starting,
    /// Running.
    Running(Arc<dyn RunningCore>),
    /// Exited (or failed to start).
    Exited {
        /// Exit code, when known.
        code: Option<i32>,
    },
}

/// State shared by the core handle, the command executors and the tasks watching the process.
pub(crate) struct CoreShared {
    runner: Arc<dyn CoreRunner>,
    phase: Mutex<(u64, Phase)>,
    changed: watch::Sender<u64>,
    tail: Mutex<VecDeque<String>>,
    sink: Arc<dyn Fn(&str) + Send + Sync>,
    kick: Arc<Notify>,
    rt: Handle,
    sanitizer: Arc<Sanitizer>,
    install: Arc<crate::install::InstallGuard>,
    direct_programs: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
}

impl std::fmt::Debug for CoreShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreShared").finish_non_exhaustive()
    }
}

impl CoreShared {
    pub fn new(
        runner: Arc<dyn CoreRunner>,
        sink: Arc<dyn Fn(&str) + Send + Sync>,
        kick: Arc<Notify>,
        rt: Handle,
        sanitizer: Arc<Sanitizer>,
        install: Arc<crate::install::InstallGuard>,
        direct_programs: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    ) -> Arc<Self> {
        let (changed, _) = watch::channel(0);
        Arc::new(Self {
            runner,
            phase: Mutex::new((0, Phase::Idle)),
            changed,
            tail: Mutex::new(VecDeque::new()),
            sink,
            kick,
            rt,
            sanitizer,
            install,
            direct_programs,
        })
    }

    fn set(&self, generation: Option<u64>, phase: Phase) -> bool {
        let mut g = lock(&self.phase);
        if generation.is_some_and(|n| n != g.0) {
            return false;
        }
        g.0 = g.0.wrapping_add(1);
        g.1 = phase;
        drop(g);
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
        self.kick.notify_one();
        true
    }

    /// The current phase.
    pub fn phase(&self) -> Phase {
        lock(&self.phase).1.clone()
    }

    fn generation(&self) -> u64 {
        lock(&self.phase).0
    }

    /// Process id of the running core.
    pub fn pid(&self) -> Option<u32> {
        match self.phase() {
            Phase::Running(core) => Some(core.pid()),
            _ => None,
        }
    }

    fn push_tail(&self, line: &str) {
        let clean = crate::corelines::tail_line(line, &self.sanitizer, &(self.direct_programs)());
        let mut t = lock(&self.tail);
        t.push_back(clean);
        while t.len() > TAIL_LINES {
            t.pop_front();
        }
    }

    fn start(self: &Arc<Self>, config: &ConfigText) {
        lock(&self.tail).clear();
        let bytes = Zeroizing::new(config.0.as_bytes().to_vec());
        self.set(None, Phase::Starting);
        let generation = self.generation();
        let me = self.clone();
        self.rt.spawn(async move {
            match me.runner.start(bytes).await {
                Ok(mut core) => {
                    let logs = core.take_logs();
                    let core: Arc<dyn RunningCore> = Arc::from(core);
                    if !me.set(Some(generation), Phase::Running(core.clone())) {
                        // Disposed while starting.
                        core.kill_now();
                        return;
                    }
                    let running_generation = me.generation();
                    if let Some(mut logs) = logs {
                        let pump = me.clone();
                        me.rt.spawn(async move {
                            while let Some(line) = logs.recv().await {
                                pump.push_tail(&line);
                                (pump.sink)(&line);
                            }
                        });
                    }
                    let exit = core.wait_exit().await;
                    me.set(Some(running_generation), Phase::Exited { code: exit.code });
                }
                Err(e) => {
                    me.push_tail(&e);
                    me.set(Some(generation), Phase::Exited { code: None });
                }
            }
        });
    }

    /// Waits until the core is no longer being started. `Ok` with the process when it runs,
    /// `Err` with the exit code when it ended (or never started).
    pub async fn wait_started(&self) -> Result<Arc<dyn RunningCore>, Option<i32>> {
        let mut rx = self.changed.subscribe();
        loop {
            match self.phase() {
                Phase::Starting => {
                    if rx.changed().await.is_err() {
                        return Err(None);
                    }
                }
                Phase::Running(core) => return Ok(core),
                Phase::Exited { code } => return Err(code),
                Phase::Idle => return Err(None),
            }
        }
    }

    /// Stops the core (gracefully first). `Ok(true)` when it exited by itself.
    pub async fn stop(&self) -> Result<bool, String> {
        let mut rx = self.changed.subscribe();
        loop {
            let (generation, phase) = lock(&self.phase).clone();
            match phase {
                Phase::Starting => {
                    if rx.changed().await.is_err() {
                        return Ok(true);
                    }
                }
                Phase::Running(core) => {
                    let result = core.stop().await;
                    self.set(Some(generation), Phase::Exited { code: None });
                    return result;
                }
                Phase::Idle | Phase::Exited { .. } => return Ok(true),
            }
        }
    }

    /// Terminates the core at once (shutdown).
    pub fn kill_now(&self) {
        match self.phase() {
            Phase::Running(core) => core.kill_now(),
            Phase::Starting => {
                self.set(None, Phase::Exited { code: None });
            }
            _ => {}
        }
    }
}

/// The engine's core process.
#[derive(Debug, Clone)]
pub(crate) struct CoreHandle(pub Arc<CoreShared>);

impl CoreProcess for CoreHandle {
    fn is_running(&self) -> bool {
        matches!(self.0.phase(), Phase::Starting | Phase::Running(_))
    }

    fn exit_code(&self) -> Option<i32> {
        match self.0.phase() {
            Phase::Exited { code } => code,
            _ => None,
        }
    }

    fn start(&mut self, config: &ConfigText) -> Result<(), String> {
        // Checked again right before every start: an unsafe installation never runs the core.
        if !self.0.install.verify() {
            return Err(crate::install::UNSAFE.to_owned());
        }
        self.0.start(config);
        Ok(())
    }

    fn recent_output(&self) -> String {
        lock(&self.0.tail)
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Server addresses resolved before connecting, by domain.
pub(crate) type Resolved = Arc<Mutex<HashMap<String, Ipv4Addr>>>;

/// The endpoint of the controller in the configuration built last (which is the one the
/// running core uses: building only happens right before starting).
pub(crate) type EndpointSlot = Arc<Mutex<Option<ControllerEndpoint>>>;

/// Ready lines in display order.
pub(crate) fn ready_lines(store: &Store) -> Vec<qz_store::LineView> {
    store
        .lines()
        .into_iter()
        .filter(|l| l.status == LineStatus::Ready)
        .collect()
}

/// The server address the engine compares exits with, when known.
pub(crate) fn server_ip(host: &Host, resolved: &HashMap<String, Ipv4Addr>) -> Option<Ipv4Addr> {
    match host {
        Host::Ip(IpAddr::V4(v4)) => Some(*v4),
        Host::Ip(IpAddr::V6(_)) => None,
        Host::Domain(d) => resolved.get(d.as_str()).copied(),
    }
}

/// Registers what must be hidden in logs for the given lines: server names and addresses and
/// every secret. One sanitizer group per line.
pub(crate) fn register_line_secrets(
    store: &Store,
    sanitizer: &Sanitizer,
    resolved: &HashMap<String, Ipv4Addr>,
) {
    for view in store.lines() {
        let Ok(node) = store.node(&view.id) else {
            continue;
        };
        let mut entries: Vec<(SensitiveKind, String)> = Vec::new();
        let host = &node.spec.server().host;
        entries.push((SensitiveKind::Server, host.to_config_string()));
        if let Some(ip) = server_ip(host, resolved) {
            entries.push((SensitiveKind::Server, ip.to_string()));
        }
        let node_username = match &node.spec {
            qz_node::NodeSpec::OpenVpn(o) => o.login.as_ref().map(|l| l.username.clone()),
            _ => None,
        };
        let (_, bag) = node.split();
        for slot in bag.slots() {
            if let Some(secret) = bag.get(slot) {
                entries.push((SensitiveKind::Secret, secret.expose().to_owned()));
            }
        }
        if let Some(name) = node_username.filter(|n| !n.is_empty()) {
            entries.push((SensitiveKind::User, name));
        }
        sanitizer.set_group(&format!("line-{}", view.id.as_str()), entries);
    }
}

/// Why a server name has no address this time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unresolved {
    /// The name cannot be resolved; the text says why.
    Failed(String),
    /// Time ran out before it was answered: nothing is known about the name.
    OutOfTime,
}

/// Names without an address after the last resolution, and why.
pub(crate) type UnresolvedMap = Arc<Mutex<HashMap<String, Unresolved>>>;

/// What resolving the servers before connecting found.
#[derive(Debug, Default)]
pub(crate) struct ResolveReport {
    /// Names that cannot be resolved and have no earlier address, with the reason.
    pub failed: Vec<(String, String)>,
    /// Names not answered in time that have no earlier address.
    pub timed_out: Vec<String>,
    /// Names without an answer this time that kept the address they last resolved to.
    pub fallback: Vec<String>,
}

/// Resolves the server names of the given lines (all ready lines when `only` is `None`) in one
/// batch within `limit` (qz-net queues them for its lookup slots) and records the results.
///
/// A name that resolved is kept in memory and on disk. A name that did not, whether it failed
/// or ran out of time, falls back to the address it last resolved to (in memory, else on
/// disk). Only when there is none is the line unusable this time, and the reason recorded in
/// `unresolved` distinguishes "cannot be resolved" from "not answered in time". If a fallback
/// address no longer works, the line fails like any unreachable server; nothing loops.
pub(crate) async fn resolve_servers(
    store: &Store,
    resolver: &Arc<dyn ServerLookup>,
    resolved: &Resolved,
    unresolved: &UnresolvedMap,
    only: Option<&[NodeId]>,
    limit: std::time::Duration,
) -> ResolveReport {
    let mut names: Vec<String> = Vec::new();
    for view in ready_lines(store) {
        if only.is_some_and(|ids| !ids.contains(&view.id)) {
            continue;
        }
        if let Host::Domain(d) = &view.profile.spec.server().host
            && !names.iter().any(|n| n == d.as_str())
        {
            names.push(d.as_str().to_owned());
        }
    }
    let mut report = ResolveReport::default();
    if names.is_empty() {
        return report;
    }
    let mut outcomes = resolver.resolve_batch(names.clone(), limit).await;
    // A name the resolver did not report on counts as not answered in time.
    for name in &names {
        if !outcomes.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            outcomes.push((name.clone(), Lookup::OutOfTime));
        }
    }
    for (name, outcome) in outcomes {
        let Some(name) = names
            .iter()
            .find(|n| n.eq_ignore_ascii_case(&name))
            .cloned()
        else {
            continue;
        };
        let miss = match outcome {
            Lookup::Resolved(ips) => match ips.first() {
                Some(ip) => {
                    lock(resolved).insert(name.clone(), *ip);
                    lock(unresolved).remove(&name);
                    // Kept on disk as the fallback for a later miss (after a restart too).
                    let _ = store.save_server_address(&name, *ip);
                    continue;
                }
                None => Unresolved::Failed(crate::text::NO_USABLE_ADDRESS.to_owned()),
            },
            Lookup::Failed(why) => Unresolved::Failed(why),
            Lookup::OutOfTime => Unresolved::OutOfTime,
        };
        if fall_back(store, resolved, &name) {
            lock(unresolved).remove(&name);
            report.fallback.push(name);
            continue;
        }
        match &miss {
            Unresolved::Failed(why) => report.failed.push((name.clone(), why.clone())),
            Unresolved::OutOfTime => report.timed_out.push(name.clone()),
        }
        lock(unresolved).insert(name, miss);
    }
    report
}

/// Uses the address `name` last resolved to; `false` when there is none.
fn fall_back(store: &Store, resolved: &Resolved, name: &str) -> bool {
    let mut cache = lock(resolved);
    if cache.contains_key(name) {
        return true;
    }
    match store.server_address(name) {
        Some(ip) => {
            cache.insert(name.to_owned(), ip);
            true
        }
        None => false,
    }
}

/// A program cut off because its line is not available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockedProgram {
    pub program: String,
    pub line_id: String,
    pub line_name: String,
    /// One phrase for the user.
    pub reason: String,
}

/// Whether a program's line can be used now, and if not why, for the routing view and for the
/// configuration builder. `None`: usable as far as the store and the last resolution know.
pub(crate) fn program_line_problem(
    store: &Store,
    unresolved: &UnresolvedMap,
    id: &NodeId,
) -> Option<(qz_proto::ProgramLineStatus, String)> {
    use qz_proto::ProgramLineStatus as P;
    let Some(view) = store.line(id) else {
        return Some((P::Deleted, crate::text::LINE_DELETED_REASON.to_owned()));
    };
    match &view.status {
        LineStatus::MissingSecrets | LineStatus::MissingLogin | LineStatus::Invalid(_) => Some((
            P::Unavailable,
            unavailable_reason_for(Some(&view.status)).to_owned(),
        )),
        LineStatus::Ready => {
            let Host::Domain(d) = &view.profile.spec.server().host else {
                return None;
            };
            match lock(unresolved).get(d.as_str()) {
                Some(Unresolved::Failed(_)) => {
                    Some((P::Unavailable, crate::text::SERVER_UNRESOLVABLE.to_owned()))
                }
                Some(Unresolved::OutOfTime) => {
                    Some((P::Unavailable, crate::text::SERVER_NOT_IN_TIME.to_owned()))
                }
                None => None,
            }
        }
    }
}

/// Why a program's chosen line is not in the configuration.
fn unavailable_reason(store: &Store, id: &NodeId) -> &'static str {
    unavailable_reason_for(store.line(id).map(|v| v.status).as_ref())
}

/// Why a pinned line is not in the configuration, from its stored status (`None`: no such line).
pub(crate) fn unavailable_reason_for(status: Option<&LineStatus>) -> &'static str {
    match status {
        None => "线路已不存在",
        Some(LineStatus::MissingSecrets) => "线路缺少密钥",
        Some(LineStatus::MissingLogin) => "线路还没有填账号密码",
        Some(LineStatus::Invalid(_)) => "线路参数无效",
        Some(LineStatus::Ready) => "线路没有装入（服务器地址未解析或超出可装入的数量）",
    }
}

/// A configuration and what went into it.
#[derive(Debug)]
pub(crate) struct Built {
    /// Bytes for the core's standard input.
    pub bytes: Vec<u8>,
    /// Lines loaded behind the selector (Single: only the chosen one).
    pub loaded: Vec<String>,
    /// Programs cut off because their line is not available.
    pub blocked: Vec<BlockedProgram>,
}

/// Builds configurations from the store.
pub(crate) struct Builder {
    pub store: Arc<Store>,
    pub resolved: Resolved,
    pub unresolved: UnresolvedMap,
    pub rules_dir: String,
    pub endpoint: EndpointSlot,
    pub sanitizer: Arc<Sanitizer>,
    /// Where notes about cut-off programs go (none for trial builds).
    pub events: Option<Arc<qz_diag::EventLog>>,
    /// Checks the program lists against the running programs before each start (none for
    /// trial builds).
    pub programs: Option<ProgramChecker>,
    /// Where the parameters of the lines loaded into the last real configuration are recorded
    /// (none for trial builds).
    pub loaded: Option<LoadedDigests>,
}

/// For each line loaded into the running configuration: a digest of its parameters and secrets
/// as they were when the configuration was built.
pub(crate) type LoadedDigests = Arc<Mutex<HashMap<String, [u8; 32]>>>;

/// A digest of everything about a line that goes into a configuration: its stored profile (all
/// parameters), its secrets and the consent to skip certificate checks. Never shown or stored.
///
/// For a server given by domain name, the address it is known to resolve to is part of it: the one
/// in the service's resolution cache, else the one kept on disk ([`known_address`]). No new
/// lookup is made for it.
pub(crate) fn line_digest(store: &Store, resolved: &Resolved, id: &NodeId) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let view = store.line(id)?;
    let node = store.node(id).ok()?;
    let mut h = Sha256::new();
    h.update(serde_json::to_vec(&view.profile.spec).ok()?);
    match known_address(store, resolved, &view.profile.spec.server().host) {
        Some(ip) => h.update(ip.octets()),
        None => h.update([0u8; 1]),
    }
    for (slot, secret) in qz_node::secret_values(&node.spec) {
        h.update(slot.key().as_bytes());
        h.update((secret.len() as u64).to_le_bytes());
        h.update(secret.expose().as_bytes());
    }
    h.update([u8::from(view.insecure_confirmed)]);
    Some(h.finalize().into())
}

/// The address a domain server is known to resolve to now: the resolution cache, else the address
/// kept on disk. `None` for an IP server or a name never resolved.
pub(crate) fn known_address(
    store: &Store,
    resolved: &Resolved,
    host: &Host,
) -> Option<std::net::Ipv4Addr> {
    let Host::Domain(d) = host else {
        return None;
    };
    let cached = lock(resolved).get(d.as_str()).copied();
    cached.or_else(|| store.server_address(d.as_str()))
}

/// What the program check before a start found; the hub reports it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ProgramNote {
    /// Names whose spelling was changed to the running one, as (old, new).
    pub corrected: Vec<(String, String)>,
    /// Names left out of this configuration: running from the Windows directory or a
    /// network location.
    pub skipped: Vec<(String, crate::deps::ProgramPlace)>,
    /// Names now found running on a local disk (their location is checked).
    pub verified: Vec<String>,
    /// Set by a configuration build instead of the program check: the programs it cut off
    /// (possibly none).
    pub blocked: Option<Vec<BlockedProgram>>,
}

/// See [`Builder::programs`].
#[derive(Clone)]
pub(crate) struct ProgramChecker {
    pub names: Arc<dyn crate::deps::ProgramNames>,
    pub notes: tokio::sync::mpsc::UnboundedSender<ProgramNote>,
}

impl std::fmt::Debug for ProgramChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProgramChecker")
    }
}

impl ProgramChecker {
    /// Corrects the spelling of listed names to the running one (stored), and returns the
    /// names to leave out of this configuration. Failures of the checks leave everything as
    /// it is.
    fn run(&self, store: &Store) -> Vec<String> {
        let mut note = ProgramNote::default();
        let snapshot = store.routing();
        let mut routing = snapshot.routing.clone();
        let mut names: Vec<String> = routing.direct_programs.clone();
        names.extend(routing.program_lines.iter().map(|p| p.program.clone()));
        if let Ok(corrections) = self.names.correct_case(&names) {
            for (old, new) in corrections {
                if old == new {
                    continue;
                }
                for p in &mut routing.direct_programs {
                    if *p == old {
                        p.clone_from(&new);
                    }
                }
                for p in &mut routing.program_lines {
                    if p.program == old {
                        p.program.clone_from(&new);
                    }
                }
                note.corrected.push((old, new));
            }
            if !note.corrected.is_empty() {
                dedup_ignoring_case(&mut routing);
                if store
                    .set_routing(Some(snapshot.revision), routing.clone())
                    .is_err()
                {
                    // Changed meanwhile, or refused: this start uses the stored lists.
                    note.corrected.clear();
                    routing = store.routing().routing;
                }
            }
        }
        let mut names: Vec<String> = routing.direct_programs.clone();
        names.extend(routing.program_lines.iter().map(|p| p.program.clone()));
        let mut skip = Vec::new();
        if let Ok(found) = self.names.locations(&names) {
            for (name, state) in found {
                match state {
                    crate::deps::NameState::Running(
                        place @ (crate::deps::ProgramPlace::Windows
                        | crate::deps::ProgramPlace::Network),
                    ) => {
                        skip.push(name.clone());
                        note.skipped.push((name, place));
                    }
                    crate::deps::NameState::Running(crate::deps::ProgramPlace::Local) => {
                        note.verified.push(name);
                    }
                    _ => {}
                }
            }
        }
        let _ = self.notes.send(note);
        skip
    }
}

/// Removes later entries that equal an earlier one ignoring case, on both lists.
fn dedup_ignoring_case(routing: &mut qz_store::Routing) {
    let mut seen: Vec<String> = Vec::new();
    routing.direct_programs.retain(|p| {
        let key = p.to_lowercase();
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
    routing.program_lines.retain(|p| {
        let key = p.program.to_lowercase();
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
}

impl std::fmt::Debug for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Builder").finish_non_exhaustive()
    }
}

/// A free port on the loopback interface (bound and released at once).
pub(crate) fn free_loopback_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "无法为连接找到空闲的本机端口".to_owned())?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|_| "无法为连接找到空闲的本机端口".to_owned())
}

impl Builder {
    fn endpoint(&self) -> Result<ControllerEndpoint, String> {
        let port = free_loopback_port()?;
        let secret = random_secret().ok_or_else(|| "无法取得系统随机数".to_owned())?;
        self.sanitizer
            .set_group("controller", [(SensitiveKind::Secret, secret.clone())]);
        let endpoint = ControllerEndpoint { port, secret };
        *lock(&self.endpoint) = Some(endpoint.clone());
        Ok(endpoint)
    }

    /// The configuration for `line` in `mode`, with this rules directory and controller.
    ///
    /// Lines are taken in this order until the configuration's limit: the chosen line, the lines
    /// programs are pinned to, then the rest in list order (Single: only the first two groups).
    /// A program whose line does not end up in the configuration (gone, unusable, unresolved,
    /// over the limit) is cut off instead of falling back to the chosen line.
    pub fn build_with(
        &self,
        line: &str,
        mode: EMode,
        rules_dir: &str,
        endpoint: ControllerEndpoint,
        skip: &[String],
    ) -> Result<Built, String> {
        let ready = ready_lines(&self.store);
        let Some(selected) = ready.iter().find(|v| v.id.as_str() == line) else {
            return Err(self
                .store
                .lines()
                .iter()
                .find(|v| v.id.as_str() == line)
                .map_or(crate::text::LINE_UNUSABLE, |v| {
                    crate::text::line_unusable(&v.status)
                })
                .to_owned());
        };
        let mut routing = self.store.routing().routing;
        routing.direct_programs.retain(|p| !skip.contains(p));
        routing.program_lines.retain(|p| !skip.contains(&p.program));
        let config_mode = match mode {
            EMode::Hot => qz_config::SwitchMode::Hot,
            EMode::Single => qz_config::SwitchMode::Single,
        };
        let pinned =
            |v: &&qz_store::LineView| routing.program_lines.iter().any(|p| p.line_id == v.id);
        let mut wanted: Vec<&qz_store::LineView> = vec![selected];
        wanted.extend(ready.iter().filter(|v| v.id != selected.id && pinned(v)));
        if config_mode == qz_config::SwitchMode::Hot {
            // OpenVPN lines connect as soon as the core loads them, and servers often allow one
            // session per account: only the ones in use are loaded. Switching to another one
            // restarts the core.
            wanted.extend(ready.iter().filter(|v| {
                v.id != selected.id
                    && !pinned(v)
                    && v.profile.spec.protocol() != qz_node::Protocol::OpenVpn
            }));
        }
        let resolved = lock(&self.resolved).clone();
        let policy = AddressPolicy::default();
        let mut lines = Vec::new();
        for view in wanted {
            if lines.len() >= MAX_LOADED {
                break;
            }
            let is_selected = view.id == selected.id;
            let built = (|| -> Result<qz_config::Line, String> {
                let node = self.store.node(&view.id).map_err(|e| e.to_string())?;
                let tag = qz_config::line_tag(view.id.as_str()).map_err(|e| e.to_string())?;
                let resolved_ip = match &node.spec.server().host {
                    Host::Domain(d) => {
                        Some(resolved.get(d.as_str()).copied().ok_or_else(|| {
                            match lock(&self.unresolved).get(d.as_str()) {
                                Some(Unresolved::OutOfTime) => {
                                    crate::text::resolve_not_in_time(view.name())
                                }
                                Some(Unresolved::Failed(why)) => {
                                    crate::text::resolve_failed_line(view.name(), why)
                                }
                                None => crate::text::resolve_failed_line(view.name(), "-"),
                            }
                        })?)
                    }
                    _ => None,
                };
                qz_config::line_from_node(
                    &node,
                    &tag,
                    resolved_ip,
                    &policy,
                    view.insecure_confirmed,
                )
                .map_err(|e| e.to_string())
            })();
            match built {
                Ok(l) => lines.push(l),
                Err(e) if is_selected => return Err(e),
                Err(_) => {}
            }
        }
        let selected_tag = qz_config::line_tag(selected.id.as_str()).map_err(|e| e.to_string())?;
        let loaded_tags: Vec<String> = lines.iter().map(|l| l.tag.clone()).collect();
        let mut blocked = Vec::new();
        let program_routes = routing
            .program_lines
            .iter()
            .map(|p| match qz_config::line_tag(p.line_id.as_str()) {
                Ok(tag) if loaded_tags.contains(&tag) => ProgramRoute::line(p.program.clone(), tag),
                _ => {
                    let name = self
                        .store
                        .line(&p.line_id)
                        .map_or_else(|| p.line_id.as_str().to_owned(), |v| v.name().to_owned());
                    let reason = program_line_problem(&self.store, &self.unresolved, &p.line_id)
                        .map_or_else(
                            || unavailable_reason(&self.store, &p.line_id).to_owned(),
                            |(_, why)| why,
                        );
                    blocked.push(BlockedProgram {
                        program: p.program.clone(),
                        line_id: p.line_id.as_str().to_owned(),
                        line_name: name,
                        reason,
                    });
                    ProgramRoute::blocked(p.program.clone())
                }
            })
            .collect();
        let mut options = BuildOptions::new(lines, selected_tag.clone(), rules_dir);
        options.mode = config_mode;
        options.controller = Some(endpoint);
        options.direct_programs = routing.direct_programs.clone();
        options.program_routes = program_routes;
        let bytes = qz_config::build_and_emit(&options)
            .map_err(|e| emit_error_text(&e, self.events.as_deref()))?;
        let loaded = match config_mode {
            qz_config::SwitchMode::Hot => loaded_tags
                .iter()
                .filter_map(|t| qz_config::line_id_of_tag(t).map(str::to_owned))
                .collect(),
            qz_config::SwitchMode::Single => vec![selected.id.as_str().to_owned()],
        };
        Ok(Built {
            bytes,
            loaded,
            blocked,
        })
    }
}

impl ConfigBuilder for Builder {
    fn build(&mut self, line: &qz_engine::LineId, mode: EMode) -> Result<BuiltConfig, String> {
        let endpoint = self.endpoint()?;
        let skip = match &self.programs {
            Some(checker) => checker.run(&self.store),
            None => Vec::new(),
        };
        let built = self.build_with(line.as_str(), mode, &self.rules_dir, endpoint, &skip)?;
        if let Some(record) = &self.loaded {
            let digests = built
                .loaded
                .iter()
                .filter_map(|id| {
                    let node = NodeId::parse(id).ok()?;
                    Some((id.clone(), line_digest(&self.store, &self.resolved, &node)?))
                })
                .collect();
            *lock(record) = digests;
        }
        if let Some(events) = &self.events {
            for b in &built.blocked {
                let _ = events.write(
                    crate::activity::kinds::SETTINGS,
                    &crate::text::program_blocked(&b.program, &b.line_name, &b.reason),
                    None,
                    qz_diag::EventLevel::Warn,
                );
            }
        }
        // The hub raises one alert for the cut-off programs (once per connection and content).
        if let Some(checker) = &self.programs {
            let _ = checker.notes.send(ProgramNote {
                blocked: Some(built.blocked.clone()),
                ..ProgramNote::default()
            });
        }
        let text = String::from_utf8(built.bytes)
            .map(ConfigText)
            .map_err(|_| "生成的配置不是 UTF-8".to_owned())?;
        Ok(BuiltConfig {
            text,
            loaded: built
                .loaded
                .into_iter()
                .map(qz_engine::LineId::new)
                .collect(),
        })
    }
}

/// The engine's line catalog: ready lines from the store.
pub(crate) struct Catalog(pub Arc<Store>);

impl std::fmt::Debug for Catalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Catalog")
    }
}

impl LineCatalog for Catalog {
    fn usable_lines(&self) -> Vec<qz_engine::LineId> {
        ready_lines(&self.0)
            .into_iter()
            .map(|v| qz_engine::LineId::new(v.id.as_str()))
            .collect()
    }

    fn line_name(&self, line: &qz_engine::LineId) -> Option<String> {
        let id = NodeId::parse(line.as_str()).ok()?;
        self.0.line(&id).map(|v| v.name().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_a_pinned_line_is_missing_is_named() {
        assert_eq!(unavailable_reason_for(None), "线路已不存在");
        assert_eq!(
            unavailable_reason_for(Some(&LineStatus::MissingSecrets)),
            "线路缺少密钥"
        );
        assert_eq!(
            unavailable_reason_for(Some(&LineStatus::MissingLogin)),
            "线路还没有填账号密码"
        );
        assert_eq!(
            unavailable_reason_for(Some(&LineStatus::Invalid("x".to_owned()))),
            "线路参数无效"
        );
        assert!(unavailable_reason_for(Some(&LineStatus::Ready)).contains("没有装入"));
        // The activity sentence names the program, the line and the reason.
        let text = crate::text::program_blocked("example.exe", "线路甲", "线路缺少密钥");
        assert!(
            text.contains("example.exe") && text.contains("线路甲") && text.contains("缺少密钥")
        );
    }
}

/// The text a user sees when a configuration cannot be produced. The builder's own refusals are
/// written for users already; the validator's findings are technical (they name outbounds,
/// selectors and rule sets and only occur when the builder is wrong), so they go to the event
/// log as data for developers, and the user gets one plain sentence.
pub(crate) fn emit_error_text(
    e: &qz_config::EmitError,
    events: Option<&qz_diag::EventLog>,
) -> String {
    match e {
        qz_config::EmitError::Build(build) => build.to_string(),
        qz_config::EmitError::Rejected(rejected) => {
            if let Some(events) = events {
                let _ = events.write(
                    crate::activity::kinds::SETTINGS,
                    crate::text::CONFIG_REJECTED,
                    Some(serde_json::json!({ "problems": rejected.problems })),
                    qz_diag::EventLevel::Danger,
                );
            }
            crate::text::CONFIG_REJECTED.to_owned()
        }
    }
}

#[cfg(test)]
mod emit_error_tests {
    use super::*;

    #[test]
    fn validator_findings_stay_out_of_the_users_text() {
        let rejected = qz_config::EmitError::Rejected(qz_config::Rejected {
            problems: vec!["出口选择器不能包含直连".to_owned()],
        });
        let text = emit_error_text(&rejected, None);
        assert_eq!(text, crate::text::CONFIG_REJECTED);
        assert!(!text.contains("出口"));
        let refused = qz_config::EmitError::Build(qz_config::ConfigError {
            message: "线路“A”无法生成。".to_owned(),
        });
        assert_eq!(emit_error_text(&refused, None), "线路“A”无法生成。");
    }
}

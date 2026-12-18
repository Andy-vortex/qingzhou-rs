//! Evidence for ephemeral-port exhaustion (Windows Tcpip events 4266 for UDP and 4231 for TCP): who held the ports.
//!
//! This module is the pure half: it parses the raw owner-PID tables that `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`)
//! and `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) return, counts distinct ephemeral ports per program, and builds
//! the `ports` event. Reading the tables, the process names and the System event log is the platform layer's job.
//!
//! Blind spot (README 5.9 of the C# version): `GetExtendedTcpTable` does not list sockets that are bound but neither
//! connected nor listening (state *Bound* in `Get-NetTCPConnection`, shown by `netstat -anoq`), and those hold ephemeral
//! ports too. So `tcp` and `tcpRows` never include them: when event 4231 fires and `tcp` is far below the size of the
//! dynamic range (16384 by default), the ports are most likely held by such sockets and have to be looked up on the spot
//! with `Get-NetTCPConnection -State Bound` or `netstat -anoq`. UDP has no such blind spot.

use std::collections::{HashMap, HashSet};
use std::mem::{offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime};

/// Where the rows of an owner-PID table start, how long each is, and where its local port and PID sit (bytes).
/// Signed so that invalid layouts can be expressed (and are rejected by [`rows`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TableLayout {
    pub row_offset: i32,
    pub row_size: i32,
    pub port_offset: i32,
    pub pid_offset: i32,
}

// Mirrors of the iphlpapi structs (learn.microsoft.com, udpmib.h and tcpmib.h). Only their layout is used: every field
// is a DWORD or a 16-byte UCHAR array, so the layout is the same in 32- and 64-bit processes; `repr(C)` places the
// fields as the C compiler does, padding included, and `offset_of!` reads the offsets back.

/// MIB_UDPROW_OWNER_PID: dwLocalAddr, dwLocalPort, dwOwningPid.
#[allow(dead_code, reason = "layout mirror only")]
#[repr(C)]
struct Udp4Row {
    local_addr: u32,
    local_port: u32,
    owning_pid: u32,
}

/// MIB_UDP6ROW_OWNER_PID: ucLocalAddr[16], dwLocalScopeId, dwLocalPort, dwOwningPid.
#[allow(dead_code, reason = "layout mirror only")]
#[repr(C)]
struct Udp6Row {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    owning_pid: u32,
}

/// MIB_TCPROW_OWNER_PID: dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid.
#[allow(dead_code, reason = "layout mirror only")]
#[repr(C)]
struct Tcp4Row {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

/// MIB_TCP6ROW_OWNER_PID: ucLocalAddr[16], dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId,
/// dwRemotePort, dwState, dwOwningPid.
#[allow(dead_code, reason = "layout mirror only")]
#[repr(C)]
struct Tcp6Row {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    remote_addr: [u8; 16],
    remote_scope_id: u32,
    remote_port: u32,
    state: u32,
    owning_pid: u32,
}

/// The tables: a DWORD dwNumEntries, then the rows (`table[ANY_SIZE]`).
#[allow(dead_code, reason = "layout mirror only")]
#[repr(C)]
struct Table<Row> {
    num_entries: u32,
    first: Row,
}

const fn layout(
    row_offset: usize,
    row_size: usize,
    port_offset: usize,
    pid_offset: usize,
) -> TableLayout {
    TableLayout {
        row_offset: row_offset as i32,
        row_size: row_size as i32,
        port_offset: port_offset as i32,
        pid_offset: pid_offset as i32,
    }
}

pub const UDP4: TableLayout = layout(
    offset_of!(Table<Udp4Row>, first),
    size_of::<Udp4Row>(),
    offset_of!(Udp4Row, local_port),
    offset_of!(Udp4Row, owning_pid),
);
pub const UDP6: TableLayout = layout(
    offset_of!(Table<Udp6Row>, first),
    size_of::<Udp6Row>(),
    offset_of!(Udp6Row, local_port),
    offset_of!(Udp6Row, owning_pid),
);
pub const TCP4: TableLayout = layout(
    offset_of!(Table<Tcp4Row>, first),
    size_of::<Tcp4Row>(),
    offset_of!(Tcp4Row, local_port),
    offset_of!(Tcp4Row, owning_pid),
);
pub const TCP6: TableLayout = layout(
    offset_of!(Table<Tcp6Row>, first),
    size_of::<Tcp6Row>(),
    offset_of!(Tcp6Row, local_port),
    offset_of!(Tcp6Row, owning_pid),
);

/// One table row as far as the evidence needs it: the owning process and the local port (host order). The port is only
/// used in memory to count distinct ephemeral ports; it is never written anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRow {
    pub pid: u32,
    pub port: u16,
}

/// The owning PID and local port of each row. `dwLocalPort` holds the port in network byte order in its first two bytes
/// (the low 16 bits of the little-endian DWORD), so it is read big-endian from there. Never panics: a buffer shorter than
/// its row count claims yields only the rows that fit, one too short for the count yields none, and an inconsistent
/// layout reads nothing.
pub fn rows(table: &[u8], layout: TableLayout) -> Vec<PortRow> {
    let TableLayout {
        row_offset,
        row_size,
        port_offset,
        pid_offset,
    } = layout;
    let valid = row_size > 0
        && row_offset >= 4
        && pid_offset >= 0
        && i64::from(pid_offset) + 4 <= i64::from(row_size)
        && port_offset >= 0
        && i64::from(port_offset) + 4 <= i64::from(row_size)
        && table.len() >= 4;
    if !valid {
        return Vec::new();
    }
    // All four are non-negative here.
    let (row_offset, row_size, port_offset, pid_offset) = (
        row_offset.unsigned_abs() as usize,
        row_size.unsigned_abs() as usize,
        port_offset.unsigned_abs() as usize,
        pid_offset.unsigned_abs() as usize,
    );
    let claimed = table
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_le_bytes) as usize;
    let fits = table
        .len()
        .checked_sub(row_offset)
        .map_or(0, |rest| rest / row_size);
    let count = claimed.min(fits);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let Some(row) = i
            .checked_mul(row_size)
            .and_then(|o| o.checked_add(row_offset))
        else {
            break;
        };
        let pid = table
            .get(row + pid_offset..row + pid_offset + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes);
        let port = table
            .get(row + port_offset..row + port_offset + 2)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_be_bytes);
        match (pid, port) {
            (Some(pid), Some(port)) => out.push(PortRow { pid, port }),
            _ => break,
        }
    }
    out
}

/// Distinct ephemeral ports held by one program (all its processes together, IPv4 and IPv6 together).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProgramPorts {
    pub program: String,
    pub udp: usize,
    pub tcp: usize,
}

impl ProgramPorts {
    pub fn new(program: impl Into<String>, udp: usize, tcp: usize) -> Self {
        Self {
            program: program.into(),
            udp,
            tcp,
        }
    }
}

/// Who held the system's ephemeral ports when Windows reported running out. `udp`/`tcp` count distinct local port
/// numbers at or above [`EPHEMERAL_START`]; `udp_rows`/`tcp_rows` are the raw table rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSnapshot {
    pub event_id: u32,
    pub udp: usize,
    pub tcp: usize,
    pub udp_rows: usize,
    pub tcp_rows: usize,
    pub top: Vec<ProgramPorts>,
    pub core: ProgramPorts,
    pub missing: Vec<String>,
}

/// Tcpip event: no UDP ephemeral port could be allocated.
pub const UDP_EXHAUSTED: u32 = 4266;
/// Tcpip event: no TCP ephemeral port could be allocated.
pub const TCP_EXHAUSTED: u32 = 4231;
/// Start of Windows' default dynamic port range (49152–65535). A user who changed the range gets an approximation.
pub const EPHEMERAL_START: u16 = 49152;
pub const TOP_COUNT: usize = 8;
pub const UNKNOWN: &str = "?";
/// Kind of the event written for a snapshot.
pub const EVENT_KIND: &str = "ports";
/// The keys a `ports` event's data may have: counts and program names, never an address, port number, path or user.
pub const DATA_KEYS: [&str; 8] = [
    "event", "udp", "tcp", "udpRows", "tcpRows", "top", "core", "missing",
];
pub const PROGRAM_KEYS: [&str; 3] = ["program", "udp", "tcp"];
/// Keys of the Info event written when a snapshot or the subscription failed (the C# `PortWatch.Info`): the event id
/// and the error's type name only, never its message (which could carry a path).
pub const FAILURE_DATA_KEYS: [&str; 2] = ["event", "reason"];
pub const FAILED_TITLE: &str = "系统端口用完了，但这次没能记下各程序的占用";
pub const SUBSCRIBE_FAILED_TITLE: &str =
    "没能订阅系统日志里的端口耗尽事件，这次运行期间可能不会自动记录端口占用。";

pub fn title(event_id: u32) -> &'static str {
    if event_id == TCP_EXHAUSTED {
        "系统的 TCP 端口用完了，已记下各程序的占用"
    } else {
        "系统的 UDP 端口用完了，已记下各程序的占用"
    }
}

/// Just the program's file name (no folder, so no user name from a path), control characters removed, at most 64
/// characters; `"?"` when unknown.
pub fn program_name(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return UNKNOWN.to_owned();
    };
    let trimmed = raw.trim();
    let name = trimmed
        .rfind(['\\', '/'])
        .map_or(trimmed, |i| &trimmed[i + 1..]);
    let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    if name.is_empty() {
        UNKNOWN.to_owned()
    } else {
        name
    }
}

#[derive(Default)]
struct Sets {
    name: String,
    udp: HashSet<u16>,
    tcp: HashSet<u16>,
}

/// Counts, per program and protocol, the distinct local ports at or above [`EPHEMERAL_START`] (rows sharing one port,
/// or the IPv4 and IPv6 rows of a dual-stack socket, count once). Totals are distinct ports over all programs, not sums.
/// `name_of` maps a PID to its process name (`None` when unknown; a panic counts as unknown too); only the file name
/// part is kept, programs are merged case-insensitively, and PID 0 or an unknown name counts as `"?"`. `top` holds at
/// most [`TOP_COUNT`] programs with at least one such port, ordered by the exhausted protocol, then the other, then name.
pub fn summarize(
    event_id: u32,
    udp_rows: &[PortRow],
    tcp_rows: &[PortRow],
    mut name_of: impl FnMut(u32) -> Option<String>,
    core_pid: Option<u32>,
    missing: &[String],
) -> PortSnapshot {
    let mut names: HashMap<u32, String> = HashMap::new();
    let mut name = |pid: u32| -> String {
        if let Some(known) = names.get(&pid) {
            return known.clone();
        }
        let raw = if pid > 0 {
            catch_unwind(AssertUnwindSafe(|| name_of(pid)))
                .ok()
                .flatten()
        } else {
            None
        };
        let resolved = program_name(raw.as_deref());
        names.insert(pid, resolved.clone());
        resolved
    };
    let mut programs: HashMap<String, Sets> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut all_udp = HashSet::new();
    let mut all_tcp = HashSet::new();
    let mut core_udp = HashSet::new();
    let mut core_tcp = HashSet::new();
    let core = core_pid.filter(|&p| p > 0);

    for (rows, tcp) in [(udp_rows, false), (tcp_rows, true)] {
        for row in rows {
            if row.port < EPHEMERAL_START {
                continue;
            }
            let program = name(row.pid);
            let key = program.to_lowercase();
            let sets = programs.entry(key.clone()).or_insert_with(|| {
                order.push(key);
                Sets {
                    name: program,
                    ..Sets::default()
                }
            });
            let (mine, all, core_set) = if tcp {
                (&mut sets.tcp, &mut all_tcp, &mut core_tcp)
            } else {
                (&mut sets.udp, &mut all_udp, &mut core_udp)
            };
            mine.insert(row.port);
            all.insert(row.port);
            if Some(row.pid) == core {
                core_set.insert(row.port);
            }
        }
    }

    let tcp_first = event_id == TCP_EXHAUSTED;
    let mut top: Vec<ProgramPorts> = order
        .iter()
        .filter_map(|key| programs.get(key))
        .map(|s| ProgramPorts::new(s.name.clone(), s.udp.len(), s.tcp.len()))
        .filter(|p| p.udp + p.tcp > 0)
        .collect();
    top.sort_by(|a, b| {
        let (a1, a2, b1, b2) = if tcp_first {
            (a.tcp, a.udp, b.tcp, b.udp)
        } else {
            (a.udp, a.tcp, b.udp, b.tcp)
        };
        b1.cmp(&a1)
            .then(b2.cmp(&a2))
            .then_with(|| a.program.cmp(&b.program))
    });
    top.truncate(TOP_COUNT);
    let core_entry = match core {
        Some(pid) => ProgramPorts::new(name(pid), core_udp.len(), core_tcp.len()),
        None => ProgramPorts::new(UNKNOWN, 0, 0),
    };
    PortSnapshot {
        event_id,
        udp: all_udp.len(),
        tcp: all_tcp.len(),
        udp_rows: udp_rows.len(),
        tcp_rows: tcp_rows.len(),
        top,
        core: core_entry,
        missing: missing.to_vec(),
    }
}

/// The event data: only the keys in [`DATA_KEYS`], in that order; counts and program names, no port numbers.
pub fn to_event_data(s: &PortSnapshot) -> Value {
    let mut data = Map::new();
    data.insert("event".into(), json!(s.event_id));
    data.insert("udp".into(), json!(s.udp));
    data.insert("tcp".into(), json!(s.tcp));
    data.insert("udpRows".into(), json!(s.udp_rows));
    data.insert("tcpRows".into(), json!(s.tcp_rows));
    let top: Vec<Value> = s
        .top
        .iter()
        .map(|p| {
            let mut m = Map::new();
            m.insert("program".into(), json!(p.program));
            m.insert("udp".into(), json!(p.udp));
            m.insert("tcp".into(), json!(p.tcp));
            Value::Object(m)
        })
        .collect();
    data.insert("top".into(), Value::Array(top));
    let mut core = Map::new();
    core.insert("udp".into(), json!(s.core.udp));
    core.insert("tcp".into(), json!(s.core.tcp));
    data.insert("core".into(), Value::Object(core));
    if !s.missing.is_empty() {
        data.insert("missing".into(), json!(s.missing));
    }
    Value::Object(data)
}

/// The data of a failure Info event: the event id (if any) and the error's type name only.
pub fn failure_event_data(event_id: Option<u32>, reason_type: Option<&str>) -> Value {
    let mut data = Map::new();
    if let Some(id) = event_id {
        data.insert("event".into(), json!(id));
    }
    if let Some(reason) = reason_type {
        data.insert("reason".into(), json!(program_name(Some(reason))));
    }
    Value::Object(data)
}

/// At most one record per event id within [`PortEventThrottle::WINDOW`]. Thread-safe.
#[derive(Debug, Default)]
pub struct PortEventThrottle {
    last: Mutex<HashMap<u32, OffsetDateTime>>,
}

impl PortEventThrottle {
    pub const WINDOW: Duration = Duration::minutes(10);

    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this event may be recorded now. A clock set back (now before the last record) does not lock it out.
    pub fn try_enter(&self, event_id: u32, now: OffsetDateTime) -> bool {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&at) = last.get(&event_id)
            && now - at < Self::WINDOW
            && now >= at
        {
            return false;
        }
        last.insert(event_id, now);
        true
    }

    /// Gives back the window taken at `at` for this event (a snapshot that did not finish does not use it up), unless
    /// a later record took it since.
    pub fn release(&self, event_id: u32, at: OffsetDateTime) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if last.get(&event_id) == Some(&at) {
            last.remove(&event_id);
        }
    }
}

/// Decides whether a port-exhaustion event gets a snapshot: none while the previous one still runs (that does not use
/// up the event's window), then at most one per event id per window. Thread-safe; call [`PortEventGate::end`] when a
/// snapshot that [`PortEventGate::try_begin`] admitted is done.
#[derive(Debug, Default)]
pub struct PortEventGate {
    throttle: PortEventThrottle,
    busy: AtomicBool,
}

impl PortEventGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_begin(&self, event_id: u32, now: OffsetDateTime) -> bool {
        if self
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        if self.throttle.try_enter(event_id, now) {
            return true;
        }
        self.busy.store(false, Ordering::Release);
        false
    }

    pub fn end(&self) {
        self.busy.store(false, Ordering::Release);
    }

    /// Ends a snapshot that failed: the event's window taken by [`PortEventGate::try_begin`] at `at` is given back, so
    /// the next event of that id gets a snapshot (the earlier version's lesson: an unfinished snapshot does not use up
    /// the window).
    pub fn end_failed(&self, event_id: u32, at: OffsetDateTime) {
        self.throttle.release(event_id, at);
        self.busy.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests;

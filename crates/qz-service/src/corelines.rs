//! Core log lines for the interface: numbered, timestamped in milliseconds, sanitized with
//! qz-diag's `KeepServers` scope (server addresses stay readable, secrets do not), the machine's
//! real address masked, and outbound tags turned back into line ids.
//!
//! The same raw lines also go to qz-diag's `CoreLog`, which writes the fully sanitized copy to
//! disk and keeps the tail used to explain failures.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use qz_diag::logline::{self, ActivityContext, ActivityKind as RowKind, CoreLevel};
use qz_diag::{Sanitizer, Scope};
use qz_proto::limits::{MAX_CORE_LOG_LINES, MAX_LOG_LINE_CHARS, MAX_SHORT_CHARS, MAX_TEXT_CHARS};
use qz_proto::{ConnectionInfo, CoreLogLine, CoreLogTail, LogLevel, RouteKind};

use crate::util::{lock, mask_real_ips, one_line};

/// Lines kept for `tail_core_log`.
pub(crate) const KEPT: usize = 2000;
/// Connections whose program is remembered (as qz-diag's core log does).
const REMEMBERED_CONNECTIONS: usize = 1024;

/// What marks direct programs' connections.
#[derive(Clone)]
pub(crate) struct RouteHooks {
    /// The direct list.
    pub direct_programs: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Whether an address is in mainland China.
    pub is_mainland: Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>,
}

fn log_level(l: CoreLevel) -> LogLevel {
    match l {
        CoreLevel::Trace => LogLevel::Trace,
        CoreLevel::Debug => LogLevel::Debug,
        CoreLevel::Info | CoreLevel::Unknown => LogLevel::Info,
        CoreLevel::Warn => LogLevel::Warn,
        CoreLevel::Error => LogLevel::Error,
        CoreLevel::Fatal | CoreLevel::Panic => LogLevel::Fatal,
    }
}

fn connection(
    text: &str,
    now: time::OffsetDateTime,
    via_direct_program: bool,
    is_mainland: Option<&dyn Fn(std::net::IpAddr) -> bool>,
) -> Option<ConnectionInfo> {
    let identity = |tag: &str| tag.to_owned();
    let row = logline::activity(
        text,
        &ActivityContext {
            exit_name: &identity,
            via_direct_program,
            is_mainland,
            now,
        },
    )?;
    let (route, line_id) = match row.kind {
        RowKind::Exit => match row.exit_tag.as_deref().and_then(qz_config::line_id_of_tag) {
            Some(id) => (RouteKind::Line, qz_proto::LineId::new(id).ok()),
            None => (RouteKind::System, None),
        },
        RowKind::Direct => (RouteKind::Direct, None),
        RowKind::Error => (RouteKind::Error, None),
        RowKind::System => (RouteKind::System, None),
    };
    if route == RouteKind::Line && line_id.is_none() {
        return None;
    }
    let target = row.target.trim();
    if target.is_empty() {
        return None;
    }
    let reason = Some(row.reason.trim())
        .filter(|r| !r.is_empty())
        .map(|r| one_line(r, MAX_SHORT_CHARS, "-"));
    let error = row
        .error
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|e| one_line(e, MAX_TEXT_CHARS, "-"));
    Some(ConnectionInfo {
        route,
        line_id,
        target: one_line(target, MAX_SHORT_CHARS, "-"),
        reason,
        error,
    })
}

#[derive(Debug, Default)]
struct Inner {
    seq: u64,
    lines: VecDeque<CoreLogLine>,
    pending: Vec<CoreLogLine>,
    /// Program paths of recent connections (from the core's "found process path" lines).
    processes: std::collections::HashMap<String, String>,
    process_order: VecDeque<String>,
}

/// The line tag of an OpenVPN endpoint the core gave up on, and whether the server refused the
/// login. Such an endpoint is not tried again until the core restarts.
pub(crate) fn openvpn_ended(raw: &str) -> Option<(&str, bool)> {
    let (_, rest) = raw.split_once("endpoint/openvpn-client[")?;
    let (tag, message) = rest.split_once("]: ")?;
    let reason = message.strip_prefix("client terminated: ")?;
    Some((tag, reason.contains("authentication failed")))
}

/// The interface copy of the core log.
pub(crate) struct CoreLines {
    inner: Mutex<Inner>,
    sanitizer: Arc<Sanitizer>,
    real_ips: Arc<Mutex<Vec<String>>>,
    routes: Option<RouteHooks>,
}

impl std::fmt::Debug for CoreLines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreLines").finish_non_exhaustive()
    }
}

impl CoreLines {
    pub fn new(sanitizer: Arc<Sanitizer>, real_ips: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            sanitizer,
            real_ips,
            routes: None,
        }
    }

    /// Marks direct programs' connections ("直连程序", and "直连程序 · 海外" for an address
    /// outside the domestic-address list), as the activity view of the core log does.
    pub fn with_routes(mut self, routes: RouteHooks) -> Self {
        self.routes = Some(routes);
        self
    }

    /// Takes one raw line from the core.
    pub fn add(&self, raw: &str, now_ms: qz_proto::Timestamp, now: time::OffsetDateTime) {
        let cleaned = qz_diag::corelog::normalize_line_with(
            raw,
            &self.sanitizer,
            MAX_LOG_LINE_CHARS,
            Scope::KeepServers,
        );
        let real = lock(&self.real_ips).clone();
        let text = one_line(&mask_real_ips(&cleaned, &real), MAX_LOG_LINE_CHARS, "");
        if text.is_empty() {
            return;
        }
        let level = log_level(logline::level(&text));
        let mut g = lock(&self.inner);
        let id = logline::connection_id(&text).map(str::to_owned);
        if let (Some(id), Some(path)) = (&id, logline::process_path(&text)) {
            if !g.processes.contains_key(id) {
                g.process_order.push_back(id.clone());
            }
            g.processes.insert(id.clone(), path.to_owned());
            while g.process_order.len() > REMEMBERED_CONNECTIONS {
                if let Some(old) = g.process_order.pop_front() {
                    g.processes.remove(&old);
                }
            }
        }
        let (via_program, mainland) = match &self.routes {
            Some(r) => {
                let programs = (r.direct_programs)();
                let via = id
                    .as_ref()
                    .and_then(|id| g.processes.get(id))
                    .is_some_and(|p| programs.iter().any(|d| d == logline::program_file_name(p)));
                (
                    via,
                    Some(r.is_mainland.as_ref() as &dyn Fn(std::net::IpAddr) -> bool),
                )
            }
            None => (false, None),
        };
        let connection = connection(&text, now, via_program, mainland);
        g.seq += 1;
        let line = CoreLogLine {
            seq: g.seq,
            at: Some(now_ms),
            level,
            text,
            connection,
        };
        g.lines.push_back(line.clone());
        while g.lines.len() > KEPT {
            g.lines.pop_front();
        }
        g.pending.push(line);
        // Unflushed lines are bounded too: when nobody flushes, the oldest go.
        let excess = g.pending.len().saturating_sub(KEPT);
        g.pending.drain(..excess);
    }

    /// New lines since the last call, in batches the protocol accepts.
    pub fn take_batches(&self) -> Vec<Vec<CoreLogLine>> {
        let pending = std::mem::take(&mut lock(&self.inner).pending);
        let mut out = Vec::new();
        let mut rest = pending.as_slice();
        while !rest.is_empty() {
            let (head, tail) = rest.split_at(rest.len().min(MAX_CORE_LOG_LINES));
            out.push(head.to_vec());
            rest = tail;
        }
        out
    }

    /// Lines after `after`, at most `max`; the newest ones when there are more.
    pub fn tail(&self, after: Option<u64>, max: u32) -> CoreLogTail {
        let g = lock(&self.inner);
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        let newer: Vec<&CoreLogLine> = g
            .lines
            .iter()
            .filter(|l| after.is_none_or(|a| l.seq > a))
            .collect();
        let skipped = newer.len() > max
            || after.is_some_and(|a| g.lines.front().is_some_and(|f| f.seq > a.saturating_add(1)));
        let start = newer.len().saturating_sub(max);
        CoreLogTail {
            lines: newer.into_iter().skip(start).cloned().collect(),
            skipped,
        }
    }

    /// Forgets the lines kept for display.
    pub fn clear(&self) {
        let mut g = lock(&self.inner);
        g.lines.clear();
        g.pending.clear();
    }
}

/// One raw core line as kept to explain a failure: exactly what qz-diag's `CoreLog` keeps in its
/// tail (sanitized with `KeepServers`, then a found process path cut to its file name unless the
/// program is on the direct list), so the event text and the core log agree on every line.
pub(crate) fn tail_line(raw: &str, sanitizer: &Sanitizer, direct_programs: &[String]) -> String {
    let max = qz_diag::CoreLogOptions::default().max_line_chars;
    let line = qz_diag::corelog::normalize_line_with(raw, sanitizer, max, Scope::KeepServers);
    logline::trim_process_path(&line, |path| {
        direct_programs
            .iter()
            .any(|p| p == logline::program_file_name(path))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn tags_map_back_to_ids() {
        let tag = qz_config::line_tag("abc123").unwrap();
        assert_eq!(qz_config::line_id_of_tag(&tag), Some("abc123"));
        assert_eq!(qz_config::line_id_of_tag("direct"), None);
        assert_eq!(
            qz_config::line_id_of_tag(qz_config::constants::SELECTOR_TAG),
            None
        );
    }

    #[test]
    fn the_failure_tail_and_the_core_log_treat_a_line_alike() {
        let dir = std::env::temp_dir().join(format!(
            "qz-service-unit-tail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sanitizer = Arc::new(Sanitizer::unkeyed());
        let direct = vec!["direct.exe".to_owned()];
        let hooks = qz_diag::CoreLogHooks {
            direct_programs: {
                let direct = direct.clone();
                Arc::new(move || direct.clone())
            },
            ..qz_diag::CoreLogHooks::default()
        };
        let log = qz_diag::CoreLog::start(
            dir.join("core.log"),
            sanitizer.clone(),
            Arc::new(qz_diag::SystemClock),
            hooks,
            qz_diag::CoreLogOptions::default(),
        )
        .unwrap();
        let lines = [
            r"+0800 2026-10-06 00:40:01 INFO [1234 0ms] router: found process path: C:\Users\someone\Apps\example.exe",
            r"+0800 2026-10-06 00:40:02 INFO [1235 0ms] router: found process path: C:\Users\someone\Apps\direct.exe",
            "+0800 2026-10-06 00:40:03 ERROR password=fake-password-0123 dial failed",
        ];
        for raw in lines {
            log.add(raw);
        }
        assert!(log.drain(std::time::Duration::from_secs(5)));
        let from_log = log.tail();
        let ours: Vec<String> = lines
            .iter()
            .map(|raw| tail_line(raw, &sanitizer, &direct))
            .collect();
        assert_eq!(from_log, ours);
        assert!(
            ours[0].ends_with("found process path: example.exe"),
            "{}",
            ours[0]
        );
        assert!(!ours[2].contains("fake-password-0123"));
        log.shutdown(std::time::Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connection_lines_carry_line_ids() {
        let lines = CoreLines::new(
            Arc::new(Sanitizer::unkeyed()),
            Arc::new(Mutex::new(Vec::new())),
        );
        let tag = qz_config::line_tag("abc123").unwrap();
        let raw = format!(
            "+0800 2026-10-06 00:40:01 INFO [1234 0ms] outbound/vless[{tag}]: outbound connection to example.com:443"
        );
        lines.add(
            &raw,
            qz_proto::Timestamp(1),
            time::OffsetDateTime::UNIX_EPOCH,
        );
        let tail = lines.tail(None, 10);
        let c = tail.lines[0].connection.as_ref().unwrap();
        assert_eq!(c.route, RouteKind::Line);
        assert_eq!(c.line_id.as_ref().unwrap().as_str(), "abc123");
        use qz_proto::Validate;
        assert!(tail.validate().is_ok());
    }

    #[test]
    fn a_refused_openvpn_login_is_recognised() {
        assert_eq!(
            openvpn_ended(
                "+0000 2026-12-22 17:21:33 ERROR endpoint/openvpn-client[exit-abcdefghijkl]: client terminated: authentication failed: terminal (auth-retry none)"
            ),
            Some(("exit-abcdefghijkl", true))
        );
        assert_eq!(
            openvpn_ended(
                "ERROR endpoint/openvpn-client[exit-a]: client terminated: no more remotes"
            ),
            Some(("exit-a", false))
        );
        for other in [
            "INFO endpoint/openvpn-client[exit-a]: tunnel established to 192.0.2.1:1194 over udp",
            "ERROR endpoint/wireguard[exit-a]: client terminated: x",
        ] {
            assert_eq!(openvpn_ended(other), None);
        }
    }
}

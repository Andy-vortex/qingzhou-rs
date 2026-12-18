//! Parsing of sing-box console lines such as
//! `+0800 2026-10-06 00:40:01 INFO [1234 0ms] router: ...`, the rows of the activity view, and short Chinese explanations
//! of core errors.

use std::fmt;
use std::net::IpAddr;
use std::sync::LazyLock;

use regex::Regex;
use time::OffsetDateTime;

use crate::clock::format_clock_time;
use crate::sanitize::Sanitizer;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    Panic,
    Unknown,
}

impl CoreLevel {
    /// Warn, Error, Fatal or Panic: shown as an error row in the activity view.
    pub fn is_problem(self) -> bool {
        matches!(
            self,
            CoreLevel::Warn | CoreLevel::Error | CoreLevel::Fatal | CoreLevel::Panic
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActivityKind {
    /// Left through a line (any outbound other than `direct`).
    Exit,
    Direct,
    Error,
    System,
}

/// One row of the activity view: where a connection went and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityEntry {
    pub time: String,
    pub kind: ActivityKind,
    /// The line's display name (or "本地直连"); for error rows the raw outbound tag, if any.
    pub exit_tag: Option<String>,
    pub target: String,
    pub reason: String,
    pub error: Option<String>,
}

impl fmt::Display for ActivityEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ActivityKind::Error => write!(
                f,
                "{}   异常   {}：{}",
                self.time,
                self.target,
                self.error.as_deref().unwrap_or("")
            ),
            ActivityKind::System => write!(f, "{}   系统   {}", self.time, self.target),
            _ => write!(
                f,
                "{}   {}   {}   {}",
                self.time,
                self.exit_tag.as_deref().unwrap_or(""),
                self.target,
                self.reason
            ),
        }
    }
}

fn compile(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

static PREFIX: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(
        r"^(?:[+-]\d{4} )?(?:\d{4}-\d{2}-\d{2} )?(?:\d{2}:\d{2}:\d{2} )?(?P<level>TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)(?:\[\d+\])?\s*(?:\[(?:(?P<id>\d+) )?[^\]]*\]\s*)?",
    )
});
static CLOCK: LazyLock<Option<Regex>> = LazyLock::new(|| compile(r"\b\d{2}:\d{2}:\d{2}\b"));
static TARGET: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?:connection to| to) (?P<dest>[^\s,]+)"));
static VIA: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?:outbound|endpoint)/[a-z0-9]+\[(?P<tag>[^\]]+)\]"));

/// Whether every pattern compiled (checked by the tests; a missing pattern degrades parsing, never panics).
pub fn patterns_compiled() -> bool {
    [&PREFIX, &CLOCK, &TARGET, &VIA]
        .iter()
        .all(|re| re.is_some())
}

const FOUND_PROCESS: &str = "found process path: ";

pub fn level(line: &str) -> CoreLevel {
    let caps = PREFIX.as_ref().and_then(|re| re.captures(line));
    let Some(caps) = caps else {
        return if line.to_lowercase().contains("panic:") {
            CoreLevel::Panic
        } else {
            CoreLevel::Unknown
        };
    };
    match caps.name("level").map(|m| m.as_str()) {
        Some("TRACE") => CoreLevel::Trace,
        Some("DEBUG") => CoreLevel::Debug,
        Some("INFO") => CoreLevel::Info,
        Some("WARN") => CoreLevel::Warn,
        Some("ERROR") => CoreLevel::Error,
        Some("FATAL") => CoreLevel::Fatal,
        Some("PANIC") => CoreLevel::Panic,
        _ => CoreLevel::Unknown,
    }
}

/// The message without timezone, date, level and `[connection-id duration]`.
pub fn message(line: &str) -> &str {
    match PREFIX.as_ref().and_then(|re| re.find(line)) {
        Some(m) => line.get(m.end()..).unwrap_or("").trim_start(),
        None => line.trim(),
    }
}

/// The connection number in `[id duration]`, which ties a connection's lines together; `None` for other lines.
pub fn connection_id(line: &str) -> Option<&str> {
    PREFIX
        .as_ref()?
        .captures(line)?
        .name("id")
        .map(|m| m.as_str())
}

/// The program of a `found process path: ...` line; `None` for other lines. On Windows sing-box writes the path alone;
/// elsewhere it may append `, user: name` or `, user id: n`, which a Windows path cannot contain.
pub fn process_path(line: &str) -> Option<&str> {
    let at = line.find(FOUND_PROCESS)?;
    let rest = &line[at + FOUND_PROCESS.len()..];
    let user = [rest.rfind(", user: "), rest.rfind(", user id: ")]
        .into_iter()
        .flatten()
        .max();
    Some(match user {
        Some(i) => rest[..i].trim(),
        None => rest.trim(),
    })
}

/// Just the file name of a program path (`DomainPolicy.ProgramName` in C#).
pub fn program_file_name(path: &str) -> &str {
    path.rfind(['\\', '/']).map_or(path, |i| &path[i + 1..])
}

/// A `found process path` line with the path cut to its file name, unless `keep_whole` says it is one of the direct
/// programs: full paths show the user name (`C:\Users\name\...`) and what is installed.
pub fn trim_process_path(line: &str, keep_whole: impl Fn(&str) -> bool) -> String {
    let (Some(path), Some(at)) = (process_path(line), line.find(FOUND_PROCESS)) else {
        return line.to_owned();
    };
    let shown = if keep_whole(path) {
        path
    } else {
        program_file_name(path)
    };
    format!("{}{}", &line[..at + FOUND_PROCESS.len()], shown)
}

pub fn time_of(line: &str) -> Option<&str> {
    CLOCK.as_ref()?.find(line).map(|m| m.as_str())
}

/// Callbacks and context for [`activity`].
pub struct ActivityContext<'a> {
    /// Display name of an outbound tag (the user's name for the line).
    pub exit_name: &'a dyn Fn(&str) -> String,
    /// The connection's `found process path` was one of the direct programs.
    pub via_direct_program: bool,
    /// Whether an IP is in mainland China; `None` when unknown.
    pub is_mainland: Option<&'a dyn Fn(IpAddr) -> bool>,
    /// Used for the row's time when the line carries none.
    pub now: OffsetDateTime,
}

/// The activity row for a line, or `None` for lines not worth showing (DNS chatter, inbound lines).
pub fn activity(line: &str, ctx: &ActivityContext<'_>) -> Option<ActivityEntry> {
    let lvl = level(line);
    let msg = message(line);
    let time = time_of(line).map_or_else(|| format_clock_time(ctx.now), str::to_owned);
    let dest = TARGET
        .as_ref()
        .and_then(|re| re.captures(msg))
        .and_then(|c| c.name("dest"))
        .map_or("", |m| m.as_str());
    let route = VIA
        .as_ref()
        .and_then(|re| re.captures(msg))
        .and_then(|c| c.name("tag"))
        .map(|m| m.as_str());

    if lvl.is_problem() {
        let place = match route {
            None => String::new(),
            Some("direct") => "直连 ".to_owned(),
            Some(tag) => format!("{} ", (ctx.exit_name)(tag)),
        };
        let joined = format!("{place}{dest}");
        let target = match joined.trim() {
            "" => "连接".to_owned(),
            t => t.to_owned(),
        };
        return Some(ActivityEntry {
            time,
            kind: ActivityKind::Error,
            exit_tag: route.map(str::to_owned),
            target,
            reason: String::new(),
            error: Some(localize(&reason(msg))),
        });
    }
    if msg.contains("sing-box started") {
        return Some(ActivityEntry {
            time,
            kind: ActivityKind::System,
            exit_tag: None,
            target: "连接已启动".to_owned(),
            reason: String::new(),
            error: None,
        });
    }
    let route = route?;
    if dest.is_empty() || (!msg.contains("outbound connection to") && !msg.contains("pre-match")) {
        return None;
    }
    let direct = route == "direct";
    Some(ActivityEntry {
        time,
        kind: if direct {
            ActivityKind::Direct
        } else {
            ActivityKind::Exit
        },
        exit_tag: Some(if direct {
            "本地直连".to_owned()
        } else {
            (ctx.exit_name)(route)
        }),
        target: dest.to_owned(),
        reason: reason_for(direct, dest, ctx.via_direct_program, ctx.is_mainland).to_owned(),
        error: None,
    })
}

/// The one-line summary of a line (the C# `LogLine.Summary`, kept for the diagnostic bundle).
pub fn summary(
    line: &str,
    exit_name: &dyn Fn(&str) -> String,
    now: OffsetDateTime,
) -> Option<String> {
    activity(
        line,
        &ActivityContext {
            exit_name,
            via_direct_program: false,
            is_mainland: None,
            now,
        },
    )
    .map(|e| e.to_string())
}

fn reason_for(
    direct: bool,
    dest: &str,
    via_direct_program: bool,
    is_mainland: Option<&dyn Fn(IpAddr) -> bool>,
) -> &'static str {
    let ip = host_of(dest).parse::<IpAddr>().ok();
    if direct && via_direct_program {
        let abroad = ip.is_some_and(|ip| !is_private(ip) && is_mainland.is_some_and(|f| !f(ip)));
        return if abroad {
            "直连程序 · 海外"
        } else {
            "直连程序"
        };
    }
    match (direct, ip) {
        (true, Some(ip)) if is_private(ip) => "局域网",
        (true, Some(_)) => "国内 IP",
        (true, None) => "国内域名",
        (false, Some(_)) => "默认线路",
        (false, None) => "境外域名",
    }
}

fn host_of(dest: &str) -> &str {
    if let Some(rest) = dest.strip_prefix('[') {
        return rest.find(']').map_or("", |end| &rest[..end]);
    }
    match (dest.find(':'), dest.rfind(':')) {
        (Some(first), Some(last)) if last > 0 && first == last => &dest[..last],
        _ => dest,
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let b = v4.octets();
            v4.is_loopback()
                || b[0] == 10
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 172 && (16..=31).contains(&b[1]))
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && (64..=127).contains(&b[1]))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xffc0) == 0xfe80 || (first & 0xfe00) == 0xfc00
        }
    }
}

/// Common Go network errors in Chinese, keeping the original for searching.
pub fn localize(reason: &str) -> String {
    let lower = reason.to_lowercase();
    let zh = if lower.contains("i/o timeout") || lower.contains("deadline exceeded") {
        Some("连接超时")
    } else if lower.contains("connection refused") {
        Some("连接被拒绝")
    } else if lower.contains("connection reset") {
        Some("连接被重置")
    } else if lower.contains("no route to host") || lower.contains("network is unreachable") {
        Some("网络不可达")
    } else if lower.contains("no such host") {
        Some("域名不存在")
    } else if lower.contains("eof") {
        Some("连接被对方关闭")
    } else if lower.contains("certificate") {
        Some("证书校验失败")
    } else {
        None
    };
    match zh {
        Some(zh) => format!("{zh}（{reason}）"),
        None => reason.to_owned(),
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &text[..i]),
        None => text.to_owned(),
    }
}

/// The last `": "`-separated part, which in Go errors is usually the root cause; at most 120 characters.
pub fn reason(message: &str) -> String {
    let part = match message.rfind(": ") {
        Some(i) if i + 2 < message.len() => &message[i + 2..],
        _ => message,
    };
    truncate_chars(part, 120)
}

/// Turns core and system errors into short Chinese explanations without hiding the cause (the C# `Friendly`).
///
/// The certificate and password messages speak of "the server" and "the line's settings": lines are imported by the
/// user, so no message names a particular one.
pub fn explain(raw: &str, sanitizer: &Sanitizer) -> String {
    let text = sanitizer.clean(raw);
    if text.trim().is_empty() {
        return "连接没能建立，原因已写入事件记录。".to_owned();
    }
    // Classified on the raw text (the sanitizer may hide words such as the value after "auth:"); only fixed texts and
    // the sanitized text are returned.
    let lower = raw.to_lowercase();
    if lower.contains("access is denied") || raw.contains("拒绝访问") {
        return "后台服务权限不足，无法接管网络。请重新安装轻舟后再试。".to_owned();
    }
    if lower.contains("address already in use")
        || lower.contains("only one usage of each socket address")
    {
        return "端口已被占用，请先关闭其他代理或分流程序。".to_owned();
    }
    if lower.contains("wintun") || lower.contains("create tun") || lower.contains("configure tun") {
        return "虚拟网卡启动失败，可能有其他 VPN 正在占用，或需要重启电脑。".to_owned();
    }
    if lower.contains("certificate")
        && (lower.contains("pin") || lower.contains("public key") || lower.contains("verify"))
    {
        return "服务器证书与线路里固定的指纹不一致，已拒绝连接。服务器可能换了证书，或连接被劫持。".to_owned();
    }
    if lower.contains("authentication failed")
        || lower.contains("auth failed")
        || (lower.contains("status code 404") && lower.contains("hysteria"))
    {
        return "服务器拒绝了密码，请检查线路设置里的密码。".to_owned();
    }
    if lower.contains("decode config")
        || lower.contains("unknown field")
        || lower.contains("parse config")
    {
        return format!("连接配置无法识别：{}", last(&text));
    }
    if lower.contains("i/o timeout") || lower.contains("deadline exceeded") {
        return format!("连接超时：{}", last(&text));
    }
    last(&text)
}

fn last(text: &str) -> String {
    let line = text
        .split(['\r', '\n'])
        .rfind(|l| !l.is_empty())
        .map_or_else(|| text.trim(), str::trim);
    truncate_chars(message(line), 160)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn name(tag: &str) -> String {
        match tag {
            "line-a" => "线路 A".to_owned(),
            "line-b" => "线路 B".to_owned(),
            other => other.to_owned(),
        }
    }

    const NOW: OffsetDateTime = datetime!(2026-10-06 12:34:56 +08:00);

    #[test]
    fn every_pattern_compiles() {
        assert!(patterns_compiled());
    }

    /// C# DiagnosticsTests.Activity_summary_handles_real_formats (addresses replaced with documentation ones, the fixed
    /// exits with user-named lines).
    #[test]
    fn activity_summary_handles_real_formats() {
        let cases: [(&str, Option<&str>); 7] = [
            (
                "+0800 2026-10-06 00:40:15 INFO [1721401095 0ms] outbound/direct[direct]: outbound connection to 198.51.100.21:443",
                Some("00:40:15   本地直连   198.51.100.21:443   国内 IP"),
            ),
            (
                "+0800 2026-10-06 00:40:15 INFO [1 0ms] outbound/direct[direct]: outbound connection to 192.168.1.1:53",
                Some("00:40:15   本地直连   192.168.1.1:53   局域网"),
            ),
            (
                "+0800 2026-10-06 00:40:01 INFO [2636717904 0ms] router: pre-match: forward udp connection from 172.30.0.1 to 203.0.113.57 via endpoint/wireguard[line-a]",
                Some("00:40:01   线路 A   203.0.113.57   默认线路"),
            ),
            (
                "+0800 2026-10-06 00:40:16 INFO [1 0ms] outbound/hysteria2[line-b]: outbound connection to www.example.com:443",
                Some("00:40:16   线路 B   www.example.com:443   境外域名"),
            ),
            (
                "+0800 2026-10-06 23:26:48 ERROR [1 5s] connection: open connection to 198.51.100.33:80 using outbound/direct[direct]: dial tcp 198.51.100.33:80: i/o timeout",
                Some("23:26:48   异常   直连 198.51.100.33:80：连接超时（i/o timeout）"),
            ),
            (
                "+0800 2026-10-06 00:40:05 INFO [3857143043 0ms] inbound/tun[tun-in]: inbound DNS packet from [fd00::1]:64324",
                None,
            ),
            (
                "+0800 2026-10-06 00:40:00 INFO sing-box started (0.25s)",
                Some("00:40:00   系统   连接已启动"),
            ),
        ];
        for (line, expected) in cases {
            assert_eq!(summary(line, &name, NOW).as_deref(), expected, "{line}");
        }
    }

    #[test]
    fn errors_name_the_line_and_fall_back_to_the_core() {
        let line = "+0800 2026-10-06 23:26:48 ERROR [1 5s] connection: open connection to 203.0.113.5:443 using outbound/vless[line-a]: EOF";
        assert_eq!(
            summary(line, &name, NOW).unwrap(),
            "23:26:48   异常   线路 A 203.0.113.5:443：连接被对方关闭（EOF）"
        );
        assert_eq!(
            summary("FATAL[0000] start service: boom", &name, NOW).unwrap(),
            "12:34:56   异常   连接：boom"
        );
    }

    /// C# DiagnosticsTests.Levels_and_messages_parse
    #[test]
    fn levels_and_messages_parse() {
        assert_eq!(
            level("FATAL[0000] decode config at stdin: unknown field"),
            CoreLevel::Fatal
        );
        assert_eq!(
            message("FATAL[0000] decode config at stdin: unknown field"),
            "decode config at stdin: unknown field"
        );
        assert_eq!(level("panic: runtime error"), CoreLevel::Panic);
        assert_eq!(
            level("+0800 2026-10-06 00:40:15 WARN [1 0ms] x"),
            CoreLevel::Warn
        );
        assert_eq!(level("+0800 2026-10-06 00:40:15 DEBUG x"), CoreLevel::Debug);
        assert_eq!(level("+0800 2026-10-06 00:40:15 TRACE x"), CoreLevel::Trace);
        assert_eq!(level("+0800 2026-10-06 00:40:15 INFO x"), CoreLevel::Info);
        assert_eq!(level("+0800 2026-10-06 00:40:15 ERROR x"), CoreLevel::Error);
        assert_eq!(level("+0800 2026-10-06 00:40:15 PANIC x"), CoreLevel::Panic);
        assert_eq!(level("something else"), CoreLevel::Unknown);
        assert_eq!(message("  plain  "), "plain");
    }

    /// C# DiagnosticsTests.Friendly_messages
    #[test]
    fn friendly_messages() {
        let s = Sanitizer::unkeyed();
        for (raw, expected) in [
            (
                "FATAL[0000] start service: initialize inbound/tun[tun-in]: configure tun interface: Access is denied.",
                "权限不足",
            ),
            (
                "FATAL[0000] decode config at stdin: inbounds[0].bogus: json: unknown field \"bogus\"",
                "连接配置无法识别",
            ),
            (
                "listen tcp 127.0.0.1:9090: bind: address already in use",
                "端口已被占用",
            ),
            ("", "连接没能建立"),
            (
                "x509: certificate public key pin mismatch",
                "服务器证书与线路里固定的指纹不一致",
            ),
            ("hysteria2: authentication failed", "服务器拒绝了密码"),
            ("hysteria2: auth: authentication failed", "服务器拒绝了密码"),
            ("dial tcp: i/o timeout", "连接超时："),
            ("create tun: wintun busy", "虚拟网卡启动失败"),
        ] {
            let text = explain(raw, &s);
            assert!(text.contains(expected), "{raw:?} -> {text}");
        }
    }

    /// C# DiagnosticsTests.Friendly_keeps_long_reasons_instead_of_generic_text
    #[test]
    fn friendly_keeps_long_reasons_instead_of_generic_text() {
        let raw = format!("+0800 2026-10-06 00:40:00 ERROR [1 2s] {}", "x".repeat(300));
        let text = explain(&raw, &Sanitizer::unkeyed());
        assert!(text.starts_with("xxxx"));
        assert!(text.ends_with('…'));
        assert_eq!(text.chars().count(), 161);
    }

    #[test]
    fn friendly_texts_are_sanitized() {
        let s = Sanitizer::unkeyed();
        s.register(crate::sanitize::SensitiveKind::Server, "vpn.example.net");
        let text = explain("dial tcp vpn.example.net:443: connection refused", &s);
        assert!(!text.contains("vpn.example.net"), "{text}");
    }

    /// C# DiagnosticsTests.Process_path_lines_parse_and_trim (user and folder names replaced with fake ones).
    #[test]
    fn process_path_lines_parse_and_trim() {
        let line = r"+0800 2026-10-19 10:00:01 INFO [3405546513 0ms] router: found process path: C:\Users\Someone\AppData\Local\App\app.exe";
        assert_eq!(connection_id(line), Some("3405546513"));
        assert_eq!(
            process_path(line),
            Some(r"C:\Users\Someone\AppData\Local\App\app.exe")
        );
        assert_eq!(
            trim_process_path(line, |_| false),
            "+0800 2026-10-19 10:00:01 INFO [3405546513 0ms] router: found process path: app.exe"
        );
        let direct = r"+0800 2026-10-19 10:00:02 INFO [7 0ms] router: found process path: E:\RemoteTool\RemoteTool.exe";
        assert_eq!(
            trim_process_path(direct, |p| p == r"E:\RemoteTool\RemoteTool.exe"),
            direct
        );
        assert_eq!(
            process_path(
                r"INFO [8 0ms] router: found process path: D:\Tools\Foo, user build\foo.exe"
            ),
            Some(r"D:\Tools\Foo, user build\foo.exe")
        );
        // Other platforms append the user; it goes too.
        assert_eq!(
            trim_process_path(
                "INFO [9 0ms] router: found process path: /usr/bin/app, user: someone",
                |_| false
            ),
            "INFO [9 0ms] router: found process path: app"
        );
        let other = "+0800 2026-10-19 10:00:02 INFO [7 0ms] outbound/direct[direct]: outbound connection to 198.51.100.28:443";
        assert_eq!(trim_process_path(other, |_| false), other);
        assert_eq!(process_path(other), None);
        assert_eq!(
            connection_id("+0800 2026-10-19 10:00:00 INFO sing-box started (0.25s)"),
            None
        );
    }

    #[test]
    fn reasons_for_direct_programs_and_hosts() {
        let mainland = |ip: IpAddr| ip == "198.51.100.28".parse::<IpAddr>().unwrap();
        assert_eq!(
            reason_for(true, "198.51.100.28:443", true, Some(&mainland)),
            "直连程序"
        );
        assert_eq!(
            reason_for(true, "203.0.113.78:443", true, Some(&mainland)),
            "直连程序 · 海外"
        );
        assert_eq!(reason_for(true, "203.0.113.78:443", true, None), "直连程序");
        assert_eq!(reason_for(true, "[fe80::1]:443", false, None), "局域网");
        assert_eq!(
            reason_for(true, "[2001:db8::1]:443", false, None),
            "国内 IP"
        );
        assert_eq!(reason_for(true, "100.64.0.1:1", false, None), "局域网");
        assert_eq!(reason_for(false, "[2001:db8::1", false, None), "境外域名");
        assert_eq!(host_of("[2001:db8::1"), "");
        assert_eq!(host_of("2001:db8::1"), "2001:db8::1");
        assert_eq!(host_of("example.com:443"), "example.com");
    }

    #[test]
    fn reasons_and_localization() {
        assert_eq!(reason("a: b: c"), "c");
        assert_eq!(reason("ends with: "), "ends with: ");
        assert_eq!(reason(&"y".repeat(130)).chars().count(), 121);
        assert_eq!(
            localize("connection refused"),
            "连接被拒绝（connection refused）"
        );
        assert_eq!(localize("something"), "something");
    }

    #[test]
    fn arbitrary_lines_never_panic() {
        let ctx = ActivityContext {
            exit_name: &name,
            via_direct_program: true,
            is_mainland: Some(&|_| false),
            now: NOW,
        };
        for line in [
            "",
            "INFO",
            "[",
            "ERROR [",
            "found process path: ",
            "to [",
            "outbound/x[",
            "+0800 ERROR [1 2s] to [::1",
        ] {
            let _ = activity(line, &ctx);
            let _ = trim_process_path(line, |_| true);
            let _ = explain(line, &Sanitizer::unkeyed());
        }
    }
}

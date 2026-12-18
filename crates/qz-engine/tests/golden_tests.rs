//! Differential tests against the reference data exported from the previous implementation
//! (`fixtures/csharp/{verify,presenter,session}`, format in `fixtures/README.md`). Each test is ignored when its
//! data file is absent.
//!
//! The previous implementation had three fixed exits; here every exit profile becomes a generic line: a fixed IP
//! becomes [`ExitCheck::FixedIp`], a dynamic-DNS name becomes [`ExitCheck::FollowDomain`], and every line is marked
//! as a relay so that the relay check runs as it did there. Differences that follow from the generalization are
//! recognised by explicit rules and counted; anything else fails the test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
#![allow(dead_code)]

mod common;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use qz_engine::line::{ExitCheck, LineId, LineInfo, normalize_ipv4};
use qz_engine::present::{LineEntry, PresenterInput, present};
use qz_engine::session::{Health, SessionOptions, Stage, SwitchMode};
use qz_engine::time::{ManualClock, Timestamp};
use qz_engine::verify::{
    DnsAttempt, ExitVerifier, Finding, LineMemory, ProbeError, ProbeTransport, ResolveOutcome,
    ResolveResult, Verdict, VerificationResult,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

// ------------------------------------------------------------------ shared helpers

fn fixture(rel: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/csharp")
        .join(rel);
    let text = std::fs::read_to_string(&path).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `yyyy-MM-ddTHH:mm:ss[.fffffff]+hh:mm`. Year 1 is the "minimum" sentinel, year 9999 the "maximum" one.
fn parse_time(s: &str) -> Timestamp {
    let num = |a: usize, b: usize| -> i64 { s.get(a..b).unwrap().parse().unwrap() };
    let (y, mo, d, h, mi, sec) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    );
    let mut rest = s.get(19..).unwrap();
    let mut frac_ms = 0;
    if let Some(stripped) = rest.strip_prefix('.') {
        let digits: String = stripped.chars().take_while(char::is_ascii_digit).collect();
        let padded = format!("{digits:0<7}");
        frac_ms = padded.get(0..3).unwrap().parse::<i64>().unwrap();
        rest = stripped.get(digits.len()..).unwrap();
    }
    let sign = if rest.starts_with('-') { -1 } else { 1 };
    let oh: i64 = rest.get(1..3).unwrap().parse().unwrap();
    let om: i64 = rest.get(4..6).unwrap().parse().unwrap();
    let local = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec;
    Timestamp((local - sign * (oh * 3600 + om * 60)) * 1000 + frac_ms)
}

fn opt_time(v: &Value) -> Option<Timestamp> {
    v.as_str().map(parse_time)
}

fn s(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

/// The old dynamic-DNS codes carried a prefix naming its exit; the generic ones start at `DDNS_`.
fn map_code(code: &str) -> String {
    match code.find("_DDNS_") {
        Some(at) => code.get(at + 1..).unwrap_or(code).to_owned(),
        None => code.to_owned(),
    }
}

fn verdict(v: &Value) -> Verdict {
    match v.as_str().unwrap() {
        "Ok" => Verdict::Ok,
        "Info" => Verdict::Info,
        "Warning" => Verdict::Warning,
        _ => Verdict::Danger,
    }
}

fn line_from_profile(p: &Value) -> LineInfo {
    let expected = &p["expected"];
    let grace = u32::try_from(expected["ddns_grace_minutes"].as_i64().unwrap_or(10)).unwrap_or(0);
    let check = if let Some(ip) = expected["static_ip"].as_str() {
        ExitCheck::FixedIp {
            ips: vec![ip.to_owned()],
        }
    } else {
        ExitCheck::FollowDomain {
            domain: s(&expected["ddns_name"]).unwrap_or_default(),
            grace_minutes: grace,
        }
    };
    LineInfo {
        id: LineId::new(p["id"].as_str().unwrap()),
        name: p["display_name"].as_str().unwrap().to_owned(),
        server_ip: p["server"].as_str().and_then(normalize_ipv4),
        check,
        server_is_relay: true,
    }
}

fn result_from(v: &Value, line: &LineId, at: Timestamp) -> VerificationResult {
    VerificationResult {
        line_id: line.clone(),
        at,
        exit_ip: s(&v["exit_ip"]),
        domain_exit_ip: s(&v["domain_exit_ip"]),
        real_ip: s(&v["real_ip"]),
        expected_ips: v["expected_ips"]
            .as_array()
            .map(|a| a.iter().filter_map(s).collect())
            .unwrap_or_default(),
        dns_through_tunnel: v["dns_through_tunnel"].as_bool(),
        dns_attempts: v["dns_attempts"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|d| DnsAttempt {
                        outcome: outcome(&d["outcome"]),
                        error: s(&d["error"]),
                        elapsed_ms: u32::try_from(d["elapsed_ms"].as_u64().unwrap()).unwrap(),
                        probe_answered: d["probe_answered"].as_bool().unwrap(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        china_reachable: v["china_reachable"].as_bool().unwrap_or(false),
        findings: v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                Finding::new(
                    &map_code(f["code"].as_str().unwrap()),
                    verdict(&f["verdict"]),
                    reword(f["message"].as_str().unwrap()),
                )
            })
            .collect(),
    }
}

fn outcome(v: &Value) -> ResolveOutcome {
    match v.as_str().unwrap() {
        "Answered" => ResolveOutcome::Answered,
        "NotFound" => ResolveOutcome::NotFound,
        "TimedOut" => ResolveOutcome::TimedOut,
        _ => ResolveOutcome::Failed,
    }
}

/// Phrases of the generalized wording (see `src/text.rs`). Strings that still differ after the line names are replaced
/// by a placeholder count as generalized when the new one contains one of these.
const GENERALIZED: [&str; 10] = [
    "线路",
    "后台服务权限不足",
    "所跟随域名",
    "跟随域名",
    "域名解析",
    "域名指向",
    "出口网络内",
    "出口所在的网络内",
    "落地出口",
    "中转服务器上",
];

/// Wording changed on purpose since the previous implementation, as (old, new). Everything else
/// about each text is still compared with the reference data: [`unreword`] turns the new wording
/// back into the old before the comparison, so a text passes only if it differs from the
/// reference by registered changes (and, as before, by the generalized wording above). `{}`
/// stands for an address. The tests below keep the table one-to-one, make sure no new fragment
/// occurs in the reference data (so turning it back cannot touch reference wording), and that
/// the engine's texts use the new fragments and no longer the old ones.
const REWORDED: [(&str, &str); 50] = [
    ("暂时无法检测出口：", "暂时无法检测出口 IP："),
    ("经海外出口访问", "经线路访问"),
    ("按域名的出口检测失败：", "按域名检测出口 IP 失败："),
    ("按域名访问时出口是 ", "按域名访问时出口 IP 是 "),
    ("）出去！", "）访问！"),
    ("海外流量", "海外网站"),
    ("出口是另一条线路的 IP（", "出口 IP 是另一条线路的（"),
    ("出口落在了中转服务器上", "出口 IP 落在了中转服务器上"),
    ("，没有到达线路的落地出口。", "，不是线路的落地 IP。"),
    ("出口已核对：", "出口 IP 已核对："),
    ("出口 {} 与", "出口 IP {} 与"),
    ("确认出口 {}。", "确认出口 IP {}。"),
    (
        "线路出口所在的网络内，出口与本地 IP 相同",
        "线路出口 IP 所在的网络内，出口 IP 与本地 IP 相同",
    ),
    (
        "不少线路的出口本来就会变化",
        "不少线路的出口 IP 本来就会变化",
    ),
    ("「线路」", "“线路”"),
    ("核对出口", "核对出口 IP"),
    ("网络核心启动超时，", "连接启动超时，"),
    ("网络核心启动后立即退出", "连接刚建立就中断了"),
    ("网络核心多次意外退出", "连接多次意外中断"),
    ("网络核心意外退出", "连接意外中断"),
    ("网络核心已退出", "连接已中断"),
    ("核心已强制结束，", "连接未能正常关闭，已强制结束，"),
    ("核心未响应，已强制结束", "连接没有响应，已强制关闭"),
    ("网络核心未能启动，", "连接没能建立，"),
    ("网络核心未能停止，", "原来的连接未能关闭，"),
    ("正在重启网络核心以切换到", "正在重新连接以切换到"),
    ("正在重启网络核心，", "正在重新连接，"),
    ("网络核心重启期间，", "重新连接期间，"),
    ("配置无法被网络核心识别：", "连接配置无法识别："),
    ("在出口网络内", "在出口 IP 所在网络内"),
    ("出口与所选线路不一致", "出口 IP 不是所选线路的"),
    ("家宽出口没有到达家里", "流量停在了中转服务器"),
    ("出口无法访问海外", "这条线路打不开海外网站"),
    ("核心退出后立即复查", "连接恢复后立即复查"),
    ("已见出口", "已见过的出口 IP"),
    ("）出口一致", "）出口 IP 一致"),
    ("网络核心未运行", "连接未建立"),
    ("隧道出口", "所选线路的出口 IP"),
    ("出口已恢复正常", "出口 IP 已恢复正常"),
    ("；海外流量正在走真实 IP", "；海外网站正在用真实 IP"),
    (
        "海外流量正在走真实 IP，请检查",
        "海外网站正在用真实 IP，请检查",
    ),
    ("，海外流量正在走真实 IP。", "，海外网站正在用真实 IP。"),
    (
        "海外流量正在走真实 IP，正在自动重连",
        "海外网站正在用真实 IP，正在自动重连",
    ),
    (
        "海外流量正在走真实 IP，",
        "海外网站正在用你的真实 IP 访问，",
    ),
    (
        "网络核心已退出 · 海外流量正在走真实 IP",
        "连接意外中断 · 海外网站正在用真实 IP",
    ),
    (
        "自动重连失败 · 海外流量正在走真实 IP",
        "自动重连失败 · 海外网站正在用真实 IP",
    ),
    ("海外流量正在走真实 IP", "海外网站正在用你的真实 IP"),
    ("可能走真实 IP", "可能用真实 IP"),
    ("不走真实 IP", "不会用真实 IP"),
    ("海外流量走真实 IP", "海外网站正在用真实 IP"),
];

/// Alert titles renamed on purpose where the previous implementation used one title for the alert
/// and another wording for the same state elsewhere, which now share one wording (so a fragment in
/// [`REWORDED`] cannot stand for both), as (alert code, old title, new title). Compared exactly:
/// the alert of that code with the old title must now have the new one; in the `alert` event
/// (`title：message`) the title is compared the same way and the rest as usual. An alert code may
/// have several titles (`CORE_RESTART_EXHAUSTED`: after failed restarts, after repeated crashes);
/// a new title may then be one the reference already used for another title of the same code,
/// which is what the same state is called elsewhere.
const RETITLED: [(&str, &str, &str); 3] = [
    (
        "EXIT_LEAK",
        "海外流量正在用真实 IP",
        "海外网站正在用你的真实 IP",
    ),
    ("CORE_EXITED", "网络核心已退出", "连接意外中断"),
    // After repeated crashes automatic reconnecting stops: the main window and the tray say
    // “自动重连失败” for that state, as the reference did after failed restarts.
    ("CORE_RESTART_EXHAUSTED", "网络核心多次退出", "自动重连失败"),
];

/// Whether `text` is the alert title `title` or an `alert` event message starting with it.
fn has_title(text: &str, title: &str) -> bool {
    text == title
        || text
            .strip_prefix(title)
            .is_some_and(|rest| rest.starts_with('：'))
}

/// The renamed title of the reference's alert `code` whose title or event message is `old`, if
/// any: (old title, new title).
fn retitled(code: &str, old: &str) -> Option<(&'static str, &'static str)> {
    RETITLED
        .iter()
        .find(|(c, title, _)| *c == code && has_title(old, title))
        .map(|(_, old, new)| (*old, *new))
}

/// What `{}` in [`REWORDED`] may stand for: an address (digits, letters, `.`, `:`, with at least one
/// digit).
fn address_like(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == ':')
}

/// Replaces one side of [`REWORDED`] by the other, longest fragment first.
fn swap_wording(text: &str, new_to_old: bool) -> String {
    let mut table: Vec<(&str, &str)> = REWORDED
        .iter()
        .map(|(old, new)| {
            if new_to_old {
                (*new, *old)
            } else {
                (*old, *new)
            }
        })
        .collect();
    table.sort_by_key(|(from, _)| std::cmp::Reverse(from.chars().count()));
    let mut out = text.to_owned();
    for (from, to) in table {
        match (from.split_once("{}"), to.split_once("{}")) {
            (Some((pre, post)), Some((to_pre, to_post))) => {
                let mut result = String::new();
                let mut rest = out.as_str();
                while let Some(at) = rest.find(pre) {
                    let (head, tail) = rest.split_at(at);
                    let after = tail.get(pre.len()..).unwrap();
                    let captured = after.find(post).map(|end| {
                        (
                            after.get(..end).unwrap(),
                            after.get(end + post.len()..).unwrap(),
                        )
                    });
                    match captured {
                        Some((address, remainder)) if address_like(address) => {
                            result.push_str(head);
                            result.push_str(to_pre);
                            result.push_str(address);
                            result.push_str(to_post);
                            rest = remainder;
                        }
                        _ => {
                            result.push_str(head);
                            result.push_str(pre);
                            rest = after;
                        }
                    }
                }
                result.push_str(rest);
                out = result;
            }
            _ => out = out.replace(from, to),
        }
    }
    out
}

/// The new wording turned back into the old one.
fn unreword(text: &str) -> String {
    swap_wording(text, true)
}

/// Reference input written in the old wording (for example a stored finding fed to the
/// presenter), in the new one.
fn reword(text: &str) -> String {
    swap_wording(text, false)
}

/// Line names are quoted now (“名称”); the previous implementation put spaces around Latin
/// names instead. Applied to both sides once the names are replaced by the placeholder.
fn unquote_names(text: &str) -> String {
    text.replace("“<线路>”", "<线路>")
        .replace(" <线路> ", "<线路>")
        .replace(" <线路>", "<线路>")
        .replace("<线路> ", "<线路>")
}

#[test]
fn reworded_table_is_one_to_one() {
    let mut olds = std::collections::HashSet::new();
    let mut news = std::collections::HashSet::new();
    for (old, new) in REWORDED {
        assert!(
            !old.is_empty() && !new.is_empty() && old != new,
            "{old} / {new}"
        );
        assert!(olds.insert(old), "old wording listed twice: {old}");
        assert!(news.insert(new), "new wording listed twice: {new}");
        assert_eq!(
            old.matches("{}").count(),
            new.matches("{}").count(),
            "{old}"
        );
        assert!(old.matches("{}").count() <= 1, "{old}");
        // Turning a new fragment back gives exactly its old one.
        let sample_new = new.replace("{}", "203.0.113.5");
        let sample_old = old.replace("{}", "203.0.113.5");
        assert_eq!(unreword(&sample_new), sample_old, "{new}");
        assert_eq!(reword(&sample_old), sample_new, "{old}");
    }
}

#[test]
fn reworded_fragments_are_safe_to_turn_back_and_used_by_the_engine() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut reference = String::new();
    let mut stack = vec![root.join("../../fixtures/csharp")];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                // JSON escapes non-ASCII text; read it back as values.
                match serde_json::from_str::<Value>(&text) {
                    Ok(v) => reference.push_str(&v.to_string()),
                    Err(_) => reference.push_str(&text),
                }
            }
        }
    }
    let source = std::fs::read_to_string(root.join("src/text.rs")).unwrap();
    for (old, new) in REWORDED {
        for part in new.split("{}").filter(|p| p.chars().count() > 2) {
            if !new.contains("{}") {
                assert!(
                    !reference.contains(part),
                    "new wording {part} occurs in the reference data"
                );
            }
            assert!(source.contains(part), "the engine does not use {part}");
        }
        if !old.contains("{}") {
            assert!(
                !source.replace(new, "").contains(old),
                "the engine still says {old}"
            );
        }
    }
}

/// The titles the reference data (JSON text) gives alerts of `code`.
fn reference_titles(reference: &str, code: &str) -> Vec<String> {
    fn walk(v: &Value, code: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if m.get("code").and_then(Value::as_str) == Some(code)
                    && let Some(title) = m.get("title").and_then(Value::as_str)
                {
                    out.push(title.to_owned());
                }
                m.values().for_each(|x| walk(x, code, out));
            }
            Value::Array(items) => items.iter().for_each(|x| walk(x, code, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(&serde_json::from_str(reference).unwrap(), code, &mut out);
    out
}

#[test]
fn retitled_alerts_are_registered_once_and_used_by_the_engine() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let reference =
        std::fs::read_to_string(root.join("../../fixtures/csharp/session/connection-session.json"))
            .unwrap();
    let reference = serde_json::from_str::<Value>(&reference)
        .unwrap()
        .to_string();
    let source = std::fs::read_to_string(root.join("src/text.rs")).unwrap();
    let mut titles = std::collections::HashSet::new();
    for (code, old, new) in RETITLED {
        assert!(titles.insert((code, old)), "{code} {old} listed twice");
        assert_ne!(old, new);
        // The old title is the reference's title of that alert, the new one is not reference
        // wording (unless the reference already gave it to another alert of the same code), and
        // the engine says it.
        assert!(
            reference.contains(&format!("\"code\":\"{code}\"")),
            "{code} not in the reference"
        );
        assert!(
            reference.contains(&format!("\"title\":\"{old}\"")),
            "{old} is no alert title in the reference"
        );
        assert!(
            !reference.contains(new) || reference_titles(&reference, code).iter().any(|t| t == new),
            "{new} occurs in the reference"
        );
        assert!(
            source.contains(&format!("\"{new}\"")),
            "the engine does not say {new}"
        );
    }
}

#[derive(Default)]
struct Report {
    compared: usize,
    generalized: Vec<String>,
    divergences: Vec<String>,
    failures: Vec<String>,
}

impl Report {
    fn text(&mut self, names: &[String], what: &str, old: &str, new: &str) {
        self.compared += 1;
        if old == new {
            return;
        }
        // Registered rewording is turned back first; everything else is compared as before.
        let unreworded = unreword(new);
        let new = unreworded.as_str();
        if old == new {
            return;
        }
        let mut sorted: Vec<&String> = names.iter().collect();
        sorted.sort_by_key(|n| std::cmp::Reverse(n.len()));
        let (mut o, mut n) = (old.to_owned(), new.to_owned());
        for name in sorted {
            o = o.replace(name.as_str(), "<线路>");
            n = n.replace(name.as_str(), "<线路>");
        }
        let (o, n) = (unquote_names(&o), unquote_names(&n));
        if o == n {
            return;
        }
        if o != n && GENERALIZED.iter().any(|m| n.contains(m)) {
            self.generalized
                .push(format!("{what}: 「{old}」→「{new}」"));
        } else {
            self.failures
                .push(format!("{what}: expected 「{old}」, got 「{new}」"));
        }
    }

    /// An alert title, or an `alert` event message (`title：message`), of alert `code`: a title in
    /// [`RETITLED`] is compared exactly against the registered pair, the rest as usual.
    fn alert_text(&mut self, names: &[String], what: &str, code: &str, old: &str, new: &str) {
        let Some((old_title, new_title)) = retitled(code, old) else {
            self.text(names, what, old, new);
            return;
        };
        let split = |text: &str, title: &str| -> Option<String> {
            if text == title {
                Some(String::new())
            } else {
                text.strip_prefix(title)
                    .and_then(|rest| rest.strip_prefix("："))
                    .map(str::to_owned)
            }
        };
        match (split(old, old_title), split(new, new_title)) {
            (Some(old_rest), Some(new_rest)) if old_rest.is_empty() == new_rest.is_empty() => {
                if old_rest.is_empty() {
                    self.compared += 1;
                } else {
                    self.text(names, what, &old_rest, &new_rest);
                }
            }
            _ => self
                .failures
                .push(format!("{what}: expected 「{old}」, got 「{new}」 (renamed title {old_title} → {new_title})")),
        }
    }

    fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, old: T, new: T) {
        self.compared += 1;
        if old != new {
            self.failures
                .push(format!("{what}: expected {old:?}, got {new:?}"));
        }
    }

    fn finish(self, title: &str) {
        println!(
            "{title}: {} comparisons, {} generalized wording, {} rule-based divergences, {} failures",
            self.compared,
            self.generalized.len(),
            self.divergences.len(),
            self.failures.len()
        );
        for g in self.generalized.iter().take(400) {
            println!("  generalized {g}");
        }
        for d in &self.divergences {
            println!("  divergence {d}");
        }
        for f in self.failures.iter().take(80) {
            println!("  FAIL {f}");
        }
        assert!(
            self.failures.is_empty(),
            "{title}: {} mismatches (see output)",
            self.failures.len()
        );
    }
}

// ------------------------------------------------------------------ verify

struct ScriptTransport {
    get: HashMap<String, Value>,
    resolve: Mutex<VecDeque<Value>>,
    calls: Mutex<Vec<String>>,
    resolve_calls: Mutex<u32>,
}

#[async_trait::async_trait]
impl ProbeTransport for ScriptTransport {
    async fn get(&self, url: &str, accept: Option<&str>) -> Result<String, ProbeError> {
        let call = match accept {
            Some(a) => format!("GET {url} accept={a}"),
            None => format!("GET {url}"),
        };
        self.calls.lock().unwrap().push(call);
        match self.get.get(url) {
            Some(v) if v.get("body").is_some() => Ok(v["body"].as_str().unwrap().to_owned()),
            Some(v) => Err(ProbeError(v["error"].as_str().unwrap().to_owned())),
            None => Err(ProbeError(format!("unscripted {url}"))),
        }
    }

    async fn resolve(&self, host: &str) -> ResolveResult {
        self.calls.lock().unwrap().push(format!("RESOLVE {host}"));
        *self.resolve_calls.lock().unwrap() += 1;
        let next = self.resolve.lock().unwrap().pop_front();
        match next {
            Some(r) => {
                let ms = r["elapsed_ms"].as_f64().unwrap();
                ResolveResult {
                    addresses: r["addresses"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(s)
                        .collect(),
                    outcome: outcome(&r["outcome"]),
                    error: s(&r["error"]),
                    elapsed: Duration::from_nanos((ms * 1_000_000.0).round() as u64),
                }
            }
            None => ResolveResult::of(vec![], Duration::ZERO),
        }
    }
}

fn compare_findings(r: &mut Report, names: &[String], ctx: &str, old: &Value, new: &[Finding]) {
    let old = old.as_array().unwrap();
    r.eq(&format!("{ctx} finding count"), old.len(), new.len());
    for (n, (o, f)) in old.iter().zip(new.iter()).enumerate() {
        r.eq(
            &format!("{ctx} finding {n} code"),
            map_code(o["code"].as_str().unwrap()),
            f.code.clone(),
        );
        r.eq(
            &format!("{ctx} finding {n} verdict"),
            verdict(&o["verdict"]),
            f.verdict,
        );
        r.text(
            names,
            &format!("{ctx} finding {n} message"),
            o["message"].as_str().unwrap(),
            &f.message,
        );
    }
}

#[test]
#[cfg_attr(
    not(qz_golden_verify),
    ignore = "fixtures/csharp/verify/exit-verifier.json is absent"
)]
fn golden_exit_verifier() {
    let data = fixture("verify/exit-verifier.json");
    let mut report = Report::default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    for case in data["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let line = line_from_profile(&input["exit"]);
        let lines: Vec<LineInfo> = input["all_exits"]
            .as_array()
            .unwrap()
            .iter()
            .map(line_from_profile)
            .collect();
        let names: Vec<String> = lines.iter().map(|l| l.name.clone()).collect();
        let both = input["exit"]["expected"]["static_ip"].is_string()
            && input["exit"]["expected"]["ddns_name"].is_string();
        let before = &input["memory_before"];
        let mut memory = LineMemory {
            last_confirmed_ip: s(&before["last_confirmed_ip"]),
            last_confirmed_at: opt_time(&before["last_confirmed_at"]),
            first_mismatch_at: opt_time(&before["first_mismatch_at"]),
            ..LineMemory::default()
        };
        let start = parse_time(input["start_utc"].as_str().unwrap());
        let clock = ManualClock::new(start);
        let mut ticks_total: i64 = 0;
        let outputs = case["output"]["rounds"].as_array().unwrap();
        for (k, (round, out)) in input["rounds"]
            .as_array()
            .unwrap()
            .iter()
            .zip(outputs)
            .enumerate()
        {
            let ctx = format!("{name} round {k}");
            // The old clock counted 100 ns ticks; this one counts milliseconds, so the sum is rounded once.
            ticks_total += round["advance_ticks_before"].as_i64().unwrap();
            clock.set(Timestamp(start.0 + ticks_total / 10_000));
            let t = &round["transport"];
            let transport = ScriptTransport {
                get: t["get"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                resolve: Mutex::new(t["resolve"].as_array().unwrap().iter().cloned().collect()),
                calls: Mutex::new(Vec::new()),
                resolve_calls: Mutex::new(0),
            };
            let verifier = ExitVerifier::new(transport, Arc::new(clock.clone()))
                .with_dns_retry_delay(Duration::ZERO);
            let result = rt
                .block_on(verifier.verify(&line, &lines, &mut memory, &CancellationToken::new()))
                .unwrap();
            let old = &out["result"];
            report.eq(
                &format!("{ctx} at"),
                parse_time(old["at"].as_str().unwrap()),
                result.at,
            );
            report.eq(
                &format!("{ctx} exit_ip"),
                s(&old["exit_ip"]),
                result.exit_ip.clone(),
            );
            report.eq(
                &format!("{ctx} domain_exit_ip"),
                s(&old["domain_exit_ip"]),
                result.domain_exit_ip.clone(),
            );
            report.eq(
                &format!("{ctx} real_ip"),
                s(&old["real_ip"]),
                result.real_ip.clone(),
            );
            report.eq(
                &format!("{ctx} dns_through_tunnel"),
                old["dns_through_tunnel"].as_bool(),
                result.dns_through_tunnel,
            );
            report.eq(
                &format!("{ctx} china_reachable"),
                old["china_reachable"].as_bool().unwrap(),
                result.china_reachable,
            );
            let expected = result_from(old, &line.id, result.at);
            report.eq(
                &format!("{ctx} dns_attempts"),
                expected.dns_attempts.clone(),
                result.dns_attempts.clone(),
            );

            // Leak first: the old order named another exit's IP or a relay first even when the exit was the real IP.
            let old_codes: Vec<String> = expected.findings.iter().map(|f| f.code.clone()).collect();
            let leak_first = result.has("EXIT_LEAK")
                && !expected.has("EXIT_LEAK")
                && (expected.has("EXIT_MISMATCH") || expected.has("EXIT_VIA_RELAY"))
                && result.exit_ip.is_some()
                && result.exit_ip == result.real_ip;
            if leak_first {
                report.divergences.push(format!(
                    "{ctx}: real IP as exit reported as EXIT_LEAK (old: {old_codes:?})"
                ));
            } else {
                compare_findings(
                    &mut report,
                    &names,
                    &ctx,
                    &old["findings"],
                    &result.findings,
                );
                report.eq(
                    &format!("{ctx} overall"),
                    verdict(&old["overall"]),
                    result.overall(),
                );
                report.eq(
                    &format!("{ctx} exit_confirmed"),
                    old["exit_confirmed"].as_bool().unwrap(),
                    result.exit_confirmed(),
                );
                report.eq(
                    &format!("{ctx} worst"),
                    old["worst"]
                        .get("code")
                        .and_then(Value::as_str)
                        .map(map_code),
                    result.worst().map(|f| f.code.clone()),
                );
            }
            if both {
                report.divergences.push(format!("{ctx}: a line has one check mode; the domain of a fixed-IP exit is not resolved"));
            } else {
                report.eq(
                    &format!("{ctx} expected_ips"),
                    expected.expected_ips.clone(),
                    result.expected_ips.clone(),
                );
                let mut old_calls: Vec<String> = out["calls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(s)
                    .collect();
                let mut new_calls = verifier_calls(&verifier);
                old_calls.sort();
                new_calls.sort();
                report.eq(&format!("{ctx} calls"), old_calls, new_calls);
            }
            report.eq(
                &format!("{ctx} resolve_calls"),
                u32::try_from(out["resolve_calls"].as_u64().unwrap()).unwrap(),
                *verifier_transport(&verifier).resolve_calls.lock().unwrap(),
            );
            let after = &out["memory_after"];
            report.eq(
                &format!("{ctx} memory last_confirmed_ip"),
                s(&after["last_confirmed_ip"]),
                memory.last_confirmed_ip.clone(),
            );
            report.eq(
                &format!("{ctx} memory last_confirmed_at"),
                opt_time(&after["last_confirmed_at"]),
                memory.last_confirmed_at,
            );
            report.eq(
                &format!("{ctx} memory first_mismatch_at"),
                opt_time(&after["first_mismatch_at"]),
                memory.first_mismatch_at,
            );
            report.eq(
                &format!("{ctx} memory learned_ip"),
                None,
                memory.learned_ip.clone(),
            );
        }
    }
    report.finish("exit-verifier");
}

fn verifier_transport(v: &ExitVerifier<ScriptTransport>) -> &ScriptTransport {
    v.transport()
}

fn verifier_calls(v: &ExitVerifier<ScriptTransport>) -> Vec<String> {
    v.transport().calls.lock().unwrap().clone()
}

#[test]
#[cfg_attr(
    not(qz_golden_worst),
    ignore = "fixtures/csharp/verify/worst.json is absent"
)]
fn golden_worst() {
    let data = fixture("verify/worst.json");
    let mut report = Report::default();
    for case in data["cases"].as_array().unwrap() {
        let ctx = case["name"].as_str().unwrap();
        let r = result_from(
            &serde_json::json!({ "findings": case["input"]["findings"] }),
            &a(),
            T0,
        );
        let out = &case["output"];
        report.eq(
            &format!("{ctx} overall"),
            verdict(&out["overall"]),
            r.overall(),
        );
        report.eq(
            &format!("{ctx} exit_confirmed"),
            out["exit_confirmed"].as_bool().unwrap(),
            r.exit_confirmed(),
        );
        report.eq(
            &format!("{ctx} worst"),
            out["worst"]
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned),
            r.worst().map(|f| f.message.clone()),
        );
        report.eq(
            &format!("{ctx} has EXIT_OK"),
            out["has_exit_ok"].as_bool().unwrap(),
            r.has("EXIT_OK"),
        );
    }
    report.finish("worst");
}

// ------------------------------------------------------------------ presenter

fn stage(v: &Value) -> Stage {
    match v.as_str().unwrap() {
        "Idle" => Stage::Idle,
        "Starting" => Stage::Starting,
        "Running" => Stage::Running,
        "Switching" => Stage::Switching,
        "Restarting" => Stage::Restarting,
        "Stopping" => Stage::Stopping,
        _ => Stage::Failed,
    }
}

fn health(v: &Value) -> Health {
    match v.as_str().unwrap() {
        "Gray" => Health::Gray,
        "Green" => Health::Green,
        "Yellow" => Health::Yellow,
        _ => Health::Red,
    }
}

fn mode(v: &Value) -> Option<SwitchMode> {
    v.as_str().map(|m| {
        if m == "Hot" {
            SwitchMode::Hot
        } else {
            SwitchMode::Single
        }
    })
}

fn id(v: &Value) -> Option<LineId> {
    v.as_str().map(LineId::new)
}

fn json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap()
}

#[test]
#[cfg_attr(
    not(qz_golden_presenter),
    ignore = "fixtures/csharp/presenter/status-presenter.json is absent"
)]
fn golden_status_presenter() {
    let data = fixture("presenter/status-presenter.json");
    let mut report = Report::default();
    for case in data["cases"].as_array().unwrap() {
        let ctx = case["name"].as_str().unwrap();
        let i = &case["input"];
        let out = &case["output"];
        let profiles: Vec<LineInfo> = i["exits"]
            .as_array()
            .unwrap()
            .iter()
            .map(line_from_profile)
            .collect();
        // The one remembered dynamic-DNS address (its key named the old exit).
        let last_confirmed = i
            .as_object()
            .unwrap()
            .iter()
            .find(|(k, _)| k.starts_with("last_confirmed_"))
            .and_then(|(_, v)| s(v));
        // Display order and names come from the old cards (it always showed its fixed set).
        let lines: Vec<LineEntry> = out["exits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|card| {
                let lid = LineId::new(card["id"].as_str().unwrap());
                let profile = profiles.iter().find(|p| p.id == lid);
                let check = profile.map(|p| p.check.clone()).unwrap_or_default();
                LineEntry {
                    id: lid,
                    name: card["name"].as_str().unwrap().to_owned(),
                    descriptor: None,
                    last_confirmed_ip: matches!(check, ExitCheck::FollowDomain { .. })
                        .then(|| last_confirmed.clone())
                        .flatten(),
                    check,
                    learned_ip: None,
                }
            })
            .collect();
        let names: Vec<String> = lines.iter().map(|l| l.name.clone()).collect();
        let verification = i["verification"].is_object().then(|| {
            let v = &i["verification"];
            result_from(
                v,
                &LineId::new(v["exit_id"].as_str().unwrap()),
                parse_time(v["at"].as_str().unwrap()),
            )
        });
        let input = PresenterInput {
            stage: stage(&i["stage"]),
            health: health(&i["health"]),
            message: i["message"].as_str().unwrap().to_owned(),
            desired_line: id(&i["desired_exit"]),
            active_line: id(&i["active_exit"]),
            previous_line: id(&i["previous_exit"]),
            switch_closed: i["switch_closed"]
                .as_u64()
                .map(|n| u32::try_from(n).unwrap()),
            verification,
            started: opt_time(&i["started"]),
            checking: i["checking"].as_bool().unwrap(),
            restart_at: opt_time(&i["restart_at"]),
            last_core_exit_at: opt_time(&i["last_core_exit_at"]),
            restart_attempt: u32::try_from(i["restart_attempt"].as_u64().unwrap()).unwrap(),
            mode: mode(&i["mode"]).unwrap(),
            loaded_mode: mode(&i["loaded_mode"]),
            switching_hot: i["switching_hot"].as_bool().unwrap(),
            lines,
            usable_lines: i["usable_exits"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(id)
                .collect(),
            foreign_core: i["foreign_core"].as_bool().unwrap(),
            direct_program_count: u32::try_from(i["direct_program_count"].as_u64().unwrap())
                .unwrap(),
            now: parse_time(i["now"].as_str().unwrap()),
            local_offset_minutes: 480,
        };
        let current = if input.stage == Stage::Switching {
            input.desired_line.clone()
        } else {
            input
                .active_line
                .clone()
                .or_else(|| input.desired_line.clone())
        };
        let current_has_profile = current
            .as_ref()
            .is_some_and(|c| profiles.iter().any(|p| &p.id == c));
        let view = present(&input);
        let new = json(&view);

        for key in [
            "health",
            "tone",
            "ring",
            "ring_icon",
            "countdown_seconds",
            "action",
            "show_disconnect",
            "can_verify",
        ] {
            report.eq(&format!("{ctx} {key}"), out[key].clone(), new[key].clone());
        }
        for key in [
            "chip",
            "title",
            "message",
            "check_footer",
            "tray_status_line",
            "tray_connect_text",
            "tray_tooltip",
        ] {
            report.text(
                &names,
                &format!("{ctx} {key}"),
                out[key].as_str().unwrap(),
                new[key].as_str().unwrap(),
            );
        }
        for key in ["caution", "danger_meta", "danger_strip", "tray_sub_line"] {
            match (out[key].as_str(), new[key].as_str()) {
                (Some(o), Some(n)) => report.text(&names, &format!("{ctx} {key}"), o, n),
                (o, n) => report.eq(&format!("{ctx} {key}"), o, n),
            }
        }
        let fraction =
            (out["countdown_fraction"].as_f64().unwrap() - view.countdown_fraction).abs();
        report.eq(&format!("{ctx} countdown_fraction"), true, fraction < 1e-6);
        let old_stats = out["stats"].as_array().unwrap();
        report.eq(
            &format!("{ctx} stat count"),
            old_stats.len(),
            view.stats.len(),
        );
        for (o, n) in old_stats.iter().zip(view.stats.iter()) {
            report.text(
                &names,
                &format!("{ctx} stat label"),
                o["label"].as_str().unwrap(),
                &n.label,
            );
            report.text(
                &names,
                &format!("{ctx} stat value"),
                o["value"].as_str().unwrap(),
                &n.value,
            );
            report.eq(
                &format!("{ctx} stat tone"),
                o["tone"].clone(),
                json(&n.tone),
            );
        }
        report.eq(
            &format!("{ctx} check_summary"),
            out["check_summary"].clone(),
            new["check_summary"].clone(),
        );
        report.eq(
            &format!("{ctx} nav_status"),
            out["nav_status"].clone(),
            new["nav_status"].clone(),
        );
        report.eq(
            &format!("{ctx} offer_switch_to"),
            out["offer_switch_to"].clone(),
            new["offer_switch_to"].clone(),
        );
        if let (Some(o), Some(n)) = (
            out["offer_switch_name"].as_str(),
            view.offer_switch_name.as_deref(),
        ) {
            if o != n {
                // The old short name dropped the fixed-IP suffix of one particular exit name.
                report.eq(
                    &format!("{ctx} offer_switch_name"),
                    o.to_owned(),
                    n.replace(" 固定 IP", ""),
                );
                report
                    .divergences
                    .push(format!("{ctx}: offer name keeps the full line name ({n})"));
            }
        } else {
            report.eq(
                &format!("{ctx} offer_switch_name"),
                out["offer_switch_name"].clone(),
                new["offer_switch_name"].clone(),
            );
        }
        let old_rows = out["checks"].as_array().unwrap();
        report.eq(
            &format!("{ctx} check rows"),
            old_rows.len(),
            view.checks.len(),
        );
        for (o, n) in old_rows.iter().zip(view.checks.iter()) {
            let key = o["key"].as_str().unwrap();
            if key == "expected" && !current_has_profile {
                report
                    .divergences
                    .push(format!("{ctx}: expected row of a line without a profile"));
                continue;
            }
            let rctx = format!("{ctx} check {key}");
            report.eq(&format!("{rctx} key"), key, n.key.as_str());
            report.eq(&format!("{rctx} state"), o["state"].clone(), json(&n.state));
            report.eq(
                &format!("{rctx} detail_alert"),
                o["detail_alert"].as_bool().unwrap(),
                n.detail_alert,
            );
            report.text(
                &names,
                &format!("{rctx} title"),
                o["title"].as_str().unwrap(),
                &n.title,
            );
            report.text(
                &names,
                &format!("{rctx} detail"),
                o["detail"].as_str().unwrap(),
                &n.detail,
            );
        }
        // Cards, the footnote under them and the tray's line entries describe lines generically now; compare
        // what does not depend on the old fixed descriptions.
        let old_cards = out["exits"].as_array().unwrap();
        for (o, n) in old_cards.iter().zip(view.lines.iter()) {
            let cctx = format!("{ctx} card {}", n.id);
            match (o["tag"].as_object(), &n.tag) {
                (Some(ot), Some(nt)) => {
                    report.text(
                        &names,
                        &format!("{cctx} tag"),
                        ot["text"].as_str().unwrap(),
                        &nt.text,
                    );
                    report.eq(
                        &format!("{cctx} tag tone"),
                        ot["tone"].clone(),
                        json(&nt.tone),
                    );
                }
                (ot, nt) => report.eq(&format!("{cctx} tag present"), ot.is_some(), nt.is_some()),
            }
            report.eq(
                &format!("{cctx} configured"),
                o["configured"].as_bool().unwrap(),
                n.configured,
            );
            report.eq(
                &format!("{cctx} selected"),
                o["selected"].as_bool().unwrap(),
                n.selected,
            );
            report.eq(
                &format!("{cctx} enabled"),
                o["enabled"].as_bool().unwrap(),
                n.enabled,
            );
        }
        let foot = &out["exit_footnote"];
        let (old_title, new_title) = (
            foot["title"].as_str().unwrap(),
            view.line_footnote.title.as_str(),
        );
        // The same footnote, registered rewording of its title aside (see [`REWORDED`]).
        if old_title == new_title || old_title == unreword(new_title) {
            report.text(
                &names,
                &format!("{ctx} footnote text"),
                foot["text"].as_str().unwrap(),
                &view.line_footnote.text,
            );
            report.eq(
                &format!("{ctx} footnote shield"),
                foot["shield"].as_bool().unwrap(),
                view.line_footnote.shield,
            );
        } else if names.iter().any(|n| old_title == format!("{n}尚未配置")) {
            // The old hint named the one optional exit; now it speaks of having no usable line or an incomplete
            // chosen line, and is otherwise absent.
            report
                .generalized
                .push(format!("{ctx} footnote: 「{old_title}」→「{new_title}」"));
        } else {
            report.text(
                &names,
                &format!("{ctx} footnote title"),
                old_title,
                new_title,
            );
        }
    }
    report.finish("status-presenter");
}

// ------------------------------------------------------------------ session

fn options_from(o: &Value) -> SessionOptions {
    let ms = |k: &str| Duration::from_millis(o[k].as_u64().unwrap());
    let list = |k: &str| {
        o[k].as_array()
            .unwrap()
            .iter()
            .map(|v| Duration::from_millis(v.as_u64().unwrap()))
            .collect()
    };
    SessionOptions {
        ready_timeout: ms("ready_timeout_ms"),
        check_timeout: ms("check_timeout_ms"),
        verify_interval: ms("verify_interval_ms"),
        verify_retry: list("verify_retry_ms"),
        network_debounce: ms("network_debounce_ms"),
        restart_delays: list("restart_delays_ms"),
        restart_window: ms("restart_window_ms"),
        unreachable_after: ms("unreachable_after_ms"),
        alert_cooldown: ms("alert_cooldown_ms"),
        switch_timeout: ms("switch_timeout_ms"),
        ..SessionOptions::default()
    }
}

/// The fixture's default verification: the first exit id of the case gets the fixed address, the others the
/// domain one (read from the case's own description).
fn default_result(line: &LineId, at: Timestamp, fixed_id: &str) -> VerificationResult {
    let mut r = ok_result(line, at);
    r.exit_ip = Some(if line.as_str() == fixed_id {
        FIXED_IP.into()
    } else {
        DOMAIN_IP.into()
    });
    r.real_ip = Some("198.51.100.99".into());
    r
}

#[test]
#[cfg_attr(
    not(qz_golden_session),
    ignore = "fixtures/csharp/session/connection-session.json is absent"
)]
fn golden_connection_session() {
    let data = fixture("session/connection-session.json");
    let mut report = Report::default();
    for case in data["cases"].as_array().unwrap() {
        let cname = case["name"].as_str().unwrap();
        let input = &case["input"];
        // "exit_ip = 203.0.113.10 for <id> else 192.0.2.77, ..."
        let fixed_id = input["default_verify"]
            .as_str()
            .unwrap()
            .split(" for ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap()
            .trim_end_matches(',')
            .to_owned();
        let names_map = input["exit_names"].as_object().unwrap();
        let names: Vec<String> = names_map.values().filter_map(s).collect();
        let mut h =
            Harness::with_options(id(&input["desired_exit"]), options_from(&input["options"]));
        h.clock
            .set(parse_time(input["start_utc"].as_str().unwrap()));
        *h.names.lock().unwrap() = names_map
            .iter()
            .map(|(k, v)| (LineId::new(k), s(v).unwrap()))
            .collect();
        h.set_usable(
            &input["usable_exits"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(id)
                .collect::<Vec<_>>(),
        );
        h.core().tail.clear();
        let fixed = fixed_id.clone();
        h.default_verify = Some(Box::new(move |l: &LineId, at: Timestamp| {
            default_result(l, at, &fixed)
        }));
        let mut seen_events = 0usize;
        let mut seen_alerts = 0usize;
        let mut seen_desired = 0usize;
        let mut held_events: Vec<Value> = Vec::new();
        let mut held_alerts: Vec<Value> = Vec::new();
        let mut held_desired: Vec<LineId> = Vec::new();

        for (k, entry) in case["output"]["trace"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let step = &entry["step"];
            let op = step["op"].as_str().unwrap();
            let ctx = format!("{cname} step {k} ({op})");
            match op {
                "start" => h.session.start(),
                "stop" => h.session.stop(),
                "switch" => h
                    .session
                    .switch_to(&LineId::new(step["exit"].as_str().unwrap())),
                "tick" => h.session.tick(),
                "network_changed" => h.session.network_changed(),
                "restart_now" => h.session.restart_now(),
                "verify_now" => h.session.verify_now(),
                "set_mode" => h.session.set_mode(mode(&step["mode"]).unwrap()),
                "set_usable" => h.set_usable(
                    &step["exits"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(id)
                        .collect::<Vec<_>>(),
                ),
                "dispose" => h.session.shutdown(),
                "advance" => {
                    h.clock
                        .advance(Duration::from_secs_f64(step["seconds"].as_f64().unwrap()));
                    // The host wakes the session at its next deadline; the old implementation polled readiness
                    // on a real timer. Only time limits of a waiting operation are due here.
                    if h.session.busy() {
                        h.session.tick();
                    }
                }
                "crash" => h.crash(i32::try_from(step["exit_code"].as_i64().unwrap()).unwrap()),
                "core" => {
                    let mut c = h.core();
                    if let Some(b) = step.get("check_blocks") {
                        c.hold_checks = b.as_bool().unwrap();
                    }
                    if let Some(e) = step.get("check_error") {
                        c.check_error = s(e);
                    }
                    if let Some(code) = step.get("die_on_start_with") {
                        c.die_on_start_with = code.as_i64().map(|x| i32::try_from(x).unwrap());
                    }
                    if let Some(r) = step.get("ready_on_start") {
                        c.not_ready_on_start = !r.as_bool().unwrap();
                    }
                    if let Some(g) = step.get("stop_graceful") {
                        c.stop_forced = !g.as_bool().unwrap();
                    }
                }
                "controller" => {
                    if let Some(list) = step.get("add_connections") {
                        for c in list.as_array().unwrap() {
                            let chains: Vec<&str> = c["chains"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .filter_map(Value::as_str)
                                .collect();
                            h.controller
                                .live
                                .push(conn(c["id"].as_str().unwrap(), &chains));
                        }
                    }
                    if let Some(e) = step.get("select_error") {
                        h.controller.select_error = s(e);
                    }
                }
                "build_error" => *h.build_error.lock().unwrap() = s(&step["message"]),
                "core_tail" => h.core().tail = step["text"].as_str().unwrap().to_owned(),
                "queue_verify" => {
                    let v = &step["verify"];
                    if let Some(result) = v.get("result") {
                        let result = result.clone();
                        h.push_verify(move |l, at| result_from(&result, l, at));
                    } else if v.get("pending").is_some() {
                        h.verify_script.push_back(Scripted::Hold);
                    } else {
                        h.verify_script
                            .push_back(Scripted::Fail(v["throw"].as_str().unwrap().to_owned()));
                    }
                }
                "release_pending" => {
                    let result = step["result"].clone();
                    h.release_verify_with(move |l, at| result_from(&result, l, at));
                }
                "release_check" => h.release_check(),
                other => panic!("unknown step {other}"),
            }
            h.settle();

            // Steps whose intermediate state differs by design are compared together at the window's end.
            let window = WINDOWS
                .iter()
                .find(|w| w.0 == cname && k >= w.1 && k <= w.2);
            held_events.extend(entry["events"].as_array().unwrap().iter().cloned());
            held_alerts.extend(entry["alerts"].as_array().unwrap().iter().cloned());
            held_desired.extend(
                entry["desired_exit_changed"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(id),
            );
            if let Some(w) = window {
                if k == w.1 {
                    report
                        .divergences
                        .push(format!("{cname} steps {}-{}: {}", w.1, w.2, w.3));
                }
                if k < w.2 {
                    continue;
                }
            }
            let mut old_events: Vec<Value> = std::mem::take(&mut held_events);
            let old_alerts: Vec<Value> = std::mem::take(&mut held_alerts);
            let old_desired: Vec<LineId> = std::mem::take(&mut held_desired);

            let st = &entry["state"];
            let snap = h.session.snapshot();
            report.eq(&format!("{ctx} stage"), stage(&st["stage"]), snap.stage);
            report.eq(&format!("{ctx} health"), health(&st["health"]), snap.health);
            report.text(
                &names,
                &format!("{ctx} message"),
                st["message"].as_str().unwrap(),
                &snap.message,
            );
            report.eq(
                &format!("{ctx} desired"),
                id(&st["desired_exit"]),
                snap.desired_line.clone(),
            );
            report.eq(
                &format!("{ctx} active"),
                id(&st["active_exit"]),
                snap.active_line.clone(),
            );
            report.eq(
                &format!("{ctx} previous"),
                id(&st["previous_exit"]),
                snap.previous_line.clone(),
            );
            report.eq(&format!("{ctx} mode"), mode(&st["mode"]), Some(snap.mode));
            report.eq(
                &format!("{ctx} loaded_mode"),
                mode(&st["loaded_mode"]),
                snap.loaded_mode,
            );
            report.eq(
                &format!("{ctx} switching_hot"),
                st["switching_hot"].as_bool().unwrap(),
                snap.switching_hot,
            );
            report.eq(
                &format!("{ctx} started"),
                opt_time(&st["started"]),
                snap.started,
            );
            let next = st["next_check"].as_str().unwrap();
            let next = if next.starts_with("9999") {
                None
            } else if next.starts_with("0001") {
                Some(Timestamp::MIN)
            } else {
                Some(parse_time(next))
            };
            report.eq(&format!("{ctx} next_check"), next, h.session.next_check());
            report.eq(
                &format!("{ctx} restart_at"),
                opt_time(&st["restart_at"]),
                snap.restart_at,
            );
            report.eq(
                &format!("{ctx} restart_attempt"),
                st["restart_attempt"].as_u64().unwrap(),
                u64::from(snap.restart_attempt),
            );
            report.eq(
                &format!("{ctx} last_core_exit_at"),
                opt_time(&st["last_core_exit_at"]),
                snap.last_core_exit_at,
            );
            report.eq(
                &format!("{ctx} last_switch_closed"),
                st["last_switch_closed"].as_u64(),
                snap.last_switch_closed.map(u64::from),
            );
            report.eq(
                &format!("{ctx} checking"),
                st["checking"].as_bool().unwrap(),
                snap.checking,
            );
            report.eq(
                &format!("{ctx} busy"),
                st["busy"].as_bool().unwrap(),
                snap.busy,
            );
            report.eq(
                &format!("{ctx} is_running"),
                st["is_running"].as_bool().unwrap(),
                h.session.is_running(),
            );
            match (st["last_verification"].is_object(), &snap.verification) {
                (true, Some(v)) => {
                    let old = &st["last_verification"];
                    report.eq(
                        &format!("{ctx} verification line"),
                        id(&old["exit_id"]),
                        Some(v.line_id.clone()),
                    );
                    report.eq(
                        &format!("{ctx} verification at"),
                        opt_time(&old["at"]),
                        Some(v.at),
                    );
                    compare_findings(
                        &mut report,
                        &names,
                        &format!("{ctx} verification"),
                        &old["findings"],
                        &v.findings,
                    );
                }
                (o, n) => report.eq(&format!("{ctx} verification present"), o, n.is_some()),
            }

            let events = h.events();
            let new_events = events.get(seen_events..).unwrap_or_default().to_vec();
            seen_events = events.len();
            superseded_verification(&mut report, &ctx, &mut old_events, &new_events);
            report.eq(
                &format!("{ctx} event count"),
                old_events.len(),
                new_events.len(),
            );
            for (n, (o, e)) in old_events.iter().zip(new_events.iter()).enumerate() {
                let ectx = format!("{ctx} event {n} {}", e.kind);
                report.eq(
                    &format!("{ectx} kind"),
                    o["kind"].as_str().unwrap(),
                    e.kind.as_str(),
                );
                report.eq(&format!("{ectx} level"), o["level"].clone(), json(&e.level));
                let alert_code = (e.kind == "alert")
                    .then(|| e.data.as_ref().and_then(|d| d["code"].as_str()))
                    .flatten();
                match alert_code {
                    Some(code) => report.alert_text(
                        &names,
                        &format!("{ectx} message"),
                        code,
                        o["message"].as_str().unwrap(),
                        &e.message,
                    ),
                    None => report.text(
                        &names,
                        &format!("{ectx} message"),
                        o["message"].as_str().unwrap(),
                        &e.message,
                    ),
                }
                let new_data = e.data.clone().unwrap_or(Value::Null);
                let restart_flag_only = e.kind == "core-started"
                    && o["data"].is_null()
                    && new_data
                        .as_object()
                        .is_some_and(|m| m.len() == 1 && m.contains_key("restart"));
                if restart_flag_only {
                    report.divergences.push(format!(
                        "{ectx}: core-started now says whether it was an automatic restart"
                    ));
                } else if o["data"] != new_data {
                    report.text(
                        &names,
                        &format!("{ectx} data"),
                        &o["data"].to_string(),
                        &new_data.to_string(),
                    );
                }
            }

            let new_alerts = h.alerts.get(seen_alerts..).unwrap_or_default().to_vec();
            seen_alerts = h.alerts.len();
            report.eq(
                &format!("{ctx} alert count"),
                old_alerts.len(),
                new_alerts.len(),
            );
            for (o, a) in old_alerts.iter().zip(new_alerts.iter()) {
                let actx = format!("{ctx} alert {}", a.code);
                report.eq(
                    &format!("{actx} code"),
                    o["code"].as_str().unwrap(),
                    a.code.as_str(),
                );
                report.eq(&format!("{actx} level"), verdict(&o["level"]), a.level);
                report.alert_text(
                    &names,
                    &format!("{actx} title"),
                    &a.code,
                    o["title"].as_str().unwrap(),
                    &a.title,
                );
                report.text(
                    &names,
                    &format!("{actx} message"),
                    o["message"].as_str().unwrap(),
                    &a.message,
                );
                report.eq(&format!("{actx} at"), opt_time(&o["at"]), Some(a.at));
            }

            let new_desired = h
                .desired_changes
                .get(seen_desired..)
                .unwrap_or_default()
                .to_vec();
            seen_desired = h.desired_changes.len();
            report.eq(&format!("{ctx} desired changed"), old_desired, new_desired);

            let f = &entry["fakes"];
            let core = h.core();
            report.eq(
                &format!("{ctx} core alive"),
                f["core"]["alive"].as_bool().unwrap(),
                core.alive,
            );
            report.eq(
                &format!("{ctx} core starts"),
                f["core"]["starts"].as_u64().unwrap(),
                u64::from(core.starts),
            );
            report.eq(
                &format!("{ctx} core stops"),
                f["core"]["stops"].as_u64().unwrap(),
                u64::from(core.stops),
            );
            report.eq(
                &format!("{ctx} core checks"),
                f["core"]["checks"].as_u64().unwrap(),
                u64::from(core.checks),
            );
            drop(core);
            let old_builds: Vec<(LineId, Option<SwitchMode>)> = f["builds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| (id(&b["exit"]).unwrap(), mode(&b["mode"])))
                .collect();
            let new_builds: Vec<(LineId, Option<SwitchMode>)> =
                h.builds().into_iter().map(|(l, m)| (l, Some(m))).collect();
            report.eq(&format!("{ctx} builds"), old_builds, new_builds);
            let strs =
                |v: &Value| -> Vec<String> { v.as_array().unwrap().iter().filter_map(s).collect() };
            report.eq(
                &format!("{ctx} selections"),
                strs(&f["selections"]),
                h.controller.selections.clone(),
            );
            report.eq(
                &format!("{ctx} closed"),
                strs(&f["closed"]),
                h.controller.closed.clone(),
            );
            report.eq(
                &format!("{ctx} flushes"),
                f["flushes"].as_u64().unwrap(),
                u64::from(h.flushes),
            );
            let calls: Vec<String> = h
                .verify_calls
                .iter()
                .map(|l| l.as_str().to_owned())
                .collect();
            report.eq(
                &format!("{ctx} verify calls"),
                strs(&f["verify_calls"]),
                calls,
            );
        }
    }
    report.finish("connection-session");
}

/// Session steps compared only at the end of a window: (case, first step, last step, reason).
const WINDOWS: [(&str, usize, usize, &str); 2] = [
    (
        "start/late-probe-cannot-overwrite-disconnect",
        2,
        3,
        "stop no longer waits for the cancelled verification to wind down (the old one awaited it; its fake ignored cancellation)",
    ),
    (
        "network/change-discards-inflight-probe",
        4,
        5,
        "a cancelled verification stops counting as in progress at once (the old one kept it until its fake returned)",
    ),
];

/// The old fakes answered verification synchronously, so a start followed by a queued switch still applied the
/// first line's result; with any real delay the switch discards it, as it does here. Drops such an old `verify`
/// event (for line X, followed in the same step by a switch away from X) when no verify event for X was written now.
fn superseded_verification(
    report: &mut Report,
    ctx: &str,
    old: &mut Vec<Value>,
    new: &[EventRecord],
) {
    let mut drop_at = None;
    for (n, e) in old.iter().enumerate() {
        if e["kind"] != "verify" {
            continue;
        }
        let line = e["data"]["exit"].clone();
        let switched_away = old
            .iter()
            .skip(n + 1)
            .any(|x| x["kind"] == "switch" && x["data"]["from"] == line);
        let written_now = new
            .iter()
            .any(|x| x.kind == "verify" && x.data.as_ref().is_some_and(|d| d["exit"] == line));
        if switched_away && !written_now {
            drop_at = Some(n);
            break;
        }
    }
    if let Some(n) = drop_at {
        old.remove(n);
        report.divergences.push(format!(
            "{ctx}: first verification superseded by the queued switch"
        ));
    }
}

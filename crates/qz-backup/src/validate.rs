//! The rules of the content object. They are those of the store and of the protocol, so a
//! content object that passes can be written into the store without further refusals (except
//! what depends on the machine, such as the service's program-location checks).

use std::collections::HashSet;
use std::net::Ipv4Addr;

use qz_proto::{LineVerifyMode, Validate};
use serde_json::Value;

use crate::content::{BackupContent, BackupLine, BackupRouting, BackupSubscription};
use crate::error::FieldError;
use crate::limits::{
    MAX_LINES, MAX_PROGRAM_CHARS, MAX_PROGRAMS, MAX_RAW_NAME_BYTES, MAX_SUBSCRIPTIONS,
    MAX_UI_BYTES, MAX_UI_DEPTH, MAX_URL_CHARS, MAX_VERIFY_EXITS,
};

/// Checks every rule of a content object: counts, ranges, references between the parts, and
/// that every line can be read by the ordinary import (so restoring cannot fail on a line).
/// Returns the first problem found, with its path and a sentence for the user.
pub fn validate_content(content: &BackupContent) -> Result<(), FieldError> {
    let line_count = content.lines.as_ref().map(Vec::len);
    let sub_count = content.subscriptions.as_ref().map(Vec::len);
    if let Some(subs) = &content.subscriptions {
        if subs.len() > MAX_SUBSCRIPTIONS {
            return Err(FieldError::new(
                "subscriptions",
                format!(
                    "备份里有 {} 个订阅，超过了上限 {MAX_SUBSCRIPTIONS} 个。",
                    subs.len()
                ),
            ));
        }
        for (i, sub) in subs.iter().enumerate() {
            check_subscription(i, sub)?;
            if let Some(first) = subs.iter().take(i).position(|s| *s.url == *sub.url) {
                return Err(FieldError::new(
                    format!("subscriptions[{i}].url"),
                    format!("第 {} 个订阅与第 {} 个订阅的地址相同。", i + 1, first + 1),
                ));
            }
        }
    }
    if let Some(lines) = &content.lines {
        if lines.len() > MAX_LINES {
            return Err(FieldError::new(
                "lines",
                format!(
                    "备份里有 {} 条线路，超过了上限 {MAX_LINES} 条。",
                    lines.len()
                ),
            ));
        }
        for (i, line) in lines.iter().enumerate() {
            check_line(i, line, sub_count)?;
        }
    }
    if let Some(Some(selected)) = content.selected
        && line_count.is_none_or(|n| selected >= n)
    {
        return Err(FieldError::new(
            "selected",
            "备份里“当前所选线路”指向的线路不存在。",
        ));
    }
    if let Some(routing) = &content.routing {
        check_routing(routing, line_count)?;
    }
    if let Some(ui) = &content.ui {
        let value = Value::Object(ui.clone());
        let mut counter = crate::envelope::Counter::default();
        let too_large =
            serde_json::to_writer(&mut counter, &value).is_err() || counter.0 > MAX_UI_BYTES;
        if too_large {
            return Err(FieldError::new("ui", "界面设置太大。"));
        }
        if depth(&value) > MAX_UI_DEPTH {
            return Err(FieldError::new("ui", "界面设置的层次太深。"));
        }
    }
    Ok(())
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn check_line(i: usize, line: &BackupLine, sub_count: Option<usize>) -> Result<(), FieldError> {
    let path = format!("lines[{i}]");
    let n = i + 1;
    if let Some(mode) = &line.verification {
        check_verification(mode).map_err(|sub| {
            FieldError::new(
                format!("{path}.verification{sub}"),
                format!("第 {n} 条线路的出口核对方式不对。"),
            )
        })?;
    }
    if let Some(s) = line.subscription
        && sub_count.is_none_or(|count| s >= count)
    {
        return Err(FieldError::new(
            format!("{path}.subscription"),
            format!("第 {n} 条线路所属的订阅不在备份里。"),
        ));
    }
    crate::line::draft_from_line(line, i).map(|_| ())
}

/// Checks an exit check by the protocol's rules and the store's stricter ones (canonical IPv4
/// text, lower-case domain labels). Returns the sub-path of the problem (`.exits[0]`).
fn check_verification(mode: &LineVerifyMode) -> Result<(), String> {
    if let Err(e) = mode.validate() {
        return Err(if e.path.is_empty() {
            String::new()
        } else {
            format!(".{}", e.path)
        });
    }
    match mode {
        LineVerifyMode::Learn => Ok(()),
        LineVerifyMode::Fixed { exits } => {
            if exits.is_empty() || exits.len() > MAX_VERIFY_EXITS {
                return Err(".exits".to_owned());
            }
            let mut seen = HashSet::new();
            for (k, exit) in exits.iter().enumerate() {
                if !canonical_ipv4(exit) || !seen.insert(exit.as_str()) {
                    return Err(format!(".exits[{k}]"));
                }
            }
            Ok(())
        }
        LineVerifyMode::FollowDomain { domain, .. } => {
            if domain_ok(&domain.to_ascii_lowercase()) {
                Ok(())
            } else {
                Err(".domain".to_owned())
            }
        }
    }
}

/// `a.b.c.d` or `a.b.c.d/n`, written the canonical way (the store's rule).
fn canonical_ipv4(value: &str) -> bool {
    let (addr, prefix) = match value.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (value, None),
    };
    let Ok(ip) = addr.parse::<Ipv4Addr>() else {
        return false;
    };
    if ip.to_string() != addr {
        return false;
    }
    match prefix {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p == "0" || !p.starts_with('0'))
                && p.parse::<u8>().is_ok_and(|bits| bits <= 32)
        }
    }
}

/// At least two labels of `a-z 0-9 -`, a top-level label that is not all digits (the store's
/// rule).
fn domain_ok(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    let label_ok = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    labels.len() >= 2
        && labels.iter().all(label_ok)
        && labels
            .last()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()))
}

fn check_subscription(i: usize, sub: &BackupSubscription) -> Result<(), FieldError> {
    let path = format!("subscriptions[{i}]");
    let n = i + 1;
    if sub.name.len() > MAX_RAW_NAME_BYTES || qz_node::DisplayName::new(&sub.name).is_err() {
        return Err(FieldError::new(
            format!("{path}.name"),
            format!("第 {n} 个订阅的名称不对（不能为空，也不能太长）。"),
        ));
    }
    if let Some(problem) = url_problem(&sub.url) {
        return Err(FieldError::new(
            format!("{path}.url"),
            format!("第 {n} 个订阅的地址{problem}。"),
        ));
    }
    Ok(())
}

/// The store's rules for a subscription URL (`qz_store::SubscriptionUrl::new`), as the end of a
/// sentence for the user; `None` when the URL is acceptable.
pub(crate) fn url_problem(url: &str) -> Option<&'static str> {
    if url.chars().count() > MAX_URL_CHARS {
        return Some("太长了");
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) || url.contains('\\') {
        return Some("里有不允许的字符");
    }
    let rest = match url.get(..8) {
        Some(p) if p.eq_ignore_ascii_case("https://") => url.get(8..).unwrap_or_default(),
        _ => return Some("必须以 https:// 开头（只接受加密的网址）"),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Some("不能带用户名或密码");
    }
    let ok = !authority.is_empty()
        && authority.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        });
    if ok {
        None
    } else {
        Some("里的服务器名不对")
    }
}

/// Characters Windows does not allow in file names, plus path separators.
const FORBIDDEN_IN_PROGRAM: [char; 9] = ['\\', '/', ':', '*', '?', '"', '<', '>', '|'];

fn bidi_or_control(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The store's, the protocol's and the configuration builder's rules for one program name.
fn check_program(path: &str, label: &str, k: usize, name: &str) -> Result<(), FieldError> {
    let chars = name.chars().count();
    if chars == 0
        || chars > MAX_PROGRAM_CHARS
        || name.contains(FORBIDDEN_IN_PROGRAM)
        || name.trim() != name
        || name.chars().any(bidi_or_control)
    {
        return Err(FieldError::new(
            path,
            format!(
                "第 {} 个{label}的名字不对，只能是不带文件夹的程序文件名。",
                k + 1
            ),
        ));
    }
    if let Some(problem) = qz_config::program_problem(name) {
        return Err(FieldError::new(path, format!("{label}“{name}”{problem}。")));
    }
    Ok(())
}

fn check_routing(routing: &BackupRouting, line_count: Option<usize>) -> Result<(), FieldError> {
    if routing.direct_programs.len() > MAX_PROGRAMS {
        return Err(FieldError::new(
            "routing.direct_programs",
            format!("直连程序超过了上限 {MAX_PROGRAMS} 个。"),
        ));
    }
    if routing.program_lines.len() > MAX_PROGRAMS {
        return Err(FieldError::new(
            "routing.program_lines",
            format!("指定线路的程序超过了上限 {MAX_PROGRAMS} 个。"),
        ));
    }
    let mut direct = HashSet::new();
    for (k, name) in routing.direct_programs.iter().enumerate() {
        let path = format!("routing.direct_programs[{k}]");
        check_program(&path, "直连程序", k, name)?;
        if !direct.insert(name.to_lowercase()) {
            return Err(FieldError::new(path, format!("直连程序“{name}”重复了。")));
        }
    }
    let mut pinned = HashSet::new();
    for (k, entry) in routing.program_lines.iter().enumerate() {
        let path = format!("routing.program_lines[{k}]");
        let name = &entry.program;
        check_program(&format!("{path}.program"), "指定线路的程序", k, name)?;
        let key = name.to_lowercase();
        if direct.contains(&key) {
            return Err(FieldError::new(
                format!("{path}.program"),
                format!("“{name}”同时在直连程序和指定线路的程序里。"),
            ));
        }
        if !pinned.insert(key) {
            return Err(FieldError::new(
                format!("{path}.program"),
                format!("指定线路的程序“{name}”重复了。"),
            ));
        }
        if line_count.is_none_or(|n| entry.line >= n) {
            return Err(FieldError::new(
                format!("{path}.line"),
                format!("指定线路的程序“{name}”所指的线路不在备份里。"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_must_be_canonical() {
        for ok in [
            "192.0.2.1",
            "198.51.100.0/24",
            "203.0.113.9/32",
            "0.0.0.0/0",
        ] {
            assert!(canonical_ipv4(ok), "{ok}");
        }
        for bad in [
            "192.0.2.1/33",
            "198.51.100.0/024",
            "2001:db8::1",
            "192.000.2.1",
            "x",
            "",
        ] {
            assert!(!canonical_ipv4(bad), "{bad}");
        }
    }

    #[test]
    fn urls_follow_the_store_rules() {
        assert_eq!(url_problem("https://sub.example.com/a?token=fake"), None);
        assert!(url_problem("http://sub.example.com/a").is_some());
        assert!(url_problem("https://user:pw@sub.example.com/a").is_some());
        assert!(url_problem("https://sub.example.com/a b").is_some());
        assert!(url_problem(&format!("https://example.com/{}", "a".repeat(2048))).is_some());
    }
}

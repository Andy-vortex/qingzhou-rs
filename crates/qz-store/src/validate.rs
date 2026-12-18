//! Validation of caller input. Messages are fixed Chinese texts; they never echo input.

use std::collections::{BTreeSet, HashSet};
use std::net::Ipv4Addr;

use qz_engine::verify::LineMemory;
use qz_node::NodeId;

use crate::error::StoreError;
use crate::limits::{
    MAX_ADDRESS_CHARS, MAX_DOMAIN_CHARS, MAX_ERROR_CHARS, MAX_MEMORY_TEXT_CHARS, MAX_PROGRAM_CHARS,
    MAX_PROGRAMS, MAX_TIMESTAMP_MS, MAX_VERIFY_EXITS,
};
use crate::model::{ExitCheckMode, ExitCheckSetting, Routing};

/// Outbound tags the configuration reserves (`qz_config`'s `RESERVED_TAGS`), refused as line
/// ids.
pub const RESERVED_LINE_IDS: [&str; 5] = ["direct", "exit", "tun-in", "dns-remote", "dns-cn"];

/// Whether a line id has the shape this crate generates and every other crate accepts: 1 to
/// 32 lower-case ASCII letters and digits, not a reserved tag. Lines with other ids (only
/// possible through hand edits) are kept but unusable.
pub fn line_id_usable(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && !RESERVED_LINE_IDS.contains(&id)
}

/// Why a line with an unusable id cannot be used (user-facing).
pub(crate) const BAD_LINE_ID: &str =
    "线路编号不合法（只能是 1 到 32 位小写字母和数字，且不能是保留字），这条线路只能删除";

/// Characters Windows does not allow in file names, plus path separators.
const FORBIDDEN_IN_PROGRAM: [char; 9] = ['\\', '/', ':', '*', '?', '"', '<', '>', '|'];

fn bidi_or_control(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn check_program(name: &str) -> Result<(), StoreError> {
    let chars = name.chars().count();
    if chars == 0 || chars > MAX_PROGRAM_CHARS {
        return Err(StoreError::invalid("程序名应为 1 到 128 个字符"));
    }
    if name.contains(FORBIDDEN_IN_PROGRAM)
        || name.trim() != name
        || name.chars().any(bidi_or_control)
    {
        return Err(StoreError::invalid("程序名只能是不含目录的文件名"));
    }
    Ok(())
}

/// Checks routing against the lines that exist.
pub(crate) fn check_routing(
    routing: &Routing,
    lines: &BTreeSet<&NodeId>,
) -> Result<(), StoreError> {
    if routing.direct_programs.len() > MAX_PROGRAMS || routing.program_lines.len() > MAX_PROGRAMS {
        return Err(StoreError::limit(format!(
            "每个程序列表最多 {MAX_PROGRAMS} 项"
        )));
    }
    let mut direct = HashSet::new();
    for p in &routing.direct_programs {
        check_program(p)?;
        if !direct.insert(p.to_lowercase()) {
            return Err(StoreError::invalid("直连程序列表里有重复的程序"));
        }
    }
    let mut pinned = HashSet::new();
    for entry in &routing.program_lines {
        check_program(&entry.program)?;
        let key = entry.program.to_lowercase();
        if direct.contains(&key) {
            return Err(StoreError::invalid("同一个程序不能既直连又指定线路"));
        }
        if !pinned.insert(key) {
            return Err(StoreError::invalid("指定线路的程序列表里有重复的程序"));
        }
        if !lines.contains(&entry.line_id) {
            return Err(StoreError::LineNotFound);
        }
    }
    Ok(())
}

/// Checks `a.b.c.d` or `a.b.c.d/n` in canonical form. IPv4 only: the exit check (engine and
/// protocol) works on IPv4.
fn check_address(value: &str) -> bool {
    if value.len() > MAX_ADDRESS_CHARS {
        return false;
    }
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
            let canonical = !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p == "0" || !p.starts_with('0'));
            canonical && p.parse::<u8>().is_ok_and(|bits| bits <= 32)
        }
    }
}
fn check_domain(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_DOMAIN_CHARS {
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
    let tld_ok = labels
        .last()
        .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()));
    labels.len() >= 2 && labels.iter().all(label_ok) && tld_ok
}

/// Validates an exit check setting and returns it normalised (domain in lower case).
pub(crate) fn normalise_exit_check(
    setting: &ExitCheckSetting,
) -> Result<ExitCheckSetting, StoreError> {
    let mode = match &setting.mode {
        ExitCheckMode::Learn => ExitCheckMode::Learn,
        ExitCheckMode::Fixed { exits } => {
            if exits.is_empty() {
                return Err(StoreError::invalid("固定出口至少要填写一个 IPv4 地址"));
            }
            if exits.len() > MAX_VERIFY_EXITS {
                return Err(StoreError::limit(format!(
                    "固定出口最多 {MAX_VERIFY_EXITS} 项"
                )));
            }
            let mut seen = HashSet::new();
            for exit in exits {
                if !check_address(exit) {
                    return Err(StoreError::invalid(
                        "固定出口只能填写 IPv4 地址或网段（如 198.51.100.7 或 198.51.100.0/24）",
                    ));
                }
                if !seen.insert(exit.as_str()) {
                    return Err(StoreError::invalid("固定出口里有重复的地址"));
                }
            }
            ExitCheckMode::Fixed {
                exits: exits.clone(),
            }
        }
        ExitCheckMode::FollowDomain {
            domain,
            grace_minutes,
        } => {
            let lower = domain.to_ascii_lowercase();
            if !check_domain(&lower) {
                return Err(StoreError::invalid("跟随的域名无效"));
            }
            if !(1..=crate::model::MAX_GRACE_MINUTES).contains(grace_minutes) {
                return Err(StoreError::invalid(
                    "域名地址变化的宽限时间应为 1 到 1440 分钟",
                ));
            }
            ExitCheckMode::FollowDomain {
                domain: lower,
                grace_minutes: *grace_minutes,
            }
        }
    };
    Ok(ExitCheckSetting {
        mode,
        via_relay: setting.via_relay,
    })
}

/// Repairs an exit check read from disk: invalid fixed entries (IPv6, garbage, duplicates,
/// beyond the limit) are dropped; a fixed list left empty or an invalid domain falls back to
/// the learn mode. Returns the repaired setting and whether anything was changed.
pub(crate) fn repair_exit_check(setting: &ExitCheckSetting) -> (ExitCheckSetting, bool) {
    if let Ok(ok) = normalise_exit_check(setting) {
        let changed = ok != *setting;
        return (ok, changed);
    }
    let mode = match &setting.mode {
        ExitCheckMode::Fixed { exits } => {
            let mut seen = HashSet::new();
            let kept: Vec<String> = exits
                .iter()
                .filter(|e| check_address(e) && seen.insert(e.as_str()))
                .take(MAX_VERIFY_EXITS)
                .cloned()
                .collect();
            if kept.is_empty() {
                ExitCheckMode::Learn
            } else {
                ExitCheckMode::Fixed { exits: kept }
            }
        }
        // A valid domain keeps its check; only an out-of-range grace period is brought into range.
        ExitCheckMode::FollowDomain {
            domain,
            grace_minutes,
        } if check_domain(&domain.to_ascii_lowercase()) => ExitCheckMode::FollowDomain {
            domain: domain.to_ascii_lowercase(),
            grace_minutes: (*grace_minutes).clamp(1, crate::model::MAX_GRACE_MINUTES),
        },
        ExitCheckMode::Learn | ExitCheckMode::FollowDomain { .. } => ExitCheckMode::Learn,
    };
    (
        ExitCheckSetting {
            mode,
            via_relay: setting.via_relay,
        },
        true,
    )
}

/// Bytes `text` takes as a JSON string body written by serde_json (quote and backslash take
/// two bytes, other control characters at most six, everything else its UTF-8 length).
pub(crate) fn json_escaped_len(text: &str) -> usize {
    text.chars()
        .map(|c| match c {
            '"' | '\\' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum()
}
/// Single line, no control or bidirectional characters, at most [`MAX_ERROR_CHARS`].
pub(crate) fn clean_message(text: &str) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for c in text.chars() {
        let c = if c == '\n' || c == '\r' || c == '\t' {
            ' '
        } else {
            c
        };
        if bidi_or_control(c) {
            continue;
        }
        if count == MAX_ERROR_CHARS {
            out.pop();
            out.push('…');
            break;
        }
        out.push(c);
        count += 1;
    }
    out.trim().to_owned()
}

fn timestamp_ok(t: Option<qz_engine::Timestamp>) -> bool {
    t.is_none_or(|t| (0..=MAX_TIMESTAMP_MS).contains(&t.0))
}

fn short_text_ok(t: Option<&String>) -> bool {
    t.is_none_or(|s| s.chars().count() <= MAX_MEMORY_TEXT_CHARS && !s.chars().any(char::is_control))
}

/// Whether an exit-check memory record is within bounds.
pub(crate) fn memory_ok(m: &LineMemory) -> bool {
    short_text_ok(m.learned_ip.as_ref())
        && short_text_ok(m.last_confirmed_ip.as_ref())
        && timestamp_ok(m.learned_at)
        && timestamp_ok(m.last_confirmed_at)
        && timestamp_ok(m.first_mismatch_at)
}

/// Whether a timestamp is within the accepted range.
pub(crate) fn timestamp_in_range(t: qz_engine::Timestamp) -> bool {
    (0..=MAX_TIMESTAMP_MS).contains(&t.0)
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
            assert!(check_address(ok), "{ok}");
        }
        for bad in [
            "192.0.2.1/33",
            "198.51.100.0/024",
            "2001:db8::1",
            "2001:db8::/32",
            "::ffff:192.0.2.1",
            "192.000.2.1",
            "192.0.2",
            "x",
            "192.0.2.1/",
            "",
        ] {
            assert!(!check_address(bad), "{bad}");
        }
    }

    #[test]
    fn domains_need_two_lower_case_labels() {
        assert!(check_domain("home.example.net"));
        assert!(!check_domain("localhost"));
        assert!(!check_domain("192.0.2.1"));
        assert!(!check_domain("-a.example"));
        assert!(!check_domain("a..example"));
    }

    #[test]
    fn messages_are_single_line_and_bounded() {
        assert_eq!(clean_message(" a\nb\u{202e}c\u{7} "), "a bc");
        let long = "字".repeat(400);
        let cleaned = clean_message(&long);
        assert_eq!(cleaned.chars().count(), MAX_ERROR_CHARS);
        assert!(cleaned.ends_with('…'));
    }
}

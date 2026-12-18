//! Program names for the process rules: what sing-box compares, byte for byte, with the file name Windows reports.

use crate::constants::{
    AWESUN_NEVER_DIRECT, AWESUN_PART, MAX_PROGRAMS, NEVER_DIRECT, NOT_A_PROGRAM, SHARED_HOST,
    SHARED_HOSTS,
};
use crate::error::ConfigError;

/// Checks the two program lists of the routing settings exactly as [`crate::build`] does, so that settings can be refused
/// when they are saved rather than when the core is started: every name passes [`program_problem`], each list has at most
/// [`MAX_PROGRAMS`] names and no name twice, and no name is on both lists. `routed_programs` are the programs of the
/// program routes, whether they go through a line or are blocked; whether their lines exist is not checked here.
///
/// The builder calls this function for its own check, so the two cannot drift apart; the error is the builder's.
pub fn check_routing(
    direct_programs: &[String],
    routed_programs: &[String],
) -> Result<(), ConfigError> {
    if let Some((name, problem)) = direct_programs
        .iter()
        .find_map(|p| program_problem(p).map(|x| (p, x)))
    {
        return Err(ConfigError::new(format!(
            "直连程序“{}”{problem}。请在设置页移除。",
            shown(name)
        )));
    }
    if direct_programs.len() > MAX_PROGRAMS || has_duplicates(direct_programs) {
        return Err(ConfigError::new(format!(
            "直连程序不能重复，最多 {MAX_PROGRAMS} 个。"
        )));
    }
    if let Some((name, problem)) = routed_programs
        .iter()
        .find_map(|p| program_problem(p).map(|x| (p, x)))
    {
        return Err(ConfigError::new(format!(
            "指定线路的程序“{}”{problem}。请在设置页移除。",
            shown(name)
        )));
    }
    if routed_programs.len() > MAX_PROGRAMS || has_duplicates(routed_programs) {
        return Err(ConfigError::new(format!(
            "指定线路的程序不能重复，最多 {MAX_PROGRAMS} 个。"
        )));
    }
    if let Some(both) = routed_programs.iter().find(|p| direct_programs.contains(p)) {
        return Err(ConfigError::new(format!(
            "“{both}”同时在直连程序和指定线路的程序里，请在设置页移除其中一个。"
        )));
    }
    Ok(())
}

fn shown(name: &str) -> &str {
    if name.is_empty() { "（空）" } else { name }
}

fn has_duplicates(items: &[String]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, a)| items.iter().take(i).any(|b| b == a))
}

/// Why this name may not be on a program list (one of [`NOT_A_PROGRAM`], [`AWESUN_PART`], [`SHARED_HOST`]), or `None`.
///
/// A name is the file name of an `.exe` (case-insensitive extension), at most 255 UTF-16 units, without a folder, wildcard,
/// a character Windows forbids in names or a control character, and not ending in a dot or space.
pub fn program_problem(name: &str) -> Option<&'static str> {
    if name.encode_utf16().count() > 255 || !plain_file_name(name) || !ends_with_exe(name) {
        return Some(NOT_A_PROGRAM);
    }
    if NEVER_DIRECT.iter().any(|n| eq_ignore_case(n, name)) {
        return Some(NOT_A_PROGRAM);
    }
    if AWESUN_NEVER_DIRECT.iter().any(|n| eq_ignore_case(n, name)) {
        return Some(AWESUN_PART);
    }
    if SHARED_HOSTS.iter().any(|n| eq_ignore_case(n, name)) {
        return Some(SHARED_HOST);
    }
    None
}

/// Whether the name may be on a program list.
pub fn is_program(name: &str) -> bool {
    program_problem(name).is_none()
}

fn forbidden(c: char) -> bool {
    matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || u32::from(c) < 0x20
}

fn plain_file_name(name: &str) -> bool {
    match name.chars().last() {
        Some(last) => !name.chars().any(forbidden) && last != '.' && last != ' ',
        None => false,
    }
}

fn ends_with_exe(name: &str) -> bool {
    let tail: Vec<char> = name.chars().rev().take(4).collect();
    tail.len() == 4
        && tail
            .iter()
            .rev()
            .collect::<String>()
            .eq_ignore_ascii_case(".exe")
}

/// Ordinal comparison ignoring case the way .NET's OrdinalIgnoreCase does: each character upper-cased on its own.
fn eq_ignore_case(a: &str, b: &str) -> bool {
    let upper = |c: char| {
        let mut up = c.to_uppercase();
        match (up.next(), up.next()) {
            (Some(u), None) => u,
            _ => c,
        }
    };
    a.chars().count() == b.chars().count()
        && a.chars().zip(b.chars()).all(|(x, y)| upper(x) == upper(y))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_exe_names() {
        for (name, ok) in [
            ("AweSun.exe", true),
            ("awesun_guard.exe", true),
            ("向日葵 15.exe", true),
            ("app.EXE", true),
            ("a.exe", true),
            ("", false),
            (r"X:\AweSun\AweSun.exe", false),
            (r"AweSun\AweSun.exe", false),
            ("AweSun/AweSun.exe", false),
            ("E:AweSun.exe", false),
            ("*.exe", false),
            ("Awe?un.exe", false),
            ("AweSun.exe ", false),
            ("AweSun.exe.", false),
            ("AweSun.dll", false),
            ("AweSun", false),
            ("Qingzhou.exe", false),
            ("sing-box.exe", false),
            ("SING-BOX.EXE", false),
            ("sshd.exe", true),
            ("awesun-mcp-server.exe", false),
            ("RDP.exe", false),
            ("PowerShell.EXE", false),
            ("AweSun\n.exe", false),
            (".exe", true),
        ] {
            assert_eq!(is_program(name), ok, "{name:?}");
        }
        let exe = |len: usize| format!("{}.exe", "a".repeat(len - 4));
        assert!(is_program(&exe(255)));
        assert!(!is_program(&exe(256)));
    }
}

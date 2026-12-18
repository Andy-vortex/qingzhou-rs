//! WireGuard `.conf` files (the INI format of wg-quick, as exported by most VPN providers).

use std::collections::HashSet;

use super::build::{Raw, failure, finish, secret};
use super::uri::{redacted, split_hostport};
use super::{Ctx, FailureKind, ImportFailure, ImportedNode};
use crate::model::Protocol;
use crate::notice::{Notice, NoticeCode, dropped};
use crate::text::short_name;

/// A real configuration has a dozen entries; anything far beyond is not one.
const MAX_ENTRIES: usize = 256;

#[derive(PartialEq, Eq, Hash, Clone, Copy)]
enum Section {
    None,
    Interface,
    Peer,
}

/// Parses one WireGuard configuration. Exactly one `[Peer]` is supported. Hooks (`PostUp`, ...),
/// `DNS`, `Table` and `FwMark` are dropped with a notice: routing and DNS belong to Qingzhou.
pub(crate) fn parse(text: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let mut raw = Raw {
        excerpt: format!("WireGuard 配置（{} 字节）", text.len()),
        ..Raw::default()
    };
    let mut section = Section::None;
    let mut peers = 0usize;
    let mut interfaces = 0usize;
    let mut seen: HashSet<(Section, String)> = HashSet::new();
    let mut entries = 0usize;
    for (index, line) in text.lines().enumerate() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match line.to_ascii_lowercase().as_str() {
                "[interface]" => {
                    interfaces += 1;
                    Section::Interface
                }
                "[peer]" => {
                    peers += 1;
                    Section::Peer
                }
                _ => {
                    return Err(failure(
                        FailureKind::Malformed,
                        format!(
                            "第 {} 行：轻舟不认识“{}”这一段。",
                            index + 1,
                            short_name(line)
                        ),
                        &raw.excerpt,
                    ));
                }
            };
            if interfaces > 1 || peers > 1 {
                return Err(failure(
                    FailureKind::UnsupportedFeature,
                    "轻舟只支持一个 [Interface] 和一个 [Peer] 的配置。",
                    &raw.excerpt,
                ));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(failure(
                FailureKind::Malformed,
                format!("第 {} 行要写成“键 = 值”。", index + 1),
                &raw.excerpt,
            ));
        };
        entries += 1;
        if entries > MAX_ENTRIES {
            return Err(failure(
                FailureKind::Malformed,
                "配置里的项太多，不像 WireGuard 配置。",
                &raw.excerpt,
            ));
        }
        let key = key.trim();
        let value = value.trim().to_owned();
        let lower = key.to_ascii_lowercase();
        let repeatable = matches!(lower.as_str(), "address" | "allowedips");
        if !seen.insert((section, lower.clone())) && !repeatable {
            raw.notices.push(Notice::field(
                NoticeCode::DroppedField,
                key,
                format!("“{}”写了不止一次，只用了第一个。", short_name(key)),
            ));
            continue;
        }
        match (section, lower.as_str()) {
            (Section::Interface, "privatekey") => {
                raw.wg_private_key = Some(secret(value, "私钥", &raw.excerpt)?)
            }
            (Section::Interface, "address") => raw.wg_address.push(value),
            (Section::Interface, "mtu") => raw.wg_mtu = Some(value),
            (Section::Peer, "publickey") => raw.wg_public_key = Some(value),
            (Section::Peer, "presharedkey") => {
                raw.wg_psk = Some(secret(value, "预共享密钥", &raw.excerpt)?)
            }
            (Section::Peer, "endpoint") => {
                let (host, port) = split_hostport(&value).map_err(|_| {
                    failure(
                        FailureKind::InvalidField,
                        "Endpoint 要写成“服务器:端口”。",
                        &raw.excerpt,
                    )
                })?;
                raw.excerpt = redacted("wireguard", host, port, text.len());
                raw.server = Some(host.to_owned());
                raw.port = port.map(str::to_owned);
            }
            (Section::Peer, "allowedips") => raw.wg_allowed_ips.push(value),
            (Section::Peer, "persistentkeepalive") => raw.wg_keepalive = Some(value),
            (Section::None, _) => {
                return Err(failure(
                    FailureKind::Malformed,
                    format!(
                        "第 {} 行不在任何段里，要放在 [Interface] 或 [Peer] 下面。",
                        index + 1
                    ),
                    &raw.excerpt,
                ));
            }
            _ => raw.notices.push(dropped(key)),
        }
    }
    if peers == 0 {
        return Err(failure(
            FailureKind::MissingField,
            "配置里没有 [Peer] 段。",
            &raw.excerpt,
        ));
    }
    // No PersistentKeepalive means keepalive off, as in wg-quick.
    finish(Protocol::WireGuard, raw, ctx)
}

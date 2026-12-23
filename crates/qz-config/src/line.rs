//! The lines handed to the builder: outbounds or endpoints already assembled by the node module.

use serde_json::Value;

use crate::constants::{LINE_TAG_PREFIX, MAX_LINES, RESERVED_TAGS, TLS_LAYER_SUFFIX};
use crate::error::ConfigError;

/// Where a line lives in the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    /// In `outbounds`.
    Outbound,
    /// In `endpoints` (WireGuard, OpenVPN). An endpoint is also an inbound: its peer can open connections.
    Endpoint,
}

/// One assembled line.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    /// The sing-box tag (see [`line_tag`] and [`tag_problem`]); every node of the line uses it, the ShadowTLS layer with
    /// [`TLS_LAYER_SUFFIX`] appended.
    pub tag: String,
    /// Outbound or endpoint.
    pub kind: LineKind,
    /// The sing-box type of the main node (`shadowsocks`, `vmess`, `vless`, `trojan`, `anytls`, `hysteria2`, `tuic`, `wireguard`,
    /// `openvpn-client`).
    pub protocol: String,
    /// The outbound or endpoint object, with `type` and `tag` already set.
    pub node: Value,
    /// For Shadowsocks only: the ShadowTLS v3 outbound the main node dials through (its `detour`).
    pub tls_layer: Option<Value>,
    /// The servers the line dials, as IPv4 text. Host names are resolved by the caller first, and the line dials exactly
    /// these: nothing else may appear as a server in its nodes. They are not routed around the tunnel.
    pub server_ips: Vec<String>,
    /// The user explicitly allowed this line not to verify the server certificate (`insecure: true` in its TLS). Every
    /// other line must verify it; the validator refuses `insecure` anywhere else.
    pub allow_insecure: bool,
}

impl Line {
    /// The tag of the ShadowTLS layer, when the line has one.
    pub fn tls_layer_tag(&self) -> Option<String> {
        self.tls_layer
            .as_ref()
            .map(|_| format!("{}{TLS_LAYER_SUFFIX}", self.tag))
    }
}

/// A program whose traffic goes to a fixed place whatever line is selected.
///
/// ```
/// use qz_config::{ProgramRoute, ProgramTarget};
///
/// let through = ProgramRoute::line("game.exe", "exit-hk");
/// let offline = ProgramRoute::blocked("tool.exe");
/// assert_eq!(through.target, ProgramTarget::Line("exit-hk".into()));
/// assert_eq!(offline.target, ProgramTarget::Blocked);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRoute {
    /// The program's file name, as for direct programs.
    pub program: String,
    /// Where its traffic goes.
    pub target: ProgramTarget,
}

/// Where a program's traffic goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramTarget {
    /// Through the loaded line with this tag, every destination but the LAN.
    Line(String),
    /// Nowhere: every connection the program opens is refused, the LAN included. Used when the line chosen for the
    /// program is not usable, so that the program goes offline instead of falling back to the selected line.
    Blocked,
}

impl ProgramRoute {
    /// The program leaves through the line with this tag.
    pub fn line(program: impl Into<String>, tag: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            target: ProgramTarget::Line(tag.into()),
        }
    }

    /// Every connection of the program is refused.
    pub fn blocked(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            target: ProgramTarget::Blocked,
        }
    }

    /// The tag of the line it leaves through, or `None` when it is blocked.
    pub fn line_tag(&self) -> Option<&str> {
        match &self.target {
            ProgramTarget::Line(tag) => Some(tag),
            ProgramTarget::Blocked => None,
        }
    }

    /// Whether every connection of the program is refused.
    pub fn is_blocked(&self) -> bool {
        self.target == ProgramTarget::Blocked
    }
}

/// How lines are loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchMode {
    /// Every line loaded behind the `exit` selector; switching never leaves the tunnel. OpenVPN lines are the exception:
    /// see [`loaded_lines`].
    Hot,
    /// Only the selected line (and those the program routes use) loaded; switching restarts the core.
    Single,
}

/// The protocols a line may have and where each lives.
pub const PROTOCOLS: [(&str, LineKind); 9] = [
    ("shadowsocks", LineKind::Outbound),
    ("vmess", LineKind::Outbound),
    ("vless", LineKind::Outbound),
    ("trojan", LineKind::Outbound),
    ("anytls", LineKind::Outbound),
    ("hysteria2", LineKind::Outbound),
    ("tuic", LineKind::Outbound),
    ("wireguard", LineKind::Endpoint),
    (OPENVPN, LineKind::Endpoint),
];

/// The sing-box type of an OpenVPN line.
const OPENVPN: &str = "openvpn-client";

/// The kind a protocol must have, or `None` for an unsupported protocol.
pub fn protocol_kind(protocol: &str) -> Option<LineKind> {
    PROTOCOLS
        .iter()
        .find(|(p, _)| *p == protocol)
        .map(|(_, k)| *k)
}

/// Longest tag accepted.
pub const MAX_TAG_LEN: usize = 48;

/// The tag for a line id: `exit-<id>`, where the id is 1-32 of `a-z`, `0-9` and `-`, not starting or ending with `-`.
pub fn line_tag(id: &str) -> Result<String, ConfigError> {
    let ok = (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-');
    if !ok {
        return Err(ConfigError::new(format!(
            "线路编号“{id}”只能由 1 到 32 个小写字母、数字和连字符组成，且不能以连字符开头或结尾。"
        )));
    }
    // The engine writes `direct` for the direct outbound (and `exit`, `tun-in`, `dns-remote`, `dns-cn` for its own
    // parts): a line id may not be one of those words either, so no id can be mistaken for them anywhere.
    if RESERVED_TAGS.contains(&id) {
        return Err(ConfigError::new(format!(
            "线路编号“{id}”是保留字（exit、direct、tun-in、dns-remote、dns-cn），请换一个。"
        )));
    }
    let tag = format!("{LINE_TAG_PREFIX}{id}");
    match tag_problem(&tag) {
        Some(problem) => Err(ConfigError::new(format!("线路编号“{id}”{problem}。"))),
        None => Ok(tag),
    }
}

/// The line id behind a line tag: the inverse of [`line_tag`]. `None` unless the tag starts with
/// [`LINE_TAG_PREFIX`] and the rest is an id that [`line_tag`] turns back into exactly this tag, so reserved words,
/// upper case, an empty id and any other tag (`direct`, `exit`, a ShadowTLS layer, ...) all give `None`.
pub fn line_id_of_tag(tag: &str) -> Option<&str> {
    let id = tag.strip_prefix(LINE_TAG_PREFIX)?;
    (line_tag(id).ok()? == tag).then_some(id)
}

/// Why a string may not be a line tag, or `None`. Tags are 1-48 of `a-z`, `0-9` and `-`, start with a letter or digit, do
/// not end with `-` or [`TLS_LAYER_SUFFIX`] (kept for ShadowTLS layers), and are none of the reserved tags.
pub fn tag_problem(tag: &str) -> Option<&'static str> {
    let shape = (1..=MAX_TAG_LEN).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !tag.starts_with('_')
        && !tag.starts_with('-')
        && !tag.ends_with('-');
    if !shape {
        return Some(
            "只能由 1 到 48 个小写字母、数字、下划线和连字符组成，以字母或数字开头，不能以连字符结尾",
        );
    }
    if RESERVED_TAGS.contains(&tag) {
        return Some("与保留的标签（exit、direct、tun-in、dns-remote、dns-cn）冲突");
    }
    if tag.ends_with(TLS_LAYER_SUFFIX) {
        return Some("不能以 -tls 结尾（留给 ShadowTLS 传输层）");
    }
    None
}

impl Line {
    /// Whether the core connects the line as soon as it is loaded, selected or not. An OpenVPN server usually allows one
    /// session per account, so a line that is only waiting to be selected would push out another line (or another
    /// device) using the same account.
    pub fn connects_when_loaded(&self) -> bool {
        self.protocol == OPENVPN
    }
}

/// The lines a configuration loads: the selected one and those the program routes use (a blocked program uses none); in
/// hot mode also every other line that stays silent until traffic is sent through it
/// ([`Line::connects_when_loaded`]). Order is the order given.
pub fn loaded_lines<'a>(
    lines: &'a [Line],
    mode: SwitchMode,
    selected: &str,
    routes: &[ProgramRoute],
) -> Vec<&'a Line> {
    lines
        .iter()
        .filter(|l| {
            (mode == SwitchMode::Hot && !l.connects_when_loaded())
                || l.tag == selected
                || routes.iter().any(|r| r.line_tag() == Some(l.tag.as_str()))
        })
        .collect()
}

/// Upper limit check shared by builder and validator messages.
pub(crate) fn too_many_lines(count: usize) -> bool {
    count > MAX_LINES
}

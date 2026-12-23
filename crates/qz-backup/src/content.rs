//! The content object: its types, reading it from JSON (shape and types only; the rules are in
//! [`crate::validate`]) and writing it back.

use std::fmt;

use qz_node::SourceFormat;
use qz_proto::LineVerifyMode;
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::error::FieldError;
use crate::limits::{MAX_LINES, MAX_PROGRAMS, MAX_SUBSCRIPTIONS};

/// Everything a backup can hold. Every part is optional: an absent part means "the backup does
/// not contain this; restoring leaves it as it is".
#[derive(Clone, Default, PartialEq)]
pub struct BackupContent {
    /// Lines, in display order.
    pub lines: Option<Vec<BackupLine>>,
    /// Subscriptions; lines refer to them by index.
    pub subscriptions: Option<Vec<BackupSubscription>>,
    /// The selected line: `Some(Some(i))` is `lines[i]`, `Some(None)` is "nothing selected",
    /// `None` leaves the selection as it is.
    pub selected: Option<Option<usize>>,
    /// Per-program routing.
    pub routing: Option<BackupRouting>,
    /// The service's preferences.
    pub settings: Option<BackupSettings>,
    /// The interface's own object, carried as it is (see [`crate::limits::MAX_UI_BYTES`]).
    pub ui: Option<Map<String, Value>>,
}

impl fmt::Debug for BackupContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupContent")
            .field("lines", &self.lines)
            .field("subscriptions", &self.subscriptions)
            .field("selected", &self.selected)
            .field("routing", &self.routing)
            .field("settings", &self.settings)
            .field("ui", &self.ui.as_ref().map(Map::len))
            .finish()
    }
}

/// The parameters of a line, exactly one of the three forms. They hold secrets: wiped when
/// dropped, never printed.
#[derive(Clone, PartialEq)]
pub enum LineBody {
    /// `link`: one share link, or the text of one WireGuard configuration file.
    Link(Zeroizing<String>),
    /// `outbound`: one sing-box outbound object (for `type: wireguard` and `openvpn-client`, the endpoint object).
    Outbound(Value),
    /// `config`: a sing-box configuration fragment, an object holding an `outbounds` and/or an
    /// `endpoints` array (only these two keys are kept), for a line sing-box writes as more than
    /// one object, such as Shadowsocks dialling through ShadowTLS (`detour`).
    Config(Value),
}

impl Drop for LineBody {
    fn drop(&mut self) {
        match self {
            LineBody::Link(_) => {}
            LineBody::Outbound(v) | LineBody::Config(v) => wipe_value(v),
        }
    }
}

impl fmt::Debug for LineBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LineBody::Link(_) => f.write_str("Link(<redacted>)"),
            LineBody::Outbound(_) => f.write_str("Outbound(<redacted>)"),
            LineBody::Config(_) => f.write_str("Config(<redacted>)"),
        }
    }
}

/// Where a line that does not belong to a subscription came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineOrigin {
    /// Pasted or typed (`manual`).
    Manual,
    /// Imported from a file (`file`).
    File,
}

impl LineOrigin {
    fn as_str(self) -> &'static str {
        match self {
            LineOrigin::Manual => "manual",
            LineOrigin::File => "file",
        }
    }
}

/// Where a line was read from (`source`), kept so a restored line carries the same provenance.
/// Every field is optional; absent fields take what reading the parameters gives (origin
/// `manual`, the format of the parameters, not base64-wrapped).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineSourceInfo {
    /// `origin`: only for lines without `subscription`.
    pub origin: Option<LineOrigin>,
    /// `format`: the format the line was first imported from, as qz-node writes
    /// [`SourceFormat`] (`share_link`, `sing_box_json`, `sip008_json`, `clash_yaml`,
    /// `wire_guard_conf`, `openvpn_conf`).
    pub format: Option<SourceFormat>,
    /// `base64_wrapped`: the imported text was wrapped in base64.
    pub base64_wrapped: Option<bool>,
}

impl LineSourceInfo {
    fn is_empty(&self) -> bool {
        self.origin.is_none() && self.format.is_none() && self.base64_wrapped.is_none()
    }
}

/// One line: the entry shape of the Qingzhou line text (`qingzhou-lines`) plus what a backup
/// needs on top of it.
#[derive(Clone, Debug, PartialEq)]
pub struct BackupLine {
    /// `link`, `outbound` or `config`.
    pub body: LineBody,
    /// `name`: the display name; overrides the name inside the parameters.
    pub name: Option<String>,
    /// `verification`: exactly the protocol's `LineVerifyMode`. Absent means `learn`.
    pub verification: Option<LineVerifyMode>,
    /// `via_relay`: the server is only a relay. Absent means false.
    pub via_relay: Option<bool>,
    /// `pinned`: starred. Absent means false.
    pub pinned: Option<bool>,
    /// `subscription`: index into `subscriptions`; absent for lines added by hand.
    pub subscription: Option<usize>,
    /// `source`: provenance.
    pub source: LineSourceInfo,
    /// `name_edited`: the user renamed the line (subscription refreshes keep the name). Absent
    /// means false.
    pub name_edited: Option<bool>,
    /// `insecure_confirmed`: the user allowed this line to skip certificate verification.
    /// Required (true) for such a line; absent means false.
    pub insecure_confirmed: Option<bool>,
}

/// One subscription.
#[derive(Clone, PartialEq)]
pub struct BackupSubscription {
    /// `name`: display name.
    pub name: String,
    /// `url`: the subscription URL. Usually holds an access token: wiped when dropped, never
    /// printed.
    pub url: Zeroizing<String>,
}

impl fmt::Debug for BackupSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupSubscription")
            .field("name", &self.name)
            .field("url", &"<redacted>")
            .finish()
    }
}

/// A program pinned to one line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramLineRef {
    /// `program`: file name, such as `example.exe`.
    pub program: String,
    /// `line`: index into `lines`.
    pub line: usize,
}

/// Per-program routing. Restoring replaces the routing as a whole; an absent list is empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupRouting {
    /// `direct_programs`: programs whose traffic always goes direct.
    pub direct_programs: Vec<String>,
    /// `program_lines`: programs that always use one line.
    pub program_lines: Vec<ProgramLineRef>,
}

/// Colour theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    /// `system`
    System,
    /// `light`
    Light,
    /// `dark`
    Dark,
}

impl Theme {
    fn as_str(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Theme::System, Theme::Light, Theme::Dark]
            .into_iter()
            .find(|t| t.as_str() == s)
    }
}

/// How lines are switched while connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchMode {
    /// `hot`
    Hot,
    /// `restart`
    Restart,
}

impl SwitchMode {
    fn as_str(self) -> &'static str {
        match self {
            SwitchMode::Hot => "hot",
            SwitchMode::Restart => "restart",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [SwitchMode::Hot, SwitchMode::Restart]
            .into_iter()
            .find(|t| t.as_str() == s)
    }
}

/// The service's preferences (the protocol's `Preferences`). Every field is optional: an absent
/// field keeps its current value when restoring.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupSettings {
    /// `theme`
    pub theme: Option<Theme>,
    /// `close_to_tray`
    pub close_to_tray: Option<bool>,
    /// `launch_at_login`
    pub launch_at_login: Option<bool>,
    /// `connect_on_launch`
    pub connect_on_launch: Option<bool>,
    /// `switch_mode`
    pub switch_mode: Option<SwitchMode>,
    /// `hide_after_connect`
    pub hide_after_connect: Option<bool>,
}

impl BackupSettings {
    /// The names (as on the settings page) of the settings the backup holds.
    pub fn labels(&self) -> Vec<&'static str> {
        [
            ("theme", self.theme.is_some()),
            ("close_to_tray", self.close_to_tray.is_some()),
            ("launch_at_login", self.launch_at_login.is_some()),
            ("connect_on_launch", self.connect_on_launch.is_some()),
            ("switch_mode", self.switch_mode.is_some()),
            ("hide_after_connect", self.hide_after_connect.is_some()),
        ]
        .into_iter()
        .filter(|(_, held)| *held)
        .filter_map(|(key, _)| {
            SETTING_NAMES
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, l)| *l)
        })
        .collect()
    }

    /// How many settings the backup holds.
    pub fn count(&self) -> usize {
        [
            self.theme.is_some(),
            self.close_to_tray.is_some(),
            self.launch_at_login.is_some(),
            self.connect_on_launch.is_some(),
            self.switch_mode.is_some(),
            self.hide_after_connect.is_some(),
        ]
        .into_iter()
        .filter(|b| *b)
        .count()
    }
}

// ---------------------------------------------------------------------------------------------
// Wiping
// ---------------------------------------------------------------------------------------------

/// Overwrites every string inside `value` (keys are not secret and stay).
pub(crate) fn wipe_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe_value),
        Value::Object(map) => map.values_mut().for_each(wipe_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

fn present<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.get(key).filter(|v| !v.is_null())
}

fn index_of(value: &Value) -> Option<usize> {
    value.as_u64().and_then(|n| usize::try_from(n).ok())
}

fn opt_bool(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
    message: impl FnOnce() -> String,
) -> Result<Option<bool>, FieldError> {
    match present(map, key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(FieldError::new(format!("{path}.{key}"), message())),
    }
}

/// Reads the content object. Checks shapes and types only; [`crate::validate::validate_content`]
/// checks the rules. Secrets are copied into types that wipe them; the caller wipes `value`.
/// Unknown fields are ignored.
pub(crate) fn parse_content(value: &Value) -> Result<BackupContent, FieldError> {
    let Value::Object(map) = value else {
        return Err(FieldError::new("", "备份内容的格式不对。"));
    };
    let lines = match present(map, "lines") {
        None => None,
        Some(v) => Some(parse_lines(v)?),
    };
    let subscriptions = match present(map, "subscriptions") {
        None => None,
        Some(v) => Some(parse_subscriptions(v)?),
    };
    let selected = match map.get("selected") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(v) => Some(Some(index_of(v).ok_or_else(|| {
            FieldError::new("selected", "备份里“当前所选线路”的写法不对。")
        })?)),
    };
    let routing = match present(map, "routing") {
        None => None,
        Some(v) => Some(parse_routing(v)?),
    };
    let settings = match present(map, "settings") {
        None => None,
        Some(v) => Some(parse_settings(v)?),
    };
    let ui = match present(map, "ui") {
        None => None,
        Some(Value::Object(m)) => Some(m.clone()),
        Some(_) => return Err(FieldError::new("ui", "界面设置的格式不对。")),
    };
    Ok(BackupContent {
        lines,
        subscriptions,
        selected,
        routing,
        settings,
        ui,
    })
}

fn parse_lines(value: &Value) -> Result<Vec<BackupLine>, FieldError> {
    let Value::Array(items) = value else {
        return Err(FieldError::new("lines", "备份里的线路列表格式不对。"));
    };
    if items.len() > MAX_LINES {
        return Err(FieldError::new(
            "lines",
            format!(
                "备份里有 {} 条线路，超过了上限 {MAX_LINES} 条。",
                items.len()
            ),
        ));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, v)| parse_line(i, v))
        .collect()
}

fn parse_line(i: usize, value: &Value) -> Result<BackupLine, FieldError> {
    let path = format!("lines[{i}]");
    let n = i + 1;
    let Value::Object(map) = value else {
        return Err(FieldError::new(path, format!("第 {n} 条线路的格式不对。")));
    };
    let body = parse_body(map, &path, n)?;
    let name = match present(map, "name") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(FieldError::new(
                format!("{path}.name"),
                format!("第 {n} 条线路的名称不对。"),
            ));
        }
    };
    let verify_error = |sub: &str| {
        FieldError::new(
            format!("{path}.verification{sub}"),
            format!("第 {n} 条线路的出口核对方式不对。"),
        )
    };
    let mut verification = match present(map, "verification") {
        None => None,
        Some(v) => Some(
            serde_json::from_value::<LineVerifyMode>(v.clone()).map_err(|_| verify_error(""))?,
        ),
    };
    if let Some(v) = present(map, "grace_minutes") {
        let minutes = v
            .as_u64()
            .and_then(|m| u32::try_from(m).ok())
            .ok_or_else(|| {
                FieldError::new(
                    format!("{path}.grace_minutes"),
                    format!("第 {n} 条线路的宽限分钟数不对（应为 1 到 1440）。"),
                )
            })?;
        match &mut verification {
            Some(LineVerifyMode::FollowDomain { grace_minutes, .. }) => {
                *grace_minutes = Some(minutes);
            }
            _ => {
                return Err(FieldError::new(
                    format!("{path}.grace_minutes"),
                    format!("第 {n} 条线路写了宽限分钟数，但出口核对方式不是“跟随域名”。"),
                ));
            }
        }
    }
    let via_relay = opt_bool(map, "via_relay", &path, || {
        format!("第 {n} 条线路的“服务器只是中转”设置不对。")
    })?;
    let pinned = opt_bool(map, "pinned", &path, || {
        format!("第 {n} 条线路的星标设置不对。")
    })?;
    let subscription = match present(map, "subscription") {
        None => None,
        Some(v) => Some(index_of(v).ok_or_else(|| {
            FieldError::new(
                format!("{path}.subscription"),
                format!("第 {n} 条线路所属订阅的写法不对。"),
            )
        })?),
    };
    let source = match present(map, "source") {
        None => LineSourceInfo::default(),
        Some(v) => parse_source(v, &path, n)?,
    };
    let name_edited = opt_bool(map, "name_edited", &path, || {
        format!("第 {n} 条线路的“名称已改过”标记不对。")
    })?;
    let insecure_confirmed = opt_bool(map, "insecure_confirmed", &path, || {
        format!("第 {n} 条线路的“允许不校验证书”标记不对。")
    })?;
    Ok(BackupLine {
        body,
        name,
        verification,
        via_relay,
        pinned,
        subscription,
        source,
        name_edited,
        insecure_confirmed,
    })
}

fn parse_body(map: &Map<String, Value>, path: &str, n: usize) -> Result<LineBody, FieldError> {
    let link = present(map, "link");
    let outbound = present(map, "outbound");
    let config = present(map, "config");
    let given = [link, outbound, config]
        .iter()
        .filter(|v| v.is_some())
        .count();
    if given == 0 {
        return Err(FieldError::new(
            path,
            format!("第 {n} 条线路缺少线路参数。"),
        ));
    }
    if given > 1 {
        return Err(FieldError::new(
            path,
            format!("第 {n} 条线路同时写了几种线路参数，只能写一种。"),
        ));
    }
    let wrong = |key: &str| {
        FieldError::new(
            format!("{path}.{key}"),
            format!("第 {n} 条线路的线路参数格式不对。"),
        )
    };
    match (link, outbound, config) {
        (Some(Value::String(s)), _, _) => Ok(LineBody::Link(Zeroizing::new(s.clone()))),
        (Some(_), _, _) => Err(wrong("link")),
        (_, Some(v @ Value::Object(_)), _) => Ok(LineBody::Outbound(v.clone())),
        (_, Some(_), _) => Err(wrong("outbound")),
        (_, _, Some(Value::Object(fragment))) => {
            // Only the `outbounds` and `endpoints` arrays are read, as in the line text.
            let mut kept = Map::new();
            for section in ["outbounds", "endpoints"] {
                match present(fragment, section) {
                    None => {}
                    Some(Value::Array(items)) => {
                        kept.insert(section.to_owned(), Value::Array(items.clone()));
                    }
                    Some(_) => return Err(wrong(&format!("config.{section}"))),
                }
            }
            if kept.is_empty() {
                return Err(wrong("config"));
            }
            Ok(LineBody::Config(Value::Object(kept)))
        }
        _ => Err(wrong("config")),
    }
}

fn parse_source(value: &Value, path: &str, n: usize) -> Result<LineSourceInfo, FieldError> {
    let wrong = |key: &str| {
        FieldError::new(
            format!("{path}.source{key}"),
            format!("第 {n} 条线路的来源信息不对。"),
        )
    };
    let Value::Object(map) = value else {
        return Err(wrong(""));
    };
    let origin = match present(map, "origin") {
        None => None,
        Some(Value::String(s)) if s == "manual" => Some(LineOrigin::Manual),
        Some(Value::String(s)) if s == "file" => Some(LineOrigin::File),
        Some(_) => return Err(wrong(".origin")),
    };
    let format = match present(map, "format") {
        None => None,
        Some(v) => {
            Some(serde_json::from_value::<SourceFormat>(v.clone()).map_err(|_| wrong(".format"))?)
        }
    };
    let base64_wrapped = match present(map, "base64_wrapped") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err(wrong(".base64_wrapped")),
    };
    Ok(LineSourceInfo {
        origin,
        format,
        base64_wrapped,
    })
}

fn parse_subscriptions(value: &Value) -> Result<Vec<BackupSubscription>, FieldError> {
    let Value::Array(items) = value else {
        return Err(FieldError::new(
            "subscriptions",
            "备份里的订阅列表格式不对。",
        ));
    };
    if items.len() > MAX_SUBSCRIPTIONS {
        return Err(FieldError::new(
            "subscriptions",
            format!(
                "备份里有 {} 个订阅，超过了上限 {MAX_SUBSCRIPTIONS} 个。",
                items.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let path = format!("subscriptions[{i}]");
        let n = i + 1;
        let Value::Object(map) = item else {
            return Err(FieldError::new(path, format!("第 {n} 个订阅的格式不对。")));
        };
        let name = match present(map, "name") {
            Some(Value::String(s)) => s.clone(),
            _ => {
                return Err(FieldError::new(
                    format!("{path}.name"),
                    format!("第 {n} 个订阅缺少名称，或者名称不对。"),
                ));
            }
        };
        let url = match present(map, "url") {
            Some(Value::String(s)) => Zeroizing::new(s.clone()),
            _ => {
                return Err(FieldError::new(
                    format!("{path}.url"),
                    format!("第 {n} 个订阅缺少订阅地址，或者地址不对。"),
                ));
            }
        };
        out.push(BackupSubscription { name, url });
    }
    Ok(out)
}

fn string_list(value: Option<&Value>, path: &str, what: &str) -> Result<Vec<String>, FieldError> {
    let wrong = || FieldError::new(path, format!("{what}的格式不对。"));
    match value {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            if items.len() > MAX_PROGRAMS {
                return Err(FieldError::new(
                    path,
                    format!(
                        "{what}有 {} 个，超过了上限 {MAX_PROGRAMS} 个。",
                        items.len()
                    ),
                ));
            }
            items
                .iter()
                .enumerate()
                .map(|(i, v)| match v {
                    Value::String(s) => Ok(s.clone()),
                    _ => Err(FieldError::new(
                        format!("{path}[{i}]"),
                        format!("{what}里第 {} 项的格式不对。", i + 1),
                    )),
                })
                .collect()
        }
        Some(_) => Err(wrong()),
    }
}

fn parse_routing(value: &Value) -> Result<BackupRouting, FieldError> {
    let Value::Object(map) = value else {
        return Err(FieldError::new("routing", "分流设置的格式不对。"));
    };
    let direct_programs = string_list(
        present(map, "direct_programs"),
        "routing.direct_programs",
        "直连程序",
    )?;
    let program_lines = match present(map, "program_lines") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_PROGRAMS {
                return Err(FieldError::new(
                    "routing.program_lines",
                    format!(
                        "指定线路的程序有 {} 个，超过了上限 {MAX_PROGRAMS} 个。",
                        items.len()
                    ),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let path = format!("routing.program_lines[{i}]");
                let wrong = |key: &str| {
                    FieldError::new(
                        format!("{path}{key}"),
                        format!("指定线路的程序里第 {} 项的格式不对。", i + 1),
                    )
                };
                let Value::Object(m) = item else {
                    return Err(wrong(""));
                };
                let program = match present(m, "program") {
                    Some(Value::String(s)) => s.clone(),
                    _ => return Err(wrong(".program")),
                };
                let line = present(m, "line")
                    .and_then(index_of)
                    .ok_or_else(|| wrong(".line"))?;
                out.push(ProgramLineRef { program, line });
            }
            out
        }
        Some(_) => {
            return Err(FieldError::new(
                "routing.program_lines",
                "指定线路的程序的格式不对。",
            ));
        }
    };
    Ok(BackupRouting {
        direct_programs,
        program_lines,
    })
}

/// User-facing names of the settings.
const SETTING_NAMES: [(&str, &str); 6] = [
    ("theme", "外观"),
    ("close_to_tray", "关闭窗口时留在托盘"),
    ("launch_at_login", "开机登录后自动启动轻舟"),
    ("connect_on_launch", "启动后自动连接"),
    ("switch_mode", "切换线路的方式"),
    ("hide_after_connect", "连上后收起窗口"),
];

fn setting_error(key: &str) -> FieldError {
    let label = SETTING_NAMES
        .iter()
        .find(|(k, _)| *k == key)
        .map_or(key, |(_, l)| l);
    FieldError::new(
        format!("settings.{key}"),
        format!("设置里“{label}”的值不对。"),
    )
}

fn parse_settings(value: &Value) -> Result<BackupSettings, FieldError> {
    let Value::Object(map) = value else {
        return Err(FieldError::new("settings", "设置的格式不对。"));
    };
    let flag = |key: &str| -> Result<Option<bool>, FieldError> {
        match present(map, key) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(setting_error(key)),
        }
    };
    let theme = match present(map, "theme") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .and_then(Theme::parse)
                .ok_or_else(|| setting_error("theme"))?,
        ),
    };
    let switch_mode = match present(map, "switch_mode") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .and_then(SwitchMode::parse)
                .ok_or_else(|| setting_error("switch_mode"))?,
        ),
    };
    Ok(BackupSettings {
        theme,
        close_to_tray: flag("close_to_tray")?,
        launch_at_login: flag("launch_at_login")?,
        connect_on_launch: flag("connect_on_launch")?,
        switch_mode,
        hide_after_connect: flag("hide_after_connect")?,
    })
}

// ---------------------------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------------------------

fn num(n: usize) -> Value {
    Value::Number(u64::try_from(n).unwrap_or(u64::MAX).into())
}

impl BackupContent {
    /// The content object as JSON. Holds every secret of the backup: the caller should wipe it
    /// when done ([`wipe_json`]).
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        if let Some(lines) = &self.lines {
            map.insert(
                "lines".to_owned(),
                Value::Array(lines.iter().map(BackupLine::to_json).collect()),
            );
        }
        if let Some(subs) = &self.subscriptions {
            map.insert(
                "subscriptions".to_owned(),
                Value::Array(
                    subs.iter()
                        .map(|s| {
                            let mut m = Map::new();
                            m.insert("name".to_owned(), Value::String(s.name.clone()));
                            m.insert("url".to_owned(), Value::String(s.url.to_string()));
                            Value::Object(m)
                        })
                        .collect(),
                ),
            );
        }
        if let Some(selected) = self.selected {
            map.insert("selected".to_owned(), selected.map_or(Value::Null, num));
        }
        if let Some(r) = &self.routing {
            let mut m = Map::new();
            m.insert(
                "direct_programs".to_owned(),
                Value::Array(
                    r.direct_programs
                        .iter()
                        .map(|p| Value::String(p.clone()))
                        .collect(),
                ),
            );
            m.insert(
                "program_lines".to_owned(),
                Value::Array(
                    r.program_lines
                        .iter()
                        .map(|p| {
                            let mut e = Map::new();
                            e.insert("program".to_owned(), Value::String(p.program.clone()));
                            e.insert("line".to_owned(), num(p.line));
                            Value::Object(e)
                        })
                        .collect(),
                ),
            );
            map.insert("routing".to_owned(), Value::Object(m));
        }
        if let Some(s) = &self.settings {
            let mut m = Map::new();
            if let Some(t) = s.theme {
                m.insert("theme".to_owned(), Value::String(t.as_str().to_owned()));
            }
            for (key, value) in [
                ("close_to_tray", s.close_to_tray),
                ("launch_at_login", s.launch_at_login),
                ("connect_on_launch", s.connect_on_launch),
            ] {
                if let Some(v) = value {
                    m.insert(key.to_owned(), Value::Bool(v));
                }
            }
            if let Some(t) = s.switch_mode {
                m.insert(
                    "switch_mode".to_owned(),
                    Value::String(t.as_str().to_owned()),
                );
            }
            if let Some(v) = s.hide_after_connect {
                m.insert("hide_after_connect".to_owned(), Value::Bool(v));
            }
            map.insert("settings".to_owned(), Value::Object(m));
        }
        if let Some(ui) = &self.ui {
            map.insert("ui".to_owned(), Value::Object(ui.clone()));
        }
        Value::Object(map)
    }
}

/// Overwrites every string inside a JSON value from [`BackupContent::to_json`].
pub fn wipe_json(value: &mut Value) {
    wipe_value(value);
}

impl BackupLine {
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        match &self.body {
            LineBody::Link(s) => {
                m.insert("link".to_owned(), Value::String(s.to_string()));
            }
            LineBody::Outbound(v) => {
                m.insert("outbound".to_owned(), v.clone());
            }
            LineBody::Config(v) => {
                m.insert("config".to_owned(), v.clone());
            }
        }
        if let Some(name) = &self.name {
            m.insert("name".to_owned(), Value::String(name.clone()));
        }
        if let Some(v) = &self.verification
            && let Ok(json) = serde_json::to_value(v)
        {
            m.insert("verification".to_owned(), json);
        }
        for (key, value) in [("via_relay", self.via_relay), ("pinned", self.pinned)] {
            if let Some(v) = value {
                m.insert(key.to_owned(), Value::Bool(v));
            }
        }
        if let Some(s) = self.subscription {
            m.insert("subscription".to_owned(), num(s));
        }
        if !self.source.is_empty() {
            let mut s = Map::new();
            if let Some(o) = self.source.origin {
                s.insert("origin".to_owned(), Value::String(o.as_str().to_owned()));
            }
            if let Some(f) = self.source.format
                && let Ok(json) = serde_json::to_value(f)
            {
                s.insert("format".to_owned(), json);
            }
            if let Some(b) = self.source.base64_wrapped {
                s.insert("base64_wrapped".to_owned(), Value::Bool(b));
            }
            m.insert("source".to_owned(), Value::Object(s));
        }
        for (key, value) in [
            ("name_edited", self.name_edited),
            ("insecure_confirmed", self.insecure_confirmed),
        ] {
            if let Some(v) = value {
                m.insert(key.to_owned(), Value::Bool(v));
            }
        }
        Value::Object(m)
    }
}

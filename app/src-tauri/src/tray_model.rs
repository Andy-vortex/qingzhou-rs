//! Pure mapping from the link state, the status snapshot and the line list to what the tray
//! shows: icon state, tooltip and menu. `tray.rs` renders this with the Tauri menu API.

use qz_proto::{
    FailureReason, FindingCode, Health, LineId, LineList, LineSummary, LineVerifyMode, Stage,
    StatusSnapshot, Timestamp, UnusableReason, Verdict,
};

use crate::link::{LinkState, LinkView};
use crate::text;

/// The five visually distinct tray icon states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrayVisual {
    Disconnected,
    Connecting,
    Connected,
    Warning,
    Error,
}

impl TrayVisual {
    pub const ALL: [TrayVisual; 5] = [
        TrayVisual::Disconnected,
        TrayVisual::Connecting,
        TrayVisual::Connected,
        TrayVisual::Warning,
        TrayVisual::Error,
    ];
}

/// The snapshot, but only while the link is up: stale data is never shown as live.
fn live<'a>(link: &LinkView, status: Option<&'a StatusSnapshot>) -> Option<&'a StatusSnapshot> {
    status.filter(|_| link.state == LinkState::Ready)
}

pub fn visual(link: &LinkView, status: Option<&StatusSnapshot>) -> TrayVisual {
    match link.state {
        LinkState::Unavailable | LinkState::Incompatible => return TrayVisual::Error,
        LinkState::Connecting => return TrayVisual::Connecting,
        LinkState::Ready => {}
    }
    let Some(status) = live(link, status) else {
        return TrayVisual::Connecting;
    };
    if status.health == Health::Red {
        return TrayVisual::Error;
    }
    match status.stage {
        Stage::Failed => TrayVisual::Error,
        Stage::Idle => TrayVisual::Disconnected,
        Stage::Starting | Stage::Switching | Stage::Restarting | Stage::Stopping => {
            TrayVisual::Connecting
        }
        Stage::Connected => match status.health {
            Health::Yellow => TrayVisual::Warning,
            // Gray: connected but the exit has not been checked yet.
            Health::Green | Health::Gray | Health::Red => TrayVisual::Connected,
        },
    }
}

/// One-line status for the menu header and tooltip.
pub fn status_line(link: &LinkView, status: Option<&StatusSnapshot>) -> &'static str {
    match link.state {
        LinkState::Unavailable => return text::STATUS_SERVICE_DOWN,
        LinkState::Incompatible => return text::STATUS_SERVICE_INCOMPATIBLE,
        LinkState::Connecting => return text::STATUS_SERVICE_STARTING,
        LinkState::Ready => {}
    }
    let Some(status) = live(link, status) else {
        return text::STATUS_SERVICE_STARTING;
    };
    if status.health == Health::Red {
        return text::STATUS_DANGER;
    }
    match status.stage {
        Stage::Idle => text::STATUS_IDLE,
        Stage::Starting => text::STATUS_STARTING,
        Stage::Switching => text::STATUS_SWITCHING,
        Stage::Restarting => text::STATUS_RESTARTING,
        Stage::Stopping => text::STATUS_STOPPING,
        Stage::Failed => text::STATUS_FAILED,
        Stage::Connected => match status.health {
            Health::Yellow => text::STATUS_WARNING,
            Health::Green | Health::Gray | Health::Red => text::STATUS_CONNECTED,
        },
    }
}

/// Finding codes in the order the main window ranks findings of the same verdict (the
/// frontend's `ORDER` in `lib/present/status.ts`): the more telling one first.
const FINDING_ORDER: [FindingCode; 18] = [
    FindingCode::ExitLeak,
    FindingCode::ExitViaRelay,
    FindingCode::ExitUnreachable,
    FindingCode::ExitMismatch,
    FindingCode::DomainExitMismatch,
    FindingCode::DnsBypass,
    FindingCode::SplitBroken,
    FindingCode::DdnsChanging,
    FindingCode::DdnsUnverified,
    FindingCode::ExitUnverified,
    FindingCode::DnsProbeFailed,
    FindingCode::ExitProbeFailed,
    FindingCode::DomainProbeFailed,
    FindingCode::ChinaUnreachable,
    FindingCode::ExitIpChanged,
    FindingCode::ExitLearned,
    FindingCode::Colocated,
    FindingCode::ExitOk,
];

fn finding_rank(code: FindingCode) -> usize {
    FINDING_ORDER
        .iter()
        .position(|c| *c == code)
        .unwrap_or(FINDING_ORDER.len())
}

/// What the danger is, worded as the main window's danger title (the frontend's `copy.ts`:
/// `restartTitle`, `failedDangerTitle`, `dangerTitles`, `dangerGeneric`) and chosen the same
/// way: the core exited and is being restarted; automatic restarts failed; or the most telling
/// danger finding of the last check. `None` when the status names no cause.
pub fn danger_reason(status: &StatusSnapshot) -> Option<&'static str> {
    match status.stage {
        Stage::Restarting => Some(text::DANGER_RESTARTING),
        Stage::Failed if status.failure == Some(FailureReason::RestartFailed) => {
            Some(text::DANGER_RESTART_FAILED)
        }
        Stage::Connected => {
            let check = status
                .verification
                .as_ref()
                .filter(|v| v.overall == Verdict::Danger)?;
            let worst = check
                .findings
                .iter()
                .filter(|f| f.verdict == Verdict::Danger)
                .min_by_key(|f| finding_rank(f.code))
                .map(|f| f.code);
            Some(match worst {
                Some(FindingCode::ExitLeak) => text::DANGER_EXIT_LEAK,
                Some(FindingCode::ExitUnreachable) => text::DANGER_EXIT_UNREACHABLE,
                Some(FindingCode::ExitMismatch) => text::DANGER_EXIT_MISMATCH,
                Some(FindingCode::DomainExitMismatch) => text::DANGER_DOMAIN_EXIT_MISMATCH,
                Some(FindingCode::ExitViaRelay) => text::DANGER_EXIT_VIA_RELAY,
                _ => text::DANGER_GENERIC,
            })
        }
        Stage::Idle | Stage::Starting | Stage::Switching | Stage::Stopping | Stage::Failed => None,
    }
}

/// True while the service reports danger (traffic may be using the real address).
pub fn is_danger(link: &LinkView, status: Option<&StatusSnapshot>) -> bool {
    live(link, status).is_some_and(|s| s.health == Health::Red)
}

fn active_line<'a>(
    link: &LinkView,
    status: Option<&StatusSnapshot>,
    lines: Option<&'a LineList>,
) -> Option<&'a LineSummary> {
    let id = live(link, status)?.active_line.as_ref()?;
    lines?.lines.iter().find(|line| &line.id == id)
}

/// Longest line name in the header line.
pub const HEADER_NAME_MAX_CHARS: usize = 24;

/// The menu's first line. While connected and checked, it names the line and the exit address
/// exactly as the service sent it (the service masks it when it must); otherwise the one-line
/// status.
pub fn header(
    link: &LinkView,
    status: Option<&StatusSnapshot>,
    lines: Option<&LineList>,
) -> String {
    let mut out = status_line(link, status).to_owned();
    // Danger: what kind, as the main window's title says it ("危险 · 连接意外中断").
    if let Some(reason) = live(link, status)
        .filter(|s| s.health == Health::Red)
        .and_then(danger_reason)
    {
        out.push_str(" · ");
        out.push_str(reason);
        return out;
    }
    let Some(s) =
        live(link, status).filter(|s| s.stage == Stage::Connected && s.health != Health::Red)
    else {
        return out;
    };
    if let Some(line) = active_line(link, status, lines) {
        out.push_str(" · ");
        out.push_str(&truncate_chars(
            clean(&line.name).trim(),
            HEADER_NAME_MAX_CHARS,
        ));
    }
    let checked_exit = (s.health == Health::Green)
        .then_some(s.verification.as_ref())
        .flatten()
        .and_then(|v| v.exit_ip.as_deref());
    if let Some(exit_ip) = checked_exit {
        out.push_str(" · ");
        out.push_str(&clean(exit_ip));
    }
    out
}

/// Local wall-clock context for the time line (the shell supplies "now" and the UTC offset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    pub now: Timestamp,
    /// Local time minus UTC, in minutes.
    pub utc_offset_minutes: i32,
}

fn clock_time(at: Timestamp, clock: &Clock) -> String {
    let local_ms = at.0 + i64::from(clock.utc_offset_minutes) * 60_000;
    let seconds_of_day = local_ms.div_euclid(1000).rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        seconds_of_day / 3600,
        seconds_of_day / 60 % 60,
        seconds_of_day % 60
    )
}

/// `HH:MM:SS` (hours keep counting past 24); a negative span shows as zero.
pub fn duration_text(from: Timestamp, to: Timestamp) -> String {
    let seconds = (to.0 - from.0).max(0) / 1000;
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// The second, non-clickable line while connected: "上次核对 HH:MM:SS · 已连接 HH:MM:SS".
pub fn subline(link: &LinkView, status: Option<&StatusSnapshot>, clock: &Clock) -> Option<String> {
    let status =
        live(link, status).filter(|s| matches!(s.stage, Stage::Connected | Stage::Switching))?;
    let since = status.connected_since?;
    let connected = format!(
        "{}{}",
        text::SUBLINE_CONNECTED_FOR,
        duration_text(since, clock.now)
    );
    Some(match &status.verification {
        Some(v) => format!(
            "{}{} · {connected}",
            text::SUBLINE_LAST_CHECK,
            clock_time(v.checked_at, clock)
        ),
        None => connected,
    })
}

/// Windows keeps at most 127 UTF-16 units of a tray tooltip.
pub const TOOLTIP_MAX_UTF16: usize = 127;

/// "轻舟 · <header>", plus a second line "N 个程序直连（真实 IP）" when programs bypass the
/// tunnel. When too long, the first line is shortened; the direct-program line is kept whole.
pub fn tooltip(
    link: &LinkView,
    status: Option<&StatusSnapshot>,
    lines: Option<&LineList>,
) -> String {
    if link.is_guest() {
        // A guest only learns whether Qingzhou is connected.
        return format!("{} · {}", text::APP_NAME, status_line(link, status));
    }
    let first = format!("{} · {}", text::APP_NAME, header(link, status, lines));
    let direct = live(link, status)
        .map(|s| s.direct_program_count)
        .filter(|&n| n > 0)
        .map(|n| format!("\n{n}{}", text::TOOLTIP_DIRECT_PROGRAMS));
    let direct = direct.unwrap_or_default();
    let room = TOOLTIP_MAX_UTF16.saturating_sub(utf16_len(&direct));
    format!("{}{direct}", truncate_utf16(&first, room))
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Shortens to at most `max` UTF-16 units, ending with "…" when shortened; never splits a
/// character.
fn truncate_utf16(s: &str, max: usize) -> String {
    if utf16_len(s) <= max {
        return s.to_owned();
    }
    let mut out = String::new();
    let mut used = 1; // the ellipsis
    for c in s.chars() {
        used += c.len_utf16();
        if used > max {
            break;
        }
        out.push(c);
    }
    out.push('…');
    out
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// Longest expected-exit text next to a line in the submenu.
pub const EXPECTED_EXIT_MAX_CHARS: usize = 32;

/// What a line's exit is checked against, for display next to it: the fixed addresses, the
/// followed domain, or the remembered address. `None` when there is nothing yet.
pub fn expected_exit(line: &LineSummary) -> Option<String> {
    let text = match &line.verification.mode {
        LineVerifyMode::Fixed { exits } if !exits.is_empty() => exits.join("、"),
        LineVerifyMode::FollowDomain { domain, .. } => domain.clone(),
        _ => line.verification.remembered_exit.clone()?,
    };
    let text = clean(&text);
    let text = text.trim();
    (!text.is_empty()).then(|| truncate_chars(text, EXPECTED_EXIT_MAX_CHARS))
}

/// Blinking of the tray icon when danger begins: six steps, alternating, then the danger icon
/// stays. Pure: the caller ticks it on a timer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Blink {
    left: u8,
}

/// Steps of one blink sequence (as the previous version).
pub const BLINK_STEPS: u8 = 6;

impl Blink {
    pub fn start(&mut self) {
        self.left = BLINK_STEPS;
    }

    pub fn is_running(&self) -> bool {
        self.left > 0
    }

    /// One timer step. Returns the icon to show for this step; `None` when the sequence is
    /// over (or the danger ended) and the normal icon applies again.
    pub fn tick(&mut self, still_danger: bool) -> Option<TrayVisual> {
        self.left = self.left.saturating_sub(1);
        if self.left == 0 || !still_danger {
            self.left = 0;
            return None;
        }
        Some(if self.left.is_multiple_of(2) {
            TrayVisual::Error
        } else {
            TrayVisual::Disconnected
        })
    }
}

/// Notices the moment danger begins; repeated danger snapshots do not count again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DangerWatch {
    was_danger: bool,
}

impl DangerWatch {
    /// True only on the transition into danger.
    pub fn observe(&mut self, danger: bool) -> bool {
        let entered = danger && !self.was_danger;
        self.was_danger = danger;
        entered
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Menu item ids. Line items use `LINE_PREFIX` followed by the line id.
pub mod ids {
    pub const HEADER: &str = "qz.header";
    pub const SUBLINE: &str = "qz.subline";
    pub const VERIFY: &str = "qz.verify";
    pub const CONNECT: &str = "qz.connect";
    pub const DISCONNECT: &str = "qz.disconnect";
    pub const LINES: &str = "qz.lines";
    pub const LINES_EMPTY: &str = "qz.lines.empty";
    pub const MANAGE_LINES: &str = "qz.lines.manage";
    pub const OPEN: &str = "qz.open";
    pub const QUIT: &str = "qz.quit";
    pub const LINE_PREFIX: &str = "qz.line:";
}

/// The connect item, whose text follows the stage as in the previous version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleAction {
    /// Not connected: "连接网络".
    Connect,
    /// A connection attempt is running: "取消连接" (a `disconnect` request, which the protocol
    /// defines as also cancelling an attempt).
    Cancel,
    /// Connected (also while switching or restarting): "断开".
    Disconnect,
    /// Disconnecting: "正在断开…", greyed out.
    Stopping,
}

/// Toggle item for a stage (`None`: no live status).
pub fn toggle_for(stage: Option<Stage>) -> ToggleAction {
    match stage {
        None | Some(Stage::Idle) | Some(Stage::Failed) => ToggleAction::Connect,
        Some(Stage::Starting) => ToggleAction::Cancel,
        Some(Stage::Stopping) => ToggleAction::Stopping,
        Some(Stage::Connected | Stage::Switching | Stage::Restarting) => ToggleAction::Disconnect,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineEntry {
    pub menu_id: String,
    pub label: String,
    pub checked: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuModel {
    /// Guest access: the menu only has the status line, `打开主窗口` and `退出`.
    pub guest: bool,
    pub header: String,
    /// Second status line ("上次核对 … · 已连接 …"), while connected.
    pub subline: Option<String>,
    pub toggle: ToggleAction,
    pub toggle_enabled: bool,
    /// "重新核对出口 IP": connected and no check running.
    pub verify_enabled: bool,
    pub lines: Vec<LineEntry>,
}

impl MenuModel {
    /// The same menu apart from the subline's text (both have one, or neither): the native menu
    /// is kept and only that row's text is updated.
    pub fn same_but_subline_text(&self, other: &Self) -> bool {
        let strip = |m: &Self| Self {
            subline: m.subline.as_ref().map(|_| String::new()),
            ..m.clone()
        };
        strip(self) == strip(other)
    }

    /// The subline counts the connection's duration, so it is refreshed every second while
    /// shown; without it no timer runs.
    pub fn ticks(&self) -> bool {
        self.subline.is_some()
    }
}

/// Longest line label shown in the tray menu.
pub const MENU_LABEL_MAX_CHARS: usize = 32;
/// Most lines listed in the tray submenu (the rest are reached through "管理线路…").
pub const MENU_LINES_MAX: usize = 12;

/// Lines for the tray: starred (`pinned`) ones first, then the rest, each group in the list's
/// order, at most [`MENU_LINES_MAX`]. The current line is always included: if it would fall
/// past the cap it takes the last place.
pub fn tray_lines<'a>(lines: &'a [LineSummary], selected: Option<&LineId>) -> Vec<&'a LineSummary> {
    let mut ordered: Vec<&LineSummary> = lines.iter().filter(|l| l.pinned).collect();
    ordered.extend(lines.iter().filter(|l| !l.pinned));
    let current = selected.and_then(|id| ordered.iter().position(|l| &l.id == id));
    if let Some(index) = current.filter(|&i| i >= MENU_LINES_MAX) {
        let chosen = ordered.remove(index);
        ordered.truncate(MENU_LINES_MAX.saturating_sub(1));
        ordered.push(chosen);
    } else {
        ordered.truncate(MENU_LINES_MAX);
    }
    ordered
}

pub fn menu(
    link: &LinkView,
    status: Option<&StatusSnapshot>,
    lines: Option<&LineList>,
    clock: &Clock,
) -> MenuModel {
    if link.is_guest() {
        return MenuModel {
            guest: true,
            header: menu_text(status_line(link, status), STATUS_ROW_MAX_CHARS),
            subline: None,
            toggle: ToggleAction::Connect,
            toggle_enabled: false,
            verify_enabled: false,
            lines: Vec::new(),
        };
    }
    let live_status = live(link, status);
    let stage = live_status.map(|s| s.stage);
    let any_usable = lines.is_some_and(|l| l.lines.iter().any(|line| line.usable));
    let toggle = toggle_for(stage);
    let toggle_enabled = match (toggle, stage) {
        (_, None) | (ToggleAction::Stopping, _) => false,
        (ToggleAction::Connect, Some(_)) => any_usable,
        (ToggleAction::Cancel | ToggleAction::Disconnect, Some(_)) => true,
    };
    let lines_enabled = stage.is_some() && stage != Some(Stage::Stopping);
    let selected = live_status
        .and_then(|s| s.selected_line.as_ref())
        .or_else(|| lines.and_then(|l| l.selected.as_ref()));
    let all = lines.map(|l| l.lines.as_slice()).unwrap_or_default();
    let entries = tray_lines(all, selected)
        .into_iter()
        .map(|line| LineEntry {
            menu_id: format!("{}{}", ids::LINE_PREFIX, line.id.as_str()),
            label: line_label(line),
            checked: lines_enabled && selected == Some(&line.id),
            enabled: lines_enabled && line.usable,
        })
        .collect();
    let verify_enabled = live_status.is_some_and(|s| s.stage == Stage::Connected && !s.checking);
    MenuModel {
        guest: false,
        header: menu_text(&header(link, status, lines), STATUS_ROW_MAX_CHARS),
        subline: subline(link, status, clock).map(|s| menu_text(&s, STATUS_ROW_MAX_CHARS)),
        toggle,
        toggle_enabled,
        verify_enabled,
        lines: entries,
    }
}

/// The line's name, and after a tab (shown right-aligned by Windows menus) either why it cannot
/// be used now, or its expected exit.
pub fn line_label(line: &LineSummary) -> String {
    let name = menu_label(&line.name);
    let note = if line.usable {
        expected_exit(line)
    } else {
        Some(unusable_text(line.unusable_reason).to_owned())
    };
    match note {
        Some(note) => format!("{name}\t{}", note.replace('&', "&&")),
        None => name,
    }
}

/// Short reason a line is greyed out.
pub fn unusable_text(reason: Option<UnusableReason>) -> &'static str {
    match reason {
        Some(UnusableReason::MissingSecret) => text::LINE_MISSING_SECRET,
        Some(UnusableReason::MissingLogin) => text::LINE_MISSING_LOGIN,
        Some(UnusableReason::InvalidParameters) => text::LINE_INVALID_PARAMETERS,
        None => text::LINE_UNUSABLE,
    }
}

/// Truncates a name for the menu, drops control characters and escapes `&` (Windows menus
/// treat it as a mnemonic marker).
pub fn menu_label(name: &str) -> String {
    menu_text(name, MENU_LABEL_MAX_CHARS)
}

/// Longest status row (header and subline) in the menu.
pub const STATUS_ROW_MAX_CHARS: usize = 72;

fn menu_text(text: &str, max: usize) -> String {
    truncate_chars(clean(text).trim(), max).replace('&', "&&")
}

/// The line id behind a line menu item; `None` for any other item or a malformed id.
pub fn line_id_from_menu_id(menu_id: &str) -> Option<LineId> {
    menu_id
        .strip_prefix(ids::LINE_PREFIX)
        .and_then(|id| LineId::new(id).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{line, line_list, snapshot};

    const CLOCK: Clock = Clock {
        now: Timestamp(0),
        utc_offset_minutes: 0,
    };

    fn menu3(
        link: &LinkView,
        status: Option<&StatusSnapshot>,
        lines: Option<&LineList>,
    ) -> MenuModel {
        menu(link, status, lines, &CLOCK)
    }

    fn link(state: LinkState) -> LinkView {
        LinkView {
            state,
            service_version: None,
            access: None,
        }
    }

    fn guest_link() -> LinkView {
        LinkView {
            access: Some(qz_proto::AccessInfo {
                level: qz_proto::AccessLevel::Guest,
                managed: true,
                shared_control: false,
            }),
            ..link(LinkState::Ready)
        }
    }

    #[test]
    fn visual_mapping_covers_every_stage_and_health() {
        let up = link(LinkState::Ready);
        let v = |stage, health| visual(&up, Some(&snapshot(stage, health, Some("a"))));
        assert_eq!(v(Stage::Idle, Health::Gray), TrayVisual::Disconnected);
        assert_eq!(v(Stage::Starting, Health::Gray), TrayVisual::Connecting);
        assert_eq!(v(Stage::Switching, Health::Green), TrayVisual::Connecting);
        assert_eq!(v(Stage::Restarting, Health::Yellow), TrayVisual::Connecting);
        assert_eq!(v(Stage::Stopping, Health::Green), TrayVisual::Connecting);
        assert_eq!(v(Stage::Connected, Health::Green), TrayVisual::Connected);
        assert_eq!(v(Stage::Connected, Health::Gray), TrayVisual::Connected);
        assert_eq!(v(Stage::Connected, Health::Yellow), TrayVisual::Warning);
        assert_eq!(v(Stage::Failed, Health::Gray), TrayVisual::Error);
        // Red wins over any stage.
        assert_eq!(v(Stage::Restarting, Health::Red), TrayVisual::Error);
        assert_eq!(v(Stage::Connected, Health::Red), TrayVisual::Error);
    }

    #[test]
    fn link_state_overrides_stale_status() {
        let ok = snapshot(Stage::Connected, Health::Green, Some("a"));
        assert_eq!(
            visual(&link(LinkState::Unavailable), Some(&ok)),
            TrayVisual::Error
        );
        assert_eq!(
            visual(&link(LinkState::Incompatible), Some(&ok)),
            TrayVisual::Error
        );
        assert_eq!(
            visual(&link(LinkState::Connecting), Some(&ok)),
            TrayVisual::Connecting
        );
        assert_eq!(
            visual(&link(LinkState::Ready), None),
            TrayVisual::Connecting
        );
        assert_eq!(
            status_line(&link(LinkState::Unavailable), Some(&ok)),
            text::STATUS_SERVICE_DOWN
        );
        assert_eq!(
            status_line(&link(LinkState::Incompatible), None),
            text::STATUS_SERVICE_INCOMPATIBLE
        );
    }

    #[test]
    fn tooltip_names_active_line_and_stays_short() {
        let up = link(LinkState::Ready);
        let s = snapshot(Stage::Connected, Health::Green, Some("a"));
        let lines = line_list(vec![line("a", "示例线路", true)], Some("a"));
        assert_eq!(
            tooltip(&up, Some(&s), Some(&lines)),
            "轻舟 · 已连接 · 示例线路"
        );

        assert_eq!(
            tooltip(&link(LinkState::Unavailable), None, None),
            "轻舟 · 后台服务未运行"
        );
    }

    fn checked(mut s: StatusSnapshot, exit_ip: &str, checked_at: i64) -> StatusSnapshot {
        s.verification = Some(qz_proto::Verification {
            line_id: LineId::new("a").unwrap_or_else(|_| unreachable!()),
            checked_at: Timestamp(checked_at),
            overall: qz_proto::Verdict::Ok,
            exit_ip: Some(exit_ip.to_owned()),
            domain_exit_ip: None,
            real_ip_masked: None,
            expected_ips: Vec::new(),
            dns_through_tunnel: None,
            china_reachable: true,
            findings: Vec::new(),
        });
        s
    }

    fn danger_check(findings: &[(FindingCode, Verdict)]) -> StatusSnapshot {
        let mut s = checked(
            snapshot(Stage::Connected, Health::Red, Some("a")),
            "198.51.x.x",
            0,
        );
        if let Some(v) = s.verification.as_mut() {
            v.overall = Verdict::Danger;
            v.findings = findings
                .iter()
                .map(|(code, verdict)| qz_proto::Finding {
                    code: *code,
                    verdict: *verdict,
                })
                .collect();
        }
        s
    }

    #[test]
    fn danger_names_its_kind_like_the_main_window() {
        let up = link(LinkState::Ready);
        let lines = line_list(vec![line("a", "示例线路", true)], Some("a"));
        let head = |s: &StatusSnapshot| header(&up, Some(s), Some(&lines));
        // The core exited and is being restarted; automatic restarts failed.
        let restarting = snapshot(Stage::Restarting, Health::Red, Some("a"));
        assert_eq!(head(&restarting), "危险 · 连接意外中断");
        let mut failed = snapshot(Stage::Failed, Health::Red, Some("a"));
        failed.failure = Some(FailureReason::RestartFailed);
        assert_eq!(head(&failed), "危险 · 自动重连失败");
        // Each danger finding, and the most telling one when there are several.
        for (code, expected) in [
            (FindingCode::ExitLeak, "海外网站正在用你的真实 IP"),
            (FindingCode::ExitUnreachable, "这条线路打不开海外网站"),
            (FindingCode::ExitMismatch, "出口 IP 不是所选线路的"),
            (FindingCode::DomainExitMismatch, "部分网站没有走所选线路"),
            (FindingCode::ExitViaRelay, "流量停在了中转服务器"),
            (FindingCode::DnsBypass, "线路检查发现危险问题"),
        ] {
            let s = danger_check(&[(code, Verdict::Danger)]);
            assert_eq!(head(&s), format!("危险 · {expected}"), "{code:?}");
        }
        let several = danger_check(&[
            (FindingCode::ExitMismatch, Verdict::Danger),
            (FindingCode::ExitLeak, Verdict::Warning),
            (FindingCode::ExitViaRelay, Verdict::Danger),
        ]);
        assert_eq!(head(&several), "危险 · 流量停在了中转服务器");
        // Danger without a named cause: the word alone.
        let bare = snapshot(Stage::Connected, Health::Red, Some("a"));
        assert_eq!(head(&bare), "危险");
        // A guest learns only that there is danger.
        let guest = LinkView {
            access: Some(qz_proto::AccessInfo {
                level: qz_proto::AccessLevel::Guest,
                managed: true,
                shared_control: false,
            }),
            ..up.clone()
        };
        assert_eq!(tooltip(&guest, Some(&restarting), None), "轻舟 · 危险");
    }

    #[test]
    fn a_long_danger_tooltip_keeps_the_limit_and_the_direct_line() {
        let up = link(LinkState::Ready);
        let mut s = danger_check(&[(FindingCode::ExitLeak, Verdict::Danger)]);
        s.direct_program_count = 7;
        let tip = tooltip(&up, Some(&s), None);
        assert_eq!(
            tip,
            "轻舟 · 危险 · 海外网站正在用你的真实 IP\n7 个程序直连（真实 IP）"
        );
        assert!(tip.encode_utf16().count() <= TOOLTIP_MAX_UTF16);
        // Even with the longest kind and a huge count, the limit holds and the direct-program
        // line stays whole; the first line is shortened with "…".
        s.direct_program_count = u32::MAX;
        let tip = tooltip(&up, Some(&s), None);
        assert!(tip.encode_utf16().count() <= TOOLTIP_MAX_UTF16, "{tip}");
        assert!(tip.ends_with(&format!("\n{} 个程序直连（真实 IP）", u32::MAX)));
        assert!(truncate_utf16(&"危险".repeat(100), 10).ends_with('…'));
    }

    /// The kinds of danger are the main window's own titles: every one appears in the
    /// frontend's copy, so the two cannot drift apart unnoticed.
    #[test]
    fn danger_wording_matches_the_frontend_copy() {
        const COPY: &str = include_str!("../../src/lib/copy.ts");
        for words in [
            text::DANGER_RESTARTING,
            text::DANGER_RESTART_FAILED,
            text::DANGER_EXIT_LEAK,
            text::DANGER_EXIT_UNREACHABLE,
            text::DANGER_EXIT_MISMATCH,
            text::DANGER_DOMAIN_EXIT_MISMATCH,
            text::DANGER_EXIT_VIA_RELAY,
            text::DANGER_GENERIC,
        ] {
            assert!(
                COPY.contains(&format!("'{words}'")),
                "{words} is not in copy.ts"
            );
        }
    }

    #[test]
    fn header_and_tooltip_show_line_exit_and_direct_programs() {
        let up = link(LinkState::Ready);
        let lines = line_list(vec![line("a", "示例线路", true)], Some("a"));
        let mut s = checked(
            snapshot(Stage::Connected, Health::Green, Some("a")),
            "198.51.100.7",
            0,
        );
        assert_eq!(
            header(&up, Some(&s), Some(&lines)),
            "已连接 · 示例线路 · 198.51.100.7"
        );
        assert_eq!(
            tooltip(&up, Some(&s), Some(&lines)),
            "轻舟 · 已连接 · 示例线路 · 198.51.100.7"
        );
        s.direct_program_count = 3;
        assert_eq!(
            tooltip(&up, Some(&s), Some(&lines)),
            "轻舟 · 已连接 · 示例线路 · 198.51.100.7\n3 个程序直连（真实 IP）"
        );
        // Needs attention: the line, but no exit address.
        s.health = Health::Yellow;
        assert_eq!(header(&up, Some(&s), Some(&lines)), "需留意 · 示例线路");
        // Danger: only the word.
        s.health = Health::Red;
        assert_eq!(header(&up, Some(&s), Some(&lines)), text::STATUS_DANGER);
        // A masked address from the service is shown as sent.
        let masked = checked(
            snapshot(Stage::Connected, Health::Green, Some("a")),
            "198.51.x.x",
            0,
        );
        assert!(header(&up, Some(&masked), Some(&lines)).ends_with("198.51.x.x"));
    }

    #[test]
    fn long_tooltips_shorten_the_first_line_and_keep_the_count() {
        let up = link(LinkState::Ready);
        let long = line_list(vec![line("a", &"长".repeat(100), true)], Some("a"));
        let mut s = checked(
            snapshot(Stage::Connected, Health::Green, Some("a")),
            "2001:db8:85a3:1234:5678:8a2e:370:7334",
            0,
        );
        s.direct_program_count = 12_345;
        let tip = tooltip(&up, Some(&s), Some(&long));
        assert!(tip.encode_utf16().count() <= TOOLTIP_MAX_UTF16, "{tip}");
        assert!(tip.ends_with("\n12345 个程序直连（真实 IP）"), "{tip}");
        assert!(tip.contains('…'));
        // Characters outside the BMP count twice and are never split.
        let emoji = line_list(vec![line("a", &"🚢".repeat(40), true)], Some("a"));
        let tip = tooltip(&up, Some(&s), Some(&emoji));
        assert!(tip.encode_utf16().count() <= TOOLTIP_MAX_UTF16);
        // Short tooltips are untouched.
        s.direct_program_count = 0;
        let short = line_list(vec![line("a", "A", true)], Some("a"));
        assert!(!tooltip(&up, Some(&s), Some(&short)).contains('…'));
    }

    #[test]
    fn the_connection_time_ticks_without_rebuilding_the_menu() {
        let up = link(LinkState::Ready);
        let mut s = snapshot(Stage::Connected, Health::Green, Some("a"));
        s.connected_since = Some(Timestamp(0));
        let lines = line_list(vec![line("a", "A", true)], Some("a"));
        let at = |ms| Clock {
            now: Timestamp(ms),
            utc_offset_minutes: 0,
        };
        let first = menu(&up, Some(&s), Some(&lines), &at(10_000));
        let second = menu(&up, Some(&s), Some(&lines), &at(11_000));
        // One second later only the subline's text differs.
        assert_ne!(first, second);
        assert!(first.same_but_subline_text(&second));
        assert_eq!(second.subline.as_deref(), Some("已连接 00:00:11"));
        assert!(first.ticks());
        // Anything else that changes needs the whole menu.
        let mut other = second.clone();
        other.verify_enabled = !other.verify_enabled;
        assert!(!first.same_but_subline_text(&other));
        // Not connected: no subline, no timer; and gaining or losing it rebuilds the menu.
        let idle = snapshot(Stage::Idle, Health::Gray, Some("a"));
        let down = menu(&up, Some(&idle), Some(&lines), &at(12_000));
        assert!(!down.ticks());
        assert!(!first.same_but_subline_text(&down));
        let guest = menu(&guest_link(), Some(&s), None, &at(12_000));
        assert!(!guest.ticks());
    }

    #[test]
    fn subline_shows_last_check_and_connection_time_in_local_time() {
        let up = link(LinkState::Ready);
        let mut s = snapshot(Stage::Connected, Health::Green, Some("a"));
        // Connected at 00:00:00 UTC, checked at 00:00:30 UTC, now 01:02:03 after connecting.
        s.connected_since = Some(Timestamp(0));
        let s = checked(s, "198.51.100.7", 30_000);
        let clock = Clock {
            now: Timestamp(3_723_000),
            utc_offset_minutes: 8 * 60,
        };
        assert_eq!(
            subline(&up, Some(&s), &clock).as_deref(),
            Some("上次核对 08:00:30 · 已连接 01:02:03")
        );
        let mut unchecked = snapshot(Stage::Connected, Health::Gray, Some("a"));
        unchecked.connected_since = Some(Timestamp(0));
        assert_eq!(
            subline(&up, Some(&unchecked), &clock).as_deref(),
            Some("已连接 01:02:03")
        );
        // Not connected, or the link is down: no subline.
        assert_eq!(
            subline(
                &up,
                Some(&snapshot(Stage::Idle, Health::Gray, None)),
                &clock
            ),
            None
        );
        assert_eq!(
            subline(&link(LinkState::Unavailable), Some(&s), &clock),
            None
        );
        // Over a day, and a clock that went backwards.
        assert_eq!(
            duration_text(Timestamp(0), Timestamp(90_061_000)),
            "25:01:01"
        );
        assert_eq!(duration_text(Timestamp(5_000), Timestamp(0)), "00:00:00");
        // Negative offsets wrap around midnight.
        let west = Clock {
            now: Timestamp(0),
            utc_offset_minutes: -5 * 60,
        };
        assert_eq!(clock_time(Timestamp(30_000), &west), "19:00:30");
    }

    #[test]
    fn verify_item_only_while_connected_and_not_checking() {
        let up = link(LinkState::Ready);
        let mut s = snapshot(Stage::Connected, Health::Green, Some("a"));
        assert!(menu3(&up, Some(&s), None).verify_enabled);
        s.checking = true;
        assert!(!menu3(&up, Some(&s), None).verify_enabled);
        for stage in [
            Stage::Idle,
            Stage::Starting,
            Stage::Switching,
            Stage::Failed,
        ] {
            let s = snapshot(stage, Health::Gray, Some("a"));
            assert!(!menu3(&up, Some(&s), None).verify_enabled, "{stage:?}");
        }
        let s = snapshot(Stage::Connected, Health::Green, Some("a"));
        assert!(!menu3(&link(LinkState::Unavailable), Some(&s), None).verify_enabled);
    }

    #[test]
    fn lines_show_their_expected_exit() {
        let mut fixed = line("f", "固定", true);
        fixed.verification.mode = LineVerifyMode::Fixed {
            exits: vec!["198.51.100.7".into(), "203.0.113.0/24".into()],
        };
        assert_eq!(line_label(&fixed), "固定\t198.51.100.7、203.0.113.0/24");
        let mut follow = line("d", "跟随", true);
        follow.verification.mode = LineVerifyMode::FollowDomain {
            domain: "home.example.net".into(),
            grace_minutes: None,
        };
        assert_eq!(line_label(&follow), "跟随\thome.example.net");
        let mut learned = line("l", "记住", true);
        learned.verification.remembered_exit = Some("198.51.100.9".into());
        assert_eq!(line_label(&learned), "记住\t198.51.100.9");
        // Nothing known yet: the name alone.
        assert_eq!(line_label(&line("n", "新线路", true)), "新线路");
        // Long lists are shortened.
        let mut many = line("m", "多", true);
        many.verification.mode = LineVerifyMode::Fixed {
            exits: (1..=16).map(|i| format!("198.51.100.{i}")).collect(),
        };
        let label = line_label(&many);
        let exit = label.split('\t').nth(1).unwrap_or_default();
        assert_eq!(exit.chars().count(), EXPECTED_EXIT_MAX_CHARS);
        assert!(exit.ends_with('…'));
    }

    #[test]
    fn a_guest_sees_only_whether_it_is_connected() {
        let guest = LinkView {
            state: LinkState::Ready,
            service_version: None,
            access: Some(qz_proto::AccessInfo {
                level: qz_proto::AccessLevel::Guest,
                managed: true,
                shared_control: false,
            }),
        };
        // A guest's snapshot has the stage only.
        let mut s = snapshot(Stage::Connected, Health::Gray, None);
        s.direct_program_count = 3;
        let lines = line_list(vec![line("a", "A", true)], Some("a"));
        let m = menu3(&guest, Some(&s), Some(&lines));
        assert!(m.guest);
        assert_eq!(m.header, text::STATUS_CONNECTED);
        assert!(m.lines.is_empty() && m.subline.is_none());
        assert!(!m.toggle_enabled && !m.verify_enabled);
        assert_eq!(tooltip(&guest, Some(&s), Some(&lines)), "轻舟 · 已连接");
        let idle = snapshot(Stage::Idle, Health::Gray, None);
        assert_eq!(tooltip(&guest, Some(&idle), None), "轻舟 · 未连接");
        // Full access keeps the whole menu.
        let full = LinkView {
            access: Some(qz_proto::AccessInfo {
                level: qz_proto::AccessLevel::Full,
                managed: true,
                shared_control: false,
            }),
            ..guest
        };
        assert!(!menu3(&full, Some(&s), Some(&lines)).guest);
    }

    #[test]
    fn connect_item_follows_the_stage() {
        assert_eq!(toggle_for(None), ToggleAction::Connect);
        assert_eq!(toggle_for(Some(Stage::Idle)), ToggleAction::Connect);
        assert_eq!(toggle_for(Some(Stage::Failed)), ToggleAction::Connect);
        assert_eq!(toggle_for(Some(Stage::Starting)), ToggleAction::Cancel);
        assert_eq!(toggle_for(Some(Stage::Stopping)), ToggleAction::Stopping);
        for stage in [Stage::Connected, Stage::Switching, Stage::Restarting] {
            assert_eq!(
                toggle_for(Some(stage)),
                ToggleAction::Disconnect,
                "{stage:?}"
            );
        }
        let up = link(LinkState::Ready);
        let lines = line_list(vec![line("a", "A", true)], Some("a"));
        // Cancelling an attempt is possible; "正在断开…" is greyed out.
        let starting = menu3(
            &up,
            Some(&snapshot(Stage::Starting, Health::Gray, Some("a"))),
            Some(&lines),
        );
        assert_eq!(starting.toggle, ToggleAction::Cancel);
        assert!(starting.toggle_enabled);
        let stopping = menu3(
            &up,
            Some(&snapshot(Stage::Stopping, Health::Gray, Some("a"))),
            Some(&lines),
        );
        assert_eq!(stopping.toggle, ToggleAction::Stopping);
        assert!(!stopping.toggle_enabled);
    }

    #[test]
    fn unusable_lines_say_why() {
        let missing = line("m", "缺密码", false);
        assert_eq!(line_label(&missing), "缺密码\t不可用 · 缺少密码");
        let mut invalid = line("i", "旧参数", false);
        invalid.unusable_reason = Some(UnusableReason::InvalidParameters);
        assert_eq!(line_label(&invalid), "旧参数\t不可用 · 参数已失效");
        let mut login = line("l", "公司", false);
        login.unusable_reason = Some(UnusableReason::MissingLogin);
        assert_eq!(line_label(&login), "公司\t不可用 · 还没填账号密码");
        let mut unknown = line("u", "未知", false);
        unknown.unusable_reason = None;
        assert_eq!(line_label(&unknown), "未知\t不可用");
        // The reason replaces the expected exit.
        let mut fixed = line("f", "固定", false);
        fixed.verification.mode = LineVerifyMode::Fixed {
            exits: vec!["198.51.100.7".into()],
        };
        assert_eq!(line_label(&fixed), "固定\t不可用 · 缺少密码");
    }

    #[test]
    fn blink_runs_six_steps_then_stays_on_danger() {
        let mut blink = Blink::default();
        assert!(!blink.is_running());
        blink.start();
        let steps: Vec<Option<TrayVisual>> = (0..6).map(|_| blink.tick(true)).collect();
        assert_eq!(
            steps,
            vec![
                Some(TrayVisual::Disconnected),
                Some(TrayVisual::Error),
                Some(TrayVisual::Disconnected),
                Some(TrayVisual::Error),
                Some(TrayVisual::Disconnected),
                None,
            ]
        );
        assert!(!blink.is_running());
        // The danger ends mid-sequence: stop at once.
        blink.start();
        assert!(blink.tick(true).is_some());
        assert_eq!(blink.tick(false), None);
        assert!(!blink.is_running());
    }

    #[test]
    fn danger_is_noticed_once_per_episode() {
        let mut watch = DangerWatch::default();
        assert!(!watch.observe(false));
        assert!(watch.observe(true));
        assert!(
            !watch.observe(true),
            "repeated danger snapshots do not count"
        );
        assert!(!watch.observe(false));
        assert!(watch.observe(true), "a new episode counts again");
        let up = link(LinkState::Ready);
        assert!(is_danger(
            &up,
            Some(&snapshot(Stage::Restarting, Health::Red, None))
        ));
        assert!(!is_danger(
            &link(LinkState::Unavailable),
            Some(&snapshot(Stage::Restarting, Health::Red, None))
        ));
    }

    #[test]
    fn menu_toggle_follows_stage() {
        let up = link(LinkState::Ready);
        let lines = line_list(vec![line("a", "A", true), line("b", "B", false)], Some("a"));

        let m = menu3(
            &up,
            Some(&snapshot(Stage::Idle, Health::Gray, None)),
            Some(&lines),
        );
        assert_eq!(m.toggle, ToggleAction::Connect);
        assert!(m.toggle_enabled);
        assert!(m.lines[0].checked, "falls back to the list's selection");

        let m = menu3(
            &up,
            Some(&snapshot(Stage::Connected, Health::Green, Some("a"))),
            Some(&lines),
        );
        assert_eq!(m.toggle, ToggleAction::Disconnect);
        assert!(m.toggle_enabled);
        assert!(m.lines[0].checked && m.lines[0].enabled);
        assert!(!m.lines[1].enabled, "unusable line must be disabled");

        let m = menu3(
            &up,
            Some(&snapshot(Stage::Stopping, Health::Gray, Some("a"))),
            Some(&lines),
        );
        assert!(!m.toggle_enabled);
        assert!(m.lines.iter().all(|l| !l.enabled));
    }

    #[test]
    fn menu_without_usable_lines_cannot_connect() {
        let up = link(LinkState::Ready);
        let lines = line_list(vec![line("b", "B", false)], None);
        let m = menu3(
            &up,
            Some(&snapshot(Stage::Idle, Health::Gray, None)),
            Some(&lines),
        );
        assert!(!m.toggle_enabled);
    }

    #[test]
    fn menu_is_inert_while_service_is_down() {
        let s = snapshot(Stage::Connected, Health::Green, Some("a"));
        let lines = line_list(vec![line("a", "A", true)], Some("a"));
        let m = menu3(&link(LinkState::Unavailable), Some(&s), Some(&lines));
        assert_eq!(m.toggle, ToggleAction::Connect);
        assert!(!m.toggle_enabled);
        assert!(!m.lines[0].enabled && !m.lines[0].checked);
        assert_eq!(m.header, text::STATUS_SERVICE_DOWN);
    }

    #[test]
    fn menu_caps_line_count_and_label_length() {
        let up = link(LinkState::Ready);
        let many = (0..MENU_LINES_MAX + 5)
            .map(|i| line(&format!("l{i}"), &"名".repeat(60), true))
            .collect();
        let lines = line_list(many, None);
        let m = menu3(
            &up,
            Some(&snapshot(Stage::Connected, Health::Green, Some("l0"))),
            Some(&lines),
        );
        assert_eq!(m.lines.len(), MENU_LINES_MAX);
        assert!(
            m.lines
                .iter()
                .all(|l| l.label.chars().count() <= MENU_LABEL_MAX_CHARS)
        );
    }

    fn pinned(id: &str) -> LineSummary {
        let mut l = line(id, id, true);
        l.pinned = true;
        l
    }

    fn ids_of(lines: &[&LineSummary]) -> Vec<String> {
        lines.iter().map(|l| l.id.as_str().to_owned()).collect()
    }

    #[test]
    fn starred_lines_come_first_in_list_order() {
        let lines = vec![
            line("a", "a", true),
            pinned("b"),
            line("c", "c", true),
            pinned("d"),
        ];
        assert_eq!(ids_of(&tray_lines(&lines, None)), ["b", "d", "a", "c"]);
    }

    #[test]
    fn the_list_is_capped_with_starred_lines_kept() {
        let mut lines: Vec<LineSummary> =
            (0..20).map(|i| line(&format!("u{i}"), "x", true)).collect();
        lines.push(pinned("p1"));
        lines.push(pinned("p2"));
        let shown = ids_of(&tray_lines(&lines, None));
        assert_eq!(shown.len(), MENU_LINES_MAX);
        assert_eq!(&shown[..3], ["p1", "p2", "u0"]);
        assert!(!shown.contains(&"u19".to_owned()));
    }

    #[test]
    fn the_current_line_is_always_listed_and_checked() {
        let lines: Vec<LineSummary> = (0..20).map(|i| line(&format!("u{i}"), "x", true)).collect();
        let current = LineId::new("u17").ok();
        let shown = ids_of(&tray_lines(&lines, current.as_ref()));
        assert_eq!(shown.len(), MENU_LINES_MAX);
        assert_eq!(shown.last().map(String::as_str), Some("u17"));
        assert_eq!(shown[MENU_LINES_MAX - 2], "u10");

        let list = line_list(lines, Some("u17"));
        let m = menu3(
            &link(LinkState::Ready),
            Some(&snapshot(Stage::Connected, Health::Green, Some("u17"))),
            Some(&list),
        );
        let checked: Vec<&str> = m
            .lines
            .iter()
            .filter(|e| e.checked)
            .map(|e| e.menu_id.as_str())
            .collect();
        assert_eq!(checked, ["qz.line:u17"]);
    }

    #[test]
    fn menu_labels_escape_mnemonics_and_controls() {
        assert_eq!(menu_label("A&B"), "A&&B");
        assert_eq!(menu_label(" x\ty\n "), "xy");
    }

    #[test]
    fn line_menu_ids_round_trip_and_reject_garbage() {
        assert_eq!(
            line_id_from_menu_id("qz.line:abc-1").map(|id| id.as_str().to_owned()),
            Some("abc-1".to_owned())
        );
        assert!(line_id_from_menu_id("qz.line:").is_none());
        assert!(line_id_from_menu_id("qz.line:a b").is_none());
        assert!(line_id_from_menu_id(ids::QUIT).is_none());
    }
}

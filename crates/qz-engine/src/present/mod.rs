//! [`present`]: everything the window, tray and alert toast display, as a pure function of session state.

use serde::{Deserialize, Serialize};

use crate::line::{ExitCheck, LineId};
use crate::session::{Health, Stage, SwitchMode};
use crate::text::{self, card, checks, view};
use crate::time::Timestamp;
use crate::verify::{Finding, Verdict, VerificationResult, codes};

/// Visual tone shared by chips, glyphs, tags and the tray. Never conveyed by color alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tone {
    /// Neutral.
    Idle,
    /// Highlight.
    Accent,
    /// Good.
    Ok,
    /// In progress.
    Working,
    /// Attention.
    Warn,
    /// Danger.
    Danger,
}

/// State of one checklist row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CheckState {
    /// Not applicable.
    Off,
    /// Waiting.
    Wait,
    /// Running.
    Run,
    /// Passed.
    Pass,
    /// Needs attention.
    Warn,
    /// Failed.
    Fail,
}

/// Animation of the status ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RingMode {
    /// Still.
    Idle,
    /// Solid.
    Ok,
    /// Spinning.
    Spin,
    /// Counting down.
    Countdown,
}

/// Icon in the status ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RingIcon {
    /// Power.
    Power,
    /// Swap arrows.
    Swap,
    /// Countdown number.
    Countdown,
}

/// The main button.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HeroAction {
    /// Connect.
    Connect,
    /// Cancel connecting.
    Cancel,
    /// No button.
    None,
    /// Danger actions (reconnect now, switch, disconnect).
    Danger,
}

/// A labelled value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stat {
    /// Label.
    pub label: String,
    /// Value.
    pub value: String,
    /// Tone.
    pub tone: Tone,
}

impl Stat {
    fn new(label: &str, value: impl Into<String>, tone: Tone) -> Self {
        Stat {
            label: label.to_owned(),
            value: value.into(),
            tone,
        }
    }
}

/// A small label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    /// Text.
    pub text: String,
    /// Tone.
    pub tone: Tone,
}

impl Tag {
    /// Builds a tag.
    pub fn new(text: impl Into<String>, tone: Tone) -> Self {
        Tag {
            text: text.into(),
            tone,
        }
    }
}

/// One checklist row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRow {
    /// Stable key: `dns`, `exit`, `domain`, `expected` or `china`.
    pub key: String,
    /// Title.
    pub title: String,
    /// State.
    pub state: CheckState,
    /// Detail text.
    pub detail: String,
    /// Highlight the detail.
    pub detail_alert: bool,
}

impl CheckRow {
    fn new(
        key: &str,
        title: &str,
        state: CheckState,
        detail: impl Into<String>,
        detail_alert: bool,
    ) -> Self {
        CheckRow {
            key: key.to_owned(),
            title: title.to_owned(),
            state,
            detail: detail.into(),
            detail_alert,
        }
    }
}

/// One line card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineCard {
    /// Line id.
    pub id: LineId,
    /// Display name.
    pub name: String,
    /// Second line of the card.
    pub descriptor: String,
    /// State tag.
    pub tag: Option<Tag>,
    /// What the exit is compared with.
    pub expected_label: String,
    /// The expected value.
    pub expected_value: String,
    /// The line is complete.
    pub configured: bool,
    /// The line is the chosen one.
    pub selected: bool,
    /// The card can be clicked.
    pub enabled: bool,
}

/// Note under the line cards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Footnote {
    /// Show the shield icon.
    pub shield: bool,
    /// Title.
    pub title: String,
    /// Text.
    pub text: String,
}

impl Footnote {
    fn new(shield: bool, title: &str, text: impl Into<String>) -> Self {
        Footnote {
            shield,
            title: title.to_owned(),
            text: text.into(),
        }
    }
}

/// One line in the tray menu.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayLine {
    /// Line id.
    pub id: LineId,
    /// Name.
    pub name: String,
    /// Expected exit or "未配置".
    pub ip: String,
    /// Chosen.
    pub selected: bool,
    /// Clickable.
    pub enabled: bool,
}

/// Everything the window, tray and alert toast display.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatusView {
    /// Health.
    pub health: Health,
    /// Tone.
    pub tone: Tone,
    /// Chip text.
    pub chip: String,
    /// Title.
    pub title: String,
    /// Message.
    pub message: String,
    /// Caution line.
    pub caution: Option<String>,
    /// Ring animation.
    pub ring: RingMode,
    /// Ring icon.
    pub ring_icon: RingIcon,
    /// Seconds left before the automatic restart.
    pub countdown_seconds: i64,
    /// Remaining fraction of the restart wait (0 to 1).
    pub countdown_fraction: f64,
    /// Stats under the title.
    pub stats: Vec<Stat>,
    /// Main button.
    pub action: HeroAction,
    /// Show the disconnect button.
    pub show_disconnect: bool,
    /// Line offered as an alternative in danger.
    pub offer_switch_to: Option<LineId>,
    /// Its name.
    pub offer_switch_name: Option<String>,
    /// Exit time and attempt after a core exit.
    pub danger_meta: Option<String>,
    /// Line cards.
    pub lines: Vec<LineCard>,
    /// Note under the cards.
    pub line_footnote: Footnote,
    /// Checklist.
    pub checks: Vec<CheckRow>,
    /// Checklist summary.
    pub check_summary: Tag,
    /// Checklist footer.
    pub check_footer: String,
    /// "Verify now" can be used.
    pub can_verify: bool,
    /// Navigation tag.
    pub nav_status: Tag,
    /// Shown on the other pages while traffic may be leaking.
    pub danger_strip: Option<String>,
    /// Tray tooltip (at most 120 UTF-16 code units).
    pub tray_tooltip: String,
    /// Tray status line.
    pub tray_status_line: String,
    /// Tray second line.
    pub tray_sub_line: Option<String>,
    /// Tray connect entry.
    pub tray_connect_text: String,
    /// Tray line entries.
    pub tray_lines: Vec<TrayLine>,
}

/// A line as the presenter needs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineEntry {
    /// Line id.
    pub id: LineId,
    /// Display name.
    pub name: String,
    /// Card descriptor (protocol, source, ...). A default is used when absent.
    #[serde(default)]
    pub descriptor: Option<String>,
    /// How the exit is checked.
    #[serde(default)]
    pub check: ExitCheck,
    /// Learn mode: the recorded exit.
    #[serde(default)]
    pub learned_ip: Option<String>,
    /// Follow-domain mode: the last exit that matched the domain.
    #[serde(default)]
    pub last_confirmed_ip: Option<String>,
}

/// Session state and context for [`present`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PresenterInput {
    /// Stage.
    pub stage: Stage,
    /// Health.
    pub health: Health,
    /// Session message.
    pub message: String,
    /// Chosen line.
    pub desired_line: Option<LineId>,
    /// Active line.
    pub active_line: Option<LineId>,
    /// Line being left.
    pub previous_line: Option<LineId>,
    /// Old connections closed by the last hot switch.
    pub switch_closed: Option<u32>,
    /// Last verification.
    pub verification: Option<VerificationResult>,
    /// When the core started.
    pub started: Option<Timestamp>,
    /// A verification is running.
    pub checking: bool,
    /// When the next automatic restart is due.
    pub restart_at: Option<Timestamp>,
    /// When the core last exited.
    pub last_core_exit_at: Option<Timestamp>,
    /// Unexpected exits within the restart window.
    pub restart_attempt: u32,
    /// Preferred switch mode.
    pub mode: SwitchMode,
    /// How the running core was built; None when no core runs.
    pub loaded_mode: Option<SwitchMode>,
    /// The current switch keeps traffic in the tunnel.
    pub switching_hot: bool,
    /// Lines to show, in display order.
    pub lines: Vec<LineEntry>,
    /// Lines with complete parameters and secrets.
    pub usable_lines: Vec<LineId>,
    /// Another sing-box is running.
    pub foreign_core: bool,
    /// Number of programs that always go direct (real IP).
    pub direct_program_count: u32,
    /// Current time.
    pub now: Timestamp,
    /// Local time zone, minutes east of UTC (for clock times).
    pub local_offset_minutes: i32,
}

const CHECK_KEYS: [&str; 5] = ["dns", "exit", "domain", "expected", "china"];
const TOOLTIP_LIMIT: usize = 120;

/// Everything the window and tray show for this state.
pub fn present(i: &PresenterInput) -> StatusView {
    let name = |id: &LineId| -> String {
        i.lines
            .iter()
            .find(|l| &l.id == id)
            .map(|l| l.name.clone())
            .unwrap_or_else(|| id.as_str().to_owned())
    };
    let failed_danger = i.stage == Stage::Failed && i.message.contains("真实 IP");
    let current: Option<LineId> = if i.stage == Stage::Switching {
        i.desired_line.clone()
    } else {
        i.active_line.clone().or_else(|| i.desired_line.clone())
    };
    let exit_name = current.as_ref().map(name).unwrap_or_default();
    let spaced_current = text::spaced(&exit_name);
    let v = i.verification.as_ref();
    let connected = matches!(i.stage, Stage::Running | Stage::Switching);
    let other: Option<LineId> = i
        .lines
        .iter()
        .map(|l| &l.id)
        .find(|id| Some(*id) != current.as_ref() && i.usable_lines.contains(id))
        .cloned();
    let duration = match i.started {
        Some(started) if connected => duration_text(i.now.millis_since(started)),
        _ => view::DASH.to_owned(),
    };
    let exit_ip = v
        .and_then(|v| v.exit_ip.clone())
        .unwrap_or_else(|| view::DASH.to_owned());
    let effective_mode = i.loaded_mode.unwrap_or(i.mode);
    let clock = |t: Timestamp| t.clock_text(i.local_offset_minutes);

    let tone = if i.stage == Stage::Failed && !failed_danger {
        Tone::Warn
    } else {
        match i.health {
            Health::Green => Tone::Ok,
            Health::Red => Tone::Danger,
            Health::Yellow if i.stage == Stage::Running && v.is_some() => Tone::Warn,
            Health::Yellow => Tone::Working,
            Health::Gray => Tone::Idle,
        }
    };

    let mut message = i.message.clone();
    let mut caution: Option<String> = None;
    let mut ring = RingMode::Idle;
    let mut icon = RingIcon::Power;
    let mut action = HeroAction::None;
    let mut countdown: i64 = 0;
    let mut fraction = 0.0;
    let mut danger_meta: Option<String> = None;
    let mut stats: Vec<Stat> = Vec::new();
    let chip: String;
    let title: String;

    match i.stage {
        Stage::Idle => {
            chip = if i.foreign_core {
                view::FOREIGN_CHIP
            } else {
                view::NOT_CONNECTED
            }
            .to_owned();
            title = if i.foreign_core {
                view::FOREIGN_TITLE
            } else {
                view::NOT_CONNECTED
            }
            .to_owned();
            message = if i.foreign_core {
                view::FOREIGN_MESSAGE.to_owned()
            } else {
                match &i.desired_line {
                    Some(d) if i.usable_lines.contains(d) => {
                        view::idle_ready(&text::spaced(&name(d)))
                    }
                    _ => view::IDLE_UNCONFIGURED.to_owned(),
                }
            };
            action = HeroAction::Connect;
        }
        Stage::Starting => {
            chip = view::CONNECTING_CHIP.to_owned();
            title = view::connecting_title(&spaced_current);
            ring = RingMode::Spin;
            action = HeroAction::Cancel;
            stats = vec![
                Stat::new(view::STAT_LINE, exit_name.clone(), Tone::Idle),
                Stat::new(view::STAT_EXIT_IP, view::VERIFYING_VALUE, Tone::Warn),
            ];
        }
        Stage::Switching => {
            chip = view::SWITCHING_CHIP.to_owned();
            title = view::switching_title(&spaced_current);
            message = if i.switching_hot {
                view::SWITCHING_HOT_MESSAGE
            } else {
                view::SWITCHING_RESTART_MESSAGE
            }
            .to_owned();
            ring = RingMode::Spin;
            icon = RingIcon::Swap;
            stats = vec![
                Stat::new(view::STAT_DURATION, duration.clone(), Tone::Idle),
                Stat::new(view::STAT_EXIT_IP, view::VERIFYING_VALUE, Tone::Warn),
                Stat::new(
                    view::STAT_CLOSED,
                    i.switch_closed
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| view::DASH.to_owned()),
                    Tone::Idle,
                ),
            ];
        }
        Stage::Restarting => {
            chip = view::RESTARTING_CHIP.to_owned();
            title = view::RESTARTING_TITLE.to_owned();
            caution = Some(view::CAUTION.to_owned());
            ring = RingMode::Countdown;
            icon = RingIcon::Countdown;
            action = HeroAction::Danger;
            match i.restart_at {
                Some(due) if due > i.now => {
                    let left_ms = due.millis_since(i.now);
                    countdown = ceil_seconds(left_ms).max(0);
                    let total_ms = match i.last_core_exit_at {
                        Some(exit_at) => due.millis_since(exit_at),
                        None => 10_000,
                    };
                    fraction = if total_ms <= 0 {
                        0.0
                    } else {
                        (left_ms as f64 / total_ms as f64).clamp(0.0, 1.0)
                    };
                    message = if countdown > 0 {
                        view::restarting_in(countdown, &spaced_current)
                    } else {
                        view::restarting_now(&spaced_current)
                    };
                }
                _ => {
                    ring = RingMode::Spin;
                    icon = RingIcon::Power;
                    message = view::restarting_now(&spaced_current);
                }
            }
            if let Some(at) = i.last_core_exit_at {
                danger_meta = Some(view::danger_meta(&clock(at), i.restart_attempt.max(1)));
            }
        }
        Stage::Stopping => {
            chip = view::STOPPING.to_owned();
            title = view::STOPPING.to_owned();
            ring = RingMode::Spin;
        }
        Stage::Failed => {
            chip = if failed_danger {
                view::DANGER
            } else {
                view::UNFINISHED_CHIP
            }
            .to_owned();
            title = if failed_danger {
                view::RESTART_FAILED_TITLE
            } else {
                view::CONNECT_UNFINISHED
            }
            .to_owned();
            action = if failed_danger {
                HeroAction::Danger
            } else {
                HeroAction::Connect
            };
            if action == HeroAction::Danger {
                caution = Some(view::CAUTION.to_owned());
            }
        }
        Stage::Running => match v {
            None => {
                chip = view::VERIFYING_CHIP.to_owned();
                title = view::connected_title(&exit_name);
                ring = RingMode::Spin;
                stats = vec![
                    Stat::new(view::STAT_DURATION, duration.clone(), Tone::Idle),
                    Stat::new(view::STAT_EXIT_IP, view::VERIFYING_VALUE, Tone::Warn),
                    match i.switch_closed {
                        Some(closed) => {
                            Stat::new(view::STAT_CLOSED, view::closed_count(closed), Tone::Idle)
                        }
                        None => mode_stat(effective_mode),
                    },
                ];
            }
            Some(v) if v.overall() == Verdict::Danger => {
                let worst = v.worst();
                chip = view::DANGER.to_owned();
                title = view::danger_title(worst.map(|f| f.code.as_str())).to_owned();
                message = worst
                    .map(|f| f.message.clone())
                    .unwrap_or_else(|| i.message.clone());
                ring = RingMode::Ok;
                action = HeroAction::Danger;
                if v.has(codes::EXIT_LEAK) {
                    caution = Some(view::CAUTION.to_owned());
                }
                stats = vec![
                    Stat::new(view::STAT_DURATION, duration.clone(), Tone::Idle),
                    Stat::new(view::STAT_EXIT_IP, exit_ip.clone(), Tone::Danger),
                    mode_stat(effective_mode),
                ];
            }
            Some(v) if v.overall() == Verdict::Warning => {
                chip = view::ATTENTION_CHIP.to_owned();
                title = view::connected_title(&exit_name);
                message = v
                    .worst()
                    .map(|f| f.message.clone())
                    .unwrap_or_else(|| i.message.clone());
                ring = RingMode::Ok;
                stats = vec![
                    Stat::new(view::STAT_DURATION, duration.clone(), Tone::Idle),
                    Stat::new(view::STAT_EXIT_IP, exit_ip.clone(), Tone::Idle),
                    mode_stat(effective_mode),
                ];
            }
            Some(v) => {
                chip = if v.has(codes::COLOCATED) {
                    view::PASSED_COLOCATED_CHIP
                } else {
                    view::PASSED_CHIP
                }
                .to_owned();
                title = view::connected_title(&exit_name);
                message = view::verified_message(&spaced_current);
                ring = RingMode::Ok;
                stats = vec![
                    Stat::new(view::STAT_DURATION, duration.clone(), Tone::Idle),
                    Stat::new(view::STAT_EXIT_IP, exit_ip.clone(), Tone::Idle),
                    mode_stat(effective_mode),
                ];
            }
        },
    }

    let cards: Vec<LineCard> = i
        .lines
        .iter()
        .map(|l| line_card(i, l, connected, countdown))
        .collect();
    let check_rows = check_rows(i, current.as_ref(), &exit_name);
    let summary = summary(&check_rows);
    let footer = match (i.stage, v) {
        (Stage::Switching, _) => view::FOOTER_SWITCHING.to_owned(),
        (Stage::Restarting, None) => view::FOOTER_RESTARTING.to_owned(),
        (Stage::Restarting, Some(v)) => view::footer_restarting(&clock(v.at)),
        (Stage::Running, Some(v)) => {
            view::footer_running(&clock(v.at), v.overall() <= Verdict::Info)
        }
        (Stage::Running | Stage::Starting, _) => view::FOOTER_VERIFYING.to_owned(),
        _ => view::FOOTER_IDLE.to_owned(),
    };

    let desired_usable = i
        .desired_line
        .as_ref()
        .is_some_and(|d| i.usable_lines.contains(d));
    let footnote = match i.stage {
        Stage::Restarting => Footnote::new(
            false,
            view::NOTE_RESTART_TITLE,
            match &other {
                Some(o) => view::note_restart_other(&text::spaced(&name(o))),
                None => view::NOTE_RESTART_NO_OTHER.to_owned(),
            },
        ),
        Stage::Switching if i.switching_hot => Footnote::new(
            true,
            view::NOTE_HOT_SWITCHING_TITLE,
            view::NOTE_HOT_SWITCHING,
        ),
        Stage::Switching => Footnote::new(
            false,
            view::NOTE_RESTART_SWITCHING_TITLE,
            view::NOTE_RESTART_SWITCHING,
        ),
        _ if i.usable_lines.is_empty() => {
            Footnote::new(false, view::NOTE_NO_LINES_TITLE, view::NOTE_NO_LINES)
        }
        _ if !desired_usable => Footnote::new(
            false,
            view::NOTE_CHOSEN_INCOMPLETE_TITLE,
            view::NOTE_CHOSEN_INCOMPLETE,
        ),
        _ if i.loaded_mode.is_some_and(|m| m != i.mode) => Footnote::new(
            false,
            view::NOTE_MODE_CHANGED_TITLE,
            view::NOTE_MODE_CHANGED,
        ),
        _ if effective_mode == SwitchMode::Single => {
            Footnote::new(false, view::NOTE_SINGLE_TITLE, view::NOTE_SINGLE)
        }
        _ => Footnote::new(true, view::NOTE_HOT_TITLE, view::NOTE_HOT),
    };

    let nav = match tone {
        Tone::Ok => Tag::new(view::NAV_CONNECTED, Tone::Ok),
        Tone::Danger => Tag::new(view::DANGER, Tone::Danger),
        Tone::Warn => Tag::new(view::NAV_ATTENTION, Tone::Warn),
        Tone::Working => Tag::new(
            match i.stage {
                Stage::Switching => view::SWITCHING_CHIP,
                Stage::Stopping => view::NAV_STOPPING,
                _ => view::CONNECTING_CHIP,
            },
            Tone::Working,
        ),
        _ => Tag::new(view::NOT_CONNECTED, Tone::Idle),
    };

    let strip = if tone != Tone::Danger {
        None
    } else if i.stage == Stage::Restarting {
        Some(view::STRIP_RESTARTING.to_owned())
    } else if failed_danger {
        Some(view::STRIP_RESTART_FAILED.to_owned())
    } else {
        Some(view::strip_finding(view::danger_title(
            v.and_then(|v| v.worst()).map(|f| f.code.as_str()),
        )))
    };

    let tray_status = match v.and_then(|v| v.exit_ip.as_deref()) {
        Some(ip) if i.stage == Stage::Running && tone == Tone::Ok => {
            view::tray_connected(&exit_name, ip)
        }
        _ => match tone {
            Tone::Danger => view::tray_danger(&title),
            Tone::Idle if i.stage == Stage::Failed => view::CONNECT_UNFINISHED.to_owned(),
            Tone::Idle => view::NOT_CONNECTED.to_owned(),
            _ => title.trim_end_matches('…').to_owned(),
        },
    };
    let tray_sub = if connected {
        Some(match v {
            Some(v) => view::tray_sub_verified(&clock(v.at), &duration),
            None => view::tray_sub(&duration),
        })
    } else {
        None
    };
    let direct = if i.direct_program_count > 0 {
        view::tray_direct_programs(i.direct_program_count)
    } else {
        String::new()
    };
    let mut tooltip = view::tray_tooltip(&tray_status);
    let direct_units = utf16_len(&direct);
    if utf16_len(&tooltip) + direct_units > TOOLTIP_LIMIT {
        tooltip = truncate_utf16(&tooltip, TOOLTIP_LIMIT.saturating_sub(direct_units));
    }
    tooltip.push_str(&direct);

    let tray_lines = cards
        .iter()
        .map(|c| TrayLine {
            id: c.id.clone(),
            name: c.name.clone(),
            ip: if c.configured {
                c.expected_value.clone()
            } else {
                view::TRAY_UNCONFIGURED.to_owned()
            },
            selected: c.selected,
            enabled: c.enabled,
        })
        .collect();

    let offer = (action == HeroAction::Danger)
        .then(|| other.clone())
        .flatten();
    let offer_name = offer.as_ref().map(name);

    StatusView {
        health: i.health,
        tone,
        chip,
        title,
        message,
        caution,
        ring,
        ring_icon: icon,
        countdown_seconds: countdown,
        countdown_fraction: fraction,
        stats,
        action,
        show_disconnect: connected && action != HeroAction::Danger,
        offer_switch_to: offer,
        offer_switch_name: offer_name,
        danger_meta,
        lines: cards,
        line_footnote: footnote,
        checks: check_rows,
        check_summary: summary,
        check_footer: footer,
        can_verify: i.stage == Stage::Running && !i.checking,
        nav_status: nav,
        danger_strip: strip,
        tray_tooltip: tooltip,
        tray_status_line: tray_status,
        tray_sub_line: tray_sub,
        tray_connect_text: match i.stage {
            Stage::Idle | Stage::Failed => view::TRAY_CONNECT,
            Stage::Starting => view::TRAY_CANCEL,
            Stage::Stopping => view::TRAY_STOPPING,
            _ => view::TRAY_DISCONNECT,
        }
        .to_owned(),
        tray_lines,
    }
}

fn mode_stat(mode: SwitchMode) -> Stat {
    Stat::new(
        view::STAT_MODE,
        if mode == SwitchMode::Hot {
            view::MODE_HOT
        } else {
            view::MODE_SINGLE
        },
        Tone::Idle,
    )
}

fn check_label(check: &ExitCheck) -> &'static str {
    match check {
        ExitCheck::FixedIp { .. } => card::FIXED_LABEL,
        ExitCheck::FollowDomain { .. } => card::DOMAIN_LABEL,
        ExitCheck::Learn => card::LEARN_LABEL,
    }
}

fn line_card(i: &PresenterInput, l: &LineEntry, connected: bool, countdown: i64) -> LineCard {
    let configured = i.usable_lines.contains(&l.id);
    let selected = i.desired_line.as_ref() == Some(&l.id);
    let descriptor = if configured {
        l.descriptor
            .clone()
            .unwrap_or_else(|| card::default_descriptor(check_label(&l.check)))
    } else {
        card::INCOMPLETE.to_owned()
    };
    let expected_label = if configured {
        check_label(&l.check)
    } else {
        card::UNCONFIGURED_LABEL
    }
    .to_owned();
    let expected_value = if !configured {
        card::UNCONFIGURED_VALUE.to_owned()
    } else {
        match &l.check {
            ExitCheck::FixedIp { ips } => text::join_ips(ips),
            ExitCheck::FollowDomain { .. } => l
                .last_confirmed_ip
                .clone()
                .unwrap_or_else(|| card::DOMAIN_PENDING.to_owned()),
            ExitCheck::Learn => l
                .learned_ip
                .clone()
                .unwrap_or_else(|| card::LEARN_PENDING.to_owned()),
        }
    };
    let tag = if !configured {
        None
    } else if i.stage == Stage::Switching {
        if i.previous_line.as_ref() == Some(&l.id) && !selected {
            Some(Tag::new(card::TAG_OLD, Tone::Idle))
        } else if selected {
            Some(Tag::new(card::TAG_SWITCHING, Tone::Working))
        } else {
            None
        }
    } else if i.stage == Stage::Restarting && selected {
        let counting = countdown > 0 && i.restart_at.is_some_and(|due| due > i.now);
        Some(Tag::new(
            if counting {
                card::tag_reconnect_in(countdown)
            } else {
                card::TAG_RECONNECTING.to_owned()
            },
            Tone::Danger,
        ))
    } else if connected && i.active_line.as_ref() == Some(&l.id) {
        Some(Tag::new(card::TAG_CURRENT, Tone::Accent))
    } else if !connected && selected {
        Some(Tag::new(card::TAG_WILL_USE, Tone::Accent))
    } else {
        None
    };
    LineCard {
        id: l.id.clone(),
        name: l.name.clone(),
        descriptor,
        tag,
        expected_label,
        expected_value,
        configured,
        selected,
        enabled: configured && !matches!(i.stage, Stage::Stopping | Stage::Switching),
    }
}

fn check_rows(i: &PresenterInput, current: Option<&LineId>, exit_name: &str) -> Vec<CheckRow> {
    let entry = current.and_then(|c| i.lines.iter().find(|l| &l.id == c));
    let check = entry.map(|e| e.check.clone()).unwrap_or_default();
    let expect_title = match &check {
        ExitCheck::FixedIp { .. } => checks::expected_fixed(exit_name),
        ExitCheck::FollowDomain { .. } => checks::EXPECTED_DOMAIN.to_owned(),
        ExitCheck::Learn => checks::EXPECTED_LEARN.to_owned(),
    };
    let titles: [String; 5] = [
        checks::DNS.to_owned(),
        checks::EXIT.to_owned(),
        checks::DOMAIN.to_owned(),
        expect_title,
        checks::CHINA.to_owned(),
    ];
    let rows_with = |f: &dyn Fn(usize, &str) -> (CheckState, String, bool)| -> Vec<CheckRow> {
        CHECK_KEYS
            .iter()
            .zip(titles.iter())
            .enumerate()
            .map(|(n, (key, title))| {
                let (state, detail, alert) = f(n, key);
                CheckRow::new(key, title, state, detail, alert)
            })
            .collect()
    };

    let v = i.verification.as_ref();
    if matches!(i.stage, Stage::Idle | Stage::Stopping) || (i.stage == Stage::Failed && v.is_none())
    {
        return rows_with(&|_, _| (CheckState::Off, view::DASH.to_owned(), false));
    }
    if i.stage == Stage::Restarting || (i.stage == Stage::Failed && i.health == Health::Red) {
        return rows_with(&|_, key| match key {
            "china" => (
                CheckState::Pass,
                checks::DIRECT_UNAFFECTED.to_owned(),
                false,
            ),
            "exit" => (CheckState::Fail, checks::REAL_IP_OUT.to_owned(), true),
            _ => (CheckState::Fail, checks::CORE_NOT_RUNNING.to_owned(), true),
        });
    }
    let v = match v {
        Some(v) if !matches!(i.stage, Stage::Starting | Stage::Switching) => v,
        _ => {
            return rows_with(&|n, _| {
                if n == 0 {
                    (CheckState::Run, checks::VERIFYING.to_owned(), false)
                } else {
                    (CheckState::Wait, checks::WAITING.to_owned(), false)
                }
            });
        }
    };
    let [t_dns, t_exit, t_domain, t_expected, t_china] = &titles;
    let find = |codes: &[&str]| -> Option<&Finding> { v.find(codes) };

    let dns = match v.dns_through_tunnel {
        Some(true) => CheckRow::new("dns", t_dns, CheckState::Pass, checks::DNS_OK, false),
        Some(false) => CheckRow::new("dns", t_dns, CheckState::Warn, checks::DNS_TAKEN, true),
        // The probe got no answer this round: not evidence of a bypass.
        None => CheckRow::new("dns", t_dns, CheckState::Warn, checks::UNABLE, true),
    };

    let mismatch = find(&[codes::EXIT_MISMATCH, codes::EXIT_VIA_RELAY]).is_some();
    let exit_row = if find(&[codes::EXIT_LEAK]).is_some() {
        CheckRow::new(
            "exit",
            t_exit,
            CheckState::Fail,
            checks::real_ip(&mask(v.exit_ip.as_deref())),
            true,
        )
    } else if let Some(ip) = &v.exit_ip {
        CheckRow::new(
            "exit",
            t_exit,
            if mismatch {
                CheckState::Fail
            } else {
                CheckState::Pass
            },
            ip.clone(),
            mismatch,
        )
    } else {
        let state = if find(&[codes::EXIT_UNREACHABLE]).is_some() {
            CheckState::Fail
        } else {
            CheckState::Warn
        };
        let reason = find(&[codes::EXIT_PROBE_FAILED])
            .map(|f| f.message.replace(text::EXIT_PROBE_FAILED_PREFIX, ""))
            .unwrap_or_else(|| checks::UNABLE.to_owned());
        CheckRow::new("exit", t_exit, state, shorten(&reason), true)
    };

    let domain = if find(&[codes::DOMAIN_EXIT_MISMATCH]).is_some() {
        CheckRow::new(
            "domain",
            t_domain,
            CheckState::Fail,
            checks::domain_differs(v.domain_exit_ip.as_deref().unwrap_or_default()),
            true,
        )
    } else if find(&[codes::DOMAIN_PROBE_FAILED]).is_some() {
        CheckRow::new("domain", t_domain, CheckState::Warn, checks::UNABLE, true)
    } else if v.exit_ip.is_none() {
        CheckRow::new("domain", t_domain, CheckState::Wait, view::DASH, false)
    } else {
        CheckRow::new("domain", t_domain, CheckState::Pass, checks::SAME, false)
    };

    let expected_value = match &check {
        ExitCheck::FollowDomain { domain, .. } => {
            if !v.expected_ips.is_empty() {
                text::join_ips(&v.expected_ips)
            } else if domain.trim().is_empty() {
                card::DOMAIN_LABEL.to_owned()
            } else {
                domain.clone()
            }
        }
        ExitCheck::FixedIp { ips } => text::join_ips(ips),
        ExitCheck::Learn => {
            if v.expected_ips.is_empty() {
                checks::LEARN_EXPECTED_NONE.to_owned()
            } else {
                text::join_ips(&v.expected_ips)
            }
        }
    };
    let expected = if find(&[
        codes::EXIT_LEAK,
        codes::EXIT_MISMATCH,
        codes::EXIT_VIA_RELAY,
    ])
    .is_some()
    {
        CheckRow::new(
            "expected",
            t_expected,
            CheckState::Fail,
            checks::should_be(&expected_value),
            true,
        )
    } else if find(&[codes::DDNS_CHANGING]).is_some() {
        CheckRow::new(
            "expected",
            t_expected,
            CheckState::Warn,
            checks::DOMAIN_CHANGING,
            true,
        )
    } else if find(&[codes::DDNS_UNVERIFIED]).is_some() {
        CheckRow::new(
            "expected",
            t_expected,
            CheckState::Warn,
            checks::DOMAIN_UNVERIFIED,
            true,
        )
    } else if find(&[codes::EXIT_UNVERIFIED]).is_some() {
        CheckRow::new(
            "expected",
            t_expected,
            CheckState::Warn,
            checks::EXIT_UNVERIFIED,
            true,
        )
    } else if find(&[codes::EXIT_IP_CHANGED]).is_some() {
        let ip = v.exit_ip.as_deref().unwrap_or_default();
        CheckRow::new(
            "expected",
            t_expected,
            CheckState::Pass,
            checks::changed_to(ip),
            true,
        )
    } else if find(&[codes::EXIT_OK, codes::EXIT_LEARNED, codes::COLOCATED]).is_some() {
        let detail = match &check {
            ExitCheck::FollowDomain { domain, .. } if !domain.trim().is_empty() => domain.clone(),
            ExitCheck::FollowDomain { .. } => expected_value.clone(),
            ExitCheck::FixedIp { .. } => checks::SAME.to_owned(),
            ExitCheck::Learn if v.has(codes::EXIT_LEARNED) => checks::LEARNED.to_owned(),
            ExitCheck::Learn => checks::SAME.to_owned(),
        };
        CheckRow::new("expected", t_expected, CheckState::Pass, detail, false)
    } else {
        CheckRow::new("expected", t_expected, CheckState::Wait, view::DASH, false)
    };

    let china = if find(&[codes::SPLIT_BROKEN]).is_some() {
        CheckRow::new(
            "china",
            t_china,
            CheckState::Warn,
            checks::SPLIT_BROKEN,
            true,
        )
    } else if find(&[codes::CHINA_UNREACHABLE]).is_some() {
        CheckRow::new("china", t_china, CheckState::Warn, checks::CHINA_DOWN, true)
    } else {
        let detail = match &v.real_ip {
            Some(ip) => checks::local_ip(&text::mask_ip(ip)),
            None => checks::REACHABLE.to_owned(),
        };
        CheckRow::new("china", t_china, CheckState::Pass, detail, false)
    };

    vec![dns, exit_row, domain, expected, china]
}

fn summary(rows: &[CheckRow]) -> Tag {
    let count = |s: CheckState| rows.iter().filter(|r| r.state == s).count();
    let (pass, fail, warn) = (
        count(CheckState::Pass),
        count(CheckState::Fail),
        count(CheckState::Warn),
    );
    if rows.iter().all(|r| r.state == CheckState::Off) {
        return Tag::new(checks::NOT_STARTED, Tone::Idle);
    }
    if rows
        .iter()
        .any(|r| matches!(r.state, CheckState::Run | CheckState::Wait))
        && fail == 0
    {
        return Tag::new(checks::summary_running(pass, rows.len()), Tone::Working);
    }
    if fail > 0 {
        return Tag::new(checks::summary_failed(fail), Tone::Danger);
    }
    if warn > 0 {
        return Tag::new(checks::summary_warned(warn), Tone::Warn);
    }
    Tag::new(checks::summary_passed(pass, rows.len()), Tone::Ok)
}

/// `HH:MM:SS` of an elapsed span (hours may exceed 99); negative spans show zero.
pub fn duration_text(span_ms: i64) -> String {
    if span_ms < 0 {
        return "00:00:00".to_owned();
    }
    let seconds = span_ms / 1000;
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60
    )
}

fn ceil_seconds(ms: i64) -> i64 {
    ms.saturating_add(999).div_euclid(1000)
}

fn mask(ip: Option<&str>) -> String {
    ip.map(text::mask_ip)
        .unwrap_or_else(|| view::DASH.to_owned())
}

/// At most 22 characters, then an ellipsis.
fn shorten(text: &str) -> String {
    if text.chars().count() > 22 {
        let cut: String = text.chars().take(22).collect();
        format!("{cut}…")
    } else {
        text.to_owned()
    }
}

fn utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

/// The longest prefix of whole characters that fits in `units` UTF-16 code units.
fn truncate_utf16(s: &str, units: usize) -> String {
    let mut used = 0;
    let mut out = String::new();
    for c in s.chars() {
        used += c.len_utf16();
        if used > units {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration_text(-5), "00:00:00");
        assert_eq!(duration_text(4_365_000), "01:12:45");
        assert_eq!(duration_text(360_000_000), "100:00:00");
    }

    #[test]
    fn ceiling_of_seconds() {
        assert_eq!(ceil_seconds(7_200), 8);
        assert_eq!(ceil_seconds(7_000), 7);
        assert_eq!(ceil_seconds(1), 1);
        assert_eq!(ceil_seconds(0), 0);
    }

    #[test]
    fn utf16_truncation_keeps_whole_characters() {
        assert_eq!(truncate_utf16("ab😀c", 3), "ab");
        assert_eq!(truncate_utf16("ab😀c", 4), "ab😀");
        assert_eq!(utf16_len("ab😀"), 4);
    }
}

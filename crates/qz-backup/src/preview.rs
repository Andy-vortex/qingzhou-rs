//! What a backup holds, on its own (what restoring it into the current data changes is
//! `store::preview`).

use crate::content::BackupContent;
use crate::line::draft_from_line;

/// Counts about the lines of a backup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinesSummary {
    /// All lines.
    pub total: usize,
    /// Lines that belong to a subscription.
    pub from_subscriptions: usize,
    /// Starred lines.
    pub pinned: usize,
    /// Lines that skip certificate verification (the user allowed it when importing them).
    pub skip_certificate_check: usize,
    /// Lines per protocol, by the protocol's display name (`Shadowsocks`, `VLESS`, ...), in the
    /// order they first appear.
    pub by_protocol: Vec<(&'static str, usize)>,
}

/// What restoring would change. `None` for a part the backup does not hold (restoring leaves
/// it as it is).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentSummary {
    /// Lines.
    pub lines: Option<LinesSummary>,
    /// Number of subscriptions.
    pub subscriptions: Option<usize>,
    /// Whether a line is selected (`Some(false)`: the backup says nothing is selected).
    pub selected: Option<bool>,
    /// Number of programs that go direct.
    pub direct_programs: Option<usize>,
    /// Number of programs pinned to a line.
    pub program_lines: Option<usize>,
    /// Number of settings held.
    pub settings: Option<usize>,
    /// Number of top-level entries of the interface's own part.
    pub ui: Option<usize>,
}

impl ContentSummary {
    /// Summarises a content object (normally one that passed
    /// [`crate::validate::validate_content`]; lines that cannot be read only count in `total`).
    pub fn of(content: &BackupContent) -> Self {
        let lines = content.lines.as_ref().map(|lines| {
            let mut s = LinesSummary {
                total: lines.len(),
                ..LinesSummary::default()
            };
            for (i, line) in lines.iter().enumerate() {
                s.from_subscriptions += usize::from(line.subscription.is_some());
                s.pinned += usize::from(line.pinned == Some(true));
                if let Ok(draft) = draft_from_line(line, i) {
                    s.skip_certificate_check += usize::from(draft.spec.skips_certificate_check());
                    let name = draft.spec.protocol().display_name();
                    match s.by_protocol.iter_mut().find(|(p, _)| *p == name) {
                        Some((_, count)) => *count += 1,
                        None => s.by_protocol.push((name, 1)),
                    }
                }
            }
            s
        });
        ContentSummary {
            lines,
            subscriptions: content.subscriptions.as_ref().map(Vec::len),
            selected: content.selected.map(|s| s.is_some()),
            direct_programs: content.routing.as_ref().map(|r| r.direct_programs.len()),
            program_lines: content.routing.as_ref().map(|r| r.program_lines.len()),
            settings: content.settings.as_ref().map(|s| s.count()),
            ui: content.ui.as_ref().map(serde_json::Map::len),
        }
    }

    /// The summary as short sentences in plain Chinese, one per part the backup holds.
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(l) = &self.lines {
            let mut text = format!("{} 条线路", l.total);
            if l.from_subscriptions > 0 {
                text.push_str(&format!("（其中 {} 条来自订阅）", l.from_subscriptions));
            }
            if l.skip_certificate_check > 0 {
                text.push_str(&format!(
                    "，{} 条不校验服务器证书",
                    l.skip_certificate_check
                ));
            }
            out.push(text);
        }
        if let Some(n) = self.subscriptions {
            out.push(format!("{n} 个订阅"));
        }
        if let Some(sel) = self.selected {
            out.push(if sel {
                "当前所选的线路".to_owned()
            } else {
                "不选任何线路".to_owned()
            });
        }
        if let (Some(d), Some(p)) = (self.direct_programs, self.program_lines) {
            out.push(format!("分流设置：{d} 个直连程序，{p} 个指定线路的程序"));
        }
        if let Some(n) = self.settings {
            out.push(format!("{n} 项设置"));
        }
        if self.ui.is_some() {
            out.push("界面的偏好".to_owned());
        }
        out
    }
}

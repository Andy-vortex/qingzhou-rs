//! Subscription updates: download (qz-net), parse (qz-node), replace the subscription's lines
//! (qz-store). Progress is reported through `lines_changed` (`updating`, `last_error`).
//!
//! Updates run on their own tasks, also while connected. A subscription is updated at most once
//! at a time. Scheduled updates use the interval the subscription asked for in its last download
//! (`profile-update-interval`) or the default interval.
//!
//! Entries that turn certificate checks off are only kept when the same line of this
//! subscription was confirmed by the user before; new ones are left out (an automatic update
//! cannot ask), which the update's event mentions.

use std::sync::Arc;

use qz_diag::EventLevel;
use qz_node::{ImportOptions, InsecurePolicy, Origin, SubscriptionId};
use qz_store::{NewLine, SubscriptionErrorCode};

use crate::activity::kinds;
use crate::hub::Hub;
use crate::text;
use crate::util::{lock, one_line};

impl Hub {
    /// Starts updating one subscription unless it is being updated already.
    pub(crate) fn spawn_refresh(self: &Arc<Self>, id: SubscriptionId) {
        if !lock(&self.updating).insert(id.as_str().to_owned()) {
            return;
        }
        self.lines_changed();
        let hub = self.clone();
        self.rt.spawn(async move {
            hub.refresh(&id).await;
            lock(&hub.updating).remove(id.as_str());
            hub.lines_changed();
        });
    }

    async fn refresh(self: &Arc<Self>, id: &SubscriptionId) {
        let Some(view) = self.store.subscriptions().into_iter().find(|s| &s.id == id) else {
            return;
        };
        let name = view.name.clone();
        // The reason is kept as a full sentence (the line list carries it); the activity entry
        // quotes it without the full stop, as activity entries have none.
        let fail = |code: SubscriptionErrorCode, detail: &str| {
            let reason = detail.trim_end_matches('。');
            let sentence = format!("{reason}。");
            let _ = self
                .store
                .record_subscription_error(id, code, Some(&sentence));
            self.event(
                kinds::SUBSCRIPTION,
                &text::subscription_failed(&name, reason),
                EventLevel::Warn,
            );
        };
        let url = match self.store.subscription_url(id) {
            Ok(url) => url,
            Err(_) => {
                fail(SubscriptionErrorCode::Network, text::SUBSCRIPTION_NO_URL);
                return;
            }
        };
        self.sanitizer.set_group(
            &format!("sub-{}", id.as_str()),
            [
                (qz_diag::SensitiveKind::Url, url.expose().to_owned()),
                (qz_diag::SensitiveKind::Url, url.host()),
            ],
        );
        let downloaded = match self.deps.subscriptions.fetch(url.expose()).await {
            Ok(d) => d,
            Err(f) => {
                let detail = one_line(&self.sanitizer.clean(&f.detail), 200, "下载失败");
                fail(f.code, &detail);
                return;
            }
        };
        if let Some(hours) = downloaded.update_interval_hours {
            lock(&self.sub_intervals).insert(id.as_str().to_owned(), hours);
        }
        let report = qz_node::import(
            &downloaded.body,
            &ImportOptions {
                origin: Origin::Subscription { id: id.clone() },
                insecure: InsecurePolicy::Allow,
                address_policy: Default::default(),
            },
        );
        let confirmed: Vec<qz_node::DedupKey> = self
            .store
            .lines()
            .into_iter()
            .filter(|v| v.subscription() == Some(id) && v.insecure_confirmed)
            .map(|v| v.profile.spec.dedup_key())
            .collect();
        let mut lines = Vec::new();
        let mut skipped = 0usize;
        for node in report.into_nodes() {
            let draft = node.draft;
            let insecure = draft.spec.skips_certificate_check();
            if insecure && !confirmed.contains(&draft.spec.dedup_key()) {
                skipped += 1;
                continue;
            }
            lines.push(NewLine {
                draft,
                insecure_confirmed: insecure,
            });
        }
        if lines.is_empty() {
            fail(
                SubscriptionErrorCode::Unrecognized,
                text::NOTHING_IN_SUBSCRIPTION,
            );
            return;
        }
        let (active, _, _) = self.lines_in_use();
        match self.store.replace_subscription_lines(id, lines) {
            Ok(outcome) => {
                for removed in &outcome.removal.removed_lines {
                    lock(&self.line_checks).remove(removed.as_str());
                    self.sanitizer
                        .remove_group(&format!("line-{}", removed.as_str()));
                }
                let mut message = text::subscription_updated(
                    &name,
                    outcome.added.len(),
                    outcome.updated.len(),
                    outcome.removal.removed_lines.len(),
                );
                if skipped > 0 {
                    message.push_str(&format!("；{skipped} 条不校验证书的新线路未导入"));
                }
                let level = if active.is_some_and(|a| {
                    outcome
                        .removal
                        .removed_lines
                        .iter()
                        .any(|r| r.as_str() == a)
                }) {
                    message.push_str("；正在使用的线路已不在订阅里，下次连接需要另选线路");
                    EventLevel::Warn
                } else {
                    EventLevel::Ok
                };
                self.event(kinds::SUBSCRIPTION, &message, level);
                self.prepare_servers(None).await;
            }
            Err(e) => fail(
                SubscriptionErrorCode::Unrecognized,
                &one_line(&e.to_string(), 200, "保存失败"),
            ),
        }
    }

    /// Starts the updates that are due.
    pub(crate) fn refresh_due(self: &Arc<Self>) {
        // Automatic updates only while connected (they may need the tunnel); what fell due
        // meanwhile is updated once connected.
        if !self.exit_confirmed() {
            return;
        }
        let now = self.now_ms();
        let default_ms =
            i64::try_from(self.cfg.subscription_interval.as_millis()).unwrap_or(i64::MAX);
        for sub in self.store.subscriptions() {
            if !sub.has_url {
                continue;
            }
            let declared = lock(&self.sub_intervals).get(sub.id.as_str()).copied();
            let interval = scheduled_interval(declared, default_ms);
            let last = [
                sub.updated_at.map(|t| t.unix_millis()),
                sub.last_error.as_ref().map(|e| e.at.unix_millis()),
            ]
            .into_iter()
            .flatten()
            .max();
            let due = last.is_none_or(|t| now.saturating_sub(t) >= interval);
            if due {
                self.spawn_refresh(sub.id);
            }
        }
    }
}

/// Shortest and longest interval a subscription may ask for.
pub(crate) const MIN_DECLARED_HOURS: u32 = 1;
/// Seven days.
pub(crate) const MAX_DECLARED_HOURS: u32 = 7 * 24;

/// The interval between automatic updates, in milliseconds: the subscription's own
/// (`profile-update-interval`, limited to 1 hour to 7 days) or the default.
pub(crate) fn scheduled_interval(declared_hours: Option<u32>, default_ms: i64) -> i64 {
    match declared_hours {
        Some(h) => i64::from(h.clamp(MIN_DECLARED_HOURS, MAX_DECLARED_HOURS)) * 3_600_000,
        None => default_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_intervals_are_kept_within_bounds() {
        assert_eq!(scheduled_interval(None, 42), 42);
        assert_eq!(scheduled_interval(Some(0), 42), 3_600_000);
        assert_eq!(scheduled_interval(Some(6), 42), 6 * 3_600_000);
        assert_eq!(scheduled_interval(Some(8760), 42), 168 * 3_600_000);
    }
}

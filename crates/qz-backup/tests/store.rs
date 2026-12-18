//! Store → backup → store: a library built in one store, backed up into an encrypted file and
//! restored into an empty store, comes back field by field (apart from what the store assigns
//! itself: ids, creation and update times, revisions). Each store lives in its own temporary
//! directory; DPAPI is used for real.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::TempDir;
use qz_backup::store::{
    LineAction, RestorePlan, SelectionChange, SelectionPreview, StoreLine, StoreSnapshot,
    StoreSubscription, SubscriptionAction, apply_settings, content_from_store, preview,
    restore_plan, routing_to_store,
};
use qz_backup::{WriteOptions, read_backup, write_backup};
use qz_node::{ImportOptions, InsecurePolicy, NodeDraft, NodeId, Origin, import_text};
use qz_store::{
    ExitCheckMode, ExitCheckSetting, NewLine, Preferences, ProgramLine, Routing, Store,
    StoreOptions, SubscriptionUrl, SwitchMode, Theme,
};
use serde_json::json;

const PASSPHRASE: &str = "fake-passphrase-for-store";

fn drafts(text: &str) -> Vec<NodeDraft> {
    let options = ImportOptions {
        insecure: InsecurePolicy::Allow,
        ..ImportOptions::manual()
    };
    import_text(text, &options)
        .into_nodes()
        .into_iter()
        .map(|n| n.draft)
        .collect()
}

fn sample_drafts() -> Vec<NodeDraft> {
    qz_node::samples::samples()
        .into_iter()
        .filter(|s| !s.name.ends_with("-resolved"))
        .map(|s| {
            let n = s.node;
            NodeDraft {
                name: n.name,
                source: n.source,
                spec: n.spec,
            }
        })
        .collect()
}

fn new_line(draft: NodeDraft) -> NewLine {
    let insecure = draft.spec.skips_certificate_check();
    NewLine {
        draft,
        insecure_confirmed: insecure,
    }
}

fn snapshot(store: &Store) -> StoreSnapshot {
    StoreSnapshot {
        lines: store
            .lines()
            .into_iter()
            .map(|view| {
                let node = store.node(&view.id).ok();
                StoreLine { view, node }
            })
            .collect(),
        subscriptions: store
            .subscriptions()
            .into_iter()
            .map(|view| {
                let url = store.subscription_url(&view.id).ok();
                StoreSubscription { view, url }
            })
            .collect(),
        selected: store.selected_line(),
        routing: store.routing().routing,
        preferences: store.preferences().preferences,
    }
}

/// Builds a library in `store`.
fn fill(store: &Store) {
    // Manual lines: every protocol, one of them imported from a file.
    let mut manual: Vec<NewLine> = sample_drafts().into_iter().map(new_line).collect();
    manual[1].draft.source.origin = Origin::File;
    let ids = store.add_lines(manual).unwrap();
    // A subscription with two lines.
    let sub = store
        .add_subscription(
            "示例订阅",
            SubscriptionUrl::new("https://sub.example.com/link?token=fake-token-0001".to_owned())
                .unwrap(),
        )
        .unwrap();
    let sub_lines: Vec<NewLine> = drafts(
        "trojan://fake-password-0123456789@203.0.113.50:443?sni=sub.example.org#订阅一\n\
         ss://aes-128-gcm:fake-password-0123456789@203.0.113.51:8388#订阅二",
    )
    .into_iter()
    .map(new_line)
    .collect();
    assert_eq!(sub_lines.len(), 2);
    let outcome = store.replace_subscription_lines(&sub, sub_lines).unwrap();
    let sub_ids = outcome.added;
    // An empty second subscription.
    store
        .add_subscription(
            "空订阅",
            SubscriptionUrl::new("https://sub.example.net/empty".to_owned()).unwrap(),
        )
        .unwrap();
    // Per-line settings.
    store.set_pinned(&ids[0], true).unwrap();
    store.set_pinned(&sub_ids[1], true).unwrap();
    store.rename_line(&ids[2], "改过的名字").unwrap();
    store.rename_line(&sub_ids[0], "订阅里改名").unwrap();
    store
        .set_exit_check(
            &ids[0],
            &ExitCheckSetting {
                mode: ExitCheckMode::FollowDomain {
                    domain: "home.example.net".to_owned(),
                    grace_minutes: 15,
                },
                via_relay: true,
            },
        )
        .unwrap();
    store
        .set_exit_check(
            &sub_ids[1],
            &ExitCheckSetting {
                mode: ExitCheckMode::Fixed {
                    exits: vec!["198.51.100.7".to_owned(), "203.0.113.0/24".to_owned()],
                },
                via_relay: false,
            },
        )
        .unwrap();
    // A display order that mixes subscription and manual lines.
    let mut order: Vec<NodeId> = store.lines().into_iter().map(|l| l.id).collect();
    order.rotate_right(1);
    order.swap(3, 5);
    store.reorder_lines(&order).unwrap();
    store.select_line(Some(&ids[3])).unwrap();
    store
        .set_routing(
            None,
            Routing {
                direct_programs: vec!["example-direct.exe".to_owned(), "下载工具.exe".to_owned()],
                program_lines: vec![
                    ProgramLine {
                        program: "example-app.exe".to_owned(),
                        line_id: ids[4].clone(),
                    },
                    ProgramLine {
                        program: "game.exe".to_owned(),
                        line_id: sub_ids[0].clone(),
                    },
                ],
            },
        )
        .unwrap();
    let mut prefs = Preferences::default();
    prefs.theme = Theme::Dark;
    prefs.close_to_tray = false;
    prefs.launch_at_login = true;
    prefs.connect_on_launch = true;
    prefs.switch_mode = SwitchMode::Restart;
    prefs.hide_after_connect = true;
    store.set_preferences(None, prefs).unwrap();
}

/// Applies a restore plan the way the service would (the order in the README): subscriptions,
/// updates, additions (one batch for lines of their own, one per new subscription), the final
/// order, per-line settings, selection, routing, settings. Returns the ids of the backup's lines.
fn apply(store: &Store, plan: &RestorePlan) -> Vec<Option<NodeId>> {
    let existing: Vec<NodeId> = store.lines().into_iter().map(|l| l.id).collect();
    let subs: Vec<qz_node::SubscriptionId> = plan
        .subscriptions
        .iter()
        .flatten()
        .map(|s| match &s.action {
            SubscriptionAction::Add => store.add_subscription(&s.name, s.url.clone()).unwrap(),
            SubscriptionAction::Existing(id) => id.clone(),
        })
        .collect();
    let lines = plan.lines.clone().unwrap_or_default();
    let mut ids: Vec<Option<NodeId>> = vec![None; lines.len()];
    for (i, line) in lines.iter().enumerate() {
        if let LineAction::Update(id) = &line.action {
            store.replace_line(id, line.new_line.clone()).unwrap();
            ids[i] = Some(id.clone());
        }
    }
    let added = |sub: Option<usize>| -> Vec<usize> {
        (0..lines.len())
            .filter(|i| lines[*i].action == LineAction::Add && lines[*i].subscription == sub)
            .collect()
    };
    let manual = added(None);
    let new_ids = store
        .add_lines(manual.iter().map(|i| lines[*i].new_line.clone()).collect())
        .unwrap();
    for (i, id) in manual.iter().zip(new_ids) {
        ids[*i] = Some(id);
    }
    for (s, sub_id) in subs.iter().enumerate() {
        let members = added(Some(s));
        if members.is_empty() {
            continue;
        }
        let outcome = store
            .replace_subscription_lines(
                sub_id,
                members.iter().map(|i| lines[*i].new_line.clone()).collect(),
            )
            .unwrap();
        for (i, id) in members.iter().zip(outcome.added) {
            ids[*i] = Some(id);
        }
    }
    store
        .reorder_lines(&plan.final_order(&existing, &ids))
        .unwrap();
    for (line, id) in lines.iter().zip(&ids) {
        let Some(id) = id else { continue };
        if let Some(pinned) = line.pinned {
            store.set_pinned(id, pinned).unwrap();
        }
        if let Some(name) = &line.rename {
            store.rename_line(id, name).unwrap();
        }
        if let Some(check) = &line.exit_check {
            store.set_exit_check(id, check).unwrap();
        }
    }
    match plan.selection {
        SelectionChange::Unchanged => {}
        SelectionChange::Clear => store.select_line(None).unwrap(),
        SelectionChange::Select(i) => store.select_line(ids[i].as_ref()).unwrap(),
    }
    if let Some(routing) = &plan.routing {
        store
            .set_routing(None, routing_to_store(routing, &ids))
            .unwrap();
    }
    if let Some(settings) = &plan.settings {
        let current = store.preferences().preferences;
        store
            .set_preferences(None, apply_settings(settings, &current))
            .unwrap();
    }
    ids
}

#[test]
fn a_library_survives_backup_and_restore() {
    let dir_a = TempDir::new("qz-backup-store-a");
    let dir_b = TempDir::new("qz-backup-store-b");
    let (a, _) = Store::open(dir_a.path(), StoreOptions::default()).unwrap();
    fill(&a);

    let (content, report) = content_from_store(
        &snapshot(&a),
        Some(json!({ "k": 1 }).as_object().unwrap().clone()),
    );
    assert_eq!(report, Default::default());
    let text = write_backup(
        &content,
        &WriteOptions {
            created_at_ms: 1_797_408_000_000,
            app_version: Some("0.1.0"),
            passphrase: Some(PASSPHRASE),
        },
    )
    .unwrap();
    let back = read_backup(&text).unwrap().open(Some(PASSPHRASE)).unwrap();
    assert_eq!(back, content);
    let (b, _) = Store::open(dir_b.path(), StoreOptions::default()).unwrap();
    let plan = restore_plan(&back, &snapshot(&b)).unwrap();
    assert_eq!(plan.ui, content.ui);
    assert!(plan.skipped.is_empty());
    let file = read_backup(&text).unwrap();
    let p = preview(&file, &plan);
    assert_eq!(p.lines_added, Some(a.lines().len()));
    assert_eq!(p.lines_updated, Some(0));
    assert_eq!(p.program_lines_removed, Some(0));
    apply(&b, &plan);

    // Lines, in order, field by field.
    let la = a.lines();
    let lb = b.lines();
    assert_eq!(la.len(), lb.len());
    let subs_a = a.subscriptions();
    let subs_b = b.subscriptions();
    let sub_map = |id: &qz_node::SubscriptionId| {
        let i = subs_a.iter().position(|s| &s.id == id).unwrap();
        subs_b[i].id.clone()
    };
    for (x, y) in la.iter().zip(&lb) {
        let what = x.name();
        let mut expected = x.profile.clone();
        expected.id = y.id.clone();
        if let Origin::Subscription { id } = &x.profile.source.origin {
            expected.source.origin = Origin::Subscription { id: sub_map(id) };
        }
        assert_eq!(y.profile, expected, "{what}: profile");
        assert_eq!(y.pinned, x.pinned, "{what}: pinned");
        assert_eq!(y.name_edited, x.name_edited, "{what}: name edited");
        assert_eq!(y.exit_check, x.exit_check, "{what}: exit check");
        assert_eq!(
            y.insecure_confirmed, x.insecure_confirmed,
            "{what}: consent"
        );
        assert_eq!(y.status, x.status, "{what}: status");
        let (na, nb) = (a.node(&x.id).unwrap(), b.node(&y.id).unwrap());
        assert_eq!(nb.spec, na.spec, "{what}: parameters");
        assert!(nb.spec.same_credentials(&na.spec), "{what}: secrets");
    }
    assert!(
        la.iter()
            .any(|l| l.name_edited && l.subscription().is_some())
    );
    assert!(la.iter().any(|l| l.insecure_confirmed));
    assert!(la.iter().any(|l| l.profile.source.origin == Origin::File));

    // Subscriptions.
    assert_eq!(subs_a.len(), subs_b.len());
    for (x, y) in subs_a.iter().zip(&subs_b) {
        assert_eq!(y.name, x.name);
        assert_eq!(y.host, x.host);
        assert_eq!(y.line_count, x.line_count);
        assert_eq!(y.has_url, x.has_url);
        assert_eq!(
            b.subscription_url(&y.id).unwrap(),
            a.subscription_url(&x.id).unwrap()
        );
    }

    // Selection, routing, preferences.
    let index_a = |id: &NodeId| la.iter().position(|l| &l.id == id).unwrap();
    let index_b = |id: &NodeId| lb.iter().position(|l| &l.id == id).unwrap();
    assert_eq!(
        index_b(&b.selected_line().unwrap()),
        index_a(&a.selected_line().unwrap())
    );
    let (ra, rb) = (a.routing().routing, b.routing().routing);
    assert_eq!(rb.direct_programs, ra.direct_programs);
    assert_eq!(rb.program_lines.len(), ra.program_lines.len());
    for (x, y) in ra.program_lines.iter().zip(&rb.program_lines) {
        assert_eq!(y.program, x.program);
        assert_eq!(index_b(&y.line_id), index_a(&x.line_id));
    }
    assert_eq!(b.preferences().preferences, a.preferences().preferences);

    // And once more: backing up the restored store gives the same content.
    let (again, _) = content_from_store(&snapshot(&b), content.ui.clone());
    assert_eq!(again, content);
}

#[test]
fn lines_without_secrets_and_subscriptions_without_url_are_reported() {
    let dir = TempDir::new("qz-backup-store-c");
    let (store, _) = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let ids = store
        .add_lines(sample_drafts().into_iter().take(3).map(new_line).collect())
        .unwrap();
    store.select_line(Some(&ids[1])).unwrap();
    store
        .set_routing(
            None,
            Routing {
                direct_programs: vec![],
                program_lines: vec![ProgramLine {
                    program: "example-app.exe".to_owned(),
                    line_id: ids[1].clone(),
                }],
            },
        )
        .unwrap();
    let sub = store
        .add_subscription(
            "没有地址",
            SubscriptionUrl::new("https://sub.example.com/x".to_owned()).unwrap(),
        )
        .unwrap();
    store
        .replace_subscription_lines(
            &sub,
            drafts("ss://aes-128-gcm:fake-password-0123456789@203.0.113.52:8388#s")
                .into_iter()
                .map(new_line)
                .collect(),
        )
        .unwrap();
    // Two more lines whose snapshot is altered below.
    let more = drafts(
        "trojan://fake-password-0123456789@203.0.113.60:443?allowInsecure=1#no-consent\n\
         hysteria2://fake-password-0123456789@203.0.113.61:443/?sni=hy.example.com#one-port-range",
    );
    assert_eq!(more.len(), 2);
    store
        .add_lines(more.into_iter().map(new_line).collect())
        .unwrap();
    let mut snap = snapshot(&store);
    // As if the secrets of the second line and the URL were lost.
    snap.lines[1].node = None;
    snap.subscriptions[0].url = None;
    // A line that skips certificate checks without the recorded consent cannot be restored
    // (the store never keeps such a line; the export still guards against it).
    snap.lines[4].view.insecure_confirmed = false;
    // Port hopping over the single server port reads back as no hopping: kept, but reported.
    match &mut snap.lines[5].node.as_mut().unwrap().spec {
        qz_node::NodeSpec::Hysteria2(h) => {
            let port = h.server.port;
            h.hopping = Some(qz_node::PortHopping {
                ranges: vec![qz_node::PortRange {
                    start: port,
                    end: port,
                }],
                interval_secs: None,
            });
        }
        other => panic!("{other:?}"),
    }
    let (content, report) = content_from_store(&snap, None);
    assert_eq!(
        report.skipped_lines,
        vec![snap.lines[1].view.name().to_owned()]
    );
    assert_eq!(report.unrestorable_lines, vec!["no-consent".to_owned()]);
    assert_eq!(report.inexact_lines, vec!["one-port-range".to_owned()]);
    assert_eq!(
        report.subscriptions_without_url,
        vec!["没有地址".to_owned()]
    );
    assert_eq!(report.dropped_programs, vec!["example-app.exe".to_owned()]);
    assert!(report.selection_dropped);
    assert_eq!(content.selected, None);
    let lines = content.lines.as_ref().unwrap();
    assert_eq!(lines.len(), 4);
    assert!(lines.iter().all(|l| l.subscription.is_none()));
    assert_eq!(content.subscriptions.as_ref().map(Vec::len), Some(0));
    qz_backup::validate_content(&content).unwrap();
}

/// Restoring into a store that already has data merges: duplicates update the existing line
/// (same id, program assignments kept), subscriptions with the same URL are not added again,
/// lines the backup does not have stay, routing is replaced and the preview counts what goes.
#[test]
fn restoring_merges_into_existing_data() {
    let dir_a = TempDir::new("qz-backup-store-m-a");
    let dir_c = TempDir::new("qz-backup-store-m-c");
    let (a, _) = Store::open(dir_a.path(), StoreOptions::default()).unwrap();
    fill(&a);
    let (content, _) = content_from_store(&snapshot(&a), None);

    let (c, _) = Store::open(dir_c.path(), StoreOptions::default()).unwrap();
    // Same server as the backup's first sample line, another password: a duplicate.
    let own = c
        .add_lines(
            drafts(
                "ss://aes-256-gcm:another-fake-password@203.0.113.1:8388#c-dup\n\
                 ss://aes-256-gcm:fake-password-0123456789@203.0.113.70:8388#c-extra",
            )
            .into_iter()
            .map(new_line)
            .collect(),
        )
        .unwrap();
    let (dup, extra) = (own[0].clone(), own[1].clone());
    // The backup's subscription, by URL, with one of its two lines.
    let sub = c
        .add_subscription(
            "旧名字",
            SubscriptionUrl::new("https://sub.example.com/link?token=fake-token-0001".to_owned())
                .unwrap(),
        )
        .unwrap();
    let sub_line = c
        .replace_subscription_lines(
            &sub,
            drafts("trojan://other-fake-password@203.0.113.50:443?sni=sub.example.org#c-sub")
                .into_iter()
                .map(new_line)
                .collect(),
        )
        .unwrap()
        .added[0]
        .clone();
    c.set_routing(
        None,
        Routing {
            direct_programs: vec!["old-direct.exe".to_owned()],
            program_lines: vec![
                ProgramLine {
                    program: "game.exe".to_owned(),
                    line_id: sub_line.clone(),
                },
                ProgramLine {
                    program: "keep.exe".to_owned(),
                    line_id: dup.clone(),
                },
                ProgramLine {
                    program: "lost.exe".to_owned(),
                    line_id: extra.clone(),
                },
            ],
        },
    )
    .unwrap();
    let before = c.lines().len();

    let plan = restore_plan(&content, &snapshot(&c)).unwrap();
    let lines = plan.lines.as_ref().unwrap();
    let backup_names: Vec<&str> = lines
        .iter()
        .map(|l| l.new_line.draft.name.as_str())
        .collect();
    let index_of = |name: &str| backup_names.iter().position(|n| *n == name).unwrap();
    assert_eq!(
        lines[index_of("ss-aead")].action,
        LineAction::Update(dup.clone())
    );
    assert_eq!(
        lines[index_of("订阅里改名")].action,
        LineAction::Update(sub_line.clone())
    );
    assert!(matches!(
        lines[index_of("订阅二")].action,
        LineAction::Skip(_)
    ));
    let subs = plan.subscriptions.as_ref().unwrap();
    assert_eq!(subs[0].action, SubscriptionAction::Existing(sub.clone()));
    assert_eq!(subs[1].action, SubscriptionAction::Add);
    assert_eq!(
        plan.routing_loss.direct_programs,
        vec!["old-direct.exe".to_owned()]
    );
    assert_eq!(
        plan.routing_loss.program_lines,
        vec!["keep.exe".to_owned(), "lost.exe".to_owned()]
    );

    let file = read_backup(
        &write_backup(
            &content,
            &WriteOptions {
                created_at_ms: 1_797_408_000_000,
                app_version: None,
                passphrase: None,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let p = preview(&file, &plan);
    let total = lines.len();
    assert_eq!(p.lines_updated, Some(2));
    assert_eq!(p.lines_added, Some(total - 3));
    assert_eq!(p.subscriptions_added, Some(1));
    assert_eq!(p.subscriptions_existing, Some(1));
    assert_eq!(p.direct_programs, Some(2));
    assert_eq!(p.program_lines, Some(2));
    assert_eq!(p.program_lines_removed, Some(2));
    assert_eq!(p.direct_programs_removed, Some(1));
    assert_eq!(p.settings.len(), 6);
    let selected_name = a
        .line(&a.selected_line().unwrap())
        .unwrap()
        .name()
        .to_owned();
    assert_eq!(p.selection, SelectionPreview::Select(selected_name.clone()));
    assert_eq!(p.skipped.len(), 1);
    assert_eq!(
        p.skipped[0].item,
        format!("第 {} 条线路“订阅二”", index_of("订阅二") + 1)
    );
    let text = p.describe();
    for expected in [
        format!("线路：新增 {} 条，更新 2 条已有的线路；线路库里其余线路不动。", total - 3),
        "订阅：新增 1 个，另有 1 个已经在线路库里，不重复添加。".to_owned(),
        "分流设置换成备份里的：2 个直连程序，2 个指定线路的程序。".to_owned(),
        "现有分流里会消失 2 个指定线路的程序、1 个直连程序。".to_owned(),
        "设置：外观、关闭窗口时留在托盘、开机登录后自动启动轻舟、启动后自动连接、切换线路的方式、连上后收起窗口。".to_owned(),
        format!("所选线路改为“{selected_name}”。"),
        "跳过 1 项：".to_owned(),
    ] {
        assert!(text.contains(&expected), "{expected} not in {text:?}");
    }
    assert!(text.iter().all(|s| !s.contains("节点")));

    let ids = apply(&c, &plan);
    let after = c.lines();
    assert_eq!(after.len(), before + total - 3);
    // The duplicate kept its id and took the backup's secrets.
    assert_eq!(ids[index_of("ss-aead")], Some(dup.clone()));
    let restored = c.node(&dup).unwrap();
    let original = a
        .node(&a.lines().iter().find(|l| l.name() == "ss-aead").unwrap().id)
        .unwrap();
    assert!(restored.spec.same_credentials(&original.spec));
    // The line the backup does not have is still there, first in the order as before.
    assert!(c.line(&extra).is_some());
    assert_eq!(after[0].id, dup);
    assert_eq!(after[1].id, extra);
    // The subscription line updated in place; the program pinned to it still is.
    assert_eq!(ids[index_of("订阅里改名")], Some(sub_line.clone()));
    assert_eq!(c.line(&sub_line).unwrap().name(), "订阅里改名");
    let routing = c.routing().routing;
    assert!(
        routing
            .program_lines
            .iter()
            .any(|p| p.program == "game.exe" && p.line_id == sub_line)
    );
    assert!(
        routing
            .program_lines
            .iter()
            .all(|p| p.program != "lost.exe")
    );
    assert_eq!(routing.direct_programs, a.routing().routing.direct_programs);
    assert_eq!(c.subscriptions().len(), 2);
    assert_eq!(c.preferences().preferences, a.preferences().preferences);
    assert_eq!(
        c.line(&c.selected_line().unwrap()).unwrap().name(),
        selected_name
    );
}

/// The store's limits are checked before anything is written.
#[test]
fn restoring_beyond_the_line_limit_is_refused() {
    let dir_a = TempDir::new("qz-backup-store-l-a");
    let dir_c = TempDir::new("qz-backup-store-l-c");
    let (a, _) = Store::open(dir_a.path(), StoreOptions::default()).unwrap();
    a.add_lines(sample_drafts().into_iter().take(2).map(new_line).collect())
        .unwrap();
    let (content, _) = content_from_store(&snapshot(&a), None);
    let (c, _) = Store::open(dir_c.path(), StoreOptions::default()).unwrap();
    let many: Vec<NewLine> = (0..499)
        .flat_map(|i| {
            drafts(&format!(
                "ss://aes-256-gcm:fake-password-0123456789@{}:{}#n{i}",
                if i < 250 {
                    "198.51.100.9"
                } else {
                    "203.0.113.9"
                },
                1000 + i
            ))
        })
        .map(new_line)
        .collect();
    assert_eq!(many.len(), 499);
    c.add_lines(many).unwrap();
    let e = restore_plan(&content, &snapshot(&c)).unwrap_err();
    assert_eq!(e.path, "lines");
    assert!(e.message.contains("500"), "{}", e.message);
}

/// Secrets as the store may hold them (kept from an earlier version, or quoted twice when first
/// pasted): surrounding spaces, one pair of quotes, two pairs, full-width quotes, ideographic
/// spaces.
const ODD_SECRETS: [&str; 5] = [
    "  fake-secret-with-spaces  ",
    "\"fake-secret-quoted\"",
    "\"\"fake-secret-quoted-twice\"\"",
    "“fake-secret-full-width”",
    "\u{3000}fake-secret-ideographic-space\u{3000}",
];

/// Lines holding `secret` in every free-form slot (password, ShadowTLS password, obfuscation
/// password), on servers numbered from `n`, put into the store as they are.
fn odd_drafts(secret: &str, n: usize) -> Vec<NodeDraft> {
    let p = serde_json::to_string(secret).unwrap();
    let tls = r#""tls":{"enabled":true,"server_name":"odd.example.com"}"#;
    let text = format!(
        r#"{{"outbounds":[
        {{"type":"shadowsocks","tag":"s{n}","server":"198.51.100.{a}","server_port":8388,"method":"aes-128-gcm","password":{p}}},
        {{"type":"trojan","tag":"t{n}","server":"198.51.100.{b}","server_port":443,"password":{p},{tls}}},
        {{"type":"hysteria2","tag":"h{n}","server":"198.51.100.{c}","server_port":443,"password":{p},"obfs":{{"type":"salamander","password":{p}}},{tls}}},
        {{"type":"tuic","tag":"u{n}","server":"198.51.100.{d}","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","password":{p},{tls}}},
        {{"type":"shadowsocks","tag":"st{n}","method":"aes-128-gcm","password":{p},"detour":"st{n}-tls"}},
        {{"type":"shadowtls","tag":"st{n}-tls","server":"198.51.100.{e}","server_port":443,"version":3,"password":{p},{tls}}}
        ]}}"#,
        a = n,
        b = n + 1,
        c = n + 2,
        d = n + 3,
        e = n + 4,
    );
    let report = qz_node::import_text_keeping_secrets(&text, &ImportOptions::manual());
    let failures: Vec<String> = report.failures().map(|f| f.message.clone()).collect();
    let drafts: Vec<NodeDraft> = report.into_nodes().into_iter().map(|n| n.draft).collect();
    assert_eq!(drafts.len(), 5, "{secret:?}: {failures:?}");
    drafts
}

fn secrets_of(store: &Store, id: &NodeId) -> Vec<(qz_node::SecretSlot, String)> {
    qz_node::secret_values(&store.node(id).unwrap().spec)
        .into_iter()
        .map(|(slot, s)| (slot, s.expose().to_owned()))
        .collect()
}

/// Exported and restored into an empty store, plain and encrypted, every secret comes back byte
/// for byte; restored over the very same lines, too. Nothing is reported as changed on export.
#[test]
fn odd_secrets_survive_backup_and_restore_byte_for_byte() {
    let dir_a = TempDir::new("qz-backup-store-s-a");
    let (a, _) = Store::open(dir_a.path(), StoreOptions::default()).unwrap();
    let mut all = Vec::new();
    for (i, secret) in ODD_SECRETS.iter().enumerate() {
        all.extend(odd_drafts(secret, 10 + 10 * i));
    }
    let ids = a
        .add_lines(all.into_iter().map(new_line).collect())
        .unwrap();
    // What the store holds is the odd value itself.
    for (i, secret) in ODD_SECRETS.iter().enumerate() {
        for id in &ids[5 * i..5 * i + 5] {
            for (slot, value) in secrets_of(&a, id) {
                if slot != qz_node::SecretSlot::Uuid {
                    assert_eq!(&value, secret, "{slot:?}");
                }
            }
        }
    }
    let (content, report) = content_from_store(&snapshot(&a), None);
    assert_eq!(report, Default::default());

    for passphrase in [None, Some(PASSPHRASE)] {
        let text = write_backup(
            &content,
            &WriteOptions {
                created_at_ms: 1_797_408_000_000,
                app_version: None,
                passphrase,
            },
        )
        .unwrap();
        let back = read_backup(&text).unwrap().open(passphrase).unwrap();
        assert_eq!(back, content);

        let dir_b = TempDir::new("qz-backup-store-s-b");
        let (b, _) = Store::open(dir_b.path(), StoreOptions::default()).unwrap();
        let plan = restore_plan(&back, &snapshot(&b)).unwrap();
        let lines = plan.lines.as_ref().unwrap();
        assert!(lines.iter().all(|l| l.action == LineAction::Add));
        assert!(lines.iter().all(|l| l.notices.is_empty()));
        let restored = apply(&b, &plan);
        for (x, y) in ids.iter().zip(&restored) {
            let y = y.as_ref().unwrap();
            assert_eq!(secrets_of(&b, y), secrets_of(&a, x), "{passphrase:?}");
            assert_eq!(b.node(y).unwrap().spec, a.node(x).unwrap().spec);
        }
        // Backing up the restored store gives the same content again.
        assert_eq!(content_from_store(&snapshot(&b), None).0, content);

        // Restored over the store it came from: every line updates itself and stays the same.
        let plan = restore_plan(&back, &snapshot(&a)).unwrap();
        let lines = plan.lines.as_ref().unwrap();
        for (line, id) in lines.iter().zip(&ids) {
            assert_eq!(line.action, LineAction::Update(id.clone()));
        }
        let before: Vec<_> = ids.iter().map(|id| secrets_of(&a, id)).collect();
        apply(&a, &plan);
        let after: Vec<_> = ids.iter().map(|id| secrets_of(&a, id)).collect();
        assert_eq!(after, before, "{passphrase:?}");
    }
}

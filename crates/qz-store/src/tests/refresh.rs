//! Subscription refresh matching and removal cascades.

use qz_engine::time::Timestamp;
use qz_engine::verify::LineMemory;
use qz_node::{NodeId, Origin, SecretSlot, SubscriptionId};

use super::*;
use crate::error::StoreError;
use crate::model::{
    ExitCheckMode, ExitCheckSetting, ProgramLine, Removal, Routing, SubscriptionErrorCode,
    SubscriptionFailure,
};

fn learned(ip: &str) -> LineMemory {
    LineMemory {
        learned_ip: Some(ip.into()),
        learned_at: Some(Timestamp(T0)),
        ..LineMemory::default()
    }
}

fn password(store: &Store, id: &NodeId) -> String {
    let (_, bag) = store.node(id).unwrap().split();
    bag.get(SecretSlot::Password).unwrap().expose().to_owned()
}

fn sub_with(store: &Store, entries: Vec<NewLine>) -> (SubscriptionId, Vec<NodeId>) {
    let sub = store
        .add_subscription("机场", sub_url("fake-token"))
        .unwrap();
    let outcome = store.replace_subscription_lines(&sub, entries).unwrap();
    assert!(outcome.updated.is_empty() && outcome.unchanged.is_empty());
    (sub, outcome.added)
}

#[test]
fn refresh_matches_lines_by_duplicate_key() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let manual = store
        .add_lines(vec![ss("manual", 1, "fake-manual")])
        .unwrap();
    let (sub, ids) = sub_with(
        &store,
        vec![
            ss("A", 101, "fake-a"),
            ss("B", 102, "fake-b"),
            ss("C", 103, "fake-c"),
        ],
    );
    let (a, b, c) = (&ids[0], &ids[1], &ids[2]);
    store.rename_line(a, "我的 A").unwrap();
    store.set_pinned(c, true).unwrap();
    store
        .set_exit_check(
            c,
            &ExitCheckSetting {
                mode: ExitCheckMode::Fixed {
                    exits: vec!["203.0.113.3".into()],
                },
                via_relay: false,
            },
        )
        .unwrap();
    store.save_line_memory(a, &learned("203.0.113.1")).unwrap();
    store.save_line_memory(b, &learned("203.0.113.2")).unwrap();
    store
        .set_routing(
            None,
            Routing {
                direct_programs: vec![],
                program_lines: vec![
                    ProgramLine {
                        program: "b.exe".into(),
                        line_id: b.clone(),
                    },
                    ProgramLine {
                        program: "c.exe".into(),
                        line_id: c.clone(),
                    },
                ],
            },
        )
        .unwrap();
    store.select_line(Some(b)).unwrap();
    let before_c = store.line(c).unwrap();

    // A: new password and name; B: gone; C: identical; D: new.
    let outcome = store
        .replace_subscription_lines(
            &sub,
            vec![
                ss("D", 104, "fake-d"),
                ss("A renamed upstream", 101, "fake-a-2"),
                ss("C", 103, "fake-c"),
            ],
        )
        .unwrap();
    assert_eq!(outcome.updated, vec![a.clone()]);
    assert_eq!(outcome.unchanged, vec![c.clone()]);
    assert_eq!(outcome.added.len(), 1);
    assert_eq!(
        outcome.removal,
        Removal {
            removed_lines: vec![b.clone()],
            cleared_programs: vec!["b.exe".into()],
            selected_cleared: true,
        }
    );
    let d = &outcome.added[0];

    let order: Vec<NodeId> = store.lines().into_iter().map(|l| l.id).collect();
    assert_eq!(
        order,
        vec![manual[0].clone(), a.clone(), c.clone(), d.clone()]
    );
    let la = store.line(a).unwrap();
    assert_eq!(la.name(), "我的 A"); // user's name kept
    assert_eq!(password(&store, a), "fake-a-2");
    assert_eq!(store.line_memory(a), learned("203.0.113.1"));
    assert_eq!(store.line(c).unwrap(), before_c);
    assert_eq!(store.line(d).unwrap().name(), "D");
    assert_eq!(store.line(d).unwrap().subscription(), Some(&sub));
    assert!(store.line(b).is_none());
    assert_eq!(store.line_memory(b), LineMemory::default());
    assert_eq!(store.selected_line(), None);
    assert_eq!(store.routing().routing.program_lines.len(), 1);
    let view = &store.subscriptions()[0];
    assert_eq!(view.line_count, 3);
    assert_eq!(view.updated_at, Some(Timestamp(T0)));
    assert_eq!(view.last_error, None);
    assert_eq!(view.host.as_deref(), Some("sub.example.com"));
    // An unrenamed line takes the new upstream name.
    store
        .replace_subscription_lines(&sub, vec![ss("C v2", 103, "fake-c")])
        .unwrap();
    assert_eq!(store.line(c).unwrap().name(), "C v2");
    assert!(store.line(c).unwrap().pinned);
    // Secrets of removed and superseded lines are purged from disk.
    let (bags, _) = secrets_on_disk(dir.path());
    assert_eq!(bags.len(), 2);
    assert_eq!(password(&store, &manual[0]), "fake-manual");
}

#[test]
fn refresh_with_duplicate_keys_matches_one_to_one() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let (sub, ids) = sub_with(&store, vec![ss("x", 1, "fake-1")]);
    let outcome = store
        .replace_subscription_lines(&sub, vec![ss("x", 1, "fake-1"), ss("x again", 1, "fake-2")])
        .unwrap();
    assert_eq!(outcome.unchanged, ids);
    assert_eq!(outcome.added.len(), 1);
    assert_eq!(store.lines().len(), 2);
    // Both copies exist now; the next refresh with one entry keeps the first.
    let outcome = store
        .replace_subscription_lines(&sub, vec![ss("x", 1, "fake-1")])
        .unwrap();
    assert_eq!(outcome.unchanged, ids);
    assert_eq!(outcome.removal.removed_lines.len(), 1);
}

#[test]
fn refresh_does_not_touch_other_sources() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let manual = store
        .add_lines(vec![ss("same server", 7, "fake-m")])
        .unwrap();
    let (sub1, _) = sub_with(&store, vec![ss("one", 8, "fake-o")]);
    let (sub2, _) = sub_with(&store, vec![ss("two", 9, "fake-t")]);
    // An entry equal to a manual line becomes a separate subscription line.
    let outcome = store
        .replace_subscription_lines(&sub1, vec![ss("same server", 7, "fake-x")])
        .unwrap();
    assert_eq!(outcome.added.len(), 1);
    assert_eq!(outcome.removal.removed_lines.len(), 1);
    assert_eq!(password(&store, &manual[0]), "fake-m");
    assert_eq!(store.subscriptions()[1].line_count, 1);
    // An empty refresh empties only that subscription.
    store.replace_subscription_lines(&sub2, vec![]).unwrap();
    assert_eq!(store.lines().len(), 2);
}

#[test]
fn refresh_needs_consent_for_new_insecure_lines() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let (sub, ids) = sub_with(&store, vec![trojan_insecure("t", 1, "fake-t", true)]);
    // The consent stays with the matched line ...
    let outcome = store
        .replace_subscription_lines(&sub, vec![trojan_insecure("t", 1, "fake-t2", false)])
        .unwrap();
    assert_eq!(outcome.updated, ids);
    assert!(store.line(&ids[0]).unwrap().insecure_confirmed);
    // ... but a new insecure line without consent refuses the whole refresh.
    let rev = store.revision();
    let err = store
        .replace_subscription_lines(
            &sub,
            vec![
                trojan_insecure("t", 1, "fake-t2", false),
                trojan_insecure("u", 2, "fake-u", false),
            ],
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)));
    assert_eq!(store.revision(), rev);
}

#[test]
fn refresh_respects_the_line_limit() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let manual: Vec<NewLine> = (0..crate::limits::MAX_LINES - 2)
        .map(|i| ss_on("m", doc_ip(i), "fake"))
        .collect();
    store.add_lines(manual).unwrap();
    let (sub, _) = sub_with(&store, vec![ss("a", 1, "fake-a")]);
    let three = vec![
        ss("a", 1, "fake-a"),
        ss("b", 2, "fake-b"),
        ss("c", 3, "fake-c"),
    ];
    assert!(matches!(
        store.replace_subscription_lines(&sub, three),
        Err(StoreError::LimitExceeded(_))
    ));
    // Replacing a matched line does not count twice.
    store
        .replace_subscription_lines(&sub, vec![ss("a", 1, "fake-a2"), ss("b", 2, "fake-b")])
        .unwrap();
    assert_eq!(store.lines().len(), crate::limits::MAX_LINES);
}

#[test]
fn removing_a_line_cascades() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![ss("a", 1, "fake-a"), ss("b", 2, "fake-b")])
        .unwrap();
    store
        .save_line_memory(&ids[0], &learned("203.0.113.1"))
        .unwrap();
    store
        .set_routing(
            None,
            Routing {
                direct_programs: vec!["d.exe".into()],
                program_lines: vec![
                    ProgramLine {
                        program: "Game.exe".into(),
                        line_id: ids[0].clone(),
                    },
                    ProgramLine {
                        program: "other.exe".into(),
                        line_id: ids[1].clone(),
                    },
                ],
            },
        )
        .unwrap();
    store.select_line(Some(&ids[0])).unwrap();
    let removal = store
        .remove_lines(&[ids[0].clone(), ids[0].clone()])
        .unwrap();
    assert_eq!(
        removal,
        Removal {
            removed_lines: vec![ids[0].clone()],
            cleared_programs: vec!["Game.exe".into()],
            selected_cleared: true
        }
    );
    assert_eq!(
        store.remove_lines(&[ids[1].clone(), NodeId::parse("unknown").unwrap()]),
        Err(StoreError::LineNotFound)
    );
    assert_eq!(store.lines().len(), 1);
    let (bags, _) = secrets_on_disk(dir.path());
    assert_eq!(bags, vec![(ids[1].as_str().to_owned(), 1)]);
    let memory_file = std::fs::read_to_string(path(dir.path(), FileKind::Memory)).unwrap();
    assert!(!memory_file.contains(ids[0].as_str()));
    drop(store);
    let (store, _) = open(dir.path());
    assert!(store.line(&ids[0]).is_none());
    assert_eq!(
        store.routing().routing.direct_programs,
        vec!["d.exe".to_owned()]
    );
    assert_eq!(store.routing().routing.program_lines.len(), 1);
    assert_eq!(store.selected_line(), None);
}

#[test]
fn removing_a_subscription_cascades() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let manual = store.add_lines(vec![ss("m", 1, "fake-m")]).unwrap();
    let (sub, ids) = sub_with(&store, vec![ss("a", 2, "fake-a"), ss("b", 3, "fake-b")]);
    store.select_line(Some(&ids[1])).unwrap();
    store
        .set_routing(
            None,
            Routing {
                direct_programs: vec![],
                program_lines: vec![ProgramLine {
                    program: "x.exe".into(),
                    line_id: ids[0].clone(),
                }],
            },
        )
        .unwrap();
    let removal = store.remove_subscription(&sub).unwrap();
    assert_eq!(removal.removed_lines, ids);
    assert_eq!(removal.cleared_programs, vec!["x.exe".to_owned()]);
    assert!(removal.selected_cleared);
    assert!(store.subscriptions().is_empty());
    assert_eq!(store.lines().len(), 1);
    assert_eq!(
        store.subscription_url(&sub),
        Err(StoreError::SubscriptionNotFound)
    );
    let (bags, urls) = secrets_on_disk(dir.path());
    assert_eq!(bags, vec![(manual[0].as_str().to_owned(), 1)]);
    assert!(urls.is_empty());
    assert_eq!(
        store.remove_subscription(&sub),
        Err(StoreError::SubscriptionNotFound)
    );
    assert!(matches!(
        store.replace_subscription_lines(&sub, vec![]),
        Err(StoreError::SubscriptionNotFound)
    ));
}

#[test]
fn subscription_metadata_and_errors() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let (sub, _) = sub_with(&store, vec![]);
    store.rename_subscription(&sub, "新名字").unwrap();
    let url = store.subscription_url(&sub).unwrap();
    store
        .record_subscription_error(
            &sub,
            SubscriptionErrorCode::HttpStatus,
            Some(&format!("{} 返回 403\n请检查", url.expose())),
        )
        .unwrap();
    let view = &store.subscriptions()[0];
    assert_eq!(view.name, "新名字");
    assert_eq!(
        view.last_error,
        Some(SubscriptionFailure {
            code: SubscriptionErrorCode::HttpStatus,
            at: Timestamp(T0),
            detail: Some("<订阅地址> 返回 403 请检查".into()),
        })
    );
    store
        .record_subscription_error(&sub, SubscriptionErrorCode::Network, Some(" \n "))
        .unwrap();
    let failure = store.subscriptions()[0].last_error.clone().unwrap();
    assert_eq!(failure.code, SubscriptionErrorCode::Network);
    assert_eq!(failure.detail, None);
    drop(store);
    let (store, _) = open(dir.path());
    assert_eq!(store.subscriptions()[0].last_error, Some(failure));
    store.replace_subscription_lines(&sub, vec![]).unwrap();
    assert_eq!(store.subscriptions()[0].last_error, None);
    // A line of this subscription cannot be added by hand.
    let mut line = ss("x", 1, "fake");
    line.draft.source.origin = Origin::Subscription { id: sub.clone() };
    assert!(store.add_lines(vec![line]).is_err());
}

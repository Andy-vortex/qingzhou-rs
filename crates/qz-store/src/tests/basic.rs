//! Normal operation.

use qz_engine::LineId;
use qz_engine::time::Timestamp;
use qz_engine::verify::{LineMemory, LineMemoryStore};
use qz_node::{NodeId, Origin, SecretSlot};

use super::*;
use crate::error::StoreError;
use crate::model::{ExitCheckMode, ExitCheckSetting, ProgramLine, Routing, SwitchMode};

#[test]
fn lines_round_trip_and_survive_reopen() {
    let dir = tempdir();
    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(store.revision(), 0);

    let ids = store
        .add_lines(vec![
            ss("东京 01", 10, "fake-pass-a"),
            ss("Osaka", 11, "fake-pass-b"),
        ])
        .unwrap();
    assert_eq!(ids.len(), 2);
    let lines = store.lines();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].name(), "东京 01");
    assert_eq!(lines[0].status, LineStatus::Ready);
    assert_eq!(lines[0].created_at, Timestamp(T0));
    assert_eq!(lines[0].origin(), &Origin::Manual);
    assert_eq!(
        lines[0].profile.source.dedup_key,
        lines[0].profile.spec.dedup_key()
    );
    let node = store.node(&ids[0]).unwrap();
    assert_eq!(node.id, ids[0]);
    let (_, bag) = node.split();
    assert_eq!(
        bag.get(SecretSlot::Password).unwrap().expose(),
        "fake-pass-a"
    );
    assert_eq!(
        store.find_by_dedup_key(&lines[1].profile.spec.dedup_key()),
        vec![ids[1].clone()]
    );

    store.rename_line(&ids[0], "  Tokyo\u{7}  1 ").unwrap();
    store.set_pinned(&ids[1], true).unwrap();
    store
        .set_exit_check(
            &ids[0],
            &ExitCheckSetting {
                mode: ExitCheckMode::FollowDomain {
                    domain: "Home.Example.NET".into(),
                    grace_minutes: 25,
                },
                via_relay: true,
            },
        )
        .unwrap();
    store
        .reorder_lines(&[ids[1].clone(), ids[0].clone()])
        .unwrap();
    store.select_line(Some(&ids[0])).unwrap();
    store
        .set_routing(
            None,
            Routing {
                direct_programs: vec!["game.exe".into()],
                program_lines: vec![ProgramLine {
                    program: "browser.exe".into(),
                    line_id: ids[1].clone(),
                }],
            },
        )
        .unwrap();
    // add, rename, pin, exit check, reorder, select: six line-list changes; routing counts
    // separately.
    let rev = store.revision();
    assert_eq!(rev, 6);
    assert_eq!(store.routing().revision, 1);

    let lines = store.lines();
    assert_eq!(lines[0].id, ids[1]);
    assert!(lines[0].pinned);
    assert_eq!(lines[1].name(), "Tokyo 1");
    assert!(lines[1].name_edited);
    assert_eq!(
        lines[1].exit_check.mode,
        ExitCheckMode::FollowDomain {
            domain: "home.example.net".into(),
            grace_minutes: 25,
        }
    );
    // The engine judges the grace period with the stored value.
    assert_eq!(
        lines[1].exit_check.to_engine(),
        qz_engine::ExitCheck::FollowDomain {
            domain: "home.example.net".into(),
            grace_minutes: 25,
        }
    );
    let routing = store.routing().routing;
    drop(store);

    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(store.lines(), lines);
    assert_eq!(store.revision(), rev);
    assert_eq!(store.selected_line(), Some(ids[0].clone()));
    assert_eq!(store.routing().routing, routing);
    assert_eq!(store.node(&ids[0]).unwrap(), node_renamed(&node, "Tokyo 1"));
}

fn node_renamed(node: &qz_node::Node, name: &str) -> qz_node::Node {
    let mut n = node.clone();
    n.name = qz_node::DisplayName::new(name).unwrap();
    n
}

#[test]
fn unchanged_edits_do_not_write() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store.add_lines(vec![ss("a", 1, "fake-1")]).unwrap();
    let rev = store.revision();
    store.set_pinned(&ids[0], false).unwrap();
    store.select_line(None).unwrap();
    store.reorder_lines(&ids).unwrap();
    store.set_routing(None, Routing::default()).unwrap();
    store
        .set_exit_check(&ids[0], &ExitCheckSetting::default())
        .unwrap();
    store.replace_line(&ids[0], ss("a", 1, "fake-1")).unwrap();
    assert_eq!(store.revision(), rev);
    assert!(store.add_lines(vec![]).unwrap().is_empty());
    assert_eq!(store.revision(), rev);
}

#[test]
fn replace_line_keeps_identity_and_user_choices() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![ss("old name", 20, "fake-old")])
        .unwrap();
    let id = &ids[0];
    store.set_pinned(id, true).unwrap();
    let mem = LineMemory {
        learned_ip: Some("203.0.113.5".into()),
        learned_at: Some(Timestamp(T0)),
        ..LineMemory::default()
    };
    store.save_line_memory(id, &mem).unwrap();

    store
        .replace_line(id, ss("imported name", 20, "fake-new"))
        .unwrap();
    let line = store.line(id).unwrap();
    assert_eq!(line.name(), "imported name");
    assert!(line.pinned);
    assert_eq!(store.line_memory(id), mem);
    let (_, bag) = store.node(id).unwrap().split();
    assert_eq!(bag.get(SecretSlot::Password).unwrap().expose(), "fake-new");
    // The superseded bag is purged right away.
    let (bags, _) = secrets_on_disk(dir.path());
    assert_eq!(bags, vec![(id.as_str().to_owned(), 2)]);

    store.rename_line(id, "mine").unwrap();
    store.replace_line(id, ss("other", 21, "fake-new")).unwrap();
    assert_eq!(store.line(id).unwrap().name(), "mine");
    assert_eq!(
        store.replace_line(&NodeId::parse("nosuchline").unwrap(), ss("x", 1, "fake")),
        Err(StoreError::LineNotFound)
    );
}

#[test]
fn insecure_lines_need_consent() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let err = store
        .add_lines(vec![trojan_insecure("t", 1, "fake-t", false)])
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    assert!(store.lines().is_empty());
    let ids = store
        .add_lines(vec![trojan_insecure("t", 1, "fake-t", true)])
        .unwrap();
    let line = store.line(&ids[0]).unwrap();
    assert!(line.insecure_confirmed);
    assert_eq!(line.status, LineStatus::Ready);
    // Consent carries over to a re-import of the same line.
    store
        .replace_line(&ids[0], trojan_insecure("t", 1, "fake-t2", false))
        .unwrap();
    assert!(store.line(&ids[0]).unwrap().insecure_confirmed);
    // Consent is not recorded for lines that do not need it.
    let ids = store
        .add_lines(vec![NewLine {
            insecure_confirmed: true,
            ..ss("s", 2, "fake")
        }])
        .unwrap();
    assert!(!store.line(&ids[0]).unwrap().insecure_confirmed);
}

#[test]
fn invalid_specs_and_origins_are_refused() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let mut bad = ss("bad", 1, "fake");
    if let qz_node::NodeSpec::Shadowsocks(s) = &mut bad.draft.spec {
        s.method = qz_node::SsMethod::Blake3Aes128Gcm; // key must be 16 bytes of base64
    }
    assert!(matches!(
        store.add_lines(vec![bad]),
        Err(StoreError::Invalid(_))
    ));
    let mut sub = ss("sub", 2, "fake");
    sub.draft.source.origin = Origin::Subscription {
        id: qz_node::SubscriptionId::parse("abc").unwrap(),
    };
    assert!(matches!(
        store.add_lines(vec![sub]),
        Err(StoreError::Invalid(_))
    ));
    assert!(store.lines().is_empty());
    assert_eq!(store.revision(), 0);
}

#[test]
fn reorder_and_select_validate_ids() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![ss("a", 1, "fake-1"), ss("b", 2, "fake-2")])
        .unwrap();
    let unknown = NodeId::parse("unknown").unwrap();
    for order in [
        vec![ids[0].clone()],
        vec![ids[0].clone(), ids[0].clone()],
        vec![ids[0].clone(), unknown.clone()],
        vec![ids[0].clone(), ids[1].clone(), ids[1].clone()],
    ] {
        assert!(matches!(
            store.reorder_lines(&order),
            Err(StoreError::Invalid(_))
        ));
    }
    assert_eq!(
        store.select_line(Some(&unknown)),
        Err(StoreError::LineNotFound)
    );
    assert_eq!(
        store.set_pinned(&unknown, true),
        Err(StoreError::LineNotFound)
    );
    assert_eq!(
        store.rename_line(&ids[0], " \u{200b} "),
        Err(StoreError::invalid("名称为空"))
    );
}

#[test]
fn routing_rules() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store.add_lines(vec![ss("a", 1, "fake-1")]).unwrap();
    let pin = |program: &str, id: &NodeId| ProgramLine {
        program: program.into(),
        line_id: id.clone(),
    };
    let bad = [
        Routing {
            direct_programs: vec!["A.exe".into(), "a.EXE".into()],
            program_lines: vec![],
        },
        Routing {
            direct_programs: vec!["a.exe".into()],
            program_lines: vec![pin("A.exe", &ids[0])],
        },
        Routing {
            direct_programs: vec![r"C:\x\a.exe".into()],
            program_lines: vec![],
        },
        Routing {
            direct_programs: vec![" a.exe".into()],
            program_lines: vec![],
        },
        Routing {
            direct_programs: vec![String::new()],
            program_lines: vec![],
        },
        Routing {
            direct_programs: vec!["a\u{202e}exe.txt".into()],
            program_lines: vec![],
        },
    ];
    for r in bad {
        assert!(matches!(
            store.set_routing(None, r),
            Err(StoreError::Invalid(_))
        ));
    }
    assert_eq!(
        store.set_routing(
            None,
            Routing {
                direct_programs: vec![],
                program_lines: vec![pin("b.exe", &NodeId::parse("gone").unwrap())],
            }
        ),
        Err(StoreError::LineNotFound)
    );
    assert_eq!(store.routing().routing, Routing::default());
}

#[test]
fn exit_check_validation() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store.add_lines(vec![ss("a", 1, "fake-1")]).unwrap();
    let set = |mode| {
        store.set_exit_check(
            &ids[0],
            &ExitCheckSetting {
                mode,
                via_relay: false,
            },
        )
    };
    assert!(set(ExitCheckMode::Fixed { exits: vec![] }).is_err());
    for bad in [
        "192.0.2.1/33",
        "2001:db8::1",
        "2001:db8::/32",
        "::ffff:192.0.2.1",
        "192.0.2.01",
    ] {
        assert!(
            matches!(
                set(ExitCheckMode::Fixed {
                    exits: vec![bad.into()]
                }),
                Err(StoreError::Invalid(_))
            ),
            "{bad}"
        );
    }
    assert!(
        set(ExitCheckMode::Fixed {
            exits: vec!["192.0.2.1".into(), "192.0.2.1".into()]
        })
        .is_err()
    );
    let many: Vec<String> = (0..17).map(|i| format!("203.0.113.{i}")).collect();
    assert!(matches!(
        set(ExitCheckMode::Fixed { exits: many }),
        Err(StoreError::LimitExceeded(_))
    ));
    assert!(
        set(ExitCheckMode::FollowDomain {
            domain: "localhost".into(),
            grace_minutes: 10,
        })
        .is_err()
    );
    // Grace period: 1 to 1440 minutes.
    for (minutes, ok) in [(0, false), (1, true), (1440, true), (1441, false)] {
        let r = set(ExitCheckMode::FollowDomain {
            domain: "home.example.net".into(),
            grace_minutes: minutes,
        });
        assert_eq!(r.is_ok(), ok, "{minutes}");
    }
    // A record written before the field existed reads as 10 minutes.
    let old: ExitCheckSetting = serde_json::from_value(serde_json::json!({
        "mode": "follow_domain",
        "domain": "home.example.net"
    }))
    .unwrap();
    assert_eq!(
        old.mode,
        ExitCheckMode::FollowDomain {
            domain: "home.example.net".into(),
            grace_minutes: crate::DEFAULT_GRACE_MINUTES,
        }
    );
    set(ExitCheckMode::Fixed {
        exits: vec!["203.0.113.7".into(), "198.51.100.0/24".into()],
    })
    .unwrap();
}

#[test]
fn changing_the_exit_check_clears_the_memory_only_when_it_changes() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store.add_lines(vec![ss("a", 1, "fake-1")]).unwrap();
    let id = &ids[0];
    let mem = LineMemory {
        learned_ip: Some("203.0.113.9".into()),
        learned_at: Some(Timestamp(T0)),
        ..LineMemory::default()
    };
    let learn = ExitCheckSetting::default();
    let relay = ExitCheckSetting {
        via_relay: true,
        ..ExitCheckSetting::default()
    };
    let fixed = |exits: &[&str]| ExitCheckSetting {
        mode: ExitCheckMode::Fixed {
            exits: exits.iter().map(|e| (*e).to_owned()).collect(),
        },
        via_relay: false,
    };
    let domain = |d: &str| ExitCheckSetting {
        mode: ExitCheckMode::FollowDomain {
            domain: d.into(),
            grace_minutes: 10,
        },
        via_relay: false,
    };
    // Each step really changes the setting (mode, exits, domain or relay flag).
    let steps = [
        relay.clone(),
        learn.clone(),
        fixed(&["203.0.113.1"]),
        fixed(&["203.0.113.2"]),
        domain("home.example.net"),
        domain("other.example.net"),
    ];
    for setting in steps {
        store.save_line_memory(id, &mem).unwrap();
        // An identical setting keeps the memory.
        let current = store.line(id).unwrap().exit_check;
        store.set_exit_check(id, &current).unwrap();
        assert_eq!(store.line_memory(id), mem);
        store.set_exit_check(id, &setting).unwrap();
        assert_eq!(store.line_memory(id), LineMemory::default(), "{setting:?}");
        let file = std::fs::read_to_string(path(dir.path(), FileKind::Memory)).unwrap();
        assert!(!file.contains("203.0.113.9"), "{setting:?}: {file}");
    }
    // The domain is compared after normalisation: different case is the same setting.
    store.save_line_memory(id, &mem).unwrap();
    store
        .set_exit_check(id, &domain("Other.Example.NET"))
        .unwrap();
    assert_eq!(store.line_memory(id), mem);
    // Re-import of the same line keeps it, as does reopening.
    store.replace_line(id, ss("a", 1, "fake-2")).unwrap();
    assert_eq!(store.line_memory(id), mem);
    drop(store);
    let (store, _) = open(dir.path());
    assert_eq!(store.line_memory(id), mem);
}

#[test]
fn preferences_revision_conflict_and_persistence() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let snap = store.preferences();
    assert_eq!(snap.revision, 0);
    assert_eq!(snap.troubleshoot_until, None);
    assert_eq!(snap.preferences.theme, crate::Theme::System);
    assert!(snap.preferences.close_to_tray);
    assert!(!snap.preferences.hide_after_connect);
    let mut p = snap.preferences.clone();
    p.switch_mode = SwitchMode::Restart;
    p.theme = crate::Theme::Dark;
    p.hide_after_connect = true;
    assert_eq!(store.set_preferences(Some(0), p.clone()).unwrap(), 1);
    assert_eq!(
        store.set_preferences(Some(0), p.clone()),
        Err(StoreError::Conflict)
    );
    assert_eq!(store.set_preferences(None, p.clone()).unwrap(), 1); // unchanged
    let until = Timestamp(T0 + 3_600_000);
    assert_eq!(store.set_troubleshoot_until(Some(until)).unwrap(), 2);
    assert_eq!(store.set_troubleshoot_until(Some(until)).unwrap(), 2);
    assert!(matches!(
        store.set_troubleshoot_until(Some(Timestamp(-1))),
        Err(StoreError::Invalid(_))
    ));
    drop(store);
    let (store, _) = open(dir.path());
    let snap = store.preferences();
    assert_eq!(snap.revision, 2);
    assert_eq!(snap.preferences, p);
    assert_eq!(snap.troubleshoot_until, Some(until));
    let text = std::fs::read_to_string(path(dir.path(), FileKind::Preferences)).unwrap();
    for field in [
        "\"theme\":\"dark\"",
        "\"hide_after_connect\":true",
        "\"switch_mode\":\"restart\"",
        "\"troubleshoot_until\":",
    ] {
        assert!(text.contains(field), "{field}: {text}");
    }
    store.set_troubleshoot_until(None).unwrap();
    assert_eq!(store.preferences().troubleshoot_until, None);
}

#[test]
fn routing_has_its_own_revision() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![ss("a", 1, "fake-1"), ss("b", 2, "fake-2")])
        .unwrap();
    let r0 = store.routing();
    assert_eq!(r0.revision, 0);
    let routing = Routing {
        direct_programs: vec!["d.exe".into()],
        program_lines: vec![ProgramLine {
            program: "p.exe".into(),
            line_id: ids[0].clone(),
        }],
    };
    let lines_rev = store.revision();
    assert_eq!(store.set_routing(Some(0), routing.clone()).unwrap(), 1);
    assert_eq!(
        store.revision(),
        lines_rev,
        "routing does not move the line list"
    );
    assert_eq!(
        store.set_routing(Some(0), Routing::default()),
        Err(StoreError::Conflict)
    );
    assert_eq!(store.set_routing(Some(1), routing.clone()).unwrap(), 1); // unchanged
    // Line changes leave the routing revision alone ...
    store.rename_line(&ids[0], "renamed").unwrap();
    store.set_pinned(&ids[1], true).unwrap();
    store.remove_lines(&[ids[1].clone()]).unwrap();
    assert_eq!(store.routing().revision, 1);
    // ... unless removing a line clears an assignment.
    store.remove_lines(&[ids[0].clone()]).unwrap();
    let r = store.routing();
    assert_eq!(r.revision, 2);
    assert!(r.routing.program_lines.is_empty());
    assert_eq!(r.routing.direct_programs, vec!["d.exe".to_owned()]);
    drop(store);
    let (store, _) = open(dir.path());
    assert_eq!(store.routing().revision, 2);
}
#[test]
fn unknown_preference_fields_are_preserved() {
    let dir = tempdir();
    std::fs::write(
        path(dir.path(), FileKind::Preferences),
        r#"{"format":1,"revision":4,"preferences":{"close_to_tray":false,"future_option":{"level":3},"accent":"teal","theme":"dark"}}"#,
    )
    .unwrap();
    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    let snap = store.preferences();
    assert!(!snap.preferences.close_to_tray);
    assert_eq!(
        snap.preferences.unknown_fields().collect::<Vec<_>>(),
        vec!["accent", "future_option"]
    );
    // A caller that builds preferences from scratch still cannot drop them.
    let p = crate::Preferences {
        launch_at_login: true,
        ..crate::Preferences::default()
    };
    assert!(p.unknown.is_empty());
    assert_eq!(store.set_preferences(Some(4), p).unwrap(), 5);
    let text = std::fs::read_to_string(path(dir.path(), FileKind::Preferences)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["preferences"]["future_option"]["level"], 3);
    assert_eq!(v["preferences"]["accent"], "teal");
    // `theme` is a known field: the caller's value wins.
    assert_eq!(v["preferences"]["theme"], "system");
    assert_eq!(v["preferences"]["launch_at_login"], true);
    assert_eq!(v["format"], 1);
}

#[test]
fn memory_through_the_engine_trait() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store.add_lines(vec![ss("a", 1, "fake-1")]).unwrap();
    let engine_id = LineId::new(ids[0].as_str());
    let mem = LineMemory {
        learned_ip: Some("203.0.113.9".into()),
        learned_at: Some(Timestamp(T0)),
        ..LineMemory::default()
    };
    let as_trait: &dyn LineMemoryStore = &store;
    assert_eq!(as_trait.load(&engine_id), LineMemory::default());
    as_trait.save(&engine_id, &mem);
    assert_eq!(as_trait.load(&engine_id), mem);
    assert!(store.take_memory_error().is_none());
    as_trait.save(&LineId::new("NOT VALID"), &mem);
    assert_eq!(store.take_memory_error(), Some(StoreError::LineNotFound));
    as_trait.save(&LineId::new("unknownline"), &mem);
    assert_eq!(store.take_memory_error(), Some(StoreError::LineNotFound));
    let huge = LineMemory {
        learned_ip: Some("x".repeat(65)),
        ..LineMemory::default()
    };
    assert!(matches!(
        store.save_line_memory(&ids[0], &huge),
        Err(StoreError::Invalid(_))
    ));
    drop(store);
    let (store, _) = open(dir.path());
    assert_eq!(store.line_memory(&ids[0]), mem);
    store.clear_line_memory(&ids[0]).unwrap();
    drop(store);
    let (store, _) = open(dir.path());
    assert_eq!(store.line_memory(&ids[0]), LineMemory::default());
}

#[test]
fn label_key_is_generated_once() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    assert!(!path(dir.path(), FileKind::LabelKey).exists());
    let key = store.label_key().unwrap();
    assert!(path(dir.path(), FileKind::LabelKey).exists());
    let mut expected = [0u8; 32];
    // The store drew 32 bytes from a fresh generator with the same seed.
    SeqRandom::new(1).fill(&mut expected).unwrap();
    assert_eq!(key.expose(), &expected);
    assert_eq!(store.label_key().unwrap(), key);
    drop(store);
    let (store, _) = open_seeded(dir.path(), 77);
    assert_eq!(store.label_key().unwrap(), key);
    assert!(store.take_notices().is_empty());
}

#[test]
fn second_instance_is_refused() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    assert!(matches!(
        Store::open(dir.path(), options(&clock(), 2)),
        Err(StoreError::AlreadyInUse)
    ));
    assert_eq!(
        StoreError::AlreadyInUse.to_string(),
        "数据目录正被另一个轻舟服务实例使用"
    );
    drop(store);
    let (_again, _) = open(dir.path());
}

#[test]
fn store_is_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let store = std::sync::Arc::new(store);
    let handles: Vec<_> = (0..4u8)
        .map(|t| {
            let s = std::sync::Arc::clone(&store);
            std::thread::spawn(move || {
                for i in 0..3u8 {
                    s.add_lines(vec![ss(&format!("t{t}-{i}"), t * 10 + i + 1, "fake-p")])
                        .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(store.lines().len(), 12);
    assert_eq!(store.revision(), 12);
    let (bags, _) = secrets_on_disk(dir.path());
    assert_eq!(bags.len(), 12);
}

// Generated ids always leave room for the "exit-" prefix within the 48-character tag limit.
const _: () = assert!("exit-".len() + crate::ID_LEN <= 48);

#[test]
fn generated_ids_fit_every_id_rule() {
    let dir = tempdir();
    let (store, _) = open_seeded(dir.path(), 12345);
    let ids = store
        .add_lines((1..=20).map(|i| ss("x", i, "fake")).collect())
        .unwrap();
    let sub = store.add_subscription("s", sub_url("fake-token")).unwrap();
    let mut all: Vec<&str> = ids.iter().map(NodeId::as_str).collect();
    all.push(sub.as_str());
    let mut unique = all.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), all.len());
    for id in all {
        assert_eq!(id.len(), crate::ID_LEN);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        assert!(qz_node::OutboundTag::new(id).is_ok());
        // What `qz_config::line_tag` makes of it (that crate is not a dependency; its rules are
        // restated here): "exit-" + id, at most 48 characters, no trailing "-" or "-tls", not
        // a reserved tag.
        let tag = format!("exit-{id}");
        assert!(tag.len() <= 48);
        assert!(!id.contains('-') && !id.contains('_'));
        assert!(!tag.ends_with('-') && !tag.ends_with("-tls"));
        assert!(!["exit", "direct", "tun-in", "dns-remote", "dns-cn"].contains(&tag.as_str()));
        // The id itself is not one of the reserved tags either (`line_tag` refuses them too).
        assert!(!crate::RESERVED_LINE_IDS.contains(&id));
        assert!(crate::line_id_usable(id));
    }
}

#[test]
fn several_line_settings_are_set_in_one_commit_or_not_at_all() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![ss("a", 30, "fake-a"), ss("b", 31, "fake-b")])
        .unwrap();
    let rev = store.revision();
    let fixed = ExitCheckSetting {
        mode: ExitCheckMode::Fixed {
            exits: vec!["203.0.113.30".into()],
        },
        via_relay: true,
    };
    store
        .set_line_settings(&[
            (
                ids[0].clone(),
                crate::model::LineSettings {
                    pinned: Some(true),
                    name: Some("  改名 ".into()),
                    exit_check: Some(fixed.clone()),
                },
            ),
            (
                ids[1].clone(),
                crate::model::LineSettings {
                    pinned: Some(false),
                    ..Default::default()
                },
            ),
        ])
        .unwrap();
    assert_eq!(store.revision(), rev + 1, "one commit");
    let a = store.line(&ids[0]).unwrap();
    assert!(a.pinned);
    assert_eq!(a.name(), "改名");
    assert_eq!(a.exit_check, fixed);
    // Unchanged settings write nothing.
    store
        .set_line_settings(&[(
            ids[1].clone(),
            crate::model::LineSettings {
                pinned: Some(false),
                ..Default::default()
            },
        )])
        .unwrap();
    assert_eq!(store.revision(), rev + 1);
    // One bad item: nothing is written.
    let missing = NodeId::parse("zzzzzzzzzzzz").unwrap();
    assert!(
        store
            .set_line_settings(&[
                (
                    ids[1].clone(),
                    crate::model::LineSettings {
                        pinned: Some(true),
                        ..Default::default()
                    },
                ),
                (missing, crate::model::LineSettings::default()),
            ])
            .is_err()
    );
    assert!(!store.line(&ids[1]).unwrap().pinned);
    assert_eq!(store.revision(), rev + 1);
}

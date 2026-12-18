//! Damaged, missing, inconsistent and newer files.

use std::os::windows::fs::OpenOptionsExt;

use qz_engine::time::Timestamp;
use qz_engine::verify::LineMemory;
use qz_node::NodeId;

use super::*;
use crate::error::StoreError;
use crate::model::{ProgramLine, Routing};

const STAMP: &str = "20261216T080000Z";

fn refused_text() -> String {
    StoreError::NewerFormat(FileKind::Lines).to_string()
}

/// A directory with two manual lines, a subscription with one line, memory and a label key.
fn populated() -> (tempfile::TempDir, Vec<NodeId>) {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![ss("a", 1, "fake-a"), ss("b", 2, "fake-b")])
        .unwrap();
    let sub = store.add_subscription("s", sub_url("fake-token")).unwrap();
    store
        .replace_subscription_lines(&sub, vec![ss("s1", 101, "fake-s1")])
        .unwrap();
    store
        .save_line_memory(
            &ids[0],
            &LineMemory {
                learned_ip: Some("203.0.113.4".into()),
                ..LineMemory::default()
            },
        )
        .unwrap();
    store.label_key().unwrap();
    (dir, ids)
}

#[test]
fn missing_secrets_leave_lines_incomplete_until_reimported() {
    let (dir, ids) = populated();
    std::fs::remove_file(path(dir.path(), FileKind::Secrets)).unwrap();
    let (store, notices) = open(dir.path());
    assert!(
        has_notice(&notices, NoticeCode::IncompleteLines),
        "{notices:?}"
    );
    assert!(
        has_notice(&notices, NoticeCode::IncompleteSubscriptions),
        "{notices:?}"
    );
    let lines = store.lines();
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().all(|l| l.status == LineStatus::MissingSecrets));
    assert_eq!(store.node(&ids[0]), Err(StoreError::SecretMissing));
    let sub = &store.subscriptions()[0];
    assert!(!sub.has_url);
    assert_eq!(sub.host, None);
    assert_eq!(
        store.subscription_url(&sub.id),
        Err(StoreError::SecretMissing)
    );

    // Re-import and re-entering the URL restore them; the subscription refresh restores its line.
    store.replace_line(&ids[0], ss("a", 1, "fake-a")).unwrap();
    assert_eq!(store.line(&ids[0]).unwrap().status, LineStatus::Ready);
    store
        .set_subscription_url(&sub.id, sub_url("fake-token"))
        .unwrap();
    let outcome = store
        .replace_subscription_lines(&sub.id, vec![ss("s1", 101, "fake-s1")])
        .unwrap();
    assert_eq!(outcome.updated.len(), 1);
    assert_eq!(store.line(&ids[0]).unwrap().profile.name.as_str(), "a");
    assert_eq!(
        store.line_memory(&ids[0]).learned_ip.as_deref(),
        Some("203.0.113.4")
    );
    drop(store);
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::IncompleteLines)); // line b is still incomplete
    assert_eq!(
        store.line(&ids[1]).unwrap().status,
        LineStatus::MissingSecrets
    );
    assert_eq!(store.line(&ids[0]).unwrap().status, LineStatus::Ready);
}

#[test]
fn damaged_secrets_are_renamed_aside() {
    let (dir, ids) = populated();
    let secrets = path(dir.path(), FileKind::Secrets);
    let mut bytes = std::fs::read(&secrets).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x55;
    std::fs::write(&secrets, &bytes).unwrap();
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::FileReset), "{notices:?}");
    assert!(has_notice(&notices, NoticeCode::IncompleteLines));
    assert_eq!(
        files_starting_with(dir.path(), "secrets.bin."),
        vec![format!("secrets.bin.corrupt-{STAMP}")]
    );
    assert!(!secrets.exists());
    assert_eq!(
        store.line(&ids[0]).unwrap().status,
        LineStatus::MissingSecrets
    );
    // The preserved copy is the damaged original.
    let kept = std::fs::read(dir.path().join(format!("secrets.bin.corrupt-{STAMP}"))).unwrap();
    assert_eq!(kept, bytes);
}

#[test]
fn undecryptable_secrets_are_renamed_aside() {
    let (dir, ids) = populated();
    // Intact framing, but sealed with other DPAPI entropy: DPAPI refuses it.
    qz_winsys::sealed::seal_to_file(
        &path(dir.path(), FileKind::Secrets),
        br#"{"format":1}"#,
        Scope::CurrentUser,
        Some(b"some other entropy"),
    )
    .unwrap();
    let (store, notices) = open(dir.path());
    assert!(
        has_notice(&notices, NoticeCode::FileUnreadable),
        "{notices:?}"
    );
    assert_eq!(
        files_starting_with(dir.path(), "secrets.bin."),
        vec![format!("secrets.bin.unreadable-{STAMP}")]
    );
    assert_eq!(
        store.line(&ids[0]).unwrap().status,
        LineStatus::MissingSecrets
    );
}

#[test]
fn damaged_lines_file_sets_secrets_aside() {
    let (dir, _) = populated();
    std::fs::write(
        path(dir.path(), FileKind::Lines),
        b"{\"format\":1,\"revision\":",
    )
    .unwrap();
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::FileReset), "{notices:?}");
    assert!(
        has_notice(&notices, NoticeCode::SecretsSetAside),
        "{notices:?}"
    );
    assert!(store.lines().is_empty());
    assert!(store.subscriptions().is_empty());
    assert_eq!(
        files_starting_with(dir.path(), "lines.json."),
        vec![format!("lines.json.corrupt-{STAMP}")]
    );
    assert_eq!(
        files_starting_with(dir.path(), "secrets.bin."),
        vec![format!("secrets.bin.set-aside-{STAMP}")]
    );
    // Memory of lines that no longer exist is dropped; other files are untouched.
    assert_eq!(
        store.line_memory(&NodeId::parse("anything").unwrap()),
        LineMemory::default()
    );
    store.add_lines(vec![ss("new", 9, "fake-new")]).unwrap();
    assert_all_ready(&store);
}

#[test]
fn missing_lines_file_sets_nonempty_secrets_aside() {
    let (dir, _) = populated();
    std::fs::remove_file(path(dir.path(), FileKind::Lines)).unwrap();
    let (store, notices) = open(dir.path());
    assert!(
        has_notice(&notices, NoticeCode::SecretsSetAside),
        "{notices:?}"
    );
    assert!(store.lines().is_empty());
    assert_eq!(files_starting_with(dir.path(), "secrets.bin.").len(), 1);
}

#[test]
fn structurally_invalid_lines_file_counts_as_damaged() {
    let (dir, _) = populated();
    let p = path(dir.path(), FileKind::Lines);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    let first = v["lines"][0].clone();
    v["lines"].as_array_mut().unwrap().push(first); // duplicate id
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::FileReset), "{notices:?}");
    assert!(store.lines().is_empty());
}

#[test]
fn oversized_lines_file_counts_as_damaged() {
    let dir = tempdir();
    let mut big = b"{\"format\":1,\"revision\":0,\"pad\":\"".to_vec();
    big.resize(crate::limits::MAX_LINES_FILE_BYTES + 10, b'x');
    std::fs::write(path(dir.path(), FileKind::Lines), &big).unwrap();
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::FileReset), "{notices:?}");
    assert!(store.lines().is_empty());
    assert_eq!(files_starting_with(dir.path(), "lines.json.").len(), 1);
}

#[test]
fn dangling_references_are_repaired() {
    let (dir, ids) = populated();
    let p = path(dir.path(), FileKind::Lines);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["selected"] = "gonegonegone".into();
    v["routing"]["program_lines"] = serde_json::json!([
        {"program": "x.exe", "line_id": "gonegonegone"},
        {"program": "y.exe", "line_id": ids[0].as_str()}
    ]);
    v["subscriptions"] = serde_json::json!([]); // the subscription's line becomes manual
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let (store, notices) = open(dir.path());
    let n = notices
        .iter()
        .find(|n| n.code == NoticeCode::DanglingRemoved)
        .unwrap();
    assert!(n.message.contains('3'), "{}", n.message);
    assert_eq!(store.selected_line(), None);
    assert_eq!(
        store.routing().routing,
        Routing {
            direct_programs: vec![],
            program_lines: vec![ProgramLine {
                program: "y.exe".into(),
                line_id: ids[0].clone()
            }]
        }
    );
    assert!(store.lines().iter().all(|l| l.subscription().is_none()));
    // The orphaned URL is dropped at the next secrets write.
    store.add_lines(vec![ss("c", 3, "fake-c")]).unwrap();
    assert!(secrets_on_disk(dir.path()).1.is_empty());
}

#[test]
fn ipv6_fixed_exits_in_a_stored_file_are_dropped() {
    let (dir, ids) = populated();
    let p = path(dir.path(), FileKind::Lines);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["lines"][0]["exit_check"] = serde_json::json!({
        "mode": "fixed", "exits": ["2001:db8::1", "203.0.113.7"], "via_relay": true
    });
    v["lines"][1]["exit_check"] = serde_json::json!({
        "mode": "fixed", "exits": ["2001:db8::/32"], "via_relay": false
    });
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let (store, notices) = open(dir.path());
    let n = notices
        .iter()
        .find(|n| n.code == NoticeCode::ExitChecksRepaired)
        .unwrap();
    assert!(
        n.message.contains('2') && n.message.contains("IPv6"),
        "{}",
        n.message
    );
    assert_eq!(
        store.line(&ids[0]).unwrap().exit_check,
        crate::ExitCheckSetting {
            mode: crate::ExitCheckMode::Fixed {
                exits: vec!["203.0.113.7".into()]
            },
            via_relay: true,
        }
    );
    assert_eq!(
        store.line(&ids[1]).unwrap().exit_check,
        crate::ExitCheckSetting::default()
    );
    // The repair is written back with the next change of the line library.
    store.select_line(Some(&ids[0])).unwrap();
    drop(store);
    let (_store, notices) = open(dir.path());
    assert!(
        !has_notice(&notices, NoticeCode::ExitChecksRepaired),
        "{notices:?}"
    );
}

#[test]
fn lines_with_unusable_ids_are_kept_but_unusable() {
    let (dir, ids) = populated();
    let p = path(dir.path(), FileKind::Lines);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    // populated(): lines a, b (manual) and s1 (subscription), in that order.
    v["lines"][0]["profile"]["id"] = "ABC".into(); // not even a NodeId
    v["lines"][1]["profile"]["id"] = "direct".into(); // reserved tag
    v["lines"][2]["profile"]["id"] = "my_line".into(); // underscore
    v["selected"] = "ABC".into();
    v["routing"]["program_lines"] = serde_json::json!([
        {"program": "a.exe", "line_id": "ABC"},
        {"program": "b.exe", "line_id": "direct"},
    ]);
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    // Memory under the old key "ABC" must not make memory.json count as damaged either.
    std::fs::write(
        path(dir.path(), FileKind::Memory),
        r#"{"format":1,"lines":{"ABC":{"learned_ip":"203.0.113.4"},"direct":{"learned_ip":"203.0.113.5"}}}"#,
    )
    .unwrap();

    let (store, notices) = open(dir.path());
    assert!(!has_notice(&notices, NoticeCode::FileReset), "{notices:?}");
    let n = notices
        .iter()
        .find(|n| n.code == NoticeCode::InvalidLineIds)
        .unwrap();
    assert!(
        n.message.contains('3') && n.message.contains("只能删除"),
        "{}",
        n.message
    );
    assert!(
        has_notice(&notices, NoticeCode::DanglingRemoved),
        "{notices:?}"
    );

    let lines = store.lines();
    assert_eq!(lines.len(), 3);
    let ids_now: Vec<&str> = lines.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids_now, vec!["invalid-id-1", "direct", "my_line"]);
    for line in &lines {
        match &line.status {
            LineStatus::Invalid(m) => assert!(m.contains("线路编号不合法"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(store.node(&line.id), Err(StoreError::Unusable(_))));
        assert!(matches!(
            store.select_line(Some(&line.id)),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            store.set_routing(
                None,
                Routing {
                    direct_programs: vec![],
                    program_lines: vec![ProgramLine {
                        program: "x.exe".into(),
                        line_id: line.id.clone(),
                    }],
                }
            ),
            Err(StoreError::Invalid(_))
        ));
    }
    // Memory under a key that is not an id is dropped; under an existing (if unusable) id it is
    // kept with its line and goes away when the line is removed.
    assert_eq!(store.line_memory(&lines[0].id), LineMemory::default());
    assert_eq!(
        store.line_memory(&lines[1].id).learned_ip.as_deref(),
        Some("203.0.113.5")
    );
    assert_eq!(store.selected_line(), None);
    assert!(store.routing().routing.program_lines.is_empty());
    assert_eq!(store.lines()[0].name(), "a");

    // A subscription refresh replaces its unusable line with a fresh one.
    let sub = store.subscriptions()[0].id.clone();
    let outcome = store
        .replace_subscription_lines(&sub, vec![ss("s1", 101, "fake-s1")])
        .unwrap();
    assert_eq!(outcome.added.len(), 1);
    assert_eq!(outcome.removal.removed_lines, vec![lines[2].id.clone()]);
    assert_eq!(
        store.line(&outcome.added[0]).unwrap().status,
        LineStatus::Ready
    );

    // They can be removed.
    store
        .remove_lines(&[lines[0].id.clone(), lines[1].id.clone()])
        .unwrap();
    assert_eq!(store.lines().len(), 1);
    drop(store);
    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    assert_all_ready(&store);
    let _ = ids;
}

#[test]
fn secrets_under_unrepresentable_ids_are_skipped() {
    let bytes = br#"{"format":1,"lines":[{"id":"ABC","rev":1,"bag":{"password":"fake"}},{"id":"good","rev":2,"bag":{"password":"fake"}}],"subscriptions":[]}"#;
    let crate::files::Decoded::Ok(s) = crate::files::Secrets::decode(bytes) else {
        panic!("must decode");
    };
    assert_eq!(s.lines.len(), 1);
    assert!(s.lines.contains_key(&(NodeId::parse("good").unwrap(), 2)));
}

#[test]
fn newer_line_library_is_never_written() {
    let (dir, ids) = populated();
    let p = path(dir.path(), FileKind::Lines);
    let newer = br#"{"format":2,"revision":9,"lines":"a shape this version does not know"}"#;
    std::fs::write(&p, newer).unwrap();
    let secrets_before = std::fs::read(path(dir.path(), FileKind::Secrets)).unwrap();
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::NewerFormat), "{notices:?}");
    for n in &notices {
        assert!(n.message.contains("更新到最新版本"), "{}", n.message);
        assert!(!n.message.contains("删除"), "{}", n.message);
    }
    assert!(!refused_text().contains("删除"));
    assert!(store.lines().is_empty());
    let refused = StoreError::NewerFormat(FileKind::Lines);
    assert_eq!(
        store.add_lines(vec![ss("x", 5, "fake-x")]),
        Err(refused.clone())
    );
    assert_eq!(store.rename_line(&ids[0], "x"), Err(refused.clone()));
    assert_eq!(store.select_line(None), Err(refused.clone()));
    assert_eq!(
        store.add_subscription("s", sub_url("fake")),
        Err(refused.clone())
    );
    assert_eq!(store.set_routing(None, Routing::default()), Err(refused));
    // Preferences are a separate file and stay writable.
    store
        .set_preferences(
            None,
            crate::Preferences {
                launch_at_login: true,
                ..crate::Preferences::default()
            },
        )
        .unwrap();
    drop(store);
    assert_eq!(std::fs::read(&p).unwrap(), newer);
    assert_eq!(
        std::fs::read(path(dir.path(), FileKind::Secrets)).unwrap(),
        secrets_before
    );
    assert!(files_starting_with(dir.path(), "lines.json.").is_empty());
    assert!(files_starting_with(dir.path(), "secrets.bin.").is_empty());
    assert!(
        StoreError::NewerFormat(FileKind::Lines)
            .to_string()
            .contains("更新到最新版本")
    );
}

#[test]
fn newer_secrets_block_the_line_library_too() {
    let (dir, ids) = populated();
    let secrets = path(dir.path(), FileKind::Secrets);
    qz_winsys::sealed::seal_to_file(
        &secrets,
        br#"{"format":7,"whatever":[]}"#,
        Scope::CurrentUser,
        Some(crate::fsio::entropy(FileKind::Secrets)),
    )
    .unwrap();
    let before = std::fs::read(&secrets).unwrap();
    let lines_before = std::fs::read(path(dir.path(), FileKind::Lines)).unwrap();
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::NewerFormat), "{notices:?}");
    // Lines are visible (read-only) but have no secrets here.
    assert_eq!(store.lines().len(), 3);
    assert_eq!(
        store.line(&ids[0]).unwrap().status,
        LineStatus::MissingSecrets
    );
    assert_eq!(
        store.remove_lines(&[ids[0].clone()]),
        Err(StoreError::NewerFormat(FileKind::Lines))
    );
    assert_eq!(
        store.replace_line(&ids[0], ss("a", 1, "fake-a")),
        Err(StoreError::NewerFormat(FileKind::Lines))
    );
    drop(store);
    assert_eq!(std::fs::read(&secrets).unwrap(), before);
    assert_eq!(
        std::fs::read(path(dir.path(), FileKind::Lines)).unwrap(),
        lines_before
    );
}

#[test]
fn newer_preferences_memory_and_label_key_are_never_written() {
    let (dir, ids) = populated();
    let prefs = br#"{"format":3,"revision":1}"#;
    let memory = br#"{"format":2}"#;
    std::fs::write(path(dir.path(), FileKind::Preferences), prefs).unwrap();
    std::fs::write(path(dir.path(), FileKind::Memory), memory).unwrap();
    let mut label = b"QZLK\x09".to_vec();
    label.extend_from_slice(&[7u8; 32]);
    qz_winsys::sealed::seal_to_file(
        &path(dir.path(), FileKind::LabelKey),
        &label,
        Scope::CurrentUser,
        Some(crate::fsio::entropy(FileKind::LabelKey)),
    )
    .unwrap();
    let label_before = std::fs::read(path(dir.path(), FileKind::LabelKey)).unwrap();
    let (store, notices) = open(dir.path());
    assert_eq!(
        notices
            .iter()
            .filter(|n| n.code == NoticeCode::NewerFormat)
            .count(),
        2,
        "{notices:?}"
    );
    assert_eq!(
        store.set_preferences(None, crate::Preferences::default()),
        Err(StoreError::NewerFormat(FileKind::Preferences))
    );
    assert_eq!(
        store.save_line_memory(&ids[0], &LineMemory::default()),
        Err(StoreError::NewerFormat(FileKind::Memory))
    );
    assert_eq!(
        store.label_key(),
        Err(StoreError::NewerFormat(FileKind::LabelKey))
    );
    assert_eq!(
        store.label_key(),
        Err(StoreError::NewerFormat(FileKind::LabelKey))
    );
    // Removing a line skips purging the blocked memory file instead of failing.
    store.remove_lines(&[ids[0].clone()]).unwrap();
    drop(store);
    assert_eq!(
        std::fs::read(path(dir.path(), FileKind::Preferences)).unwrap(),
        prefs
    );
    assert_eq!(
        std::fs::read(path(dir.path(), FileKind::Memory)).unwrap(),
        memory
    );
    assert_eq!(
        std::fs::read(path(dir.path(), FileKind::LabelKey)).unwrap(),
        label_before
    );
}

#[test]
fn damaged_preferences_memory_and_label_key_are_reset() {
    let (dir, ids) = populated();
    let (store, _) = open(dir.path());
    let old_key = store.label_key().unwrap();
    drop(store);
    std::fs::write(
        path(dir.path(), FileKind::Preferences),
        b"\xff\xfe not json",
    )
    .unwrap();
    std::fs::write(
        path(dir.path(), FileKind::Memory),
        br#"{"format":1,"lines":5}"#,
    )
    .unwrap();
    std::fs::write(path(dir.path(), FileKind::LabelKey), b"QZSF garbage").unwrap();
    let (store, notices) = open_seeded(dir.path(), 4242);
    assert_eq!(
        notices
            .iter()
            .filter(|n| n.code == NoticeCode::FileReset)
            .count(),
        2,
        "{notices:?}"
    );
    assert_eq!(store.preferences().revision, 0);
    assert_eq!(store.line_memory(&ids[0]), LineMemory::default());
    let new_key = store.label_key().unwrap();
    assert_ne!(new_key, old_key);
    let later = store.take_notices();
    assert!(has_notice(&later, NoticeCode::FileReset), "{later:?}");
    for name in [
        "prefs.json.corrupt-",
        "memory.json.corrupt-",
        "labelkey.bin.corrupt-",
    ] {
        assert_eq!(files_starting_with(dir.path(), name).len(), 1, "{name}");
    }
    drop(store);
    let (store, _) = open(dir.path());
    assert_eq!(store.label_key().unwrap(), new_key);
}

#[test]
fn memory_of_unknown_lines_and_bad_entries_is_dropped() {
    let (dir, ids) = populated();
    let text = format!(
        r#"{{"format":1,"lines":{{"{}":{{"learned_ip":"203.0.113.8"}},"strangerline":{{"learned_ip":"203.0.113.9"}},"{}":{{"learned_ip":"{}"}}}}}}"#,
        ids[0].as_str(),
        ids[1].as_str(),
        "x".repeat(100)
    );
    std::fs::write(path(dir.path(), FileKind::Memory), text).unwrap();
    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(
        store.line_memory(&ids[0]).learned_ip.as_deref(),
        Some("203.0.113.8")
    );
    assert_eq!(store.line_memory(&ids[1]), LineMemory::default());
}

#[test]
fn leftover_temporary_files_are_removed() {
    let (dir, _) = populated();
    let leftovers = [
        ".lines.json.4242-0.tmp",
        ".secrets.bin.17-3.tmp",
        ".memory.json.1-1.tmp",
    ];
    for name in leftovers {
        std::fs::write(dir.path().join(name), b"partial").unwrap();
    }
    std::fs::write(dir.path().join(".unrelated.tmp"), b"keep").unwrap();
    std::fs::write(dir.path().join("notes.txt"), b"keep").unwrap();
    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    for name in leftovers {
        assert!(!dir.path().join(name).exists(), "{name}");
    }
    assert!(dir.path().join(".unrelated.tmp").exists());
    assert!(dir.path().join("notes.txt").exists());
    assert_all_ready(&store);
}

#[test]
fn damaged_file_that_cannot_be_renamed_is_not_overwritten() {
    let (dir, _) = populated();
    let p = path(dir.path(), FileKind::Lines);
    std::fs::write(&p, b"garbage").unwrap();
    // Hold the file open without delete sharing: renaming it fails, reading still works.
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ
        .open(&p)
        .unwrap();
    let (store, notices) = open(dir.path());
    assert!(
        has_notice(&notices, NoticeCode::PreserveFailed),
        "{notices:?}"
    );
    assert_eq!(
        store.add_lines(vec![ss("x", 1, "fake")]),
        Err(StoreError::Unavailable(FileKind::Lines))
    );
    assert_eq!(
        store.select_line(None),
        Err(StoreError::Unavailable(FileKind::Lines))
    );
    drop(store);
    drop(holder);
    assert_eq!(std::fs::read(&p).unwrap(), b"garbage");
    // The secrets of the unreadable library were left alone as well.
    assert!(path(dir.path(), FileKind::Secrets).exists());
    // Once the file can be renamed, the next start recovers normally.
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::FileReset), "{notices:?}");
    assert!(
        has_notice(&notices, NoticeCode::SecretsSetAside),
        "{notices:?}"
    );
    store.add_lines(vec![ss("x", 1, "fake")]).unwrap();
}

#[test]
fn renamed_copies_never_replace_each_other() {
    let dir = tempdir();
    for round in 0..3 {
        std::fs::write(
            path(dir.path(), FileKind::Preferences),
            format!("bad {round}"),
        )
        .unwrap();
        let (_store, notices) = open(dir.path());
        assert!(has_notice(&notices, NoticeCode::FileReset));
    }
    assert_eq!(
        files_starting_with(dir.path(), "prefs.json."),
        vec![
            format!("prefs.json.corrupt-{STAMP}"),
            format!("prefs.json.corrupt-{STAMP}-1"),
            format!("prefs.json.corrupt-{STAMP}-2"),
        ]
    );
    let first = std::fs::read(dir.path().join(format!("prefs.json.corrupt-{STAMP}"))).unwrap();
    assert_eq!(first, b"bad 0");
}

#[test]
fn renamed_files_use_the_injected_clock() {
    let dir = tempdir();
    std::fs::write(path(dir.path(), FileKind::Memory), b"nope").unwrap();
    let clock = qz_engine::ManualClock::new(Timestamp(1_709_251_199_000));
    let (_store, _) = Store::open(dir.path(), options(&clock, 1)).unwrap();
    assert_eq!(
        files_starting_with(dir.path(), "memory.json."),
        vec!["memory.json.corrupt-20240229T235959Z".to_owned()]
    );
}

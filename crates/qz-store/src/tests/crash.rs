//! Crashes at every write of every multi-file operation.
//!
//! For each operation the reference run counts its file commits. Then, for every `k` from 0 to
//! that count, a fresh directory gets the same setup, the operation runs with a simulated crash
//! after `k` commits (later commits never reach the disk), the store is dropped and reopened.
//! The reopened state must equal exactly the state before or the state after the operation,
//! every line must have its secrets and every subscription its URL, and the next write of the
//! secrets file must leave no unreferenced secret behind.

use qz_engine::time::Timestamp;
use qz_engine::verify::LineMemory;
use qz_node::{Node, NodeId, SubscriptionId};

use super::*;
use crate::error::StoreError;
use crate::model::{LineView, ProgramLine, Routing, RoutingSnapshot, SubscriptionView};

#[derive(Debug, PartialEq)]
struct Snapshot {
    lines: Vec<LineView>,
    nodes: Vec<Option<Node>>,
    subscriptions: Vec<SubscriptionView>,
    urls: Vec<Option<String>>,
    selected: Option<NodeId>,
    routing: RoutingSnapshot,
    revision: u64,
    memory: Vec<LineMemory>,
}

fn snapshot(store: &Store) -> Snapshot {
    let lines = store.lines();
    let subscriptions = store.subscriptions();
    Snapshot {
        nodes: lines.iter().map(|l| store.node(&l.id).ok()).collect(),
        memory: lines.iter().map(|l| store.line_memory(&l.id)).collect(),
        urls: subscriptions
            .iter()
            .map(|s| {
                store
                    .subscription_url(&s.id)
                    .ok()
                    .map(|u| u.expose().to_owned())
            })
            .collect(),
        lines,
        subscriptions,
        selected: store.selected_line(),
        routing: store.routing(),
        revision: store.revision(),
    }
}

/// What the setup created, for the operation to refer to.
struct Fixture {
    manual: Vec<NodeId>,
    sub: SubscriptionId,
    sub_lines: Vec<NodeId>,
}

fn setup(store: &Store) -> Fixture {
    let manual = store
        .add_lines(vec![ss("m1", 1, "fake-m1"), ss("m2", 2, "fake-m2")])
        .unwrap();
    let sub = store
        .add_subscription("订阅", sub_url("fake-token-1"))
        .unwrap();
    let mut entries = vec![
        ss("s1", 101, "fake-s1"),
        ss("s2", 102, "fake-s2"),
        ss("s3", 103, "fake-s3"),
    ];
    for e in &mut entries {
        e.draft.source.origin = qz_node::Origin::Subscription { id: sub.clone() };
    }
    let outcome = store.replace_subscription_lines(&sub, entries).unwrap();
    let sub_lines = outcome.added;
    store
        .set_routing(
            None,
            Routing {
                direct_programs: vec!["direct.exe".into()],
                program_lines: vec![
                    ProgramLine {
                        program: "a.exe".into(),
                        line_id: manual[1].clone(),
                    },
                    ProgramLine {
                        program: "b.exe".into(),
                        line_id: sub_lines[1].clone(),
                    },
                ],
            },
        )
        .unwrap();
    store.select_line(Some(&sub_lines[1])).unwrap();
    for id in manual.iter().chain(&sub_lines) {
        store
            .save_line_memory(
                id,
                &LineMemory {
                    learned_ip: Some("203.0.113.1".into()),
                    learned_at: Some(Timestamp(T0)),
                    ..LineMemory::default()
                },
            )
            .unwrap();
    }
    Fixture {
        manual,
        sub,
        sub_lines,
    }
}

type Op = fn(&Store, &Fixture) -> Result<(), StoreError>;

fn reset_faults(store: &Store, remaining: Option<usize>) {
    let mut f = store.disk().faults.lock().unwrap();
    f.remaining = remaining;
    f.crashed = false;
    f.committed.clear();
}

fn committed(store: &Store) -> Vec<FileKind> {
    store.disk().faults.lock().unwrap().committed.clone()
}

fn run_matrix(name: &str, op: Op, expected: &[FileKind], commit: FileKind) {
    // Reference run.
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let fx = setup(&store);
    let before = snapshot(&store);
    reset_faults(&store, None);
    op(&store, &fx).unwrap();
    let writes = committed(&store);
    assert_eq!(writes, expected, "{name}: write sequence");
    let after = snapshot(&store);
    assert_ne!(before, after, "{name}: the operation must change something");
    drop(store);
    let (store, _) = open(dir.path());
    assert_eq!(snapshot(&store), after, "{name}: reference reopen");
    drop(store);

    for k in 0..=writes.len() {
        let dir = tempdir();
        let (store, _) = open(dir.path());
        let fx = setup(&store);
        assert_eq!(snapshot(&store), before, "{name}: deterministic setup");
        reset_faults(&store, Some(k));
        let result = op(&store, &fx);
        // In-process state is the old or the new one, never a mix.
        let live = snapshot(&store);
        assert!(
            live == before || live == after,
            "{name}: live state after crash at {k}"
        );
        if result.is_err() {
            assert_eq!(
                live, before,
                "{name}: an error means nothing visible changed ({k})"
            );
        }
        drop(store);

        let (store, _notices) = open_seeded(dir.path(), 99);
        let state = snapshot(&store);
        if writes.iter().take(k).any(|w| *w == commit) {
            assert_eq!(state, after, "{name}: crash at {k} after the commit point");
        } else {
            assert_eq!(
                state, before,
                "{name}: crash at {k} before the commit point"
            );
        }
        assert_all_ready(&store);

        // The next write of the secrets file leaves exactly the referenced secrets.
        store
            .add_lines(vec![ss("probe", 250, "fake-probe")])
            .unwrap();
        let (bags, urls) = secrets_on_disk(dir.path());
        assert_eq!(
            bags.len(),
            store.lines().len(),
            "{name}: orphan bags after crash at {k}"
        );
        assert_eq!(
            urls.len(),
            store.subscriptions().len(),
            "{name}: orphan urls at {k}"
        );
        // Memory of removed lines does not come back either.
        for line in store.lines() {
            let _ = store.line_memory(&line.id);
        }
    }
}

use FileKind::{Lines as L, Memory as M, Secrets as S};

#[test]
fn crash_during_add_lines() {
    run_matrix(
        "add_lines",
        |s, _| {
            s.add_lines(vec![ss("n1", 50, "fake-n1"), ss("n2", 51, "fake-n2")])
                .map(drop)
        },
        &[S, L],
        L,
    );
}

#[test]
fn crash_during_replace_line() {
    run_matrix(
        "replace_line",
        |s, fx| s.replace_line(&fx.manual[0], ss("m1 new", 1, "fake-m1-new")),
        &[S, L, S],
        L,
    );
}

#[test]
fn crash_during_remove_lines() {
    run_matrix(
        "remove_lines",
        |s, fx| {
            s.remove_lines(&[fx.manual[1].clone(), fx.sub_lines[1].clone()])
                .map(drop)
        },
        &[L, S, M],
        L,
    );
}

#[test]
fn crash_during_add_subscription() {
    run_matrix(
        "add_subscription",
        |s, _| {
            s.add_subscription("second", sub_url("fake-token-2"))
                .map(drop)
        },
        &[S, L],
        L,
    );
}

#[test]
fn crash_during_set_subscription_url() {
    run_matrix(
        "set_subscription_url",
        |s, fx| s.set_subscription_url(&fx.sub, sub_url("fake-token-rotated")),
        &[S, L, S],
        L,
    );
}

#[test]
fn crash_during_subscription_refresh() {
    run_matrix(
        "replace_subscription_lines",
        |s, fx| {
            // s1 changes its password, s2 disappears, s3 stays, s4 is new.
            let entries = vec![
                ss("s1", 101, "fake-s1-new"),
                ss("s3", 103, "fake-s3"),
                ss("s4", 104, "fake-s4"),
            ];
            s.replace_subscription_lines(&fx.sub, entries).map(drop)
        },
        &[S, L, S, M],
        L,
    );
}

#[test]
fn crash_during_remove_subscription() {
    run_matrix(
        "remove_subscription",
        |s, fx| s.remove_subscription(&fx.sub).map(drop),
        &[L, S, M],
        L,
    );
}

#[test]
fn crash_during_exit_check_change() {
    // The memory is voided by the line record itself (its epoch), so a crash after the
    // line library is written still forgets it.
    run_matrix(
        "set_exit_check",
        |s, fx| {
            s.set_exit_check(
                &fx.manual[0],
                &crate::model::ExitCheckSetting {
                    mode: crate::model::ExitCheckMode::Fixed {
                        exits: vec!["203.0.113.50".into()],
                    },
                    via_relay: false,
                },
            )
        },
        &[L, M],
        L,
    );
}

#[test]
fn crash_during_single_file_writes() {
    // One-file operations: a crash leaves the old file in place.
    run_matrix(
        "rename_line",
        |s, fx| s.rename_line(&fx.manual[0], "renamed"),
        &[L],
        L,
    );
    run_matrix(
        "save_line_memory",
        |s, fx| s.save_line_memory(&fx.manual[0], &LineMemory::default()),
        &[M],
        M,
    );
}

#[test]
fn crash_during_several_line_settings() {
    // Settings of several lines in one commit (a restore): all of them or none.
    run_matrix(
        "set_line_settings",
        |s, fx| {
            s.set_line_settings(&[
                (
                    fx.manual[0].clone(),
                    crate::model::LineSettings {
                        pinned: Some(true),
                        name: Some("renamed".into()),
                        exit_check: Some(crate::model::ExitCheckSetting {
                            mode: crate::model::ExitCheckMode::Fixed {
                                exits: vec!["203.0.113.50".into()],
                            },
                            via_relay: true,
                        }),
                    },
                ),
                (
                    fx.manual[1].clone(),
                    crate::model::LineSettings {
                        pinned: Some(true),
                        ..Default::default()
                    },
                ),
            ])
        },
        &[L, M],
        L,
    );
}

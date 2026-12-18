//! Last resolved addresses of line server names (`servers.json`).

use std::net::Ipv4Addr;

use super::*;

const A: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const B: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 8);

#[test]
fn addresses_survive_a_restart_and_follow_the_lines() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![
            ss_domain("a", "a.example.net", "fake-password-a"),
            ss_domain("b", "b.example.net", "fake-password-b"),
        ])
        .unwrap();
    store.save_server_address("a.example.net", A).unwrap();
    store.save_server_address("B.Example.Net", B).unwrap();
    // A name no line uses is not recorded.
    store.save_server_address("other.example.net", A).unwrap();
    assert_eq!(store.server_address_count(), 2);
    drop(store);

    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(store.server_address("a.example.net"), Some(A));
    assert_eq!(store.server_address("b.example.net"), Some(B));
    assert_eq!(store.server_address("other.example.net"), None);

    // Removing the line drops its record, on disk too.
    store.remove_lines(&ids[1..]).unwrap();
    assert_eq!(store.server_address("b.example.net"), None);
    drop(store);
    let text = std::fs::read_to_string(path(dir.path(), FileKind::Servers)).unwrap();
    assert!(!text.contains("b.example.net"));
    let (store, _) = open(dir.path());
    assert_eq!(store.server_address("a.example.net"), Some(A));
    assert_eq!(store.server_address_count(), 1);
}

#[test]
fn a_damaged_file_counts_as_no_records() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    store
        .add_lines(vec![ss_domain("a", "a.example.net", "fake-password-a")])
        .unwrap();
    store.save_server_address("a.example.net", A).unwrap();
    drop(store);
    std::fs::write(path(dir.path(), FileKind::Servers), b"{ not json").unwrap();
    let (store, notices) = open(dir.path());
    assert!(has_notice(&notices, NoticeCode::FileReset));
    assert_eq!(store.server_address("a.example.net"), None);
    // And it keeps working.
    store.save_server_address("a.example.net", B).unwrap();
    assert_eq!(store.server_address("a.example.net"), Some(B));
}

#[test]
fn records_that_no_longer_fit_are_dropped_when_loading() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    store
        .add_lines(vec![ss_domain("a", "a.example.net", "fake-password-a")])
        .unwrap();
    drop(store);
    // A hand edit: a name no line uses and a value that is not an address.
    std::fs::write(
        path(dir.path(), FileKind::Servers),
        br#"{"format":1,"servers":{"gone.example.net":{"ip":"203.0.113.9","at":1},"a.example.net":{"ip":"not-an-ip","at":1}}}"#,
    )
    .unwrap();
    let (store, _) = open(dir.path());
    assert_eq!(store.server_address_count(), 0);
}

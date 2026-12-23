//! Count and size limits.

use super::*;
use crate::SubscriptionUrl;
use crate::error::StoreError;
use crate::files::{Decoded, Secrets};
use crate::limits::{MAX_LINES, MAX_PROGRAMS, MAX_SUBSCRIPTIONS};
use crate::model::Routing;
use qz_node::{NodeId, SecretBag, SecretSlot};

// Every content the limits allow (about 2 MiB) fits the sealed-file limit (2 MiB).
const _: () = assert!(crate::limits::SECRETS_WORST_CASE_BYTES <= crate::limits::MAX_SECRETS_BYTES);
const _: () = assert!(crate::limits::SECRETS_WORST_CASE_BYTES < 2_090_000);

#[test]
fn line_count_is_bounded() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let all: Vec<NewLine> = (0..MAX_LINES)
        .map(|i| ss_on("m", doc_ip(i), "fake"))
        .collect();
    store.add_lines(all).unwrap();
    assert!(matches!(
        store.add_lines(vec![ss("one more", 1, "fake")]),
        Err(StoreError::LimitExceeded(_))
    ));
    drop(store);
    let (store, notices) = open(dir.path());
    assert!(notices.is_empty());
    assert_eq!(store.lines().len(), MAX_LINES);
}

#[test]
fn oversized_batches_are_refused_whole() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let too_many: Vec<NewLine> = (0..=MAX_LINES)
        .map(|i| ss_on("m", doc_ip(i), "fake"))
        .collect();
    assert!(matches!(
        store.add_lines(too_many),
        Err(StoreError::LimitExceeded(_))
    ));
    assert!(store.lines().is_empty());
    assert!(!path(dir.path(), FileKind::Lines).exists());
}

#[test]
fn secrets_of_one_line_are_bounded() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let full = "k".repeat(1024);
    // Two fields of 1024 bytes: exactly the limit.
    store
        .add_lines(vec![hy2("at limit", 1, &full, &full)])
        .unwrap();
    // A quote takes two bytes in the file: one byte over.
    let quoted = format!("\"{}", "k".repeat(1023));
    let err = store
        .add_lines(vec![hy2("over", 2, &quoted, &full)])
        .unwrap_err();
    assert!(matches!(err, StoreError::LimitExceeded(_)), "{err:?}");
    let text = err.to_string();
    assert!(
        text.contains("凭据合计过长") && text.contains("2048"),
        "{text}"
    );
    assert!(!text.contains('k'), "the message must not echo the secret");
    assert_eq!(store.lines().len(), 1);
    // Re-importing over an existing line is checked the same way.
    let id = store.lines()[0].id.clone();
    assert!(matches!(
        store.replace_line(&id, hy2("at limit", 1, &quoted, &full)),
        Err(StoreError::LimitExceeded(_))
    ));
    // 1024 quotes in one field are 2048 escaped bytes: still accepted.
    store
        .add_lines(vec![ss("quotes", 3, &"\"".repeat(1024))])
        .unwrap();
}

#[test]
fn worst_case_secrets_file_fits_the_sealed_limit() {
    use crate::files::Secrets;
    use crate::limits::{MAX_EXTRA_SECRET_BYTES, MAX_LINE_SECRET_BYTES, SECRETS_WORST_CASE_BYTES};
    use crate::validate::json_escaped_len;
    use qz_node::{NodeId, Secret, SecretBag, SecretSlot, SubscriptionId};

    // The comparison with the sealed limit is a compile-time assertion (here and in `limits.rs`).

    // Build the largest content the limits allow and check the formula bounds its encoding.
    let slots = [
        SecretSlot::Password,
        SecretSlot::Uuid,
        SecretSlot::ShadowTlsPassword,
        SecretSlot::ObfsPassword,
        SecretSlot::PrivateKey,
        SecretSlot::PreSharedKey,
    ];
    let mut secrets = Secrets::default();
    // The key files of all lines share one allowance: here it goes to as few lines as possible.
    let mut extra = MAX_EXTRA_SECRET_BYTES;
    for i in 0..MAX_LINES {
        let mut bag = SecretBag::new();
        let mut total = 0;
        for (n, slot) in slots.iter().enumerate() {
            // Quotes escape to two bytes: 5 x 170 + 174 quotes = 2048 escaped bytes.
            let count = if n == 5 { 174 } else { 170 };
            let value = "\"".repeat(count);
            total += json_escaped_len(&value);
            bag.insert(*slot, Secret::new(value).unwrap());
        }
        assert_eq!(total, MAX_LINE_SECRET_BYTES);
        for slot in [SecretSlot::ClientKey, SecretSlot::ControlKey] {
            let take = extra.min(slot.max_bytes());
            if take > 0 {
                bag.insert(slot, Secret::for_slot(slot, "k".repeat(take)).unwrap());
                extra -= take;
            }
        }
        let id = NodeId::parse(&format!("{i:0>32}")).unwrap();
        secrets.lines.insert((id, u64::MAX), bag);
    }
    // Four-byte characters are the longest a URL can be.
    let longest_url = format!("https://a.example/{}", "\u{1D538}".repeat(2048 - 18));
    for i in 0..MAX_SUBSCRIPTIONS {
        let id = SubscriptionId::parse(&format!("{i:0>32}")).unwrap();
        let url = SubscriptionUrl::new(longest_url.clone()).unwrap();
        secrets.urls.insert((id, u64::MAX), url);
    }
    let encoded = secrets.encode_with_max(usize::MAX).unwrap();
    assert!(
        encoded.len() <= SECRETS_WORST_CASE_BYTES,
        "{} > {SECRETS_WORST_CASE_BYTES}",
        encoded.len()
    );
    assert_eq!(extra, 0);
    // The bound is not loose by more than the slack of the shapes above (slot names shorter
    // than the longest, URLs a few bytes short of 4 x 2048).
    assert!(
        encoded.len() + 64 * 1024 > SECRETS_WORST_CASE_BYTES,
        "{}",
        encoded.len()
    );
    // And the store's own encoder accepts it.
    assert!(secrets.encode().is_ok());
}
#[test]
fn subscription_count_is_bounded() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    for i in 0..MAX_SUBSCRIPTIONS {
        store
            .add_subscription(&format!("s{i}"), sub_url(&format!("fake-{i}")))
            .unwrap();
    }
    assert!(matches!(
        store.add_subscription("one more", sub_url("fake-x")),
        Err(StoreError::LimitExceeded(_))
    ));
    assert_eq!(store.subscriptions().len(), MAX_SUBSCRIPTIONS);
}

#[test]
fn program_lists_are_bounded() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let full = Routing {
        direct_programs: (0..MAX_PROGRAMS).map(|i| format!("p{i}.exe")).collect(),
        program_lines: vec![],
    };
    store.set_routing(None, full.clone()).unwrap();
    let mut over = full;
    over.direct_programs.push("extra.exe".into());
    assert!(matches!(
        store.set_routing(None, over),
        Err(StoreError::LimitExceeded(_))
    ));
    let long_name = format!("{}.exe", "x".repeat(130));
    assert!(matches!(
        store.set_routing(
            None,
            Routing {
                direct_programs: vec![long_name],
                program_lines: vec![]
            }
        ),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn names_are_cleaned_and_bounded() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store.add_lines(vec![ss("a", 1, "fake")]).unwrap();
    store.rename_line(&ids[0], &"名".repeat(100)).unwrap();
    assert_eq!(store.line(&ids[0]).unwrap().name().chars().count(), 64);
    assert!(matches!(
        store.rename_line(&ids[0], &"x".repeat(5000)),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        store.add_subscription("\u{200b}", sub_url("fake")),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn subscription_urls_are_validated() {
    for bad in [
        "http://sub.example.com/x?token=fake",
        "https://user:fake@sub.example.com/x",
        "https://sub.example.com/a b",
        "https:///nohost",
        "ftp://sub.example.com/",
        "https://sub.example.com/\u{0}",
        "https://exa\u{2e}mple.com\\x",
    ] {
        assert!(SubscriptionUrl::new(bad.to_owned()).is_err(), "{bad}");
    }
    let long = format!("https://sub.example.com/{}", "a".repeat(2048));
    assert!(SubscriptionUrl::new(long).is_err());
    let ok = SubscriptionUrl::new("HTTPS://Sub.Example.com:8443/p?t=fake".to_owned()).unwrap();
    assert_eq!(ok.host(), "sub.example.com");
    let v6 = SubscriptionUrl::new("https://[2001:db8::1]:443/x".to_owned()).unwrap();
    assert_eq!(v6.host(), "[2001:db8::1]");
}

#[test]
fn key_files_are_kept_and_their_total_is_limited() {
    use crate::limits::{MAX_EXTRA_SECRET_BYTES, MAX_LINE_SECRET_BYTES};
    let dir = tempdir();
    let (store, _) = open(dir.path());
    // The longest private key accepted: about 2.5 KiB beyond the ordinary allowance per line.
    let key = format!("PRIVATE KEY:{}", "QUJD".repeat(1020));
    let extra_each = key.len() + 512 + "fake-password".len() - MAX_LINE_SECRET_BYTES;
    let fits = MAX_EXTRA_SECRET_BYTES / extra_each;
    let lines = |from: usize, n: usize| -> Vec<NewLine> {
        (from..from + n)
            .map(|i| {
                openvpn(
                    &format!("ovpn {i}"),
                    Some(("fake-user", "fake-password")),
                    &key,
                )
            })
            .collect()
    };
    let ids = store.add_lines(lines(0, fits)).unwrap();
    let node = store.node(&ids[0]).unwrap();
    let qz_node::NodeSpec::OpenVpn(o) = &node.spec else {
        panic!()
    };
    assert_eq!(o.client.as_ref().unwrap().key.expose(), key);
    let err = store.add_lines(lines(fits, 1)).unwrap_err();
    assert!(matches!(err, StoreError::LimitExceeded(_)), "{err:?}");
    assert!(err.to_string().contains("OpenVPN"), "{err}");
    assert_eq!(store.lines().len(), fits);
    // Other lines are not affected, and removing one makes room.
    store.add_lines(vec![ss("plain", 1, "fake")]).unwrap();
    store.remove_lines(&ids[..1]).unwrap();
    store.add_lines(lines(fits, 1)).unwrap();
    drop(store);
    // Read back from the files.
    let (store, _) = open(dir.path());
    assert_eq!(store.lines().len(), fits + 1);
    assert!(store.lines().iter().all(|l| l.status == LineStatus::Ready));
}

#[test]
fn a_line_waiting_for_its_login_is_kept_but_not_ready() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let key = "PRIVATE KEY:QUJD";
    let ids = store.add_lines(vec![openvpn("work", None, key)]).unwrap();
    assert_eq!(
        store.line(&ids[0]).unwrap().status,
        LineStatus::MissingLogin
    );
    assert!(store.node(&ids[0]).unwrap().spec.missing_login());
    store
        .replace_line(&ids[0], openvpn("work", Some(("alice", "fake-pw")), key))
        .unwrap();
    assert_eq!(store.line(&ids[0]).unwrap().status, LineStatus::Ready);
}

/// Version 0.1.0 reads format 1 only, and takes a newer number as "do not touch".
#[test]
fn the_newer_format_is_written_only_for_lines_that_need_it() {
    let format = |dir: &std::path::Path| {
        let bytes = std::fs::read(path(dir, crate::FileKind::Lines)).unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["format"].clone()
    };
    let dir = tempdir();
    let (store, _) = open(dir.path());
    store.add_lines(vec![ss("plain", 1, "fake")]).unwrap();
    assert_eq!(format(dir.path()), 1);
    let ids = store
        .add_lines(vec![openvpn("work", None, "PRIVATE KEY:QUJD")])
        .unwrap();
    assert_eq!(format(dir.path()), 2);
    drop(store);
    let (store, notices) = open(dir.path());
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(store.lines().len(), 2);
    store.remove_lines(&ids).unwrap();
    assert_eq!(format(dir.path()), 1);
}

#[test]
fn secrets_use_the_newer_format_only_for_openvpn_keys() {
    let encoded = |slot: SecretSlot| {
        let mut bag = SecretBag::new();
        bag.insert(slot, Secret::new("fake".to_owned()).unwrap());
        let mut secrets = Secrets::default();
        secrets
            .lines
            .insert((NodeId::parse(&"0".repeat(32)).unwrap(), 1), bag);
        let bytes = secrets.encode().unwrap();
        assert!(matches!(Secrets::decode(&bytes), Decoded::Ok(_)));
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["format"].clone()
    };
    assert_eq!(encoded(SecretSlot::Password), 1);
    assert_eq!(encoded(SecretSlot::ClientKey), 2);
    assert_eq!(encoded(SecretSlot::ControlKey), 2);
}

//! Count and size limits.

use super::*;
use crate::SubscriptionUrl;
use crate::error::StoreError;
use crate::limits::{MAX_LINES, MAX_PROGRAMS, MAX_SUBSCRIPTIONS};
use crate::model::Routing;

// Every content the limits allow (about 1.6 MiB) fits the sealed-file limit (2 MiB).
const _: () = assert!(crate::limits::SECRETS_WORST_CASE_BYTES <= crate::limits::MAX_SECRETS_BYTES);
const _: () = assert!(crate::limits::SECRETS_WORST_CASE_BYTES < 1_700_000);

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
    use crate::limits::{MAX_LINE_SECRET_BYTES, SECRETS_WORST_CASE_BYTES};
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
    // The bound is not loose by more than the slack of the shapes above (slot names shorter
    // than the longest, URLs a few bytes short of 4 x 2048).
    assert!(
        encoded.len() + 32 * 1024 > SECRETS_WORST_CASE_BYTES,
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

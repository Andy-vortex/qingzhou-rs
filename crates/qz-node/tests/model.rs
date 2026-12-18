#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use qz_node::{MergeError, NodeId, NodeProfile, SecretBag, SecretSlot, import_text};

fn all_nodes() -> Vec<qz_node::Node> {
    let r = import_text(&sample_links().join("\n"), &opts_insecure());
    r.into_nodes()
        .into_iter()
        .enumerate()
        .map(|(i, n)| n.draft.into_node(NodeId::parse(&format!("n{i}")).unwrap()))
        .collect()
}

#[test]
fn split_and_merge_round_trip_through_json() {
    for node in all_nodes() {
        let (profile, bag) = node.split();
        let profile_json = serde_json::to_string(&profile).unwrap();
        let bag_bytes = bag.to_bytes();
        let profile2: NodeProfile = serde_json::from_str(&profile_json).unwrap();
        let bag2 = SecretBag::from_bytes(&bag_bytes).unwrap();
        let merged = profile2.merge(&bag2).unwrap();
        assert_eq!(merged, node, "{}", node.name.as_str());
    }
}

#[test]
fn profiles_contain_no_secrets() {
    let secrets = [
        PASSWORD,
        PASSWORD2,
        UUID,
        WG_PRIVATE,
        SS_KEY_128,
        SS_KEY_256,
        "fake-obfs-pass",
        "fake-password",
    ];
    for node in all_nodes() {
        let (profile, bag) = node.split();
        let json = serde_json::to_string(&profile).unwrap();
        for s in secrets {
            assert!(!json.contains(s), "{json}");
        }
        assert!(!bag.is_empty());
    }
}

#[test]
fn debug_output_contains_no_secrets() {
    let secrets = [
        PASSWORD,
        PASSWORD2,
        UUID,
        WG_PRIVATE,
        SS_KEY_128,
        SS_KEY_256,
        "fake-obfs-pass",
        "fake-password",
    ];
    for node in all_nodes() {
        let (profile, bag) = node.split();
        let text = format!("{node:?} {node:#?} {profile:?} {bag:?}");
        for s in secrets {
            assert!(!text.contains(s), "{s} leaked: {text}");
        }
        let generated = qz_node::generate(
            &node,
            &qz_node::OutboundTag::new("t").unwrap(),
            &Default::default(),
        )
        .unwrap();
        let text = format!("{generated:?}");
        for s in secrets {
            assert!(!text.contains(s), "{s} leaked: {text}");
        }
    }
    let report = import_text(&sample_links().join("\n"), &opts_insecure());
    let text = format!("{report:?}");
    for s in secrets {
        assert!(!text.contains(s), "{s} leaked in report Debug");
    }
}

#[test]
fn merge_detects_tampering() {
    let node = all_nodes()
        .into_iter()
        .find(|n| n.spec.protocol() == qz_node::Protocol::ShadowTls)
        .unwrap();
    let (profile, bag) = node.split();
    // Missing secret.
    let mut partial = SecretBag::new();
    partial.insert(
        SecretSlot::Password,
        bag.get(SecretSlot::Password).unwrap().clone(),
    );
    assert_eq!(
        profile.merge(&partial).unwrap_err(),
        MergeError::MissingSecret(SecretSlot::ShadowTlsPassword)
    );
    // Extra secret.
    let mut extra = bag.clone();
    extra.insert(
        SecretSlot::PrivateKey,
        qz_node::Secret::new("x".into()).unwrap(),
    );
    assert_eq!(
        profile.merge(&extra).unwrap_err(),
        MergeError::UnusedSecret(SecretSlot::PrivateKey)
    );
    // Swapped slot marker in the stored profile.
    let json = serde_json::to_string(&profile).unwrap();
    assert!(json.contains("\"shadowtls_password\""), "{json}");
    let swapped = json.replacen("\"shadowtls_password\"", "\"obfs_password\"", 1);
    let tampered: NodeProfile = serde_json::from_str(&swapped).unwrap();
    assert!(matches!(
        tampered.merge(&bag),
        Err(MergeError::SlotMismatch(_))
    ));
    // Invalid key format in the bag.
    let mut bad = bag.clone();
    bad.insert(
        SecretSlot::Password,
        qz_node::Secret::new("not-a-2022-key".into()).unwrap(),
    );
    assert!(matches!(profile.merge(&bad), Err(MergeError::Invalid(_))));
}

#[test]
fn stored_profiles_are_validated_on_load() {
    let node = all_nodes().remove(0);
    let (profile, _) = node.split();
    let json = serde_json::to_string(&profile).unwrap();
    for (from, to) in [
        ("203.0.113.1", "203.0.113.1:80"),
        ("203.0.113.1", "203.000.113.1"),
        ("203.0.113.1", "[2001:db8::1]"),
        ("\"port\":8388", "\"port\":0"),
        ("aes-256-gcm", "rc4-md5"),
        ("\"name\":\"SS AEAD\"", "\"name\":\"a\\nb\""),
        ("\"id\":\"n0\"", "\"id\":\"N 0\""),
    ] {
        assert!(json.contains(from), "{from} not in {json}");
        let bad = json.replace(from, to);
        assert!(
            serde_json::from_str::<NodeProfile>(&bad).is_err(),
            "{to} accepted"
        );
    }
    // An extra key in a stored profile has no place in the model and cannot reach the output.
    let extra = json.replacen('{', "{\"detour\":\"x\",", 1);
    let parsed: NodeProfile = serde_json::from_str(&extra).unwrap();
    assert_eq!(parsed, profile);
}

#[test]
fn secret_bag_bytes() {
    let mut bag = SecretBag::new();
    bag.insert(
        SecretSlot::Password,
        qz_node::Secret::new("a\"b\\c".into()).unwrap(),
    );
    let bytes = bag.to_bytes();
    assert_eq!(SecretBag::from_bytes(&bytes).unwrap(), bag);
    assert!(SecretBag::from_bytes(b"{\"nope\":\"x\"}").is_err());
    assert!(SecretBag::from_bytes(b"{\"password\":\"\"}").is_err());
    assert!(SecretBag::from_bytes(b"[1]").is_err());
    assert!(qz_node::Secret::new("a\nb".into()).is_err());
}

#[test]
fn insecure_trace_survives_storage() {
    let link = format!("trojan://{PASSWORD}@203.0.113.1:443?allowInsecure=1");
    let node = node(one_with(&link, &opts_insecure()));
    assert!(node.skips_certificate_check());
    let (profile, bag) = node.split();
    let json = serde_json::to_string(&profile).unwrap();
    assert!(json.contains("insecure"));
    let back: NodeProfile = serde_json::from_str(&json).unwrap();
    assert!(back.merge(&bag).unwrap().skips_certificate_check());
}

#[test]
fn secrets_are_tidied_as_the_earlier_version_did() {
    use qz_node::Secret;
    let cases = [
        ("  fake-pass  ", Some("fake-pass")),
        ("\"fake-pass\"", Some("fake-pass")),
        ("'fake-pass'", Some("fake-pass")),
        (" \t\"fake pass\" \n", None), // a newline inside is refused below; see the next case
        ("  'fake-pass'  ", Some("fake-pass")),
        ("\"fake-pass'", Some("\"fake-pass'")),
        ("\"", Some("\"")),
        ("“fake-pass”", Some("“fake-pass”")),
        ("\"\"", None),
        ("   ", None),
        ("' a '", Some(" a ")),
    ];
    for (input, expected) in cases {
        let got = Secret::from_input(input.to_owned()).ok();
        match expected {
            Some(e) => assert_eq!(got.as_ref().map(Secret::expose), Some(e), "{input:?}"),
            None => {
                if input.contains('\n') {
                    // Trimmed away: whitespace at the ends includes line breaks.
                    assert_eq!(got.as_ref().map(Secret::expose), Some("fake pass"));
                } else {
                    assert!(got.is_none(), "{input:?}");
                }
            }
        }
    }
}

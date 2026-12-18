//! Secrets never show up in `Debug` output, errors, notices or plain files.

use qz_node::SubscriptionId;

use super::*;
use crate::error::StoreError;
use crate::model::SubscriptionUrl;

const LINE_SECRET: &str = "FAKE-PASSWORD-7f3e1c";
const TOKEN: &str = "FAKE-TOKEN-9a8b7c";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn assert_clean(what: &str, text: &str, key_hex: &str) {
    assert!(
        !text.contains(LINE_SECRET),
        "{what} leaks a line secret: {text}"
    );
    assert!(
        !text.contains(TOKEN),
        "{what} leaks a subscription token: {text}"
    );
    assert!(!text.contains(key_hex), "{what} leaks the label key");
}

#[test]
fn secrets_stay_out_of_debug_errors_notices_and_plain_files() {
    let dir = tempdir();
    let (store, _) = open(dir.path());
    let ids = store
        .add_lines(vec![
            ss("a", 1, LINE_SECRET),
            trojan_insecure("t", 2, LINE_SECRET, true),
        ])
        .unwrap();
    let url = SubscriptionUrl::new(format!("https://sub.example.com/api?token={TOKEN}")).unwrap();
    let sub = store.add_subscription("s", url.clone()).unwrap();
    store
        .replace_subscription_lines(&sub, vec![ss("s1", 3, LINE_SECRET)])
        .unwrap();
    store
        .record_subscription_error(
            &sub,
            crate::SubscriptionErrorCode::Network,
            Some(&format!("请求 {} 失败", url.expose())),
        )
        .unwrap();
    let key = store.label_key().unwrap();
    let key_hex = hex(key.expose());
    // Make sure every plain file exists, so the scan below covers it.
    store
        .add_lines(vec![super::ss_domain(
            "d",
            "server.example.net",
            LINE_SECRET,
        )])
        .unwrap();
    store
        .save_server_address(
            "server.example.net",
            std::net::Ipv4Addr::new(203, 0, 113, 5),
        )
        .unwrap();
    store
        .save_line_memory(
            &ids[0],
            &qz_engine::verify::LineMemory {
                learned_ip: Some("203.0.113.1".into()),
                ..Default::default()
            },
        )
        .unwrap();
    store
        .set_preferences(
            None,
            crate::Preferences {
                hide_after_connect: true,
                ..crate::Preferences::default()
            },
        )
        .unwrap();
    for kind in FileKind::ALL {
        assert!(path(dir.path(), kind).exists(), "{kind:?}");
    }

    let mut texts: Vec<(String, String)> = vec![
        ("store".into(), format!("{store:?}")),
        ("url".into(), format!("{url:?}")),
        ("key".into(), format!("{key:?}")),
        ("lines".into(), format!("{:?}", store.lines())),
        (
            "subscriptions".into(),
            format!("{:?}", store.subscriptions()),
        ),
        (
            "subscription url".into(),
            format!("{:?}", store.subscription_url(&sub)),
        ),
        ("options".into(), format!("{:?}", options(&clock(), 1))),
    ];
    for id in &ids {
        texts.push(("node".into(), format!("{:?}", store.node(id))));
        texts.push((
            "node split".into(),
            format!("{:?}", store.node(id).unwrap().split()),
        ));
    }
    // Every error the store can produce, in Debug and Display form.
    let bad_url =
        SubscriptionUrl::new(format!("http://sub.example.com/?token={TOKEN}")).unwrap_err();
    let bad_userinfo =
        SubscriptionUrl::new(format!("https://u:{TOKEN}@sub.example.com/")).unwrap_err();
    let errors = [
        bad_url,
        bad_userinfo,
        store
            .add_lines(vec![trojan_insecure("t", 9, LINE_SECRET, false)])
            .unwrap_err(),
        StoreError::SecretMissing,
        StoreError::Unusable("x".into()),
        StoreError::AlreadyInUse,
        StoreError::Conflict,
        StoreError::NewerFormat(FileKind::Secrets),
        StoreError::Unavailable(FileKind::Secrets),
        StoreError::Random,
        StoreError::Io {
            file: Some(FileKind::Secrets),
            kind: std::io::ErrorKind::Other,
            code: Some(5),
        },
        StoreError::Crypto {
            file: FileKind::Secrets,
            kind: qz_winsys::ErrorKind::KeyUnavailable,
        },
    ];
    for e in &errors {
        texts.push(("error".into(), format!("{e:?} / {e}")));
    }
    for (what, text) in &texts {
        assert_clean(what, text, &key_hex);
    }
    assert!(
        store.subscriptions()[0]
            .last_error
            .as_ref()
            .and_then(|e| e.detail.as_deref())
            .is_some_and(|d| d.contains("<订阅地址>"))
    );

    // Damage everything so the recovery paths run, then check their notices too.
    drop(store);
    for kind in FileKind::ALL {
        let p = path(dir.path(), kind);
        let Ok(mut bytes) = std::fs::read(&p) else {
            continue;
        };
        bytes.truncate(bytes.len() / 2);
        std::fs::write(&p, bytes).unwrap();
    }
    let (store, notices) = open(dir.path());
    let later = {
        let _ = store.label_key();
        store.take_notices()
    };
    assert!(!notices.is_empty());
    for n in notices.iter().chain(&later) {
        assert_clean("notice", &format!("{n:?} / {n}"), &key_hex);
        assert!(
            !n.message.contains(dir.path().to_str().unwrap()),
            "notice shows a path"
        );
    }
    drop(store);

    // Plain files never hold secrets; sealed files hold only ciphertext.
    for entry in std::fs::read_dir(dir.path()).unwrap().flatten() {
        let bytes = std::fs::read(entry.path()).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        let name = entry.file_name().to_string_lossy().into_owned();
        assert_clean(&name, &text, &key_hex);
        assert!(
            !bytes.windows(32).any(|w| w == key.expose()),
            "{name} holds the raw label key"
        );
    }
}

#[test]
fn ids_and_hosts_are_safe_to_show() {
    let url = SubscriptionUrl::new(format!("https://sub.example.com/{TOKEN}?x={TOKEN}")).unwrap();
    assert_eq!(url.host(), "sub.example.com");
    let id = SubscriptionId::parse("abc").unwrap();
    assert!(!format!("{id:?}").contains(TOKEN));
}

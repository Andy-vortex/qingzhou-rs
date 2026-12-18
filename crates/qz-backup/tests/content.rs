//! The rules of the content object: every kind of wrong value is refused with its field path
//! and a plain Chinese sentence.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{content, refused_at, sample_json};
use serde_json::{Value, json};

const TROJAN: &str = "trojan://fake-password-0123456789@203.0.113.40:443?sni=out.example.com#t";

fn line(extra: Value) -> Value {
    let mut l = json!({ "link": TROJAN });
    if let Value::Object(m) = extra {
        for (k, v) in m {
            l[k] = v;
        }
    }
    l
}

fn with_line(extra: Value) -> Value {
    json!({ "lines": [line(extra)] })
}

/// No ASCII letters: the sentence uses no English terms.
fn plain_chinese(e: &qz_backup::FieldError) {
    assert!(
        !e.message.chars().any(|c| c.is_ascii_alphabetic()),
        "{}",
        e.message
    );
}

#[test]
fn the_sample_is_valid() {
    let c = content(sample_json()).unwrap();
    qz_backup::validate_content(&c).unwrap();
}

#[test]
fn line_shapes() {
    plain_chinese(&refused_at(json!({ "lines": {} }), "lines"));
    plain_chinese(&refused_at(json!({ "lines": [1] }), "lines[0]"));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "name": "a" }] }),
        "lines[0]",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": TROJAN, "outbound": { "type": "trojan" } }] }),
        "lines[0]",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": 5 }] }),
        "lines[0].link",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "outbound": [] }] }),
        "lines[0].outbound",
    ));
    // `outbounds` on its own is not a line form (the fragment goes under `config`).
    plain_chinese(&refused_at(
        json!({ "lines": [{ "outbounds": [{ "type": "trojan" }] }] }),
        "lines[0]",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "config": [] }] }),
        "lines[0].config",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "config": {} }] }),
        "lines[0].config",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "config": { "route": {} } }] }),
        "lines[0].config",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "config": { "outbounds": {} } }] }),
        "lines[0].config.outbounds",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "config": { "endpoints": "x" } }] }),
        "lines[0].config.endpoints",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": TROJAN, "config": { "outbounds": [] } }] }),
        "lines[0]",
    ));
    // A fragment that gives no line, or two lines, is not one line.
    plain_chinese(&refused_at(
        json!({ "lines": [{ "config": { "outbounds": [] } }] }),
        "lines[0]",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "config": { "outbounds": [
            { "type": "trojan", "tag": "a", "server": "203.0.113.40", "server_port": 443,
              "password": "fake-password-0123456789", "tls": { "enabled": true } },
            { "type": "trojan", "tag": "b", "server": "203.0.113.41", "server_port": 443,
              "password": "fake-password-0123456789", "tls": { "enabled": true } }
        ] } }] }),
        "lines[0]",
    ));
    // Other keys of the fragment are not read: they are dropped, not refused.
    let c = content(json!({ "lines": [{ "config": {
        "outbounds": [{ "type": "trojan", "tag": "a", "server": "203.0.113.40", "server_port": 443,
            "password": "fake-password-0123456789", "tls": { "enabled": true } }],
        "route": { "final": "a" }
    } }] }))
    .unwrap();
    match &c.lines.unwrap()[0].body {
        qz_backup::LineBody::Config(v) => {
            assert!(v.get("route").is_none());
            assert!(v.get("outbounds").is_some());
        }
        other => panic!("{other:?}"),
    }
    let too_many: Vec<Value> = (0..501).map(|_| line(json!({}))).collect();
    let e = refused_at(json!({ "lines": too_many }), "lines");
    assert!(e.message.contains("500"), "{}", e.message);
}

#[test]
fn line_settings() {
    plain_chinese(&refused_at(
        with_line(json!({ "name": 1 })),
        "lines[0].name",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "name": "\u{200b}\n" })),
        "lines[0].name",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "name": "长".repeat(2000) })),
        "lines[0].name",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "via_relay": "yes" })),
        "lines[0].via_relay",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "pinned": 1 })),
        "lines[0].pinned",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "name_edited": "no" })),
        "lines[0].name_edited",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "insecure_confirmed": 0 })),
        "lines[0].insecure_confirmed",
    ));
    // A long name is cleaned and cut like any imported name.
    let c = content(with_line(json!({ "name": "长".repeat(100) }))).unwrap();
    let draft = qz_backup::draft_from_line(&c.lines.unwrap()[0], 0).unwrap();
    assert_eq!(draft.name.as_str().chars().count(), 64);
}

#[test]
fn verification() {
    plain_chinese(&refused_at(
        with_line(json!({ "verification": "learn" })),
        "lines[0].verification",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "guess" } })),
        "lines[0].verification",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "fixed", "exits": [] } })),
        "lines[0].verification.exits",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "fixed", "exits": ["198.51.100.7", "x"] } })),
        "lines[0].verification.exits[1]",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "fixed", "exits": ["2001:db8::1"] } })),
        "lines[0].verification.exits[0]",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "fixed", "exits": ["198.51.100.0/024"] } })),
        "lines[0].verification.exits[0]",
    ));
    plain_chinese(&refused_at(
        with_line(
            json!({ "verification": { "type": "fixed", "exits": ["198.51.100.7", "198.51.100.7"] } }),
        ),
        "lines[0].verification.exits[1]",
    ));
    let seventeen: Vec<String> = (1..=17).map(|i| format!("198.51.100.{i}")).collect();
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "fixed", "exits": seventeen } })),
        "lines[0].verification.exits",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "follow_domain", "domain": "localhost" } })),
        "lines[0].verification.domain",
    ));
    plain_chinese(&refused_at(
        with_line(
            json!({ "verification": { "type": "follow_domain", "domain": "home.example.net", "grace_minutes": 0 } }),
        ),
        "lines[0].verification.grace_minutes",
    ));
    plain_chinese(&refused_at(
        with_line(json!({
            "verification": { "type": "follow_domain", "domain": "home.example.net" },
            "grace_minutes": 1441
        })),
        "lines[0].verification.grace_minutes",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "verification": { "type": "learn" }, "grace_minutes": 15 })),
        "lines[0].grace_minutes",
    ));
    plain_chinese(&refused_at(
        with_line(json!({
            "verification": { "type": "follow_domain", "domain": "home.example.net" },
            "grace_minutes": "15"
        })),
        "lines[0].grace_minutes",
    ));
    // The shorthand of the line text is accepted.
    let c = content(with_line(json!({
        "verification": { "type": "follow_domain", "domain": "home.example.net" },
        "grace_minutes": 30
    })))
    .unwrap();
    assert_eq!(
        c.lines.unwrap()[0].verification,
        Some(qz_proto::LineVerifyMode::FollowDomain {
            domain: "home.example.net".to_owned(),
            grace_minutes: Some(30)
        })
    );
}

#[test]
fn line_parameters_and_references() {
    plain_chinese(&refused_at(
        with_line(json!({ "subscription": 0 })),
        "lines[0].subscription",
    ));
    plain_chinese(&refused_at(
        json!({
            "lines": [line(json!({ "subscription": 1 }))],
            "subscriptions": [{ "name": "s", "url": "https://sub.example.com/a" }]
        }),
        "lines[0].subscription",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "subscription": -1 })),
        "lines[0].subscription",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "source": { "origin": "web" } })),
        "lines[0].source.origin",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "source": { "format": "yaml" } })),
        "lines[0].source.format",
    ));
    plain_chinese(&refused_at(
        with_line(json!({ "source": [] })),
        "lines[0].source",
    ));
    plain_chinese(&refused_at(
        json!({
            "lines": [line(json!({ "subscription": 0, "source": { "origin": "manual" } }))],
            "subscriptions": [{ "name": "s", "url": "https://sub.example.com/a" }]
        }),
        "lines[0].source.origin",
    ));
    // A line that skips certificate checks needs the recorded consent.
    let insecure = "trojan://fake-password-0123456789@203.0.113.40:443?allowInsecure=1#t";
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": insecure }] }),
        "lines[0].insecure_confirmed",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": insecure, "insecure_confirmed": false }] }),
        "lines[0].insecure_confirmed",
    ));
    content(json!({ "lines": [{ "link": insecure, "insecure_confirmed": true }] })).unwrap();
    // Parameters the import refuses: the sentence is plain, the detail says why.
    let e = refused_at(
        json!({ "lines": [{ "outbound": { "type": "vless", "server": "203.0.113.4", "server_port": 443,
            "uuid": "11111111-2222-4333-8444-555555555555" } }] }),
        "lines[0]",
    );
    plain_chinese(&e);
    assert!(e.detail.is_some());
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": "not a link" }] }),
        "lines[0]",
    ));
    // Two links in one entry are refused: one entry is one line.
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": format!("{TROJAN}\n{}", TROJAN.replace(".40", ".41")) }] }),
        "lines[0]",
    ));
    // A link longer than one link may be.
    plain_chinese(&refused_at(
        json!({ "lines": [{ "link": format!("{TROJAN}{}", "x".repeat(17 * 1024)) }] }),
        "lines[0]",
    ));
    // A ShadowTLS object without its Shadowsocks object is not a line.
    plain_chinese(&refused_at(
        json!({ "lines": [{ "outbound": { "type": "shadowtls", "tag": "a", "server": "198.51.100.3",
            "server_port": 443, "version": 3, "password": "fake" } }] }),
        "lines[0]",
    ));
}

#[test]
fn subscriptions() {
    plain_chinese(&refused_at(
        json!({ "subscriptions": "x" }),
        "subscriptions",
    ));
    plain_chinese(&refused_at(
        json!({ "subscriptions": [1] }),
        "subscriptions[0]",
    ));
    plain_chinese(&refused_at(
        json!({ "subscriptions": [{ "url": "https://sub.example.com/a" }] }),
        "subscriptions[0].name",
    ));
    plain_chinese(&refused_at(
        json!({ "subscriptions": [{ "name": "\u{200b}", "url": "https://sub.example.com/a" }] }),
        "subscriptions[0].name",
    ));
    plain_chinese(&refused_at(
        json!({ "subscriptions": [{ "name": "s" }] }),
        "subscriptions[0].url",
    ));
    for bad in [
        "http://sub.example.com/a",
        "https://user:fake@sub.example.com/a",
        "https://sub.example.com/a b",
        "https://sub.example.com\\a",
        "https://",
    ] {
        let e = refused_at(
            json!({ "subscriptions": [{ "name": "s", "url": bad }] }),
            "subscriptions[0].url",
        );
        assert!(!e.message.contains("fake"), "{}", e.message);
    }
    plain_chinese(&refused_at(
        json!({ "subscriptions": [
            { "name": "a", "url": "https://sub.example.com/same" },
            { "name": "b", "url": "https://sub.example.com/same" }
        ] }),
        "subscriptions[1].url",
    ));
    let many: Vec<Value> = (0..65)
        .map(|i| json!({ "name": format!("s{i}"), "url": format!("https://sub.example.com/{i}") }))
        .collect();
    plain_chinese(&refused_at(
        json!({ "subscriptions": many }),
        "subscriptions",
    ));
}

#[test]
fn selection() {
    plain_chinese(&refused_at(json!({ "selected": 0 }), "selected"));
    plain_chinese(&refused_at(
        json!({ "lines": [], "selected": 0 }),
        "selected",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [], "selected": "0" }),
        "selected",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": [], "selected": 1.5 }),
        "selected",
    ));
    let c = content(json!({ "lines": [line(json!({}))], "selected": 0 })).unwrap();
    assert_eq!(c.selected, Some(Some(0)));
}

#[test]
fn routing() {
    plain_chinese(&refused_at(json!({ "routing": [] }), "routing"));
    plain_chinese(&refused_at(
        json!({ "routing": { "direct_programs": "a.exe" } }),
        "routing.direct_programs",
    ));
    plain_chinese(&refused_at(
        json!({ "routing": { "direct_programs": [1] } }),
        "routing.direct_programs[0]",
    ));
    for bad in [
        "",
        "a\\b.exe",
        " a.exe",
        "a.exe ",
        "a\u{202e}.exe",
        "a\n.exe",
    ] {
        plain_chinese(&refused_at(
            json!({ "routing": { "direct_programs": [bad] } }),
            "routing.direct_programs[0]",
        ));
    }
    plain_chinese(&refused_at(
        json!({ "routing": { "direct_programs": [format!("{}.exe", "a".repeat(125))] } }),
        "routing.direct_programs[0]",
    ));
    // Shared hosts, script interpreters, Qingzhou's own programs, files that are not programs.
    for bad in [
        "svchost.exe",
        "PowerShell.EXE",
        "python.exe",
        "Qingzhou.exe",
        "notes.txt",
    ] {
        let e = refused_at(
            json!({ "routing": { "direct_programs": [bad] } }),
            "routing.direct_programs[0]",
        );
        assert!(e.message.starts_with("直连程序“"), "{}", e.message);
    }
    refused_at(
        json!({ "routing": { "direct_programs": ["a.exe", "A.EXE"] } }),
        "routing.direct_programs[1]",
    );
    let many: Vec<String> = (0..257).map(|i| format!("p{i}.exe")).collect();
    plain_chinese(&refused_at(
        json!({ "routing": { "direct_programs": many } }),
        "routing.direct_programs",
    ));
    let lines = json!([line(json!({}))]);
    plain_chinese(&refused_at(
        json!({ "lines": lines, "routing": { "program_lines": [{ "program": "a.exe" }] } }),
        "routing.program_lines[0].line",
    ));
    plain_chinese(&refused_at(
        json!({ "lines": lines, "routing": { "program_lines": [{ "line": 0 }] } }),
        "routing.program_lines[0].program",
    ));
    refused_at(
        json!({ "lines": lines, "routing": { "program_lines": [{ "program": "a.exe", "line": 1 }] } }),
        "routing.program_lines[0].line",
    );
    refused_at(
        json!({ "routing": { "program_lines": [{ "program": "a.exe", "line": 0 }] } }),
        "routing.program_lines[0].line",
    );
    refused_at(
        json!({ "lines": lines, "routing": {
            "direct_programs": ["a.exe"],
            "program_lines": [{ "program": "A.exe", "line": 0 }]
        } }),
        "routing.program_lines[0].program",
    );
    refused_at(
        json!({ "lines": lines, "routing": { "program_lines": [
            { "program": "a.exe", "line": 0 }, { "program": "a.EXE", "line": 0 }
        ] } }),
        "routing.program_lines[1].program",
    );
    refused_at(
        json!({ "lines": lines, "routing": { "program_lines": [{ "program": "cmd.exe", "line": 0 }] } }),
        "routing.program_lines[0].program",
    );
    // Absent lists are empty.
    let c = content(json!({ "routing": {} })).unwrap();
    assert_eq!(c.routing, Some(qz_backup::BackupRouting::default()));
}

#[test]
fn settings() {
    plain_chinese(&refused_at(json!({ "settings": [] }), "settings"));
    for (key, value) in [
        ("theme", json!("blue")),
        ("theme", json!(1)),
        ("close_to_tray", json!("yes")),
        ("launch_at_login", json!(0)),
        ("connect_on_launch", json!([])),
        ("switch_mode", json!("fast")),
        ("hide_after_connect", json!("false")),
    ] {
        let mut s = serde_json::Map::new();
        s.insert(key.to_owned(), value);
        plain_chinese(&refused_at(
            json!({ "settings": Value::Object(s) }),
            &format!("settings.{key}"),
        ));
    }
    let c = content(json!({ "settings": { "theme": "light" } })).unwrap();
    let s = c.settings.unwrap();
    assert_eq!(s.theme, Some(qz_backup::Theme::Light));
    assert_eq!(s.close_to_tray, None);
    assert_eq!(s.count(), 1);
}

#[test]
fn ui() {
    plain_chinese(&refused_at(json!({ "ui": [] }), "ui"));
    plain_chinese(&refused_at(json!({ "ui": "x" }), "ui"));
    plain_chinese(&refused_at(
        json!({ "ui": { "big": "x".repeat(70 * 1024) } }),
        "ui",
    ));
    let mut deep = json!(1);
    for _ in 0..17 {
        deep = json!({ "a": deep });
    }
    plain_chinese(&refused_at(json!({ "ui": deep }), "ui"));
    // Anything else is carried as it is.
    let ui = json!({ "closedSuggestions": ["a|b"], "n": 1.5, "nested": { "list": [null, true] } });
    let c = content(json!({ "ui": ui })).unwrap();
    assert_eq!(Value::Object(c.ui.unwrap()), ui);
}

#[test]
fn the_content_must_be_an_object() {
    for payload in [json!([]), json!("x"), Value::Null] {
        match content(payload) {
            Err(qz_backup::BackupError::Damaged(e)) => assert_eq!(e.path, "payload"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn what_reading_a_line_changed_is_told_once_per_sentence() {
    // An unknown fingerprint name: restored with chrome, and said so.
    let c = content(json!({ "lines": [
        { "link": "trojan://fake-password-0123456789@203.0.113.41:443?sni=out.example.com&fp=safari16#t" },
        { "outbound": { "type": "trojan", "tag": "o", "server": "203.0.113.42", "server_port": 443,
            "password": "fake-password-0123456789",
            "tls": { "enabled": true, "server_name": "out.example.com",
                     "utls": { "enabled": true, "fingerprint": "firefox_120" } },
            "made_up_field": 1 } },
        { "link": TROJAN }
    ] }))
    .unwrap();
    let lines = c.lines.unwrap();
    let (draft, notices) = qz_backup::draft_and_notices_from_line(&lines[0], 0).unwrap();
    assert_eq!(
        notices,
        vec!["这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。".to_owned()]
    );
    assert!(format!("{:?}", draft.spec).contains("Chrome"));
    let (_, notices) = qz_backup::draft_and_notices_from_line(&lines[1], 1).unwrap();
    assert_eq!(notices.len(), 2, "{notices:?}");
    assert!(
        notices
            .contains(&"这条线路写的浏览器指纹“firefox_120”轻舟不认识，改用了 chrome。".to_owned())
    );
    assert!(notices.iter().any(|n| n.contains("made_up_field")));
    // A line read exactly: nothing.
    let (_, notices) = qz_backup::draft_and_notices_from_line(&lines[2], 2).unwrap();
    assert!(notices.is_empty());
}

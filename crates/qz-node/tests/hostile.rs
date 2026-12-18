//! Hostile input: arbitrary bytes and text must never panic, and pathological inputs must finish
//! quickly.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::{Duration, Instant};

use common::*;
use proptest::prelude::*;
use qz_node::{
    ImportOptions, InsecurePolicy, NodeId, OutboundTag, generate, import, import_text,
    validate_generated,
};

fn exercise(report: qz_node::ImportReport) {
    // Every node that imports must also generate and validate.
    for (i, n) in report.into_nodes().into_iter().enumerate() {
        let node = n.draft.into_node(NodeId::parse(&format!("f{i}")).unwrap());
        if let Ok(g) = generate(&node, &OutboundTag::new("f").unwrap(), &Default::default()) {
            validate_generated(&g).unwrap();
        }
        let (profile, bag) = node.split();
        assert_eq!(profile.merge(&bag).unwrap(), node);
    }
}

fn allow_all() -> ImportOptions {
    ImportOptions {
        insecure: InsecurePolicy::Allow,
        ..ImportOptions::manual()
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, .. ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        exercise(import(&bytes, &allow_all()));
    }

    #[test]
    fn arbitrary_text(text in ".{0,512}") {
        exercise(import_text(&text, &allow_all()));
    }

    #[test]
    fn mutated_links(index in 0usize..11, pos in 0usize..400, insert in "[\\x00-\\x7f%@:/?#&=\\[\\]]{0,6}", cut in 0usize..400) {
        let links = sample_links();
        let base = &links[index % links.len()];
        let mut chars: Vec<char> = base.chars().collect();
        let at = pos.min(chars.len());
        for (i, c) in insert.chars().enumerate() {
            chars.insert(at + i, c);
        }
        let cut = cut.min(chars.len());
        let mutated: String = chars.iter().take(chars.len() - cut / 4).collect();
        exercise(import_text(&mutated, &allow_all()));
    }

    #[test]
    fn mutated_json(seed in proptest::collection::vec(any::<u8>(), 0..64)) {
        let doc = format!(
            r#"{{"outbounds":[{{"type":"{}","tag":"t","server":"{}","server_port":{},"password":"p","uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"{}"}}}}]}}"#,
            ["trojan", "vless", "vmess", "tuic", "hysteria2", "shadowsocks", "wireguard"][seed.first().copied().unwrap_or(0) as usize % 7],
            String::from_utf8_lossy(&seed).replace(['"', '\\'], ""),
            seed.len() * 997,
            String::from_utf8_lossy(seed.get(1..).unwrap_or(&[])).replace(['"', '\\'], ""),
        );
        exercise(import_text(&doc, &allow_all()));
    }

    #[test]
    fn mutated_yaml(seed in "[ -~\\n]{0,300}") {
        let doc = format!("proxies:\n  - name: x\n    type: trojan\n    server: 203.0.113.1\n    port: 443\n    password: p\n{seed}");
        exercise(import_text(&doc, &allow_all()));
    }
}

fn timed(label: &str, input: &[u8]) {
    let start = Instant::now();
    let r = import(input, &allow_all());
    let elapsed = start.elapsed();
    exercise(r);
    // Generous bound for debug builds on a loaded machine; the point is "not quadratic".
    assert!(
        elapsed < Duration::from_secs(20),
        "{label} took {elapsed:?}"
    );
}

const ALMOST_5MB: usize = qz_node::limits::MAX_INPUT_BYTES - 1024;

#[test]
fn pathological_inputs_finish_quickly() {
    timed("one huge line", &vec![b'a'; ALMOST_5MB]);
    timed("many tiny lines", "a\n".repeat(ALMOST_5MB / 2).as_bytes());
    timed("many schemes", "x://\n".repeat(ALMOST_5MB / 5).as_bytes());
    timed("long base64", b64(&"A".repeat(ALMOST_5MB / 2)).as_bytes());
    timed(
        "deep json",
        format!(
            "{}{}",
            "[".repeat(ALMOST_5MB / 2),
            "]".repeat(ALMOST_5MB / 2)
        )
        .as_bytes(),
    );
    timed(
        "wide json",
        format!("{{\"outbounds\":[{}{{}}]}}", "{},".repeat(ALMOST_5MB / 4)).as_bytes(),
    );
    timed(
        "deep yaml",
        format!(
            "proxies: {}{}",
            "[".repeat(ALMOST_5MB / 2),
            "]".repeat(ALMOST_5MB / 2)
        )
        .as_bytes(),
    );
    timed(
        "yaml keys",
        format!("proxies:\n{}", "  - {a: b}\n".repeat(ALMOST_5MB / 12)).as_bytes(),
    );
    timed(
        "yaml long scalar",
        format!("proxies:\n  - name: {}\n", "x".repeat(ALMOST_5MB - 32)).as_bytes(),
    );
    timed(
        "wg conf keys",
        format!("[Interface]\n{}", "K = v\n".repeat(ALMOST_5MB / 6)).as_bytes(),
    );
    timed(
        "query params",
        format!("trojan://p@203.0.113.1:443?{}", "a=b&".repeat(4000)).as_bytes(),
    );
    timed(
        "percent soup",
        format!("trojan://{}@203.0.113.1:443", "%41".repeat(5000)).as_bytes(),
    );
    timed(
        "hy2 ports",
        format!("hy2://p@203.0.113.1:{}/", "1-2,".repeat(3000)).as_bytes(),
    );
    let line = sample_links()[3].clone() + "\n";
    timed(
        "many vmess",
        line.repeat(ALMOST_5MB / line.len()).as_bytes(),
    );
    let dup = sample_links()[6].clone() + "\n";
    timed(
        "many duplicates",
        dup.repeat(ALMOST_5MB / dup.len()).as_bytes(),
    );
}

#[test]
fn yaml_alias_bomb_is_cheap() {
    let mut doc = String::from(
        "a: &a [\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\"]\n",
    );
    let mut prev = 'a';
    for c in 'b'..='z' {
        doc.push_str(&format!(
            "{c}: &{c} [*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev}]\n"
        ));
        prev = c;
    }
    doc.push_str("proxies: [*z]\n");
    timed("alias bomb", doc.as_bytes());
}

#[test]
fn base64_inside_links_is_bounded() {
    // A vmess payload that decodes to megabytes is refused by the per-link limit.
    let huge = format!("vmess://{}", b64(&"x".repeat(1024 * 1024)));
    let r = import_text(&huge, &allow_all());
    assert_eq!(
        r.failures().next().unwrap().kind,
        qz_node::FailureKind::Malformed
    );
}

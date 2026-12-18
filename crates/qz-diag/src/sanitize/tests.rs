use super::*;
use serde_json::json;

const FAKE_PASSWORD: &str = "fake-home-password-0123456789abcdef";
const FAKE_WG_KEY: &str = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGZha2Uga2V5ISE=";
/// base64("fake wireguard peer public key!!")
const FAKE_PEER_KEY: &str = "ZmFrZSB3aXJlZ3VhcmQgcGVlciBwdWJsaWMga2V5ISE=";
/// A made-up secret with '+' in it, for the escaped-'+' case.
const FAKE_PLUS_SECRET: &str = "fake+secret+with+plus+signs-0123";
const FAKE_SS_KEY: &str = "ZmFrZS1zcy0yMDIyLWtleQ==";

/// The placeholder `s` gives a value of this kind (its registered one if it is registered).
fn ph(s: &Sanitizer, kind: SensitiveKind, value: &str) -> String {
    s.label_text(kind.into(), value)
}

fn assert_hidden(text: &str, secret: &str) {
    assert!(
        !text.to_lowercase().contains(&secret.to_lowercase()),
        "{secret:?} left in {text:?}"
    );
}

/// C# DiagnosticsTests.Sanitizer_hides_registered_secrets_keys_and_fields
#[test]
fn hides_registered_secrets_keys_and_fields() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Secret, FAKE_PASSWORD);
    let text = s.clean(&format!(
        "\u{1b}[31mFATAL\u{1b}[0m pw {FAKE_PASSWORD} key {FAKE_WG_KEY} \"password\": \"hunter2xyz\" secret=abcdefgh gateway_mac [aa:bb:cc]"
    ));
    assert_hidden(&text, FAKE_PASSWORD);
    assert_hidden(&text, FAKE_WG_KEY);
    assert_hidden(&text, "hunter2xyz");
    assert_hidden(&text, "abcdefgh");
    assert_hidden(&text, "aa:bb:cc");
    assert!(!text.contains('\u{1b}'), "ANSI escape left in output");
    let pw = ph(&s, SensitiveKind::Secret, FAKE_PASSWORD);
    let key = ph(&s, SensitiveKind::Secret, FAKE_WG_KEY);
    assert!(
        text.starts_with(&format!("FATAL pw {pw} key {key} ")),
        "{text}"
    );
}

#[test]
fn placeholders_are_stable_per_key_and_reveal_nothing() {
    let key_a = [7u8; LABEL_KEY_BYTES];
    let mut key_b = key_a;
    key_b[31] ^= 1;
    let text = "dial 198.51.100.7 with Sup3r-Secret-Value";
    let run = |key: [u8; LABEL_KEY_BYTES]| {
        let s = Sanitizer::new(key);
        s.register(SensitiveKind::Server, "198.51.100.7");
        s.register(SensitiveKind::Secret, "Sup3r-Secret-Value");
        (s.clean(text), s.clean("password=found-by-a-rule"))
    };
    // Two sanitizers built with the same key (two processes, two days) agree, also on values a rule found.
    assert_eq!(run(key_a), run(key_a));
    // Another key (another machine) gives other placeholders.
    let (a, _) = run(key_a);
    let (b, _) = run(key_b);
    assert_ne!(a, b);
    assert!(
        a.starts_with("dial <server-") && a.contains(" with <secret-"),
        "{a}"
    );
    // Registration order does not matter.
    let s = Sanitizer::new(key_a);
    s.register(SensitiveKind::Secret, "Sup3r-Secret-Value");
    s.register(SensitiveKind::Secret, "another-value-9");
    s.register(SensitiveKind::Server, "198.51.100.7");
    assert_eq!(s.clean(text), a);
    // Every placeholder has the same length, whatever the value's length; the value is not in it.
    for (kind, short, long) in [
        (SensitiveKind::Secret, "abc", "x".repeat(300)),
        (
            SensitiveKind::Server,
            "a.io",
            format!("{}.example.net", "sub.".repeat(40)),
        ),
    ] {
        let p1 = ph(&s, kind, short);
        let p2 = ph(&s, kind, &long);
        assert_eq!(p1.len(), p2.len(), "{p1} {p2}");
        assert_ne!(p1, p2);
        assert!(rules::is_placeholder(&p1) && rules::is_placeholder(&p2));
        assert!(!p1.contains(short) && !p2.contains(&long));
    }
    assert_eq!(
        ph(&s, SensitiveKind::Secret, "abc").len(),
        "<secret->".len() + LABEL_HEX_CHARS
    );
    // The kind is part of the hash: the same text as a server and as a secret gets two placeholders.
    let as_server = ph(&Sanitizer::new(key_a), SensitiveKind::Server, "same-text");
    let as_secret = ph(&Sanitizer::new(key_a), SensitiveKind::Secret, "same-text");
    assert_ne!(
        as_server.trim_start_matches("<server-"),
        as_secret.trim_start_matches("<secret-")
    );
    // IP notations share one placeholder.
    assert_eq!(
        ph(&s, SensitiveKind::Server, "[2001:DB8:0::1]:443"),
        ph(&s, SensitiveKind::Server, "2001:db8::1")
    );
}

#[test]
fn keep_servers_scope_shows_addresses_only() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Server, "198.51.100.7");
    s.register(SensitiveKind::Secret, "Sup3r-Secret-Value");
    s.register(SensitiveKind::User, "someone");
    s.register(
        SensitiveKind::Url,
        "https://sub.example.org/s?token=Zx81Kq0LmPw7",
    );
    let text = "exit 198.51.100.7 pw Sup3r-Secret-Value user someone sub https://sub.example.org/s?token=Zx81Kq0LmPw7 host sub.example.org key Zx81Kq0LmPw7 C:\\Users\\Other\\x";
    let ui = s.clean_with(text, Scope::KeepServers);
    assert!(ui.starts_with("exit 198.51.100.7 pw <secret-"), "{ui}");
    for hidden in [
        "Sup3r-Secret-Value",
        "someone",
        "sub.example.org",
        "Zx81Kq0LmPw7",
        "Other",
    ] {
        assert_hidden(&ui, hidden);
    }
    let all = s.clean_with(text, Scope::All);
    assert_eq!(all, s.clean(text));
    assert_hidden(&all, "198.51.100.7");
    let json = json!({ "exitIp": "198.51.100.7", "server": "unregistered.example.net", "password": "x-123", "n": 1 });
    let ui = s.clean_json_with(&json, Scope::KeepServers);
    assert_eq!(ui["exitIp"], "198.51.100.7");
    assert_eq!(ui["server"], "unregistered.example.net");
    assert_eq!(ui["password"], ph(&s, SensitiveKind::Secret, "x-123"));
    let all = s.clean_json(&json);
    assert_eq!(all["exitIp"], ph(&s, SensitiveKind::Server, "198.51.100.7"));
    assert_eq!(
        all["server"],
        ph(&s, SensitiveKind::Server, "unregistered.example.net")
    );
}

#[test]
fn same_value_same_placeholder_everywhere() {
    let s = Sanitizer::unkeyed();
    s.set_group(
        "line-a",
        [
            (SensitiveKind::Server, "198.51.100.7"),
            (SensitiveKind::Secret, "Sup3r-Secret-Value"),
        ],
    );
    s.set_group("line-b", [(SensitiveKind::Server, "vpn.example.net")]);
    let a = s.clean("dial 198.51.100.7:443 with Sup3r-Secret-Value");
    let b = s.clean("again 198.51.100.7 and vpn.example.net, key sup3r-secret-value");
    let ip = ph(&s, SensitiveKind::Server, "198.51.100.7");
    let vpn = ph(&s, SensitiveKind::Server, "vpn.example.net");
    let secret = ph(&s, SensitiveKind::Secret, "Sup3r-Secret-Value");
    assert_eq!(a, format!("dial {ip}:443 with {secret}"));
    assert_eq!(b, format!("again {ip} and {vpn}, key {secret}"));
    let json = s.clean_json(&json!({ "message": "to 198.51.100.7", "server": "vpn.example.net" }));
    assert_eq!(
        json,
        json!({ "message": format!("to {ip}"), "server": vpn })
    );
    // A value found by a rule keeps its placeholder too.
    let first = s.clean("password=Unregistered-1");
    let second = s.clean("token: Unregistered-1");
    assert_eq!(
        first.trim_start_matches("password="),
        second.trim_start_matches("token: ")
    );
}

#[test]
fn longer_values_win_and_overlaps_are_merged() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Secret, "abcdef123");
    s.register(SensitiveKind::Secret, "abcdef123456");
    s.register(SensitiveKind::Secret, "123456zzzz");
    let (p1, p2, p3) = (
        ph(&s, SensitiveKind::Secret, "abcdef123"),
        ph(&s, SensitiveKind::Secret, "abcdef123456"),
        ph(&s, SensitiveKind::Secret, "123456zzzz"),
    );
    assert_eq!(s.clean("x abcdef123456 y"), format!("x {p2} y"));
    assert_eq!(s.clean("x abcdef123 y"), format!("x {p1} y"));
    // abcdef123456 and 123456zzzz overlap: nothing of either is left, both placeholders are shown.
    let merged = s.clean("abcdef123456zzzz");
    assert_eq!(merged, format!("{p2}{p3}"));
    // A value inside a longer secret word is still hidden.
    assert_eq!(
        s.clean("prefixabcdef123suffix"),
        format!("prefix{p1}suffix")
    );
}

#[test]
fn case_variants_are_hidden() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Server, "Vpn.Example.NET");
    s.register(SensitiveKind::Secret, "ÄbcDéf-Geheim-9");
    let vpn = ph(&s, SensitiveKind::Server, "vpn.example.net");
    let secret = ph(&s, SensitiveKind::Secret, "ÄbcDéf-Geheim-9");
    assert_eq!(
        s.clean("VPN.EXAMPLE.NET vpn.example.net"),
        format!("{vpn} {vpn}")
    );
    let text = s.clean("äbcdéf-geheim-9 / ÄBCDÉF-GEHEIM-9");
    assert_eq!(text, format!("{secret} / {secret}"));
}

#[test]
fn percent_encoded_variants_are_hidden() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Secret, "p@ss w+rd/1x");
    for text in [
        "p%40ss%20w%2Brd%2F1x",
        "p%40ss%20w%2brd%2f1x",
        "p@ss%20w+rd/1x",
        "p%40ss+w%2Brd/1x",
        "p%2540ss%2520w%252Brd%252F1x",
        "P%40SS%20W%2BRD%2F1X",
    ] {
        let cleaned = s.clean(&format!("?pw={text}&x=1"));
        let p = ph(&s, SensitiveKind::Secret, "p@ss w+rd/1x");
        assert_eq!(cleaned, format!("?pw={p}&x=1"), "{text}");
    }
}

#[test]
fn json_and_backslash_escaped_variants_are_hidden() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Secret, FAKE_PLUS_SECRET);
    s.register(SensitiveKind::Secret, "quote\"and\\slash");
    // What the C# encoder wrote for '+' (\u002B), and an escaped quote and backslash.
    let escaped = FAKE_PLUS_SECRET.replace('+', "\\u002B");
    let text = s.clean(&format!(r#"{{"k":"{escaped}","q":"quote\"and\\slash"}}"#));
    assert_hidden(&text, &escaped);
    assert!(!text.contains("plus") && !text.contains("fake"), "{text}");
    assert!(!text.contains("quote"), "{text}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&text).is_ok(),
        "{text}"
    );
}

#[test]
fn ip_addresses_in_any_notation() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Server, "2001:db8::1");
    s.register(SensitiveKind::Server, "198.51.100.7");
    for (text, expected) in [
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "<server-1>"),
        ("[2001:db8:0:0::1]:443", "[<server-1>]:443"),
        ("2001:db8:0:0:0:0:0:1%eth0", "<server-1>%eth0"),
        ("2001:db8::1:443", "<server-1>:443"),
        ("dial [2001:DB8::0001]", "dial [<server-1>]"),
        ("::ffff:198.51.100.7", "<server-2>"),
        ("::ffff:c633:6407", "<server-2>"),
        ("198.051.100.007:53", "<server-2>:53"),
        ("host=2001%3Adb8%3A%3A1", "host=<server-1>"),
    ] {
        let v6 = ph(&s, SensitiveKind::Server, "2001:db8::1");
        let v4 = ph(&s, SensitiveKind::Server, "198.51.100.7");
        let expected = expected
            .replace("<server-1>", &v6)
            .replace("<server-2>", &v4);
        assert_eq!(s.clean(text), expected, "{text}");
    }
    let v6 = ph(&s, SensitiveKind::Server, "2001:db8::1");
    // Other addresses are left alone, also when one is a prefix of the other.
    assert_eq!(s.clean("198.51.100.70"), "198.51.100.70");
    assert_eq!(s.clean("2001:db8::10"), "2001:db8::10");
    assert_eq!(s.clean("2001:db8::1a"), "2001:db8::1a");
    // Unbracketed "address:port" and a longer address that starts with the registered one cannot be told apart; the
    // registered prefix is hidden (the safe side).
    assert_eq!(s.clean("2001:db8::1:2:3:4:5"), format!("{v6}:2:3:4:5"));
}

#[test]
fn server_names_match_whole_labels_only() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Server, "vpn.example.net");
    let vpn = ph(&s, SensitiveKind::Server, "vpn.example.net");
    assert_eq!(s.clean("cdn.vpn.example.net"), format!("cdn.{vpn}"));
    assert_eq!(s.clean("myvpn.example.net"), "myvpn.example.net");
    assert_eq!(s.clean("vpn.example.network"), "vpn.example.network");
    assert_eq!(
        s.clean("服务器vpn.example.net已连接"),
        format!("服务器{vpn}已连接")
    );
}

#[test]
fn short_values_only_as_whole_tokens_and_tiny_ones_ignored() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Secret, "k9z");
    s.register(SensitiveKind::Secret, "ab");
    let p = ph(&s, SensitiveKind::Secret, "k9z");
    assert_eq!(
        s.clean("pw k9z, not k9zebra"),
        format!("pw {p}, not k9zebra")
    );
    assert_eq!(s.clean("ab cab"), "ab cab");
    assert_eq!(s.registered_count(), 2);
}

#[test]
fn groups_can_change_and_placeholders_stay() {
    let s = Sanitizer::unkeyed();
    s.set_group("line-a", [(SensitiveKind::Server, "vpn-a.example.net")]);
    s.set_group(
        "line-b",
        [
            (SensitiveKind::Server, "vpn-b.example.net"),
            (SensitiveKind::Server, "vpn-a.example.net"),
        ],
    );
    let a = ph(&s, SensitiveKind::Server, "vpn-a.example.net");
    let b = ph(&s, SensitiveKind::Server, "vpn-b.example.net");
    assert_eq!(
        s.clean("vpn-a.example.net vpn-b.example.net"),
        format!("{a} {b}")
    );
    s.remove_group("line-a");
    assert_eq!(s.clean("vpn-a.example.net"), a, "still in line-b");
    s.remove_group("line-b");
    assert_eq!(
        s.clean("vpn-a.example.net vpn-b.example.net"),
        "vpn-a.example.net vpn-b.example.net"
    );
    s.set_group("line-c", [(SensitiveKind::Server, "vpn-b.example.net")]);
    assert_eq!(
        s.clean("vpn-b.example.net"),
        b,
        "same placeholder as before"
    );
    s.unregister("VPN-B.example.net");
    assert_eq!(s.clean("vpn-b.example.net"), "vpn-b.example.net");
    s.register(SensitiveKind::Secret, "another-secret");
    s.clear();
    assert_eq!(s.registered_count(), 0);
    assert_eq!(s.clean("another-secret"), "another-secret");
    s.set_group("line-d", Vec::<(SensitiveKind, String)>::new());
    assert_eq!(s.registered_count(), 0);
}

#[test]
fn subscription_urls_hide_their_parts() {
    let s = Sanitizer::unkeyed();
    s.register(
        SensitiveKind::Url,
        "https://sub.example.org/api/v1/client/subscribe?token=Zx81Kq0LmPw7&flag=clash",
    );
    let whole = s.clean(
        "fetch https://sub.example.org/api/v1/client/subscribe?token=Zx81Kq0LmPw7&flag=clash done",
    );
    let url = ph(
        &s,
        SensitiveKind::Url,
        "https://sub.example.org/api/v1/client/subscribe?token=Zx81Kq0LmPw7&flag=clash",
    );
    assert!(url.starts_with("<url-"));
    assert_eq!(whole, format!("fetch {url} done"));
    let parts = s.clean("GET sub.example.org token Zx81Kq0LmPw7 /client/subscribe");
    assert_hidden(&parts, "sub.example.org");
    assert_hidden(&parts, "Zx81Kq0LmPw7");
    assert!(
        parts.ends_with("/client/subscribe"),
        "ordinary path words stay: {parts}"
    );
    // A token in the path, and a short value under a secret-looking query key.
    s.register(
        SensitiveKind::Url,
        "https://sub.example.org/s/AbCdEf0123456789xyz?pw=k9z",
    );
    let parts = s.clean("path AbCdEf0123456789xyz pw k9z");
    assert_hidden(&parts, "AbCdEf0123456789xyz");
    assert_hidden(&parts, "k9z");
    let s2 = Sanitizer::unkeyed();
    s2.register(SensitiveKind::Server, "vpn.example.net:8443");
    let host = ph(&s2, SensitiveKind::Server, "vpn.example.net");
    assert_eq!(
        s2.clean("vpn.example.net resolved"),
        format!("{host} resolved")
    );
}

#[test]
fn key_value_forms() {
    let s = Sanitizer::unkeyed();
    for (text, secret) in [
        (r#"{"password": "a b,c}d"}"#, "a b,c}d"),
        (r#"{"private_key":"k-123456"}"#, "k-123456"),
        (r#"{\"ssKey\":\"inner-ss-key\"}"#, "inner-ss-key"),
        ("password=hunter2xyz&next=1", "hunter2xyz"),
        ("obfs-password: obfs-secret-1", "obfs-secret-1"),
        ("psk = wireguard-psk", "wireguard-psk"),
        ("uuid='0f0f0f0f'", "0f0f0f0f"),
        ("sing-box run --token tok-123456 --verbose", "tok-123456"),
        ("Authorization: Bearer abcdefgh12345678", "abcdefgh12345678"),
        ("found process path: /usr/bin/app, user: someone", "someone"),
    ] {
        let cleaned = s.clean(text);
        assert_hidden(&cleaned, secret);
    }
    // Structure around the value is kept.
    let p = ph(&s, SensitiveKind::Secret, "a b,c}d");
    assert_eq!(
        s.clean(r#"{"password": "a b,c}d", "x": 1}"#),
        format!(r#"{{"password": "{p}", "x": 1}}"#)
    );
    // Literals and placeholders are not values.
    assert_eq!(
        s.clean(r#""password": null, "token": "<secret-0a1b2c3d>", "psk": "[已隐藏]""#),
        r#""password": null, "token": "<secret-0a1b2c3d>", "psk": "[已隐藏]""#
    );
    // Ordinary keys stay.
    assert_eq!(
        s.clean("port=443 mtu: 1280 keepalive=25"),
        "port=443 mtu: 1280 keepalive=25"
    );
}

#[test]
fn links_and_url_credentials() {
    let s = Sanitizer::unkeyed();
    let link = "vless://123e4567-e89b-12d3-a456-426614174000@203.0.113.9:443?security=reality&pbk=abc#Line%20A";
    let cleaned = s.clean(&format!("imported {link} ok"));
    assert_eq!(
        cleaned,
        format!("imported {} ok", s.label_text(Tag::Link, link))
    );
    let creds = s.clean("proxy http://someone:pa55word@192.0.2.10:8080/ up");
    let p = ph(&s, SensitiveKind::Secret, "someone:pa55word");
    assert_eq!(creds, format!("proxy http://{p}@192.0.2.10:8080/ up"));
    assert_eq!(
        s.clean("see https://example.org/path ok"),
        "see https://example.org/path ok"
    );
}

#[test]
fn user_profile_paths() {
    let s = Sanitizer::unkeyed();
    for (text, expected) in [
        (
            r"C:\Users\Someone\AppData\Local\app.exe",
            r"C:\Users\<user-1>\AppData\Local\app.exe",
        ),
        (
            r"C:\\Users\\Someone\\AppData",
            r"C:\\Users\\<user-1>\\AppData",
        ),
        ("c:/users/someone/x", "c:/users/<user-1>/x"),
        ("/home/someone/.config", "/home/<user-1>/.config"),
        ("/Users/someone/Library", "/Users/<user-1>/Library"),
        (r"C:\Users\Some One\Desktop", r"C:\Users\<user-2>\Desktop"),
        (
            r"profile at C:\Users\Someone is used",
            r"profile at C:\Users\<user-1> is used",
        ),
        (r"C:\Users\Public\Desktop", r"C:\Users\Public\Desktop"),
        (
            "https://example.org/home/index.html",
            "https://example.org/home/index.html",
        ),
    ] {
        let expected = expected
            .replace("<user-1>", &ph(&s, SensitiveKind::User, "someone"))
            .replace("<user-2>", &ph(&s, SensitiveKind::User, "some one"));
        assert_eq!(s.clean(text), expected, "{text}");
    }
}

#[test]
fn keys_fingerprints_macs_and_tokens() {
    let s = Sanitizer::unkeyed();
    for secret in [
        FAKE_WG_KEY,
        FAKE_PEER_KEY,
        FAKE_SS_KEY,
        "123e4567-e89b-12d3-a456-426614174000",
        "0123456789abcdef0123456789abcdef01234567",
        "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01",
        "aa:bb:cc:dd:ee:ff",
        "AA-BB-CC-DD-EE-FF",
    ] {
        let cleaned = s.clean(&format!("value {secret} end"));
        assert_hidden(&cleaned, secret);
    }
    // A key inside a path.
    assert_hidden(&s.clean(&format!("/keys/{FAKE_PEER_KEY}")), FAKE_PEER_KEY);
    // IPv6 tails are not MAC addresses; ordinary words and times stay.
    assert_eq!(
        s.clean("fe80::aa:bb:cc:dd:ee:ff"),
        "fe80::aa:bb:cc:dd:ee:ff"
    );
    let line = "+0800 2026-10-06 00:40:15 INFO [1721401095 0ms] outbound/direct[direct]: outbound connection to www.example.com:443";
    assert_eq!(s.clean(line), line);
}

#[test]
fn json_structure_is_kept() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Server, "198.51.100.7");
    s.register(SensitiveKind::Secret, "123456789");
    let value = json!({
        "server": "198.51.100.7",
        "server_port": 443,
        "server_name": "unregistered.example.org",
        "password": "plain-password",
        "secrets": { "line-a.password": "x1", "nested": [1, "two", true, null] },
        "exitIp": "203.0.113.50",
        "pin": 123456789,
        "port": 123456789,
        "secretSet": true,
        "dns": { "servers": [{ "address": "198.51.100.7:53" }] },
        "198.51.100.7": "key that is an address",
        (ph(&s, SensitiveKind::Server, "198.51.100.7")): "collides with the cleaned key",
        "message": "to 198.51.100.7 with \"password\": \"inline-pass\"",
        "ip_version": 6,
        "route": { "ip_cidr": ["192.0.2.0/24"] }
    });
    let cleaned = s.clean_json(&value);
    let text = serde_json::to_string(&cleaned).unwrap();
    for secret in [
        "198.51.100.7",
        "plain-password",
        "unregistered.example.org",
        "203.0.113.50",
        "inline-pass",
        "123456789",
        "\"x1\"",
        "\"two\"",
    ] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    let ip = ph(&s, SensitiveKind::Server, "198.51.100.7");
    let num = ph(&s, SensitiveKind::Secret, "123456789");
    assert_eq!(cleaned["server"], ip.as_str());
    assert_eq!(cleaned["server_port"], 443);
    assert_eq!(cleaned["port"], num.as_str());
    assert_eq!(cleaned["pin"], num.as_str());
    assert_eq!(cleaned["secretSet"], true);
    assert_eq!(cleaned["secrets"]["nested"][2], true);
    assert_eq!(cleaned["secrets"]["nested"][3], serde_json::Value::Null);
    assert_eq!(cleaned["ip_version"], 6);
    assert_eq!(cleaned["route"]["ip_cidr"][0], "192.0.2.0/24");
    assert_eq!(cleaned["dns"]["servers"][0]["address"], format!("{ip}:53"));
    assert!(cleaned.get(&ip).is_some());
    assert!(cleaned.get(format!("{ip}#2").as_str()).is_some());
    // Text in, text out, still valid JSON.
    let again = s.clean_json_text(&serde_json::to_string(&value).unwrap());
    assert!(serde_json::from_str::<serde_json::Value>(&again).is_ok());
    let not_json = s.clean_json_text("not json password=abc123");
    assert!(
        not_json.starts_with("not json password=<secret-") && !not_json.contains("abc123"),
        "{not_json}"
    );
}

/// Nothing registered at all: a sing-box configuration still loses its servers and credentials.
#[test]
fn unregistered_singbox_config_keeps_nothing_identifying() {
    let s = Sanitizer::unkeyed();
    let config = json!({
        "inbounds": [{ "type": "tun", "address": ["172.19.0.1/30"], "mtu": 1400 }],
        "endpoints": [{
            "type": "wireguard", "tag": "line-a", "address": ["10.0.0.2/16"], "private_key": FAKE_WG_KEY,
            "peers": [{ "address": "203.0.113.20", "port": 51820, "public_key": FAKE_PEER_KEY, "pre_shared_key": FAKE_SS_KEY,
                        "allowed_ips": ["0.0.0.0/0"] }]
        }],
        "outbounds": [
            { "type": "hysteria2", "tag": "line-b", "server": "hy.example.net", "server_port": 8443, "password": "hy-pass-1",
              "obfs": { "type": "salamander", "password": "obfs-pass-1" },
              "tls": { "enabled": true, "server_name": "sni.example.net", "certificate_public_key_sha256": ["pin-value-1"] } },
            { "type": "vless", "tag": "line-c", "server": "2001:db8::20", "server_port": 443, "uuid": "123e4567-e89b-12d3-a456-426614174000",
              "tls": { "reality": { "public_key": "reality-pbk-1", "short_id": "0a1b2c3d" } } },
            { "type": "shadowsocks", "tag": "line-d", "method": "2022-blake3-aes-128-gcm", "password": "ss-pass-1",
              "detour": "line-d-tls" },
            { "type": "shadowtls", "tag": "line-d-tls", "server": "198.51.100.30", "server_port": 443, "version": 3,
              "password": "stls-pass-1" }
        ],
        "dns": { "servers": [{ "type": "https", "server": "192.0.2.53" }] },
        "route": { "rules": [{ "ip_cidr": ["192.0.2.0/24"], "outbound": "direct" }] },
        "experimental": { "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "controller-secret-1" } }
    });
    let text = serde_json::to_string(&s.clean_json(&config)).unwrap();
    for leaked in [
        FAKE_WG_KEY,
        FAKE_PEER_KEY,
        FAKE_SS_KEY,
        "203.0.113.20",
        "hy.example.net",
        "hy-pass-1",
        "obfs-pass-1",
        "sni.example.net",
        "pin-value-1",
        "2001:db8::20",
        "123e4567",
        "reality-pbk-1",
        "0a1b2c3d",
        "ss-pass-1",
        "198.51.100.30",
        "stls-pass-1",
        "192.0.2.53",
        "controller-secret-1",
    ] {
        assert!(!text.contains(leaked), "{leaked} in {text}");
    }
    // What is needed to read the configuration stays.
    for kept in [
        "172.19.0.1/30",
        "10.0.0.2/16",
        "0.0.0.0/0",
        "51820",
        "8443",
        "salamander",
        "2022-blake3-aes-128-gcm",
        "192.0.2.0/24",
        "line-d-tls",
    ] {
        assert!(text.contains(kept), "{kept} missing from {text}");
    }
}

#[test]
fn cleaning_twice_changes_nothing_more() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Server, "198.51.100.7");
    s.register(SensitiveKind::Secret, FAKE_PASSWORD);
    for text in [
        format!("password={FAKE_PASSWORD} to 198.51.100.7 key {FAKE_WG_KEY}"),
        r"C:\Users\Someone\x vless://u@h:1 Bearer abcdefgh12345678".to_owned(),
        "\"token\": \"t-1234567\", user: someone".to_owned(),
    ] {
        let once = s.clean(&text);
        assert_eq!(s.clean(&once), once, "{text}");
    }
}

#[test]
fn debug_output_never_shows_values() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Secret, FAKE_PASSWORD);
    let debug = format!("{s:?}");
    assert!(!debug.contains(FAKE_PASSWORD));
    assert!(debug.contains("values: 1"));
}

#[test]
fn long_lines_are_cleaned_quickly() {
    let s = Sanitizer::unkeyed();
    for i in 0..200 {
        s.set_group(
            &format!("line-{i}"),
            [
                (SensitiveKind::Server, format!("vpn{i}.example.net")),
                (SensitiveKind::Secret, format!("secret-value-{i:04}")),
            ],
        );
    }
    let mut line = String::new();
    for i in 0..20_000 {
        line.push_str(&format!(
            "conn {i} to vpn{}.example.net:443 pw=%73ecret-value-{:04} ",
            i % 200,
            i % 200
        ));
    }
    let started = std::time::Instant::now();
    let cleaned = s.clean(&line);
    let elapsed = started.elapsed();
    assert!(!cleaned.contains("example.net"));
    assert!(!cleaned.contains("ecret-value"));
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "took {elapsed:?} for {} bytes",
        line.len()
    );
}

#[test]
fn adversarial_inputs_stay_linear() {
    let s = Sanitizer::unkeyed();
    s.register(SensitiveKind::Server, "2001:db8::1");
    s.register(SensitiveKind::Server, "198.51.100.7");
    s.register(SensitiveKind::Secret, "aaaaaa");
    for text in [
        "token=".repeat(100_000),
        "token=\"".repeat(100_000),
        "\\\"token\\\":".repeat(60_000),
        format!("{}==", "A/".repeat(200_000)),
        "1:".repeat(200_000),
        "1.".repeat(200_000),
        "a".repeat(400_000),
        "%61".repeat(100_000),
        "C:\\Users\\".repeat(50_000),
    ] {
        let started = std::time::Instant::now();
        let _ = s.clean(&text);
        let elapsed = started.elapsed();
        assert!(
            // Unoptimised test builds take about a second for the worst of these; quadratic behaviour would take minutes.
            elapsed < std::time::Duration::from_secs(8),
            "{elapsed:?} for {:?}...",
            &text[..20]
        );
    }
}

#[test]
fn os_user_names_are_distinct_and_not_empty() {
    let names = os_user_names();
    let mut seen = HashSet::new();
    for n in &names {
        assert!(!n.trim().is_empty());
        assert!(seen.insert(n.to_lowercase()));
    }
}

mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn any_text_is_cleaned_without_panicking(text in any::<String>()) {
            let s = Sanitizer::unkeyed();
            s.register(SensitiveKind::Server, "198.51.100.7");
            s.register(SensitiveKind::Secret, "Sup3r-Secret-Value");
            let _ = s.clean(&text);
            let _ = s.clean_json_text(&text);
        }

        #[test]
        fn escape_heavy_text_is_cleaned_without_panicking(text in r#"[%\\u0-9a-fA-F"':=@/\[\]{}<>. -]{0,200}"#) {
            let s = Sanitizer::unkeyed();
            s.register(SensitiveKind::Server, "2001:db8::1");
            s.register(SensitiveKind::Secret, "a%2Bb\\u0041c");
            let _ = s.clean(&text);
        }

        #[test]
        fn registered_secrets_never_survive(
            secret in "[A-Za-z0-9]{8,24}",
            pieces in proptest::collection::vec(any::<String>(), 0..6),
            upper in any::<bool>(),
        ) {
            let s = Sanitizer::unkeyed();
            s.register(SensitiveKind::Secret, secret.clone());
            let shown = if upper { secret.to_uppercase() } else { secret.clone() };
            let text = pieces.join(&shown);
            let cleaned = s.clean(&text);
            prop_assert!(!cleaned.to_ascii_lowercase().contains(&secret.to_ascii_lowercase()), "{:?}", cleaned);
        }

        #[test]
        fn registered_servers_never_survive_as_tokens(
            a in 0u8..=255, b in 0u8..=255,
            before in "[ ,;:=\\[\\(\"'/]{1,2}", after in "[ ,;:=\\]\\)\"'/]{1,2}",
            noise in any::<String>(),
        ) {
            let s = Sanitizer::unkeyed();
            let ip = format!("203.0.{a}.{b}");
            s.register(SensitiveKind::Server, ip.clone());
            let text = format!("{noise}{before}{ip}{after}{noise}");
            let cleaned = s.clean(&text);
            prop_assert!(!cleaned.contains(&format!("{before}{ip}{after}")), "{:?}", cleaned);
        }

        #[test]
        fn json_stays_json(keys in proptest::collection::vec("[a-zA-Z_]{1,12}", 1..8), values in proptest::collection::vec(any::<String>(), 1..8)) {
            let s = Sanitizer::unkeyed();
            s.register(SensitiveKind::Secret, "Sup3r-Secret-Value");
            let mut map = serde_json::Map::new();
            for (k, v) in keys.iter().zip(values.iter()) {
                map.insert(k.clone(), serde_json::Value::String(format!("{v} Sup3r-Secret-Value {v}")));
            }
            let text = serde_json::to_string(&serde_json::Value::Object(map)).unwrap();
            let cleaned = s.clean_json_text(&text);
            let parsed: serde_json::Value = serde_json::from_str(&cleaned).unwrap();
            prop_assert!(!cleaned.contains("Sup3r-Secret-Value"));
            let distinct = keys.iter().zip(values.iter()).map(|(k, _)| k).collect::<HashSet<_>>().len();
            prop_assert_eq!(parsed.as_object().map(|m| m.len()), Some(distinct));
        }
    }
}

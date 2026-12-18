//! The validator compares against the same constants the builder uses, so an edit to one of them passes both; these
//! reviewed copies are what catches it. Change them together, on purpose. (C#: ConfigTests.Shared_constants_are_the_reviewed_ones.)
#![allow(
    clippy::type_complexity,
    clippy::string_slice,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use qz_config::constants::*;

#[test]
fn shared_constants_are_the_reviewed_ones() {
    assert_eq!(
        FORCE_EXIT,
        [
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "gvt1.com",
            "gvt2.com",
            "ggpht.com",
            "pki.goog",
            "recaptcha.net",
            "doubleclick.net",
            "googleadservices.com",
            "googlesyndication.com",
            "googletagmanager.com",
            "google-analytics.com",
            "googletagservices.com",
            "app-measurement.com",
            "2mdn.net",
            "c.admob.com",
            "googleanalytics.com",
            "googleoptimize.com",
            "update.crashlytics.com",
            "youtube.com",
            "ytimg.com",
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "icloud.com",
            "icloud-content.com",
            "apple-cloudkit.com",
            "me.com",
            "raw.githubusercontent.com",
        ]
    );
    assert_eq!(TUN_ADDRESSES, ["172.30.0.1/30", "fdfe:dcba:9876::1/126"]);
    assert_eq!(TUN_INTERFACE_NAME, "QingzhouTunnel");
    assert_eq!((TUN_STACK, TUN_MTU), ("mixed", 1280));
    assert_eq!((TUN_UDP_TIMEOUT, TUN_UDP_NAT_MAX), ("1m", 4096));
    assert_eq!(
        (MAINLAND_DNS_SERVER, MAINLAND_DNS_NAME, REMOTE_DNS_SERVER),
        ("223.5.5.5", "dns.alidns.com", "1.1.1.1")
    );
    assert_eq!(
        (PROBE_HOST, PROBE_ANSWER),
        ("probe.qingzhou.internal", "192.0.2.53")
    );
    assert_eq!(
        (MAX_PROGRAMS, MAX_LINES, MIN_CONTROLLER_SECRET_LEN),
        (256, 64, 32)
    );
    assert_eq!(
        SS2022_METHODS,
        [
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305"
        ]
    );
    assert_eq!(
        (UI_PROGRAM, SERVICE_PROGRAM, CORE_PROGRAM),
        ("Qingzhou.exe", "QingzhouService.exe", "sing-box.exe")
    );
    assert_eq!(
        NEVER_DIRECT,
        ["Qingzhou.exe", "QingzhouService.exe", "sing-box.exe"]
    );
    assert_eq!(
        AWESUN_NEVER_DIRECT,
        ["awesun-mcp-server.exe", "ssh.exe", "rdp.exe"]
    );
    assert_eq!(
        SHARED_HOSTS,
        [
            "svchost.exe",
            "dllhost.exe",
            "rundll32.exe",
            "msedgewebview2.exe",
            "conhost.exe",
            "explorer.exe",
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "python.exe",
            "pythonw.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "backgroundtaskhost.exe",
            "backgroundtransferhost.exe",
            "taskhostw.exe",
            "runtimebroker.exe",
            "sihost.exe",
            "wmiprvse.exe",
            "wsmprovhost.exe",
            "wwahost.exe",
            "msiexec.exe",
            "regsvr32.exe",
            "powershell_ise.exe",
            "wsl.exe",
            "wslhost.exe",
            "java.exe",
            "javaw.exe",
            "node.exe",
            "bun.exe",
            "deno.exe",
        ]
    );
    assert_eq!(TUN_IPV4_NETWORK, "172.30.0.0/30");
}

/// The public resolvers that may never be line servers include both DNS servers the configuration itself uses
/// and every mainland encrypted-DNS address.
#[test]
fn public_dns_table_covers_the_resolvers_in_use() {
    let nets: Vec<qz_config::Ipv4Net> = PUBLIC_DNS_NETWORKS
        .iter()
        .map(|n| qz_config::Ipv4Net::parse(n).unwrap())
        .collect();
    for ip in MAINLAND_ENCRYPTED_DNS.iter().chain([
        &REMOTE_DNS_SERVER,
        &MAINLAND_DNS_SERVER,
        &"8.8.8.8",
        &"9.9.9.9",
    ]) {
        let ip = ip.parse().unwrap();
        assert!(nets.iter().any(|n| n.contains(ip)), "{ip}");
    }
    // None of the documentation ranges the tests use as line servers.
    for ip in ["192.0.2.1", "198.51.100.20", "203.0.113.10"] {
        let ip = ip.parse().unwrap();
        assert!(!nets.iter().any(|n| n.contains(ip)), "{ip}");
    }
}

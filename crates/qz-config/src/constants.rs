//! Every constant the builder writes and the validator compares against.
//!
//! The validator uses the same constants as the builder, so a wrong edit here passes both; the reviewed copies in
//! `tests/constants.rs` are what catches it. Change them together, on purpose.

/// Tag of the hot-switch selector.
pub const SELECTOR_TAG: &str = "exit";
/// Tag of the only direct outbound.
pub const DIRECT_TAG: &str = "direct";
/// Tag of the TUN inbound.
pub const TUN_TAG: &str = "tun-in";
/// Tag of the DNS server reached through the selected line.
pub const REMOTE_DNS: &str = "dns-remote";
/// Tag of the mainland DNS server, dialed directly.
pub const MAINLAND_DNS: &str = "dns-cn";
/// AliDNS over HTTPS, dialed directly; answers only geosite-cn names.
pub const MAINLAND_DNS_SERVER: &str = "223.5.5.5";
/// TLS server name checked on the mainland DNS server.
pub const MAINLAND_DNS_NAME: &str = "dns.alidns.com";
/// Cloudflare over HTTPS through the selected line; answers everything else.
pub const REMOTE_DNS_SERVER: &str = "1.1.1.1";
/// Suffix of the ShadowTLS transport that a Shadowsocks line dials through.
pub const TLS_LAYER_SUFFIX: &str = "-tls";
/// Prefix of line tags made by [`crate::line_tag`].
pub const LINE_TAG_PREFIX: &str = "exit-";

/// Tags no line may take.
pub const RESERVED_TAGS: [&str; 5] = [SELECTOR_TAG, DIRECT_TAG, TUN_TAG, REMOTE_DNS, MAINLAND_DNS];

/// The TUN adapter's addresses. Without the IPv4 one, sing-tun adds no IPv4 routes and Windows sends all IPv4 outside the
/// tunnel; without the IPv6 one, IPv6 is blocked. The validator pins both, and the stack, since gvisor drops the address check.
pub const TUN_ADDRESSES: [&str; 2] = ["172.30.0.1/30", "fdfe:dcba:9876::1/126"];
/// The TUN's IPv4 network, which no line server may be in.
pub const TUN_IPV4_NETWORK: &str = "172.30.0.0/30";
/// The tunnel adapter's name, always the same, so that the service (and the check for another VPN) recognises its own
/// adapter. Deliberately not the earlier version's name: an adapter that version left behind is not taken for this one.
pub const TUN_INTERFACE_NAME: &str = "QingzhouTunnel";
/// TUN stack.
pub const TUN_STACK: &str = "mixed";
/// TUN MTU.
pub const TUN_MTU: i64 = 1280;
/// UDP NAT limits on the TUN inbound: idle UDP sessions are dropped after a minute and at most 4096 are kept, a mitigation
/// for Windows running out of UDP ports (Tcpip 4266). `udp_mapping` and `udp_filtering` keep their defaults.
pub const TUN_UDP_TIMEOUT: &str = "1m";
/// See [`TUN_UDP_TIMEOUT`].
pub const TUN_UDP_NAT_MAX: i64 = 4096;

/// Rule set tags.
pub const FORCE_EXIT_SET: &str = "force-exit";
/// Inline set of mainland Alibaba Cloud blocks.
pub const CN_EXTRA_SET: &str = "cn-extra";
/// Local binary set of mainland IP blocks.
pub const GEOIP_CN_SET: &str = "geoip-cn";
/// Local binary set of mainland domain names.
pub const GEOSITE_CN_SET: &str = "geosite-cn";

/// Name the app's DNS probe asks for: A gets [`PROBE_ANSWER`], every other type an empty NOERROR.
pub const PROBE_HOST: &str = "probe.qingzhou.internal";
/// The A record answered for [`PROBE_HOST`].
pub const PROBE_ANSWER: &str = "192.0.2.53";

/// Upper limit of each program list (direct programs, and programs sent through a chosen line or blocked), the same as
/// the protocol's limit.
pub const MAX_PROGRAMS: usize = 256;
/// Upper limit of the lines loaded into one configuration.
pub const MAX_LINES: usize = 64;
/// Shortest clash API secret accepted.
pub const MIN_CONTROLLER_SECRET_LEN: usize = 32;

/// Domains that must always resolve through the remote DNS and leave through the selected line, even though geosite-cn
/// lists some of them (Google and AI services resolved to mainland nodes and went out through the real IP).
pub const FORCE_EXIT: [&str; 35] = [
    // Google account-linked services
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
    // Google advertising and measurement hosts that the mainland site list carries: resolved by mainland DNS and
    // reached from the real address they would tie the real address to the Google account (the earlier version listed
    // this as an open gap).
    "googletagservices.com",
    "app-measurement.com",
    "2mdn.net",
    "c.admob.com",
    "googleanalytics.com",
    "googleoptimize.com",
    "update.crashlytics.com",
    "youtube.com",
    "ytimg.com",
    // AI services
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    // iCloud on an overseas Apple ID; apple.com and mzstatic.com deliberately stay as they are.
    "icloud.com",
    "icloud-content.com",
    "apple-cloudkit.com",
    "me.com",
    // Rule-set downloads follow the selected line.
    "raw.githubusercontent.com",
];

/// Mainland encrypted-DNS resolvers (AliDNS, DNSPod, Baidu). Clients using them over DoH/DoT would resolve outside the
/// split DNS through the real IP, so their 443/853 is rejected and clients fall back to plain DNS, which is hijacked.
pub const MAINLAND_ENCRYPTED_DNS: [&str; 7] = [
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    "119.28.28.28",
    "1.12.12.12",
    "120.53.53.53",
    "180.76.76.76",
];
/// The IPv6 addresses of the same resolvers.
pub const MAINLAND_ENCRYPTED_DNS_V6: [&str; 4] = [
    "2400:3200::1",
    "2400:3200:baba::1",
    "2402:4e00::",
    "2400:da00::6666",
];

/// What the reject rule matches: every IPv4 address as /32, then every IPv6 address as /128.
pub fn mainland_encrypted_dns_cidrs() -> Vec<String> {
    MAINLAND_ENCRYPTED_DNS
        .iter()
        .map(|ip| format!("{ip}/32"))
        .chain(
            MAINLAND_ENCRYPTED_DNS_V6
                .iter()
                .map(|ip| format!("{ip}/128")),
        )
        .collect()
}

/// Alibaba Cloud mainland blocks in 8.128.0.0/10 that geoip-cn lacks: only the parts chnroutes2 lists as mainland
/// (misakaio/chnroutes2 chnroutes.txt at 33efceb4, 2026-10-18, lines 33-59).
pub const CN_EXTRA_CIDRS: [&str; 27] = [
    "8.128.4.0/22",
    "8.128.32.0/19",
    "8.128.64.0/19",
    "8.128.96.0/20",
    "8.129.0.0/16",
    "8.130.0.0/15",
    "8.132.0.0/14",
    "8.136.0.0/13",
    "8.144.0.0/14",
    "8.148.0.0/19",
    "8.148.36.0/22",
    "8.148.41.0/24",
    "8.148.43.0/24",
    "8.148.64.0/18",
    "8.148.128.0/17",
    "8.149.0.0/16",
    "8.150.0.0/19",
    "8.150.32.0/21",
    "8.150.64.0/23",
    "8.152.0.0/13",
    "8.160.0.0/15",
    "8.162.0.0/17",
    "8.163.0.0/16",
    "8.164.0.0/14",
    "8.168.0.0/15",
    "8.176.0.0/17",
    "8.176.128.0/19",
];

/// Alibaba Cloud international (overseas regions). No cn-extra block may touch it.
pub const ALIBABA_CLOUD_INTERNATIONAL: &str = "8.208.0.0/12";

/// Shadowsocks 2022 methods, the only ones allowed inside ShadowTLS (which authenticates but does not encrypt).
pub const SS2022_METHODS: [&str; 3] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// File name of Qingzhou's user interface.
pub const UI_PROGRAM: &str = "Qingzhou.exe";
/// File name of Qingzhou's background service. It sends the exit checks, so its traffic must leave through the selected
/// line; other crates compare their own executable name with this constant.
pub const SERVICE_PROGRAM: &str = "QingzhouService.exe";
/// File name of the network core.
pub const CORE_PROGRAM: &str = "sing-box.exe";

/// Programs that may never go direct or through a chosen line: the exit checks come from the service process and must
/// leave through the selected line (if they left through the real IP or another line, the check would report a leak or
/// confirm the wrong exit); the interface and the core are Qingzhou's own as well. Matched ignoring case, on both the
/// direct-program list and the program-to-line list.
pub const NEVER_DIRECT: [&str; 3] = [UI_PROGRAM, SERVICE_PROGRAM, CORE_PROGRAM];
/// Parts of the AweSun install that keep the selected line: its MCP server, SSH and RDP helpers reach arbitrary hosts.
pub const AWESUN_NEVER_DIRECT: [&str; 3] = ["awesun-mcp-server.exe", "ssh.exe", "rdp.exe"];
/// Shared hosts and script interpreters: sending one direct would send whatever runs inside it direct. Matched ignoring
/// case. Windows hosts that run other components' code or connect on their behalf (service, COM, DLL and WebView hosts,
/// background tasks and transfers, the runtime broker, the shell, WMI and remote PowerShell providers, packaged web apps,
/// installers and registration), command and script interpreters, WSL (everything inside the Linux system), and the Java
/// and JavaScript runtimes.
pub const SHARED_HOSTS: [&str; 32] = [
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
];

/// Why a program name may not be on a list.
pub const NOT_A_PROGRAM: &str = "必须是 .exe 程序名（不带文件夹），且不能是轻舟或 sing-box 自己";
/// See [`NOT_A_PROGRAM`].
pub const AWESUN_PART: &str =
    "不能是向日葵里不该直连的组件（awesun-mcp-server.exe、ssh.exe、rdp.exe）";
/// See [`NOT_A_PROGRAM`].
pub const SHARED_HOST: &str =
    "不能是共享宿主或脚本解释器（svchost.exe、cmd.exe、powershell.exe、python.exe 等）";

/// Top-level keys the builder writes.
pub const TOP_LEVEL_KEYS: [&str; 7] = [
    "log",
    "dns",
    "inbounds",
    "endpoints",
    "outbounds",
    "route",
    "experimental",
];

/// The TUN fields the builder writes. Everything else sing-box offers (route_address, *_exclude_* sets, include/exclude
/// interface, uid or package lists, auto_redirect, dns_address, ...) could change which traffic the tunnel takes.
pub const TUN_KEYS: [&str; 12] = [
    "type",
    "tag",
    "interface_name",
    "address",
    "mtu",
    "auto_route",
    "strict_route",
    "dns_mode",
    "stack",
    "route_exclude_address",
    "udp_timeout",
    "udp_nat_max",
];

/// Public DNS resolvers on anycast addresses, as IPv4 networks. No line server may be inside one of them (the node module
/// refuses them as well). This once kept them from being routed around the tunnel; nothing is routed around it now.
pub const PUBLIC_DNS_NETWORKS: [&str; 43] = [
    "1.1.1.0/24",       // Cloudflare
    "1.0.0.0/24",       // Cloudflare
    "8.8.8.0/24",       // Google
    "8.8.4.0/24",       // Google
    "9.9.9.0/24",       // Quad9
    "149.112.112.0/24", // Quad9
    "208.67.222.0/24",  // OpenDNS
    "208.67.220.0/24",  // OpenDNS
    "94.140.14.0/24",   // AdGuard
    "94.140.15.0/24",   // AdGuard
    "185.222.222.0/24", // DNS.SB
    "45.11.45.0/24",    // DNS.SB
    "76.76.2.0/24",     // Control D
    "76.76.10.0/24",    // Control D
    "77.88.8.0/24",     // Yandex
    "64.6.64.0/24",     // Verisign
    "64.6.65.0/24",     // Verisign
    "4.2.2.0/24",       // Level3
    "84.200.69.0/24",   // DNS.Watch
    "84.200.70.0/24",   // DNS.Watch
    "8.26.56.0/24",     // Comodo
    "8.20.247.0/24",    // Comodo
    "156.154.70.0/24",  // Neustar
    "156.154.71.0/24",  // Neustar
    "101.101.101.0/24", // TWNIC
    "168.95.1.0/24",    // HiNet
    "168.95.192.0/24",  // HiNet
    "223.5.5.0/24",     // AliDNS
    "223.6.6.0/24",     // AliDNS
    "119.29.29.0/24",   // DNSPod
    "119.28.28.0/24",   // DNSPod
    "1.12.12.0/24",     // DNSPod
    "120.53.53.0/24",   // DNSPod
    "180.76.76.0/24",   // Baidu
    "114.114.114.0/24", // 114DNS
    "114.114.115.0/24", // 114DNS
    "1.2.4.0/24",       // CNNIC
    "210.2.4.0/24",     // CNNIC
    "117.50.10.0/24",   // OneDNS
    "101.226.4.0/24",   // 360
    "218.30.118.0/24",  // 360
    "182.254.116.0/24", // DNSPod
    "182.254.118.0/24", // DNSPod
];

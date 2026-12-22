//! OpenVPN client files (`.ovpn`, `.conf`) with everything inline, as most providers export them.
//!
//! Only what describes the connection to the server is read. Routes, DNS, scripts and adapter
//! settings are dropped (traffic is decided by Qingzhou), files referenced by path are refused
//! (the text alone does not hold them), and a setting that makes the connection stricter but that
//! the core lacks is refused too, never silently dropped.

use std::collections::{HashMap, HashSet};

use super::build::{Raw, RawOpenVpn, failure, finish, secret};
use super::uri::redacted;
use super::{Ctx, FailureKind, ImportFailure, ImportedNode};
use crate::limits::MAX_PEM_BYTES;
use crate::model::Protocol;
use crate::notice::{Notice, NoticeCode, dropped};
use crate::openvpn::{ControlWrapKind, certificate_blocks, pack_private_key};
use crate::text::{short_name, short_text};

/// Provider files carry at most a few hundred remotes and routes.
const MAX_DIRECTIVES: usize = 4096;
/// Longest inline block: a certificate with its readable dump.
const MAX_BLOCK_BYTES: usize = 4 * MAX_PEM_BYTES;

/// Directives that tell an OpenVPN client file from other text.
const MARKERS: &[&str] = &[
    "client",
    "remote",
    "dev",
    "dev-type",
    "proto",
    "tls-client",
    "auth-user-pass",
    "ca",
    "cert",
    "key",
    "resolv-retry",
    "nobind",
    "persist-key",
    "persist-tun",
    "remote-cert-tls",
    "cipher",
    "data-ciphers",
    "verb",
    "pull",
    "secret",
    "ifconfig",
];

/// Directives without effect here: they describe the program, or the core does the same anyway.
const HARMLESS: &[&str] = &[
    "allow-recursive-routing",
    "auth-nocache",
    "auth-retry",
    "bind",
    "client",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "dev-node",
    "disable-dco",
    "disable-occ",
    "engine",
    "explicit-exit-notify",
    "fast-io",
    "float",
    "group",
    "hand-window",
    "ignore-unknown-option",
    "inactive",
    "keepalive",
    "key-method",
    "link-mtu",
    "log",
    "log-append",
    "lport",
    "machine-readable-output",
    "management",
    "management-hold",
    "management-query-passwords",
    "mssfix",
    "mtu-disc",
    "mtu-test",
    "mute",
    "mute-replay-warnings",
    "ncp-disable",
    "nobind",
    "opt-verify",
    "persist-key",
    "persist-local-ip",
    "persist-remote-ip",
    "persist-tun",
    "ping",
    "ping-exit",
    "ping-restart",
    "ping-timer-rem",
    "providers",
    "pull",
    "push-peer-info",
    "rcvbuf",
    "redirect-gateway",
    "remap-usr1",
    "remote-random",
    "remote-random-hostname",
    "reneg-bytes",
    "reneg-pkts",
    "reneg-sec",
    "replay-persist",
    "replay-window",
    "resolv-retry",
    "script-security",
    "server-poll-timeout",
    "sndbuf",
    "socket-flags",
    "status",
    "suppress-timestamps",
    "tcp-nodelay",
    "tcp-queue-limit",
    "tls-client",
    "tls-exit",
    "tls-timeout",
    "topology",
    "tran-window",
    "tun-mtu",
    "tun-mtu-extra",
    "txqueuelen",
    "udp-mtu",
    "up-delay",
    "up-restart",
    "user",
    "verb",
    "windows-driver",
];

/// Whether `text` reads as an OpenVPN client file: at least two different directives of one,
/// one of them naming a server or holding a certificate.
pub(crate) fn looks_like_openvpn(text: &str) -> bool {
    let mut seen = HashSet::new();
    let mut anchor = false;
    let mut block: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if let Some(end) = &block {
            if line == end {
                block = None;
            }
            continue;
        }
        if let Some(tag) = open_tag(line) {
            anchor |= matches!(tag, "ca" | "connection" | "cert");
            seen.insert(format!("<{tag}>"));
            block = Some(format!("</{tag}>"));
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(first) = words.next() else { continue };
        let first = first.trim_start_matches("--");
        if MARKERS.contains(&first) {
            anchor |= matches!(first, "remote" | "ca") && words.next().is_some();
            seen.insert(first.to_owned());
        }
        if anchor && seen.len() >= 2 {
            return true;
        }
    }
    anchor && seen.len() >= 2
}

fn open_tag(line: &str) -> Option<&str> {
    let tag = line.strip_prefix('<')?.strip_suffix('>')?;
    (!tag.is_empty()
        && !tag.starts_with('/')
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    .then_some(tag)
}

/// Splits one line into words as OpenVPN does: `"…"` (with backslash escapes), `'…'` (verbatim),
/// comments from an unquoted `#` or `;` at the start of a word. `None` when a quote is not closed.
fn words(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        match chars.peek() {
            None | Some('#' | ';') => return Some(out),
            Some(_) => {}
        }
        let mut word = String::new();
        let mut quote: Option<char> = None;
        loop {
            match (quote, chars.next()) {
                (None, None) => break,
                (Some(_), None) => return None,
                (None, Some(c)) if c.is_whitespace() => break,
                (None, Some(c @ ('"' | '\''))) => quote = Some(c),
                (Some(q), Some(c)) if c == q => quote = None,
                (None | Some('"'), Some('\\')) => word.push(chars.next()?),
                (_, Some(c)) => word.push(c),
            }
        }
        out.push(word);
    }
}

#[derive(Default, Clone)]
struct Remote {
    host: String,
    port: Option<String>,
    proto: Option<String>,
}

#[derive(Default)]
struct Parsed {
    remotes: Vec<Remote>,
    port: Option<String>,
    proto: Option<String>,
    blocks: HashMap<String, String>,
    /// Files named by path, by directive.
    files: Vec<(String, String)>,
    key_direction: Option<String>,
    friendly_name: Option<String>,
    raw: RawOpenVpn,
    notices: Vec<Notice>,
    told: HashSet<String>,
}

impl Parsed {
    /// One notice per directive, however often it appears (`route` can appear hundreds of times).
    fn drop_once(&mut self, name: &str) {
        if self.told.insert(name.to_owned()) {
            self.notices.push(dropped(name));
        }
    }
}

type Refusal = (FailureKind, String);

fn unsupported(message: impl Into<String>) -> Refusal {
    (FailureKind::UnsupportedFeature, message.into())
}

/// Parses one OpenVPN client file.
pub(crate) fn parse(text: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let excerpt = format!("OpenVPN 配置（{} 字节）", text.len());
    let fail = |(kind, message): Refusal| failure(kind, message, &excerpt);
    let mut p = Parsed::default();
    read(text, &mut p).map_err(fail)?;
    into_node(p, text.len(), &excerpt, ctx)
}

fn read(text: &str, p: &mut Parsed) -> Result<(), Refusal> {
    let mut lines = text.lines().enumerate();
    let mut count = 0usize;
    let mut connection: Option<Remote> = None;
    while let Some((index, line)) = lines.next() {
        let trimmed = line.trim();
        if trimmed == "</connection>" {
            if let Some(c) = connection.take()
                && !c.host.is_empty()
            {
                p.remotes.push(c);
            }
            continue;
        }
        if trimmed == "<connection>" {
            connection = Some(Remote::default());
            continue;
        }
        if let Some(tag) = open_tag(trimmed) {
            let end = format!("</{tag}>");
            let mut body = String::new();
            let mut closed = false;
            for (_, l) in lines.by_ref() {
                if l.trim() == end {
                    closed = true;
                    break;
                }
                if body.len() + l.len() > MAX_BLOCK_BYTES {
                    return Err((
                        FailureKind::InvalidField,
                        format!("<{tag}> 里的内容太长了。"),
                    ));
                }
                body.push_str(l);
                body.push('\n');
            }
            if !closed {
                return Err((
                    FailureKind::Malformed,
                    format!("第 {} 行的 <{tag}> 没有对应的 </{tag}>。", index + 1),
                ));
            }
            match tag {
                "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2"
                | "auth-user-pass" => {
                    p.blocks.insert(tag.to_owned(), body);
                }
                "extra-certs" | "dh" => {}
                other => check_refused(other, &[])?,
            }
            continue;
        }
        let Some(w) = words(trimmed) else {
            return Err((
                FailureKind::Malformed,
                format!("第 {} 行的引号没有配对。", index + 1),
            ));
        };
        let Some((name, args)) = w.split_first() else {
            continue;
        };
        count += 1;
        if count > MAX_DIRECTIVES {
            return Err((
                FailureKind::Malformed,
                "配置里的项太多，不像 OpenVPN 配置。".to_owned(),
            ));
        }
        directive(name.trim_start_matches("--"), args, p, connection.as_mut())?;
    }
    if connection.is_some() {
        return Err((
            FailureKind::Malformed,
            "<connection> 没有对应的 </connection>。".to_owned(),
        ));
    }
    Ok(())
}

/// Settings that would leave the line unable to connect, or connecting with a weaker check than
/// the file asks for.
fn check_refused(name: &str, args: &[String]) -> Result<(), Refusal> {
    let message = match name {
        "secret" => {
            "这份配置用的是静态密钥模式（secret），没有前向保密，新版 OpenVPN 也已停用，轻舟不支持。"
        }
        "pkcs12" => {
            "证书打包在 PKCS#12（.p12）里，轻舟读不了；请向服务方要一份证书写在里面的 .ovpn 文件。"
        }
        "pkcs11-id"
        | "pkcs11-providers"
        | "cryptoapicert"
        | "management-external-key"
        | "management-external-cert" => "这份配置要用系统或硬件里的证书，轻舟不支持。",
        "http-proxy" | "http-proxy-user-pass" | "socks-proxy" => {
            "这份配置要先经过一个代理再连 OpenVPN 服务器，轻舟不支持。"
        }
        "static-challenge" => "这台服务器每次登录都要输入动态验证码，轻舟暂不支持。",
        "server" | "server-bridge" | "tls-server" | "mode" => {
            "这是 OpenVPN 服务器的配置，要导入客户端的配置。"
        }
        "fragment" => "这份配置要求 OpenVPN 自己分片（fragment），轻舟不支持。",
        "scramble" => "这份配置用了改版 OpenVPN 的混淆（scramble），轻舟不支持。",
        "peer-fingerprint" | "verify-hash" | "tls-remote" | "crl-verify" => {
            return Err(unsupported(format!(
                "这份配置用“{name}”核对服务器证书，轻舟不支持；忽略它会降低安全性，所以没有导入。"
            )));
        }
        "dev" | "dev-type" if args.first().is_some_and(|d| d.starts_with("tap")) => {
            "这份配置用的是网桥模式（dev tap），轻舟只支持 dev tun。"
        }
        _ => return Ok(()),
    };
    Err(unsupported(message))
}

fn directive(
    name: &str,
    args: &[String],
    p: &mut Parsed,
    connection: Option<&mut Remote>,
) -> Result<(), Refusal> {
    check_refused(name, args)?;
    let first = args.first().cloned();
    match name {
        "remote" => {
            let Some(host) = first else {
                return Err((
                    FailureKind::MissingField,
                    "“remote”后面没有写服务器地址。".to_owned(),
                ));
            };
            let (port, proto) = (args.get(1).cloned(), args.get(2).cloned());
            match connection {
                Some(c) => {
                    c.host = host;
                    c.port = port.or(c.port.take());
                    c.proto = proto.or(c.proto.take());
                }
                None => p.remotes.push(Remote { host, port, proto }),
            }
        }
        "port" | "rport" => match connection {
            Some(c) => c.port = c.port.take().or(first),
            None => p.port = first,
        },
        "proto" => match connection {
            Some(c) => c.proto = c.proto.take().or(first),
            None => p.proto = first,
        },
        "dev" | "dev-type" => {}
        "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" => {
            if name == "tls-auth"
                && let Some(d) = args.get(1)
            {
                p.key_direction = Some(d.clone());
            }
            if let Some(f) = first.filter(|f| f != "[inline]") {
                p.files.push((name.to_owned(), f));
            }
        }
        "key-direction" => p.key_direction = first,
        // A file name after it cannot be read: the login is filled in later.
        "auth-user-pass" => p.raw.login = true,
        "remote-cert-tls" => p.raw.require_server_role = first.as_deref() == Some("server"),
        "remote-cert-eku" => {
            if first
                .as_deref()
                .is_some_and(|e| e == "TLS Web Server Authentication" || e == "1.3.6.1.5.5.7.3.1")
            {
                p.raw.require_server_role = true;
            } else {
                p.drop_once(name);
            }
        }
        "verify-x509-name" => {
            p.raw.server_name = first;
            p.raw.server_name_check = args.get(1).cloned();
        }
        "cipher" => p.raw.cipher = first,
        "data-ciphers" | "ncp-ciphers" => p.raw.data_ciphers = first,
        "data-ciphers-fallback" => p.raw.fallback_cipher = first,
        "auth" => p.raw.auth = first,
        // The later of the two wins, as in OpenVPN.
        "comp-lzo" => {
            p.raw.compression = Some(format!("comp-lzo {}", first.unwrap_or_default()));
        }
        "compress" => {
            p.raw.compression = Some(format!("compress {}", first.unwrap_or_default()));
        }
        "allow-compression" => {}
        // TLS 1.2 is the least the core accepts.
        "tls-version-min" if !matches!(first.as_deref(), Some("1.3")) => {}
        "setenv" | "setenv-safe" => match (first.as_deref(), args.get(1)) {
            (Some("FRIENDLY_NAME"), Some(n)) => p.friendly_name = Some(n.clone()),
            // "setenv opt x": x, for clients that know it.
            (Some("opt"), Some(n)) => {
                let rest = args.get(2..).unwrap_or_default();
                directive(n, rest, p, connection)?;
            }
            _ => {}
        },
        n if HARMLESS.contains(&n) => {}
        other => p.drop_once(other),
    }
    Ok(())
}

/// The remote used: the first one that is not an IPv6 literal (the tunnel carries no IPv6).
fn pick_remote(remotes: &[Remote]) -> Option<Remote> {
    remotes
        .iter()
        .find(|r| r.host.parse::<std::net::Ipv6Addr>().is_err())
        .or(remotes.first())
        .cloned()
}

fn into_node(
    mut p: Parsed,
    len: usize,
    excerpt: &str,
    ctx: &Ctx<'_>,
) -> Result<ImportedNode, ImportFailure> {
    let fail = |kind, message: String| failure(kind, message, excerpt);
    let remote = pick_remote(&p.remotes).ok_or_else(|| {
        fail(
            FailureKind::MissingField,
            "配置里没有写服务器（remote）。".to_owned(),
        )
    })?;
    if p.remotes.len() > 1 {
        p.notices.push(Notice::field(
            NoticeCode::ValueReplaced,
            "remote",
            format!(
                "配置里写了 {} 个服务器，只用了“{}”。",
                p.remotes.len(),
                short_name(&remote.host)
            ),
        ));
    }
    if let Some((name, file)) = p.files.iter().find(|(n, _)| !p.blocks.contains_key(n)) {
        let base = file.rsplit(['/', '\\']).next().unwrap_or(file);
        return Err(fail(
            FailureKind::UnsupportedFeature,
            format!(
                "“{name}”在另一个文件“{}”里，没有写进这份配置，轻舟读不到。请向服务方要一份证书和密钥都写在里面的 .ovpn 文件，或者把那个文件的内容放进配置的 <{name}> 和 </{name}> 之间再导入。",
                short_text(base)
            ),
        ));
    }
    let port = remote
        .port
        .or(p.port.take())
        .unwrap_or_else(|| "1194".to_owned());
    let mut raw = Raw {
        name: p.friendly_name.take(),
        excerpt: redacted("openvpn", &remote.host, Some(&port), len),
        server: Some(remote.host),
        port: Some(port),
        network: remote.proto.or(p.proto.take()),
        notices: p.notices,
        ..Raw::default()
    };
    let mut o = p.raw;
    if let Some(ca) = p.blocks.get("ca") {
        o.ca = Some(certificate_blocks(ca));
    }
    if let Some(cert) = p.blocks.get("cert") {
        o.client_certificate = Some(certificate_blocks(cert));
    }
    if let Some(key) = p.blocks.remove("key").map(zeroize::Zeroizing::new) {
        o.client_key =
            Some(pack_private_key(&key).map_err(|m| fail(FailureKind::InvalidField, m))?);
    }
    let mut kinds = [
        ("tls-auth", ControlWrapKind::TlsAuth),
        ("tls-crypt", ControlWrapKind::TlsCrypt),
        ("tls-crypt-v2", ControlWrapKind::TlsCryptV2),
    ]
    .into_iter()
    .filter_map(|(tag, kind)| {
        p.blocks
            .remove(tag)
            .map(|b| (kind, zeroize::Zeroizing::new(b)))
    });
    if let Some((kind, key)) = kinds.next() {
        if kinds.next().is_some() {
            return Err(fail(
                FailureKind::InvalidField,
                "tls-auth、tls-crypt、tls-crypt-v2 只能有一种。".to_owned(),
            ));
        }
        o.control_kind = Some(kind.as_str().to_owned());
        o.control_key = Some(
            kind.pack_key(&key)
                .map_err(|m| fail(FailureKind::InvalidField, m))?,
        );
        if kind == ControlWrapKind::TlsAuth {
            o.control_direction = p.key_direction.take();
        }
    }
    if let Some(login) = p
        .blocks
        .remove("auth-user-pass")
        .map(zeroize::Zeroizing::new)
    {
        o.login = true;
        let mut lines = login.lines();
        o.username = lines.next().map(|u| u.trim().to_owned());
        if let Some(pass) = lines.next().filter(|l| !l.is_empty()) {
            raw.password = Some(secret(pass.to_owned(), "密码", excerpt)?);
        }
    }
    raw.openvpn = Some(Box::new(o));
    finish(Protocol::OpenVpn, raw, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_follow_openvpn_quoting() {
        let w = |s: &str| words(s).unwrap();
        assert_eq!(
            w("remote a.example 1194 udp"),
            ["remote", "a.example", "1194", "udp"]
        );
        assert_eq!(
            w(r#"verify-x509-name "C=CN, CN=my server" subject # note"#),
            ["verify-x509-name", "C=CN, CN=my server", "subject"]
        );
        assert_eq!(w(r"ca C:\\keys\\ca.crt"), ["ca", r"C:\keys\ca.crt"]);
        assert_eq!(w(r#"x 'a\b' "a\"b" """#), ["x", r"a\b", "a\"b", ""]);
        assert_eq!(w("; comment"), Vec::<String>::new());
        assert_eq!(w("a b#c"), ["a", "b#c"]);
        assert!(words("a \"open").is_none());
        assert!(words("a \\").is_none());
    }

    #[test]
    fn detection() {
        assert!(looks_like_openvpn(
            "client\ndev tun\nremote vpn.example.com 1194\n"
        ));
        assert!(looks_like_openvpn("# x\n\nremote a.example\nproto udp"));
        assert!(looks_like_openvpn("<ca>\nremote\n</ca>\nclient"));
        assert!(looks_like_openvpn("remote a.example\nsecret static.key"));
        for other in [
            "",
            "client",
            "client\ndev tun\nverb 3",
            "remote a.example",
            "proxies:\n  - name: a\n    type: ss",
            "vless://x@a.example:443",
            "<html>\n<body>\nclient\n</body>",
            "remote: x\nclient: y",
        ] {
            assert!(!looks_like_openvpn(other), "{other}");
        }
    }
}

//! Messages attached to import results.

use serde::Serialize;

use crate::text::{safe_field_name, short_name};

/// Kind of a notice attached to an imported node or to the whole import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeCode {
    /// A field outside the allow-list was dropped.
    DroppedField,
    /// A field that would change where traffic goes, or read local files, was dropped.
    DroppedRoutingField,
    /// A value was not recognised and the default was used instead.
    ValueReplaced,
    /// A uTLS fingerprint name was not recognised; `chrome` is used instead. The message names
    /// what was written.
    FingerprintReplaced,
    /// An internationalised domain was converted to punycode (check for look-alike characters).
    Punycode,
    /// The display name was cleaned (control, invisible or line-break characters removed).
    NameCleaned,
    /// The display name was too long and was cut.
    NameTruncated,
    /// The source had no name; one was made up from protocol and server.
    NameGenerated,
    /// The server is on a local network.
    PrivateServer,
    /// The node does not verify the server certificate (allowed by the caller's policy).
    CertificateUnchecked,
    /// A whole-certificate fingerprint could not be converted to a public-key pin.
    PinNotConvertible,
    /// More notices than shown were produced.
    MoreNotices,
    /// The line asks for a user name and password the source did not (fully) hold.
    LoginMissing,
    /// An OpenVPN file does not ask to check that the certificate belongs to a server.
    ServerRoleUnchecked,
    /// The import was cut off at a limit.
    Truncated,
    /// Entries in the document that are not proxies (groups, rules, DNS, ...) were ignored.
    IgnoredNonProxy,
    /// The input is a subscription address and must be downloaded first.
    SubscriptionAddress,
}

/// A notice: code, optional field name (sanitised, safe to display) and a message in Simplified
/// Chinese. Notices never contain secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    /// Kind.
    pub code: NoticeCode,
    /// Field concerned, as written in the source (sanitised).
    pub field: Option<String>,
    /// Message for the user.
    pub message: String,
}

impl Notice {
    pub(crate) fn new(code: NoticeCode, message: impl Into<String>) -> Self {
        Notice {
            code,
            field: None,
            message: message.into(),
        }
    }

    pub(crate) fn field(code: NoticeCode, field: &str, message: impl Into<String>) -> Self {
        Notice {
            code,
            field: Some(safe_field_name(field)),
            message: message.into(),
        }
    }
}

/// Field names that change routing, dialing or read local files. Dropping them is announced with a
/// specific reason.
const ROUTING_FIELDS: &[&str] = &[
    "detour",
    "dialer-proxy",
    "dialer_proxy",
    "bind_interface",
    "interface-name",
    "interface_name",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "routing_mark",
    "routing-mark",
    "fwmark",
    "netns",
    "domain_resolver",
    "domain_strategy",
    "ip-version",
    "ip_version",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "reuse_addr",
    "tcp_fast_open",
    "tfo",
    "tcp_multi_path",
    "mptcp",
    "udp_fragment",
    "connect_timeout",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "disable_tcp_keep_alive",
    "multiplex",
    "smux",
    "udp_over_tcp",
    "udp-over-tcp",
    "udp-over-tcp-version",
    "udp_over_stream",
    "plugin",
    "plugin_opts",
    "plugin-opts",
    "certificate_path",
    "client_certificate",
    "client_certificate_path",
    "client_key",
    "client_key_path",
    "config_path",
    "ech",
    "ech-opts",
    "ech_opts",
    "realm",
    "dns",
    "table",
    "preup",
    "postup",
    "predown",
    "postdown",
    "saveconfig",
    "listen_port",
    "listenport",
    "system",
    "name",
    "workers",
    "peers",
    "allowed_ips",
    "allowed-ips",
    "allowedips",
    // OpenVPN.
    "route",
    "route-ipv6",
    "route-metric",
    "route-gateway",
    "route-delay",
    "route-method",
    "route-nopull",
    "route-noexec",
    "route-up",
    "route-pre-down",
    "redirect-private",
    "pull-filter",
    "dhcp-option",
    "dhcp-renew",
    "dhcp-release",
    "register-dns",
    "block-outside-dns",
    "block-ipv6",
    "ip-win32",
    "ifconfig",
    "ifconfig-ipv6",
    "ifconfig-nowarn",
    "iproute",
    "local",
    "up",
    "down",
    "down-pre",
    "ipchange",
    "tls-verify",
    "client-nat",
    "cd",
    "chroot",
    "config",
    "askpass",
    "mark",
];

/// Notice for a dropped field.
pub(crate) fn dropped(field: &str) -> Notice {
    let lower = field.to_ascii_lowercase();
    let last = lower.rsplit('.').next().unwrap_or(&lower);
    if ROUTING_FIELDS.contains(&last) {
        Notice::field(
            NoticeCode::DroppedRoutingField,
            field,
            format!(
                "“{}”会改变连接方式、流量去向或读取本机文件，轻舟不让导入的内容决定，没有带进来。",
                short_name(field)
            ),
        )
    } else {
        Notice::field(
            NoticeCode::DroppedField,
            field,
            format!("轻舟用不上“{}”这一项，没有带进来。", short_name(field)),
        )
    }
}

//! Lines from the node module: a `qz_node::Node` (or what `qz_node::generate` made of it) becomes a [`Line`].
//!
//! The generated JSON is taken as it is, unchanged; the configuration validator accepts its `headers: {"Host": ...}` (an
//! HTTP header name, not an option name) only inside a WebSocket transport of a line node.

use std::net::{IpAddr, Ipv4Addr};

use qz_node::{AddressPolicy, GenerateOptions, GeneratedNode, Node, OutboundTag, RouteExclusion};
use serde_json::Value;

use crate::error::ConfigError;
use crate::line::{Line, LineKind, tag_problem};

/// Builds the line for `node` under `tag`. A node whose server is a domain needs `resolved`, the IPv4 address the caller
/// resolved it to (and checked); it is written as the server, so the line dials exactly the address that was checked. An
/// IP-literal server takes no `resolved` (or the same address). `allow_insecure` is the user's explicit permission for a
/// node that does not verify its certificate.
pub fn line_from_node(
    node: &Node,
    tag: &str,
    resolved: Option<Ipv4Addr>,
    policy: &AddressPolicy,
    allow_insecure: bool,
) -> Result<Line, ConfigError> {
    if let Some(problem) = tag_problem(tag) {
        return Err(ConfigError::new(format!("线路标签“{tag}”{problem}。")));
    }
    let tag_value = OutboundTag::new(tag).map_err(|e| ConfigError::new(format!("{e}。")))?;
    let options = GenerateOptions {
        server_override: resolved.map(IpAddr::V4),
        address_policy: *policy,
        // Whether the WireGuard keepalive is turned off is decided by the builder for the whole configuration.
        wireguard_quiet: false,
    };
    let generated = qz_node::generate(node, &tag_value, &options)
        .map_err(|e| ConfigError::new(format!("线路“{tag}”无法生成：{e}。")))?;
    line_from_generated(tag, &generated, allow_insecure)
}

/// Builds the line from what `qz_node::generate` returned for `tag`.
pub fn line_from_generated(
    tag: &str,
    generated: &GeneratedNode,
    allow_insecure: bool,
) -> Result<Line, ConfigError> {
    let fail = |why: &str| Err(ConfigError::new(format!("线路“{tag}”{why}。")));
    if let Some(problem) = tag_problem(tag) {
        return Err(ConfigError::new(format!("线路标签“{tag}”{problem}。")));
    }
    if let Err(e) = qz_node::validate_generated(generated) {
        return fail(&format!("不是线路模块会生成的形状（{e}）"));
    }
    if generated.skips_certificate_check && !allow_insecure {
        return fail("不校验服务器证书，需要用户逐条确认后才能使用");
    }
    let server = match &generated.route_exclusion {
        RouteExclusion::Ip(IpAddr::V4(ip)) => ip.to_string(),
        RouteExclusion::Ip(IpAddr::V6(ip)) => {
            return fail(&format!("的服务器地址 {ip} 是 IPv6，暂不支持"));
        }
        RouteExclusion::Resolve(domain) => {
            return fail(&format!(
                "的服务器 {} 是域名，需要先解析成 IPv4",
                domain.as_str()
            ));
        }
    };
    let type_of = |v: &Value| {
        v.get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let tag_of = |v: &Value| {
        v.get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let (kind, node, tls_layer) = match (
        generated.outbounds.as_slice(),
        generated.endpoints.as_slice(),
    ) {
        ([], [endpoint]) => (LineKind::Endpoint, endpoint.clone(), None),
        ([outbound], []) => (LineKind::Outbound, outbound.clone(), None),
        ([inner, layer], []) => (LineKind::Outbound, inner.clone(), Some(layer.clone())),
        _ => return fail("的出站数量不对"),
    };
    if tag_of(&node) != tag {
        return fail("的节点标签与线路标签不一致");
    }
    Ok(Line {
        tag: tag.to_string(),
        kind,
        protocol: type_of(&node),
        node,
        tls_layer,
        server_ips: vec![server],
        allow_insecure: allow_insecure && generated.skips_certificate_check,
    })
}

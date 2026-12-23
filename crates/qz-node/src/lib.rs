//! Qingzhou's node (line) model, importers and sing-box outbound generator.
//!
//! * [`import()`] reads share links, base64 subscription bodies, sing-box JSON, SIP008 JSON, Clash /
//!   Mihomo YAML, WireGuard `.conf` and OpenVPN `.ovpn` files into [`NodeDraft`]s. Every entry goes through the same
//!   per-protocol allow-list; anything else is dropped and reported as a [`Notice`].
//! * [`Node`] is the validated model. [`Node::split`] separates it into a plain [`NodeProfile`] and a
//!   [`SecretBag`] (to be encrypted by the service layer); [`NodeProfile::merge`] restores it.
//! * [`check_ip`] / [`check_host`] keep node servers away from addresses that must stay inside the
//!   tunnel (public DNS resolvers, the tunnel itself, loopback, ...).
//! * [`generate`] writes a node as a sing-box 1.14 outbound or endpoint; [`validate_outbound`]
//!   independently checks that a JSON object has a shape the generator can produce.
//!
//! This crate performs no network access and no file access.
//!
//! # Generated shapes
//!
//! Every object [`generate`] writes has exactly the keys below ("?" = only when set); nothing else
//! ever appears. [`validate_outbound`] accepts exactly these shapes. Servers (`server`, WireGuard
//! `peers[0].address`) are a canonical lower-case ASCII domain or an IPv4 literal — IPv6 servers are
//! not supported. Tags: 1–48 of `a-z 0-9 _ -`, starting with a letter or digit (the ShadowTLS layer
//! appends `-tls`). Secrets are 1–1024 bytes without control characters (OpenVPN keys are PEM text). With the `samples` feature,
//! `samples::samples()` returns a node and its output for every row and variant.
//!
//! | `type` (array) | keys | values |
//! |---|---|---|
//! | `shadowsocks` (outbounds) | `type tag server server_port method password network?` | `method`: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`; `network`: only `"tcp"` |
//! | `shadowsocks`, ShadowTLS inner (outbounds) | `type tag method password network detour` | `network` = `"tcp"`; `detour` = own tag + `-tls`; no `server` |
//! | `shadowtls` (outbounds, right after its inner) | `type tag server server_port version password tls` | `version` = 3; `tls` = `{enabled: true, server_name: <domain>, utls: {enabled: true, fingerprint}}` |
//! | `vmess` (outbounds) | `type tag server server_port uuid security tls? transport?` | `uuid`: lower-case hyphenated; `security`: `auto` `aes-128-gcm` `chacha20-poly1305` `none` (`none` only with `tls`) |
//! | `vless` (outbounds) | `type tag server server_port uuid tls flow? transport?` | `flow` = `xtls-rprx-vision` (then no `transport`); `tls` may be REALITY |
//! | `trojan` (outbounds) | `type tag server server_port password tls transport?` | |
//! | `anytls` (outbounds) | `type tag server server_port password tls` | |
//! | `hysteria2` (outbounds) | `type tag server server_port password tls obfs?` or `type tag server server_ports password tls hop_interval? obfs?` | `server_ports`: 1–16 of `"a:b"` (1 ≤ a ≤ b); `hop_interval`: `"5s"`–`"3600s"`; `obfs` = `{type: salamander\|gecko, password}`; `tls` has no `utls`; `alpn` defaults to `["h3"]` |
//! | `tuic` (outbounds) | `type tag server server_port uuid password congestion_control udp_relay_mode tls` | `congestion_control`: `cubic` `new_reno` `bbr`; `udp_relay_mode`: `native` `quic`; `tls` has no `utls` |
//! | `wireguard` (endpoints) | `type tag system mtu address private_key peers` | `system` = false; `mtu` 1280–1500; `address`: 1–8 prefixes; keys: 32-byte standard base64; `peers` = exactly one `{address port public_key allowed_ips persistent_keepalive_interval pre_shared_key? reserved?}`; `allowed_ips` ⊆ `["0.0.0.0/0", "::/0"]` (by address family); keepalive 0–600; `reserved`: 3 integers 0–255 |
//! | `openvpn-client` (endpoints) | `type tag server server_port network username? password? tls data_ciphers data_ciphers_fallback? auth compression? compression_lzo? route_no_pull system` | `network`: `udp` `tcp`; `username` and `password` together; `tls` = `{certificate, client_certificate? client_key? (together), server_name? server_name_type? (together), remote_certificate_tls: server\|none, control_wrap?: {type: tls_auth\|tls_crypt\|tls_crypt_v2, key, direction? (tls_auth only)}}`; `data_ciphers`: 1–8 of AES-GCM, AES-CBC, `CHACHA20-POLY1305`; `auth`: `SHA1` … `SHA512`; at most one of `compression` / `compression_lzo`; `route_no_pull` = true, `system` = false |
//!
//! `tls` (TLS): `enabled` = true, `server_name?` (domain or IP), `alpn?` (1–8 ids), at most one of
//! `insecure` = true / `certificate_public_key_sha256` (1–8 base64 SHA-256) / `certificate` (one
//! PEM string), `utls?` = `{enabled: true, fingerprint}` with `fingerprint` in `chrome firefox edge
//! safari 360 qq ios android random randomized`.
//!
//! `tls` (REALITY, VLESS only): exactly `{enabled: true, server_name: <domain>, utls: {...},
//! reality: {enabled: true, public_key: <32-byte URL-safe base64, no padding>, short_id: <0–16 even
//! hex digits>}}`.
//!
//! `transport`: `{type: "ws", path, headers?: {Host}, max_early_data? (1–65535),
//! early_data_header_name? (only with max_early_data)}`, `{type: "grpc", service_name}`,
//! `{type: "httpupgrade", path, host?}`, `{type: "http", path, host?: [1–8]}`. Paths start with `/`
//! and are visible ASCII.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

mod address;
mod b64;
mod generate;
mod host;
mod import;
pub mod limits;
mod model;
mod notice;
mod openvpn;
#[cfg(any(test, feature = "samples"))]
pub mod samples;
mod secret;
mod text;
mod validate;

pub use address::{
    AddressClass, AddressPolicy, AddressVerdict, ForbiddenAddress, PUBLIC_DNS, PrivateAddress,
    PrivateServers, PublicDnsEntry, check_host, check_ip, classify_host, classify_ip,
};
pub use generate::{
    GenerateError, GenerateOptions, GeneratedNode, MAX_TAG_LEN, OutboundTag, RouteExclusion,
    SHADOWTLS_LAYER_SUFFIX, generate, matches_node, openvpn_endpoint,
};
pub use host::{DomainName, Host, HostError, ParsedHost, parse_host};
pub use import::{
    EditError, EditField, EditedNode, FailureKind, ImportEntry, ImportFailure, ImportOptions,
    ImportReport, ImportedNode, InsecurePolicy, NodeEdits, edit_fields, edit_node, import,
    import_text, import_text_keeping_secrets, secret_slots, secret_values,
};
pub use model::{
    Alpn, AnyTlsSpec, CertVerify, DedupKey, DisplayName, Fingerprint, Full, HeaderName, HttpPath,
    Hy2Obfs, Hysteria2Spec, IpPrefix, MergeError, ModelError, Node, NodeDraft, NodeG, NodeId,
    NodeProfile, NodeSource, NodeSpec, NodeSpecG, ObfsKind, Origin, PemCertificate, Port,
    PortHopping, PortRange, Protocol, RealityOptions, RealityPublicKey, SecretForm, Security,
    ServerEndpoint, ServiceName, ShadowTlsSpec, ShadowsocksSpec, ShortId, SourceFormat, SpecError,
    SpkiPin, SsMethod, Stored, SubscriptionId, TlsOptions, Transport, TrojanSpec, TuicCongestion,
    TuicSpec, TuicUdpRelay, UserId, VlessFlow, VlessSpec, VmessSecurity, VmessSpec, WgPublicKey,
    WireGuardSpec, WsEarlyData,
};
pub use notice::{Notice, NoticeCode};
pub use openvpn::{
    ControlWrapKind, KeyDirection, OpenVpnCipher, OpenVpnClientCertificate, OpenVpnCompression,
    OpenVpnControlWrap, OpenVpnDigest, OpenVpnLogin, OpenVpnNameCheck, OpenVpnNetwork,
    OpenVpnServerName, OpenVpnSpec,
};
pub use secret::{Secret, SecretBag, SecretBagError, SecretError, SecretSlot};
pub use validate::{ShapeError, validate_generated, validate_outbound};

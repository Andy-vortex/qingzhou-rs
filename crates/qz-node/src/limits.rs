//! Hard limits applied to every import. Inputs are treated as hostile: each limit bounds memory
//! or time, and exceeding one produces a classified failure instead of a panic or a stall.

/// Largest accepted input (a pasted text, a file, or a downloaded subscription body).
pub const MAX_INPUT_BYTES: usize = 5 * 1024 * 1024;

/// Most nodes one import may produce. Further entries are cut off with a notice.
pub const MAX_NODES: usize = 500;

/// Most entries (nodes plus failures) one import reports. Bounds the report size for inputs made of
/// thousands of junk lines.
pub const MAX_ENTRIES: usize = 2_000;

/// Longest single share link.
pub const MAX_LINK_BYTES: usize = 16 * 1024;

/// Longest ordinary text field (password, path, host header, service name, ...).
pub const MAX_FIELD_BYTES: usize = 1024;

/// Longest inline PEM certificate.
pub const MAX_PEM_BYTES: usize = 16 * 1024;

/// Longest OpenVPN private key or control-channel key, packed into one line (an RSA-4096 key is about
/// 3.2 KB).
pub const MAX_OPENVPN_KEY_BYTES: usize = 4 * 1024;

/// Most data ciphers offered to an OpenVPN server.
pub const MAX_OPENVPN_CIPHERS: usize = 8;

/// Longest display name kept after cleaning, in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// Longest display name accepted before cleaning, in bytes.
pub const MAX_RAW_NAME_BYTES: usize = 4 * 1024;

/// Deepest nesting accepted in JSON or YAML documents.
pub const MAX_DEPTH: usize = 32;

/// Most YAML events (scalars, collection starts and ends) processed in one document.
pub const MAX_YAML_EVENTS: usize = 400_000;

/// Most query parameters accepted in one share link.
pub const MAX_QUERY_PARAMS: usize = 64;

/// Most ALPN entries, pins, local addresses or port ranges kept per node.
pub const MAX_LIST_ITEMS: usize = 8;

/// Most port ranges for Hysteria2 port hopping.
pub const MAX_PORT_RANGES: usize = 16;

/// Longest host name in ASCII (punycode) form, per RFC 1035.
pub const MAX_DOMAIN_BYTES: usize = 253;

/// Longest single DNS label.
pub const MAX_LABEL_BYTES: usize = 63;

/// Longest field name echoed back in a notice.
pub const MAX_NOTICE_FIELD_CHARS: usize = 48;

/// Most "dropped field" notices kept per node. Further ones are summarised in one notice.
pub const MAX_NOTICES_PER_NODE: usize = 24;

//! Time limits and size limits.

use std::time::Duration;

/// The three time limits of one HTTP request.
///
/// - `connect`: TCP connect (all candidate addresses together) plus the TLS handshake.
/// - `first_byte`: from the moment the request is written until the response head has been received.
/// - `total`: everything, including name resolution, every redirect hop and reading the body. A server that
///   drips its response one byte at a time is cut off by this limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Connect and TLS handshake.
    pub connect: Duration,
    /// Request written to response head received.
    pub first_byte: Duration,
    /// The whole operation.
    pub total: Duration,
}

/// Exit probes: the desktop client gives every probe request 8 seconds in all.
pub const PROBE_TIMEOUTS: Timeouts = Timeouts {
    connect: Duration::from_secs(5),
    first_byte: Duration::from_secs(6),
    total: Duration::from_secs(8),
};

/// Limit of one system DNS lookup made by the probe transport (`ProbeTransport::resolve`), 8 seconds as in the
/// desktop client (the DNS check's first attempt), and of the lookup that precedes a probe request (which also
/// counts against that request's 8 seconds in all).
pub const PROBE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(8);

/// Subscription downloads. `total` covers every redirect hop and the body of at most
/// [`MAX_SUBSCRIPTION_BODY`] bytes (about 50 KiB/s at the slowest).
pub const SUBSCRIPTION_TIMEOUTS: Timeouts = Timeouts {
    connect: Duration::from_secs(10),
    first_byte: Duration::from_secs(15),
    total: Duration::from_secs(30),
};

/// The loopback controller answers in milliseconds; the session allows 3 seconds for a whole reselect.
pub const CONTROLLER_TIMEOUTS: Timeouts = Timeouts {
    connect: Duration::from_secs(1),
    first_byte: Duration::from_secs(2),
    total: Duration::from_millis(2500),
};

/// Limit of resolving a line server's domain.
pub const SERVER_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Probe responses: the first 64 KiB are kept and the rest is not read (the connection is closed).
pub const MAX_PROBE_BODY: usize = 64 * 1024;

/// Subscription bodies: the protocol's import text limit. A larger body is an error, not truncated.
pub const MAX_SUBSCRIPTION_BODY: usize = qz_proto::limits::MAX_IMPORT_TEXT_BYTES;

/// Controller replies other than the connection list.
pub const MAX_CONTROLLER_BODY: usize = 64 * 1024;

/// The connection list (each entry is about 500 bytes; the TUN keeps at most 4096 UDP sessions plus TCP).
pub const MAX_CONTROLLER_LIST_BODY: usize = 8 * 1024 * 1024;

/// Most redirects followed by a subscription download.
pub const MAX_REDIRECTS: usize = 3;

/// Most IPv4 addresses kept for one line server.
pub const MAX_SERVER_ADDRESSES: usize = 16;

/// Most addresses taken from one resolver answer (larger answers are cut).
pub(crate) const MAX_LOOKUP_ADDRESSES: usize = 32;

/// Most addresses tried when connecting.
pub(crate) const MAX_CONNECT_ATTEMPTS: usize = 4;

/// hyper's read buffer, which bounds the response head (the minimum hyper accepts is 8 KiB).
pub(crate) const MAX_HEAD_BUFFER: usize = 64 * 1024;

/// Most response header lines.
pub(crate) const MAX_HEADERS: usize = 64;

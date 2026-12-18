//! [`ControllerClient`]: sing-box's Clash API on the loopback interface.
//!
//! Endpoints used, as implemented by sing-box 1.14 (`experimental/clashapi`):
//!
//! | Operation | Request | Success |
//! |---|---|---|
//! | select a member | `PUT /proxies/{selector}` with `{"name": member}` | `204`, empty body |
//! | read the member | `GET /proxies/{selector}` | `200`, `{"type","name","udp","history","now","all"}` |
//! | list connections | `GET /connections` | `200`, `{"downloadTotal","uploadTotal","connections","memory"}` |
//! | close a connection | `DELETE /connections/{id}` | `204`, empty body, also when the id is unknown |
//!
//! Errors are `{"message": ...}` with 401 (wrong or missing secret), 404 (unknown proxy) or 400 (bad body, not a
//! selector, member not found). Authentication is `Authorization: Bearer <secret>`.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

use hyper::header::HeaderValue;
use hyper::{Method, StatusCode};
use qz_engine::session::{ControllerReply, ControllerRequest, CoreConnection};
use serde::Deserialize;
use tokio::net::TcpStream;
use zeroize::{Zeroize, Zeroizing};

use crate::http::{self, BodyLimit, HttpError, Outgoing, Received, media_type};
use crate::limits::{CONTROLLER_TIMEOUTS, MAX_CONTROLLER_BODY, MAX_CONTROLLER_LIST_BODY, Timeouts};

/// The controller secret. Wiped from memory when dropped and never shown by `Debug` or in errors.
///
/// Limitation: while a request is being written, hyper keeps a copy of the `Authorization` header in its own
/// buffers (marked sensitive, but not wiped).
pub struct ControllerSecret(Zeroizing<String>);

impl ControllerSecret {
    /// Accepts a secret of at least [`MIN_CONTROLLER_SECRET_LEN`](qz_config::constants::MIN_CONTROLLER_SECRET_LEN)
    /// visible ASCII characters (it travels in an HTTP header). The rejected string is wiped too.
    pub fn new(secret: String) -> Result<Self, ControllerError> {
        let secret = Zeroizing::new(secret);
        let ok = secret.len() >= qz_config::constants::MIN_CONTROLLER_SECRET_LEN
            && secret.len() <= 256
            && secret.bytes().all(|b| b.is_ascii_graphic());
        if ok {
            Ok(ControllerSecret(secret))
        } else {
            Err(ControllerError::InvalidSecret)
        }
    }

    fn header(&self) -> Result<HeaderValue, ControllerError> {
        let mut raw = Zeroizing::new(Vec::with_capacity(7 + self.0.len()));
        raw.extend_from_slice(b"Bearer ");
        raw.extend_from_slice(self.0.as_bytes());
        let mut value =
            HeaderValue::from_bytes(&raw).map_err(|_| ControllerError::InvalidSecret)?;
        value.set_sensitive(true);
        raw.zeroize();
        Ok(value)
    }
}

impl fmt::Debug for ControllerSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControllerSecret(..)")
    }
}

/// Why a controller request failed. The texts are for the user and contain no secret and no response content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ControllerError {
    /// The secret is too short or has characters an HTTP header cannot carry.
    #[error("控制接口密钥不合规")]
    InvalidSecret,
    /// The port is 0.
    #[error("控制接口端口无效")]
    InvalidPort,
    /// A tag or connection id is not acceptable.
    #[error("控制接口请求参数不合法")]
    InvalidArgument,
    /// Nothing listens on the port.
    #[error("无法连接网络核心的控制接口")]
    ConnectFailed,
    /// No answer in time.
    #[error("网络核心的控制接口响应超时")]
    TimedOut,
    /// 401: the secret was not accepted.
    #[error("网络核心的控制接口拒绝了密钥")]
    Unauthorized,
    /// 404: no such selector.
    #[error("网络核心里找不到线路选择器")]
    NotFound,
    /// 400: the request was refused (unknown member, not a selector).
    #[error("网络核心的控制接口拒绝了请求")]
    Rejected,
    /// Any other status.
    #[error("网络核心的控制接口返回了意外的状态码 {0}")]
    Status(u16),
    /// The reply does not have the expected shape.
    #[error("网络核心的控制接口返回了无法识别的内容")]
    Malformed,
    /// The reply exceeds the size limit.
    #[error("网络核心的控制接口返回的内容过大")]
    TooLarge,
    /// The connection broke off.
    #[error("与网络核心控制接口的连接被中断")]
    Interrupted,
}

/// Client of the Clash API at `127.0.0.1:<port>`. It can reach nothing but the loopback address.
pub struct ControllerClient {
    port: u16,
    secret: ControllerSecret,
    timeouts: Timeouts,
}

impl fmt::Debug for ControllerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerClient")
            .field("port", &self.port)
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

// ---- reply shapes (sing-box 1.14). Only the fields this client uses are declared, and those are strict (missing
// or mistyped is an error); everything else in a reply (traffic totals, memory, history, metadata, fields added by
// later versions) is ignored.

/// `GET /proxies/{name}` of a selector (`proxyInfo` in `experimental/clashapi/proxies.go`).
#[derive(Deserialize)]
struct ProxyReply {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    now: String,
    all: Vec<String>,
}

/// `GET /connections` (`connectionsSnapshot` in `experimental/clashapi/connections.go`).
#[derive(Deserialize)]
struct ConnectionsReply {
    /// Go marshals an empty slice that was never allocated as `null`. The key itself is required.
    #[serde(deserialize_with = "required_nullable")]
    connections: Option<Vec<ConnectionEntry>>,
}

/// An `Option` field that must be present (serde treats a missing `Option` as `None` unless a deserializer is
/// given explicitly).
fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// One entry (`connectionObject.MarshalJSON`): only the id and the outbound chain are used.
#[derive(Deserialize)]
struct ConnectionEntry {
    id: String,
    chains: Vec<String>,
}

#[derive(serde::Serialize)]
struct SelectBody<'a> {
    name: &'a str,
}

/// Outbound tags: non-empty, at most 128 bytes, printable ASCII without space, `/`, `%`, `?` or `#`.
fn tag_ok(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'%' | b'?' | b'#' | b'\\'))
}

/// The name the engine uses for a direct hop ([`CoreConnection::is_direct`] compares with this text).
const ENGINE_DIRECT: &str = "direct";

/// Prefix of core tags that are not lines, as shown to the engine. `:` never occurs in a line id.
const NOT_A_LINE: &str = "core:";

/// The line id of a line tag: the tag minus [`LINE_TAG_PREFIX`](qz_config::constants::LINE_TAG_PREFIX), removed
/// once, and only when rebuilding the tag from that id with [`qz_config::line_tag`] gives the same tag.
pub(crate) fn line_id_of(tag: &str) -> Option<&str> {
    let id = tag.strip_prefix(qz_config::constants::LINE_TAG_PREFIX)?;
    (qz_config::line_tag(id).ok()? == tag).then_some(id)
}

/// How the selector's member is shown to the engine, which compares it with the target line id: a line tag as its
/// line id, anything else (the direct outbound included) as `core:<tag>`, so it never matches a line.
pub(crate) fn member_name(tag: &str) -> String {
    match line_id_of(tag) {
        Some(id) => id.to_owned(),
        None => format!("{NOT_A_LINE}{tag}"),
    }
}

/// How a hop of a connection's chain is shown to the engine: a line tag as its line id, the direct outbound as
/// `direct` (what [`CoreConnection::is_direct`] looks for), anything else as `core:<tag>`.
pub(crate) fn engine_name(tag: &str) -> String {
    if let Some(id) = line_id_of(tag) {
        id.to_owned()
    } else if tag == qz_config::constants::DIRECT_TAG {
        ENGINE_DIRECT.to_owned()
    } else {
        format!("{NOT_A_LINE}{tag}")
    }
}

/// sing-box connection ids are UUIDs in canonical text form; anything else would be parsed by sing-box as the nil
/// UUID and silently match nothing.
fn uuid_ok(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

impl ControllerClient {
    /// A client for the controller at `127.0.0.1:port`.
    pub fn new(port: u16, secret: ControllerSecret) -> Result<Self, ControllerError> {
        if port == 0 {
            return Err(ControllerError::InvalidPort);
        }
        Ok(ControllerClient {
            port,
            secret,
            timeouts: CONTROLLER_TIMEOUTS,
        })
    }

    /// Replaces the time limits.
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Makes `member` the selected outbound of `selector`.
    pub async fn select(&self, selector: &str, member: &str) -> Result<(), ControllerError> {
        if !tag_ok(selector) || !tag_ok(member) {
            return Err(ControllerError::InvalidArgument);
        }
        let body = serde_json::to_vec(&SelectBody { name: member })
            .map_err(|_| ControllerError::InvalidArgument)?;
        let path = format!("/proxies/{selector}");
        let r = self
            .request(Method::PUT, &path, Some(body), MAX_CONTROLLER_BODY)
            .await?;
        expect_no_content(&r)
    }

    /// The selected outbound of `selector` (`None` when the selector reports none).
    pub async fn selected(&self, selector: &str) -> Result<Option<String>, ControllerError> {
        if !tag_ok(selector) {
            return Err(ControllerError::InvalidArgument);
        }
        let path = format!("/proxies/{selector}");
        let r = self
            .request(Method::GET, &path, None, MAX_CONTROLLER_BODY)
            .await?;
        let reply: ProxyReply = expect_json(&r)?;
        if reply.kind != "Selector" || reply.name != selector {
            return Err(ControllerError::Malformed);
        }
        if reply.now.is_empty() {
            return Ok(None);
        }
        if !reply.all.contains(&reply.now) {
            return Err(ControllerError::Malformed);
        }
        Ok(Some(reply.now))
    }

    /// Open connections with their outbound chains (sing-box lists the final outbound first, then the groups
    /// that led to it).
    pub async fn connections(&self) -> Result<Vec<CoreConnection>, ControllerError> {
        let r = self
            .request(Method::GET, "/connections", None, MAX_CONTROLLER_LIST_BODY)
            .await?;
        let reply: ConnectionsReply = expect_json(&r)?;
        reply
            .connections
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                if uuid_ok(&c.id) {
                    Ok(CoreConnection {
                        id: c.id,
                        chains: c.chains,
                    })
                } else {
                    Err(ControllerError::Malformed)
                }
            })
            .collect()
    }

    /// Closes connection `id`. sing-box answers 204 whether or not the connection still existed, so success
    /// means "the request was accepted".
    pub async fn close_connection(&self, id: &str) -> Result<(), ControllerError> {
        if !uuid_ok(id) {
            return Err(ControllerError::InvalidArgument);
        }
        let path = format!("/connections/{id}");
        let r = self
            .request(Method::DELETE, &path, None, MAX_CONTROLLER_BODY)
            .await?;
        expect_no_content(&r)
    }

    /// Carries out a session `Command::Controller` request against the selector
    /// [`SELECTOR_TAG`](qz_config::constants::SELECTOR_TAG). Errors are the Chinese texts of [`ControllerError`].
    ///
    /// The engine speaks in line ids, the core in outbound tags; qz-config is the reference for the mapping
    /// ([`qz_config::line_tag`]: [`LINE_TAG_PREFIX`](qz_config::constants::LINE_TAG_PREFIX) followed by the id):
    ///
    /// - `Select { line }` selects the tag `line_tag(line)`.
    /// - Every hop of a connection's chain is mapped back: a line tag becomes its line id, the direct outbound
    ///   becomes `direct` (what [`CoreConnection::is_direct`] looks for), and any other tag (the selector itself,
    ///   ...) becomes `core:<tag>`, which can never equal a line id because ids contain no `:`.
    /// - The selected member is mapped the same way, except that the direct outbound also becomes `core:direct`:
    ///   the engine only compares the member with the target line id, and nothing but a line may match it.
    /// - `Close` answers `Closed(true)` whenever the core accepted the request. sing-box answers 204 whether or not
    ///   the connection still existed, so the session's count of closed connections means "closing was requested
    ///   for this many", not "this many were confirmed closed".
    pub async fn perform(&self, request: &ControllerRequest) -> Result<ControllerReply, String> {
        let selector = qz_config::constants::SELECTOR_TAG;
        let result = match request {
            ControllerRequest::Select { line } => match qz_config::line_tag(line.as_str()) {
                Ok(tag) => self
                    .select(selector, &tag)
                    .await
                    .map(|()| ControllerReply::Done),
                Err(_) => Err(ControllerError::InvalidArgument),
            },
            ControllerRequest::ReadSelected => self
                .selected(selector)
                .await
                .map(|member| ControllerReply::Selected(member.as_deref().map(member_name))),
            ControllerRequest::ListConnections => self.connections().await.map(|list| {
                ControllerReply::Connections(
                    list.into_iter()
                        .map(|c| CoreConnection {
                            id: c.id,
                            chains: c.chains.iter().map(|t| engine_name(t)).collect(),
                        })
                        .collect(),
                )
            }),
            ControllerRequest::Close { id } => self
                .close_connection(id)
                .await
                .map(|()| ControllerReply::Closed(true)),
        };
        result.map_err(|e| e.to_string())
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        json_body: Option<Vec<u8>>,
        max_body: usize,
    ) -> Result<Received, ControllerError> {
        let authorization = self.secret.header()?;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let host = addr.to_string();
        let run = async {
            let stream =
                match tokio::time::timeout(self.timeouts.connect, TcpStream::connect(addr)).await {
                    Err(_) => return Err(ControllerError::TimedOut),
                    Ok(Err(_)) => return Err(ControllerError::ConnectFailed),
                    Ok(Ok(s)) => s,
                };
            let _ = stream.set_nodelay(true);
            let out = Outgoing {
                method,
                path,
                host: &host,
                accept: "application/json",
                user_agent: None,
                authorization: Some(authorization),
                json_body,
            };
            http::exchange(
                stream,
                out,
                self.timeouts.first_byte,
                BodyLimit::Fail(max_body),
                |_, _| true,
            )
            .await
            .map_err(|e| match e {
                HttpError::FirstByteTimedOut => ControllerError::TimedOut,
                HttpError::Malformed | HttpError::BadRequest => ControllerError::Malformed,
                HttpError::Interrupted => ControllerError::Interrupted,
                HttpError::TooLarge => ControllerError::TooLarge,
            })
        };
        match tokio::time::timeout(self.timeouts.total, run).await {
            Err(_) => Err(ControllerError::TimedOut),
            Ok(r) => r,
        }
    }
}

fn status_error(status: StatusCode) -> ControllerError {
    match status.as_u16() {
        401 => ControllerError::Unauthorized,
        404 => ControllerError::NotFound,
        400 => ControllerError::Rejected,
        code => ControllerError::Status(code),
    }
}

fn expect_no_content(r: &Received) -> Result<(), ControllerError> {
    if r.status != StatusCode::NO_CONTENT {
        return Err(status_error(r.status));
    }
    if !r.body.is_empty() {
        return Err(ControllerError::Malformed);
    }
    Ok(())
}

fn expect_json<T: serde::de::DeserializeOwned>(r: &Received) -> Result<T, ControllerError> {
    if r.status != StatusCode::OK {
        return Err(status_error(r.status));
    }
    if media_type(&r.headers).as_deref() != Some("application/json") {
        return Err(ControllerError::Malformed);
    }
    serde_json::from_slice(&r.body).map_err(|_| ControllerError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_rules() {
        assert_eq!(
            ControllerSecret::new("short".into()).unwrap_err(),
            ControllerError::InvalidSecret
        );
        assert!(ControllerSecret::new(format!("{} ", "a".repeat(40))).is_err());
        assert!(ControllerSecret::new("é".repeat(40)).is_err());
        let s = ControllerSecret::new("k".repeat(32)).unwrap();
        assert_eq!(format!("{s:?}"), "ControllerSecret(..)");
        assert!(s.header().unwrap().is_sensitive());
    }

    #[test]
    fn line_tags_round_trip() {
        let prefix = qz_config::constants::LINE_TAG_PREFIX;
        for id in [
            "a",
            "hk-01",
            "exit-a",
            "exit-exit-1",
            "directly",
            "0123456789ab",
        ] {
            let tag = qz_config::line_tag(id).unwrap();
            assert_eq!(line_id_of(&tag), Some(id), "{tag}");
            assert_eq!(engine_name(&tag), id);
        }
        // An id that itself starts with the prefix is stripped exactly once.
        let id = format!("{prefix}{prefix}b");
        let tag = qz_config::line_tag(&id).unwrap();
        assert_eq!(tag, format!("{prefix}{prefix}{prefix}b"));
        assert_eq!(line_id_of(&tag), Some(id.as_str()));
        // Not line tags.
        let selector = qz_config::constants::SELECTOR_TAG;
        let direct = qz_config::constants::DIRECT_TAG;
        for tag in [selector, direct, "", "block", "dns-remote", prefix] {
            assert_eq!(line_id_of(tag), None, "{tag:?}");
        }
        assert_eq!(line_id_of(&format!("{prefix}UPPER")), None);
        assert_eq!(line_id_of(&format!("{prefix}-a")), None);
        // Ids that qz-config reserves never come back as lines.
        assert_eq!(line_id_of(&format!("{prefix}{direct}")), None);
        assert_eq!(line_id_of(&format!("{prefix}{selector}")), None);
        assert_eq!(engine_name(selector), format!("core:{selector}"));
        assert_eq!(engine_name("block"), "core:block");
        assert_eq!(engine_name(direct), ENGINE_DIRECT);
        // The engine's direct test sees the direct hop, and no non-line name can equal a valid line id.
        let c = CoreConnection {
            id: "x".into(),
            chains: vec![engine_name(direct)],
        };
        assert!(c.is_direct());
        assert!(qz_config::line_tag(&engine_name(selector)).is_err());
    }

    #[test]
    fn ids_and_tags() {
        assert!(uuid_ok("6f1c2a4e-1b7d-4c55-9a3e-2b8f0d7c9e11"));
        assert!(!uuid_ok("6f1c2a4e-1b7d-4c55-9a3e-2b8f0d7c9e1"));
        assert!(!uuid_ok("6f1c2a4e+1b7d-4c55-9a3e-2b8f0d7c9e11"));
        assert!(!uuid_ok("../../configs"));
        assert!(tag_ok("exit-a1"));
        assert!(!tag_ok(""));
        assert!(!tag_ok("a/b"));
        assert!(!tag_ok("a b"));
        assert!(!tag_ok("a%2f"));
    }
}

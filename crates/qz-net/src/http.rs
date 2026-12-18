//! One HTTP/1.1 request over an already-open stream, with hyper's connection-level client.
//!
//! The connection driver and the request run inside the same future: nothing is spawned, and dropping the future
//! closes the socket. Every request carries `Connection: close`; nothing is reused.

use std::error::Error as _;
use std::io;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    ACCEPT, ACCEPT_ENCODING, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderMap,
    HeaderValue, USER_AGENT,
};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::limits::{MAX_HEAD_BUFFER, MAX_HEADERS};

/// What went wrong while talking HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpError {
    /// The request could not be built (bad header value).
    BadRequest,
    /// No response head within the first-byte limit.
    FirstByteTimedOut,
    /// The response is not valid HTTP/1.1 (bad status line, bad headers, bad chunking, head too large).
    Malformed,
    /// The connection was reset or closed before the response was complete.
    Interrupted,
    /// The body is larger than allowed.
    TooLarge,
}

/// How much body is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyLimit {
    /// Larger bodies are an error.
    Fail(usize),
    /// Keep the first bytes, stop reading and close the connection.
    Truncate(usize),
}

impl BodyLimit {
    fn max(self) -> usize {
        match self {
            BodyLimit::Fail(n) | BodyLimit::Truncate(n) => n,
        }
    }
}

/// A request to send.
#[derive(Debug)]
pub(crate) struct Outgoing<'a> {
    pub method: Method,
    /// Origin-form path and query.
    pub path: &'a str,
    /// `Host` header value.
    pub host: &'a str,
    pub accept: &'a str,
    /// `User-Agent` (the caller's product identifier); the controller sends none.
    pub user_agent: Option<&'a ProductId>,
    /// Extra header (the controller's `Authorization`), already marked sensitive.
    pub authorization: Option<HeaderValue>,
    /// JSON request body.
    pub json_body: Option<Vec<u8>>,
}

/// A response. `body` is empty when the caller chose not to read it.
#[derive(Debug)]
pub(crate) struct Received {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Longest product identifier accepted as `User-Agent`.
pub(crate) const MAX_PRODUCT_ID: usize = 64;

/// A validated `User-Agent` value: 1 to [`MAX_PRODUCT_ID`] visible ASCII characters (`!` to `~`), so no space, no
/// line break and no control character (for example `Qingzhou/2.1.0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProductId(HeaderValue);

impl ProductId {
    pub(crate) fn new(raw: &str) -> Option<ProductId> {
        let ok = !raw.is_empty()
            && raw.len() <= MAX_PRODUCT_ID
            && raw.bytes().all(|b| b.is_ascii_graphic());
        if !ok {
            return None;
        }
        HeaderValue::from_str(raw).ok().map(ProductId)
    }
}

/// The media type of a `Content-Type` value: lower case, without parameters.
pub(crate) fn media_type(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media = value.split(';').next()?.trim().to_ascii_lowercase();
    (!media.is_empty()).then_some(media)
}

fn build(out: Outgoing<'_>) -> Result<Request<Full<Bytes>>, HttpError> {
    let mut builder = Request::builder()
        .method(out.method)
        .uri(out.path)
        .header(HOST, out.host)
        .header(ACCEPT, out.accept)
        .header(ACCEPT_ENCODING, "identity")
        .header(CONNECTION, "close");
    if let Some(agent) = out.user_agent {
        builder = builder.header(USER_AGENT, agent.0.clone());
    }
    if let Some(auth) = out.authorization {
        builder = builder.header(hyper::header::AUTHORIZATION, auth);
    }
    let body = match out.json_body {
        Some(json) => {
            builder = builder
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, json.len());
            Bytes::from(json)
        }
        None => Bytes::new(),
    };
    builder
        .body(Full::new(body))
        .map_err(|_| HttpError::BadRequest)
}

/// Classifies a hyper error.
fn classify(e: &hyper::Error) -> HttpError {
    if e.is_parse() || e.is_parse_status() {
        return HttpError::Malformed;
    }
    let mut source = e.source();
    while let Some(s) = source {
        if let Some(io) = s.downcast_ref::<io::Error>() {
            if io.kind() == io::ErrorKind::InvalidData {
                return HttpError::Malformed;
            }
            return HttpError::Interrupted;
        }
        source = s.source();
    }
    HttpError::Interrupted
}

/// Sends one request on `io` and reads the response. The body is read only when `want_body` says so for this
/// status and these headers; otherwise the connection is closed right after the head.
pub(crate) async fn exchange<S, F>(
    io: S,
    out: Outgoing<'_>,
    first_byte: Duration,
    limit: BodyLimit,
    want_body: F,
) -> Result<Received, HttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: FnOnce(StatusCode, &HeaderMap) -> bool + Send,
{
    let request = build(out)?;
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder
        .max_buf_size(MAX_HEAD_BUFFER)
        .max_headers(MAX_HEADERS);
    let (mut sender, conn) = builder
        .handshake::<_, Full<Bytes>>(TokioIo::new(io))
        .await
        .map_err(|e| classify(&e))?;

    let work = async move {
        let head = async {
            sender.ready().await?;
            sender.send_request(request).await
        };
        let response = match tokio::time::timeout(first_byte, head).await {
            Err(_) => return Err(HttpError::FirstByteTimedOut),
            Ok(Err(e)) => return Err(classify(&e)),
            Ok(Ok(r)) => r,
        };
        let (parts, body) = response.into_parts();
        let body = if want_body(parts.status, &parts.headers) {
            read_body(body, &parts.headers, limit).await?.0
        } else {
            Vec::new()
        };
        Ok(Received {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    };

    let mut work = std::pin::pin!(work);
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        biased;
        result = &mut work => result,
        driven = &mut conn => match driven {
            Err(e) => Err(classify(&e)),
            // The connection finished cleanly; whatever it delivered is still in the body channel.
            Ok(()) => work.await,
        },
    }
}

async fn read_body(
    mut body: Incoming,
    headers: &HeaderMap,
    limit: BodyLimit,
) -> Result<(Vec<u8>, bool), HttpError> {
    let max = limit.max();
    if let BodyLimit::Fail(_) = limit {
        let declared = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        if declared.is_some_and(|n| n > max as u64) {
            return Err(HttpError::TooLarge);
        }
    }
    let mut out: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| classify(&e))?;
        let Ok(data) = frame.into_data() else {
            continue; // trailers
        };
        let room = max.saturating_sub(out.len());
        if data.len() > room {
            return match limit {
                BodyLimit::Fail(_) => Err(HttpError::TooLarge),
                BodyLimit::Truncate(_) => {
                    out.extend_from_slice(data.get(..room).unwrap_or_default());
                    Ok((out, true))
                }
            };
        }
        out.extend_from_slice(&data);
    }
    Ok((out, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_ids() {
        assert!(ProductId::new("Qingzhou/2.0.3").is_some());
        assert!(ProductId::new(&"a".repeat(MAX_PRODUCT_ID)).is_some());
        for bad in [
            "",
            "Qingzhou 2.0",
            "Qingzhou/2.0\r\nX-Injected: 1",
            "Qingzhou/2.0\n",
            "Qingzhou/\u{e9}",
            "\tQingzhou",
        ] {
            assert!(ProductId::new(bad).is_none(), "{bad:?}");
        }
        assert!(ProductId::new(&"a".repeat(MAX_PRODUCT_ID + 1)).is_none());
    }
}

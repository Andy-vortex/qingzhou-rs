//! [`HttpProbeTransport`]: the exit check's network access.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use hyper::StatusCode;
use qz_engine::verify::{ProbeError, ProbeTransport, ResolveOutcome, ResolveResult};

use crate::connect::{Connect, DirectConnector};
use crate::dns::{self, LookupClass, LookupError, Pools, Resolve, ResolveFailure, SystemResolver};
use crate::fetch::{FetchError, Fetcher, Gate};
use crate::http::{BodyLimit, HttpError, ProductId, media_type};
use crate::limits::{MAX_PROBE_BODY, PROBE_RESOLVE_TIMEOUT, PROBE_TIMEOUTS, Timeouts};
use crate::tls::{TrustRoots, client_config};
use crate::url::{HttpsUrl, UrlError};

/// Why a probe transport or a subscription fetcher could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    /// The product identifier is empty, longer than 64 characters, or has characters other than visible ASCII
    /// (`!` to `~`; no space, no line break).
    #[error("产品标识不合规")]
    InvalidProductId,
    /// The TLS configuration could not be set up (the platform verifier is unavailable).
    #[error("无法初始化证书校验")]
    Tls,
}

/// Validates the product identifier and builds the production TLS configuration.
pub(crate) fn production_parts(
    product_id: &str,
) -> Result<(ProductId, Arc<rustls::ClientConfig>), SetupError> {
    let agent = ProductId::new(product_id).ok_or(SetupError::InvalidProductId)?;
    let tls = client_config(&TrustRoots::System).map_err(|_| SetupError::Tls)?;
    Ok((agent, tls))
}

/// HTTPS GET and system DNS for the exit check.
///
/// - Every request opens its own connection (no pool, no TLS session resumption), so a transport never reuses a
///   connection that was opened through another exit; still, the engine is expected to use one instance per round.
/// - No proxy, no redirects (a 3xx is a failure), no cookies, `Accept-Encoding: identity`, and the caller's
///   product identifier as `User-Agent`.
/// - Only `https://` URLs. Destinations are judged with the probe gate: public addresses and the public DNS
///   resolvers are allowed, everything local or reserved is refused.
/// - Status must be 200. With an `accept` value the response's media type (parameters and case ignored) must be
///   the one asked for; without one, any `Content-Type` or none is accepted. Other responses are failures and their
///   body is not read.
/// - At most [`MAX_PROBE_BODY`] bytes are kept; the rest is not read. Invalid UTF-8 is replaced, not rejected
///   (the parsers only look for ASCII addresses).
/// - Time limits: [`PROBE_TIMEOUTS`] per request, [`PROBE_RESOLVE_TIMEOUT`] per lookup.
#[derive(Debug)]
pub struct HttpProbeTransport {
    fetcher: Fetcher,
}

impl HttpProbeTransport {
    /// The production transport: system resolver, direct connections, Windows certificate store. `product_id`
    /// is sent as `User-Agent` (the service passes `Qingzhou/<version>`); see [`SetupError::InvalidProductId`]
    /// for what is accepted.
    pub fn new(product_id: &str) -> Result<Self, SetupError> {
        let (agent, tls) = production_parts(product_id)?;
        let mut built = Self::from_parts(
            Arc::new(SystemResolver),
            Arc::new(DirectConnector),
            tls,
            agent,
        );
        built.fetcher.pools = Pools::global();
        Ok(built)
    }

    pub(crate) fn from_parts(
        resolver: Arc<dyn Resolve>,
        connector: Arc<dyn Connect>,
        tls: Arc<rustls::ClientConfig>,
        user_agent: ProductId,
    ) -> Self {
        HttpProbeTransport {
            fetcher: Fetcher {
                resolver,
                connector,
                tls,
                gate: Gate::Probe,
                timeouts: PROBE_TIMEOUTS,
                resolve_timeout: PROBE_RESOLVE_TIMEOUT,
                user_agent,
                pools: Pools::standalone(),
                class: LookupClass::Probe,
            },
        }
    }

    /// Uses these lookup slots (tests).
    #[cfg(test)]
    pub(crate) fn with_pools(mut self, pools: Pools) -> Self {
        self.fetcher.pools = pools;
        self
    }

    /// Replaces the request time limits (the lookup limit stays [`PROBE_RESOLVE_TIMEOUT`] unless `total` is
    /// shorter).
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.fetcher.timeouts = timeouts;
        self.fetcher.resolve_timeout = PROBE_RESOLVE_TIMEOUT.min(timeouts.total);
        self
    }

    async fn get_text(&self, url: &str, accept: Option<&str>) -> Result<String, ProbeError> {
        let url = HttpsUrl::parse(url).map_err(|e| match e {
            UrlError::NotHttps => fail(text::NOT_HTTPS),
            UrlError::Credentials | UrlError::Invalid => fail(text::BAD_URL),
        })?;
        // Only the media type itself is compared, without parameters and case-insensitively. Without an `accept`
        // value the content type does not matter.
        let expected = accept.map(|a| {
            a.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        });
        let type_ok = |headers: &hyper::HeaderMap| match &expected {
            None => true,
            Some(want) => media_type(headers).is_some_and(|got| {
                got == *want
                    // DNS-over-HTTPS JSON answers are also served as plain JSON by some resolvers.
                    || (want == "application/dns-json" && got == "application/json")
            }),
        };
        let accept_header = accept.unwrap_or("text/plain, text/html;q=0.9, */*;q=0.1");
        let request = self.fetcher.get(
            &url,
            accept_header,
            BodyLimit::Truncate(MAX_PROBE_BODY),
            |status, headers| status == StatusCode::OK && type_ok(headers),
        );
        let received = match tokio::time::timeout(self.fetcher.timeouts.total, request).await {
            Err(_) => return Err(fail(text::TIMED_OUT)),
            Ok(Err(e)) => return Err(fail(fetch_reason(e))),
            Ok(Ok(r)) => r,
        };
        if received.status.is_redirection() {
            return Err(fail(text::REDIRECTED));
        }
        if received.status != StatusCode::OK {
            return Err(ProbeError(text::status(received.status.as_u16())));
        }
        if !type_ok(&received.headers) {
            return Err(fail(text::WRONG_TYPE));
        }
        Ok(String::from_utf8_lossy(&received.body).into_owned())
    }

    async fn lookup_ipv4(&self, host: &str) -> ResolveResult {
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + self.fetcher.resolve_timeout;
        let f = &self.fetcher;
        let answer = dns::resolve(&*f.resolver, &f.pools, f.class, host, deadline).await;
        let elapsed = started.elapsed();
        match answer {
            // No probe slot in time (only possible when several rounds overlap): the name was not asked, which
            // proves nothing either way about DNS.
            Err(ResolveFailure::NoSlot) => {
                failed(LookupError::BUSY, ResolveOutcome::Failed, elapsed)
            }
            Err(ResolveFailure::TimedOut) => {
                failed(LookupError::TIMEOUT, ResolveOutcome::TimedOut, elapsed)
            }
            Err(ResolveFailure::Lookup(e)) => {
                failed(e, ResolveOutcome::from_error_name(e.name), elapsed)
            }
            Ok(addrs) => {
                let v4: Vec<String> = addrs
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(v4.to_string()),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                ResolveResult::of(v4, elapsed)
            }
        }
    }
}

fn failed(e: LookupError, outcome: ResolveOutcome, elapsed: std::time::Duration) -> ResolveResult {
    ResolveResult {
        addresses: Vec::new(),
        outcome,
        error: Some(e.name.to_owned()),
        elapsed,
    }
}

fn fail(reason: &str) -> ProbeError {
    ProbeError(reason.to_owned())
}

fn fetch_reason(e: FetchError) -> &'static str {
    match e {
        FetchError::Resolve(_) | FetchError::NoAddress => text::RESOLVE_FAILED,
        FetchError::ResolveTimedOut => text::RESOLVE_TIMED_OUT,
        FetchError::Rejected(_) => text::REJECTED,
        FetchError::ConnectFailed => text::CONNECT_FAILED,
        FetchError::ConnectTimedOut => text::CONNECT_TIMED_OUT,
        FetchError::Certificate => text::CERTIFICATE,
        FetchError::Tls => text::TLS,
        FetchError::Http(HttpError::FirstByteTimedOut) => text::NO_RESPONSE,
        FetchError::Http(HttpError::Malformed | HttpError::BadRequest) => text::MALFORMED,
        FetchError::Http(HttpError::Interrupted) => text::INTERRUPTED,
        FetchError::Http(HttpError::TooLarge) => text::MALFORMED,
    }
}

#[async_trait::async_trait]
impl ProbeTransport for HttpProbeTransport {
    async fn get(&self, url: &str, accept: Option<&str>) -> Result<String, ProbeError> {
        self.get_text(url, accept).await
    }

    async fn resolve(&self, host: &str) -> ResolveResult {
        self.lookup_ipv4(host).await
    }
}

/// Short reasons shown after "出口探测失败：" and similar.
mod text {
    pub const NOT_HTTPS: &str = "探测地址不是 https 地址";
    pub const BAD_URL: &str = "探测地址格式不正确";
    pub const TIMED_OUT: &str = "请求超时";
    pub const RESOLVE_FAILED: &str = "域名解析失败";
    pub const RESOLVE_TIMED_OUT: &str = "域名解析超时";
    pub const REJECTED: &str = "目标地址是本机或局域网地址，已拒绝";
    pub const CONNECT_FAILED: &str = "无法建立连接";
    pub const CONNECT_TIMED_OUT: &str = "连接超时";
    pub const CERTIFICATE: &str = "服务器证书未通过校验";
    pub const TLS: &str = "加密连接建立失败";
    pub const NO_RESPONSE: &str = "服务器没有响应";
    pub const MALFORMED: &str = "服务器返回的内容格式不正确";
    pub const INTERRUPTED: &str = "连接被中断";
    pub const REDIRECTED: &str = "服务器要求跳转（不跟随）";
    pub const WRONG_TYPE: &str = "服务器返回的内容类型不符";

    pub fn status(code: u16) -> String {
        format!("服务器返回状态码 {code}")
    }
}

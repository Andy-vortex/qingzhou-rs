//! [`SubscriptionFetcher`]: downloads a subscription as untrusted bytes.

use std::fmt;
use std::sync::Arc;

use hyper::header::HeaderMap;
use qz_node::AddressClass;

use crate::connect::{Connect, DirectConnector};
use crate::dns::{LookupClass, Pools, Resolve, SystemResolver};
use crate::fetch::{FetchError, Fetcher, FollowError, Gate};
use crate::http::{BodyLimit, HttpError, ProductId};
use crate::limits::{MAX_REDIRECTS, MAX_SUBSCRIPTION_BODY, SUBSCRIPTION_TIMEOUTS, Timeouts};
use crate::probe::{SetupError, production_parts};
use crate::url::HttpsUrl;

/// Usage figures from the `subscription-userinfo` header (bytes, and the expiry as Unix seconds). Each field is
/// `None` when absent or not a plain number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionUsage {
    /// Uploaded bytes.
    pub upload: Option<u64>,
    /// Downloaded bytes.
    pub download: Option<u64>,
    /// Quota in bytes.
    pub total: Option<u64>,
    /// Expiry, Unix seconds.
    pub expire: Option<u64>,
}

/// What is known about a download besides its body. All of it comes from the server and is untrusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionMeta {
    /// Host that finally answered (after redirects).
    pub final_host: String,
    /// Redirects followed.
    pub redirects: usize,
    /// `subscription-userinfo`, when present and parsable.
    pub usage: Option<SubscriptionUsage>,
    /// `profile-update-interval` in hours (1 to 8760), when present and in range.
    pub update_interval_hours: Option<u32>,
}

/// A downloaded subscription. `body` is exactly what the server sent (not decoded, not parsed); it may contain
/// secrets, so `Debug` shows only its length.
#[derive(Clone, PartialEq, Eq)]
pub struct Subscription {
    /// Raw body, at most [`MAX_SUBSCRIPTION_BODY`] bytes.
    pub body: Vec<u8>,
    /// Metadata.
    pub meta: SubscriptionMeta,
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subscription")
            .field("body_len", &self.body.len())
            .field("meta", &self.meta)
            .finish()
    }
}

/// Why a download failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionErrorKind {
    /// The address is not an `https://` URL without user information.
    InvalidUrl,
    /// The host name could not be resolved.
    ResolveFailed,
    /// Resolution did not finish in time.
    ResolveTimedOut,
    /// The host resolved to an address that may not be contacted (this machine, the local network, ...).
    AddressRejected(AddressClass),
    /// No connection could be made.
    ConnectFailed,
    /// Connecting took too long.
    ConnectTimedOut,
    /// The server's certificate was not accepted.
    CertificateRejected,
    /// TLS failed otherwise.
    TlsFailed,
    /// No response in time.
    NoResponse,
    /// The download took longer than the total limit.
    TimedOut,
    /// The connection broke off.
    Interrupted,
    /// Not valid HTTP.
    Malformed,
    /// The body exceeds [`MAX_SUBSCRIPTION_BODY`].
    TooLarge,
    /// A status other than 200 or a followed redirect.
    HttpStatus(u16),
    /// More than [`MAX_REDIRECTS`] redirects.
    TooManyRedirects,
    /// A redirect to a non-`https` address.
    InsecureRedirect,
    /// A redirect without a usable `Location`, or to an address with user information.
    BadRedirect,
}

impl SubscriptionErrorKind {
    /// Explanation for the user (Simplified Chinese).
    pub fn message(self) -> String {
        match self {
            Self::InvalidUrl => "订阅地址要是不带用户名和密码的 https 地址".to_owned(),
            Self::ResolveFailed => "域名解析失败".to_owned(),
            Self::ResolveTimedOut => "域名解析超时".to_owned(),
            Self::AddressRejected(class) => format!(
                "订阅服务器解析到了不允许访问的地址（{}），已拒绝",
                class_label(class)
            ),
            Self::ConnectFailed => "无法连接到订阅服务器".to_owned(),
            Self::ConnectTimedOut => "连接订阅服务器超时".to_owned(),
            Self::CertificateRejected => "订阅服务器的证书未通过校验".to_owned(),
            Self::TlsFailed => "与订阅服务器建立加密连接失败".to_owned(),
            Self::NoResponse => "订阅服务器没有响应".to_owned(),
            Self::TimedOut => "下载超时".to_owned(),
            Self::Interrupted => "下载过程中连接被中断".to_owned(),
            Self::Malformed => "订阅服务器返回的内容格式不正确".to_owned(),
            Self::TooLarge => format!("订阅内容超过 {} KiB 的上限", MAX_SUBSCRIPTION_BODY / 1024),
            Self::HttpStatus(code) => format!("订阅服务器返回状态码 {code}"),
            Self::TooManyRedirects => format!("跳转次数超过 {MAX_REDIRECTS} 次"),
            Self::InsecureRedirect => "订阅服务器要求跳转到非 https 地址，已拒绝".to_owned(),
            Self::BadRedirect => "订阅服务器给的跳转地址写得不对".to_owned(),
        }
    }
}

fn class_label(class: AddressClass) -> &'static str {
    use qz_node::{ForbiddenAddress as F, PrivateAddress as P};
    match class {
        AddressClass::Public => "公网地址",
        AddressClass::Private(P::LocalName) => "局域网名称",
        AddressClass::Private(_) => "局域网地址",
        AddressClass::Forbidden(F::Loopback) => "本机回环地址",
        AddressClass::Forbidden(F::Unspecified) => "未指定地址",
        AddressClass::Forbidden(F::LinkLocal) => "链路本地地址",
        AddressClass::Forbidden(F::Multicast | F::Broadcast) => "组播或广播地址",
        AddressClass::Forbidden(F::QingzhouTun) => "轻舟隧道网段",
        AddressClass::Forbidden(F::PublicDns(_)) => "公共 DNS 地址",
        AddressClass::Forbidden(F::Reserved | F::FakeIpRange) => "保留地址",
    }
}

/// A failed download: the host involved (never the full address, which carries the token) and the reason.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct SubscriptionError {
    /// Host name or IP literal of the hop that failed; `None` when the address could not be parsed.
    pub host: Option<String>,
    /// Reason.
    pub kind: SubscriptionErrorKind,
}

impl fmt::Display for SubscriptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Some(host) => write!(f, "订阅下载失败（{host}）：{}", self.kind.message()),
            None => write!(f, "订阅下载失败：{}", self.kind.message()),
        }
    }
}

/// Downloads subscriptions.
///
/// - The address must be `https://` without user information (the protocol layer has already checked this; it is
///   checked again here).
/// - The host is resolved once per hop with the system resolver; every address must be an ordinary public unicast
///   address (see the subscription gate), and the connection goes to exactly those addresses.
/// - Redirects (301, 302, 303, 307, 308) are followed at most [`MAX_REDIRECTS`] times; each target must again be
///   `https://` without user information and passes the same resolution and address checks.
/// - Status 200 is required; the body may be at most [`MAX_SUBSCRIPTION_BODY`] bytes (larger is an error, not
///   truncated); everything, redirects included, must finish within [`SUBSCRIPTION_TIMEOUTS`]`.total`.
/// - No proxy, no cookies, `Accept-Encoding: identity`, and the caller's product identifier as `User-Agent`.
#[derive(Debug)]
pub struct SubscriptionFetcher {
    fetcher: Fetcher,
}

impl SubscriptionFetcher {
    /// The production fetcher: system resolver, direct connections, Windows certificate store. `product_id` is
    /// sent as `User-Agent` (the service passes `Qingzhou/<version>`); see
    /// [`SetupError::InvalidProductId`] for what is accepted.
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
        SubscriptionFetcher {
            fetcher: Fetcher {
                resolver,
                connector,
                tls,
                gate: Gate::PublicOnly,
                timeouts: SUBSCRIPTION_TIMEOUTS,
                resolve_timeout: SUBSCRIPTION_TIMEOUTS.connect,
                user_agent,
                pools: Pools::standalone(),
                class: LookupClass::Background,
            },
        }
    }

    /// Uses these lookup slots (tests).
    #[cfg(test)]
    pub(crate) fn with_pools(mut self, pools: Pools) -> Self {
        self.fetcher.pools = pools;
        self
    }

    /// Replaces the time limits (name resolution gets the connect limit).
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.fetcher.timeouts = timeouts;
        self.fetcher.resolve_timeout = timeouts.connect;
        self
    }

    /// Downloads `url`.
    pub async fn fetch(&self, url: &str) -> Result<Subscription, SubscriptionError> {
        let start = HttpsUrl::parse(url).map_err(|_| SubscriptionError {
            host: None,
            kind: SubscriptionErrorKind::InvalidUrl,
        })?;
        let mut host = start.host_text();
        let run = self.follow(start, &mut host);
        match tokio::time::timeout(self.fetcher.timeouts.total, run).await {
            Ok(Ok(sub)) => Ok(sub),
            Ok(Err(kind)) => Err(SubscriptionError {
                host: Some(host),
                kind,
            }),
            Err(_) => Err(SubscriptionError {
                host: Some(host),
                kind: SubscriptionErrorKind::TimedOut,
            }),
        }
    }

    /// Follows redirects. `host` always names the hop being tried, for the error message.
    async fn follow(
        &self,
        url: HttpsUrl,
        host: &mut String,
    ) -> Result<Subscription, SubscriptionErrorKind> {
        let followed = self
            .fetcher
            .follow(url, BodyLimit::Fail(MAX_SUBSCRIPTION_BODY), &|_| true, host)
            .await
            .map_err(|e| match e {
                FollowError::Fetch(e) => kind_of(e),
                FollowError::Status(code) => SubscriptionErrorKind::HttpStatus(code),
                FollowError::TooManyRedirects => SubscriptionErrorKind::TooManyRedirects,
                FollowError::InsecureRedirect => SubscriptionErrorKind::InsecureRedirect,
                FollowError::BadRedirect | FollowError::HostNotAllowed => {
                    SubscriptionErrorKind::BadRedirect
                }
            })?;
        let headers = &followed.received.headers;
        Ok(Subscription {
            meta: SubscriptionMeta {
                final_host: followed.url.host_text(),
                redirects: followed.redirects,
                usage: usage(headers),
                update_interval_hours: update_interval(headers),
            },
            body: followed.received.body,
        })
    }
}

pub(crate) fn kind_of(e: FetchError) -> SubscriptionErrorKind {
    use SubscriptionErrorKind as K;
    match e {
        FetchError::Resolve(_) | FetchError::NoAddress => K::ResolveFailed,
        FetchError::ResolveTimedOut => K::ResolveTimedOut,
        FetchError::Rejected(class) => K::AddressRejected(class),
        FetchError::ConnectFailed => K::ConnectFailed,
        FetchError::ConnectTimedOut => K::ConnectTimedOut,
        FetchError::Certificate => K::CertificateRejected,
        FetchError::Tls => K::TlsFailed,
        FetchError::Http(HttpError::FirstByteTimedOut) => K::NoResponse,
        FetchError::Http(HttpError::Malformed | HttpError::BadRequest) => K::Malformed,
        FetchError::Http(HttpError::Interrupted) => K::Interrupted,
        FetchError::Http(HttpError::TooLarge) => K::TooLarge,
    }
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn usage(headers: &HeaderMap) -> Option<SubscriptionUsage> {
    let raw = header_text(headers, "subscription-userinfo")?;
    let mut usage = SubscriptionUsage::default();
    for part in raw.split(';').take(16) {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim().parse::<u64>().ok();
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => usage.upload = value,
            "download" => usage.download = value,
            "total" => usage.total = value,
            "expire" => usage.expire = value,
            _ => {}
        }
    }
    (usage != SubscriptionUsage::default()).then_some(usage)
}

fn update_interval(headers: &HeaderMap) -> Option<u32> {
    let hours = header_text(headers, "profile-update-interval")?
        .trim()
        .parse::<u32>()
        .ok()?;
    (1..=8760).contains(&hours).then_some(hours)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn metadata_headers() {
        let mut h = HeaderMap::new();
        h.insert(
            "subscription-userinfo",
            HeaderValue::from_static("upload=1; download=2;total=300; expire=x; other=5"),
        );
        h.insert("profile-update-interval", HeaderValue::from_static("24"));
        assert_eq!(
            usage(&h),
            Some(SubscriptionUsage {
                upload: Some(1),
                download: Some(2),
                total: Some(300),
                expire: None
            })
        );
        assert_eq!(update_interval(&h), Some(24));
        h.insert("profile-update-interval", HeaderValue::from_static("0"));
        assert_eq!(update_interval(&h), None);
        assert_eq!(usage(&HeaderMap::new()), None);
    }

    #[test]
    fn messages_are_chinese_and_name_only_the_host() {
        let e = SubscriptionError {
            host: Some("sub.example.com".into()),
            kind: SubscriptionErrorKind::HttpStatus(403),
        };
        assert_eq!(
            e.to_string(),
            "订阅下载失败（sub.example.com）：订阅服务器返回状态码 403"
        );
    }
}

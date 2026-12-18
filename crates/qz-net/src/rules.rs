//! [`RuleSetFetcher`]: downloads the two binary rule sets the configuration references (`geoip-cn.srs` and
//! `geosite-cn.srs`, see `qz_config::rule_set_path`), for the `update_rules` request.
//!
//! This only downloads and checks the bytes in memory. Writing them next to the current files, running
//! `sing-box check` on a configuration that uses them and replacing the files atomically is the service's job.
//!
//! # When to call it
//!
//! While the tunnel is up. `raw.githubusercontent.com` is on qz-config's force-exit list, so the download leaves
//! through the selected line; without the tunnel the host is often unreachable from the mainland. (The previous
//! desktop client refused to update rules when not connected for the same reason.)

use std::fmt;
use std::sync::Arc;

use qz_node::AddressClass;

use crate::connect::{Connect, DirectConnector};
use crate::dns::{LookupClass, Pools, Resolve, SystemResolver};
use crate::fetch::{Fetcher, FollowError, Gate};
use crate::http::{BodyLimit, ProductId};
use crate::limits::{MAX_REDIRECTS, Timeouts};
use crate::probe::{SetupError, production_parts};
use crate::subscription::{SubscriptionErrorKind, kind_of};
use crate::url::{HttpsUrl, UrlHost};

/// Where the rule sets come from: the `rule-set` branches of SagerNet's public sing-geoip and sing-geosite
/// repositories (github.com/SagerNet/sing-geoip, github.com/SagerNet/sing-geosite), served by GitHub's raw
/// content host. These are the same addresses the previous desktop client used.
pub const RULE_SET_SOURCES: [(RuleSet, &str); 2] = [
    (
        RuleSet::GeoipCn,
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
    ),
    (
        RuleSet::GeositeCn,
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
    ),
];

/// The only hosts a rule-set download may contact, on the first request and on every redirect. GitHub's raw host
/// answers these files directly (no redirect is expected); anything else is refused.
pub const RULE_SET_HOSTS: [&str; 1] = ["raw.githubusercontent.com"];

/// Smallest plausible rule-set file (the previous client's lower bound).
pub const MIN_RULE_SET_BYTES: usize = 1024;

/// Largest rule-set file accepted. The current files are well below 1 MiB; a larger body is an error, not truncated.
pub const MAX_RULE_SET_BYTES: usize = 8 * 1024 * 1024;

/// Newest binary rule-set version sing-box 1.14 reads (`C.RuleSetVersionCurrent`).
pub const MAX_RULE_SET_VERSION: u8 = 5;

/// Time limits of one file (connect, first byte, the whole file including redirects).
pub const RULE_SET_TIMEOUTS: Timeouts = Timeouts {
    connect: std::time::Duration::from_secs(10),
    first_byte: std::time::Duration::from_secs(15),
    total: std::time::Duration::from_secs(60),
};

/// One of the rule sets the configuration uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleSet {
    /// Mainland IP blocks.
    GeoipCn,
    /// Mainland domain names.
    GeositeCn,
}

impl RuleSet {
    /// Both sets.
    pub const ALL: [RuleSet; 2] = [RuleSet::GeoipCn, RuleSet::GeositeCn];

    /// The rule-set tag in the configuration.
    pub fn tag(self) -> &'static str {
        match self {
            RuleSet::GeoipCn => qz_config::constants::GEOIP_CN_SET,
            RuleSet::GeositeCn => qz_config::constants::GEOSITE_CN_SET,
        }
    }

    /// The file name the configuration expects (`<tag>.srs`).
    pub fn file_name(self) -> String {
        format!("{}.srs", self.tag())
    }

    /// The download address.
    pub fn source(self) -> &'static str {
        RULE_SET_SOURCES
            .iter()
            .find(|(set, _)| *set == self)
            .map(|(_, url)| *url)
            .unwrap_or_default()
    }
}

/// A downloaded rule set that passed the format checks. `bytes` is the file exactly as served.
#[derive(Clone, PartialEq, Eq)]
pub struct RuleSetFile {
    /// Which set.
    pub set: RuleSet,
    /// File content.
    pub bytes: Vec<u8>,
    /// Binary format version (the byte after the magic).
    pub version: u8,
    /// Host that finally answered.
    pub final_host: String,
    /// Redirects followed.
    pub redirects: usize,
}

impl fmt::Debug for RuleSetFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSetFile")
            .field("set", &self.set)
            .field("len", &self.bytes.len())
            .field("version", &self.version)
            .field("final_host", &self.final_host)
            .field("redirects", &self.redirects)
            .finish()
    }
}

/// Why a rule-set download failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleSetErrorKind {
    /// The address, or a redirect target, is on a host outside [`RULE_SET_HOSTS`].
    HostNotAllowed,
    /// The address is not a valid `https://` URL.
    InvalidUrl,
    /// The host name could not be resolved.
    ResolveFailed,
    /// Resolution did not finish in time.
    ResolveTimedOut,
    /// The host resolved to an address that may not be contacted.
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
    /// The file took longer than the total limit.
    TimedOut,
    /// The connection broke off.
    Interrupted,
    /// Not valid HTTP.
    Malformed,
    /// A status other than 200 or a followed redirect.
    HttpStatus(u16),
    /// More than [`MAX_REDIRECTS`] redirects.
    TooManyRedirects,
    /// A redirect to a non-`https` address.
    InsecureRedirect,
    /// A redirect without a usable `Location`.
    BadRedirect,
    /// Larger than [`MAX_RULE_SET_BYTES`].
    TooLarge,
    /// Smaller than [`MIN_RULE_SET_BYTES`].
    TooSmall,
    /// Does not start with the `SRS` magic.
    NotRuleSet,
    /// A format version this sing-box cannot read.
    UnsupportedVersion(u8),
    /// The compressed body does not start with a valid zlib header.
    BadCompression,
}

impl RuleSetErrorKind {
    /// Explanation for the user (Simplified Chinese).
    pub fn message(self) -> String {
        match self {
            Self::HostNotAllowed => "下载地址不在允许的规则来源之内，已拒绝".to_owned(),
            Self::InvalidUrl => "规则下载地址格式不正确".to_owned(),
            Self::TooLarge => format!("文件超过 {} MiB 的上限", MAX_RULE_SET_BYTES / 1024 / 1024),
            Self::TooSmall => "文件过小，不像完整的规则文件".to_owned(),
            Self::NotRuleSet => "不是 sing-box 规则集格式".to_owned(),
            Self::UnsupportedVersion(v) => format!("规则集格式版本 {v} 不受支持"),
            Self::BadCompression => "规则集内容已损坏".to_owned(),
            Self::AddressRejected(_) => "规则下载服务器解析到了不允许访问的地址，已拒绝".to_owned(),
            Self::TooManyRedirects => format!("跳转次数超过 {MAX_REDIRECTS} 次"),
            Self::InsecureRedirect => "下载服务器要求跳转到非 https 地址，已拒绝".to_owned(),
            Self::BadRedirect => "下载服务器的跳转地址无效".to_owned(),
            Self::HttpStatus(code) => format!("下载服务器返回状态码 {code}"),
            Self::ResolveFailed => "域名解析失败".to_owned(),
            Self::ResolveTimedOut => "域名解析超时".to_owned(),
            Self::ConnectFailed => "无法连接到下载服务器".to_owned(),
            Self::ConnectTimedOut => "连接下载服务器超时".to_owned(),
            Self::CertificateRejected => "下载服务器的证书未通过校验".to_owned(),
            Self::TlsFailed => "与下载服务器建立加密连接失败".to_owned(),
            Self::NoResponse => "下载服务器没有响应".to_owned(),
            Self::TimedOut => "下载超时".to_owned(),
            Self::Interrupted => "下载过程中连接被中断".to_owned(),
            Self::Malformed => "下载服务器返回的内容格式不正确".to_owned(),
        }
    }
}

/// A failed rule-set download: which set, the host involved, and the reason.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct RuleSetError {
    /// Which set.
    pub set: RuleSet,
    /// Host of the hop that failed; `None` when the address could not be parsed.
    pub host: Option<String>,
    /// Reason.
    pub kind: RuleSetErrorKind,
}

impl fmt::Display for RuleSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.set.file_name();
        match &self.host {
            Some(host) => write!(f, "{name} 下载失败（{host}）：{}", self.kind.message()),
            None => write!(f, "{name} 下载失败：{}", self.kind.message()),
        }
    }
}

/// Checks the bytes of a binary rule set as far as possible without decoding it: size bounds, the `SRS` magic,
/// a version byte from 1 to [`MAX_RULE_SET_VERSION`], and a valid zlib header (deflate, window at most 32 KiB, no
/// preset dictionary, header checksum) at the start of the compressed body. Returns the version.
pub fn check_rule_set(bytes: &[u8]) -> Result<u8, RuleSetErrorKind> {
    if bytes.len() > MAX_RULE_SET_BYTES {
        return Err(RuleSetErrorKind::TooLarge);
    }
    if bytes.len() < MIN_RULE_SET_BYTES {
        return Err(RuleSetErrorKind::TooSmall);
    }
    let (Some(magic), Some(&version), Some(&cmf), Some(&flg)) =
        (bytes.get(..3), bytes.get(3), bytes.get(4), bytes.get(5))
    else {
        return Err(RuleSetErrorKind::TooSmall);
    };
    if magic != b"SRS" {
        return Err(RuleSetErrorKind::NotRuleSet);
    }
    if version == 0 || version > MAX_RULE_SET_VERSION {
        return Err(RuleSetErrorKind::UnsupportedVersion(version));
    }
    let deflate = cmf & 0x0f == 8 && cmf >> 4 <= 7;
    let checksum = (u16::from(cmf) * 256 + u16::from(flg)) % 31 == 0;
    let no_dictionary = flg & 0x20 == 0;
    if !(deflate && checksum && no_dictionary) {
        return Err(RuleSetErrorKind::BadCompression);
    }
    Ok(version)
}

/// Whether a new file of `new_len` bytes is a plausible replacement for the current one of `current_len` bytes
/// (between half and three times its size, the previous client's rule). Always true when there is no current file.
pub fn plausible_replacement(new_len: usize, current_len: usize) -> bool {
    current_len == 0 || (new_len >= current_len / 2 && new_len <= current_len.saturating_mul(3))
}

fn host_allowed(url: &HttpsUrl) -> bool {
    matches!(&url.host, UrlHost::Name(name) if RULE_SET_HOSTS.contains(&name.as_str()))
}

/// Downloads rule sets from [`RULE_SET_SOURCES`].
///
/// - Only `https://`, only hosts in [`RULE_SET_HOSTS`] (also for every redirect, at most [`MAX_REDIRECTS`]).
/// - Each hop resolves the host once, passes the same address gate as subscriptions (public unicast addresses
///   only) and connects to exactly the checked addresses; certificates are verified against the Windows store.
/// - Per file: at most [`MAX_RULE_SET_BYTES`] (larger is an error) within [`RULE_SET_TIMEOUTS`]; the result must
///   pass [`check_rule_set`].
/// - No proxy, no cookies, `Accept-Encoding: identity`, the caller's product identifier as `User-Agent`.
#[derive(Debug)]
pub struct RuleSetFetcher {
    fetcher: Fetcher,
    sources: Vec<(RuleSet, String)>,
}

impl RuleSetFetcher {
    /// The production fetcher. `product_id` is sent as `User-Agent` (see [`SetupError::InvalidProductId`]).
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
        RuleSetFetcher {
            fetcher: Fetcher {
                resolver,
                connector,
                tls,
                gate: Gate::PublicOnly,
                timeouts: RULE_SET_TIMEOUTS,
                resolve_timeout: RULE_SET_TIMEOUTS.connect,
                user_agent,
                pools: Pools::standalone(),
                class: LookupClass::Background,
            },
            sources: RULE_SET_SOURCES
                .iter()
                .map(|(set, url)| (*set, (*url).to_owned()))
                .collect(),
        }
    }

    /// Replaces the download address of a set (tests only; the host list still applies).
    #[cfg(test)]
    pub(crate) fn with_source(mut self, set: RuleSet, url: &str) -> Self {
        for (s, u) in &mut self.sources {
            if *s == set {
                *u = url.to_owned();
            }
        }
        self
    }

    /// Replaces the per-file time limits (name resolution gets the connect limit).
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.fetcher.timeouts = timeouts;
        self.fetcher.resolve_timeout = timeouts.connect;
        self
    }

    /// Downloads and checks one set.
    pub async fn fetch(&self, set: RuleSet) -> Result<RuleSetFile, RuleSetError> {
        let fail = |host: Option<String>, kind| RuleSetError { set, host, kind };
        let source = self
            .sources
            .iter()
            .find(|(s, _)| *s == set)
            .map(|(_, url)| url.as_str())
            .unwrap_or_default();
        let url = HttpsUrl::parse(source).map_err(|_| fail(None, RuleSetErrorKind::InvalidUrl))?;
        let mut host = url.host_text();
        let run = self.fetcher.follow(
            url,
            BodyLimit::Fail(MAX_RULE_SET_BYTES),
            &host_allowed,
            &mut host,
        );
        let followed = match tokio::time::timeout(self.fetcher.timeouts.total, run).await {
            Err(_) => return Err(fail(Some(host), RuleSetErrorKind::TimedOut)),
            Ok(Err(e)) => return Err(fail(Some(host), kind_of_follow(e))),
            Ok(Ok(f)) => f,
        };
        let final_host = followed.url.host_text();
        let bytes = followed.received.body;
        let version =
            check_rule_set(&bytes).map_err(|kind| fail(Some(final_host.clone()), kind))?;
        Ok(RuleSetFile {
            set,
            bytes,
            version,
            final_host,
            redirects: followed.redirects,
        })
    }

    /// Downloads both sets, one after the other; each result stands on its own (one failing does not affect the
    /// other).
    pub async fn fetch_all(&self) -> Vec<Result<RuleSetFile, RuleSetError>> {
        let mut out = Vec::with_capacity(RuleSet::ALL.len());
        for set in RuleSet::ALL {
            out.push(self.fetch(set).await);
        }
        out
    }
}

fn kind_of_follow(e: FollowError) -> RuleSetErrorKind {
    use RuleSetErrorKind as R;
    use SubscriptionErrorKind as S;
    match e {
        FollowError::HostNotAllowed => R::HostNotAllowed,
        FollowError::Status(code) => R::HttpStatus(code),
        FollowError::TooManyRedirects => R::TooManyRedirects,
        FollowError::InsecureRedirect => R::InsecureRedirect,
        FollowError::BadRedirect => R::BadRedirect,
        FollowError::Fetch(f) => match kind_of(f) {
            S::ResolveFailed => R::ResolveFailed,
            S::ResolveTimedOut => R::ResolveTimedOut,
            S::AddressRejected(class) => R::AddressRejected(class),
            S::ConnectFailed => R::ConnectFailed,
            S::ConnectTimedOut => R::ConnectTimedOut,
            S::CertificateRejected => R::CertificateRejected,
            S::TlsFailed => R::TlsFailed,
            S::NoResponse => R::NoResponse,
            S::Interrupted => R::Interrupted,
            S::TooLarge => R::TooLarge,
            S::Malformed
            | S::InvalidUrl
            | S::TimedOut
            | S::HttpStatus(_)
            | S::TooManyRedirects
            | S::InsecureRedirect
            | S::BadRedirect => R::Malformed,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal well-formed header: magic, version 3, zlib header 78 9c, padding.
    pub(crate) fn sample(len: usize) -> Vec<u8> {
        let mut v = b"SRS\x03\x78\x9c".to_vec();
        v.resize(len, 0);
        v
    }

    #[test]
    fn format_checks() {
        assert_eq!(check_rule_set(&sample(2048)), Ok(3));
        assert_eq!(
            check_rule_set(&sample(100)),
            Err(RuleSetErrorKind::TooSmall)
        );
        assert_eq!(
            check_rule_set(&sample(MAX_RULE_SET_BYTES + 1)),
            Err(RuleSetErrorKind::TooLarge)
        );
        let mut bad = sample(2048);
        bad[0] = b'P';
        assert_eq!(check_rule_set(&bad), Err(RuleSetErrorKind::NotRuleSet));
        for v in [0u8, 6, 255] {
            let mut x = sample(2048);
            x[3] = v;
            assert_eq!(
                check_rule_set(&x),
                Err(RuleSetErrorKind::UnsupportedVersion(v))
            );
        }
        for (cmf, flg) in [(0x78u8, 0x9du8), (0x79, 0x9c), (0x88, 0x1c), (0x78, 0xbb)] {
            let mut x = sample(2048);
            x[4] = cmf;
            x[5] = flg;
            assert_eq!(
                check_rule_set(&x),
                Err(RuleSetErrorKind::BadCompression),
                "{cmf:x} {flg:x}"
            );
        }
        for (cmf, flg) in [(0x78u8, 0x01u8), (0x78, 0x5e), (0x78, 0xda), (0x48, 0x0d)] {
            let mut x = sample(2048);
            x[4] = cmf;
            x[5] = flg;
            assert_eq!(check_rule_set(&x), Ok(3), "{cmf:x} {flg:x}");
        }
    }

    #[test]
    fn sources_names_and_hosts() {
        assert_eq!(RuleSet::GeoipCn.file_name(), "geoip-cn.srs");
        assert_eq!(RuleSet::GeositeCn.file_name(), "geosite-cn.srs");
        for set in RuleSet::ALL {
            let url = HttpsUrl::parse(set.source()).unwrap();
            assert!(host_allowed(&url), "{set:?}");
            assert!(set.source().ends_with(&set.file_name()));
        }
        assert!(!host_allowed(
            &HttpsUrl::parse("https://github.com/x").unwrap()
        ));
        assert!(!host_allowed(
            &HttpsUrl::parse("https://185.199.108.133/x").unwrap()
        ));
    }

    #[test]
    fn replacement_size_rule() {
        assert!(plausible_replacement(5000, 0));
        assert!(plausible_replacement(5000, 4000));
        assert!(!plausible_replacement(1000, 4000));
        assert!(!plausible_replacement(13000, 4000));
    }
}

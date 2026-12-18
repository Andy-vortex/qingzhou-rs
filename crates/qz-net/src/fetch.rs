//! One HTTPS request to a checked, pinned address: resolve, judge every address, connect to exactly those
//! addresses, TLS, HTTP.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hyper::header::{HeaderMap, LOCATION};
use hyper::{Method, StatusCode};
use qz_node::{AddressClass, AddressPolicy, AddressVerdict, ForbiddenAddress, PrivateServers};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::connect::Connect;
use crate::dns::{self, LookupClass, LookupError, Pools, Resolve, ResolveFailure};
use crate::http::{self, BodyLimit, HttpError, Outgoing, ProductId, Received};
use crate::limits::{MAX_CONNECT_ATTEMPTS, MAX_REDIRECTS, Timeouts};
use crate::url::{HttpsUrl, UrlError, UrlHost};

/// Which destinations may be contacted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// Subscriptions: only ordinary public unicast addresses. Loopback, unspecified, link-local, private, shared
    /// (CGNAT), unique-local, multicast, broadcast, reserved, the benchmarking/fake-IP range, the tunnel's own
    /// network and the public DNS resolvers are all refused.
    PublicOnly,
    /// Exit probes: like [`Gate::PublicOnly`], except that public DNS resolver addresses are allowed, because the
    /// probes deliberately reach Cloudflare's 1.1.1.1 / 1.0.0.1.
    Probe,
}

impl Gate {
    /// `Err` with the class when `ip` may not be contacted.
    pub(crate) fn admit(self, ip: IpAddr) -> Result<(), AddressClass> {
        let strict = AddressPolicy {
            private_servers: PrivateServers::Reject,
        };
        match qz_node::check_ip(ip, &strict) {
            AddressVerdict::Allow => Ok(()),
            AddressVerdict::Reject(AddressClass::Forbidden(ForbiddenAddress::PublicDns(_)))
                if self == Gate::Probe =>
            {
                Ok(())
            }
            AddressVerdict::Reject(class) | AddressVerdict::Warn(class) => Err(class),
        }
    }
}

/// Why a request failed before or during HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// Name resolution failed.
    Resolve(LookupError),
    /// Name resolution did not finish in time.
    ResolveTimedOut,
    /// The name has no address.
    NoAddress,
    /// An address of the host is not allowed.
    Rejected(AddressClass),
    /// No address accepted the connection.
    ConnectFailed,
    /// Connect or TLS handshake took too long.
    ConnectTimedOut,
    /// The server's certificate was not accepted.
    Certificate,
    /// Any other TLS failure.
    Tls,
    /// HTTP-level failure.
    Http(HttpError),
}

/// Why following a download failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FollowError {
    /// One request failed.
    Fetch(FetchError),
    /// A status other than 200 or a followed redirect.
    Status(u16),
    /// More than [`MAX_REDIRECTS`] redirects.
    TooManyRedirects,
    /// A redirect to a non-`https` address.
    InsecureRedirect,
    /// No usable `Location`, or one with user information.
    BadRedirect,
    /// The (first or redirected) host is not on the caller's list.
    HostNotAllowed,
}

/// The final response of a followed download.
#[derive(Debug)]
pub(crate) struct Followed {
    pub received: Received,
    pub url: HttpsUrl,
    pub redirects: usize,
}

/// Everything needed to make requests.
#[derive(Clone, Debug)]
pub(crate) struct Fetcher {
    pub resolver: Arc<dyn Resolve>,
    pub connector: Arc<dyn Connect>,
    pub tls: Arc<ClientConfig>,
    pub gate: Gate,
    pub timeouts: Timeouts,
    /// Limit of one lookup, waiting for a slot included.
    pub resolve_timeout: Duration,
    pub user_agent: ProductId,
    /// Lookup slots and the pool this fetcher draws from.
    pub pools: Pools,
    pub class: LookupClass,
}

impl Fetcher {
    /// The addresses `url` may be contacted at. Every resolved address must pass the gate; one refused address
    /// refuses the host (a name that also points into the local network is not trusted for its other addresses).
    pub(crate) async fn addresses(&self, url: &HttpsUrl) -> Result<Vec<IpAddr>, FetchError> {
        let addrs = match &url.host {
            UrlHost::Ip(ip) => vec![*ip],
            UrlHost::Name(name) => {
                let deadline = tokio::time::Instant::now() + self.resolve_timeout;
                match dns::resolve(&*self.resolver, &self.pools, self.class, name, deadline).await {
                    // Waiting for a slot ran out of time: the name was not asked, so it is reported like a
                    // lookup that did not finish (retry later), never as a name that does not resolve.
                    Err(ResolveFailure::NoSlot | ResolveFailure::TimedOut) => {
                        return Err(FetchError::ResolveTimedOut);
                    }
                    Err(ResolveFailure::Lookup(e)) => return Err(FetchError::Resolve(e)),
                    Ok(a) => a,
                }
            }
        };
        if addrs.is_empty() {
            return Err(FetchError::NoAddress);
        }
        for ip in &addrs {
            self.gate.admit(*ip).map_err(FetchError::Rejected)?;
        }
        Ok(addrs)
    }

    /// GET `url`. The body is read (within `limit`) only when `want_body` accepts the status and headers.
    pub(crate) async fn get<F>(
        &self,
        url: &HttpsUrl,
        accept: &str,
        limit: BodyLimit,
        want_body: F,
    ) -> Result<Received, FetchError>
    where
        F: FnOnce(StatusCode, &HeaderMap) -> bool + Send,
    {
        let addrs = self.addresses(url).await?;
        let server_name = match &url.host {
            UrlHost::Ip(ip) => ServerName::IpAddress((*ip).into()),
            UrlHost::Name(n) => ServerName::try_from(n.clone())
                .map_err(|_| FetchError::Http(HttpError::BadRequest))?,
        };
        let tls = match tokio::time::timeout(self.timeouts.connect, async {
            let tcp = self.connect_any(&addrs, url.port).await?;
            TlsConnector::from(Arc::clone(&self.tls))
                .connect(server_name, tcp)
                .await
                .map_err(|e| classify_tls(&e))
        })
        .await
        {
            Err(_) => return Err(FetchError::ConnectTimedOut),
            Ok(r) => r?,
        };
        let host = url.host_header();
        let out = Outgoing {
            method: Method::GET,
            path: &url.path,
            host: &host,
            accept,
            user_agent: Some(&self.user_agent),
            authorization: None,
            json_body: None,
        };
        http::exchange(tls, out, self.timeouts.first_byte, limit, want_body)
            .await
            .map_err(FetchError::Http)
    }

    /// GET `url`, following at most [`MAX_REDIRECTS`] redirects (301, 302, 303, 307, 308). Every hop must be
    /// `https://` without user information and accepted by `allowed`, and goes through the same resolution, address
    /// gate and pinning as the first. The body of the final 200 response is read within `limit`. `host` always names
    /// the hop being tried, for error messages.
    pub(crate) async fn follow(
        &self,
        mut url: HttpsUrl,
        limit: BodyLimit,
        allowed: &(dyn Fn(&HttpsUrl) -> bool + Sync),
        host: &mut String,
    ) -> Result<Followed, FollowError> {
        let mut redirects = 0usize;
        loop {
            *host = url.host_text();
            if !allowed(&url) {
                return Err(FollowError::HostNotAllowed);
            }
            let received = self
                .get(&url, "*/*", limit, |status, _| status == StatusCode::OK)
                .await
                .map_err(FollowError::Fetch)?;
            let status = received.status;
            if status == StatusCode::OK {
                return Ok(Followed {
                    received,
                    url,
                    redirects,
                });
            }
            if !matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Err(FollowError::Status(status.as_u16()));
            }
            if redirects >= MAX_REDIRECTS {
                return Err(FollowError::TooManyRedirects);
            }
            let mut locations = received.headers.get_all(LOCATION).iter();
            let location = match (locations.next(), locations.next()) {
                (Some(one), None) => one.to_str().map_err(|_| FollowError::BadRedirect)?,
                _ => return Err(FollowError::BadRedirect),
            };
            url = url.join(location.trim()).map_err(|e| match e {
                UrlError::NotHttps => FollowError::InsecureRedirect,
                UrlError::Credentials | UrlError::Invalid => FollowError::BadRedirect,
            })?;
            redirects += 1;
        }
    }

    async fn connect_any(&self, addrs: &[IpAddr], port: u16) -> Result<TcpStream, FetchError> {
        for ip in addrs.iter().take(MAX_CONNECT_ATTEMPTS) {
            if let Ok(stream) = self.connector.connect(SocketAddr::new(*ip, port)).await {
                return Ok(stream);
            }
        }
        Err(FetchError::ConnectFailed)
    }
}

fn classify_tls(e: &io::Error) -> FetchError {
    match e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(_)) => FetchError::Certificate,
        Some(_) => FetchError::Tls,
        None => FetchError::ConnectFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for s in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "fe80::1",
            "fd00::1",
            "224.0.0.1",
            "255.255.255.255",
            "172.30.0.2",
            "198.18.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(Gate::PublicOnly.admit(ip(s)).is_err(), "{s}");
            assert!(Gate::Probe.admit(ip(s)).is_err(), "{s}");
        }
        assert!(Gate::PublicOnly.admit(ip("1.1.1.1")).is_err());
        assert!(Gate::Probe.admit(ip("1.1.1.1")).is_ok());
        assert!(Gate::PublicOnly.admit(ip("203.0.113.10")).is_ok());
        assert!(Gate::PublicOnly.admit(ip("2001:db8::1")).is_ok());
    }
}

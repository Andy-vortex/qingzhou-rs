use std::sync::Arc;
use std::time::Duration;

use qz_node::{AddressClass, ForbiddenAddress};

use super::fakes::{FakeConnector, FakeResolver};
use super::pki::TestPki;
use super::server::{FakeServer, Reply, Seen, redirect, response};
use super::{TEST_PRODUCT, agent, alive_tasks, eventually};
use crate::SetupError;
use crate::limits::Timeouts;
use crate::rules::{MAX_RULE_SET_BYTES, RuleSet, RuleSetErrorKind as K, RuleSetFetcher};

const RAW: &str = "raw.githubusercontent.com";
const RAW_IP: &str = "203.0.113.40";
const OTHER: &str = "mirror.example.com";
const OTHER_IP: &str = "198.51.100.40";
const GEOIP_PATH: &str = "/SagerNet/sing-geoip/rule-set/geoip-cn.srs";
const GEOSITE_PATH: &str = "/SagerNet/sing-geosite/rule-set/geosite-cn.srs";

/// A well-formed rule-set header (magic, version, zlib header) padded to `len` bytes.
fn srs(version: u8, len: usize) -> Vec<u8> {
    let mut v = vec![b'S', b'R', b'S', version, 0x78, 0x9c];
    v.resize(len, 0x42);
    v
}

fn file(body: &[u8]) -> Reply {
    response(
        "200 OK",
        &[("Content-Type", "application/octet-stream")],
        body,
    )
}

struct Rig {
    resolver: Arc<FakeResolver>,
    connector: Arc<FakeConnector>,
    client: Arc<rustls::ClientConfig>,
    server: FakeServer,
}

impl Rig {
    /// A fetcher with the production sources.
    fn fetcher(&self) -> RuleSetFetcher {
        RuleSetFetcher::from_parts(
            Arc::clone(&self.resolver) as _,
            Arc::clone(&self.connector) as _,
            Arc::clone(&self.client),
            agent(),
        )
    }

    /// A fetcher whose geoip-cn source is `url`.
    fn fetcher_for(&self, url: &str) -> RuleSetFetcher {
        self.fetcher().with_source(RuleSet::GeoipCn, url)
    }

    fn lookups_of(&self, name: &str) -> usize {
        self.resolver
            .lookups
            .lock()
            .unwrap()
            .iter()
            .filter(|h| *h == name)
            .count()
    }
}

/// One TLS server answering for the rule host and an unlisted host; the names point at documentation addresses
/// that the connector maps onto the server.
fn rig_with(
    responder: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    raw_answer: &[&str],
) -> Rig {
    let pki = TestPki::new(&[RAW, OTHER]);
    let server = FakeServer::tls(pki.server_config(), responder);
    let resolver = Arc::new(
        FakeResolver::new()
            .with(RAW, raw_answer)
            .with(OTHER, &[OTHER_IP]),
    );
    let connector = Arc::new(
        FakeConnector::new()
            .route(RAW_IP, server.port)
            .route(OTHER_IP, server.port),
    );
    Rig {
        resolver,
        connector,
        client: pki.client(),
        server,
    }
}

fn rig(responder: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Rig {
    rig_with(responder, &[RAW_IP])
}

#[tokio::test]
async fn downloads_both_sets_from_the_public_sources() {
    let r = rig(|seen| match seen.request_line() {
        l if l == format!("GET {GEOIP_PATH} HTTP/1.1") => file(&srs(3, 4096)),
        l if l == format!("GET {GEOSITE_PATH} HTTP/1.1") => file(&srs(5, 9000)),
        _ => response("404 Not Found", &[], b""),
    });
    let all = r.fetcher().fetch_all().await;
    assert_eq!(all.len(), 2);
    let geoip = all[0].as_ref().unwrap();
    assert_eq!(
        (geoip.set, geoip.version, geoip.redirects),
        (RuleSet::GeoipCn, 3, 0)
    );
    assert_eq!(geoip.bytes, srs(3, 4096));
    assert_eq!(geoip.final_host, RAW);
    let geosite = all[1].as_ref().unwrap();
    assert_eq!((geosite.set, geosite.version), (RuleSet::GeositeCn, 5));
    assert_eq!(geosite.bytes.len(), 9000);
    let seen = r.server.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].header("host").as_deref(), Some(RAW));
    assert_eq!(seen[0].header("user-agent").as_deref(), Some(TEST_PRODUCT));
    assert_eq!(seen[0].header("cookie"), None);
    assert!(
        r.connector
            .attempts()
            .iter()
            .all(|a| a.to_string() == format!("{RAW_IP}:443"))
    );
}

#[tokio::test]
async fn unlisted_hosts_are_refused_before_any_lookup() {
    let r = rig(|_| file(&srs(3, 4096)));
    for url in [
        format!("https://{OTHER}/geoip-cn.srs"),
        format!("https://{RAW_IP}{GEOIP_PATH}"),
        format!("https://{RAW}.{OTHER}{GEOIP_PATH}"),
        format!("https://github.com{GEOIP_PATH}"),
    ] {
        let err = r
            .fetcher_for(&url)
            .fetch(RuleSet::GeoipCn)
            .await
            .unwrap_err();
        assert_eq!(err.kind, K::HostNotAllowed, "{url}");
    }
    let err = r
        .fetcher_for(&format!("http://{RAW}{GEOIP_PATH}"))
        .fetch(RuleSet::GeoipCn)
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::InvalidUrl);
    assert_eq!(r.resolver.lookup_count(), 0);
    assert!(r.connector.attempts().is_empty());
    assert_eq!(r.server.accepted(), 0);
}

#[tokio::test]
async fn redirects_must_stay_on_the_list() {
    let r = rig(|seen| match seen.request_line() {
        l if l.contains("/moved-in") => redirect(GEOIP_PATH),
        l if l.contains("/moved-out") => redirect(&format!("https://{OTHER}/geoip-cn.srs")),
        l if l.contains("/moved-ip") => redirect(&format!("https://{RAW_IP}{GEOIP_PATH}")),
        l if l.contains("/moved-http") => redirect(&format!("http://{RAW}{GEOIP_PATH}")),
        l if l.contains("/loop") => redirect("/loop"),
        _ => file(&srs(4, 2048)),
    });
    let at = |path: &str| r.fetcher_for(&format!("https://{RAW}{path}"));

    let moved = at("/moved-in").fetch(RuleSet::GeoipCn).await.unwrap();
    assert_eq!((moved.redirects, moved.version), (1, 4));

    let err = at("/moved-out").fetch(RuleSet::GeoipCn).await.unwrap_err();
    assert_eq!(err.kind, K::HostNotAllowed);
    assert_eq!(err.host.as_deref(), Some(OTHER));
    let err = at("/moved-ip").fetch(RuleSet::GeoipCn).await.unwrap_err();
    assert_eq!(err.kind, K::HostNotAllowed);
    let err = at("/moved-http").fetch(RuleSet::GeoipCn).await.unwrap_err();
    assert_eq!(err.kind, K::InsecureRedirect);
    let err = at("/loop").fetch(RuleSet::GeoipCn).await.unwrap_err();
    assert_eq!(err.kind, K::TooManyRedirects);

    // The unlisted host was never resolved or dialed; every hop on the list was resolved again.
    assert_eq!(r.lookups_of(OTHER), 0);
    assert!(
        !r.connector
            .attempts()
            .iter()
            .any(|a| a.ip().to_string() == OTHER_IP)
    );
    assert_eq!(r.lookups_of(RAW), 2 + 1 + 1 + 1 + 4);
}

#[tokio::test]
async fn listed_host_resolving_to_this_machine_is_refused() {
    let r = rig_with(|_| file(&srs(3, 4096)), &[RAW_IP, "127.0.0.1"]);
    let err = r.fetcher().fetch(RuleSet::GeoipCn).await.unwrap_err();
    assert_eq!(
        err.kind,
        K::AddressRejected(AddressClass::Forbidden(ForbiddenAddress::Loopback))
    );
    assert_eq!(err.host.as_deref(), Some(RAW));
    assert!(r.connector.attempts().is_empty());
}

#[tokio::test]
async fn oversized_files_are_refused() {
    let r = rig(|seen| {
        if seen.request_line().contains("geoip") {
            Reply::Raw(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    MAX_RULE_SET_BYTES + 1
                )
                .into_bytes(),
            )
        } else {
            let chunk = srs(3, 256 * 1024);
            let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for _ in 0..(MAX_RULE_SET_BYTES / chunk.len() + 1) {
                out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend_from_slice(&chunk);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            Reply::Raw(out)
        }
    });
    let f = r.fetcher();
    assert_eq!(
        f.fetch(RuleSet::GeoipCn).await.unwrap_err().kind,
        K::TooLarge
    );
    assert_eq!(
        f.fetch(RuleSet::GeositeCn).await.unwrap_err().kind,
        K::TooLarge
    );
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn wrong_formats_are_refused() {
    let r = rig(|seen| {
        let line = seen.request_line();
        if line.contains("/html") {
            let mut page = b"<!DOCTYPE html><html><body>rate limited</body></html>".to_vec();
            page.resize(4096, b' ');
            response("200 OK", &[("Content-Type", "text/html")], &page)
        } else if line.contains("/tiny") {
            file(&srs(3, 200))
        } else if line.contains("/future") {
            file(&srs(9, 4096))
        } else {
            let mut body = srs(3, 4096);
            body[4] = 0x1f; // gzip, not zlib
            body[5] = 0x8b;
            file(&body)
        }
    });
    for (path, kind) in [
        ("/html", K::NotRuleSet),
        ("/tiny", K::TooSmall),
        ("/future", K::UnsupportedVersion(9)),
        ("/gzip", K::BadCompression),
    ] {
        let err = r
            .fetcher_for(&format!("https://{RAW}{path}"))
            .fetch(RuleSet::GeoipCn)
            .await
            .unwrap_err();
        assert_eq!(err.kind, kind, "{path}");
        assert_eq!(err.host.as_deref(), Some(RAW));
    }
}

#[tokio::test]
async fn broken_transfers_fail() {
    let r = rig(|seen| {
        let line = seen.request_line();
        if line.contains("/short") {
            // Promises 5000 bytes, sends 2000, closes.
            let mut out = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".to_vec();
            out.extend_from_slice(&srs(3, 2000));
            Reply::Raw(out)
        } else if line.contains("/reset") {
            Reply::Reset
        } else if line.contains("/drip") {
            Reply::Drip {
                head: b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\nSRS\x03x\x9c".to_vec(),
                every: Duration::from_millis(20),
                count: 100_000,
            }
        } else if line.contains("/status") {
            response("503 Service Unavailable", &[], b"")
        } else {
            Reply::Stall
        }
    });
    let at = |path: &str| {
        r.fetcher_for(&format!("https://{RAW}{path}"))
            .with_timeouts(Timeouts {
                connect: Duration::from_millis(500),
                first_byte: Duration::from_millis(300),
                total: Duration::from_millis(900),
            })
    };
    for (path, kind) in [
        ("/short", K::Interrupted),
        ("/reset", K::Interrupted),
        ("/drip", K::TimedOut),
        ("/stall", K::NoResponse),
        ("/status", K::HttpStatus(503)),
    ] {
        let err = at(path).fetch(RuleSet::GeoipCn).await.unwrap_err();
        assert_eq!(err.kind, kind, "{path}");
    }
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn errors_name_the_file_and_host_only() {
    let r = rig(|_| response("404 Not Found", &[], b""));
    let err = r.fetcher().fetch(RuleSet::GeositeCn).await.unwrap_err();
    let shown = err.to_string();
    assert_eq!(
        shown,
        format!("geosite-cn.srs 下载失败（{RAW}）：下载服务器返回状态码 404")
    );
    assert!(!format!("{shown} {err:?}").contains("SagerNet"));
}

#[tokio::test]
async fn dropping_a_download_leaves_nothing_behind() {
    let r = rig(|_| Reply::Drip {
        head: b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".to_vec(),
        every: Duration::from_millis(10),
        count: 100_000,
    });
    let before = alive_tasks();
    let f = r.fetcher();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), f.fetch(RuleSet::GeoipCn))
            .await
            .is_err()
    );
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
    assert_eq!(alive_tasks(), before);
}

#[test]
fn production_constructor_checks_the_product_id() {
    assert!(RuleSetFetcher::new(TEST_PRODUCT).is_ok());
    assert_eq!(
        RuleSetFetcher::new("bad id").unwrap_err(),
        SetupError::InvalidProductId
    );
}

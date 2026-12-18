use std::sync::Arc;
use std::time::Duration;

use qz_node::{AddressClass, ForbiddenAddress, PrivateAddress};

use super::fakes::{FakeConnector, FakeResolver};
use super::pki::TestPki;
use super::server::{FakeServer, Reply, Seen, redirect, response};
use super::{SYSTEM_DNS, TEST_PRODUCT, agent, alive_tasks, eventually};
use crate::limits::{MAX_SUBSCRIPTION_BODY, Timeouts};
use crate::{SubscriptionErrorKind as K, SubscriptionFetcher};

const SUB: &str = "sub.example.com";
const SUB_IP: &str = "203.0.113.20";
const CDN: &str = "cdn.example.net";
const CDN_IP: &str = "198.51.100.30";

struct Rig {
    fetcher: SubscriptionFetcher,
    resolver: Arc<FakeResolver>,
    connector: Arc<FakeConnector>,
    server: FakeServer,
}

/// One TLS server answering for both test names; the resolver points the names at documentation addresses and the
/// connector maps those addresses onto the server.
fn rig(responder: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Rig {
    rig_custom(responder, |r| r)
}

fn rig_custom(
    responder: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    extra: impl FnOnce(FakeResolver) -> FakeResolver,
) -> Rig {
    let pki = TestPki::new(&[SUB, CDN, "rebind.example.com"]);
    let server = FakeServer::tls(pki.server_config(), responder);
    let resolver = Arc::new(extra(
        FakeResolver::new()
            .with(SUB, &[SUB_IP])
            .with(CDN, &[CDN_IP]),
    ));
    let connector = Arc::new(
        FakeConnector::new()
            .route(SUB_IP, server.port)
            .route(CDN_IP, server.port),
    );
    let fetcher = SubscriptionFetcher::from_parts(
        Arc::clone(&resolver) as _,
        Arc::clone(&connector) as _,
        pki.client(),
        agent(),
    );
    Rig {
        fetcher,
        resolver,
        connector,
        server,
    }
}

fn ok_body(body: &[u8]) -> Reply {
    response(
        "200 OK",
        &[
            ("Content-Type", "application/octet-stream"),
            (
                "subscription-userinfo",
                "upload=10; download=20; total=1000; expire=1893456000",
            ),
            ("profile-update-interval", "12"),
            ("Set-Cookie", "session=abc"),
        ],
        body,
    )
}

#[tokio::test]
async fn downloads_raw_bytes_with_metadata() {
    let body: Vec<u8> = (0u8..=255).cycle().take(5000).collect();
    let expected = body.clone();
    let r = rig(move |_| ok_body(&body));
    let sub = r
        .fetcher
        .fetch("https://sub.example.com/api/v1/client?token=tok-0123456789")
        .await
        .unwrap();
    assert_eq!(sub.body, expected);
    assert_eq!(sub.meta.final_host, SUB);
    assert_eq!(sub.meta.redirects, 0);
    let usage = sub.meta.usage.unwrap();
    assert_eq!((usage.upload, usage.total), (Some(10), Some(1000)));
    assert_eq!(sub.meta.update_interval_hours, Some(12));
    assert!(!format!("{sub:?}").contains("tok-0123456789"));

    let seen = r.server.seen();
    assert_eq!(
        seen[0].request_line(),
        "GET /api/v1/client?token=tok-0123456789 HTTP/1.1"
    );
    assert_eq!(seen[0].header("host").as_deref(), Some(SUB));
    assert_eq!(seen[0].header("cookie"), None);
    assert_eq!(seen[0].header("authorization"), None);
    assert_eq!(seen[0].header("user-agent").as_deref(), Some(TEST_PRODUCT));
}

#[tokio::test]
async fn follows_up_to_three_redirects_with_the_same_checks() {
    let r = rig(|seen| match seen.request_line() {
        l if l.starts_with("GET /a ") => redirect("https://cdn.example.net/b"),
        l if l.starts_with("GET /b ") => redirect("/c?x=1"),
        l if l.starts_with("GET /c?x=1 ") => redirect("//sub.example.com/d"),
        l if l.starts_with("GET /d ") => ok_body(b"vmess://example"),
        _ => redirect("/a"),
    });
    let sub = r.fetcher.fetch("https://sub.example.com/a").await.unwrap();
    assert_eq!(sub.body, b"vmess://example");
    assert_eq!(sub.meta.redirects, 3);
    assert_eq!(sub.meta.final_host, SUB);
    let hosts: Vec<_> = r
        .server
        .seen()
        .iter()
        .map(|s| s.header("host").unwrap())
        .collect();
    assert_eq!(hosts, vec![SUB, CDN, CDN, SUB]);
    // Every hop was resolved and judged again.
    assert_eq!(r.resolver.lookup_count(), 4);

    let err = r
        .fetcher
        .fetch("https://sub.example.com/loop")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::TooManyRedirects);
}

#[tokio::test]
async fn redirect_to_http_is_refused() {
    let r = rig(|_| redirect("http://cdn.example.net/plain?token=tok-9"));
    let err = r
        .fetcher
        .fetch("https://sub.example.com/x?token=tok-1")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::InsecureRedirect);
    assert_eq!(err.host.as_deref(), Some(SUB));
    assert_eq!(r.server.accepted(), 1);
    let text = err.to_string();
    assert!(!text.contains("tok-"), "{text}");
}

#[tokio::test]
async fn redirect_into_this_machine_or_the_lan_is_refused() {
    let r = rig_custom(
        |seen| match seen.request_line() {
            l if l.contains("/to-loop-name") => redirect("https://inside.example.com/"),
            l if l.contains("/to-loop-ip") => redirect("https://127.0.0.1:8080/"),
            l if l.contains("/to-lan") => redirect("https://10.0.0.5/admin"),
            l if l.contains("/to-tun") => redirect("https://172.30.0.1/"),
            l if l.contains("/to-v6") => redirect("https://[fe80::1]/"),
            l if l.contains("/to-creds") => redirect("https://user:pw@cdn.example.net/"),
            _ => redirect("ftp://cdn.example.net/"),
        },
        |r| r.with("inside.example.com", &["127.0.0.1"]),
    );
    let cases = [
        (
            "/to-loop-name",
            K::AddressRejected(AddressClass::Forbidden(ForbiddenAddress::Loopback)),
        ),
        (
            "/to-loop-ip",
            K::AddressRejected(AddressClass::Forbidden(ForbiddenAddress::Loopback)),
        ),
        (
            "/to-lan",
            K::AddressRejected(AddressClass::Private(PrivateAddress::Private)),
        ),
        (
            "/to-tun",
            K::AddressRejected(AddressClass::Forbidden(ForbiddenAddress::QingzhouTun)),
        ),
        (
            "/to-v6",
            K::AddressRejected(AddressClass::Forbidden(ForbiddenAddress::LinkLocal)),
        ),
        ("/to-creds", K::BadRedirect),
        ("/other", K::InsecureRedirect),
    ];
    for (path, kind) in cases {
        let err = r
            .fetcher
            .fetch(&format!("https://sub.example.com{path}"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, kind, "{path}");
    }
    // Only the documentation address of the first hop was ever dialed.
    assert!(
        r.connector
            .attempts()
            .iter()
            .all(|a| a.ip().to_string() == SUB_IP)
    );
}

#[tokio::test]
async fn one_bad_address_refuses_the_host() {
    let r = rig_custom(
        |_| ok_body(b"x"),
        |r| {
            r.with("mixed.example.com", &[SUB_IP, "192.168.1.1"])
                .with("dns.example.com", &["1.1.1.1"])
                .with("fake.example.com", &["198.18.0.7"])
        },
    );
    let err = r
        .fetcher
        .fetch("https://mixed.example.com/")
        .await
        .unwrap_err();
    assert_eq!(
        err.kind,
        K::AddressRejected(AddressClass::Private(PrivateAddress::Private))
    );
    assert_eq!(err.host.as_deref(), Some("mixed.example.com"));
    let err = r
        .fetcher
        .fetch("https://dns.example.com/")
        .await
        .unwrap_err();
    assert!(matches!(
        err.kind,
        K::AddressRejected(AddressClass::Forbidden(ForbiddenAddress::PublicDns(_)))
    ));
    let err = r
        .fetcher
        .fetch("https://fake.example.com/")
        .await
        .unwrap_err();
    assert!(matches!(err.kind, K::AddressRejected(_)));
    assert!(r.connector.attempts().is_empty());
    assert_eq!(r.server.accepted(), 0);
}

#[tokio::test]
async fn the_checked_address_is_the_one_dialed() {
    // A rebinding resolver: the first answer is public, any later answer points at this machine.
    let r = rig_custom(
        |_| ok_body(b"ok"),
        |r| {
            r.with("rebind.example.com", &[SUB_IP])
                .with("rebind.example.com", &["127.0.0.1"])
        },
    );
    let sub = r
        .fetcher
        .fetch("https://rebind.example.com/")
        .await
        .unwrap();
    assert_eq!(sub.body, b"ok");
    assert_eq!(r.resolver.lookup_count(), 1);
    assert_eq!(
        r.connector.attempts(),
        vec![format!("{SUB_IP}:443").parse().unwrap()]
    );
}

#[tokio::test]
async fn size_limit_is_enforced() {
    let r = rig(|seen| {
        if seen.request_line().contains("/declared") {
            Reply::Raw(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    MAX_SUBSCRIPTION_BODY + 1
                )
                .into_bytes(),
            )
        } else if seen.request_line().contains("/chunked") {
            let chunk = vec![b'a'; 64 * 1024];
            let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for _ in 0..(MAX_SUBSCRIPTION_BODY / chunk.len() + 1) {
                out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend_from_slice(&chunk);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            Reply::Raw(out)
        } else {
            ok_body(&vec![b'b'; MAX_SUBSCRIPTION_BODY])
        }
    });
    let err = r
        .fetcher
        .fetch("https://sub.example.com/declared")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::TooLarge);
    let err = r
        .fetcher
        .fetch("https://sub.example.com/chunked")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::TooLarge);
    let sub = r
        .fetcher
        .fetch("https://sub.example.com/exact")
        .await
        .unwrap();
    assert_eq!(sub.body.len(), MAX_SUBSCRIPTION_BODY);
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn http_errors_name_only_the_host() {
    let r = rig(|_| response("404 Not Found", &[], b"no such token"));
    let err = r
        .fetcher
        .fetch("https://sub.example.com/link/tok-SECRET-123?flag=1")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::HttpStatus(404));
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("SECRET"), "{shown}");
    assert!(!shown.contains("/link"), "{shown}");
    assert!(shown.contains(SUB));
}

#[tokio::test]
async fn invalid_addresses_are_refused_without_network() {
    let r = rig(|_| ok_body(b"x"));
    for url in [
        "http://sub.example.com/x",
        "https://user:pw@sub.example.com/x",
        "https://sub.example.com/a b",
        "file:///etc/hosts",
    ] {
        let err = r.fetcher.fetch(url).await.unwrap_err();
        assert_eq!(err.kind, K::InvalidUrl, "{url}");
        assert_eq!(err.host, None);
    }
    assert_eq!(r.resolver.lookup_count(), 0);
    let err = r
        .fetcher
        .fetch("https://missing.example.com/")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::ResolveFailed);
}

#[tokio::test]
async fn untrusted_certificate_is_refused() {
    let server_pki = TestPki::new(&[SUB]);
    let server = FakeServer::tls(server_pki.server_config(), |_| ok_body(b"x"));
    let other = TestPki::new(&[SUB]);
    let fetcher = SubscriptionFetcher::from_parts(
        Arc::new(FakeResolver::new().with(SUB, &[SUB_IP])),
        Arc::new(FakeConnector::new().route(SUB_IP, server.port)),
        other.client(),
        agent(),
    );
    let err = fetcher.fetch("https://sub.example.com/").await.unwrap_err();
    assert_eq!(err.kind, K::CertificateRejected);
    assert!(server.seen().is_empty());
}

#[tokio::test]
async fn timeouts() {
    let r = rig(|seen| {
        if seen.request_line().contains("/drip") {
            Reply::Drip {
                head: b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".to_vec(),
                every: Duration::from_millis(20),
                count: 100_000,
            }
        } else {
            Reply::Stall
        }
    });
    let fetcher = r.fetcher.with_timeouts(Timeouts {
        connect: Duration::from_millis(500),
        first_byte: Duration::from_millis(300),
        total: Duration::from_millis(900),
    });
    let err = fetcher
        .fetch("https://sub.example.com/drip")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::TimedOut);
    let err = fetcher
        .fetch("https://sub.example.com/stall")
        .await
        .unwrap_err();
    assert_eq!(err.kind, K::NoResponse);
    let slow = SubscriptionFetcher::from_parts(
        Arc::new(
            FakeResolver::new()
                .with(SUB, &[SUB_IP])
                .slow(Duration::from_secs(30)),
        ),
        Arc::new(FakeConnector::new()),
        TestPki::new(&[SUB]).client(),
        agent(),
    )
    .with_timeouts(Timeouts {
        connect: Duration::from_millis(200),
        first_byte: Duration::from_millis(200),
        total: Duration::from_secs(2),
    });
    assert_eq!(
        slow.fetch("https://sub.example.com/")
            .await
            .unwrap_err()
            .kind,
        K::ResolveTimedOut
    );
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn reset_and_malformed() {
    let r = rig(|seen| {
        if seen.request_line().contains("/reset") {
            Reply::Reset
        } else {
            Reply::Raw(b"NOT HTTP AT ALL\r\n\r\n".to_vec())
        }
    });
    assert_eq!(
        r.fetcher
            .fetch("https://sub.example.com/reset")
            .await
            .unwrap_err()
            .kind,
        K::Interrupted
    );
    assert_eq!(
        r.fetcher
            .fetch("https://sub.example.com/bad")
            .await
            .unwrap_err()
            .kind,
        K::Malformed
    );
}

#[tokio::test]
async fn production_fetcher_refuses_loopback() {
    let _guard = SYSTEM_DNS.lock().await;
    let pki = TestPki::new(&["localhost", "127.0.0.1"]);
    let server = FakeServer::tls(pki.server_config(), |_| ok_body(b"x"));
    let fetcher = SubscriptionFetcher::new(TEST_PRODUCT).unwrap();
    for url in [
        // IP literals only: the production path is not asked to resolve any name.
        format!("https://127.0.0.1:{}/sub", server.port),
        format!("https://127.0.0.2:{}/sub", server.port),
        format!("https://[::1]:{}/sub", server.port),
        format!("https://0.0.0.0:{}/sub", server.port),
    ] {
        let err = fetcher.fetch(&url).await.unwrap_err();
        assert!(matches!(err.kind, K::AddressRejected(_)), "{url}: {err}");
    }
    assert_eq!(server.accepted(), 0);
    assert!(
        eventually(Duration::from_secs(5), || crate::os_lookups_in_flight()
            == 0)
        .await
    );
}

#[tokio::test]
async fn dropping_a_download_leaves_nothing_behind() {
    let r = rig(|_| Reply::Drip {
        head: b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".to_vec(),
        every: Duration::from_millis(10),
        count: 100_000,
    });
    let before = alive_tasks();
    let fetch = r.fetcher.fetch("https://sub.example.com/");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), fetch)
            .await
            .is_err()
    );
    assert!(
        eventually(Duration::from_secs(5), || r.server.active() == 0).await,
        "the server still sees the connection"
    );
    assert_eq!(alive_tasks(), before);
    assert_eq!(before, 0);
}

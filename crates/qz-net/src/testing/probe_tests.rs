use std::sync::Arc;
use std::time::Duration;

use qz_engine::verify::{ProbeTransport, ResolveOutcome};

use super::fakes::{FakeConnector, FakeResolver};
use super::pki::TestPki;
use super::server::{FakeServer, Reply, Seen, response};
use super::{SYSTEM_DNS, TEST_PRODUCT, agent, alive_tasks, eventually};
use crate::HttpProbeTransport;
use crate::limits::{MAX_PROBE_BODY, Timeouts};

const HOST: &str = "trace.example.com";
const ADDR: &str = "203.0.113.10";

struct Rig {
    transport: HttpProbeTransport,
    resolver: Arc<FakeResolver>,
    connector: Arc<FakeConnector>,
    server: FakeServer,
}

fn rig(responder: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Rig {
    let pki = TestPki::new(&[HOST, ADDR]);
    let server = FakeServer::tls(pki.server_config(), responder);
    rig_with(server, &pki)
}

fn rig_with(server: FakeServer, client_pki: &TestPki) -> Rig {
    let resolver = Arc::new(FakeResolver::new().with(HOST, &[ADDR]));
    let connector = Arc::new(FakeConnector::new().route(ADDR, server.port));
    let transport = HttpProbeTransport::from_parts(
        Arc::clone(&resolver) as _,
        Arc::clone(&connector) as _,
        client_pki.client(),
        agent(),
    );
    Rig {
        transport,
        resolver,
        connector,
        server,
    }
}

fn text(body: &str) -> Reply {
    response("200 OK", &[("Content-Type", "text/plain")], body.as_bytes())
}

fn short(t: HttpProbeTransport) -> HttpProbeTransport {
    t.with_timeouts(Timeouts {
        connect: Duration::from_millis(400),
        first_byte: Duration::from_millis(400),
        total: Duration::from_millis(800),
    })
}

#[tokio::test]
async fn gets_text_with_neutral_headers() {
    let r = rig(|_| text("fl=1\nip=203.0.113.10\n"));
    let body = r
        .transport
        .get("https://trace.example.com/cdn-cgi/trace", None)
        .await
        .unwrap();
    assert_eq!(body, "fl=1\nip=203.0.113.10\n");
    let seen = r.server.seen();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    assert_eq!(s.request_line(), "GET /cdn-cgi/trace HTTP/1.1");
    assert_eq!(s.header("host").as_deref(), Some(HOST));
    assert_eq!(s.header("user-agent").as_deref(), Some(TEST_PRODUCT));
    assert_eq!(s.header("accept-encoding").as_deref(), Some("identity"));
    assert_eq!(s.header("connection").as_deref(), Some("close"));
    assert_eq!(s.header("cookie"), None);
    assert_eq!(s.header("authorization"), None);
    assert_eq!(s.header("proxy-authorization"), None);
    assert_eq!(r.resolver.lookup_count(), 1);
    assert_eq!(
        r.connector.attempts(),
        vec!["203.0.113.10:443".parse().unwrap()]
    );
}

#[tokio::test]
async fn ip_literal_is_verified_against_the_certificate_ip() {
    let r = rig(|_| text("ip=203.0.113.10\n"));
    let body = r
        .transport
        .get("https://203.0.113.10/cdn-cgi/trace", None)
        .await
        .unwrap();
    assert!(body.contains("203.0.113.10"));
    assert_eq!(r.resolver.lookup_count(), 0);
}

#[tokio::test]
async fn every_request_opens_its_own_connection() {
    let r = rig(|_| text("ok"));
    for _ in 0..3 {
        r.transport
            .get("https://trace.example.com/", None)
            .await
            .unwrap();
    }
    assert_eq!(r.server.accepted(), 3);
}

#[tokio::test]
async fn content_type_only_matters_when_asked_for() {
    let r = rig(|seen| {
        let line = seen.request_line();
        let ct = if line.contains("/dns-upper") {
            Some("Application/DNS-JSON; charset=UTF-8")
        } else if line.contains("/dns-query") {
            Some("application/dns-json")
        } else if line.contains("/charset") {
            Some("text/plain; charset=utf-8")
        } else if line.contains("/json-charset") {
            Some("Application/JSON ; charset=utf-8")
        } else if line.contains("/json") {
            Some("application/json")
        } else if line.contains("/problem") {
            Some("application/problem+json")
        } else if line.contains("/octet") {
            Some("application/octet-stream")
        } else {
            None
        };
        match ct {
            Some(ct) => response("200 OK", &[("Content-Type", ct)], b"ip=203.0.113.10"),
            None => response("200 OK", &[], b"ip=203.0.113.10"),
        }
    });
    let t = &r.transport;
    // Without `accept`, any content type, or none, is fine.
    for path in ["/none", "/charset", "/json", "/octet"] {
        let body = t
            .get(&format!("https://trace.example.com{path}"), None)
            .await
            .unwrap();
        assert_eq!(body, "ip=203.0.113.10", "{path}");
    }
    // With `accept`, only the media type is compared, ignoring parameters and case; a DNS-over-HTTPS JSON
    // answer may also come as plain JSON.
    for path in ["/dns-query", "/dns-upper", "/json", "/json-charset"] {
        t.get(
            &format!("https://trace.example.com{path}?name=a&type=A"),
            Some("application/dns-json"),
        )
        .await
        .unwrap();
    }
    t.get(
        "https://trace.example.com/dns-query",
        Some("APPLICATION/dns-json; q=1"),
    )
    .await
    .unwrap();
    for path in ["/none", "/charset", "/octet", "/problem"] {
        let err = t
            .get(
                &format!("https://trace.example.com{path}"),
                Some("application/dns-json"),
            )
            .await
            .unwrap_err();
        assert!(err.0.contains("类型"), "{path}: {err}");
    }
    assert_eq!(
        r.server.seen()[6].header("accept").as_deref(),
        Some("application/dns-json")
    );
}

#[tokio::test]
async fn redirects_and_errors_are_failures() {
    let r = rig(|seen| {
        if seen.request_line().contains("/moved") {
            response(
                "302 Found",
                &[("Location", "https://trace.example.com/elsewhere")],
                b"",
            )
        } else {
            response(
                "503 Service Unavailable",
                &[("Content-Type", "text/plain")],
                b"x",
            )
        }
    });
    let err = r
        .transport
        .get("https://trace.example.com/moved", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("跳转"), "{err}");
    let err = r
        .transport
        .get("https://trace.example.com/x", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("503"), "{err}");
    assert_eq!(r.server.accepted(), 2, "the redirect was not followed");
}

#[tokio::test]
async fn large_bodies_are_cut_at_the_limit() {
    let r = rig(|_| text(&"a".repeat(1024 * 1024)));
    let body = r
        .transport
        .get("https://trace.example.com/", None)
        .await
        .unwrap();
    assert_eq!(body.len(), MAX_PROBE_BODY);
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn chunked_bodies_are_reassembled() {
    let r = rig(|_| {
        Reply::Raw(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nip=20\r\n9\r\n3.0.113.1\r\n1\r\n0\r\n0\r\n\r\n"
                .to_vec(),
        )
    });
    let body = r
        .transport
        .get("https://trace.example.com/", None)
        .await
        .unwrap();
    assert_eq!(body, "ip=203.0.113.10");
}

#[tokio::test]
async fn malformed_and_reset_responses_fail() {
    let r = rig(|seen| {
        if seen.request_line().contains("/reset") {
            Reply::Reset
        } else if seen.request_line().contains("/chunks") {
            Reply::Raw(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
                    .to_vec(),
            )
        } else {
            Reply::Raw(b"HTTP/1.1 abc\r\n\r\n".to_vec())
        }
    });
    let err = r
        .transport
        .get("https://trace.example.com/bad", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("格式"), "{err}");
    let err = r
        .transport
        .get("https://trace.example.com/chunks", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("格式") || err.0.contains("中断"), "{err}");
    let err = r
        .transport
        .get("https://trace.example.com/reset", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("中断"), "{err}");
}

#[tokio::test]
async fn slow_drip_hits_the_total_limit() {
    let r = rig(|_| Reply::Drip {
        head: b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n"
            .to_vec(),
        every: Duration::from_millis(50),
        count: 1000,
    });
    let t = short(r.transport);
    let started = std::time::Instant::now();
    let err = t.get("https://trace.example.com/", None).await.unwrap_err();
    assert!(err.0.contains("超时"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn silent_server_hits_the_first_byte_limit() {
    let r = rig(|_| Reply::Stall);
    let t = r.transport.with_timeouts(Timeouts {
        connect: Duration::from_millis(500),
        first_byte: Duration::from_millis(300),
        total: Duration::from_secs(5),
    });
    let err = t.get("https://trace.example.com/", None).await.unwrap_err();
    assert!(err.0.contains("没有响应"), "{err}");
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn tls_that_never_starts_hits_the_connect_limit() {
    // A plain server that reads the ClientHello and never answers it.
    let pki = TestPki::new(&[HOST]);
    let server = FakeServer::plain(|_| Reply::Stall);
    let r = rig_with(server, &pki);
    let err = short(r.transport)
        .get("https://trace.example.com/", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("连接超时"), "{err}");
    assert!(eventually(Duration::from_secs(5), || r.server.active() == 0).await);
}

#[tokio::test]
async fn untrusted_certificate_is_refused() {
    let server_pki = TestPki::new(&[HOST]);
    let server = FakeServer::tls(server_pki.server_config(), |_| text("ip=203.0.113.10"));
    let other_ca = TestPki::new(&[HOST]);
    let r = rig_with(server, &other_ca);
    let err = r
        .transport
        .get("https://trace.example.com/", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("证书"), "{err}");
    assert!(r.server.seen().is_empty());
}

#[tokio::test]
async fn certificate_for_another_name_is_refused() {
    let pki = TestPki::new(&["other.example.com"]);
    let server = FakeServer::tls(pki.server_config(), |_| text("x"));
    let r = rig_with(server, &pki);
    let err = r
        .transport
        .get("https://trace.example.com/", None)
        .await
        .unwrap_err();
    assert!(err.0.contains("证书"), "{err}");
}

#[tokio::test]
async fn local_destinations_are_refused_before_connecting() {
    let pki = TestPki::new(&[HOST]);
    let server = FakeServer::tls(pki.server_config(), |_| text("x"));
    let resolver = Arc::new(
        FakeResolver::new()
            .with("lan.example.com", &["192.168.1.10"])
            .with("loop.example.com", &["127.0.0.1"]),
    );
    let connector = Arc::new(
        FakeConnector::new()
            .route("192.168.1.10", server.port)
            .route("127.0.0.1", server.port),
    );
    let t = HttpProbeTransport::from_parts(
        resolver as _,
        Arc::clone(&connector) as _,
        pki.client(),
        agent(),
    );
    for url in [
        "https://lan.example.com/",
        "https://loop.example.com/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://169.254.1.1/",
    ] {
        let err = t.get(url, None).await.unwrap_err();
        assert!(err.0.contains("拒绝"), "{url}: {err}");
    }
    let err = t.get("http://trace.example.com/", None).await.unwrap_err();
    assert!(err.0.contains("https"), "{err}");
    assert!(connector.attempts().is_empty());
    assert_eq!(server.accepted(), 0);
}

#[tokio::test]
async fn production_transport_refuses_loopback() {
    let _guard = SYSTEM_DNS.lock().await;
    let pki = TestPki::new(&["localhost", "127.0.0.1"]);
    let server = FakeServer::tls(pki.server_config(), |_| text("x"));
    let t = HttpProbeTransport::new(TEST_PRODUCT).unwrap();
    for url in [
        // IP literals only: the production path is not asked to resolve any name.
        format!("https://127.0.0.1:{}/", server.port),
        format!("https://127.1.2.3:{}/", server.port),
        format!("https://[::ffff:127.0.0.1]:{}/", server.port),
        format!("https://[::1]:{}/", server.port),
    ] {
        let err = t.get(&url, None).await.unwrap_err();
        assert!(err.0.contains("拒绝"), "{url}: {err}");
    }
    assert_eq!(server.accepted(), 0);
}

#[tokio::test]
async fn dropping_a_request_leaves_nothing_behind() {
    let r = rig(|_| Reply::Stall);
    let before = alive_tasks();
    let get = r.transport.get("https://trace.example.com/", None);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), get)
            .await
            .is_err()
    );
    assert_eq!(r.server.accepted(), 1);
    assert!(
        eventually(Duration::from_secs(5), || r.server.active() == 0).await,
        "the server still sees the connection"
    );
    assert_eq!(alive_tasks(), before);
    assert_eq!(before, 0);
}

#[tokio::test]
async fn resolve_maps_outcomes() {
    let resolver = Arc::new(
        FakeResolver::new()
            .with("probe.qingzhou.internal", &["192.0.2.53", "2001:db8::53"])
            .with("v6only.example.com", &["2001:db8::1"])
            .failing("gone.example.com", "HostNotFound")
            .failing("nodata.example.com", "NoData")
            .failing("flaky.example.com", "TryAgain")
            .failing("late.example.com", "TimedOut"),
    );
    let pki = TestPki::new(&[HOST]);
    let t = HttpProbeTransport::from_parts(
        Arc::clone(&resolver) as _,
        Arc::new(FakeConnector::new()),
        pki.client(),
        agent(),
    );
    let r = t.resolve("probe.qingzhou.internal").await;
    assert_eq!(r.outcome, ResolveOutcome::Answered);
    assert_eq!(r.addresses, vec!["192.0.2.53".to_owned()]);
    assert_eq!(r.error, None);

    let r = t.resolve("v6only.example.com").await;
    assert_eq!(
        (r.outcome, r.error.as_deref()),
        (ResolveOutcome::NotFound, Some("NoData"))
    );
    for (host, outcome, name) in [
        ("gone.example.com", ResolveOutcome::NotFound, "HostNotFound"),
        ("nodata.example.com", ResolveOutcome::NotFound, "NoData"),
        ("flaky.example.com", ResolveOutcome::Failed, "TryAgain"),
        ("late.example.com", ResolveOutcome::TimedOut, "TimedOut"),
    ] {
        let r = t.resolve(host).await;
        assert_eq!(
            (r.outcome, r.error.as_deref()),
            (outcome, Some(name)),
            "{host}"
        );
        assert!(r.addresses.is_empty());
    }

    let slow = HttpProbeTransport::from_parts(
        Arc::new(
            FakeResolver::new()
                .with(HOST, &[ADDR])
                .slow(Duration::from_secs(30)),
        ),
        Arc::new(FakeConnector::new()),
        pki.client(),
        agent(),
    )
    .with_timeouts(Timeouts {
        connect: Duration::from_millis(200),
        first_byte: Duration::from_millis(200),
        total: Duration::from_millis(200),
    });
    let r = slow.resolve(HOST).await;
    assert_eq!(
        (r.outcome, r.error.as_deref()),
        (ResolveOutcome::TimedOut, Some("Timeout"))
    );
    assert!(r.elapsed >= Duration::from_millis(200));
}

#[tokio::test]
async fn resolve_uses_the_system_resolver() {
    let _guard = SYSTEM_DNS.lock().await;
    let t = HttpProbeTransport::new(TEST_PRODUCT).unwrap();
    // An IP literal goes through the system resolver path without any name resolution.
    let r = t.resolve("127.0.0.1").await;
    assert_eq!(r.outcome, ResolveOutcome::Answered, "{r:?}");
    assert_eq!(r.addresses, vec!["127.0.0.1".to_owned()]);
    assert!(
        eventually(Duration::from_secs(5), || crate::os_lookups_in_flight()
            == 0)
        .await
    );
}

#[test]
fn product_id_is_required_and_checked() {
    use crate::{SetupError, SubscriptionFetcher};
    for bad in ["", "Qingzhou 2.0", "Qingzhou/2.0\r\nX: y", &"q".repeat(65)] {
        assert_eq!(
            HttpProbeTransport::new(bad).unwrap_err(),
            SetupError::InvalidProductId,
            "{bad:?}"
        );
        assert_eq!(
            SubscriptionFetcher::new(bad).unwrap_err(),
            SetupError::InvalidProductId,
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn plain_json_is_only_accepted_in_place_of_dns_json() {
    let r = rig(|_| {
        response(
            "200 OK",
            &[("Content-Type", "application/json")],
            b"ip=203.0.113.10",
        )
    });
    let err = r
        .transport
        .get("https://trace.example.com/x", Some("text/plain"))
        .await
        .unwrap_err();
    assert!(err.0.contains("类型"), "{err}");
}

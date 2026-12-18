use std::time::Duration;

use qz_engine::LineId;
use qz_engine::session::{ControllerReply, ControllerRequest};

use super::server::{FakeServer, Reply, Seen, response};
use super::{alive_tasks, eventually};
use crate::limits::Timeouts;
use crate::{ControllerClient, ControllerError, ControllerSecret};

const SECRET: &str = "s3cr3t-0123456789abcdef0123456789abcdef";
const CONN_A: &str = "6f1c2a4e-1b7d-4c55-9a3e-2b8f0d7c9e11";
const CONN_B: &str = "0b9d8e7f-6a5b-4c3d-8e1f-0a1b2c3d4e5f";
const CONN_C: &str = "11111111-2222-4333-8444-555555555555";
const CONN_D: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

/// `GET /proxies/exit` as sing-box 1.14 renders a selector (`proxyInfo`).
const SELECTOR: &str = r#"{"type":"Selector","name":"exit","udp":true,"history":[],"now":"exit-a","all":["exit-a","exit-b"]}"#;

/// `GET /connections` as sing-box 1.14 renders it (`connectionsSnapshot` / `connectionObject`).
fn connections_json() -> String {
    format!(
        r#"{{"downloadTotal":123456,"uploadTotal":7890,"connections":[{{"id":"{CONN_A}","metadata":{{"network":"tcp","type":"tun/tun-in","sourceIP":"172.30.0.1","destinationIP":"203.0.113.5","sourcePort":"50123","destinationPort":"443","host":"www.example.com","dnsMode":"normal","processPath":""}},"upload":512,"download":2048,"start":"2026-12-16T08:00:00.123456789+08:00","chains":["exit-a","exit"],"rule":"final","rulePayload":""}},{{"id":"{CONN_B}","metadata":{{"network":"udp","type":"tun/tun-in","sourceIP":"172.30.0.1","destinationIP":"198.51.100.9","sourcePort":"50124","destinationPort":"53","host":"","dnsMode":"normal","processPath":""}},"upload":0,"download":0,"start":"2026-12-16T08:00:01Z","chains":["direct"],"rule":"ip_is_private => route(direct)","rulePayload":""}}],"memory":31457280}}"#
    )
}

fn json(body: &str) -> Reply {
    response(
        "200 OK",
        &[("Content-Type", "application/json; charset=utf-8")],
        body.as_bytes(),
    )
}

fn no_content() -> Reply {
    Reply::Raw(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec())
}

fn unauthorized() -> Reply {
    response(
        "401 Unauthorized",
        &[("Content-Type", "application/json")],
        br#"{"message":"Unauthorized"}"#,
    )
}

/// A fake controller that checks the secret like sing-box does and answers from `route`.
fn controller(route: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> FakeServer {
    FakeServer::plain(move |seen| {
        if seen.header("authorization").as_deref() != Some(&format!("Bearer {SECRET}")) {
            return unauthorized();
        }
        route(seen)
    })
}

fn client(server: &FakeServer, secret: &str) -> ControllerClient {
    ControllerClient::new(
        server.port,
        ControllerSecret::new(secret.to_owned()).unwrap(),
    )
    .unwrap()
    .with_timeouts(Timeouts {
        connect: Duration::from_millis(500),
        first_byte: Duration::from_millis(400),
        total: Duration::from_millis(800),
    })
}

#[tokio::test]
async fn select_puts_the_member_name() {
    let server = controller(|seen| {
        if seen.request_line() == "PUT /proxies/exit HTTP/1.1"
            && seen.body == br#"{"name":"exit-b"}"#
            && seen.header("content-type").as_deref() == Some("application/json")
        {
            no_content()
        } else {
            response(
                "400 Bad Request",
                &[("Content-Type", "application/json")],
                br#"{"message":"Body invalid"}"#,
            )
        }
    });
    let c = client(&server, SECRET);
    c.select("exit", "exit-b").await.unwrap();
    assert_eq!(
        c.select("exit", "exit-z").await.unwrap_err(),
        ControllerError::Rejected
    );
    let seen = server.seen();
    assert_eq!(
        seen[0].header("host"),
        Some(format!("127.0.0.1:{}", server.port))
    );
    assert_eq!(
        c.select("exit", "../configs").await.unwrap_err(),
        ControllerError::InvalidArgument
    );
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn reads_the_selected_member() {
    let server = controller(|seen| match seen.request_line() {
        "GET /proxies/exit HTTP/1.1" => json(SELECTOR),
        "GET /proxies/none HTTP/1.1" => json(
            r#"{"type":"Selector","name":"none","udp":false,"history":[{"time":"2026-12-16T08:00:00Z","delay":120}],"now":"","all":[]}"#,
        ),
        // Fields this client does not use may be added, missing or of another type.
        "GET /proxies/extra HTTP/1.1" => json(
            r#"{"type":"Selector","name":"extra","now":"a","all":["a"],"hidden":false,"udp":"yes","history":{"x":1}}"#,
        ),
        "GET /proxies/missing HTTP/1.1" => {
            json(r#"{"type":"Selector","name":"missing","udp":true,"history":[],"all":["a"]}"#)
        }
        "GET /proxies/numeric HTTP/1.1" => {
            json(r#"{"type":"Selector","name":"numeric","now":7,"all":["a"]}"#)
        }
        "GET /proxies/urltest HTTP/1.1" => json(
            r#"{"type":"URLTest","name":"urltest","udp":true,"history":[],"now":"a","all":["a"]}"#,
        ),
        "GET /proxies/stranger HTTP/1.1" => json(
            r#"{"type":"Selector","name":"stranger","udp":true,"history":[],"now":"zz","all":["a"]}"#,
        ),
        "GET /proxies/text HTTP/1.1" => response(
            "200 OK",
            &[("Content-Type", "text/plain")],
            SELECTOR.as_bytes(),
        ),
        "GET /proxies/broken HTTP/1.1" => json(r#"{"type":"Selector","#),
        "GET /proxies/big HTTP/1.1" => json(&format!(r#"{{"pad":"{}"}}"#, "a".repeat(100 * 1024))),
        _ => response(
            "404 Not Found",
            &[("Content-Type", "application/json")],
            br#"{"message":"Resource not found"}"#,
        ),
    });
    let c = client(&server, SECRET);
    assert_eq!(c.selected("exit").await.unwrap().as_deref(), Some("exit-a"));
    assert_eq!(c.selected("none").await.unwrap(), None);
    assert_eq!(c.selected("extra").await.unwrap().as_deref(), Some("a"));
    for (name, error) in [
        ("missing", ControllerError::Malformed),
        ("numeric", ControllerError::Malformed),
        ("urltest", ControllerError::Malformed),
        ("stranger", ControllerError::Malformed),
        ("text", ControllerError::Malformed),
        ("broken", ControllerError::Malformed),
        ("big", ControllerError::TooLarge),
        ("nothing", ControllerError::NotFound),
    ] {
        assert_eq!(c.selected(name).await.unwrap_err(), error, "{name}");
    }
}

#[tokio::test]
async fn lists_connections() {
    let server = controller(|seen| {
        if seen.request_line() == "GET /connections HTTP/1.1" {
            json(&connections_json())
        } else {
            Reply::Reset
        }
    });
    let c = client(&server, SECRET);
    let list = c.connections().await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].id, CONN_A);
    assert_eq!(list[0].chains, vec!["exit-a".to_owned(), "exit".to_owned()]);
    assert!(list[1].is_direct());

    // Fields not used (totals, memory, metadata, counters, times, rules) do not matter.
    for body in [
        r#"{"downloadTotal":0,"uploadTotal":0,"connections":null,"memory":0}"#.to_owned(),
        r#"{"connections":[]}"#.to_owned(),
        r#"{"downloadTotal":"lots","uploadTotal":null,"connections":[],"memory":-1,"extra":1}"#
            .to_owned(),
    ] {
        let server = controller(move |_| json(&body));
        assert!(
            client(&server, SECRET)
                .connections()
                .await
                .unwrap()
                .is_empty()
        );
    }
    let loose = connections_json()
        .replace(r#""memory":31457280"#, r#""memory":"30 MiB""#)
        .replace(r#""upload":512"#, r#""upload":"512""#)
        .replace(r#""rulePayload":"""#, r#""rulePayload":"","fresh":true"#)
        .replace(r#""metadata":{"#, r#""metadata":null,"old":{"#);
    let server = controller(move |_| json(&loose));
    let list = client(&server, SECRET).connections().await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].chains, vec!["exit-a".to_owned(), "exit".to_owned()]);

    // The fields that are used stay strict.
    for body in [
        r#"{"downloadTotal":0,"uploadTotal":0,"memory":0}"#.to_owned(),
        connections_json().replace(CONN_A, "not-a-uuid"),
        connections_json().replace(r#""chains":["direct"]"#, r#""chains":"direct""#),
        connections_json().replace(r#""chains":["direct"],"#, ""),
        connections_json().replace(&format!(r#""id":"{CONN_B}","#), ""),
        r#"{"connections":{}}"#.to_owned(),
        "[]".to_owned(),
    ] {
        let server = controller(move |_| json(&body));
        assert_eq!(
            client(&server, SECRET).connections().await.unwrap_err(),
            ControllerError::Malformed
        );
    }
}

#[tokio::test]
async fn closes_by_uuid_only() {
    let server = controller(|seen| {
        if seen.request_line() == format!("DELETE /connections/{CONN_A} HTTP/1.1") {
            no_content()
        } else {
            Reply::Reset
        }
    });
    let c = client(&server, SECRET);
    c.close_connection(CONN_A).await.unwrap();
    for bad in [
        "",
        "1",
        "../proxies/exit",
        "6f1c2a4e-1b7d-4c55-9a3e-2b8f0d7c9e1g",
    ] {
        assert_eq!(
            c.close_connection(bad).await.unwrap_err(),
            ControllerError::InvalidArgument
        );
    }
    assert_eq!(server.accepted(), 1);
}

#[tokio::test]
async fn perform_maps_line_ids_and_tags() {
    let prefix = qz_config::constants::LINE_TAG_PREFIX;
    let selector = qz_config::constants::SELECTOR_TAG;
    // Line "a" (tag exit-a) is selected; the connection list has a connection through line "a", one through a line
    // whose id itself starts with the prefix, one direct, and one through a non-line outbound.
    let tricky_tag = qz_config::line_tag(&format!("{prefix}b")).unwrap();
    let listing = connections_json()
        .replace(
            r#""rule":"final","rulePayload":""}"#,
            &format!(
                r#""rule":"final","rulePayload":""}},{{"id":"{CONN_C}","metadata":{{}},"upload":0,"download":0,"start":"2026-12-16T08:00:02Z","chains":["{tricky_tag}","{selector}"],"rule":"final","rulePayload":""}},{{"id":"{CONN_D}","metadata":{{}},"upload":0,"download":0,"start":"2026-12-16T08:00:03Z","chains":["block"],"rule":"final","rulePayload":""}}"#
            ),
        );
    let server = controller(move |seen| match seen.request_line() {
        "PUT /proxies/exit HTTP/1.1" => no_content(),
        "GET /proxies/exit HTTP/1.1" => json(SELECTOR),
        "GET /connections HTTP/1.1" => json(&listing),
        _ => no_content(),
    });
    let c = client(&server, SECRET);
    assert_eq!(
        c.perform(&ControllerRequest::Select {
            line: LineId::new("a")
        })
        .await,
        Ok(ControllerReply::Done)
    );
    assert_eq!(server.seen()[0].body, br#"{"name":"exit-a"}"#);
    assert_eq!(
        c.perform(&ControllerRequest::Select {
            line: LineId::new("Not A Line")
        })
        .await,
        Err(ControllerError::InvalidArgument.to_string())
    );
    assert_eq!(server.accepted(), 1);

    // Read back: the tag becomes the line id again.
    assert_eq!(
        c.perform(&ControllerRequest::ReadSelected).await,
        Ok(ControllerReply::Selected(Some("a".into())))
    );

    let Ok(ControllerReply::Connections(list)) =
        c.perform(&ControllerRequest::ListConnections).await
    else {
        panic!("connections expected");
    };
    assert_eq!(list.len(), 4);
    let core_selector = format!("core:{selector}");
    assert_eq!(list[0].chains, vec!["a".to_owned(), core_selector.clone()]);
    assert_eq!(list[3].chains, vec!["direct".to_owned()]);
    assert_eq!(list[1].chains, vec![format!("{prefix}b"), core_selector]);
    assert_eq!(list[2].chains, vec!["core:block".to_owned()]);
    assert!(list[0].uses("a") && !list[0].is_direct());
    assert!(list[3].is_direct());
    assert!(list[1].uses(&format!("{prefix}b")) && !list[1].uses("b"));
    // A line whose id equals the selector's tag is not mistaken for the selector hop.
    assert!(!list[1].uses(selector));
    // Switching to line "a" closes everything not direct and not through "a".
    let close = qz_engine::session::connections_to_close(&list, &LineId::new("a"));
    assert_eq!(close, vec![CONN_C.to_owned(), CONN_D.to_owned()]);
    let close = qz_engine::session::connections_to_close(&list, &LineId::new(selector));
    assert_eq!(close.len(), 3, "line {selector:?} owns no connection here");

    assert_eq!(
        c.perform(&ControllerRequest::Close { id: CONN_B.into() })
            .await,
        Ok(ControllerReply::Closed(true))
    );
    assert_eq!(
        c.perform(&ControllerRequest::Close { id: "x".into() })
            .await,
        Err(ControllerError::InvalidArgument.to_string())
    );
}

#[tokio::test]
async fn perform_reports_a_non_line_member_as_such() {
    let selector = qz_config::constants::SELECTOR_TAG;
    let server = controller(|_| {
        json(r#"{"type":"Selector","name":"exit","now":"direct","all":["direct","exit-a"]}"#)
    });
    let c = client(&server, SECRET);
    assert_eq!(
        c.perform(&ControllerRequest::ReadSelected).await,
        Ok(ControllerReply::Selected(Some("core:direct".into())))
    );
    let server = controller(move |_| {
        json(&format!(
            r#"{{"type":"Selector","name":"exit","now":"{selector}-x-","all":["{selector}-x-"]}}"#
        ))
    });
    let c = client(&server, SECRET);
    assert_eq!(
        c.perform(&ControllerRequest::ReadSelected).await,
        Ok(ControllerReply::Selected(Some(format!(
            "core:{selector}-x-"
        ))))
    );
}

#[tokio::test]
async fn wrong_secret_is_reported_without_revealing_it() {
    let server = controller(|_| json(SELECTOR));
    let wrong = "wrong-secret-0123456789abcdef0123456789";
    let c = client(&server, wrong);
    let err = c.selected("exit").await.unwrap_err();
    assert_eq!(err, ControllerError::Unauthorized);
    let shown = format!("{err} {err:?} {c:?}");
    assert!(!shown.contains(wrong), "{shown}");
    let reply = c
        .perform(&ControllerRequest::ReadSelected)
        .await
        .unwrap_err();
    assert!(!reply.contains(wrong));
    assert_eq!(
        server.seen()[0].header("authorization"),
        Some(format!("Bearer {wrong}"))
    );
}

#[tokio::test]
async fn timeouts_resets_and_refusals() {
    let server = controller(|seen| match seen.request_line() {
        "GET /proxies/exit HTTP/1.1" => Reply::Stall,
        "GET /proxies/drip HTTP/1.1" => Reply::Drip {
            head:
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n"
                    .to_vec(),
            every: Duration::from_millis(20),
            count: 500,
        },
        "GET /proxies/teapot HTTP/1.1" => response("418 I'm a teapot", &[], b""),
        _ => Reply::Reset,
    });
    let c = client(&server, SECRET);
    assert_eq!(
        c.selected("exit").await.unwrap_err(),
        ControllerError::TimedOut
    );
    assert_eq!(
        c.selected("drip").await.unwrap_err(),
        ControllerError::TimedOut
    );
    assert_eq!(
        c.selected("teapot").await.unwrap_err(),
        ControllerError::Status(418)
    );
    assert_eq!(
        c.selected("reset").await.unwrap_err(),
        ControllerError::Interrupted
    );
    assert!(eventually(Duration::from_secs(5), || server.active() == 0).await);

    let port = server.port;
    drop(server);
    // Windows retries a refused SYN for about two seconds before reporting it.
    let gone = ControllerClient::new(port, ControllerSecret::new(SECRET.to_owned()).unwrap())
        .unwrap()
        .with_timeouts(Timeouts {
            connect: Duration::from_secs(5),
            first_byte: Duration::from_secs(1),
            total: Duration::from_secs(6),
        });
    assert_eq!(
        gone.selected("exit").await.unwrap_err(),
        ControllerError::ConnectFailed
    );
    assert_eq!(
        ControllerClient::new(0, ControllerSecret::new(SECRET.to_owned()).unwrap()).unwrap_err(),
        ControllerError::InvalidPort
    );
}

#[tokio::test]
async fn dropping_a_request_leaves_nothing_behind() {
    let server = controller(|_| Reply::Stall);
    let c = client(&server, SECRET);
    let before = alive_tasks();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), c.selected("exit"))
            .await
            .is_err()
    );
    assert!(eventually(Duration::from_secs(5), || server.active() == 0).await);
    assert_eq!(alive_tasks(), before);
    assert_eq!(before, 0);
}

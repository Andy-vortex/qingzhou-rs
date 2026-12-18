use std::sync::Arc;
use std::time::Duration;

use qz_node::{AddressClass, AddressPolicy, ForbiddenAddress, PrivateAddress, PrivateServers};

use super::SYSTEM_DNS;
use super::fakes::FakeResolver;
use crate::{AcceptedAddress, ServerResolveError, ServerResolver};

fn strict() -> AddressPolicy {
    AddressPolicy {
        private_servers: PrivateServers::Reject,
    }
}

#[tokio::test]
async fn judges_every_ipv4_answer() {
    let resolver = Arc::new(FakeResolver::new().with(
        "line.example.com",
        &[
            "203.0.113.5",
            "127.0.0.1",
            "192.168.1.2",
            "2001:db8::1",
            "203.0.113.5",
            "1.1.1.1",
        ],
    ));
    let r = ServerResolver::from_resolver(Arc::clone(&resolver) as _);
    let lax = r
        .resolve_ipv4("line.example.com", &AddressPolicy::default())
        .await
        .unwrap();
    assert_eq!(
        lax.accepted,
        vec![
            AcceptedAddress {
                ip: "203.0.113.5".parse().unwrap(),
                warning: None
            },
            AcceptedAddress {
                ip: "192.168.1.2".parse().unwrap(),
                warning: Some(AddressClass::Private(PrivateAddress::Private))
            },
        ]
    );
    assert_eq!(lax.rejected.len(), 2);
    assert_eq!(
        lax.rejected[0],
        (
            "127.0.0.1".parse().unwrap(),
            AddressClass::Forbidden(ForbiddenAddress::Loopback)
        )
    );
    let tight = r.resolve_ipv4("line.example.com", &strict()).await.unwrap();
    assert_eq!(tight.accepted.len(), 1);
    assert_eq!(tight.rejected.len(), 3);
}

#[tokio::test]
async fn literals_and_names_judged_before_lookup() {
    let resolver = Arc::new(FakeResolver::new());
    let r = ServerResolver::from_resolver(Arc::clone(&resolver) as _);
    let lit = r
        .resolve_ipv4("198.51.100.4", &AddressPolicy::default())
        .await
        .unwrap();
    assert_eq!(lit.accepted[0].ip.to_string(), "198.51.100.4");
    assert!(matches!(
        r.resolve_ipv4("1.1.1.1", &AddressPolicy::default()).await,
        Err(ServerResolveError::Rejected(AddressClass::Forbidden(
            ForbiddenAddress::PublicDns(_)
        )))
    ));
    assert_eq!(
        r.resolve_ipv4("localhost", &AddressPolicy::default()).await,
        Err(ServerResolveError::Rejected(AddressClass::Forbidden(
            ForbiddenAddress::Loopback
        )))
    );
    assert_eq!(
        r.resolve_ipv4("nas.local", &strict()).await,
        Err(ServerResolveError::Rejected(AddressClass::Private(
            PrivateAddress::LocalName
        )))
    );
    assert_eq!(
        r.resolve_ipv4("2001:db8::1", &AddressPolicy::default())
            .await,
        Err(ServerResolveError::NotIpv4)
    );
    assert_eq!(
        r.resolve_ipv4("bad name", &AddressPolicy::default()).await,
        Err(ServerResolveError::InvalidHost)
    );
    assert_eq!(resolver.lookup_count(), 0);
}

#[tokio::test]
async fn failures() {
    let resolver = Arc::new(
        FakeResolver::new()
            .failing("gone.example.com", "HostNotFound")
            .failing("flaky.example.com", "TryAgain")
            .with("v6.example.com", &["2001:db8::2"]),
    );
    let r = ServerResolver::from_resolver(resolver as _);
    let p = AddressPolicy::default();
    assert_eq!(
        r.resolve_ipv4("gone.example.com", &p).await,
        Err(ServerResolveError::NotFound)
    );
    assert_eq!(
        r.resolve_ipv4("flaky.example.com", &p).await,
        Err(ServerResolveError::Failed { name: "TryAgain" })
    );
    assert_eq!(
        r.resolve_ipv4("v6.example.com", &p).await,
        Err(ServerResolveError::NotFound)
    );
    let slow = ServerResolver::from_resolver(Arc::new(
        FakeResolver::new()
            .with("slow.example.com", &["203.0.113.1"])
            .slow(Duration::from_secs(30)),
    ))
    .with_timeout(Duration::from_millis(100));
    assert_eq!(
        slow.resolve_ipv4("slow.example.com", &p).await,
        Err(ServerResolveError::TimedOut)
    );
}

#[tokio::test]
async fn caps_the_list() {
    let many: Vec<String> = (1..=40).map(|i| format!("203.0.113.{i}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let r =
        ServerResolver::from_resolver(Arc::new(FakeResolver::new().with("big.example.com", &refs)));
    let out = r
        .resolve_ipv4("big.example.com", &AddressPolicy::default())
        .await
        .unwrap();
    assert_eq!(out.accepted.len(), crate::MAX_SERVER_ADDRESSES);
}

#[tokio::test]
async fn production_resolver_refuses_localhost() {
    let _guard = SYSTEM_DNS.lock().await;
    let r = ServerResolver::new();
    assert!(matches!(
        r.resolve_ipv4("localhost", &AddressPolicy::default()).await,
        Err(ServerResolveError::Rejected(_))
    ));
    assert!(matches!(
        r.resolve_ipv4("127.0.0.1", &AddressPolicy::default()).await,
        Err(ServerResolveError::Rejected(_))
    ));
}

// ---- queued and batch lookups (paused clock: time only moves when every task waits)

mod batch {
    use std::sync::Arc;
    use std::time::Duration;

    use qz_engine::verify::{ProbeTransport, ResolveOutcome};
    use qz_node::AddressPolicy;
    use tokio::time::Instant;

    use super::super::agent;
    use super::super::fakes::{FakeConnector, FakeResolver};
    use super::super::pki::TestPki;
    use crate::dns::{LookupClass, Pools};
    use crate::{
        BACKGROUND_LOOKUP_SLOTS, HttpProbeTransport, ServerLookup, ServerResolveError,
        ServerResolver, SubscriptionErrorKind, SubscriptionFetcher,
    };

    fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("s{i}.example.com")).collect()
    }

    fn resolver_for(n: usize, each: Duration) -> Arc<FakeResolver> {
        let mut r = FakeResolver::new();
        for (i, name) in names(n).iter().enumerate() {
            r = r.with(name, &[&format!("203.0.113.{}", i + 1)]);
        }
        Arc::new(r.slow(each))
    }

    #[tokio::test(start_paused = true)]
    async fn more_names_than_slots_all_resolve_just_later() {
        let fake = resolver_for(20, Duration::from_secs(1));
        let pools = Pools::standalone();
        let r = ServerResolver::from_resolver(Arc::clone(&fake) as _).with_pools(pools.clone());
        let mut input = names(20);
        // Duplicates (case and spaces differ) are resolved once and reported once.
        input.push("S0.EXAMPLE.COM".to_owned());
        input.push(" s1.example.com ".to_owned());
        let start = Instant::now();
        let out = r
            .resolve_ipv4_batch(&input, &AddressPolicy::default(), Duration::from_secs(8))
            .await;
        assert_eq!(out.len(), 20);
        for (i, entry) in out.iter().enumerate() {
            assert_eq!(entry.host, format!("s{i}.example.com"));
            let ServerLookup::Resolved(addrs) = &entry.lookup else {
                panic!("{entry:?}");
            };
            assert_eq!(
                addrs.accepted[0].ip.to_string(),
                format!("203.0.113.{}", i + 1)
            );
        }
        assert_eq!(fake.lookup_count(), 20);
        assert_eq!(fake.most_running(), BACKGROUND_LOOKUP_SLOTS);
        // 20 names, 8 at a time, one second each.
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        assert_eq!(pools.in_use(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_reports_what_did_not_get_done() {
        let fake = resolver_for(30, Duration::from_secs(1));
        let pools = Pools::standalone();
        let r = ServerResolver::from_resolver(Arc::clone(&fake) as _).with_pools(pools.clone());
        let start = Instant::now();
        let out = r
            .resolve_ipv4_batch(
                names(30),
                &AddressPolicy::default(),
                Duration::from_millis(2500),
            )
            .await;
        assert_eq!(start.elapsed(), Duration::from_millis(2500));
        let count = |f: fn(&ServerLookup) -> bool| out.iter().filter(|e| f(&e.lookup)).count();
        assert_eq!(count(|l| matches!(l, ServerLookup::Resolved(_))), 16);
        assert_eq!(count(|l| matches!(l, ServerLookup::Unfinished)), 8);
        assert_eq!(count(|l| matches!(l, ServerLookup::NoSlot)), 6);
        assert!(out.iter().skip(16).all(|e| e.lookup.should_retry()));
        // In order: the first ones got slots first.
        assert!(matches!(out[15].lookup, ServerLookup::Resolved(_)));
        assert!(matches!(out[16].lookup, ServerLookup::Unfinished));
        assert!(matches!(out[29].lookup, ServerLookup::NoSlot));
        assert_eq!(fake.lookup_count(), 24);
        assert_eq!(pools.in_use(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn real_failures_are_not_retry_cases() {
        let fake = Arc::new(
            FakeResolver::new()
                .failing("gone.example.com", "HostNotFound")
                .failing("flaky.example.com", "TryAgain")
                .with("slow.example.com", &["203.0.113.9"])
                .slow(Duration::from_secs(9)),
        );
        let r = ServerResolver::from_resolver(Arc::clone(&fake) as _)
            .with_pools(Pools::standalone())
            .with_timeout(Duration::from_secs(5));
        let out = r
            .resolve_ipv4_batch(
                [
                    "gone.example.com",
                    "flaky.example.com",
                    "slow.example.com",
                    "localhost",
                    "bad name",
                    "198.51.100.7",
                ],
                &AddressPolicy::default(),
                Duration::from_secs(60),
            )
            .await;
        let lookups: Vec<&ServerLookup> = out.iter().map(|e| &e.lookup).collect();
        // The fake answers errors only after its delay, which is longer than the per-lookup limit.
        assert_eq!(
            lookups[0],
            &ServerLookup::Failed(ServerResolveError::TimedOut)
        );
        assert_eq!(
            lookups[2],
            &ServerLookup::Failed(ServerResolveError::TimedOut)
        );
        assert!(matches!(
            lookups[3],
            ServerLookup::Failed(ServerResolveError::Rejected(_))
        ));
        assert_eq!(
            lookups[4],
            &ServerLookup::Failed(ServerResolveError::InvalidHost)
        );
        assert!(matches!(lookups[5], ServerLookup::Resolved(_)));
        assert!(out.iter().all(|e| !e.lookup.should_retry()));

        let quick = ServerResolver::from_resolver(Arc::new(
            FakeResolver::new()
                .failing("gone.example.com", "HostNotFound")
                .failing("flaky.example.com", "TryAgain"),
        ));
        let out = quick
            .resolve_ipv4_batch(
                ["gone.example.com", "flaky.example.com"],
                &AddressPolicy::default(),
                Duration::from_secs(60),
            )
            .await;
        assert_eq!(
            out[0].lookup,
            ServerLookup::Failed(ServerResolveError::NotFound)
        );
        assert_eq!(
            out[1].lookup,
            ServerLookup::Failed(ServerResolveError::Failed { name: "TryAgain" })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn single_lookups_queue_too() {
        let pools = Pools::with_sizes(1, 1);
        let fake = resolver_for(2, Duration::from_secs(3));
        let r = ServerResolver::from_resolver(Arc::clone(&fake) as _).with_pools(pools.clone());
        let p = AddressPolicy::default();
        let (first, second, third) = tokio::join!(
            r.resolve_ipv4_queued("s0.example.com", &p, Duration::from_secs(60)),
            r.resolve_ipv4_queued("s1.example.com", &p, Duration::from_secs(60)),
            r.resolve_ipv4_queued("s0.example.com", &p, Duration::from_secs(1)),
        );
        assert!(matches!(first, ServerLookup::Resolved(_)));
        assert!(matches!(second, ServerLookup::Resolved(_)));
        assert_eq!(third, ServerLookup::NoSlot);
        // The older entry point folds "no slot in time" into a recognisable error.
        let _held = pools
            .acquire(
                LookupClass::Background,
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
        let busy = r
            .clone()
            .with_timeout(Duration::from_secs(1))
            .resolve_ipv4("s0.example.com", &p)
            .await;
        assert_eq!(busy, Err(ServerResolveError::Failed { name: "Busy" }));
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_batch_leaves_probe_lookups_alone() {
        let pools = Pools::standalone();
        let fake = resolver_for(40, Duration::from_secs(4));
        let servers =
            ServerResolver::from_resolver(Arc::clone(&fake) as _).with_pools(pools.clone());
        let probe_dns = Arc::new(
            FakeResolver::new()
                .with("probe.qingzhou.internal", &["192.0.2.53"])
                .with("sub.example.com", &["203.0.113.200"]),
        );
        let pki = TestPki::new(&["sub.example.com"]);
        let transport = HttpProbeTransport::from_parts(
            Arc::clone(&probe_dns) as _,
            Arc::new(FakeConnector::new()),
            pki.client(),
            agent(),
        )
        .with_pools(pools.clone());
        let subscriptions = SubscriptionFetcher::from_parts(
            Arc::clone(&probe_dns) as _,
            Arc::new(FakeConnector::new()),
            pki.client(),
            agent(),
        )
        .with_pools(pools.clone())
        .with_timeouts(crate::Timeouts {
            connect: Duration::from_secs(1),
            first_byte: Duration::from_secs(1),
            total: Duration::from_secs(30),
        });
        let policy = AddressPolicy::default();
        let batch = servers.resolve_ipv4_batch(names(40), &policy, Duration::from_secs(8));
        let others = async {
            tokio::task::yield_now().await;
            assert_eq!(fake.running(), BACKGROUND_LOOKUP_SLOTS);
            let start = Instant::now();
            let probes = tokio::join!(
                transport.resolve("probe.qingzhou.internal"),
                transport.resolve("probe.qingzhou.internal"),
                transport.resolve("probe.qingzhou.internal"),
            );
            assert_eq!(start.elapsed(), Duration::ZERO, "probes did not wait");
            for r in [probes.0, probes.1, probes.2] {
                assert_eq!(r.outcome, ResolveOutcome::Answered, "{r:?}");
            }
            // A subscription download competing for background slots waits in line and, when its own lookup
            // limit (the connect limit, 1 s) runs out, reports a timeout, not an unresolvable name.
            let err = subscriptions
                .fetch("https://sub.example.com/x")
                .await
                .unwrap_err();
            assert_eq!(err.kind, SubscriptionErrorKind::ResolveTimedOut);
        };
        let (out, ()) = tokio::join!(batch, others);
        assert_eq!(out.len(), 40);
        assert_eq!(pools.in_use(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_batches_do_not_leak_slots() {
        let pools = Pools::standalone();
        let fake = resolver_for(30, Duration::from_secs(2));
        let r = ServerResolver::from_resolver(Arc::clone(&fake) as _).with_pools(pools.clone());
        let policy = AddressPolicy::default();
        for round in 0..6 {
            let batch = r.resolve_ipv4_batch(names(30), &policy, Duration::from_secs(60));
            assert!(
                tokio::time::timeout(Duration::from_secs(3), batch)
                    .await
                    .is_err(),
                "round {round}"
            );
            assert_eq!(pools.in_use(), 0, "round {round}");
            assert_eq!(fake.running(), 0, "round {round}");
            assert_eq!(
                pools.available(LookupClass::Background),
                BACKGROUND_LOOKUP_SLOTS,
                "round {round}"
            );
        }
    }
}

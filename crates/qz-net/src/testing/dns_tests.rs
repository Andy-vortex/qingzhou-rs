//! Lookup slots. The queueing tests run on a paused clock (time only moves when every task waits), so they do not
//! depend on real timing. The system resolver is only asked for IP literals, which are answered without any name
//! resolution.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::fakes::FakeResolver;
use super::{SYSTEM_DNS, alive_tasks, eventually};
use crate::dns::{
    self, BACKGROUND_LOOKUP_SLOTS, LookupClass, PROBE_LOOKUP_SLOTS, Pools, Resolve, ResolveFailure,
    SystemResolver,
};
use crate::os_lookups_in_flight;

#[test]
fn pool_sizes() {
    assert_eq!(
        crate::MAX_OS_LOOKUPS,
        BACKGROUND_LOOKUP_SLOTS + PROBE_LOOKUP_SLOTS
    );
    let p = Pools::standalone();
    assert_eq!(
        p.available(LookupClass::Background),
        BACKGROUND_LOOKUP_SLOTS
    );
    assert_eq!(p.available(LookupClass::Probe), PROBE_LOOKUP_SLOTS);
}

#[tokio::test]
async fn system_lookup_holds_a_global_slot_until_done() {
    let _guard = SYSTEM_DNS.lock().await;
    let pools = Pools::global();
    let far = Instant::now() + Duration::from_secs(30);
    let addrs = dns::resolve(
        &SystemResolver,
        &pools,
        LookupClass::Background,
        "127.0.0.1",
        far,
    )
    .await
    .unwrap();
    assert_eq!(
        addrs,
        vec!["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    assert!(eventually(Duration::from_secs(5), || os_lookups_in_flight() == 0).await);
}

#[tokio::test]
async fn dropped_system_lookups_release_their_slots() {
    let _guard = SYSTEM_DNS.lock().await;
    let pools = Pools::global();
    for _ in 0..crate::MAX_OS_LOOKUPS * 2 {
        let slot = pools
            .acquire(
                LookupClass::Background,
                Instant::now() + Duration::from_secs(30),
            )
            .await
            .unwrap();
        // Polled once (the thread starts with the slot), then dropped.
        let _ =
            tokio::time::timeout(Duration::ZERO, SystemResolver.lookup("127.0.0.1", slot)).await;
    }
    assert!(
        eventually(Duration::from_secs(10), || os_lookups_in_flight() == 0).await,
        "slots still held: {}",
        os_lookups_in_flight()
    );
    assert_eq!(alive_tasks(), 0);
    assert_eq!(
        pools.available(LookupClass::Background),
        BACKGROUND_LOOKUP_SLOTS
    );
}

fn slow_resolver(names: usize, each: Duration) -> Arc<FakeResolver> {
    let mut r = FakeResolver::new();
    for i in 0..names {
        r = r.with(&format!("n{i}.example.com"), &["203.0.113.1"]);
    }
    Arc::new(r.slow(each))
}

#[tokio::test(start_paused = true)]
async fn a_full_pool_makes_lookups_wait_instead_of_failing() {
    let pools = Pools::with_sizes(2, 1);
    let resolver = slow_resolver(5, Duration::from_secs(1));
    let start = Instant::now();
    let deadline = start + Duration::from_secs(60);
    let lookups: Vec<dns::BoxFuture<'_, _>> = (0..5)
        .map(|i| -> dns::BoxFuture<'_, _> {
            let (r, p) = (Arc::clone(&resolver), pools.clone());
            Box::pin(async move {
                let host = format!("n{i}.example.com");
                dns::resolve(&*r, &p, LookupClass::Background, &host, deadline).await
            })
        })
        .collect();
    let results = dns::join_all(lookups).await;
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(resolver.most_running(), 2);
    // Three rounds of two (the last one alone) of one second each.
    assert_eq!(start.elapsed(), Duration::from_secs(3));
    assert_eq!(pools.in_use(), 0);
}

#[tokio::test(start_paused = true)]
async fn waiting_for_a_slot_is_reported_apart_from_lookup_failures() {
    let pools = Pools::with_sizes(1, 1);
    let resolver = Arc::new(
        FakeResolver::new()
            .with("busy.example.com", &["203.0.113.1"])
            .failing("gone.example.com", "HostNotFound")
            .slow(Duration::from_secs(10)),
    );
    let now = Instant::now();
    let holder = dns::resolve(
        &*resolver,
        &pools,
        LookupClass::Background,
        "busy.example.com",
        now + Duration::from_secs(60),
    );
    let waiter = dns::resolve(
        &*resolver,
        &pools,
        LookupClass::Background,
        "busy.example.com",
        now + Duration::from_secs(2),
    );
    let (held, waited) = tokio::join!(holder, waiter);
    assert!(held.is_ok());
    assert_eq!(waited, Err(ResolveFailure::NoSlot));

    let late = dns::resolve(
        &*resolver,
        &pools,
        LookupClass::Background,
        "busy.example.com",
        Instant::now() + Duration::from_secs(3),
    )
    .await;
    assert_eq!(late, Err(ResolveFailure::TimedOut));
    let gone = dns::resolve(
        &*resolver,
        &pools,
        LookupClass::Background,
        "gone.example.com",
        Instant::now() + Duration::from_secs(60),
    )
    .await;
    assert!(matches!(gone, Err(ResolveFailure::Lookup(e)) if e.name == "HostNotFound"));
    assert_eq!(pools.in_use(), 0);
}

#[tokio::test(start_paused = true)]
async fn probes_keep_their_slots_while_background_is_full() {
    let pools = Pools::standalone();
    let background = slow_resolver(BACKGROUND_LOOKUP_SLOTS * 2, Duration::from_secs(3600));
    let probe = Arc::new(FakeResolver::new().with("probe.qingzhou.internal", &["192.0.2.53"]));
    let far = Instant::now() + Duration::from_secs(7200);
    let blockers: Vec<dns::BoxFuture<'_, _>> = (0..BACKGROUND_LOOKUP_SLOTS * 2)
        .map(|i| -> dns::BoxFuture<'_, _> {
            let (r, p) = (Arc::clone(&background), pools.clone());
            Box::pin(async move {
                let host = format!("n{i}.example.com");
                dns::resolve(&*r, &p, LookupClass::Background, &host, far).await
            })
        })
        .collect();
    let blocked = dns::join_all(blockers);
    let probing = async {
        // Let every background lookup start or queue first.
        tokio::task::yield_now().await;
        assert_eq!(pools.available(LookupClass::Background), 0);
        assert_eq!(background.running(), BACKGROUND_LOOKUP_SLOTS);
        let start = Instant::now();
        let mut answers = Vec::new();
        for _ in 0..PROBE_LOOKUP_SLOTS + 2 {
            answers.push(
                dns::resolve(
                    &*probe,
                    &pools,
                    LookupClass::Probe,
                    "probe.qingzhou.internal",
                    start + Duration::from_millis(1),
                )
                .await,
            );
        }
        (start.elapsed(), answers)
    };
    tokio::select! {
        biased;
        (took, answers) = probing => {
            assert_eq!(took, Duration::ZERO);
            assert!(answers.iter().all(Result::is_ok), "{answers:?}");
        }
        _ = blocked => panic!("the background lookups cannot finish first"),
    }
    // Dropping the batch freed everything it held or waited for.
    assert_eq!(pools.in_use(), 0);
    assert_eq!(background.running(), 0);
    assert_eq!(
        pools.available(LookupClass::Background),
        BACKGROUND_LOOKUP_SLOTS
    );
}

#[tokio::test(start_paused = true)]
async fn abandoned_waits_and_lookups_do_not_leak_slots() {
    let pools = Pools::standalone();
    let resolver = slow_resolver(30, Duration::from_secs(5));
    for round in 0..5 {
        let far = Instant::now() + Duration::from_secs(600);
        let lookups: Vec<dns::BoxFuture<'_, _>> = (0..30)
            .map(|i| -> dns::BoxFuture<'_, _> {
                let (r, p) = (Arc::clone(&resolver), pools.clone());
                Box::pin(async move {
                    let host = format!("n{i}.example.com");
                    dns::resolve(&*r, &p, LookupClass::Background, &host, far).await
                })
            })
            .collect();
        // Give up after 7 s: one round finished, one running, the rest waiting.
        let outcome = tokio::time::timeout(Duration::from_secs(7), dns::join_all(lookups)).await;
        assert!(outcome.is_err(), "round {round}");
        assert_eq!(pools.in_use(), 0, "round {round}");
        assert_eq!(resolver.running(), 0, "round {round}");
        assert_eq!(
            pools.available(LookupClass::Background),
            BACKGROUND_LOOKUP_SLOTS,
            "round {round}"
        );
    }
}

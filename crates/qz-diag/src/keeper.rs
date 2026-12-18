//! Keeps a subscription (the System event-log watcher for port exhaustion) in step with a wanted on/off state without
//! ever making the calling thread wait for it.
//!
//! [`SubscriptionKeeper::set_active`] and [`SubscriptionKeeper::dispose`] only flip flags under a lock that is never held
//! during I/O, and hand the convergence to `schedule` (a thread pool) only when no convergence is already queued or
//! running: at most one pool thread is ever tied up here, even if start or stop never returns. The convergence re-reads
//! the flags after every step until the subscription matches the last wanted state, and clears its `running` flag in the
//! same lock as that check, so a change made meanwhile is never lost. Nothing starts after dispose. Errors and panics from
//! start, stop or schedule are swallowed: a failed start is reported through `start_failed` and not retried until the
//! wanted state changes again.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard};

/// The error type start, schedule and the failure report use.
pub type KeeperError = Box<dyn std::error::Error + Send + Sync>;
/// A unit of work handed to the scheduler.
pub type Work = Box<dyn FnOnce() + Send>;

type StartFn<T> = Box<dyn Fn() -> Result<T, KeeperError> + Send + Sync>;
type StopFn<T> = Box<dyn Fn(T) + Send + Sync>;
type ScheduleFn = Box<dyn Fn(Work) -> Result<(), KeeperError> + Send + Sync>;
type FailedFn = Box<dyn Fn(KeeperError) + Send + Sync>;

struct Flags<T> {
    wanted: bool,
    disposed: bool,
    running: bool,
    generation: u64,
    failed_generation: Option<u64>,
    current: Option<T>,
}

struct Inner<T> {
    start: StartFn<T>,
    stop: StopFn<T>,
    schedule: ScheduleFn,
    start_failed: Option<FailedFn>,
    flags: Mutex<Flags<T>>,
}

impl<T> Inner<T> {
    fn flags(&self) -> MutexGuard<'_, Flags<T>> {
        self.flags.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// See the module documentation.
pub struct SubscriptionKeeper<T: Send + 'static> {
    inner: Arc<Inner<T>>,
}

impl<T: Send + 'static> std::fmt::Debug for SubscriptionKeeper<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriptionKeeper")
            .field("subscribed", &self.is_subscribed())
            .finish()
    }
}

#[derive(Debug)]
struct Panicked(&'static str);

impl std::fmt::Display for Panicked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Panicked {}

impl<T: Send + 'static> SubscriptionKeeper<T> {
    pub fn new(
        start: impl Fn() -> Result<T, KeeperError> + Send + Sync + 'static,
        stop: impl Fn(T) + Send + Sync + 'static,
        schedule: impl Fn(Work) -> Result<(), KeeperError> + Send + Sync + 'static,
        start_failed: Option<Box<dyn Fn(KeeperError) + Send + Sync>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                start: Box::new(start),
                stop: Box::new(stop),
                schedule: Box::new(schedule),
                start_failed,
                flags: Mutex::new(Flags {
                    wanted: false,
                    disposed: false,
                    running: false,
                    generation: 0,
                    failed_generation: None,
                    current: None,
                }),
            }),
        }
    }

    /// Whether a subscription is currently held; never waits for a start in progress.
    pub fn is_subscribed(&self) -> bool {
        self.inner.flags().current.is_some()
    }

    /// Sets the wanted state. Returns at once.
    pub fn set_active(&self, active: bool) {
        let go = {
            let mut flags = self.inner.flags();
            if flags.disposed || flags.wanted == active {
                return;
            }
            flags.wanted = active;
            flags.generation = flags.generation.wrapping_add(1);
            let go = !flags.running;
            flags.running = true;
            go
        };
        if go {
            schedule(&self.inner);
        }
    }

    /// Marks the keeper disposed; the subscription is let go on the scheduler, best effort. Returns at once.
    pub fn dispose(&self) {
        let go = {
            let mut flags = self.inner.flags();
            if flags.disposed {
                return;
            }
            flags.disposed = true;
            let go = !flags.running;
            flags.running = true;
            go
        };
        if go {
            schedule(&self.inner);
        }
    }
}

impl<T: Send + 'static> Drop for SubscriptionKeeper<T> {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn schedule<T: Send + 'static>(inner: &Arc<Inner<T>>) {
    let me = Arc::clone(inner);
    let work: Work = Box::new(move || converge(&me));
    let scheduled = catch_unwind(AssertUnwindSafe(|| (inner.schedule)(work)));
    if !matches!(scheduled, Ok(Ok(()))) {
        inner.flags().running = false;
    }
}

fn converge<T: Send + 'static>(inner: &Arc<Inner<T>>) {
    if catch_unwind(AssertUnwindSafe(|| converge_loop(inner))).is_err() {
        inner.flags().running = false;
    }
}

fn converge_loop<T: Send + 'static>(inner: &Inner<T>) {
    loop {
        let (want, seen, held) = {
            let mut flags = inner.flags();
            let seen = flags.generation;
            let want = flags.wanted && !flags.disposed && flags.failed_generation != Some(seen);
            if want == flags.current.is_some() {
                flags.running = false;
                return;
            }
            let held = if want { None } else { flags.current.take() };
            (want, seen, held)
        };
        if want {
            match catch_unwind(AssertUnwindSafe(|| (inner.start)())) {
                Ok(Ok(created)) => inner.flags().current = Some(created),
                failed => {
                    inner.flags().failed_generation = Some(seen);
                    let error: KeeperError = match failed {
                        Ok(Err(e)) => e,
                        _ => Box::new(Panicked("start panicked")),
                    };
                    if let Some(report) = &inner.start_failed {
                        let _ = catch_unwind(AssertUnwindSafe(|| report(error)));
                    }
                }
            }
        } else if let Some(held) = held {
            let _ = catch_unwind(AssertUnwindSafe(|| (inner.stop)(held)));
        }
    }
}

#[cfg(test)]
mod tests {
    //! Ports of the subscription-keeper tests in the C# `PortUsageTests` (F1, F5).

    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    #[derive(Default)]
    struct Sub {
        stopped: AtomicBool,
    }

    type Queue = Arc<Mutex<VecDeque<Work>>>;

    /// A keeper whose scheduled work is queued and run by the test, so every step is deterministic.
    struct Rig {
        work: Queue,
        started: Arc<Mutex<Vec<Arc<Sub>>>>,
        failures: Arc<Mutex<Vec<String>>>,
        start_fails: Arc<AtomicBool>,
        stop_panics: Arc<AtomicBool>,
        keeper: SubscriptionKeeper<Arc<Sub>>,
    }

    impl Rig {
        fn new() -> Self {
            let work: Queue = Arc::default();
            let started: Arc<Mutex<Vec<Arc<Sub>>>> = Arc::default();
            let failures: Arc<Mutex<Vec<String>>> = Arc::default();
            let start_fails = Arc::new(AtomicBool::new(false));
            let stop_panics = Arc::new(AtomicBool::new(false));
            let (q, s, f, sf, sp) = (
                work.clone(),
                started.clone(),
                failures.clone(),
                start_fails.clone(),
                stop_panics.clone(),
            );
            let keeper = SubscriptionKeeper::new(
                move || {
                    if sf.load(Ordering::SeqCst) {
                        return Err("access denied".into());
                    }
                    let sub = Arc::new(Sub::default());
                    s.lock().unwrap().push(Arc::clone(&sub));
                    Ok(sub)
                },
                move |sub: Arc<Sub>| {
                    sub.stopped.store(true, Ordering::SeqCst);
                    if sp.load(Ordering::SeqCst) {
                        panic!("log service gone");
                    }
                },
                move |w| {
                    q.lock().unwrap().push_back(w);
                    Ok(())
                },
                Some(Box::new(move |e: KeeperError| {
                    f.lock().unwrap().push(e.to_string())
                })),
            );
            Rig {
                work,
                started,
                failures,
                start_fails,
                stop_panics,
                keeper,
            }
        }

        fn pending(&self) -> usize {
            self.work.lock().unwrap().len()
        }

        fn run_all(&self) {
            loop {
                let next = self.work.lock().unwrap().pop_front();
                match next {
                    Some(w) => w(),
                    None => break,
                }
            }
        }

        fn started(&self) -> Vec<Arc<Sub>> {
            self.started.lock().unwrap().clone()
        }
    }

    /// C# Keeper_only_schedules_and_converges_on_the_pool
    #[test]
    fn keeper_only_schedules_and_converges_on_the_pool() {
        let rig = Rig::new();
        rig.keeper.set_active(true);
        assert!(rig.started().is_empty()); // nothing happened on the calling thread
        assert_eq!(rig.pending(), 1);
        rig.keeper.set_active(true); // unchanged: nothing more scheduled
        assert_eq!(rig.pending(), 1);
        rig.run_all();
        assert!(rig.keeper.is_subscribed());
        assert_eq!(rig.started().len(), 1);
        rig.keeper.set_active(false);
        rig.run_all();
        assert!(!rig.keeper.is_subscribed());
        assert!(rig.started()[0].stopped.load(Ordering::SeqCst));
    }

    /// C# Quick_flips_settle_on_the_last_wanted_state
    #[test]
    fn quick_flips_settle_on_the_last_wanted_state() {
        let rig = Rig::new();
        rig.keeper.set_active(true);
        rig.keeper.set_active(false);
        rig.keeper.set_active(true);
        rig.run_all();
        assert!(rig.keeper.is_subscribed());
        assert_eq!(
            rig.started()
                .iter()
                .filter(|s| !s.stopped.load(Ordering::SeqCst))
                .count(),
            1
        );

        rig.keeper.set_active(false);
        rig.keeper.set_active(true);
        rig.keeper.set_active(false);
        rig.run_all();
        assert!(!rig.keeper.is_subscribed());
        assert!(
            rig.started()
                .iter()
                .all(|s| s.stopped.load(Ordering::SeqCst))
        );
    }

    /// C# A_failing_start_is_reported_and_retried_only_after_a_change
    #[test]
    fn a_failing_start_is_reported_and_retried_only_after_a_change() {
        let rig = Rig::new();
        rig.start_fails.store(true, Ordering::SeqCst);
        rig.keeper.set_active(true);
        rig.run_all();
        assert!(!rig.keeper.is_subscribed());
        assert_eq!(*rig.failures.lock().unwrap(), ["access denied"]);
        rig.keeper.set_active(true); // every UI tick says "on" again: no retry storm
        rig.run_all();
        assert_eq!(rig.failures.lock().unwrap().len(), 1);
        rig.start_fails.store(false, Ordering::SeqCst);
        rig.keeper.set_active(false);
        rig.keeper.set_active(true);
        rig.run_all();
        assert!(rig.keeper.is_subscribed());
        assert_eq!(rig.failures.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_panicking_start_is_reported_like_a_failure() {
        let failures: Arc<Mutex<Vec<String>>> = Arc::default();
        let sink = Arc::clone(&failures);
        let keeper = SubscriptionKeeper::<Arc<Sub>>::new(
            || panic!("start bug"),
            |_| {},
            |w| {
                w();
                Ok(())
            },
            Some(Box::new(move |e: KeeperError| {
                sink.lock().unwrap().push(e.to_string())
            })),
        );
        keeper.set_active(true);
        assert!(!keeper.is_subscribed());
        assert_eq!(*failures.lock().unwrap(), ["start panicked"]);
    }

    /// C# A_failing_stop_still_lets_go_of_the_subscription
    #[test]
    fn a_failing_stop_still_lets_go_of_the_subscription() {
        let rig = Rig::new();
        rig.stop_panics.store(true, Ordering::SeqCst);
        rig.keeper.set_active(true);
        rig.run_all();
        rig.keeper.set_active(false);
        rig.run_all();
        assert!(!rig.keeper.is_subscribed());
        rig.stop_panics.store(false, Ordering::SeqCst);
        rig.keeper.set_active(true);
        rig.run_all();
        assert!(rig.keeper.is_subscribed());
        assert_eq!(rig.started().len(), 2);
    }

    /// C# Nothing_starts_after_dispose
    #[test]
    fn nothing_starts_after_dispose() {
        let rig = Rig::new();
        rig.keeper.set_active(true);
        rig.run_all();
        rig.keeper.dispose();
        assert!(rig.keeper.is_subscribed()); // dispose itself does not stop anything on the calling thread
        rig.run_all();
        assert!(!rig.keeper.is_subscribed());
        assert!(rig.started()[0].stopped.load(Ordering::SeqCst));
        rig.keeper.set_active(false);
        rig.keeper.set_active(true);
        rig.keeper.dispose();
        rig.run_all();
        assert_eq!(rig.started().len(), 1);
        assert!(!rig.keeper.is_subscribed());

        // Disposed while "on" was still queued: the queued work starts nothing.
        let queued = Rig::new();
        queued.keeper.set_active(true);
        queued.keeper.dispose();
        queued.run_all();
        assert!(queued.started().is_empty());
    }

    /// C# A_scheduler_that_throws_does_not_reach_the_caller (an error and a panic)
    #[test]
    fn a_scheduler_that_fails_does_not_reach_the_caller() {
        let keeper = SubscriptionKeeper::<Arc<Sub>>::new(
            || Ok(Arc::default()),
            |_| {},
            |_| Err("pool".into()),
            None,
        );
        keeper.set_active(true);
        keeper.dispose();
        assert!(!keeper.is_subscribed());
        let keeper = SubscriptionKeeper::<Arc<Sub>>::new(
            || Ok(Arc::default()),
            |_| {},
            |_| panic!("pool"),
            None,
        );
        keeper.set_active(true);
        keeper.dispose();
        assert!(!keeper.is_subscribed());
    }

    struct Gate {
        open: Mutex<bool>,
        changed: Condvar,
    }

    impl Gate {
        fn new() -> Arc<Self> {
            Arc::new(Gate {
                open: Mutex::new(false),
                changed: Condvar::new(),
            })
        }

        fn wait(&self, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            let mut open = self.open.lock().unwrap();
            while !*open && Instant::now() < deadline {
                open = self
                    .changed
                    .wait_timeout(open, deadline - Instant::now())
                    .unwrap()
                    .0;
            }
        }

        fn release(&self) {
            *self.open.lock().unwrap() = true;
            self.changed.notify_all();
        }
    }

    fn wait_until(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if done() {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        done()
    }

    fn spawn_scheduler(
        counter: Option<Arc<AtomicUsize>>,
    ) -> impl Fn(Work) -> Result<(), KeeperError> + Send + Sync + 'static {
        move |w| {
            if let Some(c) = &counter {
                c.fetch_add(1, Ordering::SeqCst);
            }
            thread::spawn(w);
            Ok(())
        }
    }

    /// A keeper whose start blocks until `gate` opens, counting starts and stops.
    fn slow_keeper(
        gate: &Arc<Gate>,
        scheduled: Option<Arc<AtomicUsize>>,
    ) -> (
        SubscriptionKeeper<Arc<Sub>>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        mpsc::Receiver<()>,
    ) {
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let entered_tx = Mutex::new(entered_tx);
        let (g, st, sp) = (Arc::clone(gate), Arc::clone(&starts), Arc::clone(&stops));
        let keeper = SubscriptionKeeper::new(
            move || {
                st.fetch_add(1, Ordering::SeqCst);
                let _ = entered_tx.lock().unwrap().send(());
                g.wait(Duration::from_secs(30));
                Ok(Arc::new(Sub::default()))
            },
            move |_| {
                sp.fetch_add(1, Ordering::SeqCst);
            },
            spawn_scheduler(scheduled),
            None,
        );
        (keeper, starts, stops, entered_rx)
    }

    /// C# A_slow_start_never_blocks_the_calling_thread
    #[test]
    fn a_slow_start_never_blocks_the_calling_thread() {
        let gate = Gate::new();
        let (keeper, starts, stops, entered) = slow_keeper(&gate, None);
        keeper.set_active(true);
        entered.recv_timeout(Duration::from_secs(10)).unwrap(); // the start is now stuck on a pool thread
        let watch = Instant::now();
        for i in 0..100 {
            keeper.set_active(i % 2 == 1);
        }
        keeper.set_active(false);
        keeper.dispose();
        assert!(
            watch.elapsed() < Duration::from_secs(1),
            "the caller waited {:?}",
            watch.elapsed()
        );
        gate.release();
        // Converges: the slow subscription is let go once it exists, and nothing else is started after dispose.
        assert!(wait_until(Duration::from_secs(10), || !keeper
            .is_subscribed()
            && stops.load(Ordering::SeqCst) > 0));
        assert_eq!(stops.load(Ordering::SeqCst), 1);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(starts.load(Ordering::SeqCst), stops.load(Ordering::SeqCst));
    }

    /// C# A_stuck_start_ties_up_at_most_one_pool_thread
    #[test]
    fn a_stuck_start_ties_up_at_most_one_pool_thread() {
        let gate = Gate::new();
        let scheduled = Arc::new(AtomicUsize::new(0));
        let (keeper, starts, stops, entered) = slow_keeper(&gate, Some(Arc::clone(&scheduled)));
        keeper.set_active(true);
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        for i in 0..50 {
            keeper.set_active(i % 2 != 0); // every reconnect while the log service hangs
        }
        keeper.set_active(false);
        assert_eq!(scheduled.load(Ordering::SeqCst), 1);
        gate.release();
        assert!(wait_until(Duration::from_secs(10), || !keeper
            .is_subscribed()
            && stops.load(Ordering::SeqCst) > 0));
        assert_eq!(scheduled.load(Ordering::SeqCst), 1);
        assert_eq!(
            (starts.load(Ordering::SeqCst), stops.load(Ordering::SeqCst)),
            (1, 1)
        );
        // Idle again: the next change schedules once more. "Idle" is the convergence having
        // cleared its running flag, which happens after the stop above returned; a change made
        // before that is picked up by the running convergence (by design) and schedules nothing.
        assert!(wait_until(Duration::from_secs(10), || !keeper
            .inner
            .flags()
            .running));
        keeper.set_active(true);
        assert!(wait_until(Duration::from_secs(10), || keeper.is_subscribed()));
        assert_eq!(scheduled.load(Ordering::SeqCst), 2);
    }

    /// C# A_throwing_scheduler_does_not_block_later_changes
    #[test]
    fn a_failing_scheduler_does_not_block_later_changes() {
        let queue: Queue = Arc::default();
        let fail = Arc::new(AtomicBool::new(true));
        let starts = Arc::new(AtomicUsize::new(0));
        let (q, f, s) = (Arc::clone(&queue), Arc::clone(&fail), Arc::clone(&starts));
        let keeper = SubscriptionKeeper::new(
            move || {
                s.fetch_add(1, Ordering::SeqCst);
                Ok(Arc::new(Sub::default()))
            },
            |_| {},
            move |w| {
                if f.load(Ordering::SeqCst) {
                    return Err("pool".into());
                }
                q.lock().unwrap().push_back(w);
                Ok(())
            },
            None,
        );
        keeper.set_active(true);
        assert!(queue.lock().unwrap().is_empty());
        fail.store(false, Ordering::SeqCst);
        keeper.set_active(false);
        keeper.set_active(true);
        assert_eq!(queue.lock().unwrap().len(), 1);
        let work = queue.lock().unwrap().pop_front().unwrap();
        work();
        assert!(keeper.is_subscribed());
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    /// C# Concurrent_flips_never_lose_the_last_wish
    #[test]
    fn concurrent_flips_never_lose_the_last_wish() {
        for round in 0..20 {
            let keeper = Arc::new(SubscriptionKeeper::new(
                || {
                    thread::yield_now();
                    Ok(Arc::new(Sub::default()))
                },
                |_| thread::yield_now(),
                spawn_scheduler(None),
                None,
            ));
            thread::scope(|scope| {
                for t in 0..8 {
                    let keeper = Arc::clone(&keeper);
                    scope.spawn(move || {
                        for i in 0..25 {
                            keeper.set_active((t * 25 + i) % 3 == 0);
                        }
                    });
                }
            });
            keeper.set_active(false);
            keeper.set_active(true); // the last wish, after every racing flip
            assert!(
                wait_until(Duration::from_secs(10), || keeper.is_subscribed()),
                "round {round}"
            );
            thread::sleep(Duration::from_millis(20));
            assert!(keeper.is_subscribed(), "round {round}");
            keeper.dispose();
            assert!(
                wait_until(Duration::from_secs(10), || !keeper.is_subscribed()),
                "round {round} after dispose"
            );
        }
    }
}

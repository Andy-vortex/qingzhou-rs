//! Token-based dispatch for system callbacks.
//!
//! Windows callbacks receive an opaque context pointer. Passing a pointer to Rust data
//! would require knowing exactly when the system stops calling back; the documentation
//! of `EvtClose` does not say that closing a subscription waits for a callback that is
//! already running. To stay sound without that guarantee, the context passed to Windows
//! is a plain integer token that is never dereferenced. Callbacks look the token up in
//! a process-wide table; a callback that arrives after unregistration finds nothing and
//! returns.
//!
//! Guarantees:
//! * A sink is called with its slot locked, so calls to one sink never overlap.
//! * When [`CallbackRegistry::unregister`] returns, the sink has been dropped and will
//!   never be called again; if a call was in progress on another thread,
//!   `unregister` waited for it to finish.
//! * A sink that unregisters its own token from inside a call does not deadlock: the
//!   sink is then dropped by the dispatching thread when that call returns.
//! * Panics in a sink are caught and do not cross the FFI boundary.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

type Sink<A> = Box<dyn FnMut(A) + Send + 'static>;

struct Slot<A> {
    sink: Mutex<Option<Sink<A>>>,
}

/// A table of sinks keyed by token.
pub(crate) struct CallbackRegistry<A> {
    next: AtomicUsize,
    slots: Mutex<BTreeMap<usize, Arc<Slot<A>>>>,
}

thread_local! {
    /// Token whose sink this thread is currently running (0 = none).
    static DISPATCHING: Cell<usize> = const { Cell::new(0) };
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock only means a panic happened while it was held; the data (a map or
    // an Option) is still structurally valid, so keep going instead of panicking.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<A> CallbackRegistry<A> {
    pub(crate) const fn new() -> Self {
        Self {
            // Tokens start at 1 so a NULL context never matches.
            next: AtomicUsize::new(1),
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    /// Stores `sink` and returns its token (never 0).
    pub(crate) fn register(&self, sink: Sink<A>) -> usize {
        let mut token = self.next.fetch_add(1, Ordering::Relaxed);
        if token == 0 {
            // Wrapped around after usize::MAX registrations; skip 0.
            token = self.next.fetch_add(1, Ordering::Relaxed);
        }
        let slot = Arc::new(Slot {
            sink: Mutex::new(Some(sink)),
        });
        lock(&self.slots).insert(token, slot);
        token
    }

    /// Calls the sink for `token`, if it is still registered.
    pub(crate) fn dispatch(&self, token: usize, arg: A) {
        let slot = match lock(&self.slots).get(&token) {
            Some(slot) => Arc::clone(slot),
            None => return,
        };
        let mut guard = lock(&slot.sink);
        if let Some(sink) = guard.as_mut() {
            let previous = DISPATCHING.with(|d| d.replace(token));
            // The sink's panic is contained here; the guard is not poisoned because the
            // unwind stops inside `catch_unwind`.
            let _ = catch_unwind(AssertUnwindSafe(|| sink(arg)));
            DISPATCHING.with(|d| d.set(previous));
        }
        drop(guard);
        // If the sink unregistered itself, this is the last reference; dropping it here
        // (after the slot lock is released) drops the sink.
        drop(slot);
    }

    /// Removes the sink for `token` and drops it. See the module docs for guarantees.
    pub(crate) fn unregister(&self, token: usize) {
        let slot = lock(&self.slots).remove(&token);
        let Some(slot) = slot else { return };
        if DISPATCHING.with(|d| d.get()) == token {
            // Called from inside this token's own sink: the slot lock is held further up
            // this stack. Taking it would deadlock; the dispatcher drops the sink when the
            // call returns, and the token is already gone from the table.
            return;
        }
        let sink = lock(&slot.sink).take();
        drop(sink);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        lock(&self.slots).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn dispatches_until_unregistered() {
        let reg: CallbackRegistry<u32> = CallbackRegistry::new();
        let hits = Arc::new(AtomicU32::new(0));
        let h = Arc::clone(&hits);
        let t = reg.register(Box::new(move |v| {
            h.fetch_add(v, Ordering::SeqCst);
        }));
        assert_ne!(t, 0);
        reg.dispatch(t, 2);
        reg.dispatch(t, 3);
        reg.unregister(t);
        reg.dispatch(t, 100);
        assert_eq!(hits.load(Ordering::SeqCst), 5);
        assert_eq!(reg.len(), 0);
        // Unknown tokens and double unregister are no-ops.
        reg.dispatch(0, 1);
        reg.unregister(t);
    }

    #[test]
    fn unregister_drops_the_sink() {
        let reg: CallbackRegistry<()> = CallbackRegistry::new();
        let marker = Arc::new(());
        let m = Arc::clone(&marker);
        let t = reg.register(Box::new(move |()| {
            let _ = &m;
        }));
        assert_eq!(Arc::strong_count(&marker), 2);
        reg.unregister(t);
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[test]
    fn panicking_sink_is_contained() {
        let reg: CallbackRegistry<u8> = CallbackRegistry::new();
        let t = reg.register(Box::new(|_| panic!("sink panic")));
        reg.dispatch(t, 1);
        reg.dispatch(t, 2);
        reg.unregister(t);
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn self_unregister_inside_sink_does_not_deadlock() {
        static REG: CallbackRegistry<usize> = CallbackRegistry::new();
        let marker = Arc::new(());
        let m = Arc::clone(&marker);
        let t = REG.register(Box::new(move |me| {
            let _ = &m;
            REG.unregister(me);
        }));
        REG.dispatch(t, t);
        // The sink was dropped by the dispatcher after the call returned.
        assert_eq!(Arc::strong_count(&marker), 1);
        REG.dispatch(t, t);
    }

    #[test]
    fn unregister_waits_for_running_sink() {
        static REG: CallbackRegistry<()> = CallbackRegistry::new();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let finished = Arc::new(AtomicU32::new(0));
        let f = Arc::clone(&finished);
        let t = REG.register(Box::new(move |()| {
            entered_tx.send(()).unwrap();
            let _ = lock(&release_rx).recv_timeout(Duration::from_secs(10));
            f.store(1, Ordering::SeqCst);
        }));
        let dispatcher = std::thread::spawn(move || REG.dispatch(t, ()));
        entered_rx.recv().unwrap();
        let unregisterer = std::thread::spawn(move || {
            REG.unregister(t);
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !unregisterer.is_finished(),
            "unregister must wait for the sink"
        );
        release_tx.send(()).unwrap();
        unregisterer.join().unwrap();
        assert_eq!(finished.load(Ordering::SeqCst), 1);
        dispatcher.join().unwrap();
    }
}

//! Network change notifications, debounced.
//!
//! [`NetworkWatcher`] registers `NotifyIpInterfaceChange` and
//! `NotifyUnicastIpAddressChange` (both families, no initial notification). The system
//! callbacks do nothing but post a tag on a bounded channel (non-blocking `try_send`).
//! A worker thread owned by the watcher feeds a [`Debouncer`] and calls the sink with
//! one coalesced [`NetworkChange`] once things have been quiet for `quiet`, or at the
//! latest `max_delay` after the first change of a burst.
//!
//! The sink runs on the watcher's worker thread, never on the system's callback
//! thread, so it may do moderate work; while it runs, new changes queue up (up to the
//! channel capacity; beyond that they are coalesced into the pending burst anyway).
//!
//! Stopping (drop or [`NetworkWatcher::stop`]) calls `CancelMibChangeNotify2` for both
//! registrations, then ends the worker and joins it. `CancelMibChangeNotify2` must not be
//! called on a notification callback thread (documented deadlock); this crate only
//! calls it from the owner's thread, and the callbacks never block.

use std::ffi::c_void;
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

use crate::error::{Error, Result};
use crate::registry::CallbackRegistry;

/// What kind of change the system reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChangeSource {
    /// An IP interface was added, removed or changed (`NotifyIpInterfaceChange`).
    Interface,
    /// A unicast IP address was added, removed or changed
    /// (`NotifyUnicastIpAddressChange`).
    Address,
}

/// One debounced burst of changes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkChange {
    /// Interface notifications seen in this burst (a lower bound if the queue overflowed).
    pub interface_events: u32,
    /// Address notifications seen in this burst (a lower bound if the queue overflowed).
    pub address_events: u32,
}

impl NetworkChange {
    fn add(&mut self, source: ChangeSource) {
        match source {
            ChangeSource::Interface => {
                self.interface_events = self.interface_events.saturating_add(1)
            }
            ChangeSource::Address => self.address_events = self.address_events.saturating_add(1),
        }
    }
}

/// Debounce timing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebounceConfig {
    /// Fire once no new change has arrived for this long.
    pub quiet: Duration,
    /// Fire at the latest this long after the first change of a burst, even if changes
    /// keep arriving. Values below `quiet` are treated as `quiet`.
    pub max_delay: Duration,
}

impl Default for DebounceConfig {
    /// 1.5 s quiet period, 10 s ceiling.
    fn default() -> Self {
        Self {
            quiet: Duration::from_millis(1500),
            max_delay: Duration::from_secs(10),
        }
    }
}

/// Pure trailing-edge debouncer with a ceiling. Time is passed in, so it is testable.
#[derive(Debug)]
pub struct Debouncer {
    config: DebounceConfig,
    first: Option<Instant>,
    last: Option<Instant>,
    pending: NetworkChange,
}

impl Debouncer {
    /// A debouncer with nothing pending.
    pub fn new(config: DebounceConfig) -> Self {
        Self {
            config,
            first: None,
            last: None,
            pending: NetworkChange::default(),
        }
    }

    /// Records one change observed at `now`.
    pub fn record(&mut self, now: Instant, source: ChangeSource) {
        if self.first.is_none() {
            self.first = Some(now);
        }
        // Keep `last` monotonic even if callers pass slightly out-of-order instants.
        self.last = Some(self.last.map_or(now, |l| l.max(now)));
        self.pending.add(source);
    }

    /// When the pending burst should fire, or `None` if nothing is pending.
    pub fn deadline(&self) -> Option<Instant> {
        let (first, last) = (self.first?, self.last?);
        let ceiling = self.config.max_delay.max(self.config.quiet);
        let by_quiet = last.checked_add(self.config.quiet);
        let by_ceiling = first.checked_add(ceiling);
        match (by_quiet, by_ceiling) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            // Both overflow `Instant`: fire immediately rather than never.
            (None, None) => Some(last),
        }
    }

    /// Returns the burst if its deadline has passed at `now`, and resets.
    pub fn poll(&mut self, now: Instant) -> Option<NetworkChange> {
        if now < self.deadline()? {
            return None;
        }
        self.first = None;
        self.last = None;
        Some(std::mem::take(&mut self.pending))
    }

    /// Whether a burst is pending.
    pub fn is_pending(&self) -> bool {
        self.first.is_some()
    }
}

/// Capacity of the callback → worker queue. Overflow is harmless: a full queue means a
/// burst is already pending.
const QUEUE_CAPACITY: usize = 256;

static SINKS: CallbackRegistry<ChangeSource> = CallbackRegistry::new();

/// A registration returned by `Notify*Change`; cancelled on drop.
struct Registration(HANDLE);

// SAFETY: the notification handle is an opaque value that the documentation allows to be
// passed to CancelMibChangeNotify2 from any thread ("should be called from a different
// thread" than the callback); it is never dereferenced by Rust code.
unsafe impl Send for Registration {}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful Notify*Change call and is cancelled
        // exactly once. This never runs on a notification callback thread: callbacks only
        // post to a channel and never own a `Registration`.
        unsafe { CancelMibChangeNotify2(self.0) };
    }
}

/// A running network change watcher. Dropping it stops notifications and the worker.
pub struct NetworkWatcher {
    interface: Option<Registration>,
    address: Option<Registration>,
    token: usize,
    worker: Option<JoinHandle<()>>,
    worker_id: ThreadId,
}

impl std::fmt::Debug for NetworkWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkWatcher")
            .field("active", &self.interface.is_some())
            .finish()
    }
}

impl NetworkWatcher {
    /// Registers for interface and address changes and starts the debounce worker.
    ///
    /// `sink` is called on the worker thread with each debounced burst.
    pub fn start<F>(config: DebounceConfig, mut sink: F) -> Result<Self>
    where
        F: FnMut(NetworkChange) + Send + 'static,
    {
        let (tx, rx) = mpsc::sync_channel::<ChangeSource>(QUEUE_CAPACITY);
        let worker = thread::Builder::new()
            .name("qz-netchange".to_owned())
            .spawn(move || {
                let mut debouncer = Debouncer::new(config);
                loop {
                    let received = match debouncer.deadline() {
                        None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                        Some(deadline) => {
                            rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        }
                    };
                    match received {
                        Ok(source) => debouncer.record(Instant::now(), source),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                    if let Some(change) = debouncer.poll(Instant::now()) {
                        // A panicking sink must not silently end the watcher.
                        let _ =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(change)));
                    }
                }
            })
            .map_err(|e| Error::io("spawn network watcher", &e))?;
        let worker_id = worker.thread().id();

        let token = SINKS.register(Box::new(move |source| post(&tx, source)));
        let mut watcher = Self {
            interface: None,
            address: None,
            token,
            worker: Some(worker),
            worker_id,
        };
        let context = ptr::without_provenance::<c_void>(token);

        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: AF_UNSPEC is a documented family; the callback matches
        // PIPINTERFACE_CHANGE_CALLBACK; the context is an integer token that the callback
        // never dereferences; `handle` is a valid out-pointer. InitialNotification FALSE.
        let rc = unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface), context, 0, &mut handle)
        };
        if rc != 0 {
            return Err(Error::win32("NotifyIpInterfaceChange", rc));
        }
        watcher.interface = Some(Registration(handle));

        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: as above, for PUNICAST_IPADDRESS_CHANGE_CALLBACK.
        let rc = unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_address), context, 0, &mut handle)
        };
        if rc != 0 {
            // `watcher` is dropped here, cancelling the first registration.
            return Err(Error::win32("NotifyUnicastIpAddressChange", rc));
        }
        watcher.address = Some(Registration(handle));
        Ok(watcher)
    }

    /// Stops notifications and waits for the worker to finish its current sink call.
    ///
    /// Equivalent to dropping the watcher; provided for readability at call sites.
    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        // 1. No new system callbacks (CancelMibChangeNotify2 for both registrations).
        self.address.take();
        self.interface.take();
        // 2. Drop the sender held by the registry slot; the worker sees the channel
        //    disconnect once it has drained what is queued.
        SINKS.unregister(self.token);
        // 3. Join, unless we are the worker itself (the sink dropped the watcher):
        //    joining our own thread would deadlock; the worker exits on its own.
        if let Some(worker) = self.worker.take()
            && thread::current().id() != self.worker_id
        {
            let _ = worker.join();
        }
    }
}

fn post(tx: &SyncSender<ChangeSource>, source: ChangeSource) {
    match tx.try_send(source) {
        Ok(()) | Err(TrySendError::Disconnected(_)) => {}
        // Queue full: the worker already has a burst pending; this change merges into it.
        Err(TrySendError::Full(_)) => {}
    }
}

/// `PIPINTERFACE_CHANGE_CALLBACK`. Only posts a tag; `row` (OS-owned) is not read.
///
/// # Safety
///
/// None beyond the ABI: no pointer argument is dereferenced.
unsafe extern "system" fn on_interface(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    SINKS.dispatch(context.addr(), ChangeSource::Interface);
}

/// `PUNICAST_IPADDRESS_CHANGE_CALLBACK`. Only posts a tag; `row` (OS-owned) is not read.
///
/// # Safety
///
/// None beyond the ABI: no pointer argument is dereferenced.
unsafe extern "system" fn on_address(
    context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    SINKS.dispatch(context.addr(), ChangeSource::Address);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(quiet_ms: u64, max_ms: u64) -> DebounceConfig {
        DebounceConfig {
            quiet: Duration::from_millis(quiet_ms),
            max_delay: Duration::from_millis(max_ms),
        }
    }

    fn ms(t0: Instant, n: u64) -> Instant {
        t0 + Duration::from_millis(n)
    }

    #[test]
    fn idle_debouncer_never_fires() {
        let mut d = Debouncer::new(cfg(100, 1000));
        let t0 = Instant::now();
        assert_eq!(d.deadline(), None);
        assert_eq!(d.poll(ms(t0, 10_000)), None);
        assert!(!d.is_pending());
    }

    #[test]
    fn fires_after_quiet_period_and_coalesces() {
        let mut d = Debouncer::new(cfg(100, 1000));
        let t0 = Instant::now();
        d.record(t0, ChangeSource::Interface);
        d.record(ms(t0, 50), ChangeSource::Address);
        d.record(ms(t0, 80), ChangeSource::Address);
        assert_eq!(d.deadline(), Some(ms(t0, 180)));
        assert_eq!(d.poll(ms(t0, 179)), None);
        let fired = d.poll(ms(t0, 180)).unwrap();
        assert_eq!(
            fired,
            NetworkChange {
                interface_events: 1,
                address_events: 2
            }
        );
        assert!(!d.is_pending());
        assert_eq!(d.poll(ms(t0, 500)), None);
    }

    #[test]
    fn ceiling_caps_a_continuous_stream() {
        let mut d = Debouncer::new(cfg(100, 300));
        let t0 = Instant::now();
        let mut fired_at = None;
        for step in 0..20 {
            let now = ms(t0, step * 50);
            if let Some(c) = d.poll(now) {
                fired_at = Some((step * 50, c));
                break;
            }
            d.record(now, ChangeSource::Address);
        }
        let (at, change) = fired_at.expect("ceiling must fire");
        assert_eq!(at, 300);
        assert_eq!(change.address_events, 6);
    }

    #[test]
    fn max_delay_below_quiet_is_treated_as_quiet() {
        let mut d = Debouncer::new(cfg(200, 50));
        let t0 = Instant::now();
        d.record(t0, ChangeSource::Interface);
        assert_eq!(d.deadline(), Some(ms(t0, 200)));
    }

    #[test]
    fn out_of_order_instants_do_not_move_last_backwards() {
        let mut d = Debouncer::new(cfg(100, 1000));
        let t0 = Instant::now();
        d.record(ms(t0, 50), ChangeSource::Interface);
        d.record(t0, ChangeSource::Interface);
        assert_eq!(d.deadline(), Some(ms(t0, 150)));
    }

    #[test]
    fn second_burst_starts_fresh() {
        let mut d = Debouncer::new(cfg(100, 1000));
        let t0 = Instant::now();
        d.record(t0, ChangeSource::Interface);
        assert!(d.poll(ms(t0, 100)).is_some());
        d.record(ms(t0, 400), ChangeSource::Address);
        assert_eq!(d.deadline(), Some(ms(t0, 500)));
        assert_eq!(
            d.poll(ms(t0, 500)),
            Some(NetworkChange {
                interface_events: 0,
                address_events: 1
            })
        );
    }

    #[test]
    fn callbacks_route_to_registered_sink_only() {
        let (tx, rx) = mpsc::sync_channel(4);
        let token = SINKS.register(Box::new(move |s| post(&tx, s)));
        // SAFETY: the callbacks never read `row`; the context is just a token.
        unsafe {
            on_interface(ptr::without_provenance(token), ptr::null(), 0);
            on_address(ptr::without_provenance(token), ptr::null(), 0);
            on_address(ptr::without_provenance(token + 1_000_000), ptr::null(), 0);
        }
        assert_eq!(rx.try_recv(), Ok(ChangeSource::Interface));
        assert_eq!(rx.try_recv(), Ok(ChangeSource::Address));
        assert!(rx.try_recv().is_err());
        SINKS.unregister(token);
        // SAFETY: as above.
        unsafe { on_interface(ptr::without_provenance(token), ptr::null(), 0) };
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn post_never_blocks_when_full_or_closed() {
        let (tx, rx) = mpsc::sync_channel(1);
        post(&tx, ChangeSource::Interface);
        post(&tx, ChangeSource::Interface);
        drop(rx);
        post(&tx, ChangeSource::Address);
    }
}

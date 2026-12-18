//! Name resolution through the operating system's resolver, with a process-wide limit on concurrent lookups.
//!
//! Windows offers no safe, cancellable blocking lookup to this crate (the cancellable `GetAddrInfoExW` form needs
//! `unsafe` FFI, which this crate forbids). Each lookup therefore runs `getaddrinfo` on its own short-lived thread
//! and hands the answer back through a one-shot channel:
//!
//! - dropping the future abandons the answer at once; nothing on the async side keeps running;
//! - the thread itself ends when the operating system call returns (the Windows resolver gives up on its own after
//!   its retry schedule, about 10 seconds with default settings), and it holds nothing but the host name.
//!
//! # Lookup slots
//!
//! A lookup needs a slot, and the thread holds its slot until the operating system call returns, so abandoned
//! lookups can never pile up: at most [`MAX_OS_LOOKUPS`] lookup threads exist at a time in the whole process. The
//! slots come in two pools:
//!
//! - [`BACKGROUND_LOOKUP_SLOTS`] for background work that may come in bursts: resolving line servers before a
//!   connection ([`ServerResolver`](crate::ServerResolver), especially its batch form), subscription downloads and
//!   rule-set downloads;
//! - [`PROBE_LOOKUP_SLOTS`] reserved for the exit check ([`HttpProbeTransport`](crate::HttpProbeTransport)), so a
//!   burst of background lookups never makes the check report a DNS problem. One check round needs at most three
//!   lookups at once (the system DNS probe and two domain probes).
//!
//! When its pool is full, a lookup waits in line (first come, first served) until a slot frees up or its deadline
//! passes; only then does it fail, with a reason that says "no slot in time" rather than "the name does not
//! resolve". Waiting costs nothing but the waiting future, and dropping it gives up its place in the line.

use std::future::Future;
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::Poll;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::limits::MAX_LOOKUP_ADDRESSES;

/// A boxed, sendable future.
pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Lookup slots for background work (line servers, subscriptions, rule sets).
pub const BACKGROUND_LOOKUP_SLOTS: usize = 8;

/// Lookup slots reserved for the exit check.
pub const PROBE_LOOKUP_SLOTS: usize = 4;

/// Most operating-system lookups running at the same time in this process (both pools together).
pub const MAX_OS_LOOKUPS: usize = BACKGROUND_LOOKUP_SLOTS + PROBE_LOOKUP_SLOTS;

/// Which pool a lookup draws from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LookupClass {
    /// Line servers, subscriptions, rule sets.
    Background,
    /// The exit check.
    Probe,
}

/// The two pools of lookup slots and the count of slots in use.
#[derive(Clone, Debug)]
pub(crate) struct Pools {
    background: Arc<Semaphore>,
    probe: Arc<Semaphore>,
    in_use: Arc<AtomicUsize>,
}

static GLOBAL: LazyLock<Pools> = LazyLock::new(Pools::standalone);

impl Pools {
    /// The process-wide pools every production constructor uses.
    pub(crate) fn global() -> Pools {
        GLOBAL.clone()
    }

    /// Pools of the standard sizes that are not shared with anything (tests, and parts built from test doubles).
    pub(crate) fn standalone() -> Pools {
        Pools::with_sizes(BACKGROUND_LOOKUP_SLOTS, PROBE_LOOKUP_SLOTS)
    }

    pub(crate) fn with_sizes(background: usize, probe: usize) -> Pools {
        Pools {
            background: Arc::new(Semaphore::new(background)),
            probe: Arc::new(Semaphore::new(probe)),
            in_use: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// A slot of `class`, waiting in line until `deadline`. `None` when none became free in time.
    pub(crate) async fn acquire(&self, class: LookupClass, deadline: Instant) -> Option<Slot> {
        let pool = match class {
            LookupClass::Background => &self.background,
            LookupClass::Probe => &self.probe,
        };
        match tokio::time::timeout_at(deadline, Arc::clone(pool).acquire_owned()).await {
            Ok(Ok(permit)) => {
                self.in_use.fetch_add(1, Ordering::SeqCst);
                Some(Slot {
                    _permit: permit,
                    in_use: Arc::clone(&self.in_use),
                })
            }
            Ok(Err(_)) | Err(_) => None,
        }
    }

    /// Slots currently held (by running lookups, including abandoned ones still in the operating system).
    pub(crate) fn in_use(&self) -> usize {
        self.in_use.load(Ordering::SeqCst)
    }

    /// Free slots of a pool.
    #[cfg(test)]
    pub(crate) fn available(&self, class: LookupClass) -> usize {
        match class {
            LookupClass::Background => self.background.available_permits(),
            LookupClass::Probe => self.probe.available_permits(),
        }
    }
}

/// A held lookup slot; released when dropped.
#[derive(Debug)]
pub(crate) struct Slot {
    _permit: OwnedSemaphorePermit,
    in_use: Arc<AtomicUsize>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.in_use.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Number of operating-system lookups currently holding a slot in the process-wide pools (including ones whose
/// caller has already gone).
pub fn os_lookups_in_flight() -> usize {
    GLOBAL.in_use()
}

/// Why a lookup produced no address. `name` is a fixed identifier (Windows Sockets error names, or `Busy`,
/// `Timeout`, `Failed`), never free text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LookupError {
    pub name: &'static str,
}

impl LookupError {
    /// No slot became free in time.
    pub(crate) const BUSY: LookupError = LookupError { name: "Busy" };
    pub(crate) const FAILED: LookupError = LookupError { name: "Failed" };
    pub(crate) const TIMEOUT: LookupError = LookupError { name: "Timeout" };
}

/// Resolves host names. Production code uses [`SystemResolver`]; tests substitute where a name points, never
/// whether the address check runs (the check is done by the callers on whatever this returns). The caller hands
/// over a slot, which the lookup keeps until it has really finished.
pub(crate) trait Resolve: Send + Sync + std::fmt::Debug {
    /// Addresses of `host`, in resolver order, at most [`MAX_LOOKUP_ADDRESSES`].
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        slot: Slot,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>>;
}

/// Why [`resolve`] produced no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolveFailure {
    /// No slot became free before the deadline: the name was not asked (retry later).
    NoSlot,
    /// The lookup started but the deadline passed first.
    TimedOut,
    /// The resolver answered with an error.
    Lookup(LookupError),
}

/// Takes a slot of `class` (waiting in line) and resolves `host`, all before `deadline`.
pub(crate) async fn resolve(
    resolver: &dyn Resolve,
    pools: &Pools,
    class: LookupClass,
    host: &str,
    deadline: Instant,
) -> Result<Vec<IpAddr>, ResolveFailure> {
    let slot = pools
        .acquire(class, deadline)
        .await
        .ok_or(ResolveFailure::NoSlot)?;
    if Instant::now() >= deadline {
        // A slot freed up just as the deadline passed: the name was still never asked.
        return Err(ResolveFailure::NoSlot);
    }
    match tokio::time::timeout_at(deadline, resolver.lookup(host, slot)).await {
        Err(_) => Err(ResolveFailure::TimedOut),
        Ok(Err(e)) => Err(ResolveFailure::Lookup(e)),
        Ok(Ok(addrs)) => Ok(addrs),
    }
}

/// Runs the futures concurrently in the current task (nothing is spawned) and returns their outputs in order.
pub(crate) async fn join_all<'a, T>(futures: Vec<BoxFuture<'a, T>>) -> Vec<T> {
    let mut running: Vec<Option<BoxFuture<'a, T>>> = futures.into_iter().map(Some).collect();
    let mut done: Vec<Option<T>> = running.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (slot, out) in running.iter_mut().zip(done.iter_mut()) {
            if let Some(future) = slot {
                match future.as_mut().poll(cx) {
                    Poll::Ready(value) => {
                        *out = Some(value);
                        *slot = None;
                    }
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    done.into_iter().flatten().collect()
}

/// The operating system's resolver (`getaddrinfo`), so the hosts file, the DNS client cache and whatever servers
/// the system uses (sing-box's DNS while the tunnel is up) all apply.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SystemResolver;

impl Resolve for SystemResolver {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        slot: Slot,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
        let host = host.to_owned();
        Box::pin(async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("qz-net-lookup".to_owned())
                .stack_size(256 * 1024)
                .spawn(move || {
                    // The thread keeps the slot until the operating system call has returned.
                    let _slot = slot;
                    let answer = blocking_lookup(&host);
                    // The receiver is gone when the caller dropped its future; the answer is simply discarded.
                    let _ = tx.send(answer);
                })
                .map_err(|_| LookupError::FAILED)?;
            rx.await.unwrap_or(Err(LookupError::FAILED))
        })
    }
}

fn blocking_lookup(host: &str) -> Result<Vec<IpAddr>, LookupError> {
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut out: Vec<IpAddr> = Vec::new();
            for ip in addrs.map(|a| a.ip()) {
                if out.len() >= MAX_LOOKUP_ADDRESSES {
                    break;
                }
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            Ok(out)
        }
        Err(e) => Err(LookupError {
            name: error_name(&e),
        }),
    }
}

/// Fixed name of a resolver error. On Windows, `getaddrinfo` failures surface as Windows Sockets error codes.
pub(crate) fn error_name(e: &io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(11001) => "HostNotFound", // WSAHOST_NOT_FOUND: NXDOMAIN
        Some(11002) => "TryAgain",     // WSATRY_AGAIN: server failure or no response
        Some(11003) => "NoRecovery",   // WSANO_RECOVERY
        Some(11004) => "NoData", // WSANO_DATA: the name exists without a record of the asked type
        Some(10060) => "TimedOut", // WSAETIMEDOUT
        Some(10050) => "NetworkDown", // WSAENETDOWN
        Some(10051) => "NetworkUnreachable",
        Some(10093) => "NotInitialised",
        _ => "SocketError",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_error_names() {
        let name = |code| error_name(&io::Error::from_raw_os_error(code));
        assert_eq!(name(11001), "HostNotFound");
        assert_eq!(name(11002), "TryAgain");
        assert_eq!(name(11004), "NoData");
        assert_eq!(name(10060), "TimedOut");
        assert_eq!(name(5), "SocketError");
        assert_eq!(
            error_name(&io::Error::new(io::ErrorKind::InvalidInput, "x")),
            "SocketError"
        );
    }
}

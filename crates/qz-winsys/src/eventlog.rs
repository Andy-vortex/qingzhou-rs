//! Push subscription to the Tcpip port-exhaustion events in the System log
//! (4266: no ephemeral UDP port left; 4231: no ephemeral TCP port left).
//!
//! Shape:
//! * [`TcpipSubscription::start`] subscribes (`EvtSubscribe`, push model, future events
//!   only) and returns an RAII handle. It talks to the Event Log service and can block
//!   if that service hangs, so call it from a dedicated thread or use
//!   [`TcpipSubscription::start_with_timeout`].
//! * [`TcpipSubscription::stop`] unsubscribes with a time budget. Dropping the handle
//!   unsubscribes without waiting at all (the `EvtClose` runs on a helper thread).
//! * The sink runs on the Event Log service's callback thread. The documentation says a
//!   running callback blocks delivery of further events, so the sink must only hand the
//!   notice off (for example, send it on a channel) and return.
//!
//! On each delivery the callback renders only the System `EventID` value; the event
//! handle itself belongs to the service, which closes it when the callback returns
//! ("Do not call EvtClose to close this handle", `EVT_SUBSCRIBE_CALLBACK`).
//!
//! Soundness of the context pointer: see the `registry` module. The context passed to
//! Windows is an integer token, so a callback that races with unsubscription can never
//! touch freed memory.
//!
//! Intended use: a single owner (one convergence task in the diagnostics crate) decides
//! when the subscription should exist and calls `start` / `stop` from one worker thread.

use std::ffi::c_void;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EVT_VARIANT, EvtClose, EvtCreateRenderContext,
    EvtRender, EvtRenderContextSystem, EvtRenderEventValues, EvtSubscribe,
    EvtSubscribeActionDeliver, EvtSubscribeActionError, EvtSubscribeToFutureEvents,
    EvtSystemEventID, EvtVarTypeUInt16,
};

use crate::error::{ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, Error, ErrorKind, Result};
use crate::registry::CallbackRegistry;
use crate::util::{run_with_timeout, wide};

/// Log channel the subscription reads.
pub const CHANNEL: &str = "System";
/// XPath query: Tcpip provider, event 4266 or 4231.
pub const QUERY: &str = "*[System[Provider[@Name='Tcpip'] and (EventID=4266 or EventID=4231)]]";
/// Tcpip event id: the system ran out of ephemeral UDP ports.
pub const EVENT_UDP_EXHAUSTED: u16 = 4266;
/// Tcpip event id: the system ran out of ephemeral TCP ports.
pub const EVENT_TCP_EXHAUSTED: u16 = 4231;

const ACTION_DELIVER: EVT_SUBSCRIBE_NOTIFY_ACTION = EvtSubscribeActionDeliver;
const ACTION_ERROR: EVT_SUBSCRIBE_NOTIFY_ACTION = EvtSubscribeActionError;

/// Largest render buffer the callback will allocate (64 KiB).
const MAX_RENDER_BYTES: u32 = 64 * 1024;

/// Which transport ran out of ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// UDP (event 4266).
    Udp,
    /// TCP (event 4231).
    Tcp,
}

impl Transport {
    /// The Tcpip event id for this transport.
    pub const fn event_id(self) -> u16 {
        match self {
            Self::Udp => EVENT_UDP_EXHAUSTED,
            Self::Tcp => EVENT_TCP_EXHAUSTED,
        }
    }

    /// Maps an event id back; `None` for any other id.
    pub const fn from_event_id(id: u16) -> Option<Self> {
        match id {
            EVENT_UDP_EXHAUSTED => Some(Self::Udp),
            EVENT_TCP_EXHAUSTED => Some(Self::Tcp),
            _ => None,
        }
    }
}

/// What the subscription delivers to the sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpipNotice {
    /// A matching event was written to the log.
    PortsExhausted(Transport),
    /// An event arrived but its id could not be rendered (Win32 error code).
    Unreadable {
        /// Win32 error code from `EvtCreateRenderContext` / `EvtRender`, or
        /// `ERROR_INVALID_DATA` if the rendered value had an unexpected shape.
        code: u32,
    },
    /// The service reported an error on the subscription (Win32 error code, for example
    /// when the Event Log service stops). The subscription may no longer deliver; the
    /// owner should stop it and start a new one later.
    SubscriptionError {
        /// Win32 error code passed in place of the event handle.
        code: u32,
    },
}

/// Result of [`TcpipSubscription::stop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// `EvtClose` returned success within the budget.
    Closed,
    /// `EvtClose` returned failure within the budget (the handle is gone either way).
    CloseFailed(Error),
    /// `EvtClose` did not return within the budget. It keeps running on a detached
    /// helper thread; the sink has already been dropped and will not be called again.
    Abandoned,
}

static SINKS: CallbackRegistry<TcpipNotice> = CallbackRegistry::new();

/// An `EVT_HANDLE` that is closed with `EvtClose` when dropped.
struct EvtHandle(EVT_HANDLE);

impl EvtHandle {
    /// Closes the handle and reports the result.
    fn close(self) -> Result<()> {
        let h = self.0;
        std::mem::forget(self);
        // SAFETY: `h` is a live handle returned by EvtSubscribe/EvtCreateRenderContext and
        // owned exclusively by this value; `forget` above ensures it is closed only once.
        if unsafe { EvtClose(h) } != 0 {
            Ok(())
        } else {
            // SAFETY: no preconditions; called right after the failing API.
            Err(Error::win32("EvtClose", unsafe { GetLastError() }))
        }
    }
}

impl Drop for EvtHandle {
    fn drop(&mut self) {
        // SAFETY: as in `close`; `Drop` runs at most once and `close` forgets `self`.
        unsafe { EvtClose(self.0) };
    }
}

/// A live subscription to the Tcpip port-exhaustion events.
pub struct TcpipSubscription {
    handle: Option<EvtHandle>,
    token: usize,
}

impl std::fmt::Debug for TcpipSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpipSubscription")
            .field("active", &self.handle.is_some())
            .finish()
    }
}

impl TcpipSubscription {
    /// Subscribes and starts delivering notices to `sink`.
    ///
    /// **Blocking**: performs an RPC to the Event Log service. Run it on a worker thread
    /// or use [`start_with_timeout`](Self::start_with_timeout).
    ///
    /// Errors: [`ErrorKind::AccessDenied`] if the account cannot read the System log,
    /// [`ErrorKind::NotFound`] if the channel is missing, other kinds from `EvtSubscribe`.
    pub fn start<F>(sink: F) -> Result<Self>
    where
        F: FnMut(TcpipNotice) + Send + 'static,
    {
        let token = SINKS.register(Box::new(sink));
        let channel = wide(CHANNEL);
        let query = wide(QUERY);
        // SAFETY: `channel` and `query` are NUL-terminated UTF-16 strings alive for the
        // call. Session, signal event and bookmark are NULL (local machine, push model,
        // no bookmark) as documented for these flags. The context is an integer token
        // that `on_event` only looks up and never dereferences; `on_event` matches
        // `EVT_SUBSCRIBE_CALLBACK`.
        let raw = unsafe {
            EvtSubscribe(
                0,
                ptr::null_mut(),
                channel.as_ptr(),
                query.as_ptr(),
                0,
                ptr::without_provenance::<c_void>(token),
                Some(on_event),
                EvtSubscribeToFutureEvents,
            )
        };
        if raw == 0 {
            // SAFETY: no preconditions; called right after the failing API.
            let code = unsafe { GetLastError() };
            SINKS.unregister(token);
            return Err(Error::win32("EvtSubscribe", code));
        }
        Ok(Self {
            handle: Some(EvtHandle(raw)),
            token,
        })
    }

    /// Like [`start`](Self::start), but gives up after `timeout`.
    ///
    /// On [`ErrorKind::TimedOut`] the attempt continues on a helper thread; if it later
    /// succeeds, the subscription it produced is dropped (and so closed) there.
    pub fn start_with_timeout<F>(sink: F, timeout: Duration) -> Result<Self>
    where
        F: FnMut(TcpipNotice) + Send + 'static,
    {
        run_with_timeout("qz-evt-subscribe", timeout, "EvtSubscribe", move || {
            Self::start(sink)
        })?
    }

    /// Unsubscribes, waiting at most `timeout` for `EvtClose`.
    ///
    /// The sink is dropped before `EvtClose` is called and is never called again after
    /// this returns (if a sink call was in progress on the service thread, this waits for
    /// it to return first, which is why sinks must be quick). Do not call this from
    /// inside the sink: it would then always end in [`StopOutcome::Abandoned`] or wait
    /// for the full timeout.
    pub fn stop(mut self, timeout: Duration) -> StopOutcome {
        let Some(handle) = self.handle.take() else {
            return StopOutcome::Closed;
        };
        SINKS.unregister(self.token);
        match run_with_timeout("qz-evt-close", timeout, "EvtClose", move || handle.close()) {
            Ok(Ok(())) => StopOutcome::Closed,
            Ok(Err(e)) => StopOutcome::CloseFailed(e),
            Err(e) if e.kind() == ErrorKind::TimedOut => StopOutcome::Abandoned,
            // The helper thread could not be spawned or died: nothing more can be done
            // without blocking this thread indefinitely.
            Err(e) => StopOutcome::CloseFailed(e),
        }
    }
}

impl Drop for TcpipSubscription {
    /// Unsubscribes without waiting: the sink is dropped here and `EvtClose` runs on a
    /// detached helper thread. If no thread can be created, `EvtClose` runs inline.
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        SINKS.unregister(self.token);
        // If the thread cannot be created, `spawn` drops the closure, and with it the
        // handle, on this thread: the close then happens inline.
        let _ = std::thread::Builder::new()
            .name("qz-evt-close".to_owned())
            .spawn(move || drop(handle));
    }
}

/// `EVT_SUBSCRIBE_CALLBACK`. Runs on a thread owned by the Event Log client.
///
/// # Safety
///
/// For `EvtSubscribeActionDeliver`, `event` must be a valid event handle for the
/// duration of the call, as the service guarantees. Other actions do not use it as a
/// handle. `context` is only compared as an integer.
unsafe extern "system" fn on_event(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    let token = context.addr();
    // Nothing below should panic, but a panic must never unwind into the system.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let notice = match action {
            // SAFETY: for EvtSubscribeActionDeliver, `event` is the callback's event handle,
            // valid until this callback returns; it is used only within this call.
            ACTION_DELIVER => match unsafe { render_event_id(event) } {
                Ok(id) => match Transport::from_event_id(id) {
                    Some(t) => TcpipNotice::PortsExhausted(t),
                    None => return,
                },
                Err(code) => TcpipNotice::Unreadable { code },
            },
            // "If the Action parameter is EvtSubscribeActionError, cast Event to a DWORD
            // to access the Win32 error code." Truncation to 32 bits is the documented
            // conversion.
            ACTION_ERROR => TcpipNotice::SubscriptionError { code: event as u32 },
            _ => return,
        };
        SINKS.dispatch(token, notice);
    }));
    // "The service ignores the return code that you return."
    0
}

/// Reads the System `EventID` of `event`.
///
/// # Safety
///
/// `event` must be the event handle passed to the currently running subscription
/// callback (valid only for the duration of that callback).
unsafe fn render_event_id(event: EVT_HANDLE) -> std::result::Result<u16, u32> {
    // SAFETY: with EvtRenderContextSystem, ValuePaths must be NULL and the count 0
    // (EvtCreateRenderContext docs). The returned handle is owned by `EvtHandle`.
    let ctx = unsafe { EvtCreateRenderContext(0, ptr::null(), EvtRenderContextSystem) };
    if ctx == 0 {
        // SAFETY: no preconditions.
        return Err(unsafe { GetLastError() });
    }
    let ctx = EvtHandle(ctx);
    // The system context yields EvtSystemPropertyIdEND (18) variants plus the strings
    // they point to; 1 KiB usually suffices, otherwise the API reports the size.
    let mut buf: Vec<EVT_VARIANT> = vec![EVT_VARIANT::default(); 64];
    for _ in 0..2 {
        let bytes = u32::try_from(buf.len() * size_of::<EVT_VARIANT>()).unwrap_or(u32::MAX);
        let mut used = 0u32;
        let mut count = 0u32;
        // SAFETY: `ctx` is a live render context and `event` is the callback's event
        // handle, valid for the duration of the callback (EVT_SUBSCRIBE_CALLBACK docs).
        // `buf` is a writable, 8-byte-aligned buffer of exactly `bytes` bytes; `used` and
        // `count` are valid out-pointers.
        let ok = unsafe {
            EvtRender(
                ctx.0,
                event,
                EvtRenderEventValues,
                bytes,
                buf.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        };
        if ok != 0 {
            let index = EvtSystemEventID as usize;
            if (count as usize) <= index || buf.len() <= index {
                return Err(ERROR_INVALID_DATA);
            }
            let value = buf[index];
            if value.Type != EvtVarTypeUInt16 as u32 {
                return Err(ERROR_INVALID_DATA);
            }
            // SAFETY: `Type` says the active union member is `UInt16Val`; any bit pattern
            // is a valid u16 in any case.
            return Ok(unsafe { value.Anonymous.UInt16Val });
        }
        // SAFETY: no preconditions; called right after the failing API.
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER || used == 0 || used > MAX_RENDER_BYTES {
            return Err(code);
        }
        buf = vec![EVT_VARIANT::default(); (used as usize).div_ceil(size_of::<EVT_VARIANT>())];
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_round_trip() {
        assert_eq!(Transport::from_event_id(4266), Some(Transport::Udp));
        assert_eq!(Transport::from_event_id(4231), Some(Transport::Tcp));
        assert_eq!(Transport::from_event_id(4227), None);
        assert_eq!(Transport::Udp.event_id(), 4266);
        assert_eq!(Transport::Tcp.event_id(), 4231);
    }

    #[test]
    fn query_names_both_events() {
        assert!(QUERY.contains("Provider[@Name='Tcpip']"));
        assert!(QUERY.contains("EventID=4266"));
        assert!(QUERY.contains("EventID=4231"));
    }

    #[test]
    fn variant_layout() {
        assert_eq!(size_of::<EVT_VARIANT>(), 16);
        assert_eq!(std::mem::align_of::<EVT_VARIANT>(), 8);
    }

    #[test]
    fn callback_ignores_unknown_token_and_actions() {
        // Unknown token: nothing registered, so nothing happens; must not crash.
        // SAFETY: the error action never touches the event handle; token 0 is unused.
        unsafe { on_event(EvtSubscribeActionError, ptr::null(), 5) };
        // SAFETY: unknown action values return before touching the handle.
        unsafe { on_event(77, ptr::null(), 0) };
    }

    #[test]
    fn callback_delivers_error_notices_to_registered_sink() {
        let (tx, rx) = std::sync::mpsc::channel();
        let token = SINKS.register(Box::new(move |n| {
            let _ = tx.send(n);
        }));
        // SAFETY: the error action only reinterprets the handle value as a code.
        unsafe {
            on_event(
                EvtSubscribeActionError,
                ptr::without_provenance(token),
                15011,
            )
        };
        assert_eq!(
            rx.try_recv().unwrap(),
            TcpipNotice::SubscriptionError { code: 15011 }
        );
        SINKS.unregister(token);
        // SAFETY: as above.
        unsafe { on_event(EvtSubscribeActionError, ptr::without_provenance(token), 1) };
        assert!(rx.try_recv().is_err());
    }
}

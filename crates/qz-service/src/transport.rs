//! One interface connection: handshake, request dispatch with per-connection limits, and the
//! bounded outgoing queue (see [`crate::broadcast`]).
//!
//! Order of checks for every frame: protocol decoding and validation (`ClientMessage::from_json`),
//! then the rate limit and the in-flight limit, then authorization ([`crate::auth`]), then the
//! request itself.

use std::sync::Arc;
use std::time::Instant;

use qz_proto::{ClientMessage, ErrorCode, ErrorInfo, ServerMessage, ServiceInfo, accept_hello};
use qz_winsvc::pipe::{PipeError, ServerConnection};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::auth::Caller;
use crate::broadcast::{ClientSlot, Payload, encode};
use crate::hub::Hub;
use crate::text;

/// An alert raised at startup waits for the first interface at most this long; it is handed
/// to the first interface that connects and then dropped.
const STICKY_ALERT_MS: i64 = 24 * 3600 * 1000;

/// Token bucket for requests on one connection.
struct RateLimit {
    tokens: f64,
    burst: f64,
    per_second: f64,
    last: Instant,
}

impl RateLimit {
    fn new(per_second: u32, burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            burst: f64::from(burst),
            per_second: f64::from(per_second),
            last: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn payload_text(frame: &[u8]) -> Option<Zeroizing<String>> {
    std::str::from_utf8(frame)
        .ok()
        .map(|s| Zeroizing::new(s.to_owned()))
}

async fn send_now(conn: &mut ServerConnection, message: &ServerMessage) -> bool {
    match encode(message) {
        Some(p) => conn.send(&p).await.is_ok(),
        None => false,
    }
}

fn failure(id: Option<qz_proto::RequestId>, error: ErrorInfo) -> Option<Payload> {
    encode(&ServerMessage::Failure { id, error })
}

/// Serves one connected client until it leaves, misbehaves, falls behind or the service stops.
pub(crate) async fn serve(hub: Arc<Hub>, mut conn: ServerConnection) {
    let identity = match &hub.cfg.identity {
        Some(hook) => (hook.0)(conn.client().clone()),
        None => conn.client().clone(),
    };
    let caller = Caller {
        sid: identity.user.to_sddl(),
        elevated: identity.elevated,
    };
    let info = ServiceInfo {
        service_version: hub.cfg.service_version.clone(),
        sing_box_version: hub.sing_box_version.clone(),
    };
    // Handshake: the first frame must be a valid hello.
    let first = match conn.recv().await {
        Ok(Some(frame)) => frame,
        _ => return,
    };
    let Some(text) = payload_text(&first) else {
        let _ = send_now(
            &mut conn,
            &ServerMessage::Failure {
                id: None,
                error: ErrorInfo::new(ErrorCode::BadFrame),
            },
        )
        .await;
        return;
    };
    drop(first);
    match ClientMessage::from_json(&text) {
        Ok(ClientMessage::Hello(hello)) => match accept_hello(&hello, &info) {
            Ok(welcome) => {
                if !send_now(&mut conn, &ServerMessage::Welcome(welcome)).await {
                    return;
                }
            }
            Err(rejected) => {
                let _ = send_now(&mut conn, &ServerMessage::Rejected(*rejected)).await;
                return;
            }
        },
        Ok(ClientMessage::Request { id, .. }) => {
            let _ = send_now(
                &mut conn,
                &ServerMessage::Failure {
                    id: Some(id),
                    error: ErrorInfo::with_message(
                        ErrorCode::HandshakeRequired,
                        text::HANDSHAKE_FIRST,
                    ),
                },
            )
            .await;
            return;
        }
        Err(e) => {
            let mut error = e.to_error_info();
            if error.code != ErrorCode::VersionMismatch {
                error =
                    ErrorInfo::with_message(ErrorCode::HandshakeRequired, text::HANDSHAKE_FIRST)
                        .detail(error.detail.unwrap_or_default());
            }
            let _ = send_now(
                &mut conn,
                &ServerMessage::Failure {
                    id: e.request_id,
                    error,
                },
            )
            .await;
            return;
        }
    }
    drop(text);

    let limits = hub.cfg.clients.clone();
    let (tx, mut rx) = mpsc::channel::<Payload>(limits.queue.max(1));
    let kill = CancellationToken::new();
    let slot = ClientSlot {
        id: hub.clients.next_id(),
        caller: caller.clone(),
        told: Arc::new(std::sync::Mutex::new(Some(hub.access.info(&caller)))),
        tx,
        kill: kill.clone(),
        danger_seen: Arc::default(),
    };
    hub.clients.add(slot.clone());
    // A new client starts from the current state.
    let status = qz_proto::Event::Status {
        snapshot: Box::new(hub.status()),
    };
    if let Some(event) = crate::auth::visible_event(hub.access.level(&caller), &status)
        && let Some(p) = encode(&ServerMessage::Event { event })
    {
        let _ = slot.push(p);
    }
    // A kept alert is shown to every interface that connects, and counts as handed over (and
    // is dropped) only once one of them sends a valid request: an interface that goes away
    // right after the handshake (for example because its version does not match) does not
    // take it with it.
    let mut owes_sticky: Option<i64> = None;
    // Whether this connection has read the status yet (see `Hub::resend_danger`).
    let synced = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Guests neither see nor take it.
    let sticky = if hub.access.level(&caller) == qz_proto::AccessLevel::Full {
        crate::util::lock(&hub.sticky_alert).clone()
    } else {
        None
    };
    if let Some((at, alert)) = sticky {
        if hub.now_ms().saturating_sub(at) < STICKY_ALERT_MS {
            if let Some(p) = encode(&ServerMessage::Event {
                event: qz_proto::Event::Alert { alert },
            }) {
                let _ = slot.push(p);
                owes_sticky = Some(at);
            }
        } else {
            *crate::util::lock(&hub.sticky_alert) = None;
        }
    }

    let in_flight = Arc::new(Semaphore::new(limits.max_in_flight.max(1)));
    let mut rate = RateLimit::new(limits.requests_per_second, limits.request_burst);
    let shutdown = conn.shutdown_token().clone();
    loop {
        tokio::select! {
            biased;
            () = kill.cancelled() => break,
            () = shutdown.cancelled() => break,
            out = rx.recv() => {
                let Some(payload) = out else { break };
                let sent = tokio::select! {
                    r = conn.send(&payload) => r.is_ok(),
                    () = kill.cancelled() => false,
                };
                if !sent {
                    break;
                }
            }
            frame = conn.recv() => {
                let frame = match frame {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break,
                    Err(PipeError::Frame(_)) => {
                        if let Some(p) = failure(None, ErrorInfo::new(ErrorCode::BadFrame)) {
                            let _ = conn.send(&p).await;
                        }
                        break;
                    }
                    Err(_) => break,
                };
                let Some(text) = payload_text(&frame) else {
                    if let Some(p) = failure(None, ErrorInfo::new(ErrorCode::BadFrame)) {
                        slot.push(p);
                    }
                    continue;
                };
                drop(frame);
                let message = ClientMessage::from_json(&text);
                drop(text);
                let (id, request) = match message {
                    Ok(ClientMessage::Request { id, request }) => (id, request),
                    Ok(ClientMessage::Hello(_)) => {
                        if let Some(p) = failure(None, ErrorInfo::new(ErrorCode::InvalidArgument).detail("hello already received")) {
                            slot.push(p);
                        }
                        continue;
                    }
                    Err(e) => {
                        if let Some(p) = encode(&e.to_failure()) {
                            slot.push(p);
                        }
                        continue;
                    }
                };
                if let Some(at) = owes_sticky.take()
                    && hub.access.level(&caller) == qz_proto::AccessLevel::Full
                {
                    let mut kept = crate::util::lock(&hub.sticky_alert);
                    if kept.as_ref().is_some_and(|(t, _)| *t == at) {
                        *kept = None;
                    }
                }
                // Liveness checks are answered at once, outside every limit, so that a busy
                // service (connecting, exporting) still answers them promptly.
                if request == qz_proto::Request::Ping {
                    if let Some(p) = encode(&ServerMessage::Response { id, response: qz_proto::Response::Pong }) {
                        slot.push(p);
                    }
                    continue;
                }
                if !rate.take() {
                    if let Some(p) = failure(Some(id), ErrorInfo::with_message(ErrorCode::Busy, text::TOO_MANY_REQUESTS)) {
                        slot.push(p);
                    }
                    continue;
                }
                let Ok(permit) = in_flight.clone().try_acquire_owned() else {
                    if let Some(p) = failure(Some(id), ErrorInfo::with_message(ErrorCode::Busy, text::TOO_MANY_REQUESTS)) {
                        slot.push(p);
                    }
                    continue;
                };
                if let Err(error) = hub.access.authorize(&caller, &request) {
                    if let Some(p) = failure(Some(id), error) {
                        slot.push(p);
                    }
                    continue;
                }
                // The first status a full-access interface reads completes its sync: a danger alert
                // that still holds is then sent to it alone, once.
                let first_sync = request == qz_proto::Request::GetStatus
                    && hub.access.level(&caller) == qz_proto::AccessLevel::Full
                    && !synced.swap(true, std::sync::atomic::Ordering::SeqCst);
                let claim = crate::auth::claim_of(&request);
                let hub = hub.clone();
                let slot = slot.clone();
                let caller = caller.clone();
                tokio::spawn(async move {
                    let answer = hub.handle(request, &caller).await;
                    // Only a request that succeeded can make its account the manager.
                    // If recording fails, the request itself still succeeded; the record is
                    // tried again with the next one.
                    if answer.is_ok() && let Ok(true) = hub.access.succeeded(&caller, claim) {
                        // A backup or a pending restore belongs to the access it was made under:
                        // when this account became the manager where there was none, what it
                        // made itself stays; a take-over drops everything.
                        let mut held = crate::util::lock(&hub.backups);
                        match claim {
                            crate::auth::Claim::TakeOver => held.clear(),
                            _ => held.keep_only(&caller.sid),
                        }
                        drop(held);
                        hub.access_changed();
                    }
                    drop(permit);
                    let message = match answer {
                        Ok(response) => ServerMessage::Response { id, response },
                        Err(error) => ServerMessage::Failure { id: Some(id), error },
                    };
                    let payload = encode(&message).or_else(|| {
                        failure(Some(id), ErrorInfo::new(ErrorCode::Internal))
                    });
                    if let Some(p) = payload {
                        slot.push(p);
                    }
                    if first_sync {
                        hub.resend_danger(&slot);
                    }
                });
            }
        }
    }
    hub.clients.remove(slot.id);
}

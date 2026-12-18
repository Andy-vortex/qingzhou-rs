//! One established link: open the pipe (verifying the server), run the handshake, then
//! correlate requests with answers and pass pushed events on.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use qz_proto::limits::HEADER_LEN;
use qz_proto::{
    ClientMessage, ErrorInfo, Event, Hello, InboundErrorKind, MAX_FRAME_LEN, PROTOCOL_VERSION,
    Request, RequestId, Response, ServerMessage, Welcome, Zeroizing, check_welcome,
};
use qz_winsvc::pipe::{
    ClientConnection, ConnectionLimits, LengthPrefixed, PipeClientConfig, ServerPolicy, connect,
};
use tokio::sync::{Notify, mpsc, oneshot};

use super::{RequestError, ShellErrorCode};
use crate::link::AttemptFailure;

/// Outgoing frames waiting for the writer.
const OUTGOING_QUEUE: usize = 64;
/// Events waiting for the shell; the writer pauses when this is full.
const EVENT_QUEUE: usize = 1024;

/// How to reach the service.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// Full pipe name, `\\.\pipe\…`.
    pub pipe_name: String,
    /// Which pipe owners are trusted (SYSTEM or Administrators for the real service).
    pub policy: ServerPolicy,
    /// How long to keep retrying while every pipe instance is busy.
    pub connect_timeout: Duration,
    /// How long the service has to answer the hello.
    pub handshake_timeout: Duration,
    /// Limit for finishing a started frame and for each write.
    pub io_timeout: Duration,
    /// Sent in the hello, for the service's diagnostics.
    pub client_version: String,
    /// After this long without a frame sent, or without a frame received, the shell sends a
    /// `ping`. Must stay well below the service's idle timeout for clients (90 s), which counts
    /// only frames the shell sends.
    pub heartbeat_interval: Duration,
    /// A `ping` not answered within this is taken as a broken link.
    pub heartbeat_timeout: Duration,
    /// Limit for each request the shell makes for itself after (re)connecting.
    pub sync_timeout: Duration,
}

impl LinkConfig {
    /// Configuration for the installed service.
    pub fn service(client_version: impl Into<String>) -> std::io::Result<Self> {
        Ok(Self {
            pipe_name: super::SERVICE_PIPE_NAME.to_owned(),
            policy: ServerPolicy::privileged()?,
            connect_timeout: Duration::from_secs(2),
            handshake_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(10),
            client_version: client_version.into(),
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: super::request_timeout(&Request::Ping),
            sync_timeout: super::request_timeout(&Request::GetStatus),
        })
    }
}

/// What a waiting request receives.
enum Reply {
    Answer(Response),
    Failure(ErrorInfo),
    /// A frame carried this request's id but could not be understood.
    Unreadable,
}

struct Pending {
    open: bool,
    next_id: u32,
    waiting: HashMap<u32, oneshot::Sender<Reply>>,
}

struct Shared {
    pending: Mutex<Pending>,
    /// When a frame was last sent and last received.
    traffic: Mutex<Traffic>,
    /// Asks the reader/writer task to hang up.
    hang_up: Notify,
}

#[derive(Debug, Clone, Copy)]
struct Traffic {
    sent: tokio::time::Instant,
    received: tokio::time::Instant,
}

impl Shared {
    fn traffic(&self) -> MutexGuard<'_, Traffic> {
        self.traffic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn sent(&self) {
        self.traffic().sent = tokio::time::Instant::now();
    }

    fn received(&self) {
        self.traffic().received = tokio::time::Instant::now();
    }

    /// The older of the last send and the last receive.
    fn quiet_since(&self) -> tokio::time::Instant {
        let traffic = *self.traffic();
        traffic.sent.min(traffic.received)
    }

    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reserves an id for a new request, or `None` when the link is closed.
    fn register(&self, reply: oneshot::Sender<Reply>) -> Option<u32> {
        let mut pending = self.lock();
        if !pending.open {
            return None;
        }
        let mut id = pending.next_id;
        while pending.waiting.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        pending.next_id = id.wrapping_add(1);
        pending.waiting.insert(id, reply);
        Some(id)
    }

    fn forget(&self, id: u32) {
        self.lock().waiting.remove(&id);
    }

    fn resolve(&self, id: u32, reply: Reply) {
        match self.lock().waiting.remove(&id) {
            // The requester may have timed out already; nothing to do then.
            Some(waiter) => {
                let _ = waiter.send(reply);
            }
            None => log::debug!("answer for unknown or expired request {id}"),
        }
    }

    /// Ends every waiting request; their callers see the link as unavailable.
    fn close(&self) {
        let mut pending = self.lock();
        pending.open = false;
        pending.waiting.clear();
    }

    #[cfg(test)]
    fn is_open(&self) -> bool {
        self.lock().open
    }
}

/// An established link. Dropping it closes the pipe.
pub struct Session {
    out: mpsc::Sender<Zeroizing<Vec<u8>>>,
    shared: Arc<Shared>,
    welcome: Welcome,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("service_version", &self.welcome.service_version)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn service_version(&self) -> &str {
        &self.welcome.service_version
    }

    #[cfg(test)]
    pub fn is_open(&self) -> bool {
        self.shared.is_open()
    }

    /// The older of "last frame sent" and "last frame received". The heartbeat is due when
    /// either direction has been quiet for the interval: a quiet receive side may mean a hung
    /// service; a quiet send side would let the service's idle timeout drop us even while it
    /// keeps sending events.
    pub fn quiet_since(&self) -> tokio::time::Instant {
        self.shared.quiet_since()
    }

    /// Hangs up: the pipe is closed and every waiting request ends as unavailable, even while
    /// other holders of this session still exist.
    pub fn close(&self) {
        self.shared.hang_up.notify_one();
    }

    /// Sends one request and waits for its answer, at most `limit`.
    pub async fn request(
        &self,
        request: Request,
        limit: Duration,
    ) -> Result<Response, RequestError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let Some(id) = self.shared.register(reply_tx) else {
            return Err(RequestError::shell(ShellErrorCode::ServiceUnavailable));
        };
        let message = ClientMessage::Request {
            id: RequestId(id),
            request,
        };
        // Validates against the protocol limits before anything is sent.
        let frame = match message.to_frame() {
            Ok(frame) => frame,
            Err(error) => {
                self.shared.forget(id);
                log::info!("request refused before sending: {error}");
                return Err(RequestError::shell(ShellErrorCode::InvalidRequest));
            }
        };
        let ClientMessage::Request { request, .. } = message else {
            self.shared.forget(id);
            return Err(RequestError::shell(ShellErrorCode::InvalidRequest));
        };
        if self.out.send(frame).await.is_err() {
            self.shared.forget(id);
            return Err(RequestError::shell(ShellErrorCode::ServiceUnavailable));
        }
        // Bound to a local so the timer and receiver are dropped here, at the end of this
        // statement, in every edition (not after `request` as a tail temporary).
        let reply = tokio::time::timeout(limit, reply_rx).await;
        match reply {
            Err(_) => {
                self.shared.forget(id);
                Err(RequestError::shell(ShellErrorCode::Timeout))
            }
            Ok(Err(_)) => Err(RequestError::shell(ShellErrorCode::ServiceUnavailable)),
            Ok(Ok(Reply::Failure(error))) => Err(RequestError::Service { error }),
            Ok(Ok(Reply::Unreadable)) => {
                Err(RequestError::shell(ShellErrorCode::IncompatibleService))
            }
            Ok(Ok(Reply::Answer(response))) => {
                if response.answers(&request) {
                    Ok(response)
                } else {
                    log::warn!("service answered with an unexpected response type");
                    Err(RequestError::shell(ShellErrorCode::IncompatibleService))
                }
            }
        }
    }
}

/// Connects, verifies the server, performs the handshake and starts the reader/writer task.
/// Must run inside a Tokio runtime with I/O enabled.
pub async fn open(config: &LinkConfig) -> Result<(Session, mpsc::Receiver<Event>), AttemptFailure> {
    let client = PipeClientConfig {
        name: config.pipe_name.clone(),
        policy: config.policy.clone(),
        connect_timeout: config.connect_timeout,
        limits: ConnectionLimits {
            max_frame_len: MAX_FRAME_LEN,
            // Events can be far apart; a dead service shows up as a broken pipe instead.
            idle_timeout: None,
            io_timeout: config.io_timeout,
        },
    };
    let connecting = connect(&client, Arc::new(LengthPrefixed));
    let mut conn =
        match tokio::time::timeout(config.connect_timeout + config.io_timeout, connecting).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(error)) => {
                log::debug!("pipe connect failed: {error}");
                return Err(AttemptFailure::Unavailable);
            }
            Err(_) => return Err(AttemptFailure::Unavailable),
        };

    let hello = ClientMessage::Hello(Hello {
        protocol: PROTOCOL_VERSION,
        client_version: config.client_version.clone(),
    })
    .to_frame()
    .map_err(|error| {
        log::error!("hello could not be encoded: {error}");
        AttemptFailure::Unavailable
    })?;
    if let Err(error) = conn.send(payload(&hello)).await {
        log::debug!("sending hello failed: {error}");
        return Err(AttemptFailure::Unavailable);
    }
    let first = match tokio::time::timeout(config.handshake_timeout, conn.recv()).await {
        Ok(Ok(Some(frame))) => frame,
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return Err(AttemptFailure::Unavailable),
    };
    let welcome = match std::str::from_utf8(&first)
        .ok()
        .map(ServerMessage::from_json)
    {
        Some(Ok(ServerMessage::Welcome(welcome))) => match check_welcome(&welcome) {
            Ok(_) => welcome,
            Err(mismatch) => {
                log::warn!("{mismatch}");
                return Err(AttemptFailure::Incompatible {
                    service_version: Some(welcome.service_version),
                });
            }
        },
        Some(Ok(ServerMessage::Rejected(rejected))) => {
            log::warn!("service refused the handshake: {:?}", rejected.error.code);
            return Err(AttemptFailure::Incompatible {
                service_version: Some(rejected.service_version),
            });
        }
        _ => {
            log::warn!("service sent something other than a handshake answer");
            return Err(AttemptFailure::Incompatible {
                service_version: None,
            });
        }
    };

    let shared = Arc::new(Shared {
        pending: Mutex::new(Pending {
            open: true,
            next_id: 1,
            waiting: HashMap::new(),
        }),
        traffic: Mutex::new(Traffic {
            sent: tokio::time::Instant::now(),
            received: tokio::time::Instant::now(),
        }),
        hang_up: Notify::new(),
    });
    let (out_tx, out_rx) = mpsc::channel(OUTGOING_QUEUE);
    let (event_tx, event_rx) = mpsc::channel(EVENT_QUEUE);
    tokio::spawn(pump(conn, out_rx, shared.clone(), event_tx));
    Ok((
        Session {
            out: out_tx,
            shared,
            welcome,
        },
        event_rx,
    ))
}

/// The frame without its length header (the transport adds its own).
fn payload(frame: &[u8]) -> &[u8] {
    frame.get(HEADER_LEN..).unwrap_or_default()
}

/// Owns the connection: writes queued frames, reads and dispatches incoming ones. Ends when
/// the pipe breaks, the session is dropped, or the event receiver is gone.
async fn pump(
    mut conn: ClientConnection,
    mut out: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    shared: Arc<Shared>,
    events: mpsc::Sender<Event>,
) {
    loop {
        tokio::select! {
            frame = out.recv() => {
                let Some(frame) = frame else { break };
                // Not cancelled once started: the select only picks this branch, the send
                // itself runs to completion.
                if let Err(error) = conn.send(payload(&frame)).await {
                    log::info!("pipe write failed: {error}");
                    break;
                }
                shared.sent();
            }
            _ = shared.hang_up.notified() => break,
            inbound = conn.recv() => match inbound {
                Ok(Some(bytes)) => {
                    shared.received();
                    if !dispatch(&bytes, &shared, &events).await {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    log::info!("pipe read failed: {error}");
                    break;
                }
            }
        }
    }
    shared.close();
    log::info!("service link closed");
}

/// Handles one incoming frame. Returns false when nobody listens for events any more.
async fn dispatch(bytes: &[u8], shared: &Shared, events: &mpsc::Sender<Event>) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        log::warn!("service frame is not UTF-8; skipped");
        return true;
    };
    match ServerMessage::from_json(text) {
        Ok(ServerMessage::Response { id, response }) => {
            shared.resolve(id.0, Reply::Answer(response))
        }
        Ok(ServerMessage::Failure {
            id: Some(id),
            error,
        }) => shared.resolve(id.0, Reply::Failure(error)),
        Ok(ServerMessage::Failure { id: None, error }) => {
            log::warn!(
                "service reported a failure without request id: {:?}",
                error.code
            );
        }
        Ok(ServerMessage::Event { event }) => return events.send(event).await.is_ok(),
        Ok(ServerMessage::Welcome(_) | ServerMessage::Rejected(_)) => {
            log::warn!("unexpected handshake message after the handshake");
        }
        Err(error) if error.kind == InboundErrorKind::UnsupportedEvent => {
            log::debug!("skipped an event type this shell does not know");
        }
        Err(error) => {
            log::warn!("unreadable service message: {error}");
            if let Some(id) = error.request_id {
                shared.resolve(id.0, Reply::Unreadable);
            }
        }
    }
    true
}

//! Connected interfaces and the events pushed to them.
//!
//! Each client gets a bounded queue. Events are put in with `try_send`: when a client's queue is
//! full (it stopped reading, or reads too slowly), the client is disconnected instead of letting
//! the queue grow without bound. Answers to requests go through the same queue and follow the
//! same rule.
//!
//! What a client may see is decided by [`crate::auth::visible_event`] for every event and every
//! client at the moment it is sent, so a change of access applies at once.

use std::sync::Arc;
use std::sync::Mutex;

use qz_proto::{AccessInfo, AccessLevel, Event, ServerMessage};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::auth::{Access, Caller, visible_event};
use crate::util::lock;

/// An encoded message payload (the frame without its length header).
pub(crate) type Payload = Arc<Vec<u8>>;

/// Validates and encodes a server message as a frame payload.
pub(crate) fn encode(message: &ServerMessage) -> Option<Payload> {
    let frame = message.to_frame().ok()?;
    let payload = frame.get(qz_proto::limits::HEADER_LEN..)?;
    Some(Arc::new(payload.to_vec()))
}

/// One connected, handshaken client.
#[derive(Debug, Clone)]
pub(crate) struct ClientSlot {
    pub id: u64,
    pub caller: Caller,
    /// The access this connection was last told about.
    pub told: Arc<Mutex<Option<AccessInfo>>>,
    pub tx: mpsc::Sender<Payload>,
    pub kill: CancellationToken,
    /// The last danger alert pushed to this connection (broadcast or re-sent), so that it is
    /// never pushed twice.
    pub danger_seen: Arc<Mutex<Option<qz_proto::Alert>>>,
}

impl ClientSlot {
    /// Queues a payload; a full or closed queue disconnects the client.
    pub fn push(&self, payload: Payload) -> bool {
        if self.tx.try_send(payload).is_ok() {
            true
        } else {
            self.kill.cancel();
            false
        }
    }
}

/// The set of connected clients.
#[derive(Debug)]
pub(crate) struct Broadcaster {
    clients: Mutex<Vec<ClientSlot>>,
    next_id: Mutex<u64>,
    access: Arc<Access>,
}

impl Broadcaster {
    pub fn new(access: Arc<Access>) -> Self {
        Self {
            clients: Mutex::new(Vec::new()),
            next_id: Mutex::new(0),
            access,
        }
    }

    pub fn next_id(&self) -> u64 {
        let mut n = lock(&self.next_id);
        *n += 1;
        *n
    }

    pub fn add(&self, slot: ClientSlot) {
        lock(&self.clients).push(slot);
    }

    pub fn remove(&self, id: u64) {
        lock(&self.clients).retain(|c| c.id != id);
    }

    pub fn count(&self) -> usize {
        lock(&self.clients).len()
    }

    /// Tells every connection whose access changed since it was last told, with its own
    /// access (through the same filter as every other event).
    pub fn access_changed(&self) {
        let mut clients = lock(&self.clients);
        clients.retain(|c| {
            let info = self.access.info(&c.caller);
            let mut told = lock(&c.told);
            if told.as_ref() == Some(&info) {
                return true;
            }
            *told = Some(info);
            let event = Event::AccessChanged { access: info };
            match visible_event(info.level, &event)
                .and_then(|e| encode(&ServerMessage::Event { event: e }))
            {
                Some(p) => c.push(p),
                None => true,
            }
        });
    }

    /// Sends an event to every client, as much of it as each may see. Clients that cannot take
    /// it are disconnected.
    pub fn event(&self, event: Event) {
        let mut cache: Vec<(AccessLevel, Option<Payload>)> = Vec::new();
        let mut clients = lock(&self.clients);
        clients.retain(|c| {
            let level = self.access.level(&c.caller);
            let payload = match cache.iter().find(|(l, _)| *l == level) {
                Some((_, p)) => p.clone(),
                None => {
                    let p = visible_event(level, &event)
                        .and_then(|e| encode(&ServerMessage::Event { event: e }));
                    cache.push((level, p.clone()));
                    p
                }
            };
            let Some(p) = payload else {
                return true;
            };
            if let Event::Alert { alert } = &event
                && alert.level == qz_proto::Level::Danger
            {
                let mut seen = lock(&c.danger_seen);
                if seen.as_ref() == Some(alert) {
                    return true;
                }
                *seen = Some(alert.clone());
            }
            c.push(p)
        });
    }
}

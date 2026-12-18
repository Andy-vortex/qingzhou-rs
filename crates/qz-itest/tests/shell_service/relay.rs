//! A relay between the interface and the real service: a pipe server of its own (owned by the
//! test user, random name) that opens one connection to the service for every interface
//! connection and forwards frames unchanged in both directions.
//!
//! It only steps in when a scenario asks it to: rewriting the protocol version of a handshake,
//! swallowing what the service sends, or pushing an extra raw frame to the interface. It also
//! counts what goes by, so scenarios can see pings and pongs.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qz_proto::{ClientMessage, ServerMessage};
use qz_winsvc::pipe::security::CLIENT_ACCESS_MASK;
use qz_winsvc::pipe::{
    ConnectionLimits, LengthPrefixed, PipeClientConfig, PipeSecurity, PipeServer, PipeServerConfig,
    ServerConnection, ServerPolicy, connect,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::support::me;

/// Largest payload the relay itself handles; above the protocol limit, so it can hand the
/// interface a frame the protocol forbids.
pub const RELAY_FRAME_LEN: usize = 2 * qz_proto::MAX_FRAME_LEN;

#[derive(Default)]
pub struct Control {
    /// Interface handshakes seen.
    pub hellos: AtomicUsize,
    /// Pings sent by the interface.
    pub pings: AtomicUsize,
    /// Pongs sent by the service.
    pub pongs: AtomicUsize,
    /// Drop every frame the service sends from now on.
    pub mute_service: AtomicBool,
    /// Rewrite the service's welcome to claim the next major protocol version.
    pub future_welcome: AtomicBool,
    /// Rewrite the interface's hello to claim the next major protocol version.
    pub future_hello: AtomicBool,
    /// Rewrite the interface's hello to claim the next minor protocol version.
    pub newer_minor_hello: AtomicBool,
    /// Rewrite the service's welcome to claim a minor version above the one offered.
    pub newer_minor_welcome: AtomicBool,
    /// Senders for extra frames, one per open interface connection.
    inject: Mutex<Vec<mpsc::UnboundedSender<Vec<u8>>>>,
}

pub struct Relay {
    pub name: String,
    pub ctl: Arc<Control>,
    shutdown: CancellationToken,
}

impl Relay {
    pub fn start(service_pipe: &str) -> Relay {
        let name = format!(
            r"\\.\pipe\qz-itest-relay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let sid = me();
        let config = PipeServerConfig {
            name: name.clone(),
            security: PipeSecurity::Sddl(format!(
                "O:{sid}D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})(A;;0x{CLIENT_ACCESS_MASK:x};;;IU)S:(ML;;NW;;;ME)"
            )),
            max_connections: 8,
            limits: ConnectionLimits {
                max_frame_len: RELAY_FRAME_LEN,
                idle_timeout: None,
                io_timeout: Duration::from_secs(10),
            },
            handshake_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_millis(200),
        };
        let server = PipeServer::bind(config, Arc::new(LengthPrefixed)).unwrap();
        let ctl = Arc::new(Control::default());
        let shutdown = CancellationToken::new();
        let (handler_ctl, target) = (ctl.clone(), service_pipe.to_owned());
        let handler =
            move |conn: ServerConnection| forward(conn, target.clone(), handler_ctl.clone());
        tokio::spawn(server.serve(handler, shutdown.clone()));
        Relay {
            name,
            ctl,
            shutdown,
        }
    }

    /// Sends `payload` as one frame to every interface connected through the relay.
    pub fn inject(&self, payload: Vec<u8>) -> usize {
        let senders = self.ctl.inject.lock().unwrap().clone();
        senders
            .iter()
            .filter(|tx| tx.send(payload.clone()).is_ok())
            .count()
    }

    pub fn hellos(&self) -> usize {
        self.ctl.hellos.load(Ordering::SeqCst)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn request_type(payload: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(payload).ok()?;
    v["request"]["type"].as_str().map(str::to_owned)
}

/// Raises the protocol version (`part` is "major" or "minor") of a hello or welcome by one.
fn bump(payload: &[u8], part: &str) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(payload).unwrap();
    let n = v["protocol"][part].as_u64().unwrap();
    v["protocol"][part] = serde_json::json!(n + 1);
    serde_json::to_vec(&v).unwrap()
}

async fn forward(mut shell: ServerConnection, target: String, ctl: Arc<Control>) {
    let service = connect(
        &PipeClientConfig {
            name: target,
            policy: ServerPolicy::owned_by(me()),
            connect_timeout: Duration::from_secs(5),
            limits: ConnectionLimits {
                max_frame_len: qz_proto::MAX_FRAME_LEN,
                idle_timeout: None,
                io_timeout: Duration::from_secs(10),
            },
        },
        Arc::new(LengthPrefixed),
    )
    .await;
    let Ok(mut service) = service else { return };
    let (tx, mut extra) = mpsc::unbounded_channel();
    ctl.inject.lock().unwrap().push(tx);
    let stop = shell.shutdown_token().clone();
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            frame = shell.recv() => {
                let Ok(Some(frame)) = frame else { break };
                let mut payload = frame.to_vec();
                if let Ok(ClientMessage::Hello(_)) =
                    ClientMessage::from_json(std::str::from_utf8(&payload).unwrap_or_default())
                {
                    ctl.hellos.fetch_add(1, Ordering::SeqCst);
                    if ctl.future_hello.load(Ordering::SeqCst) {
                        payload = bump(&payload, "major");
                    }
                    if ctl.newer_minor_hello.load(Ordering::SeqCst) {
                        payload = bump(&payload, "minor");
                    }
                }
                if request_type(&payload).as_deref() == Some("ping") {
                    ctl.pings.fetch_add(1, Ordering::SeqCst);
                }
                if service.send(&payload).await.is_err() {
                    break;
                }
            }
            frame = service.recv() => {
                let Ok(Some(frame)) = frame else { break };
                if ctl.mute_service.load(Ordering::SeqCst) {
                    continue;
                }
                let mut payload = frame.to_vec();
                match ServerMessage::from_json(std::str::from_utf8(&payload).unwrap_or_default()) {
                    Ok(ServerMessage::Welcome(_)) => {
                        if ctl.future_welcome.load(Ordering::SeqCst) {
                            payload = bump(&payload, "major");
                        }
                        if ctl.newer_minor_welcome.load(Ordering::SeqCst) {
                            payload = bump(&payload, "minor");
                        }
                    }
                    Ok(ServerMessage::Response { response: qz_proto::Response::Pong, .. }) => {
                        ctl.pongs.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
                if shell.send(&payload).await.is_err() {
                    break;
                }
            }
            payload = extra.recv() => {
                let Some(payload) = payload else { break };
                if shell.send(&payload).await.is_err() {
                    break;
                }
            }
        }
    }
}

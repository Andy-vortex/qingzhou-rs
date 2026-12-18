//! Named-pipe server: many clients, one task per connection, bounded connection count overall
//! and per account.
//!
//! # Resource protection
//!
//! A local account that may open the pipe must not be able to lock other accounts out:
//!
//! * **Handshake deadline.** From the moment a connection is accepted, the client has
//!   [`PipeServerConfig::handshake_timeout`] *in total* to deliver its complete first frame (the
//!   handshake) and pass identification; then it is disconnected and its slots are released.
//!   Dripping one byte at a time does not extend this.
//! * **Small handshake frame.** The first frame may be at most
//!   [`PipeServerHardening::handshake_max_frame_len`] bytes (and never more than the normal
//!   frame limit); a header announcing more is
//!   rejected at once, without waiting for the payload.
//! * **Whole-frame deadline.** After the handshake, each frame must be received completely within
//!   [`PipeServerHardening::frame_deadline`] from its first byte.
//! * **Per-account limit.** At most [`PipeServerHardening::max_connections_per_account`]
//!   connections (pending or established) per account; the account is determined when the
//!   connection is accepted, from the client process's token, through
//!   [`PipeServerHardening::account_key`] (default: the user SID). A further connection from the
//!   same account is closed; other accounts are unaffected. The global
//!   [`PipeServerConfig::max_connections`] still applies.
//! * **Session idle timeout.** With [`PipeServerHardening::session_idle_timeout`] set, an
//!   established connection on which no complete frame arrives for that long is closed.
//!
//! The account charged at accept time comes from the process token of the client PID; the
//! identity handed to the handler comes from impersonating the client after the handshake. If the
//! two users differ (the client impersonated another user while connecting, or the PID was reused
//! because the client already exited), the connection is closed.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_OWNER};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

use super::PipeError;
use super::codec::FrameCodec;
use super::framed::{ConnectionLimits, Framed};
use super::security::{self, ClientIdentity};
use crate::win::{SecurityDescriptor, raw};

/// Upper bound accepted by `CreateNamedPipeW` for a fixed instance count.
const MAX_INSTANCES: usize = 254;

/// Which security descriptor the pipe gets.
#[derive(Clone, Debug)]
pub enum PipeSecurity {
    /// The service descriptor from [`security::service_pipe_sddl`]. Requires running as SYSTEM
    /// or an elevated administrator.
    Service,
    /// A caller-provided SDDL (tests, special deployments). It must grant the server's own
    /// account `FILE_CREATE_PIPE_INSTANCE` (part of `FA`), or no second instance can be created.
    Sddl(String),
}

/// Server configuration.
#[derive(Clone, Debug)]
pub struct PipeServerConfig {
    /// Full pipe name, `\\.\pipe\…`.
    pub name: String,
    /// Security descriptor choice.
    pub security: PipeSecurity,
    /// Maximum simultaneous connections (pending and established, all accounts together);
    /// further clients are disconnected immediately.
    pub max_connections: usize,
    /// Per-connection limits (frame length, idle and I/O timeouts) after the handshake.
    pub limits: ConnectionLimits,
    /// Total time a new client has, from acceptance, to deliver its complete first frame (the
    /// handshake; identity is established on it).
    pub handshake_timeout: Duration,
    /// On shutdown, how long connection handlers may take to finish before being aborted.
    pub shutdown_grace: Duration,
}

impl PipeServerConfig {
    /// A configuration with conservative defaults for `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            security: PipeSecurity::Service,
            max_connections: 8,
            limits: ConnectionLimits {
                max_frame_len: 1024 * 1024,
                idle_timeout: Some(Duration::from_secs(300)),
                io_timeout: Duration::from_secs(10),
            },
            handshake_timeout: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

/// Maps a client to the key its connections are counted under for the per-account limit.
pub type AccountKeyFn = Arc<dyn Fn(&ClientIdentity) -> String + Send + Sync>;

/// Protection settings beyond [`PipeServerConfig`]. [`PipeServer::bind`] uses
/// [`PipeServerHardening::defaults_for`]; [`PipeServer::bind_with`] takes them explicitly.
#[derive(Clone)]
pub struct PipeServerHardening {
    /// Largest accepted handshake (first) frame, in bytes.
    pub handshake_max_frame_len: usize,
    /// Upper bound for receiving one whole frame after the handshake, from its first byte.
    pub frame_deadline: Duration,
    /// Simultaneous connections (pending or established) per account.
    pub max_connections_per_account: usize,
    /// Close an established connection on which no complete frame arrived for this long.
    /// `None` disables it.
    pub session_idle_timeout: Option<Duration>,
    /// Account key of a client (default: its user SID).
    pub account_key: AccountKeyFn,
}

impl fmt::Debug for PipeServerHardening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeServerHardening")
            .field("handshake_max_frame_len", &self.handshake_max_frame_len)
            .field("frame_deadline", &self.frame_deadline)
            .field(
                "max_connections_per_account",
                &self.max_connections_per_account,
            )
            .field("session_idle_timeout", &self.session_idle_timeout)
            .finish_non_exhaustive()
    }
}

impl PipeServerHardening {
    /// Default handshake frame limit: 4 KiB. The interface's hello is a protocol version plus a
    /// version string of at most 64 characters, well under 1 KiB as JSON even with every
    /// character escaped; 4 KiB leaves room for growth.
    pub const DEFAULT_HANDSHAKE_MAX_FRAME_LEN: usize = 4 * 1024;
    /// Recommended global connection limit for the service.
    pub const RECOMMENDED_MAX_CONNECTIONS: usize = 16;
    /// Recommended per-account limit: main window, reminder window, and both of them briefly
    /// doubled while reconnecting; one account then holds at most a quarter of the recommended
    /// global limit.
    pub const RECOMMENDED_MAX_CONNECTIONS_PER_ACCOUNT: usize = 4;
    /// Recommended session idle timeout: three missed interface heartbeats (sent every 30 s).
    pub const RECOMMENDED_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

    /// The user SID as account key.
    pub fn sid_account_key() -> AccountKeyFn {
        Arc::new(|client: &ClientIdentity| client.user.to_sddl())
    }

    /// Defaults used by [`PipeServer::bind`]: the handshake and frame protections are always on
    /// (4 KiB handshake frame, whole-frame deadline equal to `config.limits.io_timeout`); the
    /// per-account limit is `max_connections - 1` (so one account can never take every slot);
    /// no session idle timeout (as before). Services should use [`Self::recommended`].
    pub fn defaults_for(config: &PipeServerConfig) -> Self {
        Self {
            handshake_max_frame_len: Self::DEFAULT_HANDSHAKE_MAX_FRAME_LEN,
            frame_deadline: config.limits.io_timeout,
            max_connections_per_account: config.max_connections.saturating_sub(1).max(1),
            session_idle_timeout: None,
            account_key: Self::sid_account_key(),
        }
    }

    /// Recommended settings for the service (pair with
    /// [`Self::RECOMMENDED_MAX_CONNECTIONS`] as `max_connections`).
    pub fn recommended(config: &PipeServerConfig) -> Self {
        Self {
            max_connections_per_account: Self::RECOMMENDED_MAX_CONNECTIONS_PER_ACCOUNT,
            session_idle_timeout: Some(Self::RECOMMENDED_SESSION_IDLE_TIMEOUT),
            ..Self::defaults_for(config)
        }
    }
}

/// Connection counts per account; a slot is released when its guard drops.
#[derive(Default)]
struct AccountSlots {
    counts: Mutex<HashMap<String, usize>>,
}

struct AccountSlot {
    slots: Arc<AccountSlots>,
    key: String,
}

impl AccountSlots {
    fn try_acquire(self: &Arc<Self>, key: String, max: usize) -> Option<AccountSlot> {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        let count = counts.entry(key.clone()).or_insert(0);
        if *count >= max {
            return None;
        }
        *count += 1;
        Some(AccountSlot {
            slots: self.clone(),
            key,
        })
    }
}

impl Drop for AccountSlot {
    fn drop(&mut self) {
        let mut counts = self.slots.counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = counts.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// A connected, identified client.
pub struct ServerConnection {
    client: ClientIdentity,
    framed: Framed<NamedPipeServer>,
    pending: Option<Bytes>,
    shutdown: CancellationToken,
    session_idle_timeout: Option<Duration>,
    last_frame: tokio::time::Instant,
    _account: AccountSlot,
    _permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConnection")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl ServerConnection {
    /// Who is on the other end. Use it for authorization decisions.
    pub fn client(&self) -> &ClientIdentity {
        &self.client
    }

    /// Next frame; `Ok(None)` when the client closed cleanly. Cancel-safe. With a session idle
    /// timeout configured, fails with [`PipeError::IdleTimeout`] when no complete frame arrived
    /// for that long (each received frame renews it).
    pub async fn recv(&mut self) -> Result<Option<Bytes>, PipeError> {
        if let Some(first) = self.pending.take() {
            self.last_frame = tokio::time::Instant::now();
            return Ok(Some(first));
        }
        let result = match self.session_idle_timeout {
            Some(idle) => tokio::time::timeout_at(self.last_frame + idle, self.framed.recv())
                .await
                .map_err(|_| PipeError::IdleTimeout)?,
            None => self.framed.recv().await,
        };
        if let Ok(Some(_)) = &result {
            self.last_frame = tokio::time::Instant::now();
        }
        result
    }

    /// Sends one frame (bounded by the I/O timeout).
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), PipeError> {
        self.framed.send(payload).await
    }

    /// Cancelled when the server shuts down; handlers should finish promptly.
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }
}

/// A bound pipe server. The first instance exists from [`PipeServer::bind`] on, so the name is
/// claimed (with `FILE_FLAG_FIRST_PIPE_INSTANCE`) before any client can be told about it.
pub struct PipeServer {
    config: PipeServerConfig,
    hardening: PipeServerHardening,
    codec: Arc<dyn FrameCodec>,
    sd: Arc<SecurityDescriptor>,
    first: NamedPipeServer,
}

impl std::fmt::Debug for PipeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeServer")
            .field("name", &self.config.name)
            .field("hardening", &self.hardening)
            .finish_non_exhaustive()
    }
}

impl PipeServer {
    /// Creates the first pipe instance with [`PipeServerHardening::defaults_for`]. Must be
    /// called inside a Tokio runtime with I/O enabled.
    pub fn bind(config: PipeServerConfig, codec: Arc<dyn FrameCodec>) -> Result<Self, PipeError> {
        let hardening = PipeServerHardening::defaults_for(&config);
        Self::bind_with(config, codec, hardening)
    }

    /// Like [`PipeServer::bind`] with explicit protection settings.
    pub fn bind_with(
        config: PipeServerConfig,
        codec: Arc<dyn FrameCodec>,
        hardening: PipeServerHardening,
    ) -> Result<Self, PipeError> {
        security::validate_pipe_name(&config.name).map_err(PipeError::InvalidName)?;
        if config.max_connections == 0 {
            return Err(PipeError::InvalidName("max_connections 必须大于 0".into()));
        }
        if hardening.max_connections_per_account == 0
            || hardening.handshake_max_frame_len == 0
            || hardening.frame_deadline.is_zero()
        {
            return Err(PipeError::InvalidName("连接保护参数必须大于 0".into()));
        }
        let sddl = match &config.security {
            PipeSecurity::Service => security::service_pipe_sddl().map_err(PipeError::Security)?,
            PipeSecurity::Sddl(s) => s.clone(),
        };
        let sd = Arc::new(SecurityDescriptor::from_sddl(&sddl).map_err(PipeError::Security)?);
        let first = create_instance(&config, &sd, true).map_err(|e| match e.raw_os_error() {
            Some(c) if c == ERROR_ACCESS_DENIED as i32 => PipeError::NameInUse,
            Some(c) if c == ERROR_INVALID_OWNER as i32 => PipeError::Security(e),
            _ => PipeError::Io(e),
        })?;
        Ok(Self {
            config,
            hardening,
            codec,
            sd,
            first,
        })
    }

    /// The pipe name.
    pub fn name(&self) -> &str {
        &self.config.name
    }

    /// Accepts clients until `shutdown` is cancelled, running `handler` for each identified
    /// client on its own task. Returns after all handlers finished or were aborted after the
    /// grace period. Never returns an error for a single bad client.
    pub async fn serve<H, F>(self, handler: H, shutdown: CancellationToken) -> Result<(), PipeError>
    where
        H: Fn(ServerConnection) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let Self {
            config,
            hardening,
            codec,
            sd,
            first,
        } = self;
        let handler = Arc::new(handler);
        let permits = Arc::new(Semaphore::new(config.max_connections));
        let accounts = Arc::new(AccountSlots::default());
        let setup = Arc::new(ConnectionSetup {
            codec,
            limits: config.limits,
            handshake_timeout: config.handshake_timeout,
            hardening,
            accounts,
        });
        let conn_shutdown = shutdown.child_token();
        let mut tasks = JoinSet::new();
        let mut listener = Some(first);
        let mut failures: u32 = 0;

        loop {
            while tasks.try_join_next().is_some() {}
            let pipe = match listener.take() {
                Some(p) => p,
                None => match create_instance(&config, &sd, false) {
                    Ok(p) => {
                        failures = 0;
                        p
                    }
                    Err(e) => {
                        failures = failures.saturating_add(1);
                        tracing::warn!(error = %e, "creating pipe instance failed");
                        let backoff = Duration::from_millis(50u64 << failures.min(5));
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => continue,
                        }
                    }
                },
            };
            let connected = tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                r = pipe.connect() => r,
            };
            if let Err(e) = connected {
                tracing::debug!(error = %e, "pipe connect failed");
                continue; // `pipe` dropped; a new instance is created next round
            }
            match permits.clone().try_acquire_owned() {
                Ok(permit) => {
                    let handler = handler.clone();
                    let setup = setup.clone();
                    let token = conn_shutdown.clone();
                    tasks.spawn(async move {
                        if let Some(conn) = setup.identify(pipe, permit, token).await {
                            handler(conn).await;
                        }
                    });
                }
                Err(_) => {
                    tracing::debug!("connection limit reached; rejecting client");
                    drop(pipe);
                }
            }
        }

        conn_shutdown.cancel();
        let drained = tokio::time::timeout(config.shutdown_grace, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        Ok(())
    }
}

fn create_instance(
    config: &PipeServerConfig,
    sd: &SecurityDescriptor,
    first: bool,
) -> std::io::Result<NamedPipeServer> {
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .access_inbound(true)
        .access_outbound(true)
        .pipe_mode(PipeMode::Byte)
        .max_instances(config.max_connections.saturating_add(1).min(MAX_INSTANCES))
        .in_buffer_size(64 * 1024)
        .out_buffer_size(64 * 1024);
    let mut attributes: SECURITY_ATTRIBUTES = sd.attributes();
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES whose descriptor (`sd`) outlives the
    // call; CreateNamedPipeW copies what it needs.
    unsafe {
        options.create_with_security_attributes_raw(
            &config.name,
            (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
        )
    }
}

/// What every connection task needs.
struct ConnectionSetup {
    codec: Arc<dyn FrameCodec>,
    limits: ConnectionLimits,
    handshake_timeout: Duration,
    hardening: PipeServerHardening,
    accounts: Arc<AccountSlots>,
}

impl ConnectionSetup {
    /// Charges the connection to its account, then establishes the client's identity within the
    /// handshake deadline. `None` closes the connection (all slots are released on drop).
    async fn identify(
        &self,
        pipe: NamedPipeServer,
        permit: OwnedSemaphorePermit,
        shutdown: CancellationToken,
    ) -> Option<ServerConnection> {
        let started = tokio::time::Instant::now();
        let (process_id, session_id) = match security::client_process(raw(&pipe)) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "cannot read client process");
                return None;
            }
        };
        // Account at accept time, from the client process's token.
        let (process_user, process_elevated) = match security::process_identity(process_id) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, pid = process_id, "cannot read client account");
                return None;
            }
        };
        let preliminary = ClientIdentity {
            process_id,
            session_id,
            user: process_user,
            elevated: process_elevated,
        };
        let key = (self.hardening.account_key)(&preliminary);
        let Some(account) = self
            .accounts
            .try_acquire(key, self.hardening.max_connections_per_account)
        else {
            tracing::debug!(pid = process_id, "per-account connection limit reached");
            return None;
        };

        let mut framed = Framed::new(
            pipe,
            self.codec.clone(),
            ConnectionLimits {
                // Never more than the normal frame limit either.
                max_frame_len: self
                    .hardening
                    .handshake_max_frame_len
                    .min(self.limits.max_frame_len),
                idle_timeout: None, // the total handshake deadline below covers it
                io_timeout: self.limits.io_timeout,
            },
        );
        let handshake = async {
            let first = framed.recv().await;
            let first = match first {
                Ok(Some(frame)) => frame,
                Ok(None) => return None,
                Err(e) => {
                    tracing::debug!(error = %e, pid = process_id, "client failed the handshake");
                    return None;
                }
            };
            match security::client_token(raw(framed.get_ref())) {
                Ok((user, elevated)) => Some((first, user, elevated)),
                Err(e) => {
                    tracing::warn!(error = %e, pid = process_id, "cannot identify client; dropping it");
                    None
                }
            }
        };
        let outcome = tokio::select! {
            _ = shutdown.cancelled() => return None,
            r = tokio::time::timeout_at(started + self.handshake_timeout, handshake) => r,
        };
        let (first, user, elevated) = match outcome {
            Ok(Some(v)) => v,
            Ok(None) => return None,
            Err(_) => {
                tracing::debug!(pid = process_id, "handshake deadline passed");
                return None;
            }
        };
        if user != preliminary.user {
            tracing::warn!(
                pid = process_id,
                "pipe identity differs from the client process's account; dropping it"
            );
            return None;
        }
        framed.set_limits(self.limits);
        framed.set_frame_deadline(Some(self.hardening.frame_deadline));
        Some(ServerConnection {
            client: ClientIdentity {
                process_id,
                session_id,
                user,
                elevated,
            },
            framed,
            pending: Some(first),
            shutdown,
            session_idle_timeout: self.hardening.session_idle_timeout,
            last_frame: tokio::time::Instant::now(),
            _account: account,
            _permit: permit,
        })
    }
}

//! Named-pipe client: connects, checks the server's identity before sending anything, then
//! exchanges frames.

use std::ffi::OsStr;
use std::os::windows::io::{IntoRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};

use super::PipeError;
use super::codec::FrameCodec;
use super::framed::{ConnectionLimits, Framed};
use super::security::{self, CLIENT_ACCESS_MASK, ServerInfo, ServerPolicy};
use crate::win::{owned_handle, raw, to_wide};

/// Client configuration.
#[derive(Clone, Debug)]
pub struct PipeClientConfig {
    /// Full pipe name, `\\.\pipe\…`.
    pub name: String,
    /// Which servers are acceptable.
    pub policy: ServerPolicy,
    /// How long to keep retrying while all instances are busy.
    pub connect_timeout: Duration,
    /// Per-connection limits.
    pub limits: ConnectionLimits,
}

/// A connection to a verified server.
pub struct ClientConnection {
    server: ServerInfo,
    framed: Framed<NamedPipeClient>,
}

impl std::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConnection")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl ClientConnection {
    /// What was verified about the server.
    pub fn server(&self) -> &ServerInfo {
        &self.server
    }

    /// Next frame; `Ok(None)` when the server closed cleanly. Cancel-safe.
    pub async fn recv(&mut self) -> Result<Option<Bytes>, PipeError> {
        self.framed.recv().await
    }

    /// Sends one frame (bounded by the I/O timeout).
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), PipeError> {
        self.framed.send(payload).await
    }
}

/// Opens the pipe with exactly the rights the server grants clients, identification-level
/// impersonation only, overlapped I/O.
fn open(name: &[u16]) -> std::io::Result<OwnedHandle> {
    // SAFETY: name is NUL-terminated; no security attributes; no template.
    unsafe {
        owned_handle(CreateFileW(
            name.as_ptr(),
            CLIENT_ACCESS_MASK,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        ))
    }
}

/// Connects to the server and verifies it against `config.policy` before returning. Must be
/// called inside a Tokio runtime with I/O enabled.
pub async fn connect(
    config: &PipeClientConfig,
    codec: Arc<dyn FrameCodec>,
) -> Result<ClientConnection, PipeError> {
    security::validate_pipe_name(&config.name).map_err(PipeError::InvalidName)?;
    let wide = to_wide(OsStr::new(&config.name)).map_err(PipeError::Io)?;
    let deadline = tokio::time::Instant::now() + config.connect_timeout;
    let handle = loop {
        match open(&wide) {
            Ok(h) => break h,
            Err(e) => match e.raw_os_error() {
                Some(c) if c == ERROR_PIPE_BUSY as i32 => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(PipeError::Busy);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Some(c) if c == ERROR_FILE_NOT_FOUND as i32 => return Err(PipeError::NotFound),
                Some(c) if c == ERROR_ACCESS_DENIED as i32 => return Err(PipeError::AccessDenied),
                _ => return Err(PipeError::Io(e)),
            },
        }
    };
    // Verify before a single byte is sent: a fake server learns nothing from us.
    let server =
        security::verify_server(raw(&handle), &config.policy).map_err(PipeError::ServerRejected)?;
    // SAFETY: the handle is a valid overlapped client pipe handle and ownership is transferred.
    let pipe = unsafe { NamedPipeClient::from_raw_handle(handle.into_raw_handle()) }?;
    Ok(ClientConnection {
        server,
        framed: Framed::new(pipe, codec, config.limits),
    })
}

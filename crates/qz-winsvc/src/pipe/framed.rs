//! A framed, timeout-bounded byte stream.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::PipeError;
use super::codec::{FrameCodec, FrameError};

/// Limits applied to one connection.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionLimits {
    /// Maximum payload length of one frame, both directions.
    pub max_frame_len: usize,
    /// Maximum wait for the *first byte* of the next frame. `None` waits forever.
    pub idle_timeout: Option<Duration>,
    /// Maximum wait for the rest of a frame once it has started, and for each write.
    pub io_timeout: Duration,
}

/// Frames over an async byte stream.
pub struct Framed<S> {
    io: S,
    codec: Arc<dyn FrameCodec>,
    buf: BytesMut,
    out: BytesMut,
    limits: ConnectionLimits,
    /// Upper bound for receiving one whole frame, counted from its first byte. `None` keeps the
    /// per-read `io_timeout` only.
    frame_deadline: Option<Duration>,
    /// When the frame currently being received started (its first byte arrived).
    frame_started: Option<Instant>,
}

impl<S> std::fmt::Debug for Framed<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Framed")
            .field("buffered", &self.buf.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    pub(crate) fn new(io: S, codec: Arc<dyn FrameCodec>, limits: ConnectionLimits) -> Self {
        Self {
            io,
            codec,
            buf: BytesMut::new(),
            out: BytesMut::new(),
            limits,
            frame_deadline: None,
            frame_started: None,
        }
    }

    /// Sets the whole-frame deadline (see the field). Applies from the next read on.
    pub(crate) fn set_frame_deadline(&mut self, deadline: Option<Duration>) {
        self.frame_deadline = deadline;
    }

    pub(crate) fn get_ref(&self) -> &S {
        &self.io
    }

    pub(crate) fn set_limits(&mut self, limits: ConnectionLimits) {
        self.limits = limits;
    }

    /// The limits of this connection.
    pub fn limits(&self) -> ConnectionLimits {
        self.limits
    }

    /// Receives the next frame. `Ok(None)` means the peer closed cleanly between frames.
    ///
    /// Timing: the first byte of a frame must arrive within `idle_timeout`; after that every
    /// read must complete within `io_timeout`, and, if a whole-frame deadline is set, the frame
    /// must be complete within that deadline from its first byte (so a peer dripping one byte
    /// at a time cannot keep a frame open indefinitely).
    ///
    /// Cancel-safe: bytes already read, and the start time of a partial frame, are kept for the
    /// next call.
    pub async fn recv(&mut self) -> Result<Option<Bytes>, PipeError> {
        let cap = self
            .limits
            .max_frame_len
            .saturating_add(self.codec.max_overhead());
        loop {
            match self.codec.decode(&mut self.buf, self.limits.max_frame_len) {
                Ok(Some(frame)) => {
                    // Bytes left over belong to the next frame, which therefore already started.
                    self.frame_started = if self.buf.is_empty() {
                        None
                    } else {
                        Some(Instant::now())
                    };
                    if frame.len() > self.limits.max_frame_len {
                        return Err(PipeError::Frame(FrameError::TooLong {
                            len: frame.len(),
                            max: self.limits.max_frame_len,
                        }));
                    }
                    return Ok(Some(frame));
                }
                Ok(None) => {}
                Err(e) => return Err(PipeError::Frame(e)),
            }
            if self.buf.len() >= cap {
                return Err(PipeError::Frame(FrameError::TooLong {
                    len: self.buf.len(),
                    max: self.limits.max_frame_len,
                }));
            }
            let starting = self.buf.is_empty();
            let room = cap - self.buf.len();
            self.buf.reserve(room.min(64 * 1024));
            let read = async {
                let mut limited = (&mut self.io).take(room as u64);
                limited.read_buf(&mut self.buf).await
            };
            let result = if starting {
                match self.limits.idle_timeout {
                    Some(t) => tokio::time::timeout(t, read)
                        .await
                        .map_err(|_| PipeError::IdleTimeout)?,
                    None => read.await,
                }
            } else {
                let mut deadline = tokio::time::Instant::now() + self.limits.io_timeout;
                if let (Some(limit), Some(started)) = (self.frame_deadline, self.frame_started) {
                    deadline = deadline.min(tokio::time::Instant::from_std(started + limit));
                }
                tokio::time::timeout_at(deadline, read)
                    .await
                    .map_err(|_| PipeError::IoTimeout)?
            };
            // A broken pipe is how Windows reports the peer closing: treat it as EOF.
            let n = match result {
                Ok(n) => n,
                Err(e) => match map_io(e) {
                    PipeError::Disconnected => 0,
                    other => return Err(other),
                },
            };
            if n == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(PipeError::UnexpectedEof)
                };
            }
            if starting {
                self.frame_started = Some(Instant::now());
            }
        }
    }

    /// Sends one frame. Not cancel-safe: dropping the future mid-write leaves the stream in an
    /// undefined framing state, so close the connection after a cancelled send.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), PipeError> {
        self.out.clear();
        self.codec
            .encode(payload, self.limits.max_frame_len, &mut self.out)
            .map_err(PipeError::Frame)?;
        let io = &mut self.io;
        let out = &self.out;
        tokio::time::timeout(self.limits.io_timeout, async move {
            io.write_all(out).await?;
            io.flush().await
        })
        .await
        .map_err(|_| PipeError::IoTimeout)?
        .map_err(map_io)
    }
}

fn map_io(e: std::io::Error) -> PipeError {
    use windows_sys::Win32::Foundation::{
        ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED,
    };
    match e.raw_os_error() {
        Some(c)
            if c == ERROR_BROKEN_PIPE as i32
                || c == ERROR_NO_DATA as i32
                || c == ERROR_PIPE_NOT_CONNECTED as i32 =>
        {
            PipeError::Disconnected
        }
        _ => PipeError::Io(e),
    }
}

//! Frame codec: a little-endian `u32` payload length followed by that many bytes of UTF-8 JSON.
//!
//! Everything here is pure: it works on byte slices and never does I/O. The transport reads
//! from the pipe into a [`FrameBuffer`] (or calls [`split_frame`] on its own buffer) and writes
//! what [`encode`] returns.
//!
//! The length is checked as soon as the four header bytes are available, before any payload is
//! buffered, so a peer cannot make the reader allocate more than [`MAX_FRAME_LEN`] bytes per
//! frame. A zero or oversized length is fatal: the stream can no longer be trusted to be in
//! sync and the connection must be closed. A payload that is not UTF-8 or not JSON is not
//! fatal: the frame boundary is known, so the reader skips the frame and may answer with an
//! error.

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::{Zeroize, Zeroizing};

use crate::limits::{HEADER_LEN, MAX_FRAME_LEN};

/// A frame could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The header announced an empty payload. Fatal.
    #[error("frame length is zero")]
    Empty,
    /// The header announced a payload larger than [`MAX_FRAME_LEN`], or an encoded message
    /// would be larger. Fatal when reading.
    #[error("frame length {len} exceeds the limit of {max} bytes")]
    TooLarge {
        /// Announced or required length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The payload is not valid UTF-8. The frame has been skipped.
    #[error("frame payload is not valid UTF-8 (valid up to byte {valid_up_to})")]
    InvalidUtf8 {
        /// Bytes of the payload that were valid.
        valid_up_to: usize,
        /// Payload length, so the reader can skip the frame.
        frame_len: usize,
    },
    /// The payload is not valid JSON. The frame has been skipped.
    #[error("frame payload is not valid JSON (line {line}, column {column})")]
    InvalidJson {
        /// Line of the error.
        line: usize,
        /// Column of the error.
        column: usize,
        /// Payload length, so the reader can skip the frame.
        frame_len: usize,
    },
    /// The payload is JSON but does not have the expected shape. The frame has been skipped.
    /// The serde message is deliberately not kept: it can quote field values, which may be
    /// secrets.
    #[error("frame payload has an unexpected shape (line {line}, column {column})")]
    Schema {
        /// Line of the error.
        line: usize,
        /// Column of the error.
        column: usize,
        /// Payload length, so the reader can skip the frame.
        frame_len: usize,
    },
    /// The message could not be serialized.
    #[error("message could not be serialized")]
    Serialize,
    /// A [`FrameBuffer`] holds more than [`FrameBuffer::MAX_BUFFERED`] bytes because the caller
    /// did not drain it. Fatal.
    #[error("frame buffer is full ({max} bytes)")]
    BufferFull {
        /// The limit.
        max: usize,
    },
}

impl FrameError {
    /// Whether the stream is out of sync and the connection must be closed.
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::Empty | Self::TooLarge { .. } | Self::BufferFull { .. } | Self::Serialize
        )
    }

    /// For errors that are not fatal when reading: how many bytes (header included) to skip to
    /// reach the next frame.
    #[must_use]
    pub fn skip_len(&self) -> Option<usize> {
        match self {
            Self::InvalidUtf8 { frame_len, .. }
            | Self::InvalidJson { frame_len, .. }
            | Self::Schema { frame_len, .. } => Some(HEADER_LEN + frame_len),
            _ => None,
        }
    }
}

/// Result of [`split_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split<'a> {
    /// The buffer does not hold a whole frame yet.
    Incomplete {
        /// Bytes still missing. While the header is incomplete this counts only the header.
        needed: usize,
    },
    /// A whole frame.
    Complete {
        /// The payload.
        payload: &'a str,
        /// Bytes after the frame (the start of the next frames, if any).
        rest: &'a [u8],
    },
}

/// Result of [`decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded<'a, T> {
    /// The buffer does not hold a whole frame yet.
    Incomplete {
        /// Bytes still missing. While the header is incomplete this counts only the header.
        needed: usize,
    },
    /// A whole frame was decoded.
    Complete {
        /// The decoded message.
        message: T,
        /// Bytes after the frame.
        rest: &'a [u8],
    },
}

/// Reads the payload length from the header, checking it against the limit.
fn frame_len(buf: &[u8]) -> Result<Option<usize>, FrameError> {
    let Some(header) = buf.get(..HEADER_LEN) else {
        return Ok(None);
    };
    let mut bytes = [0u8; HEADER_LEN];
    bytes.copy_from_slice(header);
    let announced = u32::from_le_bytes(bytes);
    let len = usize::try_from(announced).map_err(|_| FrameError::TooLarge {
        len: usize::MAX,
        max: MAX_FRAME_LEN,
    })?;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    Ok(Some(len))
}

/// Splits the first frame off `buf` without parsing the JSON.
///
/// # Errors
/// Returns [`FrameError::Empty`], [`FrameError::TooLarge`] (both fatal) or
/// [`FrameError::InvalidUtf8`] (skip [`FrameError::skip_len`] bytes and continue).
pub fn split_frame(buf: &[u8]) -> Result<Split<'_>, FrameError> {
    let Some(len) = frame_len(buf)? else {
        return Ok(Split::Incomplete {
            needed: HEADER_LEN - buf.len(),
        });
    };
    let total = HEADER_LEN + len;
    let (Some(body), Some(rest)) = (buf.get(HEADER_LEN..total), buf.get(total..)) else {
        return Ok(Split::Incomplete {
            needed: total - buf.len(),
        });
    };
    match std::str::from_utf8(body) {
        Ok(payload) => Ok(Split::Complete { payload, rest }),
        Err(e) => Err(FrameError::InvalidUtf8 {
            valid_up_to: e.valid_up_to(),
            frame_len: len,
        }),
    }
}

/// Splits the first frame off `buf` and parses its JSON into `T`.
///
/// Use this for plain JSON decoding; to get request ids and forward-compatibility handling
/// call [`ClientMessage::from_json`](crate::ClientMessage::from_json) or
/// [`ServerMessage::from_json`](crate::ServerMessage::from_json) on the payload from
/// [`split_frame`] instead. Neither validates; call [`Validate`](crate::Validate) afterwards.
///
/// # Errors
/// As [`split_frame`], plus [`FrameError::InvalidJson`] and [`FrameError::Schema`] (skip and
/// continue).
pub fn decode<T: DeserializeOwned>(buf: &[u8]) -> Result<Decoded<'_, T>, FrameError> {
    match split_frame(buf)? {
        Split::Incomplete { needed } => Ok(Decoded::Incomplete { needed }),
        Split::Complete { payload, rest } => match serde_json::from_str(payload) {
            Ok(message) => Ok(Decoded::Complete { message, rest }),
            Err(e) => {
                let (line, column, frame_len) = (e.line(), e.column(), payload.len());
                Err(match e.classify() {
                    serde_json::error::Category::Data => FrameError::Schema {
                        line,
                        column,
                        frame_len,
                    },
                    _ => FrameError::InvalidJson {
                        line,
                        column,
                        frame_len,
                    },
                })
            }
        },
    }
}

/// Wraps a payload in a frame. The frame is wiped from memory when dropped.
///
/// # Errors
/// Returns [`FrameError::Empty`] for an empty payload and [`FrameError::TooLarge`] for one
/// longer than [`MAX_FRAME_LEN`].
pub fn encode_payload(payload: &str) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let len = payload.len();
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    let header = u32::try_from(len).map_err(|_| FrameError::TooLarge {
        len,
        max: MAX_FRAME_LEN,
    })?;
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + len));
    out.extend_from_slice(&header.to_le_bytes());
    out.extend_from_slice(payload.as_bytes());
    Ok(out)
}

/// Appends `data` to `buf`. When the allocation must grow, the bytes are moved to a new
/// allocation and the old one is wiped, so no stale copy is left behind by reallocation.
fn append_wiping(buf: &mut Vec<u8>, data: &[u8], limit: usize) {
    let needed = buf.len() + data.len();
    if needed > buf.capacity() {
        let capacity = needed
            .max(buf.capacity().saturating_mul(2))
            .min(limit)
            .max(needed);
        let mut grown = Vec::with_capacity(capacity);
        grown.extend_from_slice(buf);
        buf.zeroize();
        *buf = grown;
    }
    buf.extend_from_slice(data);
}

/// `io::Write` sink for [`encode`]: refuses to grow past one frame and wipes every allocation
/// it leaves behind.
struct WipingWriter {
    buf: Vec<u8>,
    overflow: Option<usize>,
}

impl WipingWriter {
    const LIMIT: usize = HEADER_LEN + MAX_FRAME_LEN;
}

impl std::io::Write for WipingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let needed = self.buf.len().saturating_add(data.len());
        if needed > Self::LIMIT {
            self.overflow = Some(needed - HEADER_LEN);
            return Err(std::io::Error::other("frame too large"));
        }
        append_wiping(&mut self.buf, data, Self::LIMIT);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for WipingWriter {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Serializes a message to JSON and wraps it in a frame. Does not validate; the message types'
/// `to_frame` methods do.
///
/// The JSON is written straight into the frame buffer; buffers left behind while it grows are
/// wiped, and the frame itself is wiped when dropped, because it may carry a
/// [`SecretText`](crate::SecretText).
///
/// # Errors
/// Returns [`FrameError::Serialize`] if serialization fails and [`FrameError::TooLarge`] if the
/// JSON is longer than [`MAX_FRAME_LEN`] (serialization stops as soon as the limit is passed).
pub fn encode<T: Serialize + ?Sized>(message: &T) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut writer = WipingWriter {
        buf: Vec::with_capacity(256),
        overflow: None,
    };
    writer.buf.extend_from_slice(&[0; HEADER_LEN]);
    if serde_json::to_writer(&mut writer, message).is_err() {
        return Err(match writer.overflow {
            Some(len) => FrameError::TooLarge {
                len,
                max: MAX_FRAME_LEN,
            },
            None => FrameError::Serialize,
        });
    }
    let len = writer.buf.len() - HEADER_LEN;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    let header = u32::try_from(len).map_err(|_| FrameError::TooLarge {
        len,
        max: MAX_FRAME_LEN,
    })?;
    if let Some(slot) = writer.buf.get_mut(..HEADER_LEN) {
        slot.copy_from_slice(&header.to_le_bytes());
    }
    Ok(Zeroizing::new(std::mem::take(&mut writer.buf)))
}

/// Accumulates bytes read from a stream and hands out whole frame payloads.
///
/// Call [`FrameBuffer::push`] with every chunk read and then [`FrameBuffer::next_payload`]
/// until it returns `Ok(None)`. Several frames in one chunk and frames split across chunks are
/// both handled.
///
/// Frames may carry secrets (see [`SecretText`](crate::SecretText)), so the buffer wipes every
/// byte it no longer needs: consumed frames, allocations left behind when it grows, and all of
/// its storage when dropped. Payloads are handed out as [`Zeroizing`] strings. `Debug` shows
/// only sizes.
#[derive(Default)]
pub struct FrameBuffer {
    buf: Vec<u8>,
    start: usize,
}

impl std::fmt::Debug for FrameBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameBuffer")
            .field("buffered", &self.buffered())
            .finish_non_exhaustive()
    }
}

impl Drop for FrameBuffer {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl FrameBuffer {
    /// Most bytes the buffer holds. A reader that drains the buffer after every push never
    /// comes close: at most one partial frame plus one read chunk stays buffered.
    pub const MAX_BUFFERED: usize = 2 * (HEADER_LEN + MAX_FRAME_LEN);

    /// An empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes buffered and not yet handed out.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.start
    }

    /// Appends bytes read from the stream.
    ///
    /// # Errors
    /// Returns [`FrameError::BufferFull`] (fatal) if the buffer would exceed
    /// [`FrameBuffer::MAX_BUFFERED`]; nothing is appended then.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if self.buffered().saturating_add(bytes.len()) > Self::MAX_BUFFERED {
            return Err(FrameError::BufferFull {
                max: Self::MAX_BUFFERED,
            });
        }
        self.compact();
        append_wiping(&mut self.buf, bytes, Self::MAX_BUFFERED);
        Ok(())
    }

    /// Takes the next whole frame payload, if one is buffered.
    ///
    /// # Errors
    /// Fatal errors ([`FrameError::is_fatal`]) leave the buffer as it is and are returned again
    /// on every call: close the connection. [`FrameError::InvalidUtf8`] skips the bad frame,
    /// so the next call continues with the following one.
    pub fn next_payload(&mut self) -> Result<Option<Zeroizing<String>>, FrameError> {
        let pending = self.buf.get(self.start..).unwrap_or_default();
        match split_frame(pending) {
            Ok(Split::Incomplete { .. }) => Ok(None),
            Ok(Split::Complete { payload, rest }) => {
                let payload = Zeroizing::new(payload.to_owned());
                self.start = self.buf.len() - rest.len();
                Ok(Some(payload))
            }
            Err(e) => {
                if let Some(skip) = e.skip_len() {
                    self.start = self.start.saturating_add(skip).min(self.buf.len());
                }
                Err(e)
            }
        }
    }

    /// Moves unconsumed bytes to the front of the buffer and wipes the rest.
    fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        let start = self.start.min(self.buf.len());
        let remaining = self.buf.len() - start;
        self.buf.copy_within(start.., 0);
        if let Some(stale) = self.buf.get_mut(remaining..) {
            stale.zeroize();
        }
        self.buf.truncate(remaining);
        self.start = 0;
    }
}

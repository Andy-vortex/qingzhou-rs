//! Framing: how a byte stream is cut into messages. The transport only needs a codec; message
//! semantics live elsewhere.

use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Framing errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    /// A frame (declared or accumulated) exceeds the configured maximum.
    #[error("消息过长（{len} 字节，上限 {max} 字节）")]
    TooLong {
        /// Length seen or declared.
        len: usize,
        /// Configured maximum.
        max: usize,
    },
    /// The bytes do not form a valid frame.
    #[error("消息格式错误：{0}")]
    Malformed(&'static str),
}

/// Cuts frames out of a byte stream and writes frames into one.
pub trait FrameCodec: Send + Sync + 'static {
    /// Maximum number of framing bytes around a payload (header + trailer). The transport uses
    /// it to refuse to buffer more than `max_frame_len + max_overhead()` bytes.
    fn max_overhead(&self) -> usize;

    /// Removes one complete frame from the front of `buf` and returns its payload, or returns
    /// `Ok(None)` when more bytes are needed. Must reject payloads longer than `max_frame_len`
    /// as early as it can tell.
    fn decode(&self, buf: &mut BytesMut, max_frame_len: usize)
    -> Result<Option<Bytes>, FrameError>;

    /// Appends one framed payload to `dst`.
    fn encode(
        &self,
        payload: &[u8],
        max_frame_len: usize,
        dst: &mut BytesMut,
    ) -> Result<(), FrameError>;
}

/// `u32` little-endian payload length followed by the payload.
#[derive(Clone, Copy, Debug, Default)]
pub struct LengthPrefixed;

impl FrameCodec for LengthPrefixed {
    fn max_overhead(&self) -> usize {
        4
    }

    fn decode(
        &self,
        buf: &mut BytesMut,
        max_frame_len: usize,
    ) -> Result<Option<Bytes>, FrameError> {
        let Some(header) = buf.get(..4) else {
            return Ok(None);
        };
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(header);
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len > max_frame_len {
            return Err(FrameError::TooLong {
                len,
                max: max_frame_len,
            });
        }
        if buf.len() < 4 + len {
            return Ok(None);
        }
        buf.advance(4);
        Ok(Some(buf.split_to(len).freeze()))
    }

    fn encode(
        &self,
        payload: &[u8],
        max_frame_len: usize,
        dst: &mut BytesMut,
    ) -> Result<(), FrameError> {
        if payload.len() > max_frame_len {
            return Err(FrameError::TooLong {
                len: payload.len(),
                max: max_frame_len,
            });
        }
        let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLong {
            len: payload.len(),
            max: max_frame_len,
        })?;
        dst.reserve(4 + payload.len());
        dst.put_u32_le(len);
        dst.put_slice(payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn round_trip_and_partial() {
        let c = LengthPrefixed;
        let mut buf = BytesMut::new();
        c.encode(b"hello", 16, &mut buf).unwrap();
        c.encode(b"", 16, &mut buf).unwrap();
        let mut partial = buf.split_to(3);
        assert_eq!(c.decode(&mut partial, 16).unwrap(), None);
        partial.unsplit(buf);
        let mut buf = partial;
        assert_eq!(c.decode(&mut buf, 16).unwrap().unwrap(), &b"hello"[..]);
        assert_eq!(c.decode(&mut buf, 16).unwrap().unwrap(), &b""[..]);
        assert!(buf.is_empty());
    }

    #[test]
    fn oversized_is_rejected_from_header_alone() {
        let c = LengthPrefixed;
        let mut buf = BytesMut::from(&u32::MAX.to_le_bytes()[..]);
        assert!(matches!(
            c.decode(&mut buf, 1024),
            Err(FrameError::TooLong { .. })
        ));
        let mut out = BytesMut::new();
        assert!(c.encode(&[0u8; 17], 16, &mut out).is_err());
    }
}

//! Frame codec: truncation, several frames per buffer, bad lengths, bad payloads.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use qz_proto::limits::{HEADER_LEN, MAX_FRAME_LEN};
use qz_proto::*;

fn frame_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

fn ping(id: u32) -> Vec<u8> {
    ClientMessage::Request {
        id: RequestId(id),
        request: Request::Ping,
    }
    .to_frame()
    .unwrap()
    .to_vec()
}

#[test]
fn header_is_little_endian_length() {
    let bytes = encode_payload("{}").unwrap();
    assert_eq!(*bytes, vec![2u8, 0, 0, 0, b'{', b'}']);
    // `encode` writes the same layout straight into its buffer.
    assert_eq!(*encode(&serde_json::json!({})).unwrap(), *bytes);
}

#[test]
fn encode_stops_at_the_frame_limit() {
    let huge = "a".repeat(MAX_FRAME_LEN + 10);
    match encode(&huge).unwrap_err() {
        FrameError::TooLarge { len, max } => {
            assert_eq!(max, MAX_FRAME_LEN);
            assert!(len > MAX_FRAME_LEN);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn frame_buffer_debug_shows_no_content() {
    let mut buffer = FrameBuffer::new();
    buffer
        .push(&encode_payload("\"fake-password-123\"").unwrap()[..10])
        .unwrap();
    let debug = format!("{buffer:?}");
    assert!(!debug.contains("fake"), "{debug}");
    assert!(debug.contains("buffered: 10"), "{debug}");
}

#[test]
fn frame_buffer_compaction_keeps_partial_frames() {
    // Push a frame and half of another, consume the first, then push again: compaction moves
    // the half frame to the front (and wipes what was behind it; that part is not observable
    // without unsafe code and is checked by reading `FrameBuffer::compact`).
    let first = encode_payload("\"fake-secret-aaaa\"").unwrap();
    let second = encode_payload("\"bbbb\"").unwrap();
    let mut buffer = FrameBuffer::new();
    let mut chunk = first.to_vec();
    chunk.extend_from_slice(&second[..5]);
    buffer.push(&chunk).unwrap();
    assert_eq!(
        &**buffer.next_payload().unwrap().unwrap(),
        "\"fake-secret-aaaa\""
    );
    buffer.push(&second[5..]).unwrap();
    assert_eq!(&**buffer.next_payload().unwrap().unwrap(), "\"bbbb\"");
    assert_eq!(buffer.buffered(), 0);
}

#[test]
fn every_truncation_is_incomplete_with_exact_need() {
    let bytes = ping(1);
    for cut in 0..bytes.len() {
        match split_frame(&bytes[..cut]).unwrap() {
            Split::Incomplete { needed } => {
                let expected = if cut < HEADER_LEN {
                    HEADER_LEN - cut
                } else {
                    bytes.len() - cut
                };
                assert_eq!(needed, expected, "cut at {cut}");
            }
            Split::Complete { .. } => panic!("complete at {cut}"),
        }
        assert!(matches!(
            decode::<ClientMessage>(&bytes[..cut]).unwrap(),
            Decoded::Incomplete { .. }
        ));
    }
}

#[test]
fn several_frames_in_one_buffer() {
    let mut bytes = ping(1);
    bytes.extend(ping(2));
    bytes.extend(ping(3));
    let mut rest: &[u8] = &bytes;
    let mut ids = vec![];
    while !rest.is_empty() {
        match decode::<ClientMessage>(rest).unwrap() {
            Decoded::Complete {
                message: ClientMessage::Request { id, .. },
                rest: tail,
            } => {
                ids.push(id.0);
                rest = tail;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(ids, vec![1, 2, 3]);
}

#[test]
fn frame_buffer_handles_sticky_and_split_chunks() {
    let mut stream = ping(1);
    stream.extend(ping(2));
    stream.extend(ping(3));
    // Feed the stream in every chunk size from one byte to all at once.
    for chunk in 1..=stream.len() {
        let mut buffer = FrameBuffer::new();
        let mut ids = vec![];
        for piece in stream.chunks(chunk) {
            buffer.push(piece).unwrap();
            while let Some(payload) = buffer.next_payload().unwrap() {
                match ClientMessage::from_json(&payload).unwrap() {
                    ClientMessage::Request { id, .. } => ids.push(id.0),
                    ClientMessage::Hello(_) => panic!("hello"),
                }
            }
        }
        assert_eq!(ids, vec![1, 2, 3], "chunk size {chunk}");
        assert_eq!(buffer.buffered(), 0);
    }
}

#[test]
fn zero_length_is_fatal() {
    let bytes = [0u8, 0, 0, 0, b'{'];
    let err = split_frame(&bytes).unwrap_err();
    assert_eq!(err, FrameError::Empty);
    assert!(err.is_fatal());
    assert_eq!(encode_payload("").unwrap_err(), FrameError::Empty);

    let mut buffer = FrameBuffer::new();
    buffer.push(&bytes).unwrap();
    assert_eq!(buffer.next_payload().unwrap_err(), FrameError::Empty);
    // Fatal errors stick.
    assert_eq!(buffer.next_payload().unwrap_err(), FrameError::Empty);
}

#[test]
fn oversized_length_is_rejected_from_the_header_alone() {
    let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
    // Only the header: the reader must refuse before any payload arrives.
    let err = split_frame(&len.to_le_bytes()).unwrap_err();
    assert_eq!(
        err,
        FrameError::TooLarge {
            len: MAX_FRAME_LEN + 1,
            max: MAX_FRAME_LEN
        }
    );
    assert!(err.is_fatal());
    let err = split_frame(&u32::MAX.to_le_bytes()).unwrap_err();
    assert!(matches!(err, FrameError::TooLarge { .. }));
}

#[test]
fn largest_length_is_accepted() {
    let len = u32::try_from(MAX_FRAME_LEN).unwrap();
    match split_frame(&len.to_le_bytes()).unwrap() {
        Split::Incomplete { needed } => assert_eq!(needed, MAX_FRAME_LEN),
        Split::Complete { .. } => panic!("complete"),
    }
    let payload = format!("\"{}\"", "a".repeat(MAX_FRAME_LEN - 2));
    let bytes = encode_payload(&payload).unwrap();
    assert!(matches!(
        decode::<String>(&bytes).unwrap(),
        Decoded::Complete { .. }
    ));
    let too_long = format!("\"{}\"", "a".repeat(MAX_FRAME_LEN - 1));
    assert!(matches!(
        encode_payload(&too_long).unwrap_err(),
        FrameError::TooLarge { .. }
    ));
    assert!(matches!(
        encode(&too_long[1..too_long.len() - 1]).unwrap_err(),
        FrameError::TooLarge { .. }
    ));
}

#[test]
fn invalid_utf8_is_skippable() {
    let mut bytes = frame_bytes(&[b'"', 0xff, 0xfe, b'"']);
    bytes.extend(ping(9));
    let err = split_frame(&bytes).unwrap_err();
    assert_eq!(
        err,
        FrameError::InvalidUtf8 {
            valid_up_to: 1,
            frame_len: 4
        }
    );
    assert!(!err.is_fatal());
    assert_eq!(err.skip_len(), Some(HEADER_LEN + 4));

    let mut buffer = FrameBuffer::new();
    buffer.push(&bytes).unwrap();
    assert!(matches!(
        buffer.next_payload().unwrap_err(),
        FrameError::InvalidUtf8 { .. }
    ));
    let payload = buffer.next_payload().unwrap().unwrap();
    assert!(matches!(
        ClientMessage::from_json(&payload).unwrap(),
        ClientMessage::Request {
            id: RequestId(9),
            ..
        }
    ));
}

#[test]
fn invalid_json_and_wrong_shape_are_distinguished() {
    let bytes = frame_bytes(b"{\"kind\": ");
    let err = decode::<ClientMessage>(&bytes).unwrap_err();
    assert!(
        matches!(err, FrameError::InvalidJson { frame_len: 9, .. }),
        "{err:?}"
    );
    assert_eq!(err.skip_len(), Some(bytes.len()));

    let bytes = frame_bytes(br#"{"kind":"request","id":"x"}"#);
    let err = decode::<ClientMessage>(&bytes).unwrap_err();
    assert!(matches!(err, FrameError::Schema { .. }), "{err:?}");
    assert!(!err.is_fatal());
}

#[test]
fn schema_errors_do_not_quote_values() {
    // The value would end up in the serde message ("invalid type: string ..."), which the
    // codec deliberately drops.
    let bytes = frame_bytes(br#"{"kind":"request","id":"fake-password-123"}"#);
    let err = decode::<ClientMessage>(&bytes).unwrap_err();
    assert!(!err.to_string().contains("fake-password-123"));
    let inbound =
        ClientMessage::from_json(r#"{"kind":"request","id":"fake-password-123"}"#).unwrap_err();
    assert!(!inbound.to_string().contains("fake-password-123"));
    assert!(!format!("{:?}", inbound.to_error_info()).contains("fake-password-123"));
}

#[test]
fn buffer_refuses_unbounded_growth() {
    let mut buffer = FrameBuffer::new();
    let chunk = vec![0u8; FrameBuffer::MAX_BUFFERED];
    buffer.push(&chunk).unwrap();
    assert_eq!(
        buffer.push(&[0]).unwrap_err(),
        FrameError::BufferFull {
            max: FrameBuffer::MAX_BUFFERED
        }
    );
    assert_eq!(buffer.buffered(), FrameBuffer::MAX_BUFFERED);
}

#[test]
fn non_object_payloads_are_rejected_cleanly() {
    for payload in ["[]", "3", "null", "\"text\"", "{}", "{\"kind\":3}"] {
        let err = ClientMessage::from_json(payload).unwrap_err();
        assert_eq!(err.request_id, None, "{payload}");
        let err = ServerMessage::from_json(payload).unwrap_err();
        assert_eq!(err.request_id, None, "{payload}");
    }
}

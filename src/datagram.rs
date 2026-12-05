//! Bounded WebTransport datagram framing for ephemeral high-frequency messages.
//!
//! WebTransport datagrams are unreliable, unordered, and MTU-bounded — ideal
//! for high-frequency ephemeral state such as 60 Hz presence/cursor updates
//! that should never stall the reliable Cap'n Proto RPC stream.
//!
//! # Wire format
//!
//! Every [`DatagramFrame`] begins with a 2-byte header:
//!
//! | Offset | Length | Field |
//! |--------|--------|-------|
//! | `0` | `1` | Wire format version ([`DATAGRAM_VERSION`] = `1`) |
//! | `1` | `1` | `channel` (`u8`, application-defined multiplex tag) |
//! | `2..` | `1..=MAX_DATAGRAM_PAYLOAD` | Non-empty payload bytes |

/// Wire format version byte prefixed to every [`DatagramFrame`].
pub const DATAGRAM_VERSION: u8 = 1;

/// Length in bytes of the datagram frame header (1-byte version + 1-byte channel).
pub const DATAGRAM_HEADER_LEN: usize = 2;

/// Maximum payload length in bytes carried by a single [`DatagramFrame`].
///
/// Sized conservatively to fit comfortably inside standard QUIC datagram MTU
/// budgets alongside IP/UDP/QUIC/HTTP3 framing overhead.
pub const MAX_DATAGRAM_PAYLOAD: usize = 1152;

/// Maximum wire length in bytes of an encoded [`DatagramFrame`]
/// ([`DATAGRAM_HEADER_LEN`] + [`MAX_DATAGRAM_PAYLOAD`]).
pub const MAX_DATAGRAM_FRAME_BYTES: usize = DATAGRAM_HEADER_LEN + MAX_DATAGRAM_PAYLOAD;

/// A bounded, channel-tagged WebTransport datagram frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFrame {
    /// Application-defined channel identifier (for example, cursor presence vs. voice).
    pub channel: u8,
    /// Non-empty payload bytes, bounded by [`MAX_DATAGRAM_PAYLOAD`].
    pub payload: Vec<u8>,
}

/// Errors produced while encoding, decoding, sending, or receiving WebTransport datagrams.
#[derive(Debug, thiserror::Error)]
pub enum DatagramError {
    /// Received datagram was zero bytes long.
    #[error("datagram is empty")]
    Empty,
    /// Received datagram was shorter than [`DATAGRAM_HEADER_LEN`].
    #[error("datagram header truncated: got {len} bytes (expected at least {expected})")]
    TruncatedHeader {
        /// Actual wire length received.
        len: usize,
        /// Minimum header length required.
        expected: usize,
    },
    /// Wire header carried an unsupported version byte.
    #[error("unsupported datagram version {found} (expected {expected})")]
    UnsupportedVersion {
        /// Version byte found on the wire.
        found: u8,
        /// Version byte supported by this implementation.
        expected: u8,
    },
    /// Frame carried an empty payload.
    #[error("datagram payload must not be empty")]
    EmptyPayload,
    /// Payload (or encoded wire frame) exceeded the allowed size bound.
    #[error("datagram size {len} bytes exceeds maximum of {max} bytes")]
    Oversized {
        /// Actual payload or wire size.
        len: usize,
        /// Maximum permitted size.
        max: usize,
    },
    /// Peer or local QUIC transport does not have WebTransport datagrams enabled.
    #[error("WebTransport datagrams are not supported on this connection")]
    Unsupported,
    /// Underlying transport error while sending or receiving a datagram.
    #[error("datagram transport error: {0}")]
    Transport(String),
}

impl DatagramFrame {
    /// Create a validated [`DatagramFrame`] whose payload is non-empty and
    /// within [`MAX_DATAGRAM_PAYLOAD`].
    ///
    /// # Errors
    ///
    /// Returns [`DatagramError::EmptyPayload`] if `payload` is empty or
    /// [`DatagramError::Oversized`] if `payload.len() > MAX_DATAGRAM_PAYLOAD`.
    pub fn new(channel: u8, payload: Vec<u8>) -> Result<Self, DatagramError> {
        validate_payload_len(payload.len(), MAX_DATAGRAM_PAYLOAD)?;
        Ok(Self { channel, payload })
    }

    /// Encode this frame to wire bytes, enforcing `max_payload` capped at
    /// [`MAX_DATAGRAM_PAYLOAD`].
    ///
    /// # Errors
    ///
    /// Returns [`DatagramError::EmptyPayload`] or [`DatagramError::Oversized`].
    pub fn encode(&self, max_payload: usize) -> Result<Vec<u8>, DatagramError> {
        let limit = max_payload.min(MAX_DATAGRAM_PAYLOAD);
        validate_payload_len(self.payload.len(), limit)?;
        let mut out = Vec::with_capacity(DATAGRAM_HEADER_LEN + self.payload.len());
        out.push(DATAGRAM_VERSION);
        out.push(self.channel);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Parse a wire datagram into a [`DatagramFrame`], enforcing `max_payload`
    /// capped at [`MAX_DATAGRAM_PAYLOAD`].
    ///
    /// # Errors
    ///
    /// Returns [`DatagramError`] if the datagram is empty, truncated, uses an
    /// unsupported version, carries an empty payload, or exceeds `max_payload`.
    pub fn decode(bytes: &[u8], max_payload: usize) -> Result<Self, DatagramError> {
        let (channel, payload) = decode_slice(bytes, max_payload)?;
        Ok(Self {
            channel,
            payload: payload.to_vec(),
        })
    }
}

/// Zero-copy parser returning `(channel, payload_slice)` after validating
/// version, non-empty payload, and `max_payload` (capped at [`MAX_DATAGRAM_PAYLOAD`]).
///
/// # Errors
///
/// Returns [`DatagramError`] on empty, truncated, bad-version, empty-payload,
/// or oversized datagrams.
pub fn decode_slice(bytes: &[u8], max_payload: usize) -> Result<(u8, &[u8]), DatagramError> {
    if bytes.is_empty() {
        return Err(DatagramError::Empty);
    }
    if bytes.len() < DATAGRAM_HEADER_LEN {
        return Err(DatagramError::TruncatedHeader {
            len: bytes.len(),
            expected: DATAGRAM_HEADER_LEN,
        });
    }
    let version = bytes[0];
    if version != DATAGRAM_VERSION {
        return Err(DatagramError::UnsupportedVersion {
            found: version,
            expected: DATAGRAM_VERSION,
        });
    }
    let channel = bytes[1];
    let payload = &bytes[DATAGRAM_HEADER_LEN..];
    let limit = max_payload.min(MAX_DATAGRAM_PAYLOAD);
    validate_payload_len(payload.len(), limit)?;
    Ok((channel, payload))
}

/// Validate and parse a received datagram slice with `max_payload` capped at
/// [`MAX_DATAGRAM_PAYLOAD`].
///
/// # Errors
///
/// Returns [`DatagramError`] if validation fails.
pub fn parse_datagram_checked(
    bytes: &[u8],
    max_payload: usize,
) -> Result<DatagramFrame, DatagramError> {
    DatagramFrame::decode(bytes, max_payload)
}

fn validate_payload_len(len: usize, limit: usize) -> Result<(), DatagramError> {
    if len == 0 {
        return Err(DatagramError::EmptyPayload);
    }
    if len > limit {
        return Err(DatagramError::Oversized { len, max: limit });
    }
    Ok(())
}

/// Validate, encode, and send a [`DatagramFrame`] over a native WebTransport
/// [`wtransport::Connection`], checking both [`MAX_DATAGRAM_PAYLOAD`] and the
/// connection's live `max_datagram_size()`.
///
/// # Errors
///
/// Returns [`DatagramError::Unsupported`] if the connection does not support
/// datagrams, [`DatagramError::EmptyPayload`] / [`DatagramError::Oversized`]
/// if the frame violates size bounds, or [`DatagramError::Transport`] if the
/// underlying `wtransport` send fails.
#[cfg(not(target_arch = "wasm32"))]
pub fn send_datagram_checked(
    connection: &wtransport::Connection,
    frame: &DatagramFrame,
) -> Result<(), DatagramError> {
    let conn_max = connection
        .max_datagram_size()
        .ok_or(DatagramError::Unsupported)?;
    if conn_max <= DATAGRAM_HEADER_LEN {
        return Err(DatagramError::Oversized {
            len: DATAGRAM_HEADER_LEN + frame.payload.len(),
            max: conn_max,
        });
    }
    let max_payload = (conn_max - DATAGRAM_HEADER_LEN).min(MAX_DATAGRAM_PAYLOAD);
    let encoded = frame.encode(max_payload)?;
    connection
        .send_datagram(encoded)
        .map_err(|e| DatagramError::Transport(e.to_string()))
}

/// Receive and validate the next datagram from a native WebTransport
/// [`wtransport::Connection`].
///
/// # Errors
///
/// Returns [`DatagramError::Transport`] if receiving fails or any validation
/// error from [`parse_datagram_checked`].
#[cfg(not(target_arch = "wasm32"))]
pub async fn recv_datagram_checked(
    connection: &wtransport::Connection,
    max_payload: usize,
) -> Result<DatagramFrame, DatagramError> {
    let dgram = connection
        .receive_datagram()
        .await
        .map_err(|e| DatagramError::Transport(e.to_string()))?;
    parse_datagram_checked(dgram.payload().as_ref(), max_payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_encode_decode_round_trip() {
        let frame = DatagramFrame::new(7, b"cursor:120,340".to_vec()).expect("valid frame");
        let wire = frame.encode(MAX_DATAGRAM_PAYLOAD).expect("encodes");
        assert_eq!(wire[0], DATAGRAM_VERSION);
        assert_eq!(wire[1], 7);
        assert_eq!(&wire[2..], b"cursor:120,340");

        let parsed = parse_datagram_checked(&wire, MAX_DATAGRAM_PAYLOAD).expect("parses");
        assert_eq!(parsed, frame);

        let (ch, slice) = decode_slice(&wire, MAX_DATAGRAM_PAYLOAD).expect("zero-copy slice");
        assert_eq!(ch, 7);
        assert_eq!(slice, b"cursor:120,340");
    }

    #[test]
    fn rejects_empty_truncated_bad_version_empty_payload_and_oversized() {
        assert!(matches!(
            parse_datagram_checked(&[], MAX_DATAGRAM_PAYLOAD),
            Err(DatagramError::Empty)
        ));
        assert!(matches!(
            parse_datagram_checked(&[DATAGRAM_VERSION], MAX_DATAGRAM_PAYLOAD),
            Err(DatagramError::TruncatedHeader {
                len: 1,
                expected: 2
            })
        ));
        assert!(matches!(
            parse_datagram_checked(&[2, 0, 42], MAX_DATAGRAM_PAYLOAD),
            Err(DatagramError::UnsupportedVersion {
                found: 2,
                expected: DATAGRAM_VERSION
            })
        ));
        assert!(matches!(
            parse_datagram_checked(&[DATAGRAM_VERSION, 1], MAX_DATAGRAM_PAYLOAD),
            Err(DatagramError::EmptyPayload)
        ));
        assert!(matches!(
            DatagramFrame::new(1, Vec::new()),
            Err(DatagramError::EmptyPayload)
        ));
        assert!(matches!(
            DatagramFrame::new(1, vec![0u8; MAX_DATAGRAM_PAYLOAD + 1]),
            Err(DatagramError::Oversized {
                len,
                max: MAX_DATAGRAM_PAYLOAD
            }) if len == MAX_DATAGRAM_PAYLOAD + 1
        ));

        // Caller-specified smaller bound is also honored.
        let frame = DatagramFrame::new(3, vec![1u8; 64]).expect("valid under global max");
        assert!(matches!(
            frame.encode(32),
            Err(DatagramError::Oversized { len: 64, max: 32 })
        ));
        let wire = frame.encode(MAX_DATAGRAM_PAYLOAD).expect("encodes");
        assert!(matches!(
            parse_datagram_checked(&wire, 32),
            Err(DatagramError::Oversized { len: 64, max: 32 })
        ));

        // Caller passing a bound larger than MAX_DATAGRAM_PAYLOAD is clamped.
        let mut huge = vec![DATAGRAM_VERSION, 1];
        huge.extend(vec![0u8; MAX_DATAGRAM_PAYLOAD + 1]);
        assert!(matches!(
            parse_datagram_checked(&huge, usize::MAX),
            Err(DatagramError::Oversized {
                len,
                max: MAX_DATAGRAM_PAYLOAD
            }) if len == MAX_DATAGRAM_PAYLOAD + 1
        ));
    }
}

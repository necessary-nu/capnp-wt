//! Bounded unidirectional stream framing for bulk transfers.
//!
//! Bulk payloads (assets, fonts, attachments, binary snapshots) MUST NOT ride
//! on the bidirectional Cap'n Proto RPC stream, where large blobs would cause
//! head-of-line blocking and inflate RPC message traversal budgets. Instead,
//! an RPC call exchanges metadata (`transfer_id`, `byte_len`, `content_digest`),
//! and the raw bytes flow on a dedicated unidirectional stream (WebTransport
//! or iroh) prefixed by [`UniStreamHeader`].
//!
//! # Wire format
//!
//! Every unidirectional stream starts with a fixed [`WIRE_HEADER_LEN`]-byte
//! big-endian header:
//!
//! | Offset | Length | Field |
//! |--------|--------|-------|
//! | `0` | `1` | Wire format version ([`HEADER_VERSION`] = `1`) |
//! | `1..9` | `8` | `transfer_id` (`u64`, big-endian) |
//! | `9..17` | `8` | `byte_len` (`u64`, big-endian) |
//! | `17..49` | `32` | `content_digest` (`[u8; 32]`, e.g. BLAKE3 or SHA-256) |
//!
//! Immediately following the header are exactly `byte_len` payload bytes,
//! followed by clean stream EOF. Receivers reject streams whose `byte_len`
//! exceeds `max_bytes`, that hit premature EOF before `byte_len` bytes, or
//! that carry trailing bytes past `byte_len`.

use futures::io::{
    AsyncRead as FuturesAsyncRead, AsyncReadExt as _, AsyncWrite as FuturesAsyncWrite,
    AsyncWriteExt as _,
};

/// Wire format version byte prefixed to every [`UniStreamHeader`].
pub const HEADER_VERSION: u8 = 1;

/// Length in bytes of the fixed big-endian fields (`transfer_id` + `byte_len` + `content_digest`).
pub const HEADER_BODY_LEN: usize = 8 + 8 + 32;

/// Total wire length in bytes of an encoded [`UniStreamHeader`] (1-byte version + 48-byte body).
pub const WIRE_HEADER_LEN: usize = 1 + HEADER_BODY_LEN;

/// Fixed-size metadata header sent at the start of a unidirectional bulk
/// transfer stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UniStreamHeader {
    /// Application-defined identifier correlating this stream with an RPC call.
    pub transfer_id: u64,
    /// Exact payload length in bytes that follows this header on the stream.
    pub byte_len: u64,
    /// 32-byte content digest (e.g. BLAKE3 or SHA-256) for integrity verification.
    pub content_digest: [u8; 32],
}

/// Errors produced while encoding, decoding, sending, or receiving a
/// unidirectional bulk transfer stream.
#[derive(Debug, thiserror::Error)]
pub enum UniStreamError {
    /// Wire header carried an unsupported version byte.
    #[error("unsupported uni-stream header version {found} (expected {expected})")]
    UnsupportedVersion {
        /// Version byte found on the wire.
        found: u8,
        /// Version byte supported by this implementation.
        expected: u8,
    },
    /// Input slice did not match [`WIRE_HEADER_LEN`].
    #[error("invalid uni-stream header length {found} (expected {expected})")]
    InvalidHeaderLength {
        /// Slice length provided.
        found: usize,
        /// Expected fixed wire header length.
        expected: usize,
    },
    /// Declared payload length exceeds the caller-configured `max_bytes` bound.
    #[error("uni-stream payload length {byte_len} exceeds maximum bound of {max_bytes} bytes")]
    PayloadTooLarge {
        /// Declared length in the header (or payload slice).
        byte_len: u64,
        /// Configured upper bound.
        max_bytes: u64,
    },
    /// Caller-supplied payload slice length does not match `header.byte_len`.
    #[error("uni-stream header declares {header_len} bytes, but payload has {actual_len} bytes")]
    PayloadLengthMismatch {
        /// Length declared in [`UniStreamHeader::byte_len`].
        header_len: u64,
        /// Actual length of the supplied payload slice.
        actual_len: usize,
    },
    /// Stream reached EOF before delivering the declared number of bytes.
    #[error("uni-stream ended prematurely after {received} bytes (expected {expected})")]
    UnexpectedEof {
        /// Number of bytes declared in the header.
        expected: u64,
        /// Number of bytes actually received before EOF.
        received: u64,
    },
    /// Stream delivered extra bytes beyond the length declared in the header.
    #[error("uni-stream carried trailing bytes past declared length of {expected} bytes")]
    TrailingBytes {
        /// Number of bytes declared in the header.
        expected: u64,
    },
    /// Underlying stream I/O failure.
    #[error("uni-stream I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl UniStreamHeader {
    /// Construct a new [`UniStreamHeader`].
    #[must_use]
    pub const fn new(transfer_id: u64, byte_len: u64, content_digest: [u8; 32]) -> Self {
        Self {
            transfer_id,
            byte_len,
            content_digest,
        }
    }

    /// Encode this header into its fixed [`WIRE_HEADER_LEN`]-byte big-endian wire form.
    #[must_use]
    pub fn encode(&self) -> [u8; WIRE_HEADER_LEN] {
        let mut buf = [0u8; WIRE_HEADER_LEN];
        buf[0] = HEADER_VERSION;
        buf[1..9].copy_from_slice(&self.transfer_id.to_be_bytes());
        buf[9..17].copy_from_slice(&self.byte_len.to_be_bytes());
        buf[17..49].copy_from_slice(&self.content_digest);
        buf
    }

    /// Decode a fixed-size wire header and enforce `byte_len <= max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`UniStreamError::UnsupportedVersion`] if byte `0` is not
    /// [`HEADER_VERSION`], or [`UniStreamError::PayloadTooLarge`] if the
    /// declared `byte_len` exceeds `max_bytes`.
    pub fn decode(bytes: &[u8; WIRE_HEADER_LEN], max_bytes: u64) -> Result<Self, UniStreamError> {
        let version = bytes[0];
        if version != HEADER_VERSION {
            return Err(UniStreamError::UnsupportedVersion {
                found: version,
                expected: HEADER_VERSION,
            });
        }
        let mut transfer_id_bytes = [0u8; 8];
        transfer_id_bytes.copy_from_slice(&bytes[1..9]);
        let transfer_id = u64::from_be_bytes(transfer_id_bytes);

        let mut byte_len_bytes = [0u8; 8];
        byte_len_bytes.copy_from_slice(&bytes[9..17]);
        let byte_len = u64::from_be_bytes(byte_len_bytes);

        if byte_len > max_bytes {
            return Err(UniStreamError::PayloadTooLarge {
                byte_len,
                max_bytes,
            });
        }

        let mut content_digest = [0u8; 32];
        content_digest.copy_from_slice(&bytes[17..49]);

        Ok(Self {
            transfer_id,
            byte_len,
            content_digest,
        })
    }

    /// Decode a header from a byte slice, checking exact length and `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`UniStreamError::InvalidHeaderLength`] if `bytes.len() != WIRE_HEADER_LEN`,
    /// or any error from [`Self::decode`].
    pub fn decode_slice(bytes: &[u8], max_bytes: u64) -> Result<Self, UniStreamError> {
        let fixed: &[u8; WIRE_HEADER_LEN] =
            bytes
                .try_into()
                .map_err(|_| UniStreamError::InvalidHeaderLength {
                    found: bytes.len(),
                    expected: WIRE_HEADER_LEN,
                })?;
        Self::decode(fixed, max_bytes)
    }

    /// Validate that `payload` matches `self.byte_len` and stays within `max_bytes`.
    fn validate_send(&self, payload: &[u8], max_bytes: u64) -> Result<(), UniStreamError> {
        let actual = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        if actual != self.byte_len {
            return Err(UniStreamError::PayloadLengthMismatch {
                header_len: self.byte_len,
                actual_len: payload.len(),
            });
        }
        if self.byte_len > max_bytes {
            return Err(UniStreamError::PayloadTooLarge {
                byte_len: self.byte_len,
                max_bytes,
            });
        }
        Ok(())
    }
}

/// Write a framed unidirectional bulk transfer onto any `futures::io::AsyncWrite` stream
/// and close it cleanly.
///
/// Available on both native and `wasm32` targets.
///
/// # Errors
///
/// Returns an error if `payload.len() != header.byte_len`, `header.byte_len > max_bytes`,
/// or the underlying writer fails.
pub async fn write_uni_stream_futures<W>(
    writer: &mut W,
    header: &UniStreamHeader,
    payload: &[u8],
    max_bytes: u64,
) -> Result<(), UniStreamError>
where
    W: FuturesAsyncWrite + Unpin,
{
    header.validate_send(payload, max_bytes)?;
    let encoded = header.encode();
    writer.write_all(&encoded).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    writer.close().await?;
    Ok(())
}

/// Read a framed unidirectional bulk transfer from any `futures::io::AsyncRead` stream,
/// enforcing `max_bytes`, exact payload length, and clean EOF with no trailing bytes.
///
/// Available on both native and `wasm32` targets.
///
/// # Errors
///
/// Returns an error on malformed headers, unsupported versions, payloads exceeding
/// `max_bytes`, premature EOF, trailing bytes, or underlying I/O failure.
pub async fn read_uni_stream_futures<R>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<(UniStreamHeader, Vec<u8>), UniStreamError>
where
    R: FuturesAsyncRead + Unpin,
{
    let mut header_buf = [0u8; WIRE_HEADER_LEN];
    read_exact_futures(reader, &mut header_buf, WIRE_HEADER_LEN as u64).await?;
    let header = UniStreamHeader::decode(&header_buf, max_bytes)?;

    let len = usize::try_from(header.byte_len).map_err(|_| UniStreamError::PayloadTooLarge {
        byte_len: header.byte_len,
        max_bytes,
    })?;
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_futures(reader, &mut payload, header.byte_len).await?;
    }

    let mut trailing = [0u8; 1];
    let extra = reader.read(&mut trailing).await?;
    if extra != 0 {
        return Err(UniStreamError::TrailingBytes {
            expected: header.byte_len,
        });
    }

    Ok((header, payload))
}

async fn read_exact_futures<R>(
    reader: &mut R,
    buf: &mut [u8],
    expected_total: u64,
) -> Result<(), UniStreamError>
where
    R: FuturesAsyncRead + Unpin,
{
    let mut offset = 0;
    while offset < buf.len() {
        let n = reader.read(&mut buf[offset..]).await?;
        if n == 0 {
            return Err(UniStreamError::UnexpectedEof {
                expected: expected_total,
                received: offset as u64,
            });
        }
        offset += n;
    }
    Ok(())
}

/// Write a framed unidirectional bulk transfer onto any `tokio::io::AsyncWrite` stream
/// and shut down the write half cleanly.
///
/// # Errors
///
/// Returns an error if `payload.len() != header.byte_len`, `header.byte_len > max_bytes`,
/// or the underlying writer fails.
#[cfg(not(target_arch = "wasm32"))]
pub async fn write_uni_stream<W>(
    writer: &mut W,
    header: &UniStreamHeader,
    payload: &[u8],
    max_bytes: u64,
) -> Result<(), UniStreamError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;

    header.validate_send(payload, max_bytes)?;
    let encoded = header.encode();
    writer.write_all(&encoded).await?;
    writer.write_all(payload).await?;
    writer.shutdown().await?;
    Ok(())
}

/// Read a framed unidirectional bulk transfer from any `tokio::io::AsyncRead` stream,
/// enforcing `max_bytes`, exact payload length, and clean EOF with no trailing bytes.
///
/// # Errors
///
/// Returns an error on malformed headers, unsupported versions, payloads exceeding
/// `max_bytes`, premature EOF, trailing bytes, or underlying I/O failure.
#[cfg(not(target_arch = "wasm32"))]
pub async fn read_uni_stream<R>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<(UniStreamHeader, Vec<u8>), UniStreamError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let mut header_buf = [0u8; WIRE_HEADER_LEN];
    read_exact_tokio(reader, &mut header_buf, WIRE_HEADER_LEN as u64).await?;
    let header = UniStreamHeader::decode(&header_buf, max_bytes)?;

    let len = usize::try_from(header.byte_len).map_err(|_| UniStreamError::PayloadTooLarge {
        byte_len: header.byte_len,
        max_bytes,
    })?;
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_tokio(reader, &mut payload, header.byte_len).await?;
    }

    let mut trailing = [0u8; 1];
    let extra = reader.read(&mut trailing).await?;
    if extra != 0 {
        return Err(UniStreamError::TrailingBytes {
            expected: header.byte_len,
        });
    }

    Ok((header, payload))
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_exact_tokio<R>(
    reader: &mut R,
    buf: &mut [u8],
    expected_total: u64,
) -> Result<(), UniStreamError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let mut offset = 0;
    while offset < buf.len() {
        let n = reader.read(&mut buf[offset..]).await?;
        if n == 0 {
            return Err(UniStreamError::UnexpectedEof {
                expected: expected_total,
                received: offset as u64,
            });
        }
        offset += n;
    }
    Ok(())
}

/// Send a framed bulk transfer over a native unidirectional stream (from
/// either backend's [`open_uni`](crate::transport::Connection::open_uni)),
/// finish it, and wait until the peer has received all of it.
///
/// # Errors
///
/// Returns an error if validation fails (`PayloadLengthMismatch`, `PayloadTooLarge`),
/// if writing fails, or if the stream does not finish cleanly (for example,
/// because the peer stopped it after rejecting the header).
#[cfg(not(target_arch = "wasm32"))]
pub async fn send_uni_stream<S: crate::transport::SendStream>(
    mut send: S,
    header: &UniStreamHeader,
    payload: &[u8],
    max_bytes: u64,
) -> Result<(), UniStreamError> {
    use tokio::io::AsyncWriteExt as _;

    header.validate_send(payload, max_bytes)?;
    let encoded = header.encode();
    send.write_all(&encoded).await?;
    send.write_all(payload).await?;
    send.finish().await?;
    Ok(())
}

/// Receive a framed bulk transfer from a native unidirectional stream (from
/// either backend's [`accept_uni`](crate::transport::Connection::accept_uni)),
/// enforcing `max_bytes`, exact payload length, and EOF.
///
/// # Errors
///
/// Returns an error on malformed headers, unsupported versions, payloads exceeding
/// `max_bytes`, premature EOF, trailing bytes, or underlying stream I/O failure.
#[cfg(not(target_arch = "wasm32"))]
pub async fn recv_uni_stream<R: crate::transport::RecvStream>(
    mut recv: R,
    max_bytes: u64,
) -> Result<(UniStreamHeader, Vec<u8>), UniStreamError> {
    read_uni_stream(&mut recv, max_bytes).await
}

/// Send a framed bulk transfer over a browser `web_sys::WritableStream`
/// (obtained from `WebTransport.createUnidirectionalStream()`), closing it cleanly.
///
/// # Errors
///
/// Returns an error if validation fails or if locking/writing/closing the stream fails.
#[cfg(target_arch = "wasm32")]
pub async fn send_uni_stream(
    writable: &web_sys::WritableStream,
    header: &UniStreamHeader,
    payload: &[u8],
    max_bytes: u64,
) -> Result<(), UniStreamError> {
    let mut writer = crate::stream_bridge::WebSysWriter::new(writable)?;
    write_uni_stream_futures(&mut writer, header, payload, max_bytes).await
}

/// Receive a framed bulk transfer from a browser `web_sys::ReadableStream`
/// (obtained from `WebTransport.incomingUnidirectionalStreams`), enforcing
/// `max_bytes`, exact payload length, and clean EOF.
///
/// # Errors
///
/// Returns an error on malformed headers, unsupported versions, payloads exceeding
/// `max_bytes`, premature EOF, trailing bytes, or underlying stream I/O failure.
#[cfg(target_arch = "wasm32")]
pub async fn recv_uni_stream(
    readable: &web_sys::ReadableStream,
    max_bytes: u64,
) -> Result<(UniStreamHeader, Vec<u8>), UniStreamError> {
    let mut reader = crate::stream_bridge::WebSysReader::new(readable)?;
    read_uni_stream_futures(&mut reader, max_bytes).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header(byte_len: u64) -> UniStreamHeader {
        let mut digest = [0u8; 32];
        for (i, slot) in digest.iter_mut().enumerate() {
            *slot = u8::try_from(i).expect("index fits u8");
        }
        UniStreamHeader::new(0x0102_0304_0506_0708, byte_len, digest)
    }

    #[test]
    fn header_round_trip_and_wire_layout() {
        let header = sample_header(4096);
        let encoded = header.encode();
        assert_eq!(encoded.len(), WIRE_HEADER_LEN);
        assert_eq!(encoded[0], HEADER_VERSION);
        assert_eq!(&encoded[1..9], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&encoded[9..17], &4096u64.to_be_bytes());
        assert_eq!(&encoded[17..49], &header.content_digest);

        let decoded = UniStreamHeader::decode(&encoded, 4096).expect("valid header");
        assert_eq!(decoded, header);

        let decoded_slice =
            UniStreamHeader::decode_slice(&encoded, 8192).expect("valid slice header");
        assert_eq!(decoded_slice, header);
    }

    #[test]
    fn header_rejects_bad_version_oversized_and_bad_slice_length() {
        let header = sample_header(1024);
        let mut encoded = header.encode();
        encoded[0] = 99;
        assert!(matches!(
            UniStreamHeader::decode(&encoded, 2048),
            Err(UniStreamError::UnsupportedVersion {
                found: 99,
                expected: HEADER_VERSION
            })
        ));

        let valid = header.encode();
        assert!(matches!(
            UniStreamHeader::decode(&valid, 512),
            Err(UniStreamError::PayloadTooLarge {
                byte_len: 1024,
                max_bytes: 512
            })
        ));

        assert!(matches!(
            UniStreamHeader::decode_slice(&valid[..WIRE_HEADER_LEN - 1], 2048),
            Err(UniStreamError::InvalidHeaderLength {
                found: 48,
                expected: WIRE_HEADER_LEN
            })
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn tokio_duplex_round_trip_and_zero_byte_payload() {
        let payload = b"bulk asset bytes that never touch capnp framing".to_vec();
        let header = sample_header(payload.len() as u64);

        let (mut tx, mut rx) = tokio::io::duplex(64);
        let send_payload = payload.clone();
        let writer =
            tokio::spawn(
                async move { write_uni_stream(&mut tx, &header, &send_payload, 1024).await },
            );

        let (got_header, got_payload) = read_uni_stream(&mut rx, 1024)
            .await
            .expect("uni-stream read");
        writer.await.expect("join").expect("uni-stream write");
        assert_eq!(got_header, header);
        assert_eq!(got_payload, payload);

        // Zero-byte payload is also valid when header.byte_len == 0.
        let empty_header = sample_header(0);
        let (mut tx, mut rx) = tokio::io::duplex(64);
        let writer =
            tokio::spawn(async move { write_uni_stream(&mut tx, &empty_header, &[], 1024).await });
        let (got_header, got_payload) = read_uni_stream(&mut rx, 1024)
            .await
            .expect("empty uni-stream read");
        writer.await.expect("join").expect("empty uni-stream write");
        assert_eq!(got_header, empty_header);
        assert_eq!(got_payload, Vec::<u8>::new());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn tokio_duplex_rejects_premature_eof_trailing_bytes_and_oversized() {
        use tokio::io::AsyncWriteExt as _;

        // 1. Premature EOF mid-payload
        let header = sample_header(100);
        let (mut tx, mut rx) = tokio::io::duplex(256);
        let encoded = header.encode();
        tx.write_all(&encoded).await.expect("write header");
        tx.write_all(&[1u8; 40]).await.expect("write partial");
        tx.shutdown().await.expect("shutdown");
        assert!(matches!(
            read_uni_stream(&mut rx, 1024).await,
            Err(UniStreamError::UnexpectedEof {
                expected: 100,
                received: 40
            })
        ));

        // 2. Trailing bytes past header.byte_len
        let header = sample_header(8);
        let (mut tx, mut rx) = tokio::io::duplex(256);
        tx.write_all(&header.encode()).await.expect("write header");
        tx.write_all(&[2u8; 9]).await.expect("write extra byte");
        tx.shutdown().await.expect("shutdown");
        assert!(matches!(
            read_uni_stream(&mut rx, 1024).await,
            Err(UniStreamError::TrailingBytes { expected: 8 })
        ));

        // 3. Oversized rejected before reading payload
        let header = sample_header(2048);
        let (mut tx, mut rx) = tokio::io::duplex(256);
        tx.write_all(&header.encode()).await.expect("write header");
        tx.shutdown().await.expect("shutdown");
        assert!(matches!(
            read_uni_stream(&mut rx, 1024).await,
            Err(UniStreamError::PayloadTooLarge {
                byte_len: 2048,
                max_bytes: 1024
            })
        ));

        // 4. Sender rejects header/payload mismatch
        let header = sample_header(10);
        let (mut tx, _rx) = tokio::io::duplex(256);
        assert!(matches!(
            write_uni_stream(&mut tx, &header, &[0u8; 9], 1024).await,
            Err(UniStreamError::PayloadLengthMismatch {
                header_len: 10,
                actual_len: 9
            })
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn futures_io_codec_round_trip_and_trailing_check() {
        use tokio_util::compat::{TokioAsyncReadCompatExt as _, TokioAsyncWriteCompatExt as _};

        let payload = vec![0xAB; 512];
        let header = sample_header(payload.len() as u64);
        let (tx, rx) = tokio::io::duplex(64);
        let mut tx = tx.compat_write();
        let mut rx = rx.compat();

        let send_payload = payload.clone();
        let writer = tokio::spawn(async move {
            write_uni_stream_futures(&mut tx, &header, &send_payload, 1024).await
        });
        let (got_header, got_payload) = read_uni_stream_futures(&mut rx, 1024)
            .await
            .expect("futures uni-stream read");
        writer
            .await
            .expect("join")
            .expect("futures uni-stream write");
        assert_eq!(got_header, header);
        assert_eq!(got_payload, payload);
    }
}

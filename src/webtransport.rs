//! The native WebTransport backend: [`crate::transport`] over `wtransport`.
//!
//! Implemented on `wtransport`'s public connection and stream API alone, with
//! no QUIC-stack types, so moving `wtransport` to another QUIC implementation
//! is a dependency bump here.
//!
//! The peer identity is the certificate chain the TLS handshake verified: the
//! server's, on a client; on a server, the client's, which is `None` unless
//! the server asks clients for certificates.

use std::io;

use bytes::Bytes;
use wtransport::tls::CertificateChain;

use crate::transport;

/// Why an operation on a WebTransport connection failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection or session failed or was closed.
    #[error(transparent)]
    Connection(#[from] wtransport::error::ConnectionError),
    /// A stream this side opened could not be initialized.
    #[error(transparent)]
    StreamOpening(#[from] wtransport::error::StreamOpeningError),
    /// A datagram could not be sent.
    #[error(transparent)]
    SendDatagram(#[from] wtransport::error::SendDatagramError),
}

impl transport::SendStream for wtransport::SendStream {
    async fn finish(&mut self) -> io::Result<()> {
        wtransport::SendStream::finish(self)
            .await
            .map_err(io::Error::other)
    }
}

impl transport::Connection for wtransport::Connection {
    type SendStream = wtransport::SendStream;
    type RecvStream = wtransport::RecvStream;
    type PeerId = Option<CertificateChain>;
    type Error = Error;

    async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), Error> {
        Ok(wtransport::Connection::open_bi(self).await?.await?)
    }

    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), Error> {
        Ok(wtransport::Connection::accept_bi(self).await?)
    }

    async fn open_uni(&self) -> Result<Self::SendStream, Error> {
        Ok(wtransport::Connection::open_uni(self).await?.await?)
    }

    async fn accept_uni(&self) -> Result<Self::RecvStream, Error> {
        Ok(wtransport::Connection::accept_uni(self).await?)
    }

    fn send_datagram(&self, payload: Bytes) -> Result<(), Error> {
        Ok(wtransport::Connection::send_datagram(self, payload)?)
    }

    async fn recv_datagram(&self) -> Result<Bytes, Error> {
        Ok(self.receive_datagram().await?.payload())
    }

    fn max_datagram_size(&self) -> Option<usize> {
        wtransport::Connection::max_datagram_size(self)
    }

    fn peer_id(&self) -> Option<CertificateChain> {
        self.peer_identity()
    }

    fn close(&self, code: u32, reason: &[u8]) {
        wtransport::Connection::close(self, wtransport::VarInt::from_u32(code), reason);
    }

    async fn closed(&self) -> Error {
        Error::Connection(wtransport::Connection::closed(self).await)
    }
}

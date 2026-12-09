//! The iroh backend: [`crate::transport`] over `iroh` connections, QUIC
//! addressed by Ed25519 public key, with relays.
//!
//! Enabled by the `iroh` feature, on native targets only.
//!
//! # Endpoints
//!
//! [`endpoint_builder`] starts an endpoint with only what `capnp-wt` needs:
//! the `aws-lc-rs` crypto provider ([`crypto_provider`]) and the embedder's
//! ALPN. It turns on no relays and no address lookup, so the endpoint talks
//! to nothing it is not told about. Add the embedder's own relays
//! (`relay_mode(RelayMode::Custom(..))`), address lookup, secret key, and
//! bind addresses on the returned builder.
//!
//! # Peer identity
//!
//! A connection's [`peer_id`](crate::transport::Connection::peer_id) is the
//! peer's [`EndpointId`]: the Ed25519 public key it proved it holds the
//! secret key for in the TLS handshake. Check it before serving the peer,
//! and close the connection of one that is not allowed in; or reject it
//! before the application ever sees it, with an
//! `iroh::endpoint::EndpointHooks::after_handshake` hook on the endpoint.
//!
//! # Post-quantum key exchange
//!
//! `capnp-wt` builds `rustls` with `prefer-post-quantum`, so
//! [`crypto_provider`] offers the hybrid `X25519MLKEM768` group first, and two
//! endpoints built from it agree on it. [`negotiated_key_exchange_group`]
//! reports the group a connection agreed on.

use std::io;
use std::sync::Arc;

use ::iroh::EndpointId;
use ::iroh::endpoint::{Builder, Connection, RecvStream, RelayMode, SendStream, VarInt};
use bytes::Bytes;

use crate::transport;

/// Why an operation on an iroh connection failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection failed or was closed.
    #[error(transparent)]
    Connection(#[from] ::iroh::endpoint::ConnectionError),
    /// A datagram could not be sent.
    #[error(transparent)]
    SendDatagram(#[from] ::iroh::endpoint::SendDatagramError),
}

/// The `rustls` crypto provider `capnp-wt`'s iroh endpoints use: `aws-lc-rs`,
/// offering `X25519MLKEM768` first.
#[must_use]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// An iroh endpoint builder for `alpn` with [`crypto_provider`], and with no
/// relays and no address lookup.
#[must_use]
pub fn endpoint_builder(alpn: &[u8]) -> Builder {
    Builder::empty()
        .crypto_provider(crypto_provider())
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![alpn.to_vec()])
}

/// The key exchange group `connection`'s TLS handshake agreed on.
///
/// `None` if the QUIC stack's handshake data is not what this crate was
/// built against.
#[must_use]
pub fn negotiated_key_exchange_group(connection: &Connection) -> Option<rustls::NamedGroup> {
    connection
        .handshake_data()?
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .ok()?
        .negotiated_key_exchange_group
}

impl transport::SendStream for SendStream {
    async fn finish(&mut self) -> io::Result<()> {
        SendStream::finish(self).map_err(|e| io::Error::new(io::ErrorKind::NotConnected, e))?;
        match self.stopped().await {
            Ok(None) => Ok(()),
            Ok(Some(code)) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("the peer stopped the stream with code {code}"),
            )),
            Err(e) => Err(e.into()),
        }
    }
}

impl transport::Connection for Connection {
    type SendStream = SendStream;
    type RecvStream = RecvStream;
    type PeerId = EndpointId;
    type Error = Error;

    async fn open_bi(&self) -> Result<(SendStream, RecvStream), Error> {
        Ok(Connection::open_bi(self).await?)
    }

    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), Error> {
        Ok(Connection::accept_bi(self).await?)
    }

    async fn open_uni(&self) -> Result<SendStream, Error> {
        Ok(Connection::open_uni(self).await?)
    }

    async fn accept_uni(&self) -> Result<RecvStream, Error> {
        Ok(Connection::accept_uni(self).await?)
    }

    fn send_datagram(&self, payload: Bytes) -> Result<(), Error> {
        Ok(Connection::send_datagram(self, payload)?)
    }

    async fn recv_datagram(&self) -> Result<Bytes, Error> {
        Ok(self.read_datagram().await?)
    }

    fn max_datagram_size(&self) -> Option<usize> {
        Connection::max_datagram_size(self)
    }

    fn peer_id(&self) -> EndpointId {
        self.remote_id()
    }

    fn close(&self, code: u32, reason: &[u8]) {
        Connection::close(self, VarInt::from_u32(code), reason);
    }

    async fn closed(&self) -> Error {
        Error::Connection(Connection::closed(self).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_provider_offers_x25519mlkem768_first() {
        let provider = crypto_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups.first(),
            Some(&rustls::NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
    }
}

//! The connection operations `capnp-wt` needs from a native QUIC transport.
//!
//! Everything `capnp-wt` does with a native connection is expressed against
//! the [`Connection`], [`SendStream`], and [`RecvStream`] traits, so session
//! code written over them runs unchanged on either backend:
//!
//! - WebTransport ([`wtransport::Connection`], see [`crate::webtransport`]),
//!   the carrier native peers share with browsers.
//! - iroh (`iroh::endpoint::Connection`, behind the `iroh` feature, see
//!   `capnp_wt::iroh`), QUIC addressed by Ed25519 public key, with relays.
//!
//! The traits cover streams, datagrams, closing, and the peer's authenticated
//! identity, and nothing that differs between QUIC stacks: a backend is
//! implemented purely on its transport's public connection API, so a change
//! of QUIC implementation underneath a backend leaves these traits and their
//! users untouched.
//!
//! Stream halves are plain `tokio::io` [`AsyncRead`] / [`AsyncWrite`] values,
//! which is what [`crate::vat::VatNetwork`], [`crate::spawn_server`],
//! [`crate::spawn_client`], and [`crate::uni`] take, so either backend's
//! streams go straight into them.
//!
//! # Opening streams
//!
//! A plain QUIC stream (iroh) reaches the peer only once bytes are sent on
//! it, so the peer's `accept_bi` / `accept_uni` resolves only after the
//! opener has written; WebTransport writes a stream header on open. A Cap'n
//! Proto client writes its bootstrap request as soon as it starts, and a bulk
//! sender writes its [`crate::uni::UniStreamHeader`] first, so `capnp-wt`'s
//! own use of streams never waits on this.

use std::fmt::Debug;
use std::future::Future;
use std::io;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

/// The sending half of a QUIC stream.
pub trait SendStream: AsyncWrite + Unpin + Send + 'static {
    /// Ends the stream cleanly and waits until the peer has received all of
    /// it.
    ///
    /// [`AsyncWriteExt::shutdown`](tokio::io::AsyncWriteExt::shutdown) also
    /// ends the stream cleanly, but returns at once: closing the connection
    /// right after it loses whatever the peer has not yet received.
    ///
    /// # Errors
    ///
    /// Returns an error if the stream was already reset, if the peer stopped
    /// it before receiving all of it, or if the connection was lost first.
    fn finish(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

/// The receiving half of a QUIC stream: any `tokio::io` reader that can move
/// between threads.
pub trait RecvStream: AsyncRead + Unpin + Send + 'static {}

impl<T: AsyncRead + Unpin + Send + 'static> RecvStream for T {}

/// An established QUIC connection to one peer.
///
/// Handles are cheap clones of one connection; it closes when
/// [`close`](Self::close) is called or the last handle is dropped.
pub trait Connection: Clone + Send + Sync + 'static {
    /// The sending half of a stream on this connection.
    type SendStream: SendStream;
    /// The receiving half of a stream on this connection.
    type RecvStream: RecvStream;
    /// The peer's identity, as authenticated by the TLS handshake.
    type PeerId: Clone + Debug + Send + Sync + 'static;
    /// Why an operation on this connection failed.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Opens a bidirectional stream toward the peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection is closed.
    fn open_bi(
        &self,
    ) -> impl Future<Output = Result<(Self::SendStream, Self::RecvStream), Self::Error>> + Send;

    /// Accepts the next bidirectional stream the peer opens.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection is closed.
    fn accept_bi(
        &self,
    ) -> impl Future<Output = Result<(Self::SendStream, Self::RecvStream), Self::Error>> + Send;

    /// Opens a unidirectional stream toward the peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection is closed.
    fn open_uni(&self) -> impl Future<Output = Result<Self::SendStream, Self::Error>> + Send;

    /// Accepts the next unidirectional stream the peer opens.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection is closed.
    fn accept_uni(&self) -> impl Future<Output = Result<Self::RecvStream, Self::Error>> + Send;

    /// Sends one unreliable datagram to the peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer does not take datagrams, `payload` is
    /// larger than [`max_datagram_size`](Self::max_datagram_size), or the
    /// connection is closed.
    fn send_datagram(&self, payload: Bytes) -> Result<(), Self::Error>;

    /// Receives the next datagram from the peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection is closed.
    fn recv_datagram(&self) -> impl Future<Output = Result<Bytes, Self::Error>> + Send;

    /// The largest datagram payload [`send_datagram`](Self::send_datagram)
    /// takes now, or `None` if the peer does not take datagrams.
    ///
    /// May change over the life of the connection as the path MTU estimate
    /// changes.
    fn max_datagram_size(&self) -> Option<usize>;

    /// The peer's identity, as authenticated by the TLS handshake.
    ///
    /// Check it before serving the peer, and [`close`](Self::close) the
    /// connection of a peer that is not allowed in.
    fn peer_id(&self) -> Self::PeerId;

    /// Closes the connection at once, telling the peer `code` and `reason`.
    ///
    /// The meaning of `code` belongs to the application protocol (the ALPN).
    fn close(&self, code: u32, reason: &[u8]);

    /// Waits until the connection is closed, for any reason, and returns why.
    fn closed(&self) -> impl Future<Output = Self::Error> + Send;
}

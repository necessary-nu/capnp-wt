//! `capnp-wt`: cross-platform (native + `wasm32`) Cap'n Proto RPC, bounded
//! unidirectional bulk streams, and bounded datagrams over WebTransport, and
//! natively over iroh.
//!
//! # Target-independent surface
//!
//! Available on both native hosts and `wasm32-unknown-unknown`:
//!
//! - [`TRAVERSAL_LIMIT_WORDS`], [`NESTING_LIMIT`], and [`default_reader_options`]
//!   pin a shared 8 MiB / nesting-64 Cap'n Proto reader budget so native and
//!   browser peers always agree.
//! - [`SupportedCarrier`] and [`REJECTED_CARRIERS`] express the QUIC-only
//!   carrier contract.
//! - [`uni`] provides fixed-header, `max_bytes`-bounded unidirectional stream
//!   framing so bulk assets/fonts/attachments never ride on the bidirectional
//!   Cap'n Proto RPC stream.
//! - [`datagram`] provides MTU-bounded, channel-tagged datagram framing for
//!   ephemeral high-frequency messages (such as 60 Hz presence).
//!
//! # Native host (`cfg(not(target_arch = "wasm32"))`)
//!
//! Transport-neutral over [`transport::Connection`], with two backends, both
//! on `rustls` + `aws-lc-rs` (never `ring`) preferring post-quantum key
//! exchange:
//!
//! - [`webtransport`] — `wtransport` connections, the carrier native peers
//!   share with browsers.
//! - `iroh` (feature `iroh`) — iroh connections: QUIC addressed by Ed25519
//!   public key, with relays.
//!
//! Over either:
//!
//! - [`vat`] — batched two-party `VatNetwork` with slow-reader pausing, stall
//!   deadlines, unfinished-answer bounds, and process-wide memory accounting.
//! - [`budget`] — process-wide [`budget::PeerBudget`] shedding costliest peers
//!   first across serving threads.
//! - [`serving`] — thread-per-core `LocalSet` pool ([`serving::ServingThreads`])
//!   for `!Send` `RpcSystem`s.
//! - [`spawn_server`], [`spawn_server_on`], [`spawn_client`], and
//!   [`spawn_client_on`] — ergonomic drivers over either backend's streams or
//!   any custom [`vat::VatNetwork`].
//!
//! # Browser Wasm (`cfg(target_arch = "wasm32")`)
//!
//! Zero Tokio dependency:
//!
//! - [`stream_bridge`] — `futures::io::{AsyncRead, AsyncWrite}` adapters over
//!   `web_sys::ReadableStream` / `WritableStream`.
//! - [`spawn_client`] and [`spawn_client_with_options`] — drives `RpcSystem`
//!   on the browser event loop via `wasm_bindgen_futures::spawn_local`.

mod carrier;
pub mod datagram;
pub mod uni;

pub use carrier::{REJECTED_CARRIERS, SupportedCarrier};

#[cfg(not(target_arch = "wasm32"))]
pub mod budget;
#[cfg(all(feature = "iroh", not(target_arch = "wasm32")))]
pub mod iroh;
#[cfg(not(target_arch = "wasm32"))]
pub mod serving;
#[cfg(not(target_arch = "wasm32"))]
pub mod transport;
#[cfg(not(target_arch = "wasm32"))]
pub mod vat;
#[cfg(not(target_arch = "wasm32"))]
pub mod webtransport;

#[cfg(target_arch = "wasm32")]
pub mod stream_bridge;
#[cfg(target_arch = "wasm32")]
mod wasm_rpc;

#[cfg(target_arch = "wasm32")]
pub use wasm_rpc::{spawn_client, spawn_client_with_options};

/// Conservative Cap'n Proto `ReaderOptions` traversal cap in 8-byte words
/// (8 MiB = 1,048,576 words), shared by native and `wasm32` targets.
pub const TRAVERSAL_LIMIT_WORDS: usize = 8 * 1024 * 1024 / 8;

/// Conservative Cap'n Proto `ReaderOptions` nesting limit (64), shared by
/// native and `wasm32` targets.
pub const NESTING_LIMIT: i32 = 64;

/// Default Cap'n Proto [`capnp::message::ReaderOptions`] applied on both sides
/// of an RPC session (8 MiB traversal limit, nesting limit 64).
#[must_use]
pub fn default_reader_options() -> capnp::message::ReaderOptions {
    capnp::message::ReaderOptions {
        traversal_limit_in_words: Some(TRAVERSAL_LIMIT_WORDS),
        nesting_limit: NESTING_LIMIT,
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_rpc {
    use capnp::capability::Client;
    use capnp_rpc::{RpcSystem, rpc_twoparty_capnp::Side};
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::task::JoinHandle;

    use crate::{default_reader_options, vat};

    /// Install `rustls`'s `aws-lc-rs` crypto provider as the process default
    /// if no default provider is installed yet.
    ///
    /// Returns `true` if this call installed the provider, or `false` if a
    /// process-default provider was already installed.
    #[must_use]
    pub fn install_default_crypto_provider() -> bool {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .is_ok()
    }

    /// Spawn the server-side `RpcSystem` driving Cap'n Proto RPC traffic
    /// between `(send, recv)` and `bootstrap`.
    ///
    /// `(send, recv)` are the halves of the bidirectional stream carrying the
    /// RPC conversation: from either backend's
    /// [`accept_bi`](crate::transport::Connection::accept_bi), or any
    /// `tokio::io` pair.
    ///
    /// Dropping the returned `JoinHandle` detaches the task; aborting or
    /// letting the stream end shuts down the RPC system and revokes every
    /// outstanding capability. Resolves to `Some(Overrun)` if `bounds`
    /// abandoned the connection.
    ///
    /// MUST be called from within a [`tokio::task::LocalSet`]: `RpcSystem` is
    /// `!Send`.
    #[must_use]
    pub fn spawn_server<W, R>(
        send: W,
        recv: R,
        bootstrap: Client,
        bounds: Option<vat::SendBounds>,
    ) -> JoinHandle<Option<vat::Overrun>>
    where
        W: AsyncWrite + Unpin + 'static,
        R: AsyncRead + Unpin + 'static,
    {
        let network =
            vat::VatNetwork::new(recv, send, Side::Server, default_reader_options(), bounds);
        spawn_server_on(network, bootstrap)
    }

    /// [`spawn_server`] over a caller-configured [`vat::VatNetwork`] (for
    /// example, with [`vat::VatNetwork::with_answer_bounds`] and
    /// [`vat::VatNetwork::charged_to`], or custom stream types).
    ///
    /// MUST be called from within a [`tokio::task::LocalSet`].
    #[must_use]
    pub fn spawn_server_on<R: AsyncRead + Unpin + 'static>(
        network: vat::VatNetwork<R>,
        bootstrap: Client,
    ) -> JoinHandle<Option<vat::Overrun>> {
        let watch = network.watch();
        let rpc_system = RpcSystem::new(Box::new(network), Some(bootstrap));
        tokio::task::spawn_local(async move {
            let _ = rpc_system.await;
            watch.overrun()
        })
    }

    /// Spawn the client-side `RpcSystem` over `(send, recv)` and return the
    /// server's bootstrap capability alongside the driver task handle.
    ///
    /// `(send, recv)` are the halves of the bidirectional stream carrying the
    /// RPC conversation: from either backend's
    /// [`open_bi`](crate::transport::Connection::open_bi), or any `tokio::io`
    /// pair.
    ///
    /// Cast the returned generic [`Client`] to your generated interface via
    /// `capnp::capability::FromClientHook::new(bootstrap.hook)`.
    ///
    /// MUST be called from within a [`tokio::task::LocalSet`].
    #[must_use]
    pub fn spawn_client<W, R>(send: W, recv: R) -> (Client, JoinHandle<()>)
    where
        W: AsyncWrite + Unpin + 'static,
        R: AsyncRead + Unpin + 'static,
    {
        let network =
            vat::VatNetwork::new(recv, send, Side::Client, default_reader_options(), None);
        spawn_client_on(network)
    }

    /// [`spawn_client`] over a caller-configured [`vat::VatNetwork`] (for
    /// example, with custom [`capnp::message::ReaderOptions`] or in-memory
    /// duplex streams).
    ///
    /// MUST be called from within a [`tokio::task::LocalSet`].
    #[must_use]
    pub fn spawn_client_on<R: AsyncRead + Unpin + 'static>(
        network: vat::VatNetwork<R>,
    ) -> (Client, JoinHandle<()>) {
        let mut rpc_system = RpcSystem::new(Box::new(network), None);
        let bootstrap: Client = rpc_system.bootstrap(Side::Server);
        let task = tokio::task::spawn_local(async move {
            let _ = rpc_system.await;
        });
        (bootstrap, task)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native_rpc::{
    install_default_crypto_provider, spawn_client, spawn_client_on, spawn_server, spawn_server_on,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_match_shared_constants() {
        let opts = default_reader_options();
        assert_eq!(opts.traversal_limit_in_words, Some(TRAVERSAL_LIMIT_WORDS));
        assert_eq!(TRAVERSAL_LIMIT_WORDS, 8 * 1024 * 1024 / 8);
        assert_eq!(opts.nesting_limit, NESTING_LIMIT);
        assert_eq!(NESTING_LIMIT, 64);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_default_provider_offers_x25519mlkem768_first() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups.first(),
            Some(&rustls::NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
    }
}

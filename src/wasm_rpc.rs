//! Browser `wasm32` `capnp-rpc` client driver over the `web_sys` stream bridge.
//!
//! Builds a two-party `capnp_rpc::twoparty::VatNetwork` from
//! [`crate::stream_bridge`] and drives the client-side `RpcSystem` on the
//! browser event loop via `wasm_bindgen_futures::spawn_local`.

use capnp::capability::Client;
use capnp::message::ReaderOptions;
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp::Side, twoparty};
use web_sys::{ReadableStream, WritableStream};

use crate::default_reader_options;
use crate::stream_bridge::{WebSysReader, WebSysWriter};

/// Spawn the client-side `RpcSystem` over a browser WebTransport bidi stream's
/// `(readable, writable)` halves using [`default_reader_options`], returning
/// the server's bootstrap capability.
///
/// The returned [`Client`] is a generic Cap'n Proto capability — cast it to
/// your generated interface via `FromClientHook::new(client.hook)`.
///
/// # Errors
///
/// Returns an `io::Error` if either stream is already locked to a reader or
/// writer.
pub fn spawn_client(
    readable: &ReadableStream,
    writable: &WritableStream,
) -> Result<Client, std::io::Error> {
    spawn_client_with_options(readable, writable, default_reader_options())
}

/// Spawn the client-side `RpcSystem` over a browser WebTransport bidi stream's
/// `(readable, writable)` halves with explicit Cap'n Proto [`ReaderOptions`].
///
/// # Errors
///
/// Returns an `io::Error` if either stream is already locked to a reader or
/// writer.
pub fn spawn_client_with_options(
    readable: &ReadableStream,
    writable: &WritableStream,
    options: ReaderOptions,
) -> Result<Client, std::io::Error> {
    let reader = WebSysReader::new(readable)?;
    let writer = WebSysWriter::new(writable)?;
    let network = twoparty::VatNetwork::new(reader, writer, Side::Client, options);
    let mut rpc_system = RpcSystem::new(Box::new(network), None);
    let bootstrap: Client = rpc_system.bootstrap(Side::Server);
    wasm_bindgen_futures::spawn_local(async move {
        let _ = rpc_system.await;
    });
    Ok(bootstrap)
}

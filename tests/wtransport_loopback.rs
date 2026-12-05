//! Live loopback WebTransport integration tests for `capnp-wt`.
//!
//! Exercises:
//! 1. `spawn_server` <-> `spawn_client` Cap'n Proto RPC round-trip and pipelined
//!    burst over a real self-signed `wtransport` QUIC/HTTP3 session.
//! 2. Unidirectional bulk transfer (`uni::send_uni_stream` / `uni::recv_uni_stream`)
//!    and bounded datagrams (`datagram::send_datagram_checked` /
//!    `datagram::recv_datagram_checked`) over the same WebTransport connection.
//! 3. Wire interoperability between `capnp_wt::spawn_server` and
//!    `capnp_rpc::twoparty::VatNetwork` (the network `wasm32` clients use).
//! 4. `spawn_server_on` <-> `spawn_client_on` over `tokio::io::duplex` with
//!    `AnswerBounds` and `PeerBudget`.

#![cfg(not(target_arch = "wasm32"))]

use std::rc::Rc;
use std::time::Duration;

use capnp::any_pointer;
use capnp::capability::{
    Client, DispatchCallResult, FromClientHook, FromServer, Params, Promise, Results, Server,
};
use capnp::private::capability::ClientHook;
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp::Side, twoparty};
use capnp_wt::budget::PeerBudget;
use capnp_wt::datagram::{
    DatagramFrame, MAX_DATAGRAM_PAYLOAD, recv_datagram_checked, send_datagram_checked,
};
use capnp_wt::uni::{UniStreamHeader, recv_uni_stream, send_uni_stream};
use capnp_wt::vat::{AnswerBounds, SendBounds, TransportWindows, VatNetwork};
use capnp_wt::{
    default_reader_options, install_default_crypto_provider, spawn_client, spawn_client_on,
    spawn_server, spawn_server_on,
};
use tokio_util::compat::{TokioAsyncReadCompatExt as _, TokioAsyncWriteCompatExt as _};
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Endpoint, Identity, ServerConfig};

const ECHO_INTERFACE_ID: u64 = 0xCAFE_BABE_0000_0001;
const METHOD_UPPERCASE: u16 = 0;

/// Minimal schema-free Cap'n Proto capability whose method 0 uppercases a text
/// parameter and returns it.
struct UppercaseServer;

#[derive(Clone)]
struct UppercaseDispatch(Rc<UppercaseServer>);

impl std::ops::Deref for UppercaseDispatch {
    type Target = UppercaseServer;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Server for UppercaseDispatch {
    fn dispatch_call(
        self,
        interface_id: u64,
        method_id: u16,
        params: Params<any_pointer::Owned>,
        mut results: Results<any_pointer::Owned>,
    ) -> DispatchCallResult {
        if interface_id != ECHO_INTERFACE_ID || method_id != METHOD_UPPERCASE {
            return DispatchCallResult::new(
                Promise::err(capnp::Error::unimplemented("unknown method".into())),
                false,
            );
        }
        let input = match params
            .get()
            .and_then(|reader| reader.get_as::<capnp::text::Reader>())
            .and_then(|text| text.to_str().map_err(capnp::Error::from))
        {
            Ok(s) => s.to_owned(),
            Err(e) => return DispatchCallResult::new(Promise::err(e), false),
        };
        let upper = input.to_uppercase();
        if let Err(e) = results.get().set_as::<capnp::text::Owned>(upper.as_str()) {
            return DispatchCallResult::new(Promise::err(e), false);
        }
        DispatchCallResult::new(Promise::ok(()), false)
    }

    fn as_ptr(&self) -> usize {
        Rc::as_ptr(&self.0) as usize
    }
}

struct UppercaseClient {
    client: Client,
}

impl FromClientHook for UppercaseClient {
    fn new(hook: Box<dyn ClientHook>) -> Self {
        Self {
            client: Client::new(hook),
        }
    }

    fn into_client_hook(self) -> Box<dyn ClientHook> {
        self.client.hook
    }

    fn as_client_hook(&self) -> &dyn ClientHook {
        &*self.client.hook
    }
}

impl FromServer<UppercaseServer> for UppercaseClient {
    type Dispatch = UppercaseDispatch;

    fn from_server(s: Rc<UppercaseServer>) -> Self::Dispatch {
        UppercaseDispatch(s)
    }
}

fn uppercase_client() -> Client {
    let typed: UppercaseClient = capnp_rpc::new_client(UppercaseServer);
    typed.client
}

async fn call_uppercase(client: &Client, input: &str) -> Result<String, capnp::Error> {
    let mut req = client
        .hook
        .new_call(ECHO_INTERFACE_ID, METHOD_UPPERCASE, None);
    req.get().set_as::<capnp::text::Owned>(input)?;
    let resp = req.send().promise.await?;
    let text = resp.get()?.get_as::<capnp::text::Reader>()?;
    Ok(text.to_str()?.to_owned())
}

fn bind_loopback_server() -> (
    Endpoint<wtransport::endpoint::endpoint_side::Server>,
    u16,
    [u8; 32],
) {
    let _ = install_default_crypto_provider();
    let identity = Identity::self_signed(["localhost"]).expect("self-signed localhost cert");
    let cert_hash: [u8; 32] = *identity.certificate_chain().as_slice()[0].hash().as_ref();
    let config = ServerConfig::builder()
        .with_bind_default(0)
        .with_identity(identity)
        .expect("valid TLS identity")
        .build();
    let endpoint = Endpoint::server(config).expect("bind wtransport server");
    let port = endpoint.local_addr().expect("server local_addr").port();
    (endpoint, port, cert_hash)
}

async fn dial_loopback_client(
    port: u16,
    cert_hash: [u8; 32],
) -> (
    Endpoint<wtransport::endpoint::endpoint_side::Client>,
    wtransport::Connection,
) {
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_server_certificate_hashes([Sha256Digest::new(cert_hash)])
        .build();
    let endpoint = Endpoint::client(config).expect("open wtransport client");
    let conn = endpoint
        .connect(format!("https://localhost:{port}/"))
        .await
        .expect("connect to loopback wtransport server");
    (endpoint, conn)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_wtransport_rpc_uni_stream_and_datagram_round_trip() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let (server_endpoint, port, cert_hash) = bind_loopback_server();

            let server_task = tokio::task::spawn_local(async move {
                let incoming = server_endpoint.accept().await.expect("accept incoming");
                let request = incoming.await.expect("session request");
                let conn = request.accept().await.expect("accept session");

                // 1. Accept the single Cap'n Proto RPC bidi stream.
                let (send, recv) = conn.accept_bi().await.expect("accept bidi");
                let rpc_driver =
                    spawn_server(send, recv, uppercase_client(), Some(SendBounds::SERVER));

                // 2. Receive a bulk unidirectional stream from the client and verify it.
                let uni_recv = conn.accept_uni().await.expect("accept uni");
                let (header, payload) = recv_uni_stream(uni_recv, 64 * 1024)
                    .await
                    .expect("recv uni stream");
                assert_eq!(header.transfer_id, 42);
                assert_eq!(header.byte_len, payload.len() as u64);
                assert_eq!(payload, vec![0x5Au8; 12_345]);

                // 3. Receive a bounded datagram and echo it back on channel 9.
                let dgram = recv_datagram_checked(&conn, MAX_DATAGRAM_PAYLOAD)
                    .await
                    .expect("recv datagram");
                assert_eq!(dgram.channel, 3);
                assert_eq!(dgram.payload, b"presence:60hz");
                let reply = DatagramFrame::new(9, b"ack:presence".to_vec()).expect("reply frame");
                send_datagram_checked(&conn, &reply).expect("send reply datagram");

                let _ = rpc_driver.await;
            });

            let (_client_endpoint, conn) = dial_loopback_client(port, cert_hash).await;
            let (send, recv) = conn
                .open_bi()
                .await
                .expect("open_bi")
                .await
                .expect("open_bi ready");

            let (bootstrap, _client_driver) = spawn_client(send, recv);

            // Pipelined burst of RPC calls.
            let mut calls = Vec::new();
            for i in 0..32 {
                let text = format!("hello capnp-wt {i}");
                let bootstrap = bootstrap.clone();
                calls.push(async move {
                    let out = call_uppercase(&bootstrap, &text).await.expect("rpc call");
                    assert_eq!(out, text.to_uppercase());
                });
            }
            futures::future::join_all(calls).await;

            // Send a bulk payload over a dedicated uni-stream.
            let bulk = vec![0x5Au8; 12_345];
            let header = UniStreamHeader::new(42, bulk.len() as u64, [0xCC; 32]);
            let uni_send = conn
                .open_uni()
                .await
                .expect("open_uni")
                .await
                .expect("open_uni ready");
            send_uni_stream(uni_send, &header, &bulk, 64 * 1024)
                .await
                .expect("send uni stream");

            // Send an ephemeral datagram and wait for the server's reply.
            let presence = DatagramFrame::new(3, b"presence:60hz".to_vec()).expect("valid frame");
            send_datagram_checked(&conn, &presence).expect("send presence datagram");
            let reply = tokio::time::timeout(
                Duration::from_secs(5),
                recv_datagram_checked(&conn, MAX_DATAGRAM_PAYLOAD),
            )
            .await
            .expect("datagram reply timeout")
            .expect("recv reply datagram");
            assert_eq!(reply.channel, 9);
            assert_eq!(reply.payload, b"ack:presence");

            drop(conn);
            let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn twoparty_vat_network_interoperates_with_spawn_server() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let (server_endpoint, port, cert_hash) = bind_loopback_server();

            let server_task = tokio::task::spawn_local(async move {
                let incoming = server_endpoint.accept().await.expect("accept incoming");
                let request = incoming.await.expect("session request");
                let conn = request.accept().await.expect("accept session");
                let (send, recv) = conn.accept_bi().await.expect("accept bidi");
                let _ =
                    spawn_server(send, recv, uppercase_client(), Some(SendBounds::SERVER)).await;
            });

            let (_client_endpoint, conn) = dial_loopback_client(port, cert_hash).await;
            let (send, recv) = conn
                .open_bi()
                .await
                .expect("open_bi")
                .await
                .expect("open_bi ready");

            // Use capnp_rpc's stock twoparty::VatNetwork (the same codec wasm32 uses).
            let network = twoparty::VatNetwork::new(
                recv.compat(),
                send.compat_write(),
                Side::Client,
                default_reader_options(),
            );
            let mut rpc_system = RpcSystem::new(Box::new(network), None);
            let bootstrap: Client = rpc_system.bootstrap(Side::Server);
            let _driver = tokio::task::spawn_local(async move {
                let _ = rpc_system.await;
            });

            let response = call_uppercase(&bootstrap, "wasm-wire-interop")
                .await
                .expect("interop call");
            assert_eq!(response, "WASM-WIRE-INTEROP");

            drop(conn);
            let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
        })
        .await;
}

#[tokio::test]
async fn spawn_server_on_and_spawn_client_on_with_budget_and_answer_bounds() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (client_rx, client_tx) = tokio::io::split(client_io);
            let (server_rx, server_tx) = tokio::io::split(server_io);

            let budget = PeerBudget::new(16 * 1024 * 1024);
            let member = Rc::new(budget.join());
            let windows = TransportWindows {
                send: 64 * 1024,
                stream_receive: 64 * 1024,
            };

            let server_net = VatNetwork::new(
                server_rx,
                server_tx,
                Side::Server,
                default_reader_options(),
                Some(SendBounds::SERVER),
            )
            .with_answer_bounds(AnswerBounds::SERVER)
            .charged_to(member, windows);
            let server_driver = spawn_server_on(server_net, uppercase_client());

            let client_net = VatNetwork::new(
                client_rx,
                client_tx,
                Side::Client,
                default_reader_options(),
                None,
            );
            let (bootstrap, client_driver) = spawn_client_on(client_net);

            let out = call_uppercase(&bootstrap, "duplex-bounded")
                .await
                .expect("duplex call");
            assert_eq!(out, "DUPLEX-BOUNDED");

            drop(bootstrap);
            client_driver.abort();
            let overrun = tokio::time::timeout(Duration::from_secs(5), server_driver)
                .await
                .expect("server exits")
                .expect("server join");
            assert_eq!(overrun, None);
            assert_eq!(budget.charged(), 0);
        })
        .await;
}

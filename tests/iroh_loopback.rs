//! Live loopback iroh integration tests for `capnp-wt`'s `iroh` backend.
//!
//! In-process endpoints with relays and address lookup disabled dial each
//! other by direct loopback socket address. Exercises:
//! 1. The backend-neutral checks in `common` (Cap'n Proto bootstrap and
//!    calls, bounded uni-streams with oversized rejection, datagrams), run
//!    through `capnp_wt::transport` over iroh connections.
//! 2. `PeerBudget` shedding the costliest of several connections served on
//!    `ServingThreads`.
//! 3. The authenticated peer id, and using it to turn a peer away.
//! 4. Post-quantum key exchange: both ends agree on `X25519MLKEM768`.

#![cfg(all(feature = "iroh", not(target_arch = "wasm32")))]

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use capnp_rpc::rpc_twoparty_capnp::Side;
use capnp_wt::budget::PeerBudget;
use capnp_wt::iroh::{crypto_provider, endpoint_builder, negotiated_key_exchange_group};
use capnp_wt::serving::ServingThreads;
use capnp_wt::transport::Connection as _;
use capnp_wt::vat::{AnswerBounds, Overrun, SendBounds, TransportWindows, VatNetwork};
use capnp_wt::{default_reader_options, spawn_client, spawn_server, spawn_server_on};
use common::{call_uppercase, uppercase_client};
use iroh::endpoint::{ApplicationClose, Builder, Connection, ConnectionError, VarInt};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use rustls::NamedGroup;

mod common;

const ALPN: &[u8] = b"capnp-wt/test/0";
const WAIT: Duration = Duration::from_secs(10);

/// Binds `builder` on loopback only.
async fn bind_with(builder: Builder) -> Endpoint {
    builder
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .expect("loopback bind address")
        .bind()
        .await
        .expect("bind iroh endpoint")
}

async fn bind() -> Endpoint {
    bind_with(endpoint_builder(ALPN)).await
}

/// `endpoint`'s id with its loopback socket: all a peer needs to dial it
/// without relays or address lookup.
fn addr_of(endpoint: &Endpoint) -> EndpointAddr {
    let socket = *endpoint
        .bound_sockets()
        .first()
        .expect("a bound loopback socket");
    EndpointAddr::new(endpoint.id()).with_ip_addr(socket)
}

async fn accept(endpoint: &Endpoint) -> Connection {
    let incoming = endpoint.accept().await.expect("the endpoint is open");
    incoming
        .accept()
        .expect("accept incoming")
        .await
        .expect("server handshake")
}

async fn connect(client: &Endpoint, server: &Endpoint) -> Connection {
    client
        .connect(addr_of(server), ALPN)
        .await
        .expect("client handshake")
}

/// Both ends of one live loopback iroh connection, with their endpoints.
struct Pair {
    server: Connection,
    client: Connection,
    server_endpoint: Endpoint,
    client_endpoint: Endpoint,
}

async fn pair() -> Pair {
    let server_endpoint = bind().await;
    let client_endpoint = bind().await;
    let (server, client) = tokio::join!(
        accept(&server_endpoint),
        connect(&client_endpoint, &server_endpoint)
    );
    Pair {
        server,
        client,
        server_endpoint,
        client_endpoint,
    }
}

impl Pair {
    async fn close(self) {
        drop((self.server, self.client));
        self.client_endpoint.close().await;
        self.server_endpoint.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_bootstrap_and_round_trip_over_iroh() {
    let pair = pair().await;
    let (server, client) = (pair.server.clone(), pair.client.clone());
    tokio::task::LocalSet::new()
        .run_until(common::rpc_round_trip(server, client))
        .await;
    pair.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uni_stream_transfer_and_oversized_rejection_over_iroh() {
    let pair = pair().await;
    let (server, client) = (pair.server.clone(), pair.client.clone());
    tokio::task::LocalSet::new()
        .run_until(common::uni_stream_transfer_and_oversized_rejection(
            server, client,
        ))
        .await;
    pair.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagram_round_trip_over_iroh() {
    let pair = pair().await;
    let (server, client) = (pair.server.clone(), pair.client.clone());
    tokio::task::LocalSet::new()
        .run_until(common::datagram_round_trip(server, client))
        .await;
    pair.close().await;
}

/// Several peers' connections, each served on whichever serving thread has
/// fewest, all charge one process budget. A peer whose call alone takes the
/// process past it is shed, and the others are served on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_budget_sheds_the_costliest_iroh_connection() {
    let budget = PeerBudget::new(256 * 1024);
    let (report, mut reports) =
        tokio::sync::mpsc::unbounded_channel::<(EndpointId, Option<Overrun>)>();
    let serving_budget = budget.clone();
    let threads = ServingThreads::start(
        NonZeroUsize::new(2).expect("2 is non-zero"),
        move |connection: Connection| {
            let budget = serving_budget.clone();
            let report = report.clone();
            async move {
                let peer = connection.peer_id();
                let Ok((send, recv)) =
                    capnp_wt::transport::Connection::accept_bi(&connection).await
                else {
                    return;
                };
                let network = VatNetwork::new(
                    recv,
                    send,
                    Side::Server,
                    default_reader_options(),
                    Some(SendBounds::SERVER),
                )
                .with_answer_bounds(AnswerBounds::SERVER)
                .charged_to(
                    Rc::new(budget.join()),
                    TransportWindows {
                        send: 0,
                        stream_receive: 0,
                    },
                );
                let overrun = spawn_server_on(network, uppercase_client())
                    .await
                    .expect("rpc driver join");
                let _ = report.send((peer, overrun));
            }
        },
    )
    .expect("start serving threads");

    let server = bind().await;
    let modest = bind().await;
    let greedy = bind().await;

    let listening = server.clone();
    let accept_loop = tokio::spawn(async move {
        while let Some(incoming) = listening.accept().await {
            let Ok(accepting) = incoming.accept() else {
                continue;
            };
            if let Ok(connection) = accepting.await
                && threads.hand_off(connection).is_err()
            {
                return;
            }
        }
    });

    tokio::task::LocalSet::new()
        .run_until(async {
            let modest_connection = connect(&modest, &server).await;
            let (send, recv) = modest_connection.open_bi().await.expect("open bidi");
            let (modest_cap, _modest_driver) = spawn_client(send, recv);
            assert_eq!(
                call_uppercase(&modest_cap, "before").await.expect("call"),
                "BEFORE"
            );

            let greedy_connection = connect(&greedy, &server).await;
            let (send, recv) = greedy_connection.open_bi().await.expect("open bidi");
            let (greedy_cap, _greedy_driver) = spawn_client(send, recv);
            let big = "x".repeat(1024 * 1024);
            let shed = tokio::time::timeout(WAIT, call_uppercase(&greedy_cap, &big))
                .await
                .expect("the greedy call ends");
            assert!(shed.is_err(), "the greedy call is not answered");

            let (peer, overrun) = tokio::time::timeout(WAIT, reports.recv())
                .await
                .expect("a connection ends")
                .expect("a report");
            assert_eq!(peer, greedy.id(), "the costliest connection goes");
            assert!(matches!(overrun, Some(Overrun::Shed(_))), "{overrun:?}");
            assert_eq!(budget.shed_count(), 1);

            assert_eq!(
                call_uppercase(&modest_cap, "after").await.expect("call"),
                "AFTER",
                "the modest connection is still served"
            );
            drop(modest_connection);
            drop(greedy_connection);
        })
        .await;

    accept_loop.abort();
    for endpoint in [modest, greedy, server] {
        endpoint.close().await;
    }
}

/// The server sees each peer's endpoint id, as proven in the handshake, and
/// closes the connection of a peer that is not on its allow-list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_peer_id_turns_away_an_unauthorized_iroh_peer() {
    const UNAUTHORIZED: u32 = 403;

    let server = bind().await;
    let trusted = bind().await;
    let stranger = bind().await;
    let allowed: HashSet<EndpointId> = [trusted.id()].into();

    tokio::task::LocalSet::new()
        .run_until(async {
            let listening = server.clone();
            let server_task = tokio::task::spawn_local(async move {
                let mut rejected = Vec::new();
                let mut admitted = Vec::new();
                for _ in 0..2 {
                    let connection = accept(&listening).await;
                    let peer = connection.peer_id();
                    if allowed.contains(&peer) {
                        let (send, recv) = capnp_wt::transport::Connection::accept_bi(&connection)
                            .await
                            .expect("accept bidi");
                        let driver =
                            spawn_server(send, recv, uppercase_client(), Some(SendBounds::SERVER));
                        admitted.push((connection, driver));
                    } else {
                        capnp_wt::transport::Connection::close(
                            &connection,
                            UNAUTHORIZED,
                            b"unauthorized",
                        );
                        rejected.push(peer);
                    }
                }
                (rejected, admitted)
            });

            let trusted_connection = connect(&trusted, &server).await;
            assert_eq!(trusted_connection.peer_id(), server.id());
            let (send, recv) = trusted_connection.open_bi().await.expect("open bidi");
            let (cap, _driver) = spawn_client(send, recv);
            assert_eq!(
                call_uppercase(&cap, "trusted").await.expect("call"),
                "TRUSTED"
            );

            let stranger_connection = connect(&stranger, &server).await;
            let closed = tokio::time::timeout(WAIT, stranger_connection.closed())
                .await
                .expect("the stranger is closed out");
            assert!(
                matches!(
                    &closed,
                    ConnectionError::ApplicationClosed(ApplicationClose { error_code, reason })
                        if *error_code == VarInt::from_u32(UNAUTHORIZED)
                            && reason.as_ref() == b"unauthorized"
                ),
                "{closed:?}"
            );

            let (rejected, admitted) = tokio::time::timeout(WAIT, server_task)
                .await
                .expect("server ends")
                .expect("server join");
            assert_eq!(rejected, vec![stranger.id()]);
            assert_eq!(admitted.len(), 1);
            assert_eq!(admitted[0].0.peer_id(), trusted.id());
            drop((admitted, trusted_connection, stranger_connection));
        })
        .await;

    for endpoint in [trusted, stranger, server] {
        endpoint.close().await;
    }
}

/// Endpoints built with `capnp_wt::iroh::crypto_provider` agree on the hybrid
/// post-quantum group. A client offering only X25519 gets X25519, which shows
/// the group read back is the one the handshake chose.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iroh_connections_agree_on_x25519mlkem768() {
    let pair = pair().await;
    assert_eq!(
        negotiated_key_exchange_group(&pair.client),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        negotiated_key_exchange_group(&pair.server),
        Some(NamedGroup::X25519MLKEM768)
    );

    let classical = rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        ..Arc::unwrap_or_clone(crypto_provider())
    };
    let classical_client =
        bind_with(endpoint_builder(ALPN).crypto_provider(Arc::new(classical))).await;
    let (accepted, connected) = tokio::join!(
        accept(&pair.server_endpoint),
        connect(&classical_client, &pair.server_endpoint)
    );
    assert_eq!(
        negotiated_key_exchange_group(&connected),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        negotiated_key_exchange_group(&accepted),
        Some(NamedGroup::X25519)
    );
    drop((accepted, connected));
    classical_client.close().await;
    pair.close().await;
}

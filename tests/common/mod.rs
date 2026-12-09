//! Fixtures shared by the loopback integration tests: a schema-free
//! uppercasing capability, and checks written once against
//! `capnp_wt::transport` that every backend runs unchanged.
//!
//! Each check takes both ends of one connection and MUST run inside a
//! `tokio::task::LocalSet`.

#![allow(dead_code, reason = "each test binary uses its own subset")]

use std::rc::Rc;
use std::time::Duration;

use capnp::any_pointer;
use capnp::capability::{
    Client, DispatchCallResult, FromClientHook, FromServer, Params, Promise, Results, Server,
};
use capnp::private::capability::ClientHook;
use capnp_wt::datagram::{
    DatagramFrame, MAX_DATAGRAM_PAYLOAD, recv_datagram_checked, send_datagram_checked,
};
use capnp_wt::transport::Connection;
use capnp_wt::uni::{UniStreamError, UniStreamHeader, recv_uni_stream, send_uni_stream};
use capnp_wt::vat::SendBounds;
use capnp_wt::{spawn_client, spawn_server};

pub const ECHO_INTERFACE_ID: u64 = 0xCAFE_BABE_0000_0001;
pub const METHOD_UPPERCASE: u16 = 0;

const WAIT: Duration = Duration::from_secs(10);

/// Minimal schema-free Cap'n Proto capability whose method 0 uppercases a text
/// parameter and returns it.
pub struct UppercaseServer;

#[derive(Clone)]
pub struct UppercaseDispatch(Rc<UppercaseServer>);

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

pub struct UppercaseClient {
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

pub fn uppercase_client() -> Client {
    let typed: UppercaseClient = capnp_rpc::new_client(UppercaseServer);
    typed.client
}

pub async fn call_uppercase(client: &Client, input: &str) -> Result<String, capnp::Error> {
    let mut req = client
        .hook
        .new_call(ECHO_INTERFACE_ID, METHOD_UPPERCASE, None);
    req.get().set_as::<capnp::text::Owned>(input)?;
    let resp = req.send().promise.await?;
    let text = resp.get()?.get_as::<capnp::text::Reader>()?;
    Ok(text.to_str()?.to_owned())
}

/// The client bootstraps the server's capability over the bidirectional
/// stream it opens and makes a pipelined burst of calls on it.
pub async fn rpc_round_trip<C: Connection>(server: C, client: C) {
    let server_task = tokio::task::spawn_local(async move {
        let (send, recv) = server.accept_bi().await.expect("accept bidi");
        spawn_server(send, recv, uppercase_client(), Some(SendBounds::SERVER)).await
    });

    let (send, recv) = client.open_bi().await.expect("open bidi");
    let (bootstrap, client_driver) = spawn_client(send, recv);
    let calls = (0..32).map(|i| {
        let bootstrap = bootstrap.clone();
        async move {
            let text = format!("hello capnp-wt {i}");
            let out = call_uppercase(&bootstrap, &text).await.expect("rpc call");
            assert_eq!(out, text.to_uppercase());
        }
    });
    tokio::time::timeout(WAIT, futures::future::join_all(calls))
        .await
        .expect("calls answered");

    drop(bootstrap);
    client_driver.abort();
    client.close(0, b"done");
    let overrun = tokio::time::timeout(WAIT, server_task)
        .await
        .expect("server ends")
        .expect("server join")
        .expect("rpc driver join");
    assert_eq!(overrun, None);
}

/// A bounded bulk transfer arrives whole; one declaring more than the
/// receiver's bound is rejected from its header.
pub async fn uni_stream_transfer_and_oversized_rejection<C: Connection>(server: C, client: C) {
    let server_task = tokio::task::spawn_local(async move {
        let recv = server.accept_uni().await.expect("accept uni");
        let (header, payload) = recv_uni_stream(recv, 64 * 1024)
            .await
            .expect("recv uni stream");
        assert_eq!(header.transfer_id, 42);
        assert_eq!(header.byte_len, payload.len() as u64);
        assert_eq!(payload, vec![0x5Au8; 12_345]);

        let recv = server.accept_uni().await.expect("accept oversized uni");
        recv_uni_stream(recv, 1024).await
    });

    let bulk = vec![0x5Au8; 12_345];
    let header = UniStreamHeader::new(42, bulk.len() as u64, [0xCC; 32]);
    let send = client.open_uni().await.expect("open uni");
    tokio::time::timeout(WAIT, send_uni_stream(send, &header, &bulk, 64 * 1024))
        .await
        .expect("bulk transfer finishes")
        .expect("send uni stream");

    // The sender's own bound allows it; the receiver's does not. Whether the
    // sender sees the receiver stop the stream depends on how much of it was
    // acknowledged first, so only the receiver's verdict is checked.
    let oversized = vec![0xA5u8; 4096];
    let header = UniStreamHeader::new(43, oversized.len() as u64, [0xDD; 32]);
    let send = client.open_uni().await.expect("open oversized uni");
    let _ = tokio::time::timeout(WAIT, send_uni_stream(send, &header, &oversized, 1 << 20)).await;

    let rejected = tokio::time::timeout(WAIT, server_task)
        .await
        .expect("server ends")
        .expect("server join");
    assert!(
        matches!(
            rejected,
            Err(UniStreamError::PayloadTooLarge {
                byte_len: 4096,
                max_bytes: 1024
            })
        ),
        "{rejected:?}"
    );
}

/// A presence datagram reaches the server, and its acknowledgement comes
/// back. Datagrams are unreliable, so the client resends until answered.
pub async fn datagram_round_trip<C: Connection>(server: C, client: C) {
    let server_task = tokio::task::spawn_local(async move {
        let frame = recv_datagram_checked(&server, MAX_DATAGRAM_PAYLOAD)
            .await
            .expect("recv datagram");
        assert_eq!(frame.channel, 3);
        assert_eq!(frame.payload, b"presence:60hz");
        let reply = DatagramFrame::new(9, b"ack:presence".to_vec()).expect("reply frame");
        loop {
            send_datagram_checked(&server, &reply).expect("send reply datagram");
            if recv_datagram_checked(&server, MAX_DATAGRAM_PAYLOAD)
                .await
                .is_err()
            {
                return server.closed().await;
            }
        }
    });

    let presence = DatagramFrame::new(3, b"presence:60hz".to_vec()).expect("valid frame");
    let mut reply = None;
    for _ in 0..20 {
        send_datagram_checked(&client, &presence).expect("send presence datagram");
        if let Ok(received) = tokio::time::timeout(
            Duration::from_millis(500),
            recv_datagram_checked(&client, MAX_DATAGRAM_PAYLOAD),
        )
        .await
        {
            reply = Some(received.expect("recv reply datagram"));
            break;
        }
    }
    let reply = reply.expect("a reply datagram");
    assert_eq!(reply.channel, 9);
    assert_eq!(reply.payload, b"ack:presence");

    client.close(0, b"done");
    tokio::time::timeout(WAIT, server_task)
        .await
        .expect("server sees the close")
        .expect("server join");
}

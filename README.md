# `capnp-wt`

Cross-platform (native + `wasm32`) Cap'n Proto RPC, bounded unidirectional bulk streams, and bounded datagrams over WebTransport (HTTP/3 + QUIC), and natively over iroh (QUIC addressed by Ed25519 public key, with relays).

## Features

- **Single TLS crypto provider (`aws-lc-rs`) and QUIC stack (`noq`)**: `ring` and `quinn` are banned in [`deny.toml`](deny.toml); both native backends run on `noq` with TLS exclusively on `rustls` + `aws-lc-rs`, post-quantum hybrid key exchange preferred (`prefer-post-quantum`, `X25519MLKEM768` first).
- **Target-independent framing & limits** (compiled on both native and `wasm32-unknown-unknown`):
  - Shared Cap'n Proto reader limits: `TRAVERSAL_LIMIT_WORDS` (8 MiB), `NESTING_LIMIT` (64), `default_reader_options()`.
  - Carrier contract: `SupportedCarrier::{WebTransport, Iroh}` and `REJECTED_CARRIERS`.
  - `uni`: Fixed 49-byte big-endian wire header (`version` + `transfer_id` + `byte_len` + `content_digest`) with strict `max_bytes`, premature-EOF, and trailing-byte validation so bulk assets/fonts/attachments never block the bidirectional Cap'n Proto RPC stream.
  - `datagram`: MTU-bounded, channel-tagged datagram frames (`DatagramFrame`, `MAX_DATAGRAM_PAYLOAD`) rejecting empty and oversized datagrams for ephemeral high-frequency traffic (e.g. 60 Hz presence).
- **Native host (`cfg(not(target_arch = "wasm32"))`)**, transport-neutral:
  - `transport`: the `Connection` / `SendStream` / `RecvStream` traits: open/accept bidirectional and unidirectional streams, datagrams, close/closed, and the peer's TLS-authenticated identity (`peer_id`). Everything below works over either backend.
  - Backends:
    - `webtransport`: `wtransport::Connection`; the peer id is the verified certificate chain, if any.
    - `iroh` (cargo feature `iroh`): `iroh::endpoint::Connection`; the peer id is the remote `EndpointId`. `iroh::endpoint_builder(alpn)` starts an endpoint with the `aws-lc-rs` provider and the embedder's ALPN, and with no relays and no address lookup; `iroh::negotiated_key_exchange_group` reports the key exchange group a connection agreed on.
  - `vat`: Batched two-party `VatNetwork` over `tokio::io` streams with zero idle buffer retention, slow-reader read-pausing, stall deadlines (`SendBounds`), unfinished-answer bounds (`AnswerBounds`), and process-wide memory accounting.
  - `budget`: Process-wide `PeerBudget` shedding costliest connections first across serving threads.
  - `serving`: Thread-per-core `LocalSet` pool (`ServingThreads`) for `!Send` `RpcSystem`s.
  - `spawn_server`, `spawn_server_on`, `spawn_client`, `spawn_client_on`, `uni::{send_uni_stream, recv_uni_stream}`, `datagram::{send_datagram_checked, recv_datagram_checked}`.
- **Browser Wasm (`cfg(target_arch = "wasm32")`, zero Tokio dependency)**:
  - `stream_bridge`: `futures::io::{AsyncRead, AsyncWrite}` adapters (`WebSysReader`, `WebSysWriter`) over `web_sys::ReadableStream` / `WritableStream`.
  - `spawn_client`, `spawn_client_with_options`, `uni::{send_uni_stream, recv_uni_stream}`.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --features iroh -- -D warnings
cargo test
cargo test --features iroh
RUSTFLAGS=--cfg=web_sys_unstable_apis cargo check --target wasm32-unknown-unknown
cargo deny check
cargo audit
```

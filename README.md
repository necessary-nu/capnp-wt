# `capnp-wt`

Cross-platform (native + `wasm32`) Cap'n Proto RPC, bounded unidirectional bulk streams, and bounded datagrams over WebTransport (HTTP/3 + QUIC).

## Features

- **Single TLS crypto provider (`aws-lc-rs`)**: `ring` is banned in [`deny.toml`](deny.toml); native QUIC/TLS runs exclusively on `rustls` + `aws-lc-rs` with post-quantum hybrid key exchange preferred (`prefer-post-quantum`).
- **Target-independent framing & limits** (compiled on both native and `wasm32-unknown-unknown`):
  - Shared Cap'n Proto reader limits: `TRAVERSAL_LIMIT_WORDS` (8 MiB), `NESTING_LIMIT` (64), `default_reader_options()`.
  - Carrier contract: `SupportedCarrier::WebTransport` and `REJECTED_CARRIERS`.
  - `uni`: Fixed 49-byte big-endian wire header (`version` + `transfer_id` + `byte_len` + `content_digest`) with strict `max_bytes`, premature-EOF, and trailing-byte validation so bulk assets/fonts/attachments never block the bidirectional Cap'n Proto RPC stream.
  - `datagram`: MTU-bounded, channel-tagged datagram frames (`DatagramFrame`, `MAX_DATAGRAM_PAYLOAD`) rejecting empty and oversized datagrams for ephemeral high-frequency traffic (e.g. 60 Hz presence).
- **Native host (`cfg(not(target_arch = "wasm32"))`)**:
  - `vat`: Batched two-party `VatNetwork` over `tokio::io` / `wtransport` streams with zero idle buffer retention, slow-reader read-pausing, stall deadlines (`SendBounds`), unfinished-answer bounds (`AnswerBounds`), and process-wide memory accounting.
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
cargo test
RUSTFLAGS=--cfg=web_sys_unstable_apis cargo check --target wasm32-unknown-unknown
cargo deny check
cargo audit
```

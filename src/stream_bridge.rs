//! `futures::io::{AsyncRead, AsyncWrite}` shims over browser
//! `web_sys::ReadableStream` and `web_sys::WritableStream`.
//!
//! `capnp-rpc`'s `twoparty::VatNetwork` consumes poll-based `futures::io`
//! streams. A browser WebTransport stream exposes `web_sys` streams whose
//! `read()`, `write()`, `ready()`, and `close()` methods return JavaScript
//! `Promise`s. These adapters bridge that gap with zero Tokio dependency:
//! each holds the in-flight `JsFuture` across `poll` calls and resolves it on
//! the browser event loop.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::io::{AsyncRead, AsyncWrite};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    ReadableStream, ReadableStreamDefaultReader, WritableStream, WritableStreamDefaultWriter,
};

/// Render a `JsValue` error into an `io::Error` preserving any browser message.
fn js_io_error(stage: &str, value: &JsValue) -> io::Error {
    let msg = value.as_string().unwrap_or_else(|| format!("{value:?}"));
    io::Error::other(format!("wasm stream {stage}: {msg}"))
}

/// `futures::io::AsyncRead` over a browser `web_sys::ReadableStream`'s default
/// reader.
///
/// Each `poll_read` either drains buffered leftover bytes (when a previous
/// JS `read()` returned more bytes than the caller's slice could hold) or
/// polls the in-flight `read()` promise. `{ done: true }` maps to `Ok(0)`.
pub struct WebSysReader {
    reader: ReadableStreamDefaultReader,
    pending: Option<JsFuture>,
    leftover: VecDeque<u8>,
}

impl WebSysReader {
    /// Acquire the stream's default reader and wrap it.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the stream is already locked to another reader.
    pub fn new(stream: &ReadableStream) -> Result<Self, io::Error> {
        let reader =
            ReadableStreamDefaultReader::new(stream).map_err(|e| js_io_error("get_reader", &e))?;
        Ok(Self {
            reader,
            pending: None,
            leftover: VecDeque::new(),
        })
    }

    /// Copy as many buffered bytes as fit into `buf`, returning the count moved.
    fn drain_leftover(&mut self, buf: &mut [u8]) -> usize {
        let n = self.leftover.len().min(buf.len());
        for slot in buf.iter_mut().take(n) {
            *slot = self.leftover.pop_front().expect("leftover non-empty");
        }
        n
    }
}

impl AsyncRead for WebSysReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.leftover.is_empty() {
            return Poll::Ready(Ok(this.drain_leftover(buf)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.pending.is_none() {
            this.pending = Some(JsFuture::from(this.reader.read()));
        }
        let fut = this.pending.as_mut().expect("pending set above");
        match Pin::new(fut).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.pending = None;
                let obj = result.map_err(|e| js_io_error("read", &e))?;
                let done = js_sys::Reflect::get(&obj, &JsValue::from_str("done"))
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if done {
                    return Poll::Ready(Ok(0));
                }
                let value = js_sys::Reflect::get(&obj, &JsValue::from_str("value"))
                    .map_err(|e| js_io_error("read.value", &e))?;
                if value.is_undefined() || value.is_null() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let chunk = js_sys::Uint8Array::new(&value).to_vec();
                this.leftover.extend(chunk);
                Poll::Ready(Ok(this.drain_leftover(buf)))
            }
        }
    }
}

/// `futures::io::AsyncWrite` over a browser `web_sys::WritableStream`'s default
/// writer.
///
/// `poll_write` copies `buf` into a JS-owned `Uint8Array` (so the chunk
/// outlives the `write()` promise) and reports the byte count once the promise
/// resolves. `poll_flush` awaits `writer.ready()`, and `poll_close` awaits
/// `writer.close()`.
pub struct WebSysWriter {
    writer: WritableStreamDefaultWriter,
    pending_write: Option<(JsFuture, usize)>,
    pending_flush: Option<JsFuture>,
    pending_close: Option<JsFuture>,
}

impl WebSysWriter {
    /// Acquire the stream's default writer and wrap it.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the stream is already locked to another writer.
    pub fn new(stream: &WritableStream) -> Result<Self, io::Error> {
        let writer =
            WritableStreamDefaultWriter::new(stream).map_err(|e| js_io_error("get_writer", &e))?;
        Ok(Self {
            writer,
            pending_write: None,
            pending_flush: None,
            pending_close: None,
        })
    }
}

impl AsyncWrite for WebSysWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.pending_write.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let len = u32::try_from(buf.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "write exceeds u32"))?;
            let chunk = js_sys::Uint8Array::new_with_length(len);
            chunk.copy_from(buf);
            let promise = this.writer.write_with_chunk(chunk.as_ref());
            this.pending_write = Some((JsFuture::from(promise), buf.len()));
        }
        let (fut, n) = this.pending_write.as_mut().expect("pending set above");
        let n = *n;
        match Pin::new(fut).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.pending_write = None;
                result.map_err(|e| js_io_error("write", &e))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((fut, _)) = this.pending_write.as_mut() {
            match Pin::new(fut).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => {
                    this.pending_write = None;
                    result.map_err(|e| js_io_error("write", &e))?;
                }
            }
        }
        if this.pending_flush.is_none() {
            this.pending_flush = Some(JsFuture::from(this.writer.ready()));
        }
        let fut = this.pending_flush.as_mut().expect("pending set above");
        match Pin::new(fut).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.pending_flush = None;
                result.map_err(|e| js_io_error("flush", &e))?;
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_close.is_none() {
            this.pending_close = Some(JsFuture::from(this.writer.close()));
        }
        let fut = this.pending_close.as_mut().expect("pending set above");
        match Pin::new(fut).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.pending_close = None;
                result.map_err(|e| js_io_error("close", &e))?;
                Poll::Ready(Ok(()))
            }
        }
    }
}

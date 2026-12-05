//! The questions a peer has asked that the server's `capnp-rpc` still keeps
//! state for, read off the messages as they pass.
//!
//! `capnp-rpc` keeps a question from its `Call` (or `Bootstrap`) until it has
//! both sent the `Return` and received the peer's `Finish`, and keeps the
//! `Return` itself, with the capabilities and the pipeline it carries, for
//! the whole of that second wait. A `Return` that says no `Finish` is needed
//! ends the question at once; a `Finish` that comes before the `Return`
//! cancels the call, and `capnp-rpc` lets the question go when it returns.

use std::collections::HashMap;

use capnp_rpc::rpc_capnp::message;

use super::MAX_MESSAGE_BYTES;

/// What one connection may make the server keep for answers its peer has
/// not finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnswerBounds {
    /// Maximum number of unfinished answers kept at once.
    pub max_unfinished: usize,
    /// Maximum aggregate bytes of their `Return` messages. One answer of any
    /// size may always be kept when none is currently held.
    pub max_unfinished_bytes: usize,
}

impl AnswerBounds {
    /// Default server bounds.
    ///
    /// A well-behaved `capnp-rpc` client sends `Finish` once it releases the
    /// response and every capability taken from the answer by pipelining, so
    /// an active peer typically holds only a few dozen answers. The byte cap
    /// allows 1 MiB of ordinary answers plus room for one maximum-sized
    /// message. The count cap bounds per-question overhead
    /// ([`MEASURED_BYTES_PER_UNFINISHED`]): 1024 answers cost ~2.5 MiB.
    pub const SERVER: Self = Self {
        max_unfinished: 1024,
        max_unfinished_bytes: 1024 * 1024 + MAX_MESSAGE_BYTES,
    };
}

/// Measured per-question overhead (~2.5 KiB) kept by `capnp-rpc` beside each
/// unfinished answer carrying a capability. Charged alongside the message
/// bytes so [`crate::budget::PeerBudget`] reflects the count bound accurately.
pub const MEASURED_BYTES_PER_UNFINISHED: usize = 2585;

/// Why a connection was abandoned for a peer that does not finish its calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unfinished {
    /// Number of unfinished answers that would have been kept.
    pub answers: usize,
    /// Total serialized bytes of those unfinished answers.
    pub bytes: usize,
    /// The bounds that were exceeded.
    pub bounds: AnswerBounds,
}

impl std::fmt::Display for Unfinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the peer is not finishing its calls: {} answered calls ({} bytes) would be kept for \
             it, past the bounds of {} calls and {} bytes",
            self.answers, self.bytes, self.bounds.max_unfinished, self.bounds.max_unfinished_bytes
        )
    }
}

enum Question {
    Asked(usize),
    Answered(usize),
}

#[derive(Default)]
pub(super) struct Answers {
    questions: HashMap<u32, Question>,
    asked_bytes: usize,
    unfinished: usize,
    unfinished_bytes: usize,
}

impl Answers {
    /// The bytes of the calls not yet answered and of the answers not yet
    /// finished, plus what `capnp-rpc` keeps beside each question.
    pub(super) fn bytes(&self) -> usize {
        self.asked_bytes
            + self.unfinished_bytes
            + self.questions.len() * MEASURED_BYTES_PER_UNFINISHED
    }

    /// The peer's `message` of `size` bytes has been read.
    pub(super) fn received(&mut self, message: message::Reader<'_>, size: usize) {
        match message.which() {
            Ok(message::Call(Ok(call))) => self.asked(call.get_question_id(), size),
            Ok(message::Bootstrap(Ok(bootstrap))) => self.asked(bootstrap.get_question_id(), size),
            Ok(message::Finish(Ok(finish))) => self.forget(finish.get_question_id()),
            _ => {}
        }
    }

    /// `message` of `size` bytes is being sent to the peer. Returns why the
    /// connection must be abandoned if the answer it carries is one more than
    /// `bounds` allow.
    pub(super) fn sent(
        &mut self,
        message: message::Reader<'_>,
        size: usize,
        bounds: Option<AnswerBounds>,
    ) -> Option<Unfinished> {
        let Ok(message::Return(Ok(ret))) = message.which() else {
            return None;
        };
        let id = ret.get_answer_id();
        if !matches!(self.questions.get(&id), Some(Question::Asked(_))) {
            return None;
        }
        self.forget(id);
        if ret.get_no_finish_needed() {
            return None;
        }
        let refused = bounds.and_then(|bounds| self.past(bounds, size));
        self.questions.insert(id, Question::Answered(size));
        self.unfinished += 1;
        self.unfinished_bytes += size;
        refused
    }

    fn past(&self, bounds: AnswerBounds, size: usize) -> Option<Unfinished> {
        let answers = self.unfinished + 1;
        let bytes = self.unfinished_bytes + size;
        let over = answers > bounds.max_unfinished
            || (self.unfinished > 0 && bytes > bounds.max_unfinished_bytes);
        over.then_some(Unfinished {
            answers,
            bytes,
            bounds,
        })
    }

    fn asked(&mut self, id: u32, size: usize) {
        self.forget(id);
        self.questions.insert(id, Question::Asked(size));
        self.asked_bytes += size;
    }

    fn forget(&mut self, id: u32) {
        match self.questions.remove(&id) {
            Some(Question::Asked(size)) => self.asked_bytes -= size,
            Some(Question::Answered(size)) => {
                self.unfinished -= 1;
                self.unfinished_bytes -= size;
            }
            None => {}
        }
    }

    /// The connection has ended: `capnp-rpc` lets every question go with it.
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests;

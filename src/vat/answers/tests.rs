use capnp::message::{Builder, HeapAllocator};

use super::*;

#[derive(Clone, Copy)]
enum Kind {
    Call,
    Bootstrap,
    Finish,
    Return { no_finish_needed: bool },
}

fn rpc(kind: Kind, id: u32) -> Builder<HeapAllocator> {
    let mut message = Builder::new_default();
    let root = message.init_root::<message::Builder>();
    match kind {
        Kind::Call => root.init_call().set_question_id(id),
        Kind::Bootstrap => root.init_bootstrap().set_question_id(id),
        Kind::Finish => root.init_finish().set_question_id(id),
        Kind::Return { no_finish_needed } => {
            let mut ret = root.init_return();
            ret.set_answer_id(id);
            ret.set_no_finish_needed(no_finish_needed);
            ret.init_results();
        }
    }
    message
}

fn received(answers: &mut Answers, kind: Kind, id: u32, size: usize) {
    let message = rpc(kind, id);
    answers.received(message.get_root_as_reader().expect("reader"), size);
}

fn sent(answers: &mut Answers, id: u32, size: usize, bounds: AnswerBounds) -> Option<Unfinished> {
    let message = rpc(
        Kind::Return {
            no_finish_needed: false,
        },
        id,
    );
    answers.sent(
        message.get_root_as_reader().expect("reader"),
        size,
        Some(bounds),
    )
}

const LOOSE: AnswerBounds = AnswerBounds {
    max_unfinished: 1000,
    max_unfinished_bytes: 1 << 30,
};

#[test]
fn an_answer_is_kept_from_return_to_finish() {
    let mut answers = Answers::default();
    received(&mut answers, Kind::Call, 7, 100);
    assert_eq!(
        answers.bytes(),
        100 + MEASURED_BYTES_PER_UNFINISHED,
        "the call is held while it runs"
    );
    assert_eq!(sent(&mut answers, 7, 300, LOOSE), None);
    assert_eq!(
        answers.bytes(),
        300 + MEASURED_BYTES_PER_UNFINISHED,
        "the return replaces the call"
    );
    assert_eq!((answers.unfinished, answers.unfinished_bytes), (1, 300));
    received(&mut answers, Kind::Finish, 7, 16);
    assert_eq!(answers.bytes(), 0);
    assert_eq!(answers.unfinished, 0);
}

#[test]
fn an_answer_needing_no_finish_is_not_kept() {
    let mut answers = Answers::default();
    received(&mut answers, Kind::Call, 1, 80);
    let ret = rpc(
        Kind::Return {
            no_finish_needed: true,
        },
        1,
    );
    assert_eq!(
        answers.sent(ret.get_root_as_reader().expect("reader"), 200, Some(LOOSE)),
        None
    );
    assert_eq!(answers.bytes(), 0);
    assert!(answers.questions.is_empty());
}

#[test]
fn a_finish_before_the_return_cancels_the_call() {
    let mut answers = Answers::default();
    received(&mut answers, Kind::Bootstrap, 0, 40);
    received(&mut answers, Kind::Finish, 0, 16);
    assert_eq!(sent(&mut answers, 0, 64, LOOSE), None);
    assert_eq!(
        answers.bytes(),
        0,
        "capnp-rpc lets a cancelled call go at its return"
    );
    assert_eq!(
        sent(&mut answers, 99, 64, LOOSE),
        None,
        "a return for no question"
    );
    assert!(answers.questions.is_empty());
}

#[test]
fn one_answer_past_the_bounds_is_refused() {
    let bounds = AnswerBounds {
        max_unfinished: 3,
        max_unfinished_bytes: 1000,
    };
    let mut answers = Answers::default();
    for id in 0..4 {
        received(&mut answers, Kind::Call, id, 10);
    }
    for id in 0..3 {
        assert_eq!(sent(&mut answers, id, 100, bounds), None);
    }
    let refused = sent(&mut answers, 3, 100, bounds).expect("the fourth is one too many");
    assert_eq!((refused.answers, refused.bytes), (4, 400));
    assert!(refused.to_string().contains("not finishing its calls"));
}

#[test]
fn one_answer_of_any_size_always_fits() {
    let bounds = AnswerBounds {
        max_unfinished: 10,
        max_unfinished_bytes: 1000,
    };
    let mut answers = Answers::default();
    received(&mut answers, Kind::Call, 1, 10);
    received(&mut answers, Kind::Call, 2, 10);
    assert_eq!(sent(&mut answers, 1, 5000, bounds), None);
    let refused = sent(&mut answers, 2, 1, bounds).expect("past the bytes");
    assert_eq!(refused.bytes, 5001);
}

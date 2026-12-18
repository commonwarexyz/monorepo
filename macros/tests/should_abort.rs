#![cfg(all(feature = "std", unix, not(miri)))]

use commonware_macros::{assert_aborts, should_abort};
use rstest::rstest;

#[should_abort]
fn aborts() {
    std::process::abort();
}

#[rstest]
#[case::first(1)]
#[case::second(2)]
#[test_attr(should_abort(expected = "fatal"))]
fn aborts_with_message(#[case] number: usize) {
    eprintln!("fatal {number}");
    std::process::abort();
}

#[test]
#[should_panic(expected = "wrong marker")]
fn rejects_wrong_message() {
    assert_aborts("wrong marker", "expected text", || {
        eprintln!("other text");
        std::process::abort();
    });
}

#[test]
#[should_panic(expected = "ordinary panic")]
fn rejects_unwind() {
    assert_aborts("ordinary panic", "panic message", || {
        panic!("panic message")
    });
}

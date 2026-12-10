//! A with inside a with of the same key: both see the one RefCell. The outer shared borrow
//! ends before the inner exclusive one. Rust: f() = 10.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(5) };
}

pub fn f() -> u64 {
    K.with(|a| {
        let x = *a.borrow();
        K.with(|b| *b.borrow_mut() += x);
        let y = *a.borrow();
        y
    })
}

//! A with inside a with of the same key while the outer one holds a shared borrow: the inner
//! borrow_mut panics with "RefCell already borrowed". Rust: f() panics.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(5) };
}

pub fn f() -> u64 {
    K.with(|a| {
        let g = a.borrow();
        K.with(|b| *b.borrow_mut() += 1);
        *g
    })
}

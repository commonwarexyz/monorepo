//! Two keys of one type: each has its own slot. Rust: f() = 11102.

use std::cell::RefCell;

thread_local! {
    static A: RefCell<u64> = const { RefCell::new(1) };
    static B: RefCell<u64> = const { RefCell::new(2) };
}

pub fn f() -> u64 {
    A.with(|a| *a.borrow_mut() += 10);
    B.with(|b| *b.borrow_mut() += 100);
    A.with(|a| B.with(|b| *a.borrow() * 1000 + *b.borrow()))
}

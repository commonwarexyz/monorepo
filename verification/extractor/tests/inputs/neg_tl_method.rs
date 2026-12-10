//! A method of RefCell without a model (replace): refused by name. Rust: f() = 3.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(1) };
}

pub fn f() -> u64 {
    K.with(|c| c.replace(2) + *c.borrow())
}

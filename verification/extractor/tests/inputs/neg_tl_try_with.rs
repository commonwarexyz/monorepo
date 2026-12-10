//! LocalKey::try_with, whose AccessError needs a thread that exits: refused by name.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(1) };
}

pub fn f() -> u64 {
    K.try_with(|c| *c.borrow()).unwrap_or(0)
}

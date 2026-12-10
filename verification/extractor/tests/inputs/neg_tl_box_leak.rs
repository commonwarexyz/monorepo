//! A RefMut leaked through Box::leak: Rust never drops it. Box::leak has no model. Refused.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(1) };
}

pub fn f() -> u64 {
    K.with(|c| {
        let g = Box::leak(Box::new(c.borrow_mut()));
        **g = 5;
        0
    })
}

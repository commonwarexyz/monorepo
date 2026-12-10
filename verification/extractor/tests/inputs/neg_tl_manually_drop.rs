//! A RefMut that ends in a ManuallyDrop, whose drop does not drop it: Rust keeps what was
//! written through it in the cell and the cell borrowed for good. ManuallyDrop::new has no
//! model. Refused.

use std::cell::RefCell;
use std::mem::ManuallyDrop;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(1) };
}

pub fn f() -> u64 {
    K.with(|c| {
        let mut g = c.borrow_mut();
        *g = 5;
        let _m = ManuallyDrop::new(g);
        0
    })
}

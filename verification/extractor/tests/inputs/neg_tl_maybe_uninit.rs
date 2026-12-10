//! A RefMut moved into a MaybeUninit, which never drops its content. MaybeUninit::new has no
//! model. Refused.

use std::cell::RefCell;
use std::mem::MaybeUninit;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(1) };
}

pub fn f() -> u64 {
    K.with(|c| {
        let mut g = c.borrow_mut();
        *g = 5;
        let _m = MaybeUninit::new(g);
        0
    })
}

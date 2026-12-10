//! Two thread_local! statics of one name in two blocks of one function are two statics with
//! two slots. The key of a static is its path, which the two share: refused, as every pair of
//! items whose paths agree.

use std::cell::RefCell;

pub fn f() -> u64 {
    let a = {
        thread_local! {
            static K: RefCell<u64> = const { RefCell::new(1) };
        }
        K.with(|c| *c.borrow())
    };
    let b = {
        thread_local! {
            static K: RefCell<u64> = const { RefCell::new(2) };
        }
        K.with(|c| *c.borrow())
    };
    a * 10 + b
}

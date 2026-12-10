//! A thread local whose RefCell holds a mutable reference: the value of the key cannot live in a
//! cell of the world, which holds first-order data only. Refused at the key.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<Option<&'static mut u64>> = const { RefCell::new(None) };
}

pub fn f() -> u64 {
    K.with(|c| c.borrow().is_none() as u64)
}

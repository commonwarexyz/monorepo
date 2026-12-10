//! A RefMut that ends without its drop (mem::forget): Rust keeps what was written through it in
//! the cell and the cell borrowed for good, the model would keep neither. Refused.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(1) };
}

pub fn f() -> u64 {
    K.with(|c| {
        let mut g = c.borrow_mut();
        *g = 5;
        std::mem::forget(g);
        0
    })
}

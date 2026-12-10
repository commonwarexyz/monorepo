//! A RefCell that is no thread local: the write through a RefMut reaches the cell at its drop,
//! and a shared borrow reads it. Rust: f() = 2.

use std::cell::RefCell;

pub fn f() -> u64 {
    let c = RefCell::new(1u64);
    {
        let mut g = c.borrow_mut();
        *g += 1;
    }
    let a = *c.borrow();
    a
}

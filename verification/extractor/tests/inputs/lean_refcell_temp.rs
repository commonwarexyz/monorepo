//! A temporary Ref lives to the end of its statement: the borrow_mut inside the same statement
//! panics with "RefCell already borrowed". Rust: f() panics.

use std::cell::RefCell;

pub fn f() -> u64 {
    let c = RefCell::new(1u64);
    let x = *c.borrow() + {
        *c.borrow_mut() = 3;
        0
    };
    x
}

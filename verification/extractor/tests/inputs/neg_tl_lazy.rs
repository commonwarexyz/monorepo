//! thread_local! with a lazy initializer, which runs at the first access and can panic or reach
//! the key again: refused at the declaration. Rust: f() panics at the first access (boom), and a
//! later access runs the initializer again.

use std::cell::RefCell;

fn boom() -> u64 {
    panic!("init")
}

thread_local! {
    static K: RefCell<u64> = RefCell::new(boom());
}

pub fn f() -> u64 {
    K.with(|c| *c.borrow())
}

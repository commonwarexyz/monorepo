//! A destructor that writes a thread local while the same with still holds a shared borrow of
//! it: borrow_mut panics with "RefCell already borrowed". Rust: f() panics.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(0) };
}

pub struct Bump(pub u64);

impl Drop for Bump {
    fn drop(&mut self) {
        K.with(|c| *c.borrow_mut() += self.0);
    }
}

pub fn f() -> u64 {
    K.with(|c| {
        let g = c.borrow();
        let _d = Bump(1);
        *g
    })
}

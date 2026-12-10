//! A destructor that reads a thread local: each Bump adds its amount to K when it drops,
//! inside and outside a with of the same key. Rust: f() = 122.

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
    {
        let _a = Bump(1);
        let _b = Bump(10);
    }
    let seen = K.with(|c| {
        let v = *c.borrow();
        let _d = Bump(100);
        v
    });
    seen + K.with(|c| *c.borrow())
}

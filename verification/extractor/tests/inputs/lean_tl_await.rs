//! A thread local read across an await in one task: the task runs on one thread, so what the
//! awaited callee stored is what the task reads after the await. Rust (one thread): f() = 11111.

use std::cell::RefCell;

thread_local! {
    static K: RefCell<u64> = const { RefCell::new(1) };
}

async fn bump(n: u64) -> u64 {
    K.with(|c| {
        *c.borrow_mut() += n;
        *c.borrow()
    })
}

pub async fn f() -> u64 {
    let a = K.with(|c| *c.borrow());
    let b = bump(10).await;
    let c = K.with(|c| *c.borrow());
    a * 10000 + b * 100 + c
}

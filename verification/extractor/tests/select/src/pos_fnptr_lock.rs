// A function pointer under a parking_lot Mutex: called through the guard, replaced through the
// guard by mem::replace, then the new one and the old one are called. Rust: f() = 271.
use parking_lot::Mutex;

fn inc(x: u64) -> u64 {
    x + 1
}

fn triple(x: u64) -> u64 {
    x * 3
}

pub fn f() -> u64 {
    let m: Mutex<fn(u64) -> u64> = Mutex::new(inc);
    let a = (*m.lock())(1);
    let old = core::mem::replace(&mut *m.lock(), triple);
    let b = (*m.lock())(2);
    let c = old(10);
    a * 100 + b * 10 + c
}

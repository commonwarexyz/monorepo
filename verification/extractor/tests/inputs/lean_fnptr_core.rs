//! Functions of another crate (core's u64::wrapping_add and u64::saturating_sub, one pointer
//! type) and a generic function at one instance, made into pointers. Rust: f() = 2.

fn pick<T: Copy>(a: T, b: T, first: bool) -> T {
    if first { a } else { b }
}

fn apply(op: fn(u64, u64) -> u64, a: u64, b: u64) -> u64 {
    op(a, b)
}

pub fn f() -> u64 {
    let p: fn(u64, u64, bool) -> u64 = pick::<u64>;
    let w = apply(u64::wrapping_add, u64::MAX, 3);
    let s = apply(u64::saturating_sub, 3, 5);
    p(w, s, true) + p(w, s, false)
}

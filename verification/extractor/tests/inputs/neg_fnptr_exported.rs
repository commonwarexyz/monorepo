//! A function pointer type in the signature of an exported function: a caller outside the crate
//! can hand in any function, which the Lean type of the pointer does not list. Refused there.

fn inc(x: u64) -> u64 {
    x + 1
}

pub fn apply(op: fn(u64) -> u64, x: u64) -> u64 {
    op(x)
}

pub fn f() -> u64 {
    apply(inc, 1)
}

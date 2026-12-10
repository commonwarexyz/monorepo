//! A public field of an exported struct holds a function pointer: a caller outside the crate
//! can store any function there. Refused there.

pub struct Op {
    pub apply: fn(u64) -> u64,
}

fn inc(x: u64) -> u64 {
    x + 1
}

pub fn f() -> u64 {
    let op = Op { apply: inc };
    (op.apply)(1)
}

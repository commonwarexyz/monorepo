//! Two function pointers compared. Rust fixes no address for a function: one function can have
//! two addresses and two functions one. Refused.

fn inc(x: u64) -> u64 {
    x + 1
}

fn dbl(x: u64) -> u64 {
    x * 2
}

pub fn f() -> bool {
    let a: fn(u64) -> u64 = inc;
    let b: fn(u64) -> u64 = dbl;
    a == b
}

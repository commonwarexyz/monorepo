//! A function pointer cast to an integer: its address, which rustc does not fix. Refused.

fn inc(x: u64) -> u64 {
    x + 1
}

pub fn f() -> usize {
    let p: fn(u64) -> u64 = inc;
    p as usize
}

//! A closure that captures nothing, made into a function pointer where an if joins it with a
//! function item. Rust: f(true) = 13, f(false) = 8.

fn dbl(x: u64) -> u64 {
    x * 2
}

fn pick(b: bool) -> fn(u64) -> u64 {
    if b { |x| x * 3 + 1 } else { dbl }
}

pub fn f(b: bool) -> u64 {
    pick(b)(4)
}

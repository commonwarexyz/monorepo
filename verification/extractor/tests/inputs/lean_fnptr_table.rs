//! A table of function pointers, indexed and called in a loop. Rust: f() = 16.

fn inc(x: u64) -> u64 {
    x + 1
}

fn dbl(x: u64) -> u64 {
    x * 2
}

fn sq(x: u64) -> u64 {
    x * x
}

pub fn f() -> u64 {
    let table: [fn(u64) -> u64; 3] = [inc, dbl, sq];
    let mut acc = 1;
    let mut i = 0;
    while i < 3 {
        acc = table[i](acc);
        i += 1;
    }
    acc
}

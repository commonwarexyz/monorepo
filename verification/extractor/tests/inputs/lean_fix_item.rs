// A function that passes itself as a function item to Option::map, and one that calls itself
// inside a loop. Rust: g(3) = 3, sum_to(3) = 8.
pub fn g(n: u64) -> u64 {
    if n == 0 { 0 } else { Some(n - 1).map(g).unwrap_or(0) + 1 }
}

/// One more than the sum of sum_to(i) for i below n.
pub fn sum_to(n: u64) -> u64 {
    let mut s = 0;
    for i in 0..n {
        s += sum_to(i);
    }
    s + 1
}

pub fn f(n: u64) -> u64 {
    g(n) * 100 + sum_to(n)
}

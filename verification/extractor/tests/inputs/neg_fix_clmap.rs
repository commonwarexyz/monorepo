// A function that reaches itself through a closure that Option::map calls: the function and
// its closure reach each other, refused at the function.
pub fn g(n: u64) -> u64 {
    if n == 0 { 0 } else { Some(n - 1).map(|k| g(k)).unwrap_or(0) + 1 }
}

pub fn f(n: u64) -> u64 {
    g(n)
}

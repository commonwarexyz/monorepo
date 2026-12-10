// A function that reaches itself through its closure: the closure calls the function and the
// function calls the closure, two definitions that reach each other, refused.
pub fn f(n: u64) -> u64 {
    let g = |k: u64| f(k);
    if n == 0 { 0 } else { g(n - 1) + 1 }
}

// Two functions that call each other: no fixed point of one body, refused.
pub fn even(n: u64) -> bool {
    if n == 0 { true } else { odd(n - 1) }
}

pub fn odd(n: u64) -> bool {
    if n == 0 { false } else { even(n - 1) }
}

pub fn f(n: u64) -> bool {
    even(n)
}

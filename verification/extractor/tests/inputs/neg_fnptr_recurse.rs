//! A function that calls itself through a pointer. Rust: f() = 3. Refused: a fixed point is
//! written only for a function that calls itself by name.

fn down(n: u64) -> u64 {
    let me: fn(u64) -> u64 = down;
    if n == 0 { 0 } else { me(n - 1) + 1 }
}

pub fn f() -> u64 {
    down(3)
}

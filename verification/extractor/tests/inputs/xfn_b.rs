//! A function of another extracted crate made into a pointer of this crate. Rust: f() = 42.

pub fn f() -> u64 {
    let p: fn(u64) -> u64 = xfn_a::inc;
    p(41)
}

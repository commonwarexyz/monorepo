// An intrinsic has no Rust body. MIR building gives it a placeholder that ends in
// unreachable. The call stays a call of a named primitive and that placeholder is never
// translated into a definition.
#![feature(intrinsics, rustc_attrs)]
#![allow(internal_features)]

#[rustc_intrinsic]
pub fn saturating_sub<T: Copy>(a: T, b: T) -> T;

pub fn f(a: u64, b: u64) -> u64 {
    saturating_sub(a, b)
}

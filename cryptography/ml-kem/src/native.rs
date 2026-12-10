//! Implementation of FIPS 203 in this crate, on the vector instructions of [commonware_simd].

pub mod encode;
mod field;
pub mod keccak;
pub mod ntt;
pub mod poly;
pub mod sample;

#[cfg(any(test, feature = "fuzz"))]
mod backends;

//! Implementation of FIPS 204 in this crate, on the vector instructions of [commonware_simd].
//!
//! Every kernel is generic over a [commonware_simd::Simd] backend, so the same code runs on
//! AVX-512, AVX2, NEON, and scalar words.

pub mod dsa;
pub mod encode;
mod field;
pub mod keccak;
pub mod ntt;
mod params;
pub mod poly;
pub mod round;
pub mod sample;

#[cfg(any(test, feature = "fuzz"))]
mod backends;

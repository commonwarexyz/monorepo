//! Implementation of FIPS 203 in this crate, on the vector instructions of [commonware_simd].

pub mod keccak;

#[cfg(any(test, feature = "fuzz"))]
mod backends;

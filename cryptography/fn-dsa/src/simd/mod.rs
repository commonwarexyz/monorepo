//! Integer-only FN-DSA key generation, signing and verification.
//!
//! The vector kernels must reproduce the scalar key and signature bytes. Arithmetic modulo `q` runs
//! in the selected `commonware-simd` target-feature scope so the compiler can vectorize the
//! butterflies.

pub(crate) mod flr;
pub(crate) mod fxp;
pub(crate) mod kgen;
pub(crate) mod mp31;
pub(crate) mod mq;
pub(crate) mod sign;
pub(crate) mod sign_poly;
pub(crate) mod vrfy;
pub(crate) mod zint31;

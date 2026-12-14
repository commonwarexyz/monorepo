//! Integer-only `commonware-simd` FN-DSA backend.
//!
//! Uses integer-only `u32` and `u64` arithmetic with explicit `commonware-simd` kernels for
//! signing and key generation and mod-q verification inside `commonware-simd` dispatch scopes,
//! with no hardware floating point. Every public key and signature matches the portable scalar
//! reference bit for bit.

pub(crate) mod flr;
pub(crate) mod fxp;
pub(crate) mod kgen;
pub(crate) mod mp31;
pub(crate) mod mq;
pub(crate) mod sign;
pub(crate) mod sign_poly;
pub(crate) mod vrfy;
pub(crate) mod zint31;

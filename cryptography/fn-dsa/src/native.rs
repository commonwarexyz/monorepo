//! Integer-only `commonware-simd` FN-DSA backend.
//!
//! Uses integer-only `u32` and `u64` arithmetic with explicit `commonware-simd` kernels for
//! signing and key generation and auto-vectorized mod-q verification inside `commonware-simd`
//! dispatch scopes, with no hardware floating point and no `unsafe` code in this module. Every
//! public key and signature produced by [FnDsa512] and [FnDsa1024] is bit-for-bit identical to
//! the crate-root [crate::FnDsa512] and [crate::FnDsa1024] variants.

pub(crate) mod flr;
pub(crate) mod fxp;
pub(crate) mod kgen;
pub(crate) mod mp31;
pub(crate) mod mq;
pub(crate) mod sign;
pub(crate) mod sign_poly;
pub(crate) mod vrfy;

pub use crate::scheme::native::{FnDsa512, FnDsa1024};

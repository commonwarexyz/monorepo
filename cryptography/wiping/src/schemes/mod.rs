//! Cases for ML-KEM, ML-DSA and WOTS+C.
//!
//! A scan counts every byte that depends on the secret, public ones included. Each case therefore
//! lists the values that become public with the call: what it returns in the clear, and the public
//! part of its key. The checks skip bytes of these values only. Everything else counts, also a
//! value that a verifier could recompute, such as the high bits that an ML-DSA signature commits
//! to. The checks include the value that a call returns, which drops in place.

pub mod callbacks;
pub mod ml_dsa;
pub mod ml_kem;
mod support;
mod workers;
pub mod wots_c;

pub use support::Call;

//! Keccak-256 with the original Keccak padding.

const DIGEST_LENGTH: usize = 32;

commonware_cryptography_traits::define_digest!("Keccak-256", DIGEST_LENGTH, Keccak256);

#[cfg(feature = "platform")]
mod platform;
#[cfg(feature = "platform")]
pub use platform::{CoreKeccak256, Keccak256};

/// Commonware's implementation.
pub mod native {
    pub use crate::native::Keccak256;
}

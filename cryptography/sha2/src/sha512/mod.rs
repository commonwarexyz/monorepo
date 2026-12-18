//! SHA-512 digest and implementations.

const DIGEST_LENGTH: usize = 64;

commonware_cryptography_traits::define_digest!("SHA-512", DIGEST_LENGTH, Sha512);
#[cfg(feature = "platform")]
mod platform;
pub use crate::native::sha512 as native;
#[cfg(feature = "platform")]
pub use platform::{CoreSha512, Sha512};

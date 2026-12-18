//! SHA-256 digest and implementations.

const DIGEST_LENGTH: usize = 32;

commonware_cryptography_traits::define_digest!("SHA-256", DIGEST_LENGTH, Sha256);

impl From<Digest> for commonware_utils::sequence::FixedBytes<DIGEST_LENGTH> {
    fn from(digest: Digest) -> Self {
        Self::new(digest.0)
    }
}

#[cfg(feature = "platform")]
mod platform;
#[commonware_macros::stability(ALPHA)]
pub use crate::native::sha256 as native;
#[cfg(feature = "platform")]
pub use platform::{CoreSha256, Sha256};

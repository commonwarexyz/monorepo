//! SHA3-256 (FIPS 202) with SHAKE256 for transcript noise.
//!
//! SHA3-256 and [Keccak256](crate::Keccak256) use different domain suffixes.
//! Their digests have the same length and distinct types.
//!
//! ```
//! use commonware_cryptography::{Sha3_256, transcript::{Transcript, Version}};
//!
//! let mut t = Transcript::<Sha3_256>::with_hasher(b"example", Version::V1);
//! t.commit(b"message".as_slice());
//! let resumed = Transcript::<Sha3_256>::resume_with_hasher(t.summarize(), Version::V1);
//! assert_ne!(t.summarize(), resumed.summarize());
//! ```

use commonware_codec::FixedArray;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The underlying SHA3-256 implementation.
pub type CoreSha3_256 = sha3::Sha3_256;

/// SHA3-256 with the FIPS 202 domain suffix. Transcripts use SHAKE256 for noise.
#[derive(Clone, Debug, Default, ZeroizeOnDrop)]
pub struct Sha3_256(pub(super) CoreSha3_256);

/// The 32 output bytes of SHA3-256 in digest order.
#[derive(Clone, Copy, Eq, PartialEq, Hash, FixedArray, Zeroize)]
#[fixed_array(infallible)]
#[repr(transparent)]
pub struct Digest(pub [u8; 32]);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Digest as _, Hasher, Keccak256};
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_formatting::hex;

    /// SHA3-256 uses the FIPS 202 padding and encodes exactly 32 bytes.
    #[test]
    fn sha3_padding_and_digest_encoding() {
        // SHA3-256 and Keccak-256 share the permutation and rate but select different domains.
        let empty = hex!("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        let abc = hex!("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(Sha3_256::hash(&[]), Digest(empty));
        let mut digest = Sha3_256::hash(&[b"a", b"", b"bc"]);
        assert_eq!(digest, Digest(abc));
        assert_ne!(digest.as_ref(), Keccak256::hash(&[b"abc"]).as_ref());

        // Every 32-byte string is a digest. Short and trailing encodings must fail.
        assert_eq!(digest.encode().as_ref(), abc);
        assert_eq!(Digest::decode(Copying(&abc[..])).unwrap(), digest);
        assert!(Digest::decode(Copying(&abc[..31])).is_err());
        assert!(Digest::decode(Copying(&[0u8; 33][..])).is_err());
        digest.zeroize();
        assert_eq!(digest, Digest::EMPTY);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Digest>,
        }
    }
}

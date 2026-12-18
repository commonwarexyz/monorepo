//! SLH-DSA signatures for the [`individual`] certificate scheme.

use crate::Signature;
#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
pub use commonware_cryptography_legacy::impl_certificate_individual;
use commonware_cryptography_traits::certificate::individual;
#[cfg(not(any(test, feature = "mocks")))]
#[doc(hidden)]
pub use commonware_cryptography_traits::impl_certificate_individual;

/// An [`individual::Certificate`] of SLH-DSA signatures.
pub type Certificate<V> = individual::Certificate<Signature<V>>;

/// Generates a protocol-specific SLH-DSA `Scheme` and its constructors. Enabling the `mocks`
/// feature also generates a test `fixture`.
///
/// - `$subject` names the signed subject. Use `'a` and `D` for the lifetime and digest type of
///   `Scheme::Subject<'a, D>`.
/// - `$namespace` implements [`Namespace`] for the protocol.
/// - `$faults` supplies the [`Faults`](commonware_utils::Faults) model for quorum calculations.
///
/// [`Namespace`]: commonware_cryptography_traits::certificate::Namespace
#[macro_export]
macro_rules! impl_certificate_slh_dsa {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        // Resolve the macro through `$crate` even when the caller renames the dependency.
        $crate::certificate::impl_certificate_individual!(
            "SLH-DSA",
            $subject,
            $namespace,
            $faults,
            $crate::PrivateKey<V>,
            V: $crate::Variant
        );
    };
}

#[cfg(test)]
mod tests {
    use super::Certificate;

    mod blake3_128f {
        use crate::SlhDsaBlake3_128f;

        commonware_cryptography_legacy::certificate::individual::certificate_tests!(
            impl_certificate_slh_dsa,
            crate::PrivateKey<SlhDsaBlake3_128f>,
            SlhDsaBlake3_128f
        );
    }

    mod sha2_128f {
        use crate::SlhDsaSha2_128f;

        commonware_cryptography_legacy::certificate::individual::certificate_tests!(
            impl_certificate_slh_dsa,
            crate::PrivateKey<SlhDsaSha2_128f>,
            SlhDsaSha2_128f
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::{
            SlhDsaBlake3_128f, SlhDsaBlake3_128s, SlhDsaBlake3_192f, SlhDsaBlake3_192s,
            SlhDsaBlake3_256f, SlhDsaBlake3_256s, SlhDsaSha2_128f, SlhDsaSha2_128s,
            SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f,
            SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
            certificate::Certificate,
        };
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate<SlhDsaBlake3_128s>> => 64,
            CodecConformance<Certificate<SlhDsaBlake3_128f>> => 64,
            CodecConformance<Certificate<SlhDsaBlake3_192s>> => 64,
            CodecConformance<Certificate<SlhDsaBlake3_192f>> => 64,
            CodecConformance<Certificate<SlhDsaBlake3_256s>> => 64,
            CodecConformance<Certificate<SlhDsaBlake3_256f>> => 64,
            CodecConformance<Certificate<SlhDsaSha2_128s>> => 64,
            CodecConformance<Certificate<SlhDsaSha2_128f>> => 64,
            CodecConformance<Certificate<SlhDsaSha2_192s>> => 64,
            CodecConformance<Certificate<SlhDsaSha2_192f>> => 64,
            CodecConformance<Certificate<SlhDsaSha2_256s>> => 64,
            CodecConformance<Certificate<SlhDsaSha2_256f>> => 64,
            CodecConformance<Certificate<SlhDsaShake128s>> => 64,
            CodecConformance<Certificate<SlhDsaShake128f>> => 64,
            CodecConformance<Certificate<SlhDsaShake192s>> => 64,
            CodecConformance<Certificate<SlhDsaShake192f>> => 64,
            CodecConformance<Certificate<SlhDsaShake256s>> => 64,
            CodecConformance<Certificate<SlhDsaShake256f>> => 64,
        }
    }
}

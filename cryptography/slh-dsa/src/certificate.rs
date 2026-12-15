//! SLH-DSA signing scheme implementation.
//!
//! This module instantiates the [`individual`] certificate scheme with SLH-DSA keys and provides a
//! macro to generate protocol-specific wrappers.

use crate::Signature;
use commonware_cryptography::certificate::individual;
// `impl_certificate_slh_dsa!` reaches the macro it wraps through `$crate`.
#[doc(hidden)]
pub use commonware_cryptography::impl_certificate_individual;

/// An [`individual::Certificate`] of SLH-DSA signatures.
pub type Certificate<V> = individual::Certificate<Signature<V>>;

/// Generates an SLH-DSA signing scheme wrapper for a specific protocol.
///
/// This macro creates a complete wrapper struct with constructors, `Scheme` trait
/// implementation, and a `fixture` function for testing when the `mocks` feature of
/// `commonware-cryptography` is enabled.
///
/// # Parameters
///
/// - `$subject`: The subject type used as `Scheme::Subject<'a, D>`. Use `'a` and `D`
///   in the subject type to bind to the GAT lifetime and digest type parameters.
///
/// - `$namespace`: The namespace type that implements [`Namespace`].
///
/// - `$faults`: The [`Faults`](commonware_utils::Faults) implementation used to compute certificate
///   quorums.
///
/// [`Namespace`]: commonware_cryptography::certificate::Namespace
#[macro_export]
macro_rules! impl_certificate_slh_dsa {
    ($subject:ty, $namespace:ty, $faults:ty) => {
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

        commonware_cryptography::certificate::individual::certificate_tests!(
            impl_certificate_slh_dsa,
            crate::PrivateKey<SlhDsaBlake3_128f>,
            SlhDsaBlake3_128f
        );
    }

    mod sha2_128f {
        use crate::SlhDsaSha2_128f;

        commonware_cryptography::certificate::individual::certificate_tests!(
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

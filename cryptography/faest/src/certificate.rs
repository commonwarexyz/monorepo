//! FAEST signatures for the [`individual`] certificate scheme.

use crate::Signature;
#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
pub use commonware_cryptography_legacy::impl_certificate_individual;
use commonware_cryptography_traits::certificate::individual;
#[cfg(not(any(test, feature = "mocks")))]
#[doc(hidden)]
pub use commonware_cryptography_traits::impl_certificate_individual;

/// An [`individual::Certificate`] of FAEST signatures.
pub type Certificate<V> = individual::Certificate<Signature<V>>;

/// Generates a protocol-specific FAEST `Scheme` and its constructors. Enabling the `mocks` feature
/// of `commonware-cryptography` also generates a test `fixture`.
///
/// - `$subject` names the signed subject. Use `'a` and `D` for the lifetime and digest type of
///   `Scheme::Subject<'a, D>`.
/// - `$namespace` implements [`Namespace`] for the protocol.
/// - `$faults` supplies the [`Faults`](commonware_utils::Faults) model for quorum calculations.
///
/// [`Namespace`]: commonware_cryptography_traits::certificate::Namespace
#[macro_export]
macro_rules! impl_certificate_faest {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        // Resolve the macro through `$crate` even when the caller renames the dependency.
        $crate::certificate::impl_certificate_individual!(
            "FAEST",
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
    use crate::FaestEm128f;

    commonware_cryptography_legacy::certificate::individual::certificate_tests!(
        impl_certificate_faest,
        crate::PrivateKey<FaestEm128f>,
        FaestEm128f
    );

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::{
            Faest128f, Faest128s, Faest192f, Faest192s, Faest256f, Faest256s, FaestEm128f,
            FaestEm128s, FaestEm192f, FaestEm192s, FaestEm256f, FaestEm256s,
            certificate::Certificate,
        };
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate<Faest128s>> => 64,
            CodecConformance<Certificate<Faest128f>> => 64,
            CodecConformance<Certificate<FaestEm128s>> => 64,
            CodecConformance<Certificate<FaestEm128f>> => 64,
            CodecConformance<Certificate<Faest192s>> => 64,
            CodecConformance<Certificate<Faest192f>> => 64,
            CodecConformance<Certificate<FaestEm192s>> => 64,
            CodecConformance<Certificate<FaestEm192f>> => 64,
            CodecConformance<Certificate<Faest256s>> => 64,
            CodecConformance<Certificate<Faest256f>> => 64,
            CodecConformance<Certificate<FaestEm256s>> => 64,
            CodecConformance<Certificate<FaestEm256f>> => 64,
        }
    }
}

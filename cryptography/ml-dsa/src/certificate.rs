//! ML-DSA signing scheme implementation.
//!
//! This module instantiates the [`individual`] certificate scheme with ML-DSA keys and provides a
//! macro to generate protocol-specific wrappers.

use crate::Signature;
// `impl_certificate_ml_dsa!` reaches the macro it wraps through `$crate`.
#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
pub use commonware_cryptography_legacy::impl_certificate_individual;
use commonware_cryptography_traits::certificate::individual;
#[cfg(not(any(test, feature = "mocks")))]
#[doc(hidden)]
pub use commonware_cryptography_traits::impl_certificate_individual;

/// An [`individual::Certificate`] of ML-DSA signatures.
pub type Certificate<V> = individual::Certificate<Signature<V>>;

/// Generates an ML-DSA signing scheme wrapper for a specific protocol.
///
/// This macro creates a complete wrapper struct with constructors, `Scheme` trait
/// implementation, and a `fixture` function for testing when the `mocks` feature is enabled.
///
/// # Parameters
///
/// - `$subject`: The subject type used as `Scheme::Subject<'a, D>`. Use `'a` and `D`
///   in the subject type to bind to the GAT lifetime and digest type parameters.
///
/// - `$namespace`: The namespace type that implements [`Namespace`].
///   This type pre-computes and stores any protocol-specific namespace bytes derived from
///   a base namespace. The scheme calls `$namespace::derive(base)` at construction time
///   to create the namespace, then passes it to `Subject::namespace()` during signing
///   and verification. For simple protocols with only a base namespace, `Vec<u8>` can be used directly.
///   For protocols with multiple message types, a custom struct can pre-compute all variants.
///
/// - `$faults`: The [`Faults`](commonware_utils::Faults) implementation used to compute certificate
///   quorums.
///
/// # Example
/// ```ignore
/// // For non-generic subject types with a single namespace:
/// impl_certificate_ml_dsa!(MySubject, Vec<u8>, commonware_utils::N3f1);
///
/// // For protocols with generic subject types:
/// impl_certificate_ml_dsa!(
///     Subject<'a, D>,
///     Namespace,
///     commonware_utils::N3f1
/// );
/// ```
///
/// [`Namespace`]: commonware_cryptography_traits::certificate::Namespace
#[macro_export]
macro_rules! impl_certificate_ml_dsa {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        $crate::certificate::impl_certificate_individual!(
            "ML-DSA",
            $subject,
            $namespace,
            $faults,
            $crate::PrivateKey<V>,
            V: $crate::Variant
        );
    };
}

#[cfg(all(
    test,
    any(
        feature = "std",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    )
))]
mod tests {
    use super::Certificate;

    mod ml_dsa_44 {
        use crate::MlDsa44;

        commonware_cryptography_legacy::certificate::individual::certificate_tests!(
            impl_certificate_ml_dsa,
            crate::PrivateKey<MlDsa44>,
            MlDsa44
        );
    }

    mod ml_dsa_65 {
        use crate::MlDsa65;

        commonware_cryptography_legacy::certificate::individual::certificate_tests!(
            impl_certificate_ml_dsa,
            crate::PrivateKey<MlDsa65>,
            MlDsa65
        );
    }

    mod ml_dsa_87 {
        use crate::MlDsa87;

        commonware_cryptography_legacy::certificate::individual::certificate_tests!(
            impl_certificate_ml_dsa,
            crate::PrivateKey<MlDsa87>,
            MlDsa87
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::{MlDsa44, MlDsa65, MlDsa87, certificate::Certificate};
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate<MlDsa44>> => 1024,
            CodecConformance<Certificate<MlDsa65>> => 1024,
            CodecConformance<Certificate<MlDsa87>> => 1024,
        }
    }
}

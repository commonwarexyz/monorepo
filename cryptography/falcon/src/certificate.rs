//! Falcon signing scheme implementation.
//!
//! This module instantiates the [`individual`] certificate scheme with Falcon keys and provides a
//! macro to generate protocol-specific wrappers.

use crate::Signature;
use commonware_cryptography::certificate::individual;
// `impl_certificate_falcon!` reaches the macro it wraps through `$crate`.
#[doc(hidden)]
pub use commonware_cryptography::impl_certificate_individual;

/// An [`individual::Certificate`] of Falcon signatures.
pub type Certificate<V> = individual::Certificate<Signature<V>>;

/// Generates a Falcon signing scheme wrapper for a specific protocol.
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
/// impl_certificate_falcon!(MySubject, Vec<u8>, commonware_utils::N3f1);
///
/// // For protocols with generic subject types:
/// impl_certificate_falcon!(
///     Subject<'a, D>,
///     Namespace,
///     commonware_utils::N3f1
/// );
/// ```
///
/// [`Namespace`]: commonware_cryptography::certificate::Namespace
#[macro_export]
macro_rules! impl_certificate_falcon {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        $crate::certificate::impl_certificate_individual!(
            "Falcon",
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
    use crate::Falcon512;

    // The tests sign with Falcon-512.
    commonware_cryptography::certificate::individual::certificate_tests!(
        impl_certificate_falcon,
        crate::PrivateKey<Falcon512>,
        Falcon512
    );

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::{Falcon512, Falcon1024, certificate::Certificate};
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate<Falcon512>> => 1024,
            CodecConformance<Certificate<Falcon1024>> => 1024,
        }
    }
}

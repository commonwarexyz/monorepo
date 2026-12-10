//! Secp256r1 signing scheme implementation.
//!
//! This module instantiates the [`individual`] certificate scheme with Secp256r1 keys and provides
//! a macro to generate protocol-specific wrappers.

use crate::{certificate::individual, secp256r1::standard::Signature};

/// An [`individual::Certificate`] of Secp256r1 signatures.
pub type Certificate = individual::Certificate<Signature>;

/// Generates a Secp256r1 signing scheme wrapper for a specific protocol.
///
/// This macro creates a complete wrapper struct with constructors, `Scheme` trait
/// implementation, and a `fixture` function for testing when this crate's `mocks` feature is
/// enabled.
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
/// impl_certificate_secp256r1!(MySubject, Vec<u8>, commonware_utils::N3f1);
///
/// // For protocols with generic subject types:
/// impl_certificate_secp256r1!(
///     Subject<'a, D>,
///     Namespace,
///     commonware_utils::N3f1
/// );
/// ```
///
/// [`Namespace`]: crate::certificate::Namespace
#[macro_export]
macro_rules! impl_certificate_secp256r1 {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        $crate::impl_certificate_individual!(
            "Secp256r1",
            $subject,
            $namespace,
            $faults,
            $crate::secp256r1::standard::PrivateKey
        );
    };
}

#[cfg(test)]
mod tests {
    crate::certificate::individual::certificate_tests!(
        impl_certificate_secp256r1,
        crate::secp256r1::standard::PrivateKey
    );

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::secp256r1::certificate::Certificate;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate> => 1024,
        }
    }
}

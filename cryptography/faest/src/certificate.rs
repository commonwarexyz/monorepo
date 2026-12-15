//! FAEST v3.0 signing scheme implementation.
//!
//! This module instantiates the [`individual`] certificate scheme with FAEST keys and provides a
//! macro to generate protocol-specific wrappers.

use crate::Signature;
use commonware_cryptography::certificate::individual;
// `impl_certificate_faest!` reaches the macro it wraps through `$crate`.
#[doc(hidden)]
pub use commonware_cryptography::impl_certificate_individual;

/// An [`individual::Certificate`] of FAEST signatures.
pub type Certificate<V> = individual::Certificate<Signature<V>>;

/// Generates a FAEST signing scheme wrapper for a specific protocol.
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
macro_rules! impl_certificate_faest {
    ($subject:ty, $namespace:ty, $faults:ty) => {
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

    commonware_cryptography::certificate::individual::certificate_tests!(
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

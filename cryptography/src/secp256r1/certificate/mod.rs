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

        impl<P: $crate::PublicKey> $crate::certificate::Aggregator for Scheme<P> {
            type Aggregate = $crate::certificate::Vec<
                commonware_codec::types::lazy::Lazy<$crate::secp256r1::standard::Signature>,
            >;

            fn aggregate<'a, I>(
                &self,
                attestations: commonware_utils::iter::NonEmpty<I>,
            ) -> Result<Self::Aggregate, $crate::certificate::AssemblyError>
            where
                I: Iterator<Item = &'a $crate::certificate::Attestation<Self>>,
            {
                self.generic.aggregate::<Self, _>(attestations)
            }

            fn verify_aggregates<R, D>(
                &self,
                rng: &mut R,
                items: &[$crate::certificate::Item<'_, '_, Self, D>],
                _strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::Vec<bool>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic.verify_aggregates(rng, items)
            }

            fn max_aggregate_size(terms: u32) -> usize {
                $crate::certificate::individual::Generic::<
                    P,
                    $crate::secp256r1::standard::PrivateKey,
                    $namespace,
                >::max_aggregate_size(terms)
            }

            fn aggregate_codec_config(
                terms: u32,
            ) -> <Self::Aggregate as commonware_codec::Read>::Cfg {
                $crate::certificate::individual::Generic::<
                    P,
                    $crate::secp256r1::standard::PrivateKey,
                    $namespace,
                >::aggregate_codec_config(terms)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    crate::certificate::individual::certificate_tests!(
        impl_certificate_secp256r1,
        crate::secp256r1::standard::PrivateKey
    );

    use crate::certificate::{
        Aggregator, Item, Term,
        aggregator_tests::{Suite, malformed},
    };

    fn indexed_subject(index: usize) -> TestSubject {
        TestSubject {
            message: Bytes::from(format!("subject {index}")),
        }
    }

    #[test]
    fn test_aggregator_suite() {
        let (schemes, verifier) = setup_signers(&mut test_rng(), 5);
        Suite {
            schemes: &schemes,
            verifier: &verifier,
            subject: indexed_subject,
            unique: false,
        }
        .run();
    }

    /// A malformed listed signature fails its aggregate, whether or not its term is known.
    #[test]
    fn test_aggregate_rejects_malformed_listed_signature() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let attestations: Vec<_> = schemes
            .iter()
            .enumerate()
            .map(|(i, scheme)| scheme.sign::<Sha256Digest>(indexed_subject(i)).unwrap())
            .collect();
        let mut terms: Vec<Term<'_, TestScheme, Sha256Digest>> = attestations
            .iter()
            .enumerate()
            .map(|(i, attestation)| Term {
                signer: attestation.signer,
                subject: indexed_subject(i),
                known: None,
            })
            .collect();
        let mut aggregate = verifier.aggregate(non_empty![@&attestations]).unwrap();
        let verify = |rng: &mut _,
                      terms: &[Term<'_, TestScheme, Sha256Digest>],
                      aggregate: &<TestScheme as Aggregator>::Aggregate| {
            verifier.verify_aggregates(rng, &[Item::Aggregate { terms, aggregate }], &Sequential)[0]
        };
        assert!(verify(&mut rng, &terms, &aggregate));

        aggregate[1] = malformed::<TestScheme>();
        assert!(!verify(&mut rng, &terms, &aggregate));
        terms[1].known = Some(&attestations[1]);
        assert!(!verify(&mut rng, &terms, &aggregate));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::secp256r1::certificate::Certificate;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate> => 1024,
        }
    }
}

//! Ed25519 signing scheme implementation.
//!
//! This module instantiates the [`individual`] certificate scheme with Ed25519 keys and provides
//! a macro to generate protocol-specific wrappers that verify signatures in batches.

#[cfg(any(test, feature = "mocks"))]
pub mod mocks;

use crate::{certificate::individual, ed25519::Signature};

/// An [`individual::Certificate`] of Ed25519 signatures.
pub type Certificate = individual::Certificate<Signature>;

/// Generates an Ed25519 signing scheme wrapper for a specific protocol.
///
/// This macro creates a complete wrapper struct with constructors, `Scheme` trait
/// implementation, and a `fixture` function for testing when this crate's `mocks` feature is
/// enabled. The generated wrapper verifies attestations and certificates in batches.
///
/// The constructors of `Scheme<N>` take a map from participant names of type `N` to their
/// Ed25519 signing public keys. When the names are the signing keys, pass `BiMap::from(names)`
/// for the ordered set of names.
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
///
/// For a subject without type parameters, use `impl_certificate_ed25519!(MySubject, Vec<u8>, N3f1)`.
/// A generic subject can borrow the digest as in this example.
///
/// ```
/// # use bytes::Bytes;
/// # use commonware_codec::Encode as _;
/// # use commonware_cryptography::{Digest, certificate::Subject};
/// use commonware_cryptography::{Signer as _, ed25519::PrivateKey, impl_certificate_ed25519};
/// use commonware_utils::{N3f1, ordered::{BiMap, Set}};
/// # #[derive(Clone, Copy, Debug)]
/// # pub struct Message<'a, D: Digest>(&'a D);
/// # impl<D: Digest> Subject for Message<'_, D> {
/// #     type Namespace = Vec<u8>;
/// #     fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] { derived }
/// #     fn message(&self) -> Bytes { self.0.encode() }
/// # }
///
/// impl_certificate_ed25519!(Message<'a, D>, Vec<u8>, N3f1);
///
/// # fn main() {
/// let key = PrivateKey::from_seed(0);
/// let namespace = b"example";
///
/// // The signing key doubles as the participant's name.
/// let name = key.public_key();
/// let names = Set::try_from([name.clone()]).unwrap();
/// let roster = BiMap::from(names);
/// let signer = Scheme::signer(namespace, roster.clone(), key.clone()).unwrap();
/// let verifier = Scheme::verifier(namespace, roster.clone());
/// let member = Scheme::member(namespace, roster, &name).unwrap();
///
/// // A separate identity key names the participant.
/// let name = PrivateKey::from_seed(1).public_key();
/// let roster = BiMap::try_from([(name.clone(), key.public_key())]).unwrap();
/// let signer = Scheme::signer(namespace, roster.clone(), key).unwrap();
/// let verifier = Scheme::verifier(namespace, roster.clone());
/// let member = Scheme::member(namespace, roster, &name).unwrap();
/// # }
/// ```
///
/// [`Namespace`]: crate::certificate::Namespace
#[macro_export]
macro_rules! impl_certificate_ed25519 {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        $crate::impl_certificate_individual!(
            batch,
            "Ed25519",
            $subject,
            $namespace,
            $faults,
            $crate::ed25519::PrivateKey
        );
    };
}

#[cfg(test)]
mod tests {
    use crate::certificate::Scoped;
    use commonware_parallel::{
        Rayon,
        mocks::{Explorer, inline},
        rayon::ThreadPoolBuilder,
    };
    use commonware_utils::{NZUsize, TestRng};
    use rand_core::Rng;

    crate::certificate::individual::certificate_tests!(
        batch,
        impl_certificate_ed25519,
        crate::ed25519::PrivateKey
    );

    /// Assembles one quorum certificate for each message.
    fn certify_messages<const M: usize>(
        schemes: &[TestScheme],
        messages: [&'static [u8]; M],
    ) -> [(TestSubject, Certificate); M] {
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;
        messages.map(|message| {
            let subject = TestSubject {
                message: Bytes::from_static(message),
            };
            let attestations = schemes[..quorum]
                .iter()
                .map(|scheme| scheme.sign::<Sha256Digest>(subject.clone()).unwrap());
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();
            (subject, certificate)
        })
    }

    #[test]
    fn test_optimistic_assemble_matches_pending_batch_rng() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 5);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;
        let attestations = sign_all(&schemes[..quorum]);

        // Split each batch across as many tasks as there are fresh votes.
        let strategy = Explorer::parallel(&inline(NZUsize!(quorum)));
        for pending_len in [quorum, 1, 0] {
            let (prior, pending) = attestations.split_at(quorum - pending_len);
            let verified = verifier.verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject(),
                prior.iter().cloned(),
                &Sequential,
            );
            assert!(verified.invalid.is_empty());

            // Each non-empty batch draws one seed. Assembly needs only the pending batch.
            let mut expected_rng = TestRng::new(0);
            let expected = verifier.verify_attestations::<_, Sha256Digest, _>(
                &mut expected_rng,
                subject(),
                pending.iter().cloned(),
                &strategy,
            );
            assert!(expected.invalid.is_empty());
            let mut actual_rng = TestRng::new(0);
            let certificate = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut actual_rng,
                    subject(),
                    pending.iter().cloned(),
                    &verified.verified,
                    &strategy,
                )
                .ok()
                .expect("verified quorum must certify");
            assert_eq!(
                actual_rng.next_u64(),
                expected_rng.next_u64(),
                "assembly must draw the same randomness as verifying pending votes once"
            );
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &strategy,
            ));
        }
    }

    #[test]
    fn test_verify_attestations_skips_batch_without_candidates_and_runs_parallel() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 5);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;

        // Build attestations that fail pre-batch checks.
        let mut malformed = schemes[0].sign::<Sha256Digest>(subject()).unwrap();
        let mut truncated = Bytes::from_static(&[0u8; 3]);
        malformed.signature = Lazy::deferred(&mut truncated, ());
        let mut unknown = schemes[1].sign::<Sha256Digest>(subject()).unwrap();
        unknown.signer = Participant::new(999);

        // Skip batch verification when no candidate survives pre-batch filtering.
        for attestations in [Vec::new(), vec![malformed, unknown]] {
            let expected_invalid = attestations.len();
            let mut actual_rng = TestRng::new(0);
            let mut expected_rng = TestRng::new(0);
            let result = verifier.verify_attestations::<_, Sha256Digest, _>(
                &mut actual_rng,
                subject(),
                attestations,
                &Sequential,
            );
            assert!(result.verified.is_empty());
            assert_eq!(result.invalid.len(), expected_invalid);
            assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());
        }

        // Verify valid attestations in parallel.
        let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
        let strategy = Explorer::parallel(&pool);
        let attestations = sign_all(&schemes[..quorum]);
        let result = verifier.verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            subject(),
            attestations.clone(),
            &strategy,
        );
        assert!(result.invalid.is_empty());
        assert_eq!(result.verified, attestations);

        // Check each candidate individually when a parallel batch fails.
        let mut corrupted = attestations.clone();
        let bad_signer = corrupted[0].signer;
        corrupted[0].signature = corrupted[1].signature.clone();
        let result = verifier.verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            subject(),
            corrupted,
            &strategy,
        );
        assert_eq!(result.invalid, vec![bad_signer]);
        assert_eq!(result.verified, attestations[1..]);
    }

    #[test]
    fn test_verify_certificate_rejects_malformed_before_rng() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;

        let attestations = sign_all(&schemes[..quorum]);
        let valid = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Reject a malformed signature at the end of an otherwise valid certificate before RNG.
        let mut signatures = valid.signatures().to_vec();
        let mut truncated = Bytes::from_static(&[0u8; 3]);
        *signatures.last_mut().unwrap() = Lazy::deferred(&mut truncated, ());
        let invalid = Certificate::new(valid.signers().clone(), signatures);
        let mut actual_rng = TestRng::new(0);
        let mut expected_rng = TestRng::new(0);
        assert!(!verifier.verify_certificate::<_, Sha256Digest>(
            &mut actual_rng,
            subject(),
            &invalid,
            &Sequential,
        ));
        assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());

        // Reject a combined batch with a later malformed certificate before drawing randomness.
        let batch = Generic::<PublicKey, PrivateKey, Vec<u8>>::verifier(
            NAMESPACE,
            BiMap::from(verifier.participants().clone()),
        );
        let mut actual_rng = TestRng::new(0);
        let mut expected_rng = TestRng::new(0);
        assert!(!batch.verify_certificates_batch::<TestScheme, _, _, _>(
            &mut actual_rng,
            non_empty![(subject(), &valid), (subject(), &invalid)],
            &Sequential,
        ));
        assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());
    }

    /// All three verification paths take their quorum from a non-signing verifier.
    #[test]
    fn test_verify_certificate_quorum_with_scoped_verifier() {
        type V = Scoped<TestScheme>;

        // Keep each signature paired with its signer when dropping below three of four.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let [(subject, valid)] = certify_messages(&schemes, [MESSAGE]);
        let short = Certificate::new(
            Signers::new(4, valid.signers().iter().take(2)).unwrap(),
            valid.signatures()[..2].to_vec(),
        );

        // A batch fails if even one certificate lacks a quorum.
        let generic = Generic::<_, PrivateKey, Vec<u8>>::verifier(
            NAMESPACE,
            BiMap::from(verifier.participants().clone()),
        );
        for (cert, expected) in [(&valid, true), (&short, false)] {
            assert_eq!(
                generic.verify_certificate::<V, _>(&mut rng, subject.clone(), cert),
                expected
            );
            assert_eq!(
                generic.verify_certificate_batch::<V, _>(
                    &mut rng,
                    subject.clone(),
                    cert,
                    &Sequential,
                ),
                expected
            );
            assert_eq!(
                generic.verify_certificates_batch::<V, _, _, _>(
                    &mut rng,
                    non_empty![(subject.clone(), &valid), (subject.clone(), cert)],
                    &Sequential,
                ),
                expected
            );
        }
    }

    #[test]
    fn test_verify_certificates_batch() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let batch = Generic::<PublicKey, PrivateKey, Vec<u8>>::verifier(
            NAMESPACE,
            BiMap::from(verifier.participants().clone()),
        );

        // Sign distinct subjects so each signature must bind to its certificate's message.
        let mut entries = certify_messages(&schemes, [b"msg1", b"msg2", b"msg3"]);

        // One sequential batch across all subjects draws the same randomness as one certificate.
        let mut actual_rng = TestRng::new(0);
        let mut expected_rng = TestRng::new(0);
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut expected_rng,
            entries[0].0.clone(),
            &entries[0].1,
            &Sequential,
        ));
        assert!(batch.verify_certificates_batch::<TestScheme, _, _, _>(
            &mut actual_rng,
            non_empty![@entries.iter().map(|(s, c)| (s.clone(), c))],
            &Sequential,
        ));
        assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());

        // Parallel strategy verifies the combined batch.
        let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
        let strategy = Explorer::parallel(&pool);
        assert!(batch.verify_certificates_batch::<TestScheme, _, _, _>(
            &mut rng,
            non_empty![@entries.iter().map(|(s, c)| (s.clone(), c))],
            &strategy,
        ));

        // One corrupted signature invalidates the combined batch.
        let mut signatures = entries[1].1.signatures().to_vec();
        signatures[0] = signatures[1].clone();
        entries[1].1 = Certificate::new(entries[1].1.signers().clone(), signatures);
        assert!(!batch.verify_certificates_batch::<TestScheme, _, _, _>(
            &mut rng,
            non_empty![@entries.iter().map(|(s, c)| (s.clone(), c))],
            &Sequential,
        ));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use crate::ed25519::certificate::Certificate;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate>,
        }
    }
}

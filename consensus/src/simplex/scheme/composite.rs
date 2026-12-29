//! Shared routing, namespace derivation, and 3-way batch verification helpers for Simplex
//! composite schemes pairing a one-time notarization scheme, Deterministic QUASI for
//! finalization/nullification, and a stateless fallback beyond the view horizon.

use crate::{
    simplex::{
        scheme::{Namespace, wots_c::fallback::FallbackProof},
        types::Subject,
    },
    types::Epoch,
};
use commonware_codec::Encode;
use commonware_cryptography::{
    Digest, Hasher, PublicKey, Signer, Verifier as SignatureVerifier,
    certificate::{AssemblyError, Attestation, Attester, Subject as _, Verification, individual},
};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochConfig},
};
use commonware_parallel::Strategy;
use commonware_utils::{N3f1, iter::NonEmpty, max, ordered::BiMap};
use rand_core::CryptoRng;
use std::{collections::BTreeSet, num::NonZeroU32};

pub(crate) mod quorum_quasi {
    use super::{N3f1, Namespace, Subject};

    commonware_cryptography_quasi::impl_certificate_quasi!(Subject<'a, D>, Namespace, N3f1);
}

pub(crate) mod stateless {
    use super::{N3f1, Namespace, Signer, Subject};
    use commonware_utils::{Array, ordered::BiMap};

    commonware_cryptography::impl_certificate_individual!(
        "Fallback", Subject<'a, D>, Namespace, N3f1, K, K: Signer
    );

    impl<P: Array, K: Signer> Scheme<P, K> {
        pub(crate) const fn roster(&self) -> &BiMap<P, K::PublicKey> {
            &self.generic.participants
        }

        pub(crate) const fn namespace(&self) -> &Namespace {
            &self.generic.namespace
        }
    }
}

/// Checks that the notarization and QUASI layouts form a valid view horizon (`EN::SLOTS >= 1`
/// and `EQ::SLOTS >= 2 * EN::SLOTS`).
#[inline(always)]
pub(crate) const fn layouts_compatible<EN: EpochConfig, EQ: EpochConfig>() -> bool {
    EN::SLOTS >= 1
        && match EN::SLOTS.checked_mul(2) {
            Some(need) => EQ::SLOTS >= need,
            None => false,
        }
}

/// Commits to the ordered pairs of validator identities and fallback keys under `domain`.
pub(crate) fn roster_commitment<H: Hasher>(
    domain: &[u8],
    roster: &BiMap<impl PublicKey, impl PublicKey>,
) -> H::Digest {
    H::hash(&[domain, &roster.encode()])
}

/// Derives the three domain-separated signing namespaces for one epoch.
/// Only the application base namespace has variable length, so it comes last.
#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_namespaces<H: Hasher>(
    notarize_domain: &[u8],
    quasi_domain: &[u8],
    fallback_domain: &[u8],
    base: &[u8],
    epoch: Epoch,
    notarize_params: &[u8],
    quasi_params: &[u8],
    roster: &H::Digest,
) -> (H::Digest, H::Digest, H::Digest) {
    let derive = |domain: &[u8]| {
        H::hash(&[
            domain,
            &epoch.get().to_be_bytes(),
            notarize_params,
            quasi_params,
            roster,
            base,
        ])
    };
    (
        derive(notarize_domain),
        derive(quasi_domain),
        derive(fallback_domain),
    )
}

/// Deterministic role-and-view route determining the exact required signature scheme and slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// `Notarize(v, B)` within `1 <= v <= EN::SLOTS`: slot `v - 1`.
    Notarize(u32),
    /// `Finalize(v, B)` (even slot `2*(v - 1)`) or `Nullify(v)` (odd slot `2*(v - 1) + 1`)
    /// within `1 <= v <= EN::SLOTS`.
    Quasi(u32),
    /// Any vote strictly beyond the one-time view horizon (`v > EN::SLOTS`).
    Fallback,
}

impl Route {
    pub(crate) fn new<EN: EpochConfig, EQ: EpochConfig, D: Digest>(
        epoch: Epoch,
        subject: Subject<'_, D>,
    ) -> Option<Self> {
        debug_assert!(layouts_compatible::<EN, EQ>());
        let round = match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.round,
            Subject::Nullify { round } => round,
        };
        if round.epoch() != epoch {
            return None;
        }
        let index = round.view().get().checked_sub(1)?;
        if index >= EN::SLOTS as u64 {
            return Some(Self::Fallback);
        }
        let idx = index as u32;
        match subject {
            Subject::Notarize { .. } => Some(Self::Notarize(idx)),
            Subject::Finalize { .. } => Some(Self::Quasi(2 * idx)),
            Subject::Nullify { .. } => Some(Self::Quasi(2 * idx + 1)),
        }
    }

    pub(crate) fn accepts_notarize_certificate(
        self,
        participants: NonZeroU32,
        signers_len: usize,
        mut slots: impl Iterator<Item = u32>,
    ) -> bool {
        matches!(self, Self::Notarize(slot)
            if signers_len == participants.get() as usize && slots.all(|s| s == slot))
    }

    pub(crate) fn accepts_quasi_certificate<Q: QuasiVariant, EQ: EpochConfig>(
        self,
        participants: NonZeroU32,
        cert: &quasi_consensus::Certificate<Q, EQ>,
    ) -> bool {
        matches!(self, Self::Quasi(slot)
            if cert.signers.len() == participants.get() as usize
                && cert.signatures.iter().all(|s| s.slot == slot))
    }

    pub(crate) const fn accepts_fallback_certificate(
        self,
        participants: NonZeroU32,
        signers_len: usize,
    ) -> bool {
        matches!(self, Self::Fallback) && signers_len == participants.get() as usize
    }
}

/// Saturating upper bound for a 1-byte tagged union of three certificate encodings.
#[inline]
pub(crate) const fn max_tagged_certificate_size(a: usize, b: usize, c: usize) -> usize {
    1usize.saturating_add(max(a, max(b, c)))
}

/// Borrowed view of a 3-way tagged proof or certificate.
pub(crate) enum TaggedRef<'a, N, Q, F> {
    Notarize(&'a N),
    Quasi(&'a Q),
    Fallback(&'a F),
}

/// Verifies a single fallback light proof against the checkpoint's roster digest and namespace.
pub(crate) fn verify_fallback_light<P: PublicKey, F: PublicKey, H: Hasher, D: Digest>(
    roster_domain: &[u8],
    roster_digest: &H::Digest,
    participants: usize,
    fallback_ns: &Namespace,
    subject: Subject<'_, D>,
    proof: &FallbackProof<P, F>,
) -> bool {
    proof.roster.len() == participants
        && roster_commitment::<H>(roster_domain, &proof.roster) == *roster_digest
        && proof
            .certificate
            .verify::<N3f1, _>(&proof.roster, fallback_ns, subject)
}

/// Verifies a mixed batch of 3-way tagged certificates (full or light) while enforcing exact
/// subject-to-scheme and per-slot routing, preserving input order, and parallelizing fallback
/// verification across `strategy`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_certificates_3way<'a, EN, EQ, R, D, C, CN, CQ, CF, S>(
    epoch: Epoch,
    participants: NonZeroU32,
    rng: &mut R,
    certificates: &[(Subject<'a, D>, &'a C)],
    strategy: &S,
    classify: impl Fn(&'a C) -> TaggedRef<'a, CN, CQ, CF>,
    accepts_notarize: impl Fn(Route, NonZeroU32, &'a CN) -> bool,
    accepts_quasi: impl Fn(Route, NonZeroU32, &'a CQ) -> bool,
    fallback_signers_len: impl Fn(&'a CF) -> usize,
    verify_notarize: impl FnOnce(&mut R, &[(Subject<'a, D>, &'a CN)]) -> Vec<bool>,
    verify_quasi: impl FnOnce(&mut R, &[(Subject<'a, D>, &'a CQ)]) -> Vec<bool>,
    verify_fallback_one: impl Fn(Subject<'a, D>, &'a CF) -> bool + Sync,
) -> Vec<bool>
where
    EN: EpochConfig,
    EQ: EpochConfig,
    R: CryptoRng,
    D: Digest,
    CN: 'a,
    CQ: 'a,
    CF: Sync + 'a,
    S: Strategy,
{
    let mut valid = vec![false; certificates.len()];
    let mut notarize_indices = Vec::new();
    let mut notarize_batch = Vec::new();
    let mut quasi_indices = Vec::new();
    let mut quasi_batch = Vec::new();
    let mut fallback_indices = Vec::new();
    let mut fallback_batch = Vec::new();

    for (i, (subject, certificate)) in certificates.iter().enumerate() {
        let Some(route) = Route::new::<EN, EQ, _>(epoch, *subject) else {
            continue;
        };
        match classify(certificate) {
            TaggedRef::Notarize(cert) if accepts_notarize(route, participants, cert) => {
                notarize_indices.push(i);
                notarize_batch.push((*subject, cert));
            }
            TaggedRef::Quasi(cert) if accepts_quasi(route, participants, cert) => {
                quasi_indices.push(i);
                quasi_batch.push((*subject, cert));
            }
            TaggedRef::Fallback(cert)
                if route.accepts_fallback_certificate(participants, fallback_signers_len(cert)) =>
            {
                fallback_indices.push(i);
                fallback_batch.push((*subject, cert));
            }
            _ => {}
        }
    }

    if !notarize_batch.is_empty() {
        let results = verify_notarize(rng, &notarize_batch);
        for (index, ok) in notarize_indices.into_iter().zip(results) {
            valid[index] = ok;
        }
    }
    if !quasi_batch.is_empty() {
        let results = verify_quasi(rng, &quasi_batch);
        for (index, ok) in quasi_indices.into_iter().zip(results) {
            valid[index] = ok;
        }
    }
    if !fallback_batch.is_empty() {
        let results = strategy.map_collect_vec(&fallback_batch, |(subject, cert)| {
            verify_fallback_one(*subject, cert)
        });
        for (index, ok) in fallback_indices.into_iter().zip(results) {
            valid[index] = ok;
        }
    }
    valid
}

/// Verifies a single 3-way tagged attestation with exact route and slot enforcement.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_attestation_3way<A, AN, AQ, P, K, EN, EQ, R, D, S>(
    epoch: Epoch,
    subject: Subject<'_, D>,
    attestation: &Attestation<A>,
    notarize: &AN,
    quasi: &AQ,
    fallback: &stateless::Scheme<P, K>,
    rng: &mut R,
    strategy: &S,
    classify: impl Fn(&A::Signature) -> TaggedRef<'_, AN::Signature, AQ::Signature, K::Signature>,
    notarize_slot: impl Fn(&AN::Signature) -> u32,
    quasi_slot: impl Fn(&AQ::Signature) -> u32,
) -> bool
where
    A: Attester,
    AN: for<'a> Attester<Subject<'a, D> = Subject<'a, D>>,
    AQ: for<'a> Attester<Subject<'a, D> = Subject<'a, D>>,
    P: PublicKey,
    K: Signer,
    EN: EpochConfig,
    EQ: EpochConfig,
    R: CryptoRng,
    D: Digest,
    S: Strategy,
{
    let signer = attestation.signer;
    match (
        Route::new::<EN, EQ, _>(epoch, subject),
        attestation.signature.get().map(classify),
    ) {
        (Some(Route::Notarize(slot)), Some(TaggedRef::Notarize(s))) if notarize_slot(s) == slot => {
            notarize.verify_attestation::<_, D>(
                rng,
                subject,
                &Attestation {
                    signer,
                    signature: s.clone().into(),
                },
                strategy,
            )
        }
        (Some(Route::Quasi(slot)), Some(TaggedRef::Quasi(s))) if quasi_slot(s) == slot => quasi
            .verify_attestation::<_, D>(
                rng,
                subject,
                &Attestation {
                    signer,
                    signature: s.clone().into(),
                },
                strategy,
            ),
        (Some(Route::Fallback), Some(TaggedRef::Fallback(s))) => fallback.verify_attestation(
            rng,
            subject,
            &Attestation {
                signer,
                signature: s.clone().into(),
            },
            strategy,
        ),
        _ => false,
    }
}

/// Batch-verifies 3-way tagged attestations with exact route and slot enforcement and zero-clone
/// parallel fallback verification across `strategy`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_attestations_3way<A, AN, AQ, P, K, EN, EQ, R, D, I, S>(
    epoch: Epoch,
    subject: Subject<'_, D>,
    attestations: I,
    notarize: &AN,
    quasi: &AQ,
    fallback: &stateless::Scheme<P, K>,
    rng: &mut R,
    strategy: &S,
    classify: impl Fn(&A::Signature) -> TaggedRef<'_, AN::Signature, AQ::Signature, K::Signature> + Sync,
    notarize_slot: impl Fn(&AN::Signature) -> u32,
    quasi_slot: impl Fn(&AQ::Signature) -> u32,
    wrap_notarize: impl Fn(AN::Signature) -> A::Signature,
    wrap_quasi: impl Fn(AQ::Signature) -> A::Signature,
) -> Verification<A>
where
    A: Attester,
    AN: for<'a> Attester<Subject<'a, D> = Subject<'a, D>>,
    AQ: for<'a> Attester<Subject<'a, D> = Subject<'a, D>>,
    P: PublicKey,
    K: Signer,
    EN: EpochConfig,
    EQ: EpochConfig,
    R: CryptoRng,
    D: Digest,
    I: IntoIterator<Item = Attestation<A>>,
    S: Strategy,
{
    let mut invalid = BTreeSet::new();
    let mut notarize_batch = Vec::new();
    let mut quasi_batch = Vec::new();
    let mut fallback_batch = Vec::new();
    let mut verified = Vec::new();
    let route = Route::new::<EN, EQ, _>(epoch, subject);

    for att in attestations {
        match (route, att.signature.get().map(&classify)) {
            (Some(Route::Notarize(slot)), Some(TaggedRef::Notarize(s)))
                if notarize_slot(s) == slot =>
            {
                notarize_batch.push(Attestation {
                    signer: att.signer,
                    signature: s.clone().into(),
                });
            }
            (Some(Route::Quasi(slot)), Some(TaggedRef::Quasi(s))) if quasi_slot(s) == slot => {
                quasi_batch.push(Attestation {
                    signer: att.signer,
                    signature: s.clone().into(),
                });
            }
            (Some(Route::Fallback), Some(TaggedRef::Fallback(_))) => {
                fallback_batch.push(att);
            }
            _ => {
                invalid.insert(att.signer);
            }
        }
    }

    if !fallback_batch.is_empty() {
        let ns = subject.namespace(fallback.namespace());
        let msg = subject.message();
        let roster = fallback.roster();
        let results = strategy.map_collect_vec(&fallback_batch, |att| {
            let Some(key) = roster.value(att.signer.into()) else {
                return false;
            };
            let Some(TaggedRef::Fallback(sig)) = att.signature.get().map(&classify) else {
                return false;
            };
            key.verify(ns, &msg, sig)
        });
        for (att, ok) in fallback_batch.into_iter().zip(results) {
            if ok {
                verified.push(att);
            } else {
                invalid.insert(att.signer);
            }
        }
    }

    if !notarize_batch.is_empty() {
        let result =
            notarize.verify_attestations::<_, D, _>(rng, subject, notarize_batch, strategy);
        invalid.extend(result.invalid);
        verified.extend(result.verified.into_iter().map(|att| {
            let vote = att.signature.get().expect("a verified vote must decode");
            Attestation {
                signer: att.signer,
                signature: wrap_notarize(vote.clone()).into(),
            }
        }));
    }
    if !quasi_batch.is_empty() {
        let result = quasi.verify_attestations::<_, D, _>(rng, subject, quasi_batch, strategy);
        invalid.extend(result.invalid);
        verified.extend(result.verified.into_iter().map(|att| {
            let vote = att.signature.get().expect("a verified vote must decode");
            Attestation {
                signer: att.signer,
                signature: wrap_quasi(vote.clone()).into(),
            }
        }));
    }
    Verification::new(verified, invalid.into_iter().collect())
}

/// Assembles a homogeneous 3-way tagged certificate, rejecting mixed variants as malformed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_3way<A, AN, AQ, P, K, C, I, S>(
    attestations: NonEmpty<I>,
    notarize: &AN,
    quasi: &AQ,
    fallback: &stateless::Scheme<P, K>,
    strategy: &S,
    classify: impl Fn(&A::Signature) -> TaggedRef<'_, AN::Signature, AQ::Signature, K::Signature>,
    wrap_notarize: impl FnOnce(AN::Certificate) -> C,
    wrap_quasi: impl FnOnce(AQ::Certificate) -> C,
    wrap_fallback: impl FnOnce(individual::Certificate<K::Signature>) -> C,
) -> Result<C, AssemblyError>
where
    A: Attester,
    AN: Attester,
    AQ: Attester,
    P: PublicKey,
    K: Signer,
    I: Iterator<Item = Attestation<A>>,
    S: Strategy,
{
    let mut iter = attestations.into_iter();
    let first = iter.next().expect("NonEmpty contains at least one item");
    let first_kind = match first.signature.get().map(&classify) {
        Some(TaggedRef::Notarize(v)) => {
            let mut items = vec![Attestation::<AN> {
                signer: first.signer,
                signature: v.clone().into(),
            }];
            for att in iter {
                match att.signature.get().map(&classify) {
                    Some(TaggedRef::Notarize(v)) => items.push(Attestation {
                        signer: att.signer,
                        signature: v.clone().into(),
                    }),
                    _ => return Err(AssemblyError::MalformedSignature(att.signer)),
                }
            }
            let cert =
                notarize.assemble(NonEmpty::try_new(items.into_iter()).unwrap(), strategy)?;
            return Ok(wrap_notarize(cert));
        }
        Some(TaggedRef::Quasi(v)) => {
            let mut items = vec![Attestation::<AQ> {
                signer: first.signer,
                signature: v.clone().into(),
            }];
            for att in iter {
                match att.signature.get().map(&classify) {
                    Some(TaggedRef::Quasi(v)) => items.push(Attestation {
                        signer: att.signer,
                        signature: v.clone().into(),
                    }),
                    _ => return Err(AssemblyError::MalformedSignature(att.signer)),
                }
            }
            let cert = quasi.assemble(NonEmpty::try_new(items.into_iter()).unwrap(), strategy)?;
            return Ok(wrap_quasi(cert));
        }
        Some(TaggedRef::Fallback(s)) => {
            let mut items = vec![Attestation::<stateless::Scheme<P, K>> {
                signer: first.signer,
                signature: s.clone().into(),
            }];
            for att in iter {
                match att.signature.get().map(&classify) {
                    Some(TaggedRef::Fallback(s)) => items.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    }),
                    _ => return Err(AssemblyError::MalformedSignature(att.signer)),
                }
            }
            let cert =
                fallback.assemble(NonEmpty::try_new(items.into_iter()).unwrap(), strategy)?;
            return Ok(wrap_fallback(cert));
        }
        None => Err(AssemblyError::MalformedSignature(first.signer)),
    };
    first_kind
}

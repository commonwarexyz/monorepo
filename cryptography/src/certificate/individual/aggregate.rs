//! Ordered signature lists for aggregates over one or more subjects.

use super::Generic;
use crate::{
    Digest, Signer, Verifier as _,
    certificate::{
        Aggregator, AssemblyError, Attestation, Claim, Namespace, Scheme, Signers, Subject, Term,
        distinct_terms, max_listed_size,
    },
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use bytes::BufMut;
use commonware_codec::{
    Buf, CodecFixed, EncodeSize, Error, Read, ReadRangeExt, Write, types::lazy::Lazy,
};
use commonware_parallel::Strategy;
use commonware_utils::{Array, Participant, iter::NonEmpty, ordered::Set};

/// One signature per term in assembly order. The caller supplies the signers and subjects
/// when verifying the aggregate.
///
/// ```text
/// terms       (0, A)  (1, B)  (2, A)
///                |       |       |
/// aggregate    sig0    sig1    sig2
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Aggregate<S: CodecFixed<Cfg = ()> + Eq> {
    signatures: Vec<Lazy<S>>,
}

impl<S: CodecFixed<Cfg = ()> + Eq> Aggregate<S> {
    /// Wraps signatures in term order without verifying them.
    pub const fn new(signatures: Vec<Lazy<S>>) -> Self {
        Self { signatures }
    }

    /// Returns the signatures in term order.
    pub fn signatures(&self) -> &[Lazy<S>] {
        &self.signatures
    }

    /// Returns the encoded size bound for at most `terms` signatures, saturating at `usize::MAX`.
    pub fn max_encode_size(terms: u32) -> usize {
        max_listed_size(terms, S::SIZE)
    }

    /// Preserves input order and rejects the first unknown, repeated or malformed entry.
    pub(crate) fn assemble<'a, P, T, I>(
        participants: &Set<P>,
        attestations: NonEmpty<I>,
    ) -> Result<Self, AssemblyError>
    where
        S: Clone,
        T: Scheme<Signature = S>,
        I: Iterator<Item = &'a Attestation<T>>,
    {
        // A caller's size hint may exceed the entire committee.
        let mut signers = Signers::try_from((participants, core::iter::empty()))?;
        let attestations = attestations.into_iter();
        let mut signatures = Vec::with_capacity(attestations.size_hint().0.min(participants.len()));

        // Keep the decoded signatures so the input buffers can be released.
        for attestation in attestations {
            signers.insert(attestation.signer)?;
            let signature = attestation
                .signature
                .get()
                .ok_or(AssemblyError::MalformedSignature(attestation.signer))?;
            signatures.push(Lazy::from(signature.clone()));
        }
        Ok(Self::new(signatures))
    }

    /// Checks each signature against its term unless the caller already verified that signature.
    pub(crate) fn verify<'a, P, T, D>(
        &self,
        participants: &Set<P>,
        terms: &[Term<'a, T, D>],
        verify: impl Fn(Participant, &T::Subject<'a, D>, &S) -> bool,
    ) -> bool
    where
        T: Scheme<Signature = S>,
        D: Digest,
    {
        // Even known terms must name distinct committee members.
        if terms.len() != self.signatures.len() || !distinct_terms(participants, terms) {
            return false;
        }

        // Decode both signatures before comparing them. Equal deferred bytes can
        // represent the same malformed signature.
        for (term, listed) in terms.iter().zip(&self.signatures) {
            let Some(signature) = listed.get() else {
                return false;
            };
            if let Some(known) = term.known {
                if known.signer != term.signer {
                    return false;
                }
                let Some(known) = known.signature.get() else {
                    return false;
                };
                if known == signature {
                    continue;
                }
            }
            if !verify(term.signer, &term.subject, signature) {
                return false;
            }
        }
        true
    }
}

impl<S: CodecFixed<Cfg = ()> + Eq> Write for Aggregate<S> {
    fn write(&self, writer: &mut impl BufMut) {
        self.signatures.write(writer);
    }
}

impl<S: CodecFixed<Cfg = ()> + Eq> EncodeSize for Aggregate<S> {
    fn encode_size(&self) -> usize {
        self.signatures.encode_size()
    }
}

impl<S: CodecFixed<Cfg = ()> + Eq> Read for Aggregate<S> {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, terms: &usize) -> Result<Self, Error> {
        Vec::read_range(reader, ..=*terms).map(Self::new)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, S: CodecFixed<Cfg = ()> + Eq + arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'a>
    for Aggregate<S>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let signatures = Vec::<S>::arbitrary(u)?;
        Ok(Self::new(signatures.into_iter().map(Lazy::from).collect()))
    }
}

impl<P: Array, K: Signer, N: Namespace> Generic<P, K, N> {
    /// Lists signatures in the order supplied by the caller.
    pub fn aggregate<'a, S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Aggregate<K::Signature>, AssemblyError>
    where
        S: Scheme<Signature = K::Signature>,
        I: Iterator<Item = &'a Attestation<S>>,
    {
        Aggregate::assemble(self.participants.keys(), attestations)
    }

    /// Verifies one signature list in term order.
    pub fn verify_aggregate<'a, S, D>(
        &self,
        terms: &[Term<'a, S, D>],
        aggregate: &Aggregate<K::Signature>,
    ) -> bool
    where
        S: Scheme<Signature = K::Signature>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        D: Digest,
    {
        aggregate.verify(
            self.participants.keys(),
            terms,
            |signer, subject, signature| {
                self.participants.value(signer.into()).is_some_and(|key| {
                    key.verify(
                        subject.namespace(&self.namespace),
                        &subject.message(),
                        signature,
                    )
                })
            },
        )
    }

    /// Verifies independent claims in parallel, preserving their input order.
    pub fn verify_claims<'a, S, D>(
        &self,
        claims: &[Claim<'_, 'a, S, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        S: Aggregator<Signature = K::Signature, Aggregate = Aggregate<K::Signature>>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        D: Digest,
    {
        strategy.map_collect_vec(claims, |claim| match claim {
            Claim::Attestation {
                subject,
                attestation,
            } => self.verify_attestation(subject, attestation),
            Claim::Aggregate { terms, aggregate } => self.verify_aggregate(terms, aggregate),
        })
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::Aggregate;
    use crate::ed25519::Signature;
    use commonware_codec::conformance::CodecConformance;

    commonware_conformance::conformance_tests! {
        CodecConformance<Aggregate<Signature>>,
    }
}

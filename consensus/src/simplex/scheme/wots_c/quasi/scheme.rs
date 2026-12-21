//! Sign with Assigned and retain only the decision shares in compact quorums.

use super::{Certificate, Decision, Proof, SignedDecision, Vote, registration::Registry};
use crate::simplex::{
    scheme::wots_c::{
        Scheme as Wots,
        fallback::{self, Fallback},
    },
    types::Subject,
};
use commonware_codec::types::lazy::Lazy;
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{
        AssemblyError, Attestation, Attester, Membership, Roster, Signers, StatefulSigner,
        UnboundedCodec, Verification, Verifier, individual, verify_then_assemble,
    },
};
use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{
        self, EpochConfig, VoteSignature,
        quasi::{DecisionTree, Share},
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{Faults, N3f1, iter::NonEmpty, ordered::Set};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
    num::NonZeroU32,
    sync::Arc,
};

/// An assigned Simplex signer or verifier for one registered committee.
///
/// Sign only through the Simplex voting rules. Every honest Finalize in a
/// view must refer to its one notarized proposal. See the [module](super).
#[derive(Clone, Debug)]
pub struct Scheme<
    P: PublicKey,
    V: Variant,
    E: EpochConfig,
    Q: EpochConfig,
    K: Signer + Debug = PrivateKey<SlhDsaSha2_128s>,
> {
    pub(super) inner: fallback::Scheme<P, V, E, K>,
    pub(super) registry: Arc<Registry<V, E, Q>>,
    pub(super) local: Option<Arc<DecisionTree<V, Q>>>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug> Roster
    for Scheme<P, V, E, Q, K>
{
    type Name = P;

    fn me(&self) -> Option<Membership> {
        self.inner.me()
    }

    fn participants(&self) -> &Set<P> {
        self.inner.participants()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug> UnboundedCodec
    for Scheme<P, V, E, Q, K>
{
    fn certificate_codec_config_unbounded() -> usize {
        super::FIELD.into()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug> Verifier
    for Scheme<P, V, E, Q, K>
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = Certificate<V, E, Q, K::Signature>;

    fn verify_certificate<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        self.verify_certificates(rng, &[(subject, certificate)], strategy)[0]
    }

    fn verify_certificates<'a, R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        certificates: &[(Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        let ctx = &self.registry.context;
        let mut valid = vec![false; certificates.len()];
        let mut batch = Vec::new();
        let mut indices = Vec::new();

        // The signed subject selects exactly one certificate kind and slot.
        for (i, &(subject, proof)) in certificates.iter().enumerate() {
            match (ctx.route::<E, _>(subject), proof) {
                (Some(Vote::Notarize(slot)), Proof::Wots(c))
                    if ctx.quorum(&c.signers) && c.signatures.iter().all(|s| s.slot == slot) =>
                {
                    indices.push(i);
                    batch.push((subject, c));
                }
                (Some(Vote::Decision(slot, statement)), Proof::Decision(c)) => {
                    valid[i] = ctx.recover(slot, &statement, c).is_some_and(|roots| {
                        c.signers.iter().zip(roots).all(|(signer, root)| {
                            self.registry.decisions.get(signer.into(), slot) == Some(&root)
                        })
                    });
                }
                (Some(Vote::Fallback), Proof::Fallback(c)) if ctx.quorum(c.signers()) => {
                    valid[i] = self
                        .inner
                        .fallback
                        .verify_certificate(rng, subject, c, strategy);
                }
                _ => {}
            }
        }

        // Batch all notarizations while preserving a separate verdict per certificate.
        let results = self.inner.wots.verify_certificates(rng, &batch, strategy);
        for (i, ok) in indices.into_iter().zip(results) {
            valid[i] = ok;
        }
        valid
    }

    fn max_certificate_size(n: u32) -> usize {
        1 + Wots::<P, V, E>::max_certificate_size(n)
            .max(Decision::<V, Q>::max_size(n))
            .max(Fallback::<P, K>::max_certificate_size(n))
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants().len()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug> StatefulSigner
    for Scheme<P, V, E, Q, K>
{
    fn sign_after<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        finalized: u64,
    ) -> Option<Attestation<Self>> {
        // Assigned owns both releases. Only the winner of its one-use guard
        // can derive a decision share, even when clones sign concurrently.
        let att = self.inner.sign_after(subject, finalized)?;
        let signer = att.signer;
        let proof = match att.signature.get()? {
            fallback::Proof::Fallback(f) => Proof::Fallback(f.clone()),
            fallback::Proof::Wots(w) if w.slot % 2 == 0 => Proof::Wots(w.clone()),
            fallback::Proof::Wots(w) => {
                let Vote::Decision(slot, statement) =
                    self.registry.context.route::<E, _>(subject)?
                else {
                    return None;
                };
                let share = self
                    .local
                    .as_ref()?
                    .sign_once(slot, statement.byte(signer))?;
                Proof::Decision(SignedDecision {
                    vote: w.clone(),
                    share,
                })
            }
        };
        Some(Attestation {
            signer,
            signature: proof.into(),
        })
    }

    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64> {
        self.local.as_ref()?;
        let proof = signature
            .get()
            .expect("the journaled signature must decode");
        match proof {
            Proof::Wots(vote) => self.inner.recover_slot(vote.slot),
            Proof::Decision(d) => self.inner.recover_slot(d.vote.slot),
            Proof::Fallback(_) => None,
        }
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug> Attester
    for Scheme<P, V, E, Q, K>
{
    type Signature = Proof<VoteSignature<V, E>, SignedDecision<V, E, Q>, K::Signature>;

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        self.verify_attestations(rng, subject, [attestation.clone()], strategy)
            .invalid
            .is_empty()
    }

    fn verify_attestations<R, D, I>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
    {
        let ctx = &self.registry.context;
        let route = ctx.route::<E, _>(subject);
        let mut invalid = BTreeSet::new();
        let mut wots = Vec::new();
        let mut shares = Vec::new();
        let items: Vec<_> = attestations.into_iter().collect();

        // Resolve the signer before using its index as a field coordinate.
        for att in &items {
            let signer = att.signer;
            if signer.get() >= ctx.participants.get() {
                invalid.insert(signer);
                continue;
            }
            match (&route, att.signature.get()) {
                (Some(Vote::Notarize(slot)), Some(Proof::Wots(w))) if w.slot == *slot => {
                    wots.push(Attestation {
                        signer,
                        signature: w.clone().into(),
                    });
                }
                (Some(Vote::Decision(slot, _)), Some(Proof::Decision(d)))
                    if d.vote.slot == 2 * slot + 1 =>
                {
                    wots.push(Attestation {
                        signer,
                        signature: d.vote.clone().into(),
                    });
                    shares.push((signer, &d.share));
                }
                (Some(Vote::Fallback), Some(Proof::Fallback(f))) => {
                    let att = Attestation {
                        signer,
                        signature: f.clone().into(),
                    };
                    if !self
                        .inner
                        .fallback
                        .verify_attestation(rng, subject, &att, strategy)
                    {
                        invalid.insert(signer);
                    }
                }
                _ => {
                    invalid.insert(signer);
                }
            }
        }

        // A decision counts only when the entire signed subject and the share verify.
        let checked = self
            .inner
            .wots
            .verify_attestations(rng, subject, wots, strategy);
        invalid.extend(checked.invalid);
        if let Some(Vote::Decision(slot, statement)) = route {
            let inputs = shares.iter().map(|&(signer, share)| {
                (
                    super::label(&ctx.profile, signer, 1),
                    statement.byte(signer),
                    share,
                )
            });
            let roots = Share::recover(slot, inputs).expect("assigned decision slot");
            for ((signer, _), root) in shares.into_iter().zip(roots) {
                if self.registry.decisions.get(signer.into(), slot) != Some(&root) {
                    invalid.insert(signer);
                }
            }
        }
        let verified = items
            .into_iter()
            .filter(|att| !invalid.contains(&att.signer))
            .collect();
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        verify_then_assemble(self, rng, subject, pending, verified, strategy)
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        // The first vote selects a candidate format. A disagreement gives no
        // evidence about which signer supplied the wrong kind or slot.
        let n = self.registry.context.participants;
        let (first, rest) = attestations.into_parts();
        match first.signature.get() {
            Some(Proof::Wots(w)) => {
                let slot = w.slot;
                let (signers, signatures) = collect(n, NonEmpty::new(first, rest), |s| match s {
                    Proof::Wots(w) if w.slot == slot => Some(w.clone()),
                    _ => None,
                })?;
                Ok(Proof::Wots(consensus::Certificate {
                    signers,
                    signatures,
                }))
            }
            Some(Proof::Decision(d)) => {
                let slot = d.vote.slot;
                let (signers, shares) = collect(n, NonEmpty::new(first, rest), |s| match s {
                    Proof::Decision(d) if d.vote.slot == slot && slot % 2 == 1 => {
                        Some(d.share.clone())
                    }
                    _ => None,
                })?;
                Ok(Proof::Decision(Decision {
                    slot: slot / 2,
                    signers,
                    shares,
                }))
            }
            Some(Proof::Fallback(_)) => {
                let (signers, signatures) = collect(n, NonEmpty::new(first, rest), |s| match s {
                    Proof::Fallback(f) => Some(f.clone().into()),
                    _ => None,
                })?;
                Ok(Proof::Fallback(individual::Certificate::new(
                    signers, signatures,
                )))
            }
            None => Err(AssemblyError::MalformedSignature(first.signer)),
        }
    }

    fn is_attributable() -> bool {
        true
    }

    fn is_batchable() -> bool {
        true
    }
}

fn collect<S: Attester, T>(
    n: NonZeroU32,
    attestations: NonEmpty<impl Iterator<Item = Attestation<S>>>,
    project: impl Fn(&S::Signature) -> Option<T>,
) -> Result<(Signers, Vec<T>), AssemblyError> {
    // Reject malformed, duplicate or unknown entries even in a surplus batch.
    let mut entries = BTreeMap::new();
    for Attestation { signer, signature } in attestations {
        if signer.get() >= n.get() {
            return Err(AssemblyError::UnknownSigner(signer));
        }
        let signature = signature
            .get()
            .ok_or(AssemblyError::MalformedSignature(signer))?;
        let value = project(signature).ok_or(AssemblyError::RecoveryFailed)?;
        if entries.insert(signer, value).is_some() {
            return Err(AssemblyError::DuplicateSigner(signer));
        }
    }

    // A surplus of valid votes still assembles. Keep exactly a quorum in bitmap order.
    let quorum = N3f1::quorum(n);
    if entries.len() < quorum as usize {
        return Err(AssemblyError::InsufficientAttestations(
            quorum,
            entries.len() as u32,
        ));
    }
    let signers = Signers::new(n.get(), entries.keys().copied().take(quorum as usize))?;
    Ok((
        signers,
        entries.into_values().take(quorum as usize).collect(),
    ))
}

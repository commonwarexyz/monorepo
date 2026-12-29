//! Sign and verify Simplex votes with slot-major WOTS+C notarizations, Deterministic QUASI
//! finalizations/nullifications, and stateless fallback beyond the view horizon.

use super::{
    Certificate, Fallback, Proof, QuasiScheme, Route, layouts_compatible, namespaces,
    roster_commitment,
};
use crate::{
    simplex::{
        scheme::{Namespace, wots_c::Scheme as Wots},
        types::Subject,
    },
    types::Epoch,
};
use commonware_codec::types::lazy::Lazy;
use commonware_cryptography::{
    Digest, PublicKey, Signer, Verifier as SignatureVerifier,
    certificate::{
        AssemblyError, Attestation, Attester, Membership, Roster, Signer as _, StatefulSigner,
        Subject as _, UnboundedCodec, Verification, Verifier, individual, verify_then_assemble,
    },
};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{
        self as quasi_consensus, EpochConfig as QuasiEpochConfig, EpochRoots as QuasiEpochRoots,
        EpochTree as QuasiEpochTree, SlotSigner as QuasiSlotSigner,
        VoteSignature as QuasiVoteSignature,
    },
};
use commonware_cryptography_wots_c::{
    Variant as WotsVariant,
    consensus::{
        self as wots_consensus, EpochConfig as WotsEpochConfig, EpochRoots as WotsEpochRoots,
        EpochTree as WotsEpochTree, SlotSigner as WotsSlotSigner,
        VoteSignature as WotsVoteSignature,
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1,
    iter::NonEmpty,
    max,
    ordered::{BiMap, Set},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{collections::BTreeSet, fmt, num::NonZeroU32, sync::Arc};

type SharedWotsSigner<P, V, EW> = Arc<Mutex<WotsSlotSigner<P, V, EW, Namespace>>>;
type SharedQuasiSigner<P, Q, EQ> = Arc<Mutex<QuasiSlotSigner<P, Q, EQ, Namespace>>>;
type LocalKeys<V, EW, Q, EQ, K> = (WotsEpochTree<V, EW>, QuasiEpochTree<Q, EQ>, K);

/// Simplex voting scheme using WOTS+C for in-horizon `Notarize`, Deterministic QUASI for
/// in-horizon `Finalize` and `Nullify` (on disjoint even/odd slots), and stateless fallback `K`
/// beyond `EW::SLOTS` views.
#[derive(Clone)]
pub struct Scheme<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> {
    epoch: Epoch,
    committee_size: NonZeroU32,
    pub(super) wots: Wots<P, V, EW>,
    pub(super) quasi: QuasiScheme<P, Q, EQ>,
    pub(super) fallback: Arc<Fallback<P, K>>,
    pub(super) wots_signer: Option<SharedWotsSigner<P, V, EW>>,
    pub(super) quasi_signer: Option<SharedQuasiSigner<P, Q, EQ>>,
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> fmt::Debug for Scheme<P, V, EW, Q, EQ, K>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scheme")
            .field("epoch", &self.epoch)
            .field("committee_size", &self.committee_size)
            .field("me", &self.me())
            .finish_non_exhaustive()
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> Scheme<P, V, EW, Q, EQ, K>
{
    /// Builds a signing scheme if all three rosters match in identity order, the committee
    /// satisfies `Q::supports_committee_for_slots`, `EQ::SLOTS >= 2 * EW::SLOTS`, and all three
    /// local keys belong to the same participant.
    #[allow(clippy::too_many_arguments)]
    pub fn signer(
        base: &[u8],
        epoch: Epoch,
        wots_roots: BiMap<P, WotsEpochRoots<V, EW>>,
        quasi_roots: BiMap<P, QuasiEpochRoots<Q, EQ>>,
        roster: BiMap<P, K::PublicKey>,
        wots_tree: WotsEpochTree<V, EW>,
        quasi_tree: QuasiEpochTree<Q, EQ>,
        fallback_key: K,
    ) -> Option<Self> {
        Self::new(
            base,
            epoch,
            wots_roots,
            quasi_roots,
            roster,
            Some((wots_tree, quasi_tree, fallback_key)),
        )
    }

    /// Builds a read-only verifier if all three rosters match in identity order, the committee
    /// satisfies `Q::supports_committee_for_slots`, and `EQ::SLOTS >= 2 * EW::SLOTS`.
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        wots_roots: BiMap<P, WotsEpochRoots<V, EW>>,
        quasi_roots: BiMap<P, QuasiEpochRoots<Q, EQ>>,
        roster: BiMap<P, K::PublicKey>,
    ) -> Option<Self> {
        Self::new(base, epoch, wots_roots, quasi_roots, roster, None)
    }

    /// Number of views covered by one-time keys before transitioning to stateless fallback.
    pub const fn view_horizon() -> u64 {
        EW::SLOTS as u64
    }

    fn new(
        base: &[u8],
        epoch: Epoch,
        wots_roots: BiMap<P, WotsEpochRoots<V, EW>>,
        quasi_roots: BiMap<P, QuasiEpochRoots<Q, EQ>>,
        roster: BiMap<P, K::PublicKey>,
        local: Option<LocalKeys<V, EW, Q, EQ, K>>,
    ) -> Option<Self> {
        let committee_size = NonZeroU32::new(wots_roots.len().try_into().ok()?)?;
        if !layouts_compatible::<EW, EQ>()
            || !Q::supports_committee_for_slots(committee_size.get(), EQ::SLOTS)
            || wots_roots.keys() != quasi_roots.keys()
            || wots_roots.keys() != roster.keys()
        {
            return None;
        }

        let digest = roster_commitment::<V::Hasher>(&roster);
        let (wots_ns, quasi_ns, fallback_ns) = namespaces::<V, EW, Q, EQ>(base, epoch, &digest);

        let (wots_signer, quasi_signer, fallback) =
            if let Some((wots_tree, quasi_tree, key)) = local {
                if wots_tree.max_slots() != EW::SLOTS || quasi_tree.max_slots() != EQ::SLOTS {
                    return None;
                }
                let fallback = Fallback::signer(&fallback_ns, roster, key)?;
                let index = fallback.me()?.signer()?;
                let w_signer = WotsSlotSigner::new(&wots_ns, &wots_roots, wots_tree)?;
                let q_signer = QuasiSlotSigner::new(&quasi_ns, &quasi_roots, quasi_tree)?;
                if w_signer.index() != index || q_signer.index() != index {
                    return None;
                }
                (
                    Some(Arc::new(Mutex::new(w_signer))),
                    Some(Arc::new(Mutex::new(q_signer))),
                    fallback,
                )
            } else {
                (None, None, Fallback::verifier(&fallback_ns, roster))
            };

        let wots = Wots::verifier(&wots_ns, wots_roots);
        let quasi = QuasiScheme::verifier(&quasi_ns, quasi_roots)?;
        Some(Self {
            epoch,
            committee_size,
            wots,
            quasi,
            fallback: Arc::new(fallback),
            wots_signer,
            quasi_signer,
        })
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> Roster for Scheme<P, V, EW, Q, EQ, K>
{
    type Name = P;

    fn me(&self) -> Option<Membership> {
        self.fallback.me()
    }

    fn participants(&self) -> &Set<P> {
        self.wots.participants()
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> UnboundedCodec for Scheme<P, V, EW, Q, EQ, K>
{
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> Verifier for Scheme<P, V, EW, Q, EQ, K>
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = Certificate<
        wots_consensus::Certificate<V, EW>,
        quasi_consensus::Certificate<Q, EQ>,
        individual::Certificate<K::Signature>,
    >;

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
        let mut valid = vec![false; certificates.len()];
        let mut wots_indices = Vec::new();
        let mut wots_batch = Vec::new();
        let mut quasi_indices = Vec::new();
        let mut quasi_batch = Vec::new();
        let mut fallback_indices = Vec::new();
        let mut fallback_batch = Vec::new();

        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<EW, EQ, _>(self.epoch, *subject) else {
                continue;
            };
            match certificate {
                Certificate::Wots(cert)
                    if route.accepts_wots_certificate(self.committee_size, cert) =>
                {
                    wots_indices.push(i);
                    wots_batch.push((*subject, cert));
                }
                Certificate::Quasi(cert)
                    if route.accepts_quasi_certificate(self.committee_size, cert) =>
                {
                    quasi_indices.push(i);
                    quasi_batch.push((*subject, cert));
                }
                Certificate::Fallback(cert)
                    if route.accepts_fallback_certificate(
                        self.committee_size,
                        cert.signers().len(),
                    ) =>
                {
                    fallback_indices.push(i);
                    fallback_batch.push((*subject, cert));
                }
                _ => {}
            }
        }

        if !wots_batch.is_empty() {
            let results = self.wots.verify_certificates(rng, &wots_batch, strategy);
            for (index, ok) in wots_indices.into_iter().zip(results) {
                valid[index] = ok;
            }
        }
        if !quasi_batch.is_empty() {
            let results = self.quasi.verify_certificates(rng, &quasi_batch, strategy);
            for (index, ok) in quasi_indices.into_iter().zip(results) {
                valid[index] = ok;
            }
        }
        if !fallback_batch.is_empty() {
            let roster = self.fallback.roster();
            let ns = self.fallback.namespace();
            let results = strategy.map_collect_vec(&fallback_batch, |(subject, cert)| {
                cert.verify::<N3f1, _>(roster, ns, *subject)
            });
            for (index, ok) in fallback_indices.into_iter().zip(results) {
                valid[index] = ok;
            }
        }
        valid
    }

    fn max_certificate_size(participants: u32) -> usize {
        1usize.saturating_add(max(
            Wots::<P, V, EW>::max_certificate_size(participants),
            max(
                QuasiScheme::<P, Q, EQ>::max_certificate_size(participants),
                Fallback::<P, K>::max_certificate_size(participants),
            ),
        ))
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants().len()
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> StatefulSigner for Scheme<P, V, EW, Q, EQ, K>
{
    fn sign_after<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        _finalized: u64,
    ) -> Option<Attestation<Self>> {
        match Route::new::<EW, EQ, _>(self.epoch, subject)? {
            Route::Wots(slot) => {
                let mut signer = self.wots_signer.as_ref()?.lock();
                Some(Attestation {
                    signer: signer.index(),
                    signature: Proof::Wots(signer.sign(slot, subject)?).into(),
                })
            }
            Route::Quasi(slot) => {
                // Signing Finalize (even) or Nullify (odd) atomically spends both paired slots.
                let mut signer = self.quasi_signer.as_ref()?.lock();
                Some(Attestation {
                    signer: signer.index(),
                    signature: Proof::Quasi(signer.sign_exclusive(slot, slot ^ 1, subject)?).into(),
                })
            }
            Route::Fallback => {
                let att = self.fallback.sign(subject)?;
                Some(Attestation {
                    signer: att.signer,
                    signature: Proof::Fallback(att.signature.get()?.clone()).into(),
                })
            }
        }
    }

    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64> {
        self.me()?.signer()?;
        let proof = signature
            .get()
            .expect("the journaled signature must decode");
        match proof {
            Proof::Wots(vote) => {
                if let Some(signer) = &self.wots_signer {
                    signer.lock().mark_spent(vote.slot);
                }
            }
            Proof::Quasi(vote) => {
                // Restore mutual exclusion between Finalize (even) and Nullify (odd) on replay.
                if let Some(signer) = &self.quasi_signer {
                    let mut guard = signer.lock();
                    guard.mark_spent(vote.slot);
                    guard.mark_spent(vote.slot ^ 1);
                }
            }
            Proof::Fallback(_) => {}
        }
        None
    }
}

impl<
    P: PublicKey,
    V: WotsVariant,
    EW: WotsEpochConfig,
    Q: QuasiVariant,
    EQ: QuasiEpochConfig,
    K: Signer,
> Attester for Scheme<P, V, EW, Q, EQ, K>
{
    type Signature = Proof<WotsVoteSignature<V, EW>, QuasiVoteSignature<Q, EQ>, K::Signature>;

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        let signer = attestation.signer;
        match (
            Route::new::<EW, EQ, _>(self.epoch, subject),
            attestation.signature.get(),
        ) {
            (Some(Route::Wots(slot)), Some(Proof::Wots(s))) if s.slot == slot => {
                self.wots.verify_attestation(
                    rng,
                    subject,
                    &Attestation {
                        signer,
                        signature: s.clone().into(),
                    },
                    strategy,
                )
            }
            (Some(Route::Quasi(slot)), Some(Proof::Quasi(s))) if s.slot == slot => {
                self.quasi.verify_attestation(
                    rng,
                    subject,
                    &Attestation {
                        signer,
                        signature: s.clone().into(),
                    },
                    strategy,
                )
            }
            (Some(Route::Fallback), Some(Proof::Fallback(s))) => self.fallback.verify_attestation(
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
        let mut invalid = BTreeSet::new();
        let mut wots_batch = Vec::new();
        let mut quasi_batch = Vec::new();
        let mut fallback_batch = Vec::new();
        let mut verified = Vec::new();
        let route = Route::new::<EW, EQ, _>(self.epoch, subject);

        for att in attestations {
            match (route, att.signature.get()) {
                (Some(Route::Wots(slot)), Some(Proof::Wots(s))) if s.slot == slot => {
                    wots_batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (Some(Route::Quasi(slot)), Some(Proof::Quasi(s))) if s.slot == slot => {
                    quasi_batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (Some(Route::Fallback), Some(Proof::Fallback(_))) => {
                    fallback_batch.push(att);
                }
                _ => {
                    invalid.insert(att.signer);
                }
            }
        }

        if !fallback_batch.is_empty() {
            let ns = subject.namespace(self.fallback.namespace());
            let msg = subject.message();
            let roster = self.fallback.roster();
            let results = strategy.map_collect_vec(&fallback_batch, |att| {
                let Some(key) = roster.value(att.signer.into()) else {
                    return false;
                };
                let Some(Proof::Fallback(sig)) = att.signature.get() else {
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

        if !wots_batch.is_empty() {
            let result = self
                .wots
                .verify_attestations(rng, subject, wots_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("a verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Wots(vote.clone()).into(),
                }
            }));
        }
        if !quasi_batch.is_empty() {
            let result = self
                .quasi
                .verify_attestations(rng, subject, quasi_batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| {
                let vote = att.signature.get().expect("a verified vote must decode");
                Attestation {
                    signer: att.signer,
                    signature: Proof::Quasi(vote.clone()).into(),
                }
            }));
        }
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
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        let mut iter = attestations.into_iter();
        let first = iter.next().expect("NonEmpty contains at least one item");
        match first.signature.get().cloned() {
            Some(Proof::Wots(vote)) => {
                let mut items = vec![Attestation::<Wots<P, V, EW>> {
                    signer: first.signer,
                    signature: vote.into(),
                }];
                for att in iter {
                    match att.signature.get() {
                        Some(Proof::Wots(v)) => items.push(Attestation {
                            signer: att.signer,
                            signature: v.clone().into(),
                        }),
                        _ => return Err(AssemblyError::MalformedSignature(att.signer)),
                    }
                }
                let cert = self
                    .wots
                    .assemble(NonEmpty::try_new(items.into_iter()).unwrap(), strategy)?;
                Ok(Certificate::Wots(cert))
            }
            Some(Proof::Quasi(vote)) => {
                let mut items = vec![Attestation::<QuasiScheme<P, Q, EQ>> {
                    signer: first.signer,
                    signature: vote.into(),
                }];
                for att in iter {
                    match att.signature.get() {
                        Some(Proof::Quasi(v)) => items.push(Attestation {
                            signer: att.signer,
                            signature: v.clone().into(),
                        }),
                        _ => return Err(AssemblyError::MalformedSignature(att.signer)),
                    }
                }
                let cert = self
                    .quasi
                    .assemble(NonEmpty::try_new(items.into_iter()).unwrap(), strategy)?;
                Ok(Certificate::Quasi(cert))
            }
            Some(Proof::Fallback(sig)) => {
                let mut items = vec![Attestation::<Fallback<P, K>> {
                    signer: first.signer,
                    signature: sig.into(),
                }];
                for att in iter {
                    match att.signature.get() {
                        Some(Proof::Fallback(s)) => items.push(Attestation {
                            signer: att.signer,
                            signature: s.clone().into(),
                        }),
                        _ => return Err(AssemblyError::MalformedSignature(att.signer)),
                    }
                }
                let cert = self
                    .fallback
                    .assemble(NonEmpty::try_new(items.into_iter()).unwrap(), strategy)?;
                Ok(Certificate::Fallback(cert))
            }
            None => Err(AssemblyError::MalformedSignature(first.signer)),
        }
    }

    /// Individual QUASI `Finalize` and `Nullify` shares are quorum-only and non-attributable on
    /// their own, so `AttributableReporter` filters individual votes and forwards certificates.
    fn is_attributable() -> bool {
        false
    }

    fn is_batchable() -> bool {
        true
    }
}

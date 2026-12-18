//! Sign and verify Simplex votes under the schedule for one epoch.

use super::{
    Certificate, Fallback, Part, Policy, Proof, Route, key_commitment, namespace, proof::quorum,
};
use crate::{
    simplex::{
        scheme::{Namespace, wots_c::Scheme as Wots},
        types::Subject,
    },
    types::Epoch,
};
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{
        AssemblyError, Attestation, Membership, Prepared, Reservation, Roster,
        Scheme as CertificateScheme, UnboundedCodec, Verification, Verifier, individual,
        verify_then_assemble,
    },
};
use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig, EpochRoots, EpochTree, SlotSigner, VoteSignature},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N3f1,
    iter::NonEmpty,
    ordered::{BiMap, Set},
    sync::Mutex,
    union_unique,
};
use rand_core::CryptoRng;
use std::{collections::BTreeSet, fmt::Debug, sync::Arc};

type SharedSigner<P, V, E> = Arc<Mutex<SlotSigner<P, V, E, Namespace>>>;

/// A Simplex committee with a view-gated fallback key per member.
/// The default fallback is SLH-DSA-SHA2-128s.
#[derive(Clone, Debug)]
pub struct Scheme<
    P: PublicKey,
    V: Variant,
    E: EpochConfig,
    K: Signer + Debug = PrivateKey<SlhDsaSha2_128s>,
> {
    epoch: Epoch,
    policy: Policy,
    pub(super) wots: Wots<P, V, E>,
    pub(super) fallback: Arc<Fallback<P, K>>,
    pub(super) signer: Option<SharedSigner<P, V, E>>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer + Debug> Scheme<P, V, E, K> {
    /// Builds a signer only if both keys belong to the same registered participant.
    pub fn signer(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        roots: BiMap<P, EpochRoots<V, E>>,
        keys: BiMap<P, K::PublicKey>,
        tree: EpochTree<V, E>,
        key: K,
    ) -> Option<Self> {
        Self::new(base, epoch, policy, roots, keys, Some((tree, key)))
    }

    /// Builds a verifier from two authenticated registrations for the same committee.
    pub fn verifier(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        roots: BiMap<P, EpochRoots<V, E>>,
        keys: BiMap<P, K::PublicKey>,
    ) -> Option<Self> {
        Self::new(base, epoch, policy, roots, keys, None)
    }

    /// The next counter slot, including after exhaustion. Fixed schedules and
    /// verification-only instances have no signing counter.
    pub fn next_slot(&self) -> Option<u64> {
        let signer = self.signer.as_ref()?;
        (self.policy == Policy::Counter).then(|| u64::from(signer.lock().next_slot()))
    }

    fn new(
        base: &[u8],
        epoch: Epoch,
        policy: Policy,
        roots: BiMap<P, EpochRoots<V, E>>,
        keys: BiMap<P, K::PublicKey>,
        local: Option<(EpochTree<V, E>, K)>,
    ) -> Option<Self> {
        // Both schemes must give every signer index the same meaning.
        if E::SLOTS < 2 || roots.is_empty() || roots.keys() != keys.keys() {
            return None;
        }
        let ns = namespace::<V, E>(base, epoch, policy, &key_commitment(&keys));
        let fallback_ns = union_unique(&ns, b"fallback");

        // Only the slot signer owns the tree. The counter scheme is verification-only.
        let (signer, fallback) = if let Some((tree, key)) = local {
            let signer = SlotSigner::new(&ns, &roots, tree)?;
            let fallback = Fallback::signer(&fallback_ns, keys, key)?;
            if fallback.me()?.signer()? != signer.index() {
                return None;
            }
            (Some(Arc::new(Mutex::new(signer))), fallback)
        } else {
            (None, Fallback::verifier(&fallback_ns, keys))
        };
        Some(Self {
            epoch,
            policy,
            wots: Wots::verifier(&ns, roots),
            fallback: Arc::new(fallback),
            signer,
        })
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer + Debug> Roster for Scheme<P, V, E, K> {
    type Name = P;

    fn me(&self) -> Option<Membership> {
        self.fallback.me()
    }

    fn participants(&self) -> &Set<P> {
        self.wots.participants()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer + Debug> UnboundedCodec
    for Scheme<P, V, E, K>
{
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer + Debug> Verifier for Scheme<P, V, E, K> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate =
        Certificate<consensus::Certificate<V, E>, individual::Certificate<K::Signature>>;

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
        // Authenticate one quorum across the two sets before checking either part.
        let mut valid = vec![false; certificates.len()];
        let mut indices = Vec::new();
        let mut batch = Vec::new();
        for (i, (subject, certificate)) in certificates.iter().enumerate() {
            let Some(route) = Route::new::<E, _>(self.policy, self.epoch, *subject) else {
                continue;
            };
            let fallback = certificate.fallback.as_ref();
            if !route.accepts_certificate(
                self.participants().len(),
                certificate.wots.as_ref(),
                fallback.map(individual::Certificate::signers),
            ) {
                continue;
            }
            if let Some(c) = fallback
                && !self.fallback.verify_certificate(rng, *subject, c, strategy)
            {
                continue;
            }
            if let Some(c) = &certificate.wots {
                indices.push(i);
                batch.push((*subject, c));
            } else {
                valid[i] = true;
            }
        }

        // Pool all remaining WOTS+C chains and restore the original input order.
        let results = self
            .wots
            .generic
            .verify_certificates::<Part, _, _>(batch, strategy);
        for (index, ok) in indices.into_iter().zip(results) {
            valid[index] = ok;
        }
        valid
    }

    fn max_certificate_size(participants: u32) -> usize {
        2 + Wots::<P, V, E>::max_certificate_size(participants)
            + Fallback::<P, K>::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants().len()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, K: Signer + Debug> CertificateScheme
    for Scheme<P, V, E, K>
{
    type Signature = Proof<VoteSignature<V, E>, K::Signature>;

    const RESERVES_SLOTS: bool = true;

    fn is_stateful(&self) -> bool {
        self.signer.is_some()
    }

    fn prepare_signing<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        position: u64,
    ) -> Option<Prepared<Self>> {
        let route = Route::new::<E, _>(self.policy, self.epoch, subject)?;
        let mut signer = self.signer.as_ref()?.lock();
        let counter = match self.policy {
            Policy::ByView => None,
            Policy::Counter => Some(signer.next_slot()),
        };

        // Never let an optimistic subject spend a key still needed for an
        // earlier timeout. Only a signed view beyond the window admits fallback.
        //
        //   current   subject   slots left   key
        //      8          9         1        fallback
        //      8          8         1        last WOTS+C key
        //      9          9         1        last WOTS+C key
        if route.accepts_fallback()
            && (self.policy == Policy::ByView
                || position <= (E::SLOTS / 2) as u64
                || counter.is_some_and(|slot| slot as usize >= E::SLOTS))
        {
            drop(signer);
            let att = self.fallback.sign(subject)?;
            return Some(Prepared::Signed(Attestation {
                signer: att.signer,
                signature: Proof::Fallback(att.signature.get()?.clone()).into(),
            }));
        }

        // Reserve exactly this choice. A failed reservation never selects another key.
        let slot = route.reserved_slot(counter)?;
        let commitment = signer.reserve(slot, subject, None)?;
        Some(Prepared::Reserved(Reservation {
            counter,
            commitment,
        }))
    }

    fn restore_reservation<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        reservation: Reservation,
    ) -> bool {
        let Some(slot) = Route::new::<E, _>(self.policy, self.epoch, subject)
            .and_then(|r| r.reserved_slot(reservation.counter))
        else {
            return false;
        };
        self.signer.as_ref().is_some_and(|s| {
            s.lock()
                .reserve(slot, subject, Some(reservation.commitment))
                .is_some()
        })
    }

    fn sign_reserved<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        reservation: Reservation,
    ) -> Option<Attestation<Self>> {
        let slot = Route::new::<E, _>(self.policy, self.epoch, subject)?
            .reserved_slot(reservation.counter)?;
        let signer = self.signer.as_ref()?.lock();
        Some(Attestation {
            signer: signer.index(),
            signature: Proof::Wots(signer.sign(slot, subject, reservation.commitment)?).into(),
        })
    }

    fn sign<D: Digest>(&self, subject: Subject<'_, D>) -> Option<Attestation<Self>> {
        // A direct call has no outstanding earlier view to protect.
        match self.prepare_signing(subject, u64::MAX)? {
            Prepared::Signed(att) => Some(att),
            Prepared::Reserved(reservation) => self.sign_reserved(subject, reservation),
        }
    }

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        let signer = attestation.signer;
        match (
            Route::new::<E, _>(self.policy, self.epoch, subject),
            attestation.signature.get(),
        ) {
            (Some(route), Some(Proof::Wots(s))) if route.accepts_wots(s.slot) => {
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
            (Some(route), Some(Proof::Fallback(s))) if route.accepts_fallback() => {
                self.fallback.verify_attestation(
                    rng,
                    subject,
                    &Attestation {
                        signer,
                        signature: s.clone().into(),
                    },
                    strategy,
                )
            }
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
        let mut batch = Vec::new();
        let mut verified = Vec::new();
        let route = Route::new::<E, _>(self.policy, self.epoch, subject);
        for att in attestations {
            match (route, att.signature.get()) {
                (Some(route), Some(Proof::Wots(s))) if route.accepts_wots(s.slot) => {
                    batch.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                (Some(route), Some(Proof::Fallback(_)))
                    if route.accepts_fallback()
                        && self.verify_attestation(rng, subject, &att, strategy) =>
                {
                    verified.push(att);
                }
                _ => {
                    invalid.insert(att.signer);
                }
            }
        }

        // Only WOTS+C votes allowed by the schedule can contribute to the batch.
        if !batch.is_empty() {
            let result = self.wots.verify_attestations(rng, subject, batch, strategy);
            invalid.extend(result.invalid);
            verified.extend(result.verified.into_iter().map(|att| Attestation {
                signer: att.signer,
                signature: Proof::Wots(att.signature.get().expect("verified vote").clone()).into(),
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
        // Only the fixed schedule requires a homogeneous quorum at one slot.
        let mut wots = Vec::new();
        let mut fallback = Vec::new();
        let mut slot = None;
        for att in attestations {
            match att.signature.get() {
                Some(Proof::Wots(s))
                    if self.policy == Policy::Counter
                        || (fallback.is_empty() && *slot.get_or_insert(s.slot) == s.slot) =>
                {
                    wots.push(Attestation::<Wots<P, V, E>> {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                Some(Proof::Fallback(s)) if self.policy == Policy::Counter || wots.is_empty() => {
                    fallback.push(Attestation {
                        signer: att.signer,
                        signature: s.clone().into(),
                    });
                }
                _ => return Err(AssemblyError::MalformedSignature(att.signer)),
            }
        }

        // The parts sort their own signatures and reject unknown or repeated indices.
        let wots = NonEmpty::try_new(wots.into_iter())
            .map(|items| self.wots.generic.assemble::<_, Part, _>(items))
            .transpose()?;
        let fallback = NonEmpty::try_new(fallback.into_iter())
            .map(|items| self.fallback.assemble(items, strategy))
            .transpose()?;
        quorum(
            self.participants().len(),
            wots.as_ref().map(|c| &c.signers),
            fallback.as_ref().map(individual::Certificate::signers),
        )?;
        Ok(Certificate { wots, fallback })
    }

    fn is_attributable() -> bool {
        true
    }

    fn is_batchable() -> bool {
        true
    }
}

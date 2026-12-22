//! Shared certificate adapter for refreshable WOTS+C consensus schemes.
//!
//! Consensus engines define their own [`Role`] types carrying their protocol
//! domain, namespaces, typed subjects and quorum rules. All roles of a
//! validator share one [`Session`] and therefore allocate one-time keys from a
//! single monotonic forest sequence.
//!
//! Verifier clones hold only the authenticated [`Catalog`] and never possess
//! signing authority. Synchronous verification methods require every referenced
//! manifest to be installed in the catalog beforehand (see [`super::Gate`] and
//! [`super::Mailbox::resolve`]).

use super::{
    Catalog, Certificate, Error, Protocol, Roots, Session, Signature,
    signing::{Issuer, Key},
};
use crate::types::Epoch;
use commonware_codec::{FixedSize, Read};
use commonware_cryptography::{
    Digest, PublicKey,
    certificate::{
        self, AssemblyError, Attestation, Attester, Bundler, Claim, Membership, Namespace, Roster,
        Signer, Signers, Subject, Term, UnboundedCodec, Verification, Verifier,
    },
};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{EpochConfig, VoteSignature, refresh},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults, Participant, Widen,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{fmt, sync::Arc};

/// Protocol-specific signing and verification role backed by a shared WOTS+C authority.
///
/// Each consensus engine implements this trait once per distinct certificate
/// role (for example, Simplex votes or Multimmit ordinary, availability and
/// timeout roles).
pub trait Role: Clone + fmt::Debug + Send + Sync + 'static {
    /// Engine domain bound into the [`Catalog`] commitment.
    const PROTOCOL: Protocol;

    /// Namespace derived from the catalog's root namespace for this role.
    type Namespace: Namespace;

    /// Domain-separated subject signed and verified under this role.
    type Subject<'a, D: Digest>: Subject<Namespace = Self::Namespace>;

    /// Fault model defining the quorum threshold for assembled certificates.
    type Faults: Faults;

    /// Returns the epoch required by `subject`.
    ///
    /// Signing and verification reject subjects whose epoch differs from the
    /// catalog's epoch.
    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch;

    /// Returns whether a direct signing request may spend from the control reserve.
    ///
    /// Control traffic (such as consensus votes and nullifications) defaults to
    /// `true` so view progress continues while the next forest is prepared.
    /// High-volume data roles override this to `false`.
    fn control<D: Digest>(_subject: &Self::Subject<'_, D>) -> bool {
        true
    }
}

/// Pre-allocated one-time keys shared across role handles for one durable signing job.
///
/// Dropping a reservation before all keys are consumed burns the remaining
/// slots permanently.
pub(crate) struct Reservation<E: EpochConfig, V: Variant> {
    issuer: Arc<Issuer<E, V>>,
    keys: Mutex<Vec<Key<E, V>>>,
}

impl<E: EpochConfig, V: Variant> Reservation<E, V> {
    fn new(issuer: Arc<Issuer<E, V>>, mut keys: Vec<Key<E, V>>) -> Arc<Self> {
        // Reverse so `pop` hands out keys in their original allocation order.
        keys.reverse();
        Arc::new(Self {
            issuer,
            keys: Mutex::new(keys),
        })
    }

    fn take(&self) -> Option<Key<E, V>> {
        self.keys.lock().pop()
    }
}

/// A reserved job shares only its allocated keys across roles and clones.
/// Exhaustion never falls back to the issuer's live cursor.
#[derive(Clone)]
enum Signing<E: EpochConfig, V: Variant> {
    Verifier,
    Direct(Arc<Issuer<E, V>>),
    Reserved(Arc<Reservation<E, V>>),
}

impl<E: EpochConfig, V: Variant> Signing<E, V> {
    fn issuer(&self) -> Option<&Issuer<E, V>> {
        match self {
            Self::Verifier => None,
            Self::Direct(issuer) => Some(issuer),
            Self::Reserved(batch) => Some(&batch.issuer),
        }
    }
}

/// Refreshable WOTS+C certificate scheme for protocol role `R`.
///
/// Construct a public verifier with [`Scheme::verifier`], or bind a validator's
/// [`Session`] through the engine's constructor (such as Simplex's
/// `refresh::Scheme::signer` or Multimmit's `wots_c::Scheme::signer`).
///
/// All clones of a signing handle share the same underlying key allocator.
/// Verifier clones only read from the shared [`Catalog`].
#[derive(Clone)]
pub struct Scheme<P: PublicKey, E: EpochConfig, R: Role, V: Variant = super::DefaultVariant> {
    catalog: Arc<Catalog<P, E, V>>,
    namespace: R::Namespace,
    signing: Signing<E, V>,
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> fmt::Debug for Scheme<P, E, R, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wots")
            .field("context", &self.catalog.context)
            .field("me", &self.me())
            .finish()
    }
}

struct VerifyItem<'a, E: EpochConfig, V: Variant> {
    roots: Arc<Roots<E, V>>,
    digest: V::Digest,
    vote: &'a VoteSignature<V, E>,
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Scheme<P, E, R, V> {
    /// Constructs a read-only verifier over an authenticated [`Catalog`].
    ///
    /// Returns [`Error::Config`] if `catalog` was built for a different
    /// [`Protocol`] than `R::PROTOCOL`.
    pub fn verifier(catalog: Arc<Catalog<P, E, V>>) -> Result<Self, Error> {
        if catalog.protocol != R::PROTOCOL {
            return Err(Error::Config);
        }
        Ok(Self {
            namespace: R::Namespace::derive(&catalog.namespace),
            catalog,
            signing: Signing::Verifier,
        })
    }

    /// Constructs a signing handle bound to `session`.
    pub(crate) fn with_session(session: &Session<P, E, V>) -> Result<Self, Error> {
        let mut role = Self::verifier(Arc::clone(&session.catalog))?;
        role.signing = Signing::Direct(Arc::clone(&session.issuer));
        Ok(role)
    }

    /// Reserves `count` one-time signing keys for a single multi-signature job.
    ///
    /// Waits for lease extension, background page reconstruction or forest
    /// rollover as needed. The reservation may span multiple forests.
    pub(crate) async fn reserve(
        &self,
        count: usize,
        control: bool,
    ) -> Result<Arc<Reservation<E, V>>, Error> {
        let Signing::Direct(issuer) = &self.signing else {
            return Err(Error::Config);
        };
        let keys = issuer.reserve(count, control).await?;
        Ok(Reservation::new(Arc::clone(issuer), keys))
    }

    /// Makes subsequent [`Signer::sign`] calls consume keys exclusively from
    /// `reservation`.
    pub(crate) fn with_reservation(mut self, reservation: Arc<Reservation<E, V>>) -> Self {
        self.signing = Signing::Reserved(reservation);
        self
    }

    /// Waits until the signer can attempt another signature.
    ///
    /// Resolves to `false` once the signing service has closed or the job's
    /// reservation is spent. A verifier is always ready.
    ///
    /// This check reserves no key. A caller that needs the next key must
    /// serialize access through [`Signer::sign`]. Dropping the wait is safe.
    pub fn signing_ready(&self) -> impl Future<Output = bool> + Send + use<P, E, R, V> {
        let signing = self.signing.clone();
        async move {
            match signing {
                Signing::Verifier => true,
                Signing::Direct(issuer) => issuer.ready().await,
                Signing::Reserved(batch) => !batch.keys.lock().is_empty(),
            }
        }
    }

    /// Returns the authenticated public [`Catalog`] shared with the refresh actor.
    pub const fn catalog(&self) -> &Arc<Catalog<P, E, V>> {
        &self.catalog
    }

    /// All roles must read the same live inventory and spend from the same
    /// allocator or the exact same job reservation.
    pub(crate) fn shares_context<T: Role>(&self, other: &Scheme<P, E, T, V>) -> bool {
        Arc::ptr_eq(&self.catalog, &other.catalog)
            && match (&self.signing, &other.signing) {
                (Signing::Verifier, Signing::Verifier) => true,
                (Signing::Direct(a), Signing::Direct(b)) => Arc::ptr_eq(a, b),
                (Signing::Reserved(a), Signing::Reserved(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }

    pub(crate) const fn is_reserved(&self) -> bool {
        matches!(self.signing, Signing::Reserved(_))
    }

    /// Rejects signatures attributed to this validator that were never issued
    /// by its local durable signing history.
    fn is_recognized_self_signature(&self, signer: Participant, sig: &Signature<E, V>) -> bool {
        self.signing
            .issuer()
            .is_none_or(|me| me.owner != signer || me.issued(sig.forest, sig.vote.slot))
    }

    fn stage_certificate<'a, D: Digest>(
        &self,
        subject: &R::Subject<'_, D>,
        cert: &'a Certificate<E, V>,
        items: &mut Vec<VerifyItem<'a, E, V>>,
    ) -> bool {
        if cert.signers.len() != self.participants().len()
            || cert.signers.count() != cert.signatures.len()
            || cert.signatures.len() < self.participants().quorum::<R::Faults>() as usize
        {
            return false;
        }
        let start = items.len();
        for (signer, signature) in cert.signers.iter().zip(&cert.signatures) {
            let Some(item) = self.prepare_item::<D>(signer, subject, signature) else {
                items.truncate(start);
                return false;
            };
            items.push(item);
        }
        true
    }

    fn prepare_item<'a, D: Digest>(
        &self,
        signer: Participant,
        subject: &R::Subject<'_, D>,
        sig: &'a Signature<E, V>,
    ) -> Option<VerifyItem<'a, E, V>> {
        if R::epoch::<D>(subject) != self.catalog.epoch
            || !self.is_recognized_self_signature(signer, sig)
        {
            return None;
        }
        let (_, roots) = self.catalog.lookup(signer, sig.forest)?;
        let identity = self.catalog.members.get(signer.into())?;
        let digest = refresh::digest::<V, E>(
            &sig.forest.0,
            identity,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        Some(VerifyItem {
            roots,
            digest,
            vote: &sig.vote,
        })
    }
}

fn verify_items<E: EpochConfig, V: Variant>(
    items: &[VerifyItem<'_, E, V>],
    strategy: &impl Strategy,
) -> Vec<bool> {
    let inputs: Vec<_> = items
        .iter()
        .map(|item| (item.roots.as_ref(), item.digest, item.vote))
        .collect();
    refresh::verify(&inputs, strategy)
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Verifier for Scheme<P, E, R, V> {
    type Subject<'a, D: Digest> = R::Subject<'a, D>;
    type Faults = R::Faults;
    type Certificate = Certificate<E, V>;

    fn verify_certificate<G: CryptoRng, D: Digest>(
        &self,
        _rng: &mut G,
        subject: Self::Subject<'_, D>,
        cert: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        let mut items = Vec::new();
        self.stage_certificate::<D>(&subject, cert, &mut items)
            && verify_items(&items, strategy).into_iter().all(|ok| ok)
    }

    fn verify_certificates<'a, G: CryptoRng, D: Digest>(
        &self,
        _rng: &mut G,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        let mut items = Vec::new();
        let mut spans = Vec::with_capacity(certificates.len());
        for (subject, cert) in certificates {
            let start = items.len();
            let staged = self.stage_certificate::<D>(subject, cert, &mut items);
            spans.push(staged.then_some(start..items.len()));
        }
        let valid = verify_items(&items, strategy);
        spans
            .into_iter()
            .map(|span| span.is_some_and(|range| valid[range].iter().all(|&ok| ok)))
            .collect()
    }

    fn max_certificate_size(n: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(n))
            .saturating_add((n as usize).saturating_mul(Signature::<E, V>::SIZE))
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants().len()
    }
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Roster for Scheme<P, E, R, V> {
    type Name = P;

    fn participants(&self) -> &Set<P> {
        &self.catalog.members
    }

    fn me(&self) -> Option<Membership> {
        self.signing
            .issuer()
            .map(|issuer| Membership::Signer(issuer.owner))
    }
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> UnboundedCodec for Scheme<P, E, R, V> {
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

/// The writer syncs a lease before the signer can spend any of its keys and skips
/// the rest of that lease on restart, so callers never replay local signatures.
impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Signer for Scheme<P, E, R, V> {
    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        if R::epoch::<D>(&subject) != self.catalog.epoch {
            return None;
        }
        let (signer, (forest, key)) = match &self.signing {
            Signing::Verifier => return None,
            Signing::Direct(issuer) => (
                issuer.owner,
                issuer.take_one(R::control::<D>(&subject)).ok()??,
            ),
            Signing::Reserved(batch) => (batch.issuer.owner, batch.take()?),
        };
        let identity = self.participants().get(signer.into())?;
        let digest = refresh::digest::<V, E>(
            &forest.0,
            identity,
            subject.namespace(&self.namespace),
            &subject.message(),
        );
        let signature = Signature {
            forest,
            vote: key.sign(&digest),
        };
        Some(Attestation {
            signer,
            signature: signature.into(),
        })
    }
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Attester for Scheme<P, E, R, V> {
    type Signature = Signature<E, V>;

    fn verify_attestation<G: CryptoRng, D: Digest>(
        &self,
        _rng: &mut G,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        attestation
            .signature
            .get()
            .and_then(|sig| self.prepare_item::<D>(attestation.signer, &subject, sig))
            .is_some_and(|item| verify_items(&[item], strategy)[0])
    }

    fn verify_attestations<G, D, I>(
        &self,
        _rng: &mut G,
        subject: Self::Subject<'_, D>,
        input: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        G: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
    {
        let votes: Vec<_> = input.into_iter().collect();
        let mut items = Vec::with_capacity(votes.len());
        let mut indices = Vec::with_capacity(votes.len());
        let mut valid = vec![false; votes.len()];
        for (i, attestation) in votes.iter().enumerate() {
            if let Some(item) = attestation
                .signature
                .get()
                .and_then(|sig| self.prepare_item::<D>(attestation.signer, &subject, sig))
            {
                items.push(item);
                indices.push(i);
            }
        }
        for (index, ok) in indices.into_iter().zip(verify_items(&items, strategy)) {
            valid[index] = ok;
        }
        let mut verified = Vec::new();
        let mut invalid = Vec::new();
        for (attestation, ok) in votes.into_iter().zip(valid) {
            if ok {
                verified.push(attestation);
            } else {
                invalid.push(attestation.signer);
            }
        }
        invalid.sort_unstable();
        invalid.dedup();
        Verification::new(verified, invalid)
    }

    fn optimistic_assemble<'a, G, D, I, J>(
        &self,
        rng: &mut G,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        G: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        certificate::verify_then_assemble::<Self, _, D, _, _>(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I: Iterator<Item = Attestation<Self>>>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError> {
        let mut entries = Vec::new();
        for attestation in attestations {
            if usize::from(attestation.signer) >= self.participants().len() {
                return Err(AssemblyError::UnknownSigner(attestation.signer));
            }
            let sig = attestation
                .signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(attestation.signer))?;
            entries.push((attestation.signer, sig));
            if entries.len() > self.participants().len() {
                break;
            }
        }
        entries.sort_unstable_by_key(|entry| entry.0);
        let signers =
            Signers::try_from((self.participants(), entries.iter().map(|entry| entry.0)))?;
        let required = self.participants().quorum::<R::Faults>();
        if entries.len() < required as usize {
            return Err(AssemblyError::InsufficientAttestations(
                required,
                entries.len() as u32,
            ));
        }
        Ok(Certificate {
            signers,
            signatures: entries.into_iter().map(|entry| entry.1).collect(),
        })
    }

    fn is_batchable() -> bool {
        true
    }

    fn is_attributable() -> bool {
        true
    }

    fn requires_external_evidence() -> bool {
        true
    }
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Bundler for Scheme<P, E, R, V> {
    type Bundle = certificate::individual::Bundle<Signature<E, V>>;

    fn bundle<'a, I>(&self, attestations: NonEmpty<I>) -> Result<Self::Bundle, AssemblyError>
    where
        I: Iterator<Item = &'a Attestation<Self>>,
    {
        certificate::list_signatures(self.participants(), attestations)
    }

    fn verify_bundle<G: CryptoRng, D: Digest>(
        &self,
        rng: &mut G,
        terms: &[Term<'_, Self, D>],
        bundle: &Self::Bundle,
        strategy: &impl Strategy,
    ) -> bool {
        self.verify_claims(rng, &[Claim::Bundle { terms, bundle }], strategy)[0]
    }

    fn verify_claims<G: CryptoRng, D: Digest>(
        &self,
        _rng: &mut G,
        claims: &[Claim<'_, '_, Self, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        let mut items = Vec::new();
        let mut owners = Vec::new();
        let mut valid = vec![true; claims.len()];
        for (index, claim) in claims.iter().enumerate() {
            // Known terms may have been checked by an independent verifier.
            // A shortcut must never let this node accept a proof whose public
            // dependencies it cannot serve to another reader, or accept an
            // unrecognized signature attributed to itself.
            if let Claim::Bundle { terms, bundle } = claim
                && terms.iter().zip(bundle.signatures()).any(|(term, listed)| {
                    term.known.is_some()
                        && !listed.get().is_some_and(|signature| {
                            self.catalog.contains(term.signer, signature.forest)
                                && self.is_recognized_self_signature(term.signer, signature)
                        })
                })
            {
                valid[index] = false;
                continue;
            }
            let start = items.len();
            if !certificate::stage_listed(self.participants(), claim, |signer, subject, sig| {
                let Some(item) = self.prepare_item::<D>(signer, subject, sig) else {
                    return false;
                };
                items.push(item);
                true
            }) {
                items.truncate(start);
                valid[index] = false;
            }
            owners.resize(items.len(), index);
        }
        for (owner, ok) in owners.into_iter().zip(verify_items(&items, strategy)) {
            valid[owner] &= ok;
        }
        valid
    }

    fn max_bundle_size(terms: u32) -> usize {
        Self::Bundle::max_encode_size(terms)
    }

    fn bundle_codec_config(terms: u32) -> <Self::Bundle as Read>::Cfg {
        Widen::widen(terms)
    }
}

//! Shared certificate adapter. The engines supply their original typed subjects,
//! namespaces and quorum functions. Only a signer can obtain a private permit.

use super::{
    Catalog, Certificate, Error, Protocol, Roots, Session, Signature,
    signing::{Issuer, Key},
};
use crate::types::Epoch;
use commonware_codec::{FixedSize, MaxEncodeSize, Read, types::lazy::Lazy, varint::UInt};
use commonware_cryptography::{
    Digest, PublicKey,
    certificate::{
        self, Aggregator, AssemblyError, Attestation, Claim, Membership, Namespace, Roster,
        Signers, Subject, UnboundedCodec, Verification, Verifier,
    },
};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{EpochConfig, VoteSignature, refresh},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults, Participant,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{fmt, sync::Arc};

/// Typed protocol role under one shared signing authority.
pub trait Role: Clone + fmt::Debug + Send + Sync + 'static {
    /// Engine and epoch domain of the registration.
    const PROTOCOL: Protocol;
    /// Original role namespace.
    type Namespace: Namespace;
    /// Domain-separated subject.
    type Subject<'a, D: Digest>: Subject<Namespace = Self::Namespace>;
    /// Registration epoch required by this subject.
    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch;
    /// Whether a direct signing request may use the control reserve.
    fn control<D: Digest>(_subject: &Self::Subject<'_, D>) -> bool {
        true
    }
    /// Quorum for a signer bitmap.
    type Faults: Faults;
}

type ReservedKeys<E, V> = Arc<Mutex<Vec<Key<E, V>>>>;

/// Certificate implementation for role `R`. All roles of a signer share the
/// same allocator. Verifier clones only need the authenticated catalog.
#[derive(Clone)]
pub struct Scheme<P: PublicKey, E: EpochConfig, R: Role, V: Variant = super::DefaultVariant> {
    pub(crate) catalog: Arc<Catalog<P, E, V>>,
    namespace: R::Namespace,
    pub(crate) issuer: Option<Arc<Issuer<E, V>>>,
    pub(crate) reserved: Option<ReservedKeys<E, V>>,
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> fmt::Debug for Scheme<P, E, R, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wots")
            .field("context", &self.catalog.context)
            .field("me", &self.me())
            .finish()
    }
}

struct Item<'a, E: EpochConfig, V: Variant> {
    roots: Arc<Roots<E, V>>,
    digest: [u8; 32],
    vote: &'a VoteSignature<V, E>,
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Scheme<P, E, R, V> {
    /// Constructs a public verifier. The catalog must match the engine.
    pub fn verifier(catalog: Arc<Catalog<P, E, V>>) -> Result<Self, Error> {
        if catalog.protocol != R::PROTOCOL {
            return Err(Error::Config);
        }
        Ok(Self {
            namespace: R::Namespace::derive(&catalog.namespace),
            catalog,
            issuer: None,
            reserved: None,
        })
    }

    pub(crate) fn with_session(session: &Session<P, E, V>) -> Result<Self, Error> {
        let mut role = Self::verifier(session.catalog.clone())?;
        role.issuer = Some(session.issuer.clone());
        Ok(role)
    }

    /// The authenticated public inventory, shared with the refresh actor.
    pub const fn catalog(&self) -> &Arc<Catalog<P, E, V>> {
        &self.catalog
    }

    fn stage_certificate<'a, D: Digest>(
        &self,
        subject: &R::Subject<'_, D>,
        cert: &'a Certificate<E, V>,
        items: &mut Vec<Item<'a, E, V>>,
    ) -> bool {
        if cert.signers.len() != self.participants().len()
            || cert.signers.count() != cert.signatures.len()
            || cert.signatures.len() < self.participants().quorum::<R::Faults>() as usize
        {
            return false;
        }
        let start = items.len();
        for (signer, signature) in cert.signers.iter().zip(&cert.signatures) {
            let Some(item) = self.item::<D>(signer, subject, signature) else {
                items.truncate(start);
                return false;
            };
            items.push(item);
        }
        true
    }

    fn item<'a, D: Digest>(
        &self,
        signer: Participant,
        subject: &R::Subject<'_, D>,
        sig: &'a Signature<E, V>,
    ) -> Option<Item<'a, E, V>> {
        if R::epoch::<D>(subject) != self.catalog.epoch
            || self
                .issuer
                .as_ref()
                .is_some_and(|me| me.owner == signer && !me.issued(sig.forest, sig.vote.slot))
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
        Some(Item {
            roots,
            digest,
            vote: &sig.vote,
        })
    }
}

fn verify<E: EpochConfig, V: Variant>(
    items: &[Item<'_, E, V>],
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
            && verify(&items, strategy).into_iter().all(|ok| ok)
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
        let valid = verify(&items, strategy);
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
        self.issuer
            .as_ref()
            .map(|issuer| Membership::Signer(issuer.owner))
    }
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> UnboundedCodec for Scheme<P, E, R, V> {
    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}
impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> certificate::Scheme for Scheme<P, E, R, V> {
    type Signature = Signature<E, V>;

    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        if R::epoch::<D>(&subject) != self.catalog.epoch {
            return None;
        }
        let issuer = self.issuer.as_ref()?;
        let signer = issuer.owner;
        let (forest, key) = match &self.reserved {
            Some(batch) => batch.lock().pop()?,
            None => issuer.take(1, R::control::<D>(&subject)).ok()??.pop()?,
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

    fn verify_attestation<G: CryptoRng, D: Digest>(
        &self,
        _: &mut G,
        subject: Self::Subject<'_, D>,
        a: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool {
        a.signature
            .get()
            .and_then(|sig| self.item::<D>(a.signer, &subject, sig))
            .is_some_and(|item| verify(&[item], strategy)[0])
    }

    fn verify_attestations<G, D, I>(
        &self,
        _: &mut G,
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
        for (i, a) in votes.iter().enumerate() {
            if let Some(item) = a
                .signature
                .get()
                .and_then(|sig| self.item::<D>(a.signer, &subject, sig))
            {
                items.push(item);
                indices.push(i);
            }
        }
        for (index, ok) in indices.into_iter().zip(verify(&items, strategy)) {
            valid[index] = ok;
        }
        let mut verified = Vec::new();
        let mut invalid = Vec::new();
        for (a, ok) in votes.into_iter().zip(valid) {
            if ok {
                verified.push(a);
            } else {
                invalid.push(a.signer);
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
        _: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError> {
        let mut entries = Vec::new();
        for a in attestations {
            if usize::from(a.signer) >= self.participants().len() {
                return Err(AssemblyError::UnknownSigner(a.signer));
            }
            let sig = a
                .signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(a.signer))?;
            entries.push((a.signer, sig));
            if entries.len() > self.participants().len() {
                break;
            }
        }
        entries.sort_unstable_by_key(|e| e.0);
        let signers = Signers::try_from((self.participants(), entries.iter().map(|e| e.0)))?;
        let required = self.participants().quorum::<R::Faults>();
        if entries.len() < required as usize {
            return Err(AssemblyError::InsufficientAttestations(
                required,
                entries.len() as u32,
            ));
        }
        Ok(Certificate {
            signers,
            signatures: entries.into_iter().map(|e| e.1).collect(),
        })
    }
    fn is_batchable() -> bool {
        true
    }
    fn is_attributable() -> bool {
        true
    }
    async fn signing_ready(&self) -> bool {
        match &self.issuer {
            Some(issuer) => issuer.ready().await,
            None => true,
        }
    }
    fn is_stateful(&self) -> bool {
        self.issuer.is_some()
    }
    fn recover_signature(&self, signature: &Signature<E, V>) -> Option<u64> {
        let issuer = self.issuer.as_ref()?;
        if !issuer.issued(signature.forest, signature.vote.slot) {
            return None;
        }
        let (serial, _) = self.catalog.lookup(issuer.owner, signature.forest)?;
        Some((u64::from(serial) << 32) | u64::from(signature.vote.slot))
    }
}

impl<P: PublicKey, E: EpochConfig, R: Role, V: Variant> Aggregator for Scheme<P, E, R, V> {
    type Aggregate = Vec<Lazy<Signature<E, V>>>;
    fn aggregate<'a, I>(&self, attestations: NonEmpty<I>) -> Result<Self::Aggregate, AssemblyError>
    where
        I: Iterator<Item = &'a Attestation<Self>>,
    {
        certificate::list_signatures(self.participants(), attestations)
    }
    fn verify_aggregates<G: CryptoRng, D: Digest>(
        &self,
        _: &mut G,
        claims: &[Claim<'_, '_, Self, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        let mut items = Vec::new();
        let mut owners = Vec::new();
        let mut valid = vec![true; claims.len()];
        for (index, claim) in claims.iter().enumerate() {
            // Known terms may have been checked by an independent verifier.
            // A shortcut must never let this node accept a proof whose public
            // dependencies it cannot serve to another reader.
            if let Claim::Aggregate { terms, aggregate } = claim
                && terms.iter().zip(*aggregate).any(|(term, listed)| {
                    term.known.is_some()
                        && !listed.get().is_some_and(|signature| {
                            self.catalog.contains(term.signer, signature.forest)
                                && self.issuer.as_ref().is_none_or(|issuer| {
                                    issuer.owner != term.signer
                                        || issuer.issued(signature.forest, signature.vote.slot)
                                })
                        })
                })
            {
                valid[index] = false;
                continue;
            }
            let start = items.len();
            if !certificate::stage_listed(self.participants(), claim, |p, subject, sig| {
                let Some(item) = self.item::<D>(p, subject, sig) else {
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
        for (owner, ok) in owners.into_iter().zip(verify(&items, strategy)) {
            valid[owner] &= ok;
        }
        valid
    }
    fn max_aggregate_size(terms: u32) -> usize {
        (terms as usize)
            .saturating_mul(Signature::<E, V>::SIZE)
            .saturating_add(UInt::<u32>::MAX_ENCODE_SIZE)
    }
    fn aggregate_codec_config(terms: u32) -> <Self::Aggregate as Read>::Cfg {
        certificate::listed_codec_config(terms)
    }
}

//! Epoch committee trust anchor and shared index of authenticated forests.
//!
//! A [`Catalog`] commits to the complete ordered roster, protocol domain,
//! namespace, epoch and WOTS+C variant. Each catalog operates in one of two
//! mutually exclusive modes: either bound to a single live [`super::Actor`]
//! (where every installed manifest is durably synced in the public journal),
//! or populated manually via [`Catalog::import`] for offline verification.

use super::{
    AuthorityKey, Error, ForestId, Manifest, Roots,
    wire::{MANIFEST, forest_id},
};
use crate::types::Epoch;
use bytes::BufMut;
use commonware_codec::{Buf, Encode, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{Hasher as _, PublicKey, Verifier as _, sha256::Digest};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{EpochConfig, parameters},
};
use commonware_utils::{Participant, ordered::Set, sync::Mutex};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
    sync::Arc,
};

/// Domain separator for hashing a committee roster into its catalog commitment.
const CONTEXT: &[u8] = b"_COMMONWARE_CONSENSUS_WOTS_SLH_SHA2_128S_CONTEXT";

/// Consensus engine bound into a [`Catalog`] commitment.
///
/// Prevents a manifest signed for one engine from being accepted by another
/// even if both reuse the same namespace and epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Protocol {
    /// Simplex view votes (notarize, nullify and finalize).
    Simplex = 1,
    /// Multimmit ordinary, data-availability and timeout roles.
    Multimmit = 2,
}

/// Member's registered SLH-DSA authority key and generation-zero WOTS+C roots.
///
/// The canonical encoding prefixes the WOTS+C [`parameters`], so decoding rejects
/// a different chain profile or geometry even if its keys and signatures have the
/// same sizes. The encoding does not name the hash family. The [`Catalog`]
/// commitment binds the family by hashing the roster with it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration<E: EpochConfig, V: Variant = super::DefaultVariant> {
    /// Long-term SLH-DSA-SHA2-128s public authority for this epoch.
    pub authority: AuthorityKey,
    /// Initial (serial-zero) WOTS+C forest roots in subtree order.
    pub roots: Arc<Roots<E, V>>,
}

impl<E: EpochConfig, V: Variant> FixedSize for Registration<E, V> {
    const SIZE: usize = parameters::<V, E>().len() + AuthorityKey::SIZE + Roots::<E, V>::SIZE;
}

impl<E: EpochConfig, V: Variant> Write for Registration<E, V> {
    fn write(&self, buf: &mut impl BufMut) {
        parameters::<V, E>().write(buf);
        self.authority.write(buf);
        self.roots.write(buf);
    }
}

impl<E: EpochConfig, V: Variant> Read for Registration<E, V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if <[u8; 16]>::read(buf)? != parameters::<V, E>() {
            return Err(CodecError::Invalid(
                "Registration",
                "wrong WOTS+C parameters",
            ));
        }
        Ok(Self {
            authority: AuthorityKey::read(buf)?,
            roots: Arc::new(Roots::read(buf)?),
        })
    }
}

struct Inventory<E: EpochConfig, V: Variant> {
    live: bool,
    proofs: BTreeMap<ForestId, Arc<Manifest<E, V>>>,
}

/// Immutable committee roster and shared index of authenticated forests for one epoch.
///
/// Authenticate each participant identity and [`Registration`] through the
/// committee source before calling [`Catalog::new`]. Every engine and epoch
/// must use independent secret material.
///
/// Pass a fresh catalog to [`super::Actor::open`] on live nodes so every cached
/// manifest implies durable custody in the public journal. Offline readers can
/// instead populate an unbound catalog with [`Catalog::import`].
pub struct Catalog<P: PublicKey, E: EpochConfig, V: Variant = super::DefaultVariant> {
    pub(super) context: ForestId,
    pub(crate) members: Set<P>,
    pub(super) keys: Vec<Registration<E, V>>,
    pub(super) initial: Vec<ForestId>,
    registered: BTreeSet<ForestId>,
    pub(super) protocol: Protocol,
    pub(crate) epoch: Epoch,
    pub(crate) namespace: Vec<u8>,
    pub(super) generations: NonZeroU32,
    manifests: Mutex<Inventory<E, V>>,
    /// Becomes visible right after a verification misses its forest.
    #[cfg(test)]
    pub(crate) late: Mutex<Option<Manifest<E, V>>>,
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Catalog<P, E, V> {
    /// Constructs a catalog that accepts [`super::GENERATIONS`] replacement
    /// forests per member.
    ///
    /// Returns the same errors as [`Self::with_generations`].
    pub fn new(
        protocol: Protocol,
        namespace: &[u8],
        epoch: Epoch,
        roster: Vec<(P, Registration<E, V>)>,
    ) -> Result<Arc<Self>, Error> {
        Self::with_generations(protocol, namespace, epoch, super::GENERATIONS, roster)
    }

    /// Constructs a catalog by sorting `roster` by participant identity.
    ///
    /// `generations` bounds the replacement forests of each member during the
    /// epoch. It is part of [`Self::commitment`], so the whole committee must
    /// agree on it. A member that uses its last forest up stops signing.
    ///
    /// Returns [`Error::Config`] if `roster` is empty, exceeds `u32::MAX`
    /// members, or contains duplicate participant identities, authority keys
    /// or initial root sets.
    pub fn with_generations(
        protocol: Protocol,
        namespace: &[u8],
        epoch: Epoch,
        generations: NonZeroU32,
        mut roster: Vec<(P, Registration<E, V>)>,
    ) -> Result<Arc<Self>, Error> {
        if roster.is_empty() || roster.len() > u32::MAX as usize {
            return Err(Error::Config);
        }
        roster.sort_by(|a, b| a.0.cmp(&b.0));
        let mut authorities = BTreeSet::new();
        let mut roots = BTreeSet::new();
        let mut hasher = V::Hasher::default();
        hasher
            .update(CONTEXT)
            .update(&[protocol as u8])
            .update(&(namespace.len() as u64).to_be_bytes())
            .update(namespace)
            .update(&epoch.get().to_be_bytes())
            .update(&generations.get().to_be_bytes())
            .update(&(roster.len() as u32).to_be_bytes())
            .update(&(P::SIZE as u64).to_be_bytes());
        for (identity, entry) in &roster {
            if !authorities.insert(&entry.authority) || !roots.insert(&entry.roots) {
                return Err(Error::Config);
            }
            hasher.update(identity.as_ref()).update(&entry.encode());
        }
        let context = Digest(hasher.finalize().1.into());
        let (identities, keys): (Vec<_>, Vec<_>) = roster.into_iter().unzip();
        let members = Set::try_from(identities).map_err(|_| Error::Config)?;
        let initial: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, entry)| forest_id(context, Participant::from_usize(i), 0, &entry.roots))
            .collect();
        Ok(Arc::new(Self {
            context,
            members,
            keys,
            registered: initial.iter().copied().collect(),
            initial,
            protocol,
            epoch,
            namespace: namespace.to_vec(),
            generations,
            manifests: Mutex::new(Inventory {
                live: false,
                proofs: BTreeMap::new(),
            }),
            #[cfg(test)]
            late: Mutex::new(None),
        }))
    }

    /// Returns the 32-byte commitment binding the roster, variant, namespace, epoch and protocol.
    pub const fn commitment(&self) -> ForestId {
        self.context
    }

    /// Exports the exact replacement manifests required to verify `refs` offline.
    ///
    /// Generation-zero roots are omitted because they travel with the committee
    /// roster. Returns [`Error::Missing`] if any referenced replacement forest
    /// is absent, or [`Error::Invalid`] if a manifest belongs to a different
    /// participant than recorded in `refs`.
    pub fn export(&self, refs: &super::References) -> Result<Vec<Arc<Manifest<E, V>>>, Error> {
        let mut proofs = Vec::new();
        for (issuer, id) in refs.iter() {
            if let Some(proof) = self.replacement(issuer, id)? {
                proofs.push(proof);
            }
        }
        Ok(proofs)
    }

    /// Looks up a retained replacement [`Manifest`] by its [`ForestId`].
    ///
    /// Returns `None` for generation-zero forests (which have no wire manifest)
    /// and for forests not yet installed.
    pub fn manifest(&self, id: ForestId) -> Option<Arc<Manifest<E, V>>> {
        self.manifests.lock().proofs.get(&id).cloned()
    }

    #[cfg(test)]
    pub(super) fn replacements(&self) -> Vec<ForestId> {
        self.manifests.lock().proofs.keys().copied().collect()
    }

    /// Returns whether verification roots for `(signer, id)` are currently installed.
    pub fn contains(&self, signer: Participant, id: ForestId) -> bool {
        self.check_reference(signer, id).is_ok()
    }

    /// Returns whether `id` needs no repair, whichever member issued it.
    pub(crate) fn knows(&self, id: ForestId) -> bool {
        self.registered.contains(&id) || self.manifests.lock().proofs.contains_key(&id)
    }

    /// Only an unknown forest can be repaired. A forest already bound to a
    /// different signer cannot become valid by fetching another manifest.
    pub(crate) fn check_reference(&self, signer: Participant, id: ForestId) -> Result<(), Error> {
        self.replacement(signer, id).map(|_| ())
    }

    // Generation zero is already authenticated by the roster. All later
    // generations require a manifest from that same signer.
    fn replacement(
        &self,
        signer: Participant,
        id: ForestId,
    ) -> Result<Option<Arc<Manifest<E, V>>>, Error> {
        let initial = self
            .initial
            .get(usize::from(signer))
            .ok_or(Error::Invalid)?;
        if *initial == id {
            return Ok(None);
        }
        if let Some(proof) = self.manifest(id) {
            if proof.issuer != signer {
                return Err(Error::Invalid);
            }
            return Ok(Some(proof));
        }
        // Only cold misses need to search the other generation-zero IDs.
        if self.registered.contains(&id) {
            return Err(Error::Invalid);
        }
        Err(Error::Missing(id))
    }

    pub(super) fn lookup(
        &self,
        signer: Participant,
        id: ForestId,
    ) -> Option<(u32, Arc<Roots<E, V>>)> {
        let replacement = self.replacement(signer, id).ok();
        #[cfg(test)]
        if replacement.is_none()
            && let Some(late) = self.late.lock().take()
        {
            self.insert(late.id(), Arc::new(late));
        }
        let replacement = replacement?;
        Some(replacement.map_or_else(
            || (0, Arc::clone(&self.keys[usize::from(signer)].roots)),
            |proof| (proof.serial, Arc::clone(&proof.roots)),
        ))
    }

    pub(super) fn check(&self, id: ForestId, manifest: &Manifest<E, V>) -> Result<(), Error> {
        let owner = self
            .keys
            .get(usize::from(manifest.issuer))
            .ok_or(Error::Invalid)?;
        if manifest.context != self.context
            || !(1..=self.generations.get()).contains(&manifest.serial)
            || manifest.id() != id
            || !owner
                .authority
                .verify(MANIFEST, id.as_ref(), &manifest.signature)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub(super) fn insert(&self, id: ForestId, manifest: Arc<Manifest<E, V>>) {
        self.manifests.lock().proofs.entry(id).or_insert(manifest);
    }

    /// Marks this catalog as owned by one live durable actor.
    ///
    /// A catalog is either an offline proof inventory or the live view of one
    /// actor. Rejecting pre-populated or already-bound catalogs guarantees a
    /// cache hit on a live node always implies durable custody.
    pub(super) fn bind(&self) -> Result<(), Error> {
        let mut inventory = self.manifests.lock();
        if inventory.live || !inventory.proofs.is_empty() {
            return Err(Error::Config);
        }
        inventory.live = true;
        Ok(())
    }

    /// Verifies and installs `manifest` into an offline verifier catalog.
    ///
    /// Returns [`Error::Invalid`] if `manifest` fails authentication or does
    /// not match `id`, or [`Error::Config`] if this catalog is bound to a live
    /// [`super::Actor`]. Live nodes must import through [`super::Mailbox::install`]
    /// so the manifest is synced durably before becoming visible.
    pub fn import(&self, id: ForestId, manifest: Manifest<E, V>) -> Result<(), Error> {
        self.check(id, &manifest)?;
        let mut inventory = self.manifests.lock();
        if inventory.live {
            return Err(Error::Config);
        }
        inventory
            .proofs
            .entry(id)
            .or_insert_with(|| Arc::new(manifest));
        Ok(())
    }
}

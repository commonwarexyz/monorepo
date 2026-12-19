//! The epoch registration is the trust anchor. Manifest order is local to a signer.

use super::{
    AuthorityKey, Error, ForestId, Manifest, Roots,
    wire::{MANIFEST, forest_id},
};
use crate::types::Epoch;
use bytes::BufMut;
use commonware_codec::{Buf, Encode, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{Hasher, PublicKey, Sha256, Verifier as _};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{EpochConfig, suite_id},
};
use commonware_utils::{Participant, ordered::Set, sync::Mutex};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const CONTEXT: &[u8] = b"_COMMONWARE_CONSENSUS_WOTS_SLH_SHA2_128S_CONTEXT";

/// Engine whose subjects are authorized by this committee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Protocol {
    /// Simplex view votes.
    Simplex = 1,
    /// Multimmit ordinary, availability and nullification roles.
    Multimmit = 2,
}

/// An authenticated member's long-term refresh key and generation-zero commitment.
///
/// The encoding includes the WOTS+C suite and geometry. Even variants with
/// identical key and signature widths require distinct registrations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration<E: EpochConfig, V: Variant = super::DefaultVariant> {
    /// SLH-DSA key for this epoch.
    pub authority: AuthorityKey,
    /// Full initial forest, in subtree order.
    pub roots: Arc<Roots<E, V>>,
}
impl<E: EpochConfig, V: Variant> FixedSize for Registration<E, V> {
    const SIZE: usize = suite_id::<V, E>().len() + AuthorityKey::SIZE + Roots::<E, V>::SIZE;
}
impl<E: EpochConfig, V: Variant> Write for Registration<E, V> {
    fn write(&self, buf: &mut impl BufMut) {
        suite_id::<V, E>().write(buf);
        self.authority.write(buf);
        self.roots.write(buf);
    }
}
impl<E: EpochConfig, V: Variant> Read for Registration<E, V> {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if <[u8; 17]>::read(buf)? != suite_id::<V, E>() {
            return Err(CodecError::Invalid("Registration", "wrong WOTS+C suite"));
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

/// Immutable roster and a shared index of authenticated forests for one epoch.
///
/// Authenticate the ordered identities and registrations through the committee
/// source before construction. Each key must be controlled by its registered
/// participant. Give every engine and epoch independent secret material.
pub struct Catalog<P: PublicKey, E: EpochConfig, V: Variant = super::DefaultVariant> {
    pub(super) context: ForestId,
    pub(crate) members: Set<P>,
    pub(super) keys: Vec<Registration<E, V>>,
    pub(super) initial: Vec<ForestId>,
    pub(super) protocol: Protocol,
    pub(crate) epoch: Epoch,
    pub(crate) namespace: Vec<u8>,
    manifests: Mutex<Inventory<E, V>>,
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Catalog<P, E, V> {
    /// Orders the roster by identity. Rejects duplicate identities, authorities and forests.
    pub fn new(
        protocol: Protocol,
        namespace: &[u8],
        epoch: Epoch,
        mut roster: Vec<(P, Registration<E, V>)>,
    ) -> Result<Arc<Self>, Error> {
        if roster.is_empty() || roster.len() > u32::MAX as usize {
            return Err(Error::Config);
        }
        roster.sort_by(|a, b| a.0.cmp(&b.0));
        let mut authorities = BTreeSet::new();
        let mut roots = BTreeSet::new();
        let mut hasher = Sha256::default();
        hasher
            .update(CONTEXT)
            .update(&[protocol as u8])
            .update(&(namespace.len() as u64).to_be_bytes())
            .update(namespace)
            .update(&epoch.get().to_be_bytes())
            .update(&(roster.len() as u32).to_be_bytes())
            .update(&(P::SIZE as u64).to_be_bytes());
        for (identity, entry) in &roster {
            if !authorities.insert(&entry.authority) || !roots.insert(&entry.roots) {
                return Err(Error::Config);
            }
            hasher.update(identity.as_ref()).update(&entry.encode());
        }
        let context = hasher.finalize().1;
        let (identities, keys): (Vec<_>, Vec<_>) = roster.into_iter().unzip();
        let members = Set::try_from(identities).map_err(|_| Error::Config)?;
        let initial = keys
            .iter()
            .enumerate()
            .map(|(i, k)| forest_id(context, Participant::from_usize(i), 0, &k.roots))
            .collect();
        Ok(Arc::new(Self {
            context,
            members,
            keys,
            initial,
            protocol,
            epoch,
            namespace: namespace.to_vec(),
            manifests: Mutex::new(Inventory {
                live: false,
                proofs: BTreeMap::new(),
            }),
        }))
    }

    /// Commits to the entire authenticated registration, including profile and engine.
    pub const fn commitment(&self) -> ForestId {
        self.context
    }

    /// Returns the exact replacement proofs for an object. Initial roots
    /// travel with the roster. Never export a partial set on a cache miss.
    pub fn export(&self, refs: &super::References) -> Result<Vec<Arc<Manifest<E, V>>>, Error> {
        let mut proofs = Vec::new();
        for (issuer, id) in refs.iter() {
            if self.initial.get(usize::from(issuer)) == Some(&id) {
                continue;
            }
            let proof = self.manifest(id).ok_or(Error::Missing(id))?;
            if proof.issuer != issuer {
                return Err(Error::Invalid);
            }
            proofs.push(proof);
        }
        Ok(proofs)
    }

    /// Looks up a retained replacement for serving or portable export.
    pub fn manifest(&self, id: ForestId) -> Option<Arc<Manifest<E, V>>> {
        self.manifests.lock().proofs.get(&id).cloned()
    }

    /// Whether verification material for this exact signer and ID is installed.
    pub fn contains(&self, signer: Participant, id: ForestId) -> bool {
        self.lookup(signer, id).is_some()
    }

    pub(super) fn lookup(
        &self,
        signer: Participant,
        id: ForestId,
    ) -> Option<(u32, Arc<Roots<E, V>>)> {
        let i = usize::from(signer);
        if *self.initial.get(i)? == id {
            return Some((0, self.keys[i].roots.clone()));
        }
        let manifest = self.manifest(id)?;
        (manifest.issuer == signer).then(|| (manifest.serial, manifest.roots.clone()))
    }

    pub(super) fn check(&self, id: ForestId, m: &Manifest<E, V>) -> Result<(), Error> {
        let owner = self.keys.get(usize::from(m.issuer)).ok_or(Error::Invalid)?;
        if m.context != self.context
            || m.serial == 0
            || m.id() != id
            || !owner.authority.verify(MANIFEST, id.as_ref(), &m.signature)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub(super) fn insert(&self, id: ForestId, m: Arc<Manifest<E, V>>) {
        self.manifests.lock().proofs.entry(id).or_insert(m);
    }

    // A catalog is either an offline proof inventory or the view of one
    // durable actor. A cache hit on the latter must always imply custody.
    pub(super) fn bind(&self) -> Result<(), Error> {
        let mut inventory = self.manifests.lock();
        if inventory.live || !inventory.proofs.is_empty() {
            return Err(Error::Config);
        }
        inventory.live = true;
        Ok(())
    }

    /// Imports an exact manifest into an offline verifier. Live nodes use
    /// [super::Mailbox] to make the record durable before publication.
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

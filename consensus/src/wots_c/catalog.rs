//! The epoch registration is the trust anchor. Manifest order is local to a signer.

use super::{
    AuthorityKey, Error, ForestId, Manifest, Roots,
    wire::{MANIFEST, forest_id},
};
use crate::types::Epoch;
use bytes::BufMut;
use commonware_codec::{Buf, Encode, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{Hasher, PublicKey, Sha256, Verifier as _};
use commonware_cryptography_wots_c::consensus::EpochConfig;
use commonware_utils::{Participant, ordered::Set, sync::Mutex};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const CONTEXT: &[u8] = b"_COMMONWARE_CONSENSUS_WOTS_SHA256_W512_SLH_SHA2_128S_CONTEXT";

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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration<E: EpochConfig> {
    /// SLH-DSA key for this epoch.
    pub authority: AuthorityKey,
    /// Full initial forest, in subtree order.
    pub roots: Arc<Roots<E>>,
}
impl<E: EpochConfig> FixedSize for Registration<E> {
    const SIZE: usize = AuthorityKey::SIZE + Roots::<E>::SIZE;
}
impl<E: EpochConfig> Write for Registration<E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.authority.write(buf);
        self.roots.write(buf);
    }
}
impl<E: EpochConfig> Read for Registration<E> {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            authority: AuthorityKey::read(buf)?,
            roots: Arc::new(Roots::read(buf)?),
        })
    }
}

struct Inventory<E: EpochConfig> {
    live: bool,
    proofs: BTreeMap<ForestId, Arc<Manifest<E>>>,
}

/// Immutable roster and a shared index of authenticated forests for one epoch.
///
/// Authenticate the ordered identities and registrations through the committee
/// source before construction. Each key must be controlled by its registered
/// participant. Give every engine and epoch independent secret material.
pub struct Catalog<P: PublicKey, E: EpochConfig> {
    pub(super) context: ForestId,
    pub(crate) members: Set<P>,
    pub(super) keys: Vec<Registration<E>>,
    pub(super) initial: Vec<ForestId>,
    pub(super) protocol: Protocol,
    pub(crate) epoch: Epoch,
    pub(crate) namespace: Vec<u8>,
    manifests: Mutex<Inventory<E>>,
}

impl<P: PublicKey, E: EpochConfig> Catalog<P, E> {
    /// Orders the roster by identity. Rejects duplicate identities, authorities and forests.
    pub fn new(
        protocol: Protocol,
        namespace: &[u8],
        epoch: Epoch,
        mut roster: Vec<(P, Registration<E>)>,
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
            .update(&(E::SLOTS as u64).to_be_bytes())
            .update(&(E::NUM_ROOTS as u64).to_be_bytes())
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
    pub fn export(&self, refs: &super::References) -> Result<Vec<Arc<Manifest<E>>>, Error> {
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
    pub fn manifest(&self, id: ForestId) -> Option<Arc<Manifest<E>>> {
        self.manifests.lock().proofs.get(&id).cloned()
    }

    /// Whether verification material for this exact signer and ID is installed.
    pub fn contains(&self, signer: Participant, id: ForestId) -> bool {
        self.lookup(signer, id).is_some()
    }

    pub(super) fn lookup(&self, signer: Participant, id: ForestId) -> Option<(u32, Arc<Roots<E>>)> {
        let i = usize::from(signer);
        if *self.initial.get(i)? == id {
            return Some((0, self.keys[i].roots.clone()));
        }
        let manifest = self.manifest(id)?;
        (manifest.issuer == signer).then(|| (manifest.serial, manifest.roots.clone()))
    }

    pub(super) fn check(&self, id: ForestId, m: &Manifest<E>) -> Result<(), Error> {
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

    pub(super) fn insert(&self, id: ForestId, m: Arc<Manifest<E>>) {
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
    pub fn import(&self, id: ForestId, manifest: Manifest<E>) -> Result<(), Error> {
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

use super::{Batch, Db, Error, Header, MAX_VALUE, Operation, Record, auth::Summary};
use crate::{
    merkle::{Family as _, hasher::Hasher as _, path},
    mmb::{Family, Location, mem::Mmb},
    qmdb::{self, current::grafting},
};
use bytes::{Buf as _, Bytes};
use commonware_codec::{
    Encode as _, EncodeSize as _, FixedSize, Input, Read as _, ReadExt as _, Write as _,
};
use commonware_cryptography::{Sha256, sha256::Digest};
use std::collections::BTreeMap;

/// One parent record and the path to its immutable chunk root. The activity
/// bit comes from the verifier, so no block-specific proof is needed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Witness {
    /// Absolute operation location.
    pub location: u64,
    /// The original ordered update.
    pub record: Record,
    /// Sibling hashes from leaf to root. Empty only in the retained, ungrafted tail.
    pub siblings: Vec<Digest>,
}

impl Witness {
    /// Encode one witness. The operation is self-delimiting and its location
    /// determines the proof depth in the parent.
    pub fn to_bytes(&self) -> Bytes {
        let mut out = Vec::with_capacity(self.size());
        self.location.write(&mut out);
        Operation::Update(self.record.clone()).write(&mut out);
        for digest in &self.siblings {
            digest.write(&mut out);
        }
        out.into()
    }

    /// Encoded location, tagged Current update and siblings, excluding block framing.
    pub fn size(&self) -> usize {
        u64::SIZE
            + Operation::Update(self.record.clone()).encode_size()
            + self.siblings.len() * Digest::SIZE
    }
}

fn path<const N: usize>(loc: u64) -> path::Iterator<Family> {
    let height = grafting::height::<N>();
    let start = Location::new(loc / Summary::<N>::WIDTH * Summary::<N>::WIDTH);
    let root = Family::subtree_root_position(start, height);
    path::Iterator::new(root, height, start, Location::new(loc))
}

impl<const N: usize> Db<N> {
    /// Decode one bounded, exactly framed witness. Membership, liveness and
    /// currency are checked by [Self::prepare] when validating the block.
    pub fn decode_witness(&self, bytes: impl Input) -> Result<Witness, Error> {
        let mut buf = bytes.into();
        let location = u64::read(&mut buf)?;
        if location >= self.header.size - 1 {
            return Err(Error::Witness);
        }
        let Operation::Update(record) =
            Operation::read_cfg(&mut buf, &((), (0..=MAX_VALUE).into()))?
        else {
            return Err(Error::Witness);
        };
        let depth = if location / Summary::<N>::WIDTH < self.summary.roots.len() as u64 {
            grafting::height::<N>() as usize
        } else {
            0
        };
        if buf.remaining() != depth * Digest::SIZE {
            return Err(Error::Witness);
        }
        let siblings = (0..depth)
            .map(|_| Digest::read(&mut buf))
            .collect::<Result<_, _>>()?;
        Ok(Witness {
            location,
            record,
            siblings,
        })
    }

    /// Check record identity and currency independently of whether a witness
    /// is needed in this block. This also checks an owner's cached live proof.
    pub fn verify(&self, witness: &Witness) -> bool {
        let loc = witness.location;
        if loc >= self.header.size - 1
            || witness.record.value.len() > MAX_VALUE
            || !self.summary.bits.get_bit(loc)
        {
            return false;
        }
        let idx = (loc / Summary::<N>::WIDTH) as usize;
        let Some(root) = self.summary.roots.get(idx) else {
            // With short test lifetimes (or during activation) a cold update can
            // still be in a pending or partial chunk. Its log must be retained.
            return witness.siblings.is_empty() && self.record(loc) == Some(&witness.record);
        };
        if witness.siblings.len() != grafting::height::<N>() as usize {
            return false;
        }
        let hasher = qmdb::hasher::<Sha256>();
        let op = Operation::Update(witness.record.clone());
        let mut digest = hasher.leaf_digest(
            Family::location_to_position(Location::new(loc)),
            &op.encode(),
        );
        let nodes: Vec<_> = path::<N>(loc).collect();
        for ((parent, _, height), sibling) in nodes.into_iter().rev().zip(&witness.siblings) {
            digest = if loc & (1 << (height - 1)) == 0 {
                hasher.node_digest(parent, &digest, sibling)
            } else {
                hasher.node_digest(parent, sibling, &digest)
            };
        }
        digest == *root
    }
}

/// Optional builder-side index and proof source. No validator consults this
/// structure when checking a block. It has no independent commitment.
pub struct Archive<const N: usize = 512> {
    pub(super) header: Header,
    records: BTreeMap<Digest, (u64, Record)>,
    tree: Mmb<Digest>,
}

impl<const N: usize> Archive<N> {
    /// Seed the archive before the first prune.
    pub fn new(db: &Db<N>) -> Result<Self, Error> {
        if db.log_start() != 0 {
            return Err(Error::Snapshot);
        }
        let mut tree = Mmb::new();
        let hasher = qmdb::hasher::<Sha256>();
        let (a, b) = db.log.as_slices();
        let batch = tree
            .new_batch()
            .add_many(&hasher, a)
            .add_many(&hasher, b)
            .merkleize(&tree, &hasher);
        tree.apply_batch(&batch)?;
        let mut records = BTreeMap::new();
        for (loc, op) in db.operations() {
            if let Operation::Update(record) = op
                && db.summary.bits.get_bit(loc)
            {
                records.insert(record.key, (loc, record.clone()));
            }
        }
        Ok(Self {
            header: db.header,
            records,
            tree,
        })
    }

    /// Follow a validated batch. Reuse its operation hashes, retaining the
    /// interior nodes that a validator immediately discards.
    pub fn apply(&mut self, batch: &Batch<N>) -> Result<(), Error> {
        if self.header != batch.parent {
            return Err(Error::Stale);
        }
        self.tree.apply_batch(&batch.changes.ops)?;
        for (loc, op) in (self.header.size..).zip(batch.operations()) {
            match op {
                Operation::Update(record) => {
                    self.records.insert(record.key, (loc, record.clone()));
                }
                Operation::Delete(key) => {
                    self.records.remove(key);
                }
                Operation::Commit(..) => {}
            }
        }
        self.header = batch.header();
        Ok(())
    }

    /// Visit current records in key order, including cold records.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.records.values().map(|(_, record)| record)
    }

    /// Find the strict cyclic predecessor in the full parent ring.
    pub fn predecessor(&self, key: &Digest) -> Option<Digest> {
        self.records
            .range(..*key)
            .next_back()
            .or_else(|| self.records.last_key_value())
            .map(|(&k, _)| k)
    }

    /// Produce a proof for a current record. Only paths for graftable chunks
    /// are cacheable. An empty path applies while the tail is retained ungrafted.
    pub fn witness(&self, key: &Digest) -> Option<Witness> {
        let (loc, record) = self.records.get(key)?;
        let idx = loc / Summary::<N>::WIDTH;
        let mut siblings = Vec::new();
        if idx < grafting::graftable_chunks::<Family>(self.header.size, grafting::height::<N>()) {
            for (_, pos, _) in path::<N>(*loc) {
                siblings.push(
                    self.tree
                        .get_node(pos)
                        .expect("archive keeps the full tree"),
                );
            }
            siblings.reverse();
        }
        Some(Witness {
            location: *loc,
            record: record.clone(),
            siblings,
        })
    }
}

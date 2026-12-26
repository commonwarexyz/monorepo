//! Reconstruction of the root of a Merkle proof, for the claims and the searches for collisions.
//!
//! Production does not run it. Lean proves that `Proof::verify_range_inclusion` and
//! `Proof::verify_multi_inclusion` accept only roots that [`range::range_root`] and
//! [`multi::multi_root`] rebuild. The completeness claims take the honest root from `range_root`, and
//! the binding claims report collisions of [`FamilyNodes`], so an auditor reads this file and
//! `range.rs`.

#[path = "proof/element.rs"]
pub(crate) mod element;
#[path = "proof/multi.rs"]
pub(crate) mod multi;
#[path = "proof/range.rs"]
pub(crate) mod range;

use super::model::family::AssumedFamily;
pub(crate) use crate::merkle::proof::{Proof, ReconstructionError, multi_proof_positions};
use crate::merkle::{Bagging, Family, Location, MAX_PINNED_NODES, Position, hasher::Hasher};
use alloc::vec::Vec;
use bytes::BytesMut;
use core::marker::PhantomData;

/// Supplies the serialized bytes of a leaf during proof reconstruction.
pub(crate) trait LeafBytes {
    fn as_bytes<'a>(&'a self, scratch: &'a mut BytesMut) -> &'a [u8];
}

impl<T: AsRef<[u8]>> LeafBytes for T {
    #[inline]
    fn as_bytes<'a>(&'a self, _scratch: &'a mut BytesMut) -> &'a [u8] {
        self.as_ref()
    }
}

/// The nodes of family `F`, hashed by `H`, for the reconstructions of `range.rs` and `multi.rs`.
pub(crate) struct FamilyNodes<'a, F: Family, H: Hasher<F>> {
    hasher: &'a H,
    family: PhantomData<F>,
}

impl<'a, F: Family, H: Hasher<F>> FamilyNodes<'a, F, H> {
    pub(crate) const fn new(hasher: &'a H) -> Self {
        Self {
            hasher,
            family: PhantomData,
        }
    }
}

impl<F: AssumedFamily, H: Hasher<F>> element::Nodes for FamilyNodes<'_, F, H> {
    type Digest = H::Digest;

    fn children(&self, position: u64, height: u32) -> (u64, u64) {
        let node = Position::new(position);
        if height == 0 || !F::splits(node, height) {
            return (position, position);
        }
        let (left, right) = F::children(node, height);
        (*left, *right)
    }

    fn leaf_digest(&self, position: u64, element: &[u8]) -> H::Digest {
        self.hasher.leaf_digest(Position::new(position), element)
    }

    fn node_digest(&self, position: u64, left: &H::Digest, right: &H::Digest) -> H::Digest {
        self.hasher
            .node_digest(Position::new(position), left, right)
    }

    fn fold(&self, acc: &H::Digest, peak: &H::Digest) -> H::Digest {
        self.hasher.fold(acc, peak)
    }

    fn commit(&self, leaves: u64, inactive: usize, folded: &H::Digest) -> H::Digest {
        let domain = [F::DOMAIN, self.hasher.root_bagging().domain()];
        if inactive == 0 {
            self.hasher.hash(&[&domain, &leaves.to_be_bytes(), folded])
        } else {
            self.hasher.hash(&[
                &domain,
                &leaves.to_be_bytes(),
                &(inactive as u64).to_be_bytes(),
                folded,
            ])
        }
    }

    fn backward(&self) -> bool {
        self.hasher.root_bagging() == Bagging::BackwardFold
    }

    fn peaks(&self, leaves: u64) -> Option<Vec<element::Peak>> {
        let size = Position::<F>::try_from(Location::<F>::new(leaves)).ok()?;
        let mut start = 0u64;
        let mut peaks = Vec::new();
        for (position, height) in F::peaks(size) {
            if peaks.len() >= MAX_PINNED_NODES || height >= u64::BITS {
                return None;
            }
            peaks.push(element::Peak {
                position: *position,
                height,
                start,
            });
            start = start.checked_add(1u64 << height)?;
        }
        Some(peaks)
    }
}

/// The inputs corresponding to `Proof::verify_multi_inclusion` for the nonempty `elements`:
/// the values of their locations, their bytes, and the values of the positions
/// `multi_proof_positions` gives for those locations.
#[allow(clippy::type_complexity)]
pub(crate) fn multi_inputs<'a, F: Family, D: commonware_cryptography::Digest, E: AsRef<[u8]>>(
    proof: &Proof<F, D>,
    elements: &'a [(Location<F>, E)],
) -> Option<(Vec<u64>, Vec<&'a [u8]>, Vec<u64>)> {
    let locations: Vec<_> = elements.iter().map(|(loc, _)| *loc).collect();
    let Ok(positions) = multi_proof_positions(proof.leaves, &locations) else {
        return None;
    };
    if positions.len() != proof.digests.len() {
        return None;
    }
    let locations: Vec<u64> = locations.into_iter().map(Location::as_u64).collect();
    let positions: Vec<u64> = positions.into_iter().map(Position::as_u64).collect();
    let selected: Vec<&[u8]> = elements
        .iter()
        .map(|(_, element)| element.as_ref())
        .collect();
    Some((locations, selected, positions))
}

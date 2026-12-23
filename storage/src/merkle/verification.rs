//! Defines functions for generating various [Proof] types from any Merkle structure implementing
//! the [Storage] trait. Also defines a [ProofStore] type that can be used to generate proofs over
//! any subset or sub-range of the original range.
//!
//! ## Historical Proof Generation
//!
//! This module provides both current and historical proof generation capabilities:
//! - [range_proof] generates proofs against the current state
//! - [historical_range_proof] generates proofs against historical states
//!
//! Historical proofs are essential for sync operations where we need to prove elements against a
//! past state of the structure rather than its current state.

use crate::merkle::{
    Bagging, Error, Family, Location, Position, Proof, RangePlan,
    hasher::Hasher,
    multi_proof_positions,
    proof::{Blueprint, LeafBytes},
    storage::Storage,
};
use ahash::AHashMap;
use commonware_cryptography::Digest;
use core::ops::Range;

/// A store derived from a [Proof] that can be used to generate proofs over any sub-range of the
/// original range.
pub struct ProofStore<F: Family, D> {
    digests: AHashMap<Position<F>, D>,
    size: Position<F>,
    /// The fold prefix accumulator from the original proof, if any peaks preceded the proven range.
    fold_acc: Option<D>,
    /// Number of peaks that were folded into `fold_acc`.
    num_fold_peaks: usize,
    /// Suffix peaks hidden behind `suffix_acc`.
    suffix_peaks: Vec<Position<F>>,
    /// Backward-folded accumulator for `suffix_peaks`.
    suffix_acc: Option<D>,
    /// The number of inactive peaks from the original proof.
    inactive_peaks: usize,
    /// The strategy used to fold peaks after the inactive prefix.
    bagging: Bagging,
}

impl<F: Family, D: Digest> ProofStore<F, D> {
    /// Create a [ProofStore] from a [Proof] of inclusion of the provided range of elements from
    /// the structure with root `root`, using the bagging carried by `hasher`. The resulting store
    /// can be used to generate range proofs over any sub-range of the original range. Returns an
    /// error if the proof is invalid or could not be verified against the given root. `elements`
    /// must yield consecutive elements from `start_loc`, and a `len()` that differs from the
    /// number yielded is rejected.
    ///
    /// The fold prefix accumulator from the proof is stored internally so that sub-range proofs
    /// with different fold prefix boundaries can be generated without requiring individual peak
    /// digests.
    pub fn new<H, E>(
        hasher: &H,
        proof: &Proof<F, D>,
        start_loc: Location<F>,
        elements: impl IntoIterator<Item = E, IntoIter: ExactSizeIterator>,
        root: &D,
    ) -> Result<Self, Error<F>>
    where
        H: Hasher<F, Digest = D>,
        E: AsRef<[u8]>,
    {
        Self::new_leaves(hasher, proof, start_loc, elements, root)
    }

    /// Like [`Self::new`], accepting any [`LeafBytes`] elements.
    pub(crate) fn new_leaves<H, E>(
        hasher: &H,
        proof: &Proof<F, D>,
        start_loc: Location<F>,
        elements: impl IntoIterator<Item = E, IntoIter: ExactSizeIterator>,
        root: &D,
    ) -> Result<Self, Error<F>>
    where
        H: Hasher<F, Digest = D>,
        E: LeafBytes,
    {
        let bagging = hasher.root_bagging();
        let (digests, elements_len) =
            proof.verify_range_inclusion_and_count(hasher, start_loc, elements, root)?;
        let map: AHashMap<Position<F>, D> = digests.into_iter().collect();

        let size = Position::try_from(proof.leaves)?;

        // Count peaks in the fold prefix using the same leaf-coverage logic that proof
        // construction uses. Some families (for example MMB) do not order peaks by position.
        let end_loc = start_loc
            .checked_add(elements_len as u64)
            .ok_or(Error::LocationOverflow(F::MAX_LEAVES))?;
        let bp = Blueprint::<F>::new(
            proof.leaves,
            proof.inactive_peaks,
            bagging,
            start_loc..end_loc,
        )?;
        let proof_digests = bp
            .split_proof_digests(&proof.digests)
            .map_err(|_| Error::InvalidProof)?;
        let num_fold_peaks = bp.fold_prefix.len();
        let fold_acc = proof_digests.fold_prefix.copied();
        let suffix_acc = proof_digests.suffix_acc.copied();

        Ok(Self {
            size,
            digests: map,
            fold_acc,
            num_fold_peaks,
            suffix_peaks: bp.into_suffix_peaks(),
            suffix_acc,
            inactive_peaks: proof.inactive_peaks,
            bagging,
        })
    }

    /// Return a range proof for the nodes corresponding to the given location range.
    ///
    /// The stored fold accumulator can be extended with individually available peaks.
    /// A shorter nonempty prefix requires peaks that were folded together and returns
    /// [Error::ElementPruned]. An empty prefix needs no accumulator.
    pub fn range_proof<H: Hasher<F, Digest = D>>(
        &self,
        hasher: &H,
        range: Range<Location<F>>,
    ) -> Result<Proof<F, D>, Error<F>> {
        let leaves = Location::try_from(self.size)?;
        let bp = Blueprint::new(leaves, self.inactive_peaks, self.bagging, range)?;

        let mut digests: Vec<D> = Vec::new();
        if let Some(first) = bp.fold_prefix.first() {
            // The accumulator covers all stored prefix peaks and cannot be split.
            let additional = bp
                .fold_prefix
                .get(self.num_fold_peaks..)
                .ok_or(Error::ElementPruned(first.pos))?;

            // Extend the stored fold without including the leaf count.
            let mut acc = self.fold_acc;
            for sub in additional {
                match self.digests.get(&sub.pos) {
                    Some(d) => {
                        acc = Some(acc.map_or(*d, |a| hasher.fold(&a, d)));
                    }
                    None => return Err(Error::ElementPruned(sub.pos)),
                }
            }
            digests.push(acc.expect("fold_prefix is non-empty so acc must be set"));
        }

        for pos in bp.individual_positions() {
            match self.digests.get(&pos) {
                Some(d) => digests.push(*d),
                None => return Err(Error::ElementPruned(pos)),
            }
        }
        if let Some(suffix_peaks) = bp.suffix_peaks() {
            digests.push(self.suffix_acc(hasher, suffix_peaks)?);
        }
        for &pos in &bp.siblings {
            match self.digests.get(&pos) {
                Some(d) => digests.push(*d),
                None => return Err(Error::ElementPruned(pos)),
            }
        }

        Ok(Proof {
            leaves,
            inactive_peaks: self.inactive_peaks,
            digests,
        })
    }

    fn suffix_acc<H: Hasher<F, Digest = D>>(
        &self,
        hasher: &H,
        suffix_peaks: &[Position<F>],
    ) -> Result<D, Error<F>> {
        if suffix_peaks.is_empty() {
            return Err(Error::InvalidProof);
        }

        if self.suffix_peaks.is_empty() {
            let (last_pos, rest) = suffix_peaks
                .split_last()
                .expect("suffix_peaks is non-empty");
            let mut acc = *self
                .digests
                .get(last_pos)
                .ok_or(Error::ElementPruned(*last_pos))?;
            for &pos in rest.iter().rev() {
                let d = self.digests.get(&pos).ok_or(Error::ElementPruned(pos))?;
                acc = hasher.fold(d, &acc);
            }
            return Ok(acc);
        }

        if suffix_peaks.len() < self.suffix_peaks.len()
            || !suffix_peaks.ends_with(&self.suffix_peaks)
        {
            return Err(Error::ElementPruned(self.suffix_peaks[0]));
        }

        let mut acc = self.suffix_acc.ok_or(Error::InvalidProof)?;
        let visible_len = suffix_peaks.len() - self.suffix_peaks.len();
        for &pos in suffix_peaks[..visible_len].iter().rev() {
            let d = self.digests.get(&pos).ok_or(Error::ElementPruned(pos))?;
            acc = hasher.fold(d, &acc);
        }
        Ok(acc)
    }

    /// Return a multi proof for the elements at the given strictly ascending locations.
    ///
    /// Since multi-proofs require individual node digests (not fold accumulators), callers must
    /// supply any peak digests that the source proof did not preserve individually:
    ///
    /// - **Fold prefix peaks**: peaks entirely before the original range's start location. These
    ///   are needed whenever the original range did not start at location 0.
    /// - **Backward-fold suffix peaks**: for `BackwardFold` proofs, the active peaks after the
    ///   original range are folded into a single synthetic accumulator. The individual digests
    ///   are not in the source proof and must be supplied by the caller (see
    ///   [`ProofStore::suffix_peak_positions`]).
    ///
    /// The returned proof uses the position-keyed multi-proof layout, which keeps peaks explicit
    /// rather than collapsing them into accumulators.
    ///
    /// # Errors
    ///
    /// - [`Error::DuplicateLocation`] or [`Error::UnsortedLocation`] if a requested location
    ///   repeats or precedes the location before it.
    /// - [`Error::CompressedDigest`] if a required digest sits inside a backward-fold suffix
    ///   accumulator and was not supplied via `peaks`. The caller can recover by supplying it.
    /// - [`Error::ElementPruned`] if a required digest is genuinely unavailable.
    pub fn multi_proof(
        &self,
        locations: &[Location<F>],
        peaks: &[(Position<F>, D)],
    ) -> Result<Proof<F, D>, Error<F>> {
        let leaves = Location::try_from(self.size)?;
        let node_positions = multi_proof_positions(leaves, locations)?;

        let mut digests = Vec::with_capacity(node_positions.len());
        for &pos in &node_positions {
            if let Some(d) = self.digests.get(&pos) {
                digests.push(*d);
            } else if let Some((_, d)) = peaks.iter().rfind(|(p, _)| *p == pos) {
                // A position supplied more than once takes its last digest.
                digests.push(*d);
            } else if self.suffix_peaks.contains(&pos) {
                // The digest exists in the source structure but was folded into the synthetic
                // suffix accumulator when the original proof was built. Distinguish this from
                // genuine pruning so callers know they can recover by supplying the digest.
                return Err(Error::CompressedDigest(pos));
            } else {
                return Err(Error::ElementPruned(pos));
            }
        }

        Ok(Proof {
            leaves,
            inactive_peaks: self.inactive_peaks,
            digests,
        })
    }

    /// Returns the positions of suffix peaks that were collapsed into the source proof's
    /// backward-fold accumulator, if any.
    ///
    /// These are the positions that [`Self::multi_proof`] reports via
    /// [`Error::CompressedDigest`] when the caller has not supplied them through the `peaks`
    /// argument. The slice is empty for forward-folded proofs and for backward-folded proofs
    /// whose original range had no active suffix.
    pub fn suffix_peak_positions(&self) -> &[Position<F>] {
        &self.suffix_peaks
    }
}

/// Return a range proof for the nodes corresponding to the given location range.
///
/// The proof commits to `inactive_peaks`; peak bagging is selected by `hasher`.
///
/// # Errors
///
/// Returns [Error::LocationOverflow] if any location in `range` > [Family::MAX_LEAVES]
/// Returns [Error::RangeOutOfBounds] if any location in `range` > `merkle.size()`
/// Returns [Error::ElementPruned] if some element needed to generate the proof has been pruned
/// Returns [Error::Empty] if the requested range is empty
pub async fn range_proof<F: Family, H: Hasher<F>, S: Storage<F, Digest = H::Digest>>(
    hasher: &H,
    merkle: &S,
    range: Range<Location<F>>,
    inactive_peaks: usize,
) -> Result<Proof<F, H::Digest>, Error<F>> {
    let leaves = Location::try_from(merkle.size())?;
    historical_range_proof(hasher, merkle, leaves, range, inactive_peaks).await
}

/// Analogous to range_proof but for a previous database state. Specifically, the state when the
/// structure had `leaves` leaves.
///
/// Lays out the proof of the [RangePlan], fetches its digests with [Storage::get_nodes], and
/// builds the proof from them.
///
/// # Errors
///
/// Returns [Error::LocationOverflow] if any location in `range` > [Family::MAX_LEAVES]
/// Returns [Error::RangeOutOfBounds] if any location in `range` > `leaves`
/// Returns [Error::ElementPruned] if some element needed to generate the proof has been pruned
/// Returns [Error::Empty] if the requested range is empty
pub async fn historical_range_proof<F: Family, H: Hasher<F>, S: Storage<F, Digest = H::Digest>>(
    hasher: &H,
    merkle: &S,
    leaves: Location<F>,
    range: Range<Location<F>>,
    inactive_peaks: usize,
) -> Result<Proof<F, H::Digest>, Error<F>> {
    let plan = RangePlan::new(leaves, range)?;
    let positions = plan.positions();
    let blueprint = Blueprint::from_plan(plan, inactive_peaks, hasher.root_bagging())?;
    let digests = merkle.get_nodes(&positions).await?;

    // `positions` ascends strictly, and slot `i` of `digests` holds the node at `positions[i]`.
    blueprint.build_proof(hasher, inactive_peaks, |pos| {
        let index = positions.binary_search(&pos).ok()?;
        digests.get(index).copied()
    })
}

/// Return an inclusion proof for the elements at the specified strictly ascending locations. This
/// is analogous to range_proof but supports non-contiguous locations.
///
/// The proof commits to `inactive_peaks`. Fetches the digests at [multi_proof_positions] with
/// [Storage::get_nodes].
///
/// # Errors
///
/// Returns [Error::LocationOverflow] if any location in `locations` > [Family::MAX_LEAVES]
/// Returns [Error::RangeOutOfBounds] if any location is at or beyond the tree's leaf count
/// Returns [Error::ElementPruned] if some element needed to generate the proof has been pruned
/// Returns [Error::Empty] if locations is empty
/// Returns [Error::InvalidProof] if `inactive_peaks` exceeds the number of peaks
/// Returns [Error::DuplicateLocation] if a location repeats the location before it
/// Returns [Error::UnsortedLocation] if a location precedes the location before it
pub async fn multi_proof<F: Family, S: Storage<F>>(
    merkle: &S,
    inactive_peaks: usize,
    locations: &[Location<F>],
) -> Result<Proof<F, S::Digest>, Error<F>> {
    let size = merkle.size();
    let leaves = Location::try_from(size)?;
    let positions = multi_proof_positions(leaves, locations)?;
    if inactive_peaks > F::peaks(size).count() {
        return Err(Error::InvalidProof);
    }
    let digests = merkle.get_nodes(&positions).await?;
    Ok(Proof {
        leaves,
        inactive_peaks,
        digests,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        merkle::{
            Bagging::{BackwardFold, ForwardFold},
            LocationRangeExt as _,
        },
        mmb::{Location as MmbLocation, mem::Mmb},
        mmr::{StandardHasher as Standard, mem::Mmr},
    };
    use commonware_cryptography::{Hasher, Sha256, sha256::Digest};
    use commonware_macros::test_traced;
    use commonware_runtime::{Runner, deterministic};

    fn test_digest(v: u8) -> Digest {
        Sha256::hash(&[&[v]])
    }

    #[test_traced]
    fn test_multi_proof_rejects_invalid_inactive_peaks() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let hasher: Standard<Sha256> = Standard::new(ForwardFold);
            let mut mmr = Mmr::new();
            let batch = {
                let mut batch = mmr.new_batch();
                for element in (0..11).map(test_digest) {
                    batch = batch.add(&hasher, &element);
                }
                batch.merkleize(&mmr, &hasher)
            };
            mmr.apply_batch(&batch).unwrap();
            let peaks = crate::mmr::Family::peaks(mmr.size()).count();
            let locations = [Location::new(1), Location::new(7)];
            assert!(multi_proof(&mmr, peaks, &locations).await.is_ok());
            assert!(matches!(
                multi_proof(&mmr, peaks + 1, &locations).await,
                Err(Error::InvalidProof)
            ));
        });
    }

    #[test_traced]
    fn test_verification_proof_store() {
        // create a new MMR and add a non-trivial amount (49) of elements
        let hasher: Standard<Sha256> = Standard::new(ForwardFold);
        let mut mmr = Mmr::new();
        let elements: Vec<_> = (0..49).map(test_digest).collect();
        let batch = {
            let mut batch = mmr.new_batch();
            for element in &elements {
                batch = batch.add(&hasher, element);
            }
            batch.merkleize(&mmr, &hasher)
        };
        mmr.apply_batch(&batch).unwrap();
        let root = mmr.root(&hasher, 0).unwrap();

        // Extract a ProofStore from a proof over a variety of ranges, starting with the full
        // range and shrinking each endpoint with each iteration.
        let mut range_start = Location::new(0);
        let mut range_end = Location::new(49);
        while range_start < range_end {
            let range = range_start..range_end;
            let range_proof = mmr.range_proof(&hasher, range.clone(), 0).unwrap();
            let proof_store = ProofStore::new(
                &hasher,
                &range_proof,
                range_start,
                &elements[range.to_usize_range()],
                &root,
            )
            .unwrap();

            // Verify that the ProofStore can be used to generate proofs over a host of
            // sub-ranges starting with the full range down to a range containing a single
            // element.
            let mut subrange_start = range_start;
            let mut subrange_end = range_end;
            while subrange_start < subrange_end {
                // Verify a proof over a sub-range of the original range.
                let sub_range = subrange_start..subrange_end;
                let sub_range_proof = proof_store.range_proof(&hasher, sub_range.clone()).unwrap();
                assert!(sub_range_proof.verify_range_inclusion(
                    &hasher,
                    sub_range.start,
                    &elements[sub_range.to_usize_range()],
                    &root
                ));
                subrange_start += 1;
                subrange_end -= 1;
            }
            range_start += 1;
            range_end -= 1;
        }
    }

    #[test_traced]
    fn test_verification_proof_store_with_fold_prefix() {
        // Build MMR with 49 elements. Peaks cover locations 0-31, 32-47, 48.
        // A proof starting at location 32 puts the first peak entirely in the fold prefix.
        let hasher: Standard<Sha256> = Standard::new(ForwardFold);
        let mut mmr = Mmr::new();
        let elements: Vec<_> = (0..49).map(test_digest).collect();
        let batch = {
            let mut batch = mmr.new_batch();
            for element in &elements {
                batch = batch.add(&hasher, element);
            }
            batch.merkleize(&mmr, &hasher)
        };
        mmr.apply_batch(&batch).unwrap();
        let root = mmr.root(&hasher, 0).unwrap();

        // Proof for range 32..49 has a non-empty fold prefix (the 32-leaf peak).
        // The ProofStore derives the fold accumulator from the proof itself, so
        // sub-proofs should succeed for all sub-ranges without needing peaks.
        let range = Location::new(32)..Location::new(49);
        let range_proof = mmr.range_proof(&hasher, range.clone(), 0).unwrap();
        let proof_store = ProofStore::new(
            &hasher,
            &range_proof,
            range.start,
            &elements[range.to_usize_range()],
            &root,
        )
        .unwrap();

        // Sub-proofs should succeed for all sub-ranges.
        for start in 32u64..49 {
            for end in (start + 1)..=49 {
                let sub_range = Location::new(start)..Location::new(end);
                let sub_proof = proof_store.range_proof(&hasher, sub_range.clone()).unwrap();
                assert!(
                    sub_proof.verify_range_inclusion(
                        &hasher,
                        sub_range.start,
                        &elements[sub_range.to_usize_range()],
                        &root
                    ),
                    "sub-proof should verify for range {start}..{end}"
                );
            }
        }

        // Proving the last leaf folds the first two peaks together. The first peak
        // alone is unavailable, but a proof covering both needs no prefix digest.
        let last = Location::new(48);
        let proof = mmr.range_proof(&hasher, last..mmr.leaves(), 0).unwrap();
        let store = ProofStore::new(&hasher, &proof, last, &elements[48..], &root).unwrap();
        for end in [48, 49] {
            assert!(matches!(
                store.range_proof(&hasher, Location::new(32)..Location::new(end)),
                Err(Error::ElementPruned(_))
            ));
        }
        let all = store
            .range_proof(&hasher, Location::new(0)..mmr.leaves())
            .unwrap();
        assert!(all.verify_range_inclusion(&hasher, Location::new(0), &elements, &root));
    }

    #[test_traced]
    fn test_verification_proof_store_with_fold_prefix_mmb() {
        let hasher: Standard<Sha256> = Standard::new(ForwardFold);
        let mut mmb = Mmb::new();
        let elements: Vec<_> = (0..8).map(test_digest).collect();
        let batch = {
            let mut batch = mmb.new_batch();
            for element in &elements {
                batch = batch.add(&hasher, element);
            }
            batch.merkleize(&mmb, &hasher)
        };
        mmb.apply_batch(&batch).unwrap();
        let root = mmb.root(&hasher, 0).unwrap();

        // With 8 leaves, the oldest MMB peak covers locations 0..4 but sits at position 7,
        // while the first leaf in the proven range (location 4) sits at position 6.
        // A position-based peak comparison therefore misclassifies the fold prefix.
        let range = MmbLocation::new(4)..MmbLocation::new(8);
        let range_proof = mmb.range_proof(&hasher, range.clone(), 0).unwrap();
        let proof_store = ProofStore::new(
            &hasher,
            &range_proof,
            range.start,
            &elements[range.to_usize_range()],
            &root,
        )
        .unwrap();

        for start in 4u64..8 {
            for end in (start + 1)..=8 {
                let sub_range = MmbLocation::new(start)..MmbLocation::new(end);
                let sub_proof = proof_store.range_proof(&hasher, sub_range.clone()).unwrap();
                assert!(
                    sub_proof.verify_range_inclusion(
                        &hasher,
                        sub_range.start,
                        &elements[sub_range.to_usize_range()],
                        &root
                    ),
                    "sub-proof should verify for MMB range {start}..{end}"
                );
            }
        }
    }

    #[test_traced]
    fn test_verification_proof_store_with_backward_fold_suffix_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let hasher: Standard<Sha256> = Standard::new(ForwardFold);
            let inactive_peaks = 0;
            let mut mmb = Mmb::new();
            let elements: Vec<_> = (0..123).map(test_digest).collect();
            let batch = {
                let mut batch = mmb.new_batch();
                for element in &elements {
                    batch = batch.add(&hasher, element);
                }
                batch.merkleize(&mmb, &hasher)
            };
            mmb.apply_batch(&batch).unwrap();
            let hasher: Standard<Sha256> = Standard::new(BackwardFold);
            let root = mmb.root(&hasher, inactive_peaks).unwrap();

            let range = MmbLocation::new(0)..MmbLocation::new(1);
            let proof =
                historical_range_proof(&hasher, &mmb, mmb.leaves(), range.clone(), inactive_peaks)
                    .await
                    .unwrap();
            let proof_store = ProofStore::new(
                &hasher,
                &proof,
                range.start,
                &elements[range.to_usize_range()],
                &root,
            )
            .unwrap();

            let same_range_proof = proof_store.range_proof(&hasher, range.clone()).unwrap();
            assert!(same_range_proof.verify_range_inclusion(
                &hasher,
                range.start,
                &elements[range.to_usize_range()],
                &root
            ));
            assert!(matches!(
                proof_store.range_proof(&hasher, MmbLocation::new(64)..MmbLocation::new(65)),
                Err(Error::ElementPruned(_))
            ));
        });
    }

    /// Regression: ProofStore can derive sub-range proofs from a split-backward proof over the
    /// active region, while rejecting ranges hidden in the folded inactive prefix.
    #[test_traced]
    fn test_verification_proof_store_with_backward_fold_inactive_prefix_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let hasher: Standard<Sha256> = Standard::new(ForwardFold);
            let mut mmb = Mmb::new();
            let elements: Vec<_> = (0..123).map(test_digest).collect();
            let batch = {
                let mut batch = mmb.new_batch();
                for element in &elements {
                    batch = batch.add(&hasher, element);
                }
                batch.merkleize(&mmb, &hasher)
            };
            mmb.apply_batch(&batch).unwrap();

            // Prove the entire active region so the inactive prefix is folded and no suffix remains.
            let inactive_peaks = 2;
            let active_start: u64 = crate::mmb::Family::peaks(mmb.size())
                .take(inactive_peaks)
                .map(|(_, h)| 1u64 << h)
                .sum();
            let total_leaves = *mmb.leaves();
            assert!(active_start > 0 && active_start < total_leaves);

            let hasher: Standard<Sha256> = Standard::new(BackwardFold);
            let root = mmb.root(&hasher, inactive_peaks).unwrap();

            let range = MmbLocation::new(active_start)..MmbLocation::new(total_leaves);
            let range_proof =
                historical_range_proof(&hasher, &mmb, mmb.leaves(), range.clone(), inactive_peaks)
                    .await
                    .unwrap();
            let proof_store = ProofStore::new(
                &hasher,
                &range_proof,
                range.start,
                &elements[range.to_usize_range()],
                &root)
            .unwrap();

            // Every sub-range of the active region round-trips through the store.
            for start in active_start..total_leaves {
                for end in (start + 1)..=total_leaves {
                    let sub_range = MmbLocation::new(start)..MmbLocation::new(end);
                    let sub_proof = proof_store.range_proof(&hasher, sub_range.clone()).unwrap();
                    assert!(
                        sub_proof.verify_range_inclusion(
                            &hasher,
                            sub_range.start,
                            &elements[sub_range.to_usize_range()],
                            &root),
                        "sub-proof should verify for MMB range {start}..{end} with split_backward({inactive_peaks})"
                    );
                }
            }

            // Neither a leaf's siblings nor the first inactive peak alone can be
            // recovered from the two folded peaks.
            assert!(matches!(
                proof_store.range_proof(&hasher, MmbLocation::new(0)..MmbLocation::new(1)),
                Err(Error::ElementPruned(_))
            ));
            assert!(matches!(
                proof_store.range_proof(&hasher, MmbLocation::new(64)..mmb.leaves()),
                Err(Error::ElementPruned(_))
            ));
        });
    }

    /// Regression: ProofStore reports suffix peaks hidden behind a backward-fold accumulator as
    /// recoverable compressed digests, not genuinely pruned nodes.
    #[test_traced]
    fn test_verification_proof_store_multi_proof_backward_fold_suffix_peaks() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let hasher: Standard<Sha256> = Standard::new(ForwardFold);
            let mut mmb = Mmb::new();
            let elements: Vec<_> = (0..123).map(test_digest).collect();
            let batch = {
                let mut batch = mmb.new_batch();
                for element in &elements {
                    batch = batch.add(&hasher, element);
                }
                batch.merkleize(&mmb, &hasher)
            };
            mmb.apply_batch(&batch).unwrap();
            let hasher: Standard<Sha256> = Standard::new(BackwardFold);
            let inactive_peaks = 0usize;
            let root = mmb.root(&hasher, inactive_peaks).unwrap();

            let target = vec![MmbLocation::new(0)];
            let selected: Vec<_> = target
                .iter()
                .map(|&loc| (loc, elements[*loc as usize]))
                .collect();

            // Direct multi-proof with the full witness verifies.
            let direct = multi_proof(&mmb, inactive_peaks, &target).await.unwrap();
            assert!(direct.verify_multi_inclusion(&hasher, &selected, &root));

            // Build a ProofStore from a backward-folded range proof over a single leaf.
            // The other ~6 active peaks are folded into one synthetic suffix accumulator.
            let range = MmbLocation::new(0)..MmbLocation::new(1);
            let range_proof =
                historical_range_proof(&hasher, &mmb, mmb.leaves(), range.clone(), inactive_peaks)
                    .await
                    .unwrap();
            let proof_store = ProofStore::new(
                &hasher,
                &range_proof,
                range.start,
                &elements[range.to_usize_range()],
                &root,
            )
            .unwrap();

            // The store knows which suffix peaks are hidden.
            let hidden = proof_store.suffix_peak_positions().to_vec();
            assert!(
                !hidden.is_empty(),
                "backward-folded proof over a partial range should have hidden suffix peaks"
            );

            // Missing hidden peaks are recoverable compressed digests.
            let result = proof_store.multi_proof(&target, &[]);
            assert!(
                !matches!(result, Err(Error::ElementPruned(_))),
                "covered location must not surface as ElementPruned; got {result:?}",
            );
            let missing_pos = match result {
                Err(Error::CompressedDigest(pos)) => pos,
                other => panic!("expected CompressedDigest, got {other:?}"),
            };
            assert!(
                hidden.contains(&missing_pos),
                "{missing_pos:?} should be one of {hidden:?}"
            );

            // Supplying every hidden peak produces a verifying multi-proof.
            let peaks: Vec<(_, _)> = hidden
                .iter()
                .map(|&pos| (pos, mmb.get_node(pos).unwrap()))
                .collect();
            let derived = proof_store.multi_proof(&target, &peaks).unwrap();
            assert!(derived.verify_multi_inclusion(&hasher, &selected, &root));
        });
    }
}

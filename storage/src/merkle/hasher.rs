//! Shared hasher trait and standard implementation for Merkle-family data structures.

use crate::merkle::{Bagging, Error, Family, Location, Position};
use commonware_codec::FixedSize;
use commonware_cryptography::{Digest, Hasher as CHasher};
use commonware_parallel::Sequential;
use core::marker::PhantomData;

/// Minimum equal-length batch size routed to `Hasher::hash_many`.
///
/// Matches SHA-256's AVX-512 vs. SHA-NI cutoff so smaller tails stay on `node_digest_pair`.
pub(crate) const MIN_HASH_MANY: usize = 7;

/// Maximum leaf byte length copied into a scratch buffer for batched `hash_many`.
/// Larger leaves hash directly via `leaf_digest` to avoid redundant copies on skewed workloads.
pub(crate) const MAX_BATCH_LEAF_LEN: usize = 1024;

/// Whether this CPU has wide x86 AVX-512 SIMD where 16-lane `Hasher::hash_many` beats
/// dual-buffer `hash_pair` and single-message hashing.
#[inline]
pub(crate) fn has_wide_simd() -> bool {
    #[cfg(all(
        target_arch = "x86_64",
        target_feature = "avx512f",
        target_feature = "avx512vl"
    ))]
    {
        true
    }
    #[cfg(all(
        target_arch = "x86_64",
        feature = "std",
        not(all(target_feature = "avx512f", target_feature = "avx512vl"))
    ))]
    {
        std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512vl")
    }
    #[cfg(not(any(
        all(
            target_arch = "x86_64",
            target_feature = "avx512f",
            target_feature = "avx512vl"
        ),
        all(target_arch = "x86_64", feature = "std")
    )))]
    {
        false
    }
}

/// Hash `nodes` using `node_digest_pair` for pairs and `node_digest` for any odd tail.
pub(crate) fn node_digest_pairs<F: Family, H: Hasher<F>>(
    hasher: &H,
    nodes: &[(Position<F>, H::Digest, H::Digest)],
    out: &mut [H::Digest],
) {
    assert_eq!(nodes.len(), out.len());
    let (pairs, rem) = nodes.as_chunks::<2>();
    let (out_pairs, out_rem) = out.as_chunks_mut::<2>();
    for (pair, dst) in pairs.iter().zip(out_pairs) {
        let (l, r) = hasher.node_digest_pair([
            (pair[0].0, &pair[0].1, &pair[0].2),
            (pair[1].0, &pair[1].1, &pair[1].2),
        ]);
        *dst = [l, r];
    }
    if let ([(pos, left, right)], [dst]) = (rem, out_rem) {
        *dst = hasher.node_digest(*pos, left, right);
    }
}

/// A trait for computing the various digests of a Merkle-family structure.
///
/// The type parameter `F` determines which Merkle family (MMR, MMB, etc.) this hasher targets, and
/// consequently which `Position` and `Location` types appear in method signatures.
pub trait Hasher<F: Family>: Clone + Send + Sync {
    /// Digest produced by this hasher.
    type Digest: Digest;

    /// Hash a sequence of byte slices into a single digest.
    ///
    /// The parts are concatenated before hashing (i.e. there is no domain separation between
    /// parts).
    fn hash(&self, parts: &[&[u8]]) -> Self::Digest;

    /// The bagging policy applied when this hasher folds peaks into a root. Only affects root peak
    /// aggregation; `hash`, `leaf_digest`, and `node_digest` are unaffected.
    fn root_bagging(&self) -> Bagging;

    /// Computes the digest for a node given its position and the digests of its children.
    fn node_digest(
        &self,
        pos: Position<F>,
        left: &Self::Digest,
        right: &Self::Digest,
    ) -> Self::Digest {
        self.hash(&[&(*pos).to_be_bytes(), left, right])
    }

    /// Computes digests for two nodes at once.
    ///
    /// Must be equivalent to two [`node_digest`](Self::node_digest) calls.
    fn node_digest_pair(
        &self,
        nodes: [(Position<F>, &Self::Digest, &Self::Digest); 2],
    ) -> (Self::Digest, Self::Digest);

    /// Computes digests for a slice of nodes in order, writing each into `out`.
    ///
    /// Must be equivalent to calling [`node_digest`](Self::node_digest) for each entry.
    fn node_digest_many(
        &self,
        nodes: &[(Position<F>, Self::Digest, Self::Digest)],
        out: &mut [Self::Digest],
    ) {
        node_digest_pairs(self, nodes, out);
    }

    /// Computes the digest for a leaf given its position and the element it represents.
    fn leaf_digest(&self, pos: Position<F>, element: &[u8]) -> Self::Digest {
        self.hash(&[&(*pos).to_be_bytes(), element])
    }

    /// Computes digests for a slice of leaves in order, writing each into `out`.
    ///
    /// Must be equivalent to calling [`leaf_digest`](Self::leaf_digest) for each entry.
    fn leaf_digest_many(&self, leaves: &[(Position<F>, &[u8])], out: &mut [Self::Digest]) {
        assert_eq!(leaves.len(), out.len());
        for ((pos, elem), dst) in leaves.iter().zip(out.iter_mut()) {
            *dst = self.leaf_digest(*pos, elem);
        }
    }

    /// Compute the digest of a byte slice.
    fn digest(&self, data: &[u8]) -> Self::Digest {
        self.hash(&[data])
    }

    /// Folds a peak digest into a running accumulator: `Hash(acc || peak)`.
    fn fold(&self, acc: &Self::Digest, peak: &Self::Digest) -> Self::Digest {
        self.hash(&[acc, peak])
    }

    /// Computes a root using `inactive_peaks` and the bagging policy carried by `self`.
    ///
    /// The root commits [`Family::DOMAIN`] and [`Bagging::domain`], so a verifier for another
    /// family or bagging policy cannot reproduce it without a hash collision. This holds even for
    /// proofs built from this structure's digests, such as an internal node of one family presented
    /// as a leaf of the other.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInactivePeaks`] if `inactive_peaks` exceeds the number of
    /// provided peak digests.
    fn root<'a, I>(
        &self,
        leaves: Location<F>,
        inactive_peaks: usize,
        peak_digests: I,
    ) -> Result<Self::Digest, Error<F>>
    where
        I: IntoIterator<Item = &'a Self::Digest>,
        I::IntoIter: ExactSizeIterator + DoubleEndedIterator,
    {
        let iter = peak_digests.into_iter();
        let peaks = iter.len();
        self.root_with_folded_peaks(leaves, inactive_peaks, inactive_peaks, iter)
            .ok_or(Error::InvalidInactivePeaks {
                requested: inactive_peaks,
                peaks,
            })
    }

    /// Computes a root from a peak list that may already contain a forward-folded prefix
    /// accumulator. The bagging policy is read from `self.root_bagging()`.
    ///
    /// The root is `Hash(family || bagging || leaves [|| inactive] || folded_peaks)`, where
    /// `family` is [`Family::DOMAIN`], `bagging` is [`Bagging::domain`], and `leaves` and
    /// `inactive` are big-endian `u64`s. `inactive` is `committed_inactive_peaks` and appears only
    /// when nonzero. An empty tree's root is `Hash(family || bagging || leaves)`.
    ///
    /// `inactive_peaks_to_fold` is how many leading entries of `peak_digests` to fold before the
    /// root bagging step. `committed_inactive_peaks` is the boundary committed into the root. They
    /// are equal when the caller passes raw peak digests. They differ when the caller has already
    /// folded part of the inactive prefix into one leading accumulator. The accumulator counts as a
    /// single entry, so a caller that commits 5 inactive peaks and pre-folds the first 3 passes
    /// `inactive_peaks_to_fold = 5 - 3 + 1 = 3` and `committed_inactive_peaks = 5`.
    ///
    /// Returns `None` if `inactive_peaks_to_fold` exceeds the number of provided peak digests, or
    /// if a nonzero inactive boundary is requested for an empty tree.
    fn root_with_folded_peaks<'a, I>(
        &self,
        leaves: Location<F>,
        inactive_peaks_to_fold: usize,
        committed_inactive_peaks: usize,
        peak_digests: I,
    ) -> Option<Self::Digest>
    where
        I: IntoIterator<Item = &'a Self::Digest>,
        I::IntoIter: DoubleEndedIterator,
    {
        let bagging = self.root_bagging();
        let domain = [F::DOMAIN, bagging.domain()];
        let mut peak_digests = peak_digests.into_iter();
        let Some(first) = peak_digests.next() else {
            return (inactive_peaks_to_fold == 0 && committed_inactive_peaks == 0)
                .then(|| self.hash(&[&domain, &(*leaves).to_be_bytes()]));
        };

        let mut acc = *first;
        for _ in 0..inactive_peaks_to_fold.saturating_sub(1) {
            let peak = peak_digests.next()?;
            acc = self.fold(&acc, peak);
        }

        let folded_peaks = match bagging {
            Bagging::ForwardFold => {
                for peak in peak_digests {
                    acc = self.fold(&acc, peak);
                }
                acc
            }
            Bagging::BackwardFold => peak_digests
                .rev()
                .copied()
                .reduce(|bag, peak| self.fold(&peak, &bag))
                .map_or(acc, |bag| self.fold(&acc, &bag)),
        };

        if committed_inactive_peaks == 0 {
            Some(self.hash(&[&domain, &(*leaves).to_be_bytes(), &folded_peaks]))
        } else {
            Some(self.hash(&[
                &domain,
                &(*leaves).to_be_bytes(),
                &(committed_inactive_peaks as u64).to_be_bytes(),
                &folded_peaks,
            ]))
        }
    }
}

/// The standard hasher for Merkle-family structures. Leverages no external data.
///
/// A single `Standard<H>` implements `Hasher<F>` for every Merkle family `F`, so
/// one instance can be used with MMR, MMB, or any future family.
///
/// The `bagging` field selects how peaks are folded into the root.
pub struct Standard<H: CHasher> {
    _hasher: PhantomData<H>,
    bagging: Bagging,
}

impl<H: CHasher> Clone for Standard<H> {
    fn clone(&self) -> Self {
        Self {
            _hasher: PhantomData,
            bagging: self.bagging,
        }
    }
}

impl<H: CHasher> Standard<H> {
    /// Creates a new [Standard] hasher with the given bagging policy.
    pub const fn new(bagging: Bagging) -> Self {
        Self {
            _hasher: PhantomData,
            bagging,
        }
    }

    /// Return the bagging policy used when folding peaks into a root.
    pub const fn root_bagging(&self) -> Bagging {
        self.bagging
    }

    /// Hash a sequence of byte slices into a single digest.
    pub fn hash(&self, parts: &[&[u8]]) -> H::Digest {
        H::hash(parts)
    }

    /// Compute the digest of a byte slice.
    pub fn digest(&self, data: &[u8]) -> H::Digest {
        self.hash(&[data])
    }
}

impl<F: Family, H: CHasher> Hasher<F> for Standard<H> {
    type Digest = H::Digest;

    fn hash(&self, parts: &[&[u8]]) -> H::Digest {
        Self::hash(self, parts)
    }

    fn root_bagging(&self) -> Bagging {
        Self::root_bagging(self)
    }

    fn node_digest_pair(
        &self,
        nodes: [(Position<F>, &Self::Digest, &Self::Digest); 2],
    ) -> (Self::Digest, Self::Digest) {
        let [
            (left_pos, left_left, left_right),
            (right_pos, right_left, right_right),
        ] = nodes;
        H::hash_pair(
            &[&(*left_pos).to_be_bytes(), left_left, left_right],
            &[&(*right_pos).to_be_bytes(), right_left, right_right],
            &Sequential,
        )
    }

    fn node_digest_many(
        &self,
        nodes: &[(Position<F>, Self::Digest, Self::Digest)],
        out: &mut [Self::Digest],
    ) {
        assert_eq!(nodes.len(), out.len());
        if !has_wide_simd()
            || <H::Digest as FixedSize>::SIZE != 32
            || nodes.len() < MIN_HASH_MANY
        {
            node_digest_pairs(self, nodes, out);
            return;
        }
        let mut offset = 0usize;
        while offset < nodes.len() {
            let rem = nodes.len() - offset;
            if rem < MIN_HASH_MANY {
                node_digest_pairs(self, &nodes[offset..], &mut out[offset..]);
                break;
            }
            let take = rem.min(16);
            let mut bufs = [[0u8; 72]; 16];
            for i in 0..take {
                let (pos, ref left, ref right) = nodes[offset + i];
                bufs[i][..8].copy_from_slice(&(*pos).to_be_bytes());
                bufs[i][8..40].copy_from_slice(left.as_ref());
                bufs[i][40..72].copy_from_slice(right.as_ref());
            }
            let digests = H::hash_many(&bufs[..take], &Sequential);
            out[offset..offset + take].copy_from_slice(&digests);
            offset += take;
        }
    }

    fn leaf_digest_many(&self, leaves: &[(Position<F>, &[u8])], out: &mut [Self::Digest]) {
        assert_eq!(leaves.len(), out.len());
        if !has_wide_simd() || leaves.len() < MIN_HASH_MANY {
            for ((pos, elem), dst) in leaves.iter().zip(out.iter_mut()) {
                *dst = self.leaf_digest(*pos, elem);
            }
            return;
        }
        let mut scratch = alloc::vec::Vec::new();
        let mut base = 0usize;
        for run in leaves.chunk_by(|a, b| a.1.len() == b.1.len()) {
            let elem_len = run[0].1.len();
            let run_out = &mut out[base..base + run.len()];
            base += run.len();
            if elem_len > MAX_BATCH_LEAF_LEN || run.len() < MIN_HASH_MANY {
                for ((pos, elem), dst) in run.iter().zip(run_out.iter_mut()) {
                    *dst = self.leaf_digest(*pos, elem);
                }
                continue;
            }
            let msg_len = 8 + elem_len;
            let mut offset = 0usize;
            while offset < run.len() {
                let rem = run.len() - offset;
                if rem < MIN_HASH_MANY {
                    for ((pos, elem), dst) in
                        run[offset..].iter().zip(run_out[offset..].iter_mut())
                    {
                        *dst = self.leaf_digest(*pos, elem);
                    }
                    break;
                }
                let take = rem.min(16);
                scratch.clear();
                scratch.reserve(take * msg_len);
                for &(pos, elem) in &run[offset..offset + take] {
                    scratch.extend_from_slice(&(*pos).to_be_bytes());
                    scratch.extend_from_slice(elem);
                }
                let mut slices: [&[u8]; 16] = [&[]; 16];
                for (i, slot) in slices[..take].iter_mut().enumerate() {
                    *slot = &scratch[i * msg_len..(i + 1) * msg_len];
                }
                let digests = H::hash_many(&slices[..take], &Sequential);
                run_out[offset..offset + take].copy_from_slice(&digests);
                offset += take;
            }
        }
    }
}

impl<F: Family, T: Hasher<F>> Hasher<F> for &T {
    type Digest = T::Digest;

    fn hash(&self, parts: &[&[u8]]) -> Self::Digest {
        (**self).hash(parts)
    }

    fn root_bagging(&self) -> Bagging {
        (**self).root_bagging()
    }

    fn node_digest(
        &self,
        pos: Position<F>,
        left: &Self::Digest,
        right: &Self::Digest,
    ) -> Self::Digest {
        (**self).node_digest(pos, left, right)
    }

    fn node_digest_many(
        &self,
        nodes: &[(Position<F>, Self::Digest, Self::Digest)],
        out: &mut [Self::Digest],
    ) {
        (**self).node_digest_many(nodes, out);
    }

    fn leaf_digest(&self, pos: Position<F>, element: &[u8]) -> Self::Digest {
        (**self).leaf_digest(pos, element)
    }

    fn leaf_digest_many(&self, leaves: &[(Position<F>, &[u8])], out: &mut [Self::Digest]) {
        (**self).leaf_digest_many(leaves, out);
    }

    fn digest(&self, data: &[u8]) -> Self::Digest {
        (**self).digest(data)
    }

    fn fold(&self, acc: &Self::Digest, peak: &Self::Digest) -> Self::Digest {
        (**self).fold(acc, peak)
    }

    fn root<'a, I>(
        &self,
        leaves: Location<F>,
        inactive_peaks: usize,
        peak_digests: I,
    ) -> Result<Self::Digest, Error<F>>
    where
        I: IntoIterator<Item = &'a Self::Digest>,
        I::IntoIter: ExactSizeIterator + DoubleEndedIterator,
    {
        (**self).root(leaves, inactive_peaks, peak_digests)
    }

    fn root_with_folded_peaks<'a, I>(
        &self,
        leaves: Location<F>,
        inactive_peaks_to_fold: usize,
        committed_inactive_peaks: usize,
        peak_digests: I,
    ) -> Option<Self::Digest>
    where
        I: IntoIterator<Item = &'a Self::Digest>,
        I::IntoIter: DoubleEndedIterator,
    {
        (**self).root_with_folded_peaks(
            leaves,
            inactive_peaks_to_fold,
            committed_inactive_peaks,
            peak_digests,
        )
    }

    fn node_digest_pair(
        &self,
        nodes: [(Position<F>, &Self::Digest, &Self::Digest); 2],
    ) -> (Self::Digest, Self::Digest) {
        (**self).node_digest_pair(nodes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{
        Bagging::{BackwardFold, ForwardFold},
        mmr::{Location, Position, StandardHasher as Standard},
    };
    use alloc::vec::Vec;
    use commonware_cryptography::{Hasher as CHasher, Sha256, sha256};

    #[test]
    fn test_leaf_digest_sha256() {
        test_leaf_digest::<Sha256>();
    }

    #[test]
    fn test_node_digest_sha256() {
        test_node_digest::<Sha256>();
    }

    #[test]
    fn test_root_sha256() {
        test_root::<Sha256>();
    }

    #[test]
    fn test_node_digest_pair_matches_node_digest() {
        let hasher: Standard<Sha256> = Standard::new(ForwardFold);
        let d1 = test_digest::<Sha256>(1);
        let d2 = test_digest::<Sha256>(2);
        let d3 = test_digest::<Sha256>(3);
        let d4 = test_digest::<Sha256>(4);

        let (left, right) =
            hasher.node_digest_pair([(Position::new(2), &d1, &d2), (Position::new(5), &d3, &d4)]);
        assert_eq!(left, hasher.node_digest(Position::new(2), &d1, &d2));
        assert_eq!(right, hasher.node_digest(Position::new(5), &d3, &d4));
    }

    #[test]
    fn test_invalid_inactive_prefix_returns_err() {
        let mmr_hasher: Standard<Sha256> = Standard::new(BackwardFold);
        let d1 = test_digest::<Sha256>(1);
        let d2 = test_digest::<Sha256>(2);
        let digests = [d1, d2];

        assert!(matches!(
            <Standard<Sha256> as Hasher<crate::merkle::mmr::Family>>::root(
                &mmr_hasher,
                Location::new(2),
                3,
                digests.iter()
            ),
            Err(crate::merkle::Error::InvalidInactivePeaks {
                requested: 3,
                peaks: 2
            })
        ));
        assert!(
            <Standard<Sha256> as Hasher<crate::merkle::mmr::Family>>::root_with_folded_peaks(
                &mmr_hasher,
                Location::new(2),
                3,
                3,
                digests.iter()
            )
            .is_none()
        );
        assert!(matches!(
            <Standard<Sha256> as Hasher<crate::merkle::mmr::Family>>::root(
                &mmr_hasher,
                Location::new(0),
                1,
                Vec::<sha256::Digest>::new().iter()
            ),
            Err(crate::merkle::Error::InvalidInactivePeaks {
                requested: 1,
                peaks: 0
            })
        ));
    }

    fn test_digest<H: CHasher>(value: u8) -> H::Digest {
        H::hash(&[&[value]])
    }

    fn test_leaf_digest<H: CHasher>() {
        let mmr_hasher: Standard<H> = Standard::new(ForwardFold);
        let digest1 = test_digest::<H>(1);
        let digest2 = test_digest::<H>(2);

        let out = mmr_hasher.leaf_digest(Position::new(0), &digest1);
        assert_ne!(out, test_digest::<H>(0), "hash should be non-zero");

        let mut out2 = mmr_hasher.leaf_digest(Position::new(0), &digest1);
        assert_eq!(out, out2, "hash should be re-computed consistently");

        out2 = mmr_hasher.leaf_digest(Position::new(1), &digest1);
        assert_ne!(out, out2, "hash should change with different pos");

        out2 = mmr_hasher.leaf_digest(Position::new(0), &digest2);
        assert_ne!(out, out2, "hash should change with different input digest");
    }

    fn test_node_digest<H: CHasher>() {
        let mmr_hasher: Standard<H> = Standard::new(ForwardFold);

        let d1 = test_digest::<H>(1);
        let d2 = test_digest::<H>(2);
        let d3 = test_digest::<H>(3);

        let out = mmr_hasher.node_digest(Position::new(0), &d1, &d2);
        assert_ne!(out, test_digest::<H>(0), "hash should be non-zero");

        let mut out2 = mmr_hasher.node_digest(Position::new(0), &d1, &d2);
        assert_eq!(out, out2, "hash should be re-computed consistently");

        out2 = mmr_hasher.node_digest(Position::new(1), &d1, &d2);
        assert_ne!(out, out2, "hash should change with different pos");

        out2 = mmr_hasher.node_digest(Position::new(0), &d3, &d2);
        assert_ne!(
            out, out2,
            "hash should change with different first input hash"
        );

        out2 = mmr_hasher.node_digest(Position::new(0), &d1, &d3);
        assert_ne!(
            out, out2,
            "hash should change with different second input hash"
        );

        out2 = mmr_hasher.node_digest(Position::new(0), &d2, &d1);
        assert_ne!(
            out, out2,
            "hash should change when swapping order of inputs"
        );
    }

    fn test_root<H: CHasher>() {
        let mmr_hasher: Standard<H> = Standard::new(ForwardFold);
        let d1 = test_digest::<H>(1);
        let d2 = test_digest::<H>(2);
        let d3 = test_digest::<H>(3);
        let d4 = test_digest::<H>(4);

        let empty_vec: Vec<H::Digest> = Vec::new();
        let empty_out = mmr_hasher
            .root(Location::new(0), 0, empty_vec.iter())
            .expect("zero inactive peaks is always valid");
        assert_ne!(
            empty_out,
            test_digest::<H>(0),
            "root of empty MMR should be non-zero"
        );
        // Empty root is deterministic.
        assert_eq!(
            empty_out,
            mmr_hasher
                .root(Location::new(0), 0, empty_vec.iter())
                .expect("zero inactive peaks is always valid")
        );

        let digests = [d1, d2, d3, d4];
        let out = mmr_hasher
            .root(Location::new(10), 0, digests.iter())
            .expect("zero inactive peaks is always valid");
        assert_ne!(out, test_digest::<H>(0), "root should be non-zero");
        assert_ne!(out, empty_out, "root should differ from empty MMR");

        let mut out2 = mmr_hasher
            .root(Location::new(10), 0, digests.iter())
            .expect("zero inactive peaks is always valid");
        assert_eq!(out, out2, "root should be computed consistently");

        out2 = mmr_hasher
            .root(Location::new(11), 0, digests.iter())
            .expect("zero inactive peaks is always valid");
        assert_ne!(out, out2, "root should change with different position");

        let digests = [d1, d2, d4, d3];
        out2 = mmr_hasher
            .root(Location::new(10), 0, digests.iter())
            .expect("zero inactive peaks is always valid");
        assert_ne!(out, out2, "root should change with different digest order");

        let digests = [d1, d2, d3];
        out2 = mmr_hasher
            .root(Location::new(10), 0, digests.iter())
            .expect("zero inactive peaks is always valid");
        assert_ne!(
            out, out2,
            "root should change with different number of hashes"
        );
    }

    #[test]
    fn test_digest_many_matches_single() {
        let hasher = Standard::<Sha256>::new(Bagging::ForwardFold);
        for count in 0..=35usize {
            let nodes: alloc::vec::Vec<_> = (0..count)
                .map(|i| {
                    (
                        Position::new(i as u64 * 3 + 2),
                        test_digest::<Sha256>(i as u8),
                        test_digest::<Sha256>(i as u8 ^ 0x55),
                    )
                })
                .collect();
            let mut got_nodes = alloc::vec![<Sha256 as CHasher>::Digest::EMPTY; count];
            hasher.node_digest_many(&nodes, &mut got_nodes);
            for (i, &(pos, left, right)) in nodes.iter().enumerate() {
                assert_eq!(got_nodes[i], hasher.node_digest(pos, &left, &right));
            }

            let payloads: alloc::vec::Vec<alloc::vec::Vec<u8>> = (0..count)
                .map(|i| alloc::vec![i as u8; 64])
                .collect();
            let leaves: alloc::vec::Vec<_> = payloads
                .iter()
                .enumerate()
                .map(|(i, p)| (Position::new(i as u64), p.as_slice()))
                .collect();
            let mut got_leaves = alloc::vec![<Sha256 as CHasher>::Digest::EMPTY; count];
            hasher.leaf_digest_many(&leaves, &mut got_leaves);
            for (i, &(pos, elem)) in leaves.iter().enumerate() {
                assert_eq!(got_leaves[i], hasher.leaf_digest(pos, elem));
            }
        }

        // Mixed leaf sizes including large (> MAX_BATCH_LEAF_LEN) and short runs.
        let large = alloc::vec![0xABu8; MAX_BATCH_LEAF_LEN + 257];
        let small = [0x11u8; 48];
        let tiny = [0x22u8; 7];
        let mut mixed = alloc::vec::Vec::new();
        mixed.push((Position::new(0), large.as_slice()));
        for i in 1..=18u64 {
            mixed.push((Position::new(i), small.as_slice()));
        }
        mixed.push((Position::new(19), tiny.as_slice()));
        mixed.push((Position::new(20), large.as_slice()));
        let mut got_mixed = alloc::vec![<Sha256 as CHasher>::Digest::EMPTY; mixed.len()];
        hasher.leaf_digest_many(&mixed, &mut got_mixed);
        for (i, &(pos, elem)) in mixed.iter().enumerate() {
            assert_eq!(got_mixed[i], hasher.leaf_digest(pos, elem));
        }
    }
}

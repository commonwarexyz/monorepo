//! Shared hasher trait and standard implementation for Merkle-family data structures.

use crate::merkle::{Bagging, Error, Family, Location, Position};
use alloc::vec;
use commonware_codec::FixedSize;
use commonware_cryptography::{Digest, Hasher as CHasher, StridedLayout};
use commonware_parallel::Sequential;
use core::marker::PhantomData;

/// The width of the big-endian position that leaf and node messages start with. Each slot of
/// [`Hasher::leaf_digests`] leaves this much room ahead of its element.
pub(crate) const POSITION_LEN: usize = size_of::<u64>();

/// Panic unless `count` slots of `stride` bytes, each holding a `len`-byte element at
/// [POSITION_LEN], exactly fill a buffer of `buffer_len` bytes.
fn check_leaf_slots(buffer_len: usize, stride: usize, len: usize, count: usize) {
    assert!(
        POSITION_LEN
            .checked_add(len)
            .is_some_and(|slot| slot <= stride),
        "element length {len} does not fit a slot of {stride} bytes"
    );
    assert!(
        count.checked_mul(stride) == Some(buffer_len),
        "buffer of {buffer_len} bytes does not hold {count} slots of {stride} bytes"
    );
}

/// Replace the parents of `children` from parent `first` on as [`Hasher::node_digests`] does,
/// two at a time with [`Hasher::node_digest_pair`] and a trailing one with [`Hasher::node_digest`].
fn node_digests_pairwise<F: Family, H: Hasher<F>>(
    hasher: &H,
    children: &mut [H::Digest],
    first: usize,
    position: &impl Fn(usize) -> Position<F>,
) {
    let count = children.len() / 2;
    let mut i = first;
    while i + 1 < count {
        let (a, b) = hasher.node_digest_pair([
            (position(i), &children[2 * i], &children[2 * i + 1]),
            (position(i + 1), &children[2 * i + 2], &children[2 * i + 3]),
        ]);
        children[i] = a;
        children[i + 1] = b;
        i += 2;
    }
    if i < count {
        children[i] = hasher.node_digest(position(i), &children[2 * i], &children[2 * i + 1]);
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

    /// Computes the digest for a leaf given its position and the element it represents.
    fn leaf_digest(&self, pos: Position<F>, element: &[u8]) -> Self::Digest {
        self.hash(&[&(*pos).to_be_bytes(), element])
    }

    /// How [`Self::leaf_digests`] hashes leaves with `len`-byte elements together, or `None` when
    /// it hashes them one at a time with [`Self::leaf_digest`].
    ///
    /// The layout's stride is the smallest slot that takes the batch path, counting the 8 bytes
    /// ahead of the element.
    fn leaf_layout(&self, _len: usize) -> Option<StridedLayout> {
        None
    }

    /// Computes the digests of leaves whose `len`-byte elements the caller wrote in place, one per
    /// slot of `buffer`.
    ///
    /// ```text
    ///   slot i
    ///  +---------+-----------+---------+
    ///  | scratch | element i | scratch |
    ///  +---------+-----------+---------+
    ///  |<-- 8 -->|<-- len -->|
    ///  |<----------- stride ---------->|
    /// ```
    ///
    /// `buffer` holds `out.len()` slots of `stride` bytes, and `out[i]` is set to the
    /// [`Self::leaf_digest`] of element `i` at `position(i)`. Elements are left unchanged.
    /// The hasher may overwrite the scratch bytes, and their contents afterwards are unspecified.
    /// The default implementation calls [`Self::leaf_digest`] once per leaf.
    ///
    /// # Panics
    ///
    /// Panics if `stride < 8 + len` or `buffer.len() != out.len() * stride`.
    fn leaf_digests(
        &self,
        buffer: &mut [u8],
        stride: usize,
        len: usize,
        out: &mut [Self::Digest],
        position: impl Fn(usize) -> Position<F>,
    ) {
        check_leaf_slots(buffer.len(), stride, len, out.len());
        for (i, digest) in out.iter_mut().enumerate() {
            let element = i * stride + POSITION_LEN;
            *digest = self.leaf_digest(position(i), &buffer[element..element + len]);
        }
    }

    /// Replaces the first `children.len() / 2` digests of `children` with their parents, where
    /// parent `i` is the [`Self::node_digest`] of children `2i` and `2i + 1` at `position(i)`.
    ///
    /// ```text
    ///   before: c0 c1 c2 c3 c4 c5 ...
    ///   after:  p0 p1 p2 ...           p(i) = node_digest(position(i), c(2i), c(2i + 1))
    /// ```
    ///
    /// Digests from index `children.len() / 2` on are unspecified afterwards. The default
    /// implementation hashes the parents in order, two at a time with
    /// [`Self::node_digest_pair`] and a trailing one with [`Self::node_digest`].
    fn node_digests(&self, children: &mut [Self::Digest], position: impl Fn(usize) -> Position<F>) {
        node_digests_pairwise(self, children, 0, &position);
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

    fn leaf_layout(&self, len: usize) -> Option<StridedLayout> {
        H::strided_layout(POSITION_LEN.checked_add(len)?)
    }

    /// Whole groups of leaves hash together when `H` has a layout for them and the slots fit it.
    /// The position goes in the 8 bytes ahead of each element, so each slot starts with the
    /// message [`Hasher::leaf_digest`] hashes. Other leaves take [`Hasher::leaf_digest`].
    fn leaf_digests(
        &self,
        buffer: &mut [u8],
        stride: usize,
        len: usize,
        out: &mut [Self::Digest],
        position: impl Fn(usize) -> Position<F>,
    ) {
        check_leaf_slots(buffer.len(), stride, len, out.len());
        let message = POSITION_LEN + len;

        // Hash the whole groups together.
        let mut done = 0;
        if let Some(layout) = H::strided_layout(message)
            && stride >= layout.stride
        {
            done = out.len() / layout.width * layout.width.get();
            for (i, slot) in buffer[..done * stride].chunks_exact_mut(stride).enumerate() {
                slot[..POSITION_LEN].copy_from_slice(&(*position(i)).to_be_bytes());
            }
            H::hash_strided(
                &mut buffer[..done * stride],
                stride,
                message,
                &mut out[..done],
            );
        }

        // Hash the rest one at a time.
        for (i, digest) in out.iter_mut().enumerate().skip(done) {
            let element = i * stride + POSITION_LEN;
            *digest = <Self as Hasher<F>>::leaf_digest(
                self,
                position(i),
                &buffer[element..element + len],
            );
        }
    }

    /// Whole groups of parents hash together when `H` has a usable layout for nodes whose
    /// children are `H::Digest::SIZE` bytes, copying each node's `position || left || right`
    /// into a slot. Parents from the first group holding a child of another length, and after
    /// the last whole group, take the default pairwise path.
    fn node_digests(&self, children: &mut [Self::Digest], position: impl Fn(usize) -> Position<F>) {
        let count = children.len() / 2;
        let size = H::Digest::SIZE;

        // Each group writes its parents over children it has already copied. Parent `i` is at
        // index `i`, at or before its first child at `2i`, so a group only overwrites children of
        // its own or of earlier groups.
        let mut next = 0;
        if let Some((message, layout, bytes)) = node_group::<H>(size, count) {
            let (stride, width) = (layout.stride, layout.width.get());
            let mut buffer = vec![0u8; bytes];
            while next + width <= count {
                let inputs = &children[2 * next..2 * (next + width)];
                if !inputs.iter().all(|child| child.len() == size) {
                    break;
                }
                for (k, slot) in buffer.chunks_exact_mut(stride).enumerate() {
                    let i = next + k;
                    slot[..POSITION_LEN].copy_from_slice(&(*position(i)).to_be_bytes());
                    slot[POSITION_LEN..POSITION_LEN + size].copy_from_slice(&children[2 * i]);
                    slot[POSITION_LEN + size..message].copy_from_slice(&children[2 * i + 1]);
                }
                H::hash_strided(
                    &mut buffer,
                    stride,
                    message,
                    &mut children[next..next + width],
                );
                next += width;
            }
        }
        node_digests_pairwise(self, children, next, &position);
    }
}

/// The node message length, layout, and group buffer size with which [Standard] hashes the
/// parents of `size`-byte children with `H`, when `count` parents fill at least one group. A
/// layout is a hint, so it is used only if its slots hold a node message and a group's buffer
/// size is representable.
fn node_group<H: CHasher>(size: usize, count: usize) -> Option<(usize, StridedLayout, usize)> {
    let message = size.checked_mul(2)?.checked_add(POSITION_LEN)?;
    let layout = H::strided_layout(message)?;
    if layout.stride < message || count < layout.width.get() {
        return None;
    }
    let bytes = layout.width.get().checked_mul(layout.stride)?;
    Some((message, layout, bytes))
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

    fn leaf_digest(&self, pos: Position<F>, element: &[u8]) -> Self::Digest {
        (**self).leaf_digest(pos, element)
    }

    fn leaf_layout(&self, len: usize) -> Option<StridedLayout> {
        (**self).leaf_layout(len)
    }

    fn leaf_digests(
        &self,
        buffer: &mut [u8],
        stride: usize,
        len: usize,
        out: &mut [Self::Digest],
        position: impl Fn(usize) -> Position<F>,
    ) {
        (**self).leaf_digests(buffer, stride, len, out, position)
    }

    fn node_digests(&self, children: &mut [Self::Digest], position: impl Fn(usize) -> Position<F>) {
        (**self).node_digests(children, position)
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

/// A hasher that forwards the required and single-digest methods to `H` and keeps every batch
/// default, so it hashes leaves one at a time and nodes in pairs.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct Unbatched<H>(pub(crate) H);

#[cfg(test)]
impl<F: Family, H: Hasher<F>> Hasher<F> for Unbatched<H> {
    type Digest = H::Digest;

    fn hash(&self, parts: &[&[u8]]) -> Self::Digest {
        self.0.hash(parts)
    }

    fn root_bagging(&self) -> Bagging {
        self.0.root_bagging()
    }

    fn node_digest(
        &self,
        pos: Position<F>,
        left: &Self::Digest,
        right: &Self::Digest,
    ) -> Self::Digest {
        self.0.node_digest(pos, left, right)
    }

    fn node_digest_pair(
        &self,
        nodes: [(Position<F>, &Self::Digest, &Self::Digest); 2],
    ) -> (Self::Digest, Self::Digest) {
        self.0.node_digest_pair(nodes)
    }

    fn leaf_digest(&self, pos: Position<F>, element: &[u8]) -> Self::Digest {
        self.0.leaf_digest(pos, element)
    }
}

/// A SHA-256 hasher that reports a layout of `WIDTH` slots of `STRIDE` bytes for every message
/// of at most `LIMIT` bytes, whether or not the slots fit it, and keeps the default
/// [`CHasher::hash_strided`].
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Hinted<const WIDTH: usize, const STRIDE: usize, const LIMIT: usize>(
    commonware_cryptography::Sha256,
);

#[cfg(test)]
impl<const WIDTH: usize, const STRIDE: usize, const LIMIT: usize> CHasher
    for Hinted<WIDTH, STRIDE, LIMIT>
{
    type Digest = commonware_cryptography::sha256::Digest;

    fn hash(parts: &[&[u8]]) -> Self::Digest {
        commonware_cryptography::Sha256::hash(parts)
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        strategy: &impl commonware_parallel::Strategy,
    ) -> (Self::Digest, Self::Digest) {
        commonware_cryptography::Sha256::hash_pair(left, right, strategy)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        (len <= LIMIT).then(|| StridedLayout {
            stride: STRIDE,
            width: core::num::NonZeroUsize::new(WIDTH).expect("width is nonzero"),
        })
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    fn finalize(self) -> (Self, Self::Digest) {
        let (hasher, digest) = self.0.finalize();
        (Self(hasher), digest)
    }
}

/// Hints that fit every message of at most 128 bytes.
#[cfg(test)]
pub(crate) type Usable = Hinted<4, 256, 128>;

/// Hints whose slots are too small for any message.
#[cfg(test)]
pub(crate) type Cramped = Hinted<16, 1, { usize::MAX }>;

/// Hints whose group size is not representable.
#[cfg(test)]
pub(crate) type Oversized = Hinted<2, { usize::MAX / 2 + 1 }, { usize::MAX }>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{
        Bagging::{BackwardFold, ForwardFold},
        mmb,
        mmr::{self, Location, Position, StandardHasher as Standard},
    };
    use alloc::vec::Vec;
    use commonware_cryptography::{Hasher as CHasher, Sha256, sha256};

    /// Check [Hasher::leaf_digests] of `hasher` on `count` slots of `stride` bytes against
    /// [Hasher::leaf_digest] of each element, in `buffer` as left by an earlier call.
    fn check_leaf_digests<F: Family>(
        hasher: &impl Hasher<F, Digest = sha256::Digest>,
        buffer: &mut Vec<u8>,
        first: u64,
        count: usize,
        stride: usize,
        len: usize,
    ) {
        // Refill only the elements, so the scratch holds whatever an earlier call wrote there.
        buffer.resize(count * stride, 0xa5);
        for i in 0..count {
            let element = i * stride + POSITION_LEN;
            for (j, byte) in buffer[element..element + len].iter_mut().enumerate() {
                *byte = (i as u8).wrapping_mul(37) ^ (j as u8);
            }
        }
        let elements: Vec<Vec<u8>> = (0..count)
            .map(|i| buffer[i * stride + POSITION_LEN..][..len].to_vec())
            .collect();

        let position = |i: usize| super::Position::<F>::new(first + 3 * i as u64);
        let mut out = vec![sha256::Digest::EMPTY; count];
        hasher.leaf_digests(buffer, stride, len, &mut out, position);
        for (i, element) in elements.iter().enumerate() {
            let context = format!("count={count} stride={stride} len={len} leaf={i}");
            assert_eq!(
                out[i],
                hasher.leaf_digest(position(i), element),
                "{context}"
            );
            assert_eq!(
                &buffer[i * stride + POSITION_LEN..][..len],
                element,
                "{context}"
            );
        }
    }

    /// Check [Hasher::leaf_digests] of `hasher` across the SHA-256 padding boundaries, partial
    /// and whole groups, and strides with and without room for the padding.
    fn check_leaf_digests_shapes<F: Family>(hasher: &impl Hasher<F, Digest = sha256::Digest>) {
        let mut buffer = Vec::new();
        for len in [0, 1, 47, 48, 55, 56, 97, 103, 104, 111, 112, 200] {
            let slot = POSITION_LEN + len;
            let padded = (slot + 9).div_ceil(64) * 64;
            for stride in [slot, slot + 1, padded, padded + 5] {
                for count in [0, 1, 15, 16, 17, 31, 33] {
                    for first in [0, 5] {
                        check_leaf_digests::<F>(hasher, &mut buffer, first, count, stride, len);
                    }
                }
            }
        }
    }

    /// The standard leaf batch, the default one, and the standard one over hashers whose layouts
    /// are usable, too small, or of a size that is not representable all match
    /// [Hasher::leaf_digest].
    fn leaf_digests_match_leaf_digest<F: Family>() {
        let standard: Standard<Sha256> = Standard::new(ForwardFold);
        for len in [0, 47, 48, 103, 104, 200] {
            if let Some(layout) = Hasher::<F>::leaf_layout(&standard, len) {
                assert_eq!(layout.stride, (POSITION_LEN + len + 9).div_ceil(64) * 64);
            }
        }
        check_leaf_digests_shapes::<F>(&standard);
        check_leaf_digests_shapes::<F>(&Unbatched(standard));
        check_leaf_digests_shapes::<F>(&Standard::<Usable>::new(ForwardFold));
        check_leaf_digests_shapes::<F>(&Standard::<Cramped>::new(ForwardFold));
        check_leaf_digests_shapes::<F>(&Standard::<Oversized>::new(ForwardFold));
    }

    #[test]
    fn test_leaf_digests_match_leaf_digest_mmr() {
        leaf_digests_match_leaf_digest::<mmr::Family>();
    }

    #[test]
    fn test_leaf_digests_match_leaf_digest_mmb() {
        leaf_digests_match_leaf_digest::<mmb::Family>();
    }

    /// Check that [Hasher::node_digests] of `hasher` replaces the first half of `children` with
    /// the [Hasher::node_digest] of each pair, for odd and even counts on both sides of the batch
    /// widths.
    fn check_node_digests<F: Family, H: Hasher<F>>(hasher: &H, child: impl Fn(u8) -> H::Digest) {
        let position = |i: usize| super::Position::<F>::new(3 * i as u64 + 7);
        for len in [0, 1, 2, 3, 7, 8, 9, 30, 31, 32, 33, 34, 63, 64, 66, 130] {
            let mut children: Vec<_> = (0..len).map(|i| child(i as u8)).collect();
            let expected: Vec<_> = (0..len / 2)
                .map(|i| hasher.node_digest(position(i), &children[2 * i], &children[2 * i + 1]))
                .collect();
            hasher.node_digests(&mut children, position);
            assert!(children[..len / 2] == expected[..], "len={len}");
        }
    }

    /// The standard node batch, the default one, and the standard one over hashers whose layouts
    /// are usable, too small, or of a size that is not representable all match
    /// [Hasher::node_digest].
    fn node_digests_match_node_digest<F: Family>() {
        let standard: Standard<Sha256> = Standard::new(ForwardFold);
        let child = test_digest::<Sha256>;
        check_node_digests::<F, _>(&standard, child);
        check_node_digests::<F, _>(&Unbatched(standard), child);
        check_node_digests::<F, _>(&Standard::<Usable>::new(ForwardFold), child);
        check_node_digests::<F, _>(&Standard::<Cramped>::new(ForwardFold), child);
        check_node_digests::<F, _>(&Standard::<Oversized>::new(ForwardFold), child);
    }

    #[test]
    fn test_node_digests_match_node_digest_mmr() {
        node_digests_match_node_digest::<mmr::Family>();
    }

    #[test]
    fn test_node_digests_match_node_digest_mmb() {
        node_digests_match_node_digest::<mmb::Family>();
    }

    /// A digest whose byte view is 31, 32, or 33 bytes, while its fixed size is 32.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
    struct Ragged {
        bytes: [u8; 33],
        len: u8,
    }

    impl Ragged {
        /// The SHA-256 digest of `parts`, viewed as 31, 32, or 33 bytes by its first byte.
        fn hash(parts: &[&[u8]]) -> Self {
            let digest = Sha256::hash(parts);
            let mut bytes = [0xee; 33];
            bytes[..32].copy_from_slice(&digest);
            Self {
                bytes,
                len: 31 + digest[0] % 3,
            }
        }
    }

    impl AsRef<[u8]> for Ragged {
        fn as_ref(&self) -> &[u8] {
            &self.bytes[..self.len as usize]
        }
    }

    impl core::ops::Deref for Ragged {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            self.as_ref()
        }
    }

    impl core::fmt::Display for Ragged {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "{self:?}")
        }
    }

    impl FixedSize for Ragged {
        const SIZE: usize = 32;
    }

    impl commonware_codec::Write for Ragged {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            buf.put_slice(&self.bytes[..32]);
        }
    }

    impl commonware_codec::Read for Ragged {
        type Cfg = ();

        fn read_cfg(
            _: &mut impl commonware_codec::Buf,
            _: &(),
        ) -> Result<Self, commonware_codec::Error> {
            unimplemented!("never decoded")
        }
    }

    impl commonware_utils::Span for Ragged {}

    impl commonware_utils::Array for Ragged {}

    impl commonware_math::algebra::Random for Ragged {
        fn random(_: impl rand::CryptoRng) -> Self {
            Self::EMPTY
        }
    }

    impl Digest for Ragged {
        const EMPTY: Self = Self {
            bytes: [0; 33],
            len: 32,
        };
    }

    /// A hasher producing [Ragged] digests, with a layout for node messages of 32-byte children.
    #[derive(Debug, Default)]
    struct RaggedHasher;

    impl CHasher for RaggedHasher {
        type Digest = Ragged;

        fn hash(parts: &[&[u8]]) -> Ragged {
            Ragged::hash(parts)
        }

        fn hash_pair(
            left: &[&[u8]],
            right: &[&[u8]],
            _: &impl commonware_parallel::Strategy,
        ) -> (Ragged, Ragged) {
            (Ragged::hash(left), Ragged::hash(right))
        }

        fn strided_layout(len: usize) -> Option<StridedLayout> {
            Usable::strided_layout(len)
        }

        fn update(&mut self, _: &[u8]) -> &mut Self {
            unimplemented!("never streamed")
        }

        fn finalize(self) -> (Self, Ragged) {
            unimplemented!("never streamed")
        }
    }

    /// Children whose byte views differ from their fixed size, or vary, take the pairwise path
    /// wherever a group holds one, and the parents still match [Hasher::node_digest]. Children
    /// that are all 32 bytes take the group path.
    fn node_digests_ragged<F: Family>() {
        let ragged: Standard<RaggedHasher> = Standard::new(ForwardFold);
        check_node_digests::<F, _>(&ragged, |i| Ragged::hash(&[&[i]]));
        check_node_digests::<F, _>(&ragged, |i| Ragged {
            len: 33 - (i == 0) as u8,
            ..Ragged::hash(&[&[i]])
        });
        let whole = |i: u8| Ragged {
            len: 32,
            ..Ragged::hash(&[&[i]])
        };
        check_node_digests::<F, _>(&ragged, whole);
    }

    #[test]
    fn test_node_digests_ragged_mmr() {
        node_digests_ragged::<mmr::Family>();
    }

    #[test]
    fn test_node_digests_ragged_mmb() {
        node_digests_ragged::<mmb::Family>();
    }

    #[test]
    #[should_panic(expected = "does not fit a slot")]
    fn test_leaf_digests_rejects_short_stride() {
        let standard: Standard<Sha256> = Standard::new(ForwardFold);
        let mut buffer = [0u8; 2 * 40];
        let mut out = [sha256::Digest::EMPTY; 2];
        Hasher::<mmr::Family>::leaf_digests(&standard, &mut buffer, 40, 33, &mut out, |i| {
            Position::new(i as u64)
        });
    }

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
}

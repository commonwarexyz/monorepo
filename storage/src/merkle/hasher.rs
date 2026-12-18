//! Shared hasher trait and standard implementation for Merkle-family data structures.

use crate::merkle::{Bagging, Error, Family, Location, Position};
use commonware_cryptography::{Digest, Hasher as CHasher, StridedLayout};
use commonware_parallel::Sequential;
use commonware_utils::ByteArray;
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

/// Hash `nodes` using [`Hasher::node_digest_pair`] for pairs and [`Hasher::node_digest`] for
/// any odd tail.
fn node_digest_pairs<F: Family, H: Hasher<F>>(
    hasher: &H,
    nodes: &[(Position<F>, H::Digest, H::Digest)],
    out: &mut [H::Digest],
) {
    assert_eq!(nodes.len(), out.len());
    let (pairs, rem) = nodes.as_chunks::<2>();
    let (out_pairs, out_rem) = out.as_chunks_mut::<2>();
    for (pair, dst) in pairs.iter().zip(out_pairs) {
        let (left, right) = hasher.node_digest_pair([
            (pair[0].0, &pair[0].1, &pair[0].2),
            (pair[1].0, &pair[1].1, &pair[1].2),
        ]);
        *dst = [left, right];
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
        self.hash(&[
            &(*pos).to_be_bytes(),
            left.raw().as_ref(),
            right.raw().as_ref(),
        ])
    }

    /// Computes digests for two nodes at once.
    ///
    /// Must be equivalent to two [`node_digest`](Self::node_digest) calls.
    fn node_digest_pair(
        &self,
        nodes: [(Position<F>, &Self::Digest, &Self::Digest); 2],
    ) -> (Self::Digest, Self::Digest);

    /// How [`Self::node_digest_many`] hashes internal nodes together, or `None` when it hashes
    /// them in pairs with [`Self::node_digest_pair`].
    fn node_layout(&self) -> Option<StridedLayout> {
        None
    }

    /// Computes digests for a slice of nodes in order, writing each into `out`.
    ///
    /// Must be equivalent to calling [`Self::node_digest`] for each entry. The default
    /// implementation hashes adjacent pairs with [`Self::node_digest_pair`] and any odd tail with
    /// [`Self::node_digest`].
    ///
    /// # Panics
    ///
    /// Panics if `nodes.len() != out.len()`.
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

    /// How [`Self::leaf_digests`] hashes leaves with `len`-byte elements together, or `None` when
    /// it hashes them one at a time with [`Self::leaf_digest`].
    ///
    /// The layout's stride is the smallest slot that takes the batch path, counting the 8 bytes
    /// ahead of the element. It is at least `8 + len`, `min_width` is at most `width`, and
    /// `width * stride` is at most `isize::MAX`.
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
            &[
                &(*left_pos).to_be_bytes(),
                left_left.raw().as_ref(),
                left_right.raw().as_ref(),
            ],
            &[
                &(*right_pos).to_be_bytes(),
                right_left.raw().as_ref(),
                right_right.raw().as_ref(),
            ],
            &Sequential,
        )
    }

    fn node_layout(&self) -> Option<StridedLayout> {
        // A node hashes its children's raw bytes. Their codec can include extra framing.
        let child = <H::Digest as Digest>::Raw::LEN;
        let message = POSITION_LEN.checked_add(child.checked_mul(2)?)?;
        H::strided_pair_layout(message)
    }

    /// Hash groups of up to `layout.width()` nodes with [`CHasher::hash_strided`].
    /// Short tails use [`Hasher::node_digest_pair`] and a single hash for any odd node.
    fn node_digest_many(
        &self,
        nodes: &[(Position<F>, Self::Digest, Self::Digest)],
        out: &mut [Self::Digest],
    ) {
        assert_eq!(nodes.len(), out.len());
        let Some(layout) = <Self as Hasher<F>>::node_layout(self) else {
            node_digest_pairs(self, nodes, out);
            return;
        };
        let width = layout.width().get();
        let min_width = layout.min_width().get();
        if nodes.len() < min_width {
            node_digest_pairs(self, nodes, out);
            return;
        }

        let digest_len = <H::Digest as Digest>::Raw::LEN;
        let message_len = POSITION_LEN + 2 * digest_len;
        let stride = layout.stride();
        let group_bytes = width * stride;

        // Hold a full group of 32 BLAKE3 nodes or 16 padded SHA-256 nodes on the stack.
        const STACK_BYTES: usize = 32 * (POSITION_LEN + 2 * 32);
        let mut stack_buf = [0u8; STACK_BYTES];
        let mut heap_buf = alloc::vec::Vec::new();
        let buf: &mut [u8] = if group_bytes <= STACK_BYTES {
            &mut stack_buf[..group_bytes]
        } else {
            heap_buf.resize(group_bytes, 0);
            &mut heap_buf
        };

        for (node_chunk, out_chunk) in nodes.chunks(width).zip(out.chunks_mut(width)) {
            if node_chunk.len() < min_width {
                node_digest_pairs(self, node_chunk, out_chunk);
                continue;
            }

            // Pack the same position and child bytes as the scalar path.
            let active = &mut buf[..node_chunk.len() * stride];
            for (slot, (pos, left, right)) in active.chunks_exact_mut(stride).zip(node_chunk) {
                slot[..POSITION_LEN].copy_from_slice(&(*pos).to_be_bytes());
                slot[POSITION_LEN..POSITION_LEN + digest_len].copy_from_slice(left.raw().as_ref());
                slot[POSITION_LEN + digest_len..message_len].copy_from_slice(right.raw().as_ref());
            }
            H::hash_strided(active, stride, message_len, out_chunk);
        }
    }

    fn leaf_layout(&self, len: usize) -> Option<StridedLayout> {
        H::strided_layout(POSITION_LEN.checked_add(len)?)
    }

    /// Leaves hash together through [`CHasher::hash_strided`] when `H` has a layout for them and
    /// the slots fit it. The position goes in the 8 bytes ahead of each element, so each slot
    /// starts with the message [`Hasher::leaf_digest`] hashes. Any trailing partial group shorter
    /// than `layout.min_width()`, or any call whose slots do not fit the layout, hashes each leaf
    /// with [`Hasher::leaf_digest`].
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
        let wide = H::strided_layout(message)
            .filter(|layout| stride >= layout.stride())
            .map_or(0, |layout| {
                let width = layout.width().get();
                let rem = out.len() % width;
                if rem >= layout.min_width().get() {
                    out.len()
                } else {
                    out.len() - rem
                }
            });
        if wide > 0 {
            let active = &mut buffer[..wide * stride];
            for (i, slot) in active.chunks_exact_mut(stride).enumerate() {
                slot[..POSITION_LEN].copy_from_slice(&(*position(i)).to_be_bytes());
            }
            H::hash_strided(active, stride, message, &mut out[..wide]);
        }
        for (i, digest) in out.iter_mut().enumerate().skip(wide) {
            let element = i * stride + POSITION_LEN;
            *digest = <Self as Hasher<F>>::leaf_digest(
                self,
                position(i),
                &buffer[element..element + len],
            );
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

    fn node_layout(&self) -> Option<StridedLayout> {
        (**self).node_layout()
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
        (**self).leaf_digests(buffer, stride, len, out, position);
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

#[cfg(test)]
std::thread_local! {
    /// The slots this thread has passed to [`CHasher::hash_strided`] of a [Hinted] hasher.
    pub(crate) static HINTED_SLOTS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// The pairs this thread has passed to [`CHasher::hash_pair`] of a [Hinted] hasher.
    pub(crate) static HINTED_PAIRS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A SHA-256 hasher that reports a layout of `WIDTH` slots (minimum batch `MIN_WIDTH`) of
/// `STRIDE` bytes for every message of at most `LIMIT` bytes, counting calls in [HINTED_SLOTS]
/// and [HINTED_PAIRS]. `STRIDE` must be at least `LIMIT` and `1 <= MIN_WIDTH <= WIDTH`.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Hinted<
    const WIDTH: usize,
    const MIN_WIDTH: usize,
    const STRIDE: usize,
    const LIMIT: usize,
>(commonware_cryptography::Sha256);

#[cfg(test)]
impl<const WIDTH: usize, const MIN_WIDTH: usize, const STRIDE: usize, const LIMIT: usize> CHasher
    for Hinted<WIDTH, MIN_WIDTH, STRIDE, LIMIT>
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
        HINTED_PAIRS.with(|pairs| pairs.set(pairs.get() + 1));
        commonware_cryptography::Sha256::hash_pair(left, right, strategy)
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        (len <= LIMIT).then(|| {
            StridedLayout::new(
                STRIDE,
                core::num::NonZeroUsize::new(WIDTH).expect("width is nonzero"),
                core::num::NonZeroUsize::new(MIN_WIDTH).expect("min_width is nonzero"),
            )
        })
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Self::Digest]) {
        HINTED_SLOTS.with(|slots| slots.set(slots.get() + out.len()));
        commonware_cryptography::Sha256::hash_strided(buffer, stride, len, out);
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

/// Hints that fit every message of at most 128 bytes (4 slots, minimum batch 2, stride 256).
#[cfg(test)]
pub(crate) type Usable = Hinted<4, 2, 256, 128>;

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
    /// and whole groups, and strides with and without room for the padding or the layout.
    fn check_leaf_digests_shapes<F: Family>(hasher: &impl Hasher<F, Digest = sha256::Digest>) {
        let mut buffer = Vec::new();
        for len in [0, 1, 47, 48, 55, 56, 97, 103, 104, 111, 112, 200] {
            let slot = POSITION_LEN + len;
            let padded = (slot + 9).div_ceil(64) * 64;
            let layout = hasher.leaf_layout(len).map(StridedLayout::stride);
            for stride in [slot, slot + 1, padded, padded + 5]
                .into_iter()
                .chain(layout)
            {
                for count in [0, 1, 15, 16, 17, 31, 33] {
                    for first in [0, 5] {
                        check_leaf_digests::<F>(hasher, &mut buffer, first, count, stride, len);
                    }
                }
            }
        }
    }

    /// The standard leaf batch, the default one, and the standard one over a hinted layout all
    /// match [Hasher::leaf_digest].
    fn leaf_digests_match_leaf_digest<F: Family>() {
        let standard: Standard<Sha256> = Standard::new(ForwardFold);
        for len in [0, 47, 48, 103, 104, 200] {
            if let Some(layout) = Hasher::<F>::leaf_layout(&standard, len) {
                assert_eq!(layout.stride(), (POSITION_LEN + len + 9).div_ceil(64) * 64);
            }
        }
        check_leaf_digests_shapes::<F>(&standard);
        check_leaf_digests_shapes::<F>(&Unbatched(standard));
        check_leaf_digests_shapes::<F>(&Standard::<Usable>::new(ForwardFold));
    }

    #[test]
    fn test_leaf_digests_match_leaf_digest_mmr() {
        leaf_digests_match_leaf_digest::<mmr::Family>();
    }

    #[test]
    fn test_leaf_digests_match_leaf_digest_mmb() {
        leaf_digests_match_leaf_digest::<mmb::Family>();
    }

    /// [Standard] passes leaves to [`CHasher::hash_strided`] exactly when its hasher has a layout
    /// for them, the slots fit its stride, and the leading groups meet `min_width`.
    fn leaf_digests_follow_layout<F: Family>() {
        let usable: Standard<Usable> = Standard::new(ForwardFold);
        let mut buffer = Vec::new();

        // Elements of 100 bytes make messages of 108, within the hints' 128, so their layout has
        // width 4, min_width 2, stride 256. Elements of 121 make messages past 128.
        for (len, stride, count, strided) in [
            (100, 255, 6, 0),
            (100, 256, 1, 0),
            (100, 256, 2, 2),
            (100, 256, 5, 4),
            (100, 256, 6, 6),
            (100, 300, 6, 6),
            (121, 300, 6, 0),
        ] {
            HINTED_SLOTS.with(|slots| slots.set(0));
            check_leaf_digests::<F>(&usable, &mut buffer, 0, count, stride, len);
            let slots = HINTED_SLOTS.with(core::cell::Cell::get);
            assert_eq!(slots, strided, "len={len} stride={stride} count={count}");
        }
    }

    #[test]
    fn test_leaf_digests_follow_layout_mmr() {
        leaf_digests_follow_layout::<mmr::Family>();
    }

    #[test]
    fn test_leaf_digests_follow_layout_mmb() {
        leaf_digests_follow_layout::<mmb::Family>();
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

    /// Check [Hasher::node_digest_many] against [Hasher::node_digest] across counts 0..=35.
    fn check_node_digest_many<F: Family>(hasher: &impl Hasher<F, Digest = sha256::Digest>) {
        for count in 0..=35usize {
            let nodes: Vec<_> = (0..count)
                .map(|i| {
                    (
                        super::Position::<F>::new(i as u64 * 3 + 2),
                        test_digest::<Sha256>(i as u8),
                        test_digest::<Sha256>(i as u8 ^ 0x55),
                    )
                })
                .collect();
            let mut got = vec![sha256::Digest::EMPTY; count];
            hasher.node_digest_many(&nodes, &mut got);
            for (i, &(pos, left, right)) in nodes.iter().enumerate() {
                assert_eq!(
                    got[i],
                    hasher.node_digest(pos, &left, &right),
                    "count={count} node={i}"
                );
            }
        }
    }

    /// [Hasher::node_digest_many] matches [Hasher::node_digest] for the standard, default,
    /// stack-buffered hinted, and heap-buffered hinted hashers, and through `&T` forwarding.
    fn node_digest_many_matches_single<F: Family>() {
        let standard: Standard<Sha256> = Standard::new(ForwardFold);
        check_node_digest_many::<F>(&standard);
        check_node_digest_many::<F>(&&standard);
        check_node_digest_many::<F>(&Unbatched(standard));
        check_node_digest_many::<F>(&Standard::<Usable>::new(ForwardFold));
        // Wide layout exceeding the 2048-byte stack buffer (16 * 256 = 4096 bytes).
        check_node_digest_many::<F>(&Standard::<Hinted<16, 3, 256, 128>>::new(ForwardFold));
    }

    #[test]
    fn test_node_digest_many_matches_single_mmr() {
        node_digest_many_matches_single::<mmr::Family>();
    }

    #[test]
    fn test_node_digest_many_matches_single_mmb() {
        node_digest_many_matches_single::<mmb::Family>();
    }

    /// [Standard::node_digest_many] sends chunks meeting `min_width` to [`CHasher::hash_strided`]
    /// and routes smaller tails to [`Hasher::node_digest_pair`].
    fn node_digest_many_follows_layout<F: Family>() {
        let hasher: Standard<Hinted<4, 3, 128, 128>> = Standard::new(ForwardFold);
        assert_eq!(
            Hasher::<F>::node_layout(&hasher),
            Some(StridedLayout::new(
                128,
                core::num::NonZeroUsize::new(4).unwrap(),
                core::num::NonZeroUsize::new(3).unwrap(),
            ))
        );
        assert_eq!(
            Hasher::<F>::node_layout(&&hasher),
            Hasher::<F>::node_layout(&hasher)
        );

        for (count, expected_slots, expected_pairs) in [
            (0, 0, 0),
            (1, 0, 0),
            (2, 0, 1),
            (3, 3, 0),
            (4, 4, 0),
            (5, 4, 0),
            (6, 4, 1),
            (7, 7, 0),
            (10, 8, 1),
        ] {
            let nodes: Vec<_> = (0..count)
                .map(|i| {
                    (
                        super::Position::<F>::new(i as u64 + 2),
                        test_digest::<Sha256>(i as u8),
                        test_digest::<Sha256>(i as u8 ^ 0x33),
                    )
                })
                .collect();
            let mut out = vec![sha256::Digest::EMPTY; count];
            HINTED_SLOTS.with(|s| s.set(0));
            HINTED_PAIRS.with(|p| p.set(0));
            hasher.node_digest_many(&nodes, &mut out);
            assert_eq!(
                HINTED_SLOTS.with(core::cell::Cell::get),
                expected_slots,
                "count={count}"
            );
            assert_eq!(
                HINTED_PAIRS.with(core::cell::Cell::get),
                expected_pairs,
                "count={count}"
            );
            for (i, &(pos, left, right)) in nodes.iter().enumerate() {
                assert_eq!(out[i], hasher.node_digest(pos, &left, &right));
            }
        }
    }

    #[test]
    fn test_node_digest_many_follows_layout_mmr() {
        node_digest_many_follows_layout::<mmr::Family>();
    }

    #[test]
    fn test_node_digest_many_follows_layout_mmb() {
        node_digest_many_follows_layout::<mmb::Family>();
    }

    #[test]
    #[should_panic]
    fn test_node_digest_many_rejects_mismatched_out() {
        let standard: Standard<Sha256> = Standard::new(ForwardFold);
        let nodes = [(
            Position::new(2),
            test_digest::<Sha256>(1),
            test_digest::<Sha256>(2),
        )];
        let mut out = [];
        Hasher::<mmr::Family>::node_digest_many(&standard, &nodes, &mut out);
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

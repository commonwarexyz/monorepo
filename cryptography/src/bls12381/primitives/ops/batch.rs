//! Batch verification for BLS12-381 signatures.
//!
//! This module provides batch verification functions that ensure each independently supplied
//! signature claim is valid. Multi-term aggregate claims are verified atomically.
//! Use [`aggregate`](super::aggregate) when only the combined aggregate must be valid.
//!
//! # How It Works
//!
//! These functions apply random scalar weights to each signature before internally performing
//! [`aggregate`](super::aggregate) verification. Without weights, an attacker could forge invalid
//! signatures that cancel out when aggregated (e.g., one signature "too high" and another "too low"
//! by the same amount). With random weights `r_i`, the errors must satisfy `sum(r_i * err_i) = 0`,
//! which an attacker cannot arrange without predicting the weights. The soundness error is at most
//! `2^-128` per check.
use super::{
    super::{Error, group::SmallScalar, variant::Variant},
    hash_with_namespace,
};
use crate::bisect_ranges;
#[stability(ALPHA)]
use ahash::RandomState;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
#[stability(ALPHA)]
use commonware_codec::FixedSize;
use commonware_macros::stability;
#[stability(ALPHA)]
use commonware_math::algebra::Additive;
use commonware_math::algebra::Space;
use commonware_parallel::Strategy;
use commonware_utils::iter::NonEmpty;
use core::num::NonZeroUsize;
#[stability(ALPHA)]
use core::{cmp::Ordering, ops::Range};
#[stability(ALPHA)]
use hashbrown::HashMap;
use rand_core::CryptoRng;

/// Segment tree for batch verification bisection.
///
/// Stores aggregated (public_key, signature) sums at each node, enabling O(log k)
/// identification of k invalid signatures. Uses 1-indexed array layout:
///
/// ```text
///            [1]           <- root covers [0, 4)
///           /   \
///        [2]     [3]       <- cover [0, 2) and [2, 4)
///        / \     / \
///      [4] [5] [6] [7]     <- leaves cover [0,1), [1,2), [2,3), [3,4)
/// ```
///
/// Node `i` has children at `2i` (left) and `2i+1` (right).
struct SegmentTree<V: Variant> {
    len: usize,
    tree: Vec<Option<(V::Public, V::Signature)>>,
}

impl<V: Variant> SegmentTree<V> {
    /// Build segment tree from leaves in O(n) time.
    fn build(leaves: &[(V::Public, V::Signature)]) -> Self {
        let len = leaves.len();
        if len == 0 {
            return Self {
                len,
                tree: Vec::new(),
            };
        }

        // 4n allocation safely handles all tree sizes (non-power-of-2 included).
        let mut tree = vec![None; 4 * len];

        // Iterative post-order traversal: visit children before parent.
        // `children_built` tracks whether we've already processed children.
        let mut stack = vec![(1usize, 0usize, len, false)];
        while let Some((node, start, end, children_built)) = stack.pop() {
            if end - start == 1 {
                tree[node] = Some(leaves[start]);
            } else if !children_built {
                // First visit: descend into children, revisit this node after.
                let mid = start + (end - start) / 2;
                stack.push((node, start, end, true));
                stack.push((2 * node + 1, mid, end, false));
                stack.push((2 * node, start, mid, false));
            } else {
                // Second visit: combine children.
                let left = tree[2 * node].expect("left child built");
                let right = tree[2 * node + 1].expect("right child built");
                tree[node] = Some((left.0 + &right.0, left.1 + &right.1));
            }
        }

        Self { len, tree }
    }

    /// Returns indices of invalid leaves, in ascending order, by bisecting into failing
    /// subtrees.
    ///
    /// If `root_invalid` is true, skips verifying the root node (useful when
    /// caller has already verified the aggregate is invalid).
    fn verify(&self, hm: &V::Signature, root_invalid: bool) -> Vec<usize> {
        bisect_ranges(self.len, root_invalid, |node, _| {
            let (pk, sig) = self.tree[node].expect("node exists");
            V::verify(&pk, hm, &sig).is_ok()
        })
        .collect()
    }
}

/// Draws one random 128-bit scalar per entry (sufficient for batch verification security).
fn random_scalars(rng: &mut impl CryptoRng, len: usize) -> Vec<SmallScalar> {
    (0..len).map(|_| SmallScalar::random(&mut *rng)).collect()
}

/// Find the indices of invalid entries, in ascending order, by bisecting each batch the strategy
/// splits the entries into.
///
/// The aggregate of all entries must have already failed verification.
fn bisect<V: Variant>(
    entries: &[(V::Public, V::Signature)],
    hm: &V::Signature,
    strategy: &impl Strategy,
) -> Vec<usize> {
    if entries.is_empty() {
        return Vec::new();
    }

    // A whole-input batch's root is the aggregate the caller already found invalid, so it skips
    // verifying that root. A split batch's root may be valid, so every split batch verifies its
    // own. Batches cover ascending ranges in order, so concatenating their ascending indices
    // needs no sort.
    strategy.run_batches(entries.len(), NonZeroUsize::MIN, 1, |batches| {
        let root_invalid = batches.is_whole();
        batches
            .map_collect_vec(
                |ranges| ranges,
                |range| {
                    let offset = range.start;
                    SegmentTree::<V>::build(&entries[range])
                        .verify(hm, root_invalid)
                        .into_iter()
                        .map(|index| offset + index)
                        .collect::<Vec<_>>()
                },
            )
            .into_iter()
            .flatten()
            .collect()
    })
}

/// Verifies multiple signatures over the same message from different public keys,
/// ensuring each individual signature is valid.
///
/// Returns the indices of any invalid signatures found.
///
/// # Performance
///
/// Uses MSM (multi-scalar multiplication) for efficient batch verification. The pk and sig
/// MSMs are computed in parallel when possible. Uses bisection to identify which signatures
/// are invalid (only when the batch fails). In the worst case, bisection can require more
/// verifications than checking each signature individually. If an invalid signer is detected,
/// consider blocking them from participating in future batches to better amortize the cost.
///
/// # Warning
///
/// This function assumes a group check was already performed on each public key
/// and signature. Duplicate public keys are safe because random scalar weights
/// ensure each (public key, signature) pair is verified independently.
pub fn verify_same_message<R, V, I>(
    rng: &mut R,
    namespace: &[u8],
    message: &[u8],
    entries: NonEmpty<I>,
    par: &impl Strategy,
) -> Vec<usize>
where
    R: CryptoRng,
    V: Variant,
    I: Iterator<Item = (V::Public, V::Signature)>,
{
    // Every entry signs the same message, so hash it once for the shared pairing input.
    let hm = hash_with_namespace::<V>(V::MESSAGE, namespace, message);

    // Extract pks and sigs for MSM.
    let (pks, sigs) = entries.into_iter().collect::<(Vec<_>, Vec<_>)>();

    let scalars = random_scalars(rng, pks.len());

    // Compute MSMs for pk and sig in parallel using 128-bit scalars.
    let (sum_pk, sum_sig) = par.join(
        || V::Public::msm(&pks, &scalars, par),
        || V::Signature::msm(&sigs, &scalars, par),
    );

    // Fast path: if all signatures are valid, return empty
    if V::verify(&sum_pk, &hm, &sum_sig).is_ok() {
        return Vec::new();
    }

    // Slow path: bisection to find invalid signatures
    // Pre-compute individual weighted values for bisection
    let weighted_entries = par.map_collect_vec(
        scalars.iter().zip(pks.iter().zip(sigs.iter())),
        |(s, (&pk, &sig))| (pk * s, sig * s),
    );
    bisect::<V>(&weighted_entries, &hm, par)
}

/// A public key and the namespaced message it signed.
#[stability(ALPHA)]
#[derive(Clone, Debug)]
pub struct Term<'a, V: Variant> {
    /// Public key of the signer.
    pub public: V::Public,
    /// Namespace the message was signed under.
    pub namespace: &'a [u8],
    /// Signed message.
    pub message: &'a [u8],
}

/// A signature over one or more [`Term`]s.
///
/// A claim with one term is an ordinary signature. A claim with multiple terms is an aggregate
/// signature, such as a quorum certificate over distinct votes, and is accepted or rejected as a
/// unit.
#[stability(ALPHA)]
#[derive(Clone, Copy, Debug)]
pub struct Claim<'a, V: Variant> {
    /// Signature, or aggregate signature, over every term.
    pub signature: V::Signature,
    /// Terms the signature covers.
    pub terms: &'a [Term<'a, V>],
}

/// Verifies independently supplied claims and returns the indices of invalid claims, in
/// ascending order.
///
/// Claims are randomly scaled so invalid signatures cannot cancel across claims. A claim is
/// structurally invalid, and reported without entering the batch, if it has no terms or one of its
/// public keys is zero or repeated. Message groups whose public keys sum to zero contribute
/// nothing to the pairing equation and are dropped; a claim whose groups all cancel is settled
/// without a pairing and is valid iff its signature is zero, while a claim with remaining groups
/// and a zero signature is invalid.
///
/// # Performance
///
/// Pairing terms are grouped by common messages or common public keys, whichever requires fewer
/// pairings. If the batch fails, bisection isolates the invalid claims and reuses the batch's
/// scalars for multi-claim ranges. Singletons use the original unscaled equation.
/// When many claims are invalid, bisection can cost more than verifying each claim separately.
/// Bound the batch size or exclude peers that submit invalid claims from subsequent batches.
///
/// # Warning
///
/// This function assumes every public key and signature was group-checked while decoding, and
/// that public keys signing the same message are bound to their owners, such as by verified
/// proofs of possession or a trusted threshold sharing.
///
/// [`CoreAggregateVerify`] rejects the aggregate if the public keys for any message
/// sum to zero. This function allows cancellation because subtracting verified signatures
/// from a valid aggregate can leave just such a group. Even with proofs of possession,
/// the aggregate cannot establish whether anyone in that group signed its message.
///
/// [`CoreAggregateVerify`]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature-07#section-2.9
#[stability(ALPHA)]
pub fn verify_claims<R, V>(
    rng: &mut R,
    claims: &[Claim<'_, V>],
    strategy: &impl Strategy,
) -> Vec<usize>
where
    R: CryptoRng,
    V: Variant,
{
    let (indexed, mut invalid) = IndexedClaims::prepare(claims, strategy);
    if indexed.signatures.is_empty() {
        return invalid;
    }

    // Assign weights in pending claim order, independent of the execution strategy.
    let scalars = if indexed.signatures.len() == 1 {
        Vec::new()
    } else {
        random_scalars(rng, indexed.signatures.len())
    };
    let failed = indexed.verify(&scalars, strategy);
    invalid.extend(failed.into_iter().map(|position| indexed.indices[position]));
    invalid.sort_unstable();
    invalid
}

/// Pending claims with public keys and messages replaced by dense indices into shared tables.
///
/// A pairing product over a range of claims can group its terms two ways: by public key, with
/// one pairing `e(pk, sum of r_i * H(m_i))` per distinct key, or by message, with one pairing
/// `e(sum of r_i * pk_i, H(m))` per distinct message. Claim `i` owns
/// `groups[group_offsets[i]..group_offsets[i + 1]]`, and message group `g` owns the signer key
/// indices `group_publics[group_public_offsets[g]..group_public_offsets[g + 1]]`. Both groupings
/// therefore scale at most one point per `(claim, message group)`.
///
/// Each distinct key has one slot in `publics`. Indexing hashes the key on every lookup.
/// Bisection uses only the indices in `group_publics`, excluding rejected and cancelled terms.
#[stability(ALPHA)]
struct IndexedClaims<V: Variant> {
    /// Input index of each pending claim.
    indices: Vec<usize>,
    /// Interned public keys (may include keys whose claims or groups were dropped).
    publics: Vec<V::Public>,
    /// Hashes of the distinct active messages.
    hms: Vec<V::Signature>,
    /// Signature of each pending claim.
    signatures: Vec<V::Signature>,
    /// Non-zero `(message_index, summed_public_key)` groups.
    groups: Vec<(usize, V::Public)>,
    group_offsets: Vec<usize>,
    /// Public key indices contributing to each message group.
    group_publics: Vec<usize>,
    group_public_offsets: Vec<usize>,
}

/// Grouping chosen on a tie between distinct public keys and distinct messages: prefer the side
/// whose scaled points live in the smaller, cheaper group (G1).
#[stability(ALPHA)]
const fn tie_grouping<V: Variant>() -> Grouping {
    if V::Public::SIZE <= V::Signature::SIZE {
        Grouping::ByMessage
    } else {
        Grouping::ByPublic
    }
}

/// Groups `(bucket, point, scalar)` entries by `bucket`, skips empty buckets, and reduces each
/// non-empty bucket with a single multiplication (len 1) or MSM (len > 1) concurrently with
/// `signatures`'s MSM.
#[stability(ALPHA)]
fn reduce_buckets<K, G, S>(
    keys: &[K],
    entries: impl IntoIterator<Item = (usize, G, SmallScalar)>,
    signatures: &[S],
    scalars: &[SmallScalar],
    strategy: &impl Strategy,
) -> (S, Vec<K>, Vec<G>)
where
    K: Copy + Send + Sync,
    G: Space<SmallScalar> + Copy,
    S: Space<SmallScalar> + Copy,
{
    let mut buckets: Vec<(Vec<G>, Vec<SmallScalar>)> =
        (0..keys.len()).map(|_| (Vec::new(), Vec::new())).collect();
    for (bucket, point, scalar) in entries {
        buckets[bucket].0.push(point);
        buckets[bucket].1.push(scalar);
    }
    let active: Vec<(K, Vec<G>, Vec<SmallScalar>)> = keys
        .iter()
        .copied()
        .zip(buckets)
        .filter(|(_, (points, _))| !points.is_empty())
        .map(|(key, (points, bucket_scalars))| (key, points, bucket_scalars))
        .collect();
    let (combined, reduced) = strategy.join(
        || S::msm(signatures, scalars, strategy),
        || {
            strategy.map_collect_vec(active, |(key, points, bucket_scalars)| {
                let point = if points.len() == 1 {
                    points[0] * &bucket_scalars[0]
                } else {
                    G::msm(&points, &bucket_scalars, strategy)
                };
                (key, point)
            })
        },
    );
    let (active_keys, reduced_points) = reduced.into_iter().unzip();
    (combined, active_keys, reduced_points)
}

/// Reusable mutable caches and dense index scratch shared across verification checks.
#[stability(ALPHA)]
struct VerifyState<V: Variant> {
    weights: Weights<V>,
    scratch: DenseMap,
}

#[stability(ALPHA)]
impl<V: Variant> VerifyState<V> {
    fn new(key_bound: usize) -> Self {
        Self {
            weights: Weights {
                by_public: Scaled::default(),
                by_message: Scaled::default(),
            },
            scratch: DenseMap::new(key_bound),
        }
    }
}

#[stability(ALPHA)]
impl<V: Variant> IndexedClaims<V> {
    /// Indexes signing keys and hashes each distinct active message to the group once.
    ///
    /// Returns the indexed pending claims together with the indices of structurally invalid claims
    /// (and cancelled claims with non-zero signatures).
    fn prepare(claims: &[Claim<'_, V>], strategy: &impl Strategy) -> (Self, Vec<usize>) {
        // Claims can borrow the same terms. Reserve for a typical roster and grow
        // the signer index only as validated groups are retained.
        let public_bound = claims
            .iter()
            .map(|claim| claim.terms.len())
            .fold(claims.len(), usize::max);

        let mut invalid = Vec::new();
        let mut indices = Vec::with_capacity(claims.len());
        let mut signatures = Vec::with_capacity(claims.len());
        let mut message_indices: HashMap<(&[u8], &[u8]), usize, RandomState> =
            HashMap::with_capacity_and_hasher(claims.len(), RandomState::default());
        let mut messages: Vec<(&[u8], &[u8])> = Vec::with_capacity(claims.len());
        let mut public_indices: HashMap<V::Public, usize, RandomState> =
            HashMap::with_capacity_and_hasher(public_bound, RandomState::default());
        let mut publics = Vec::with_capacity(public_bound);
        let mut public_seen = Vec::with_capacity(public_bound);
        let mut groups = Vec::with_capacity(claims.len());
        let mut group_offsets = Vec::with_capacity(claims.len() + 1);
        let mut group_publics = Vec::with_capacity(claims.len());
        let mut group_public_offsets = Vec::with_capacity(claims.len() + 1);
        group_offsets.push(0);
        group_public_offsets.push(0);

        // Reusable scratch for multi-term claims.
        let mut scratch_pks: Vec<(usize, usize)> = Vec::new();
        let mut scratch_groups = Vec::new();

        for (index, claim) in claims.iter().enumerate() {
            match claim.terms {
                [] => invalid.push(index),
                // Fast path for single-term claims: no duplicate set, clone, or sort.
                [term] => {
                    if claim.signature == V::Signature::zero() || term.public == V::Public::zero() {
                        invalid.push(index);
                        continue;
                    }
                    let public = *public_indices.entry(term.public).or_insert_with(|| {
                        let id = publics.len();
                        publics.push(term.public);
                        public_seen.push(0);
                        id
                    });
                    let key = (term.namespace, term.message);
                    let message = *message_indices.entry(key).or_insert_with(|| {
                        messages.push(key);
                        messages.len() - 1
                    });
                    groups.push((message, term.public));
                    group_publics.push(public);
                    group_public_offsets.push(group_publics.len());
                    group_offsets.push(groups.len());
                    signatures.push(claim.signature);
                    indices.push(index);
                }
                terms => {
                    // Zero marks unseen keys. Each claim gets a fresh nonzero stamp.
                    let stamp = index + 1;
                    scratch_pks.clear();
                    scratch_pks.reserve(terms.len());
                    let mut structurally_valid = true;
                    for (term_idx, term) in terms.iter().enumerate() {
                        if term.public == V::Public::zero() {
                            structurally_valid = false;
                            break;
                        }
                        let pk_idx = *public_indices.entry(term.public).or_insert_with(|| {
                            let id = publics.len();
                            publics.push(term.public);
                            public_seen.push(0);
                            id
                        });
                        if public_seen[pk_idx] == stamp {
                            structurally_valid = false;
                            break;
                        }
                        public_seen[pk_idx] = stamp;
                        scratch_pks.push((term_idx, pk_idx));
                    }
                    if !structurally_valid {
                        invalid.push(index);
                        continue;
                    }

                    // Each run signs one exact (namespace, message) pair. Its keys
                    // can be summed before pairing with the shared message hash.
                    scratch_pks.sort_unstable_by(|&(left, _), &(right, _)| {
                        (terms[left].namespace, terms[left].message)
                            .cmp(&(terms[right].namespace, terms[right].message))
                    });

                    scratch_groups.clear();
                    let mut run_start = 0;
                    while run_start < scratch_pks.len() {
                        let first = &terms[scratch_pks[run_start].0];
                        let key = (first.namespace, first.message);
                        let mut sum = publics[scratch_pks[run_start].1];
                        let mut run_end = run_start + 1;
                        while run_end < scratch_pks.len() {
                            let next = &terms[scratch_pks[run_end].0];
                            if (next.namespace, next.message) != key {
                                break;
                            }
                            sum += &publics[scratch_pks[run_end].1];
                            run_end += 1;
                        }
                        if sum != V::Public::zero() {
                            scratch_groups.push((key.0, key.1, sum, run_start..run_end));
                        }
                        run_start = run_end;
                    }

                    // If all groups cancel, only an identity remainder can match.
                    if scratch_groups.is_empty() {
                        if claim.signature != V::Signature::zero() {
                            invalid.push(index);
                        }
                        continue;
                    }
                    if claim.signature == V::Signature::zero() {
                        invalid.push(index);
                        continue;
                    }

                    for &(namespace, message, sum, ref run) in &scratch_groups {
                        let key = (namespace, message);
                        let msg_idx = *message_indices.entry(key).or_insert_with(|| {
                            messages.push(key);
                            messages.len() - 1
                        });
                        groups.push((msg_idx, sum));
                        group_publics.extend(scratch_pks[run.clone()].iter().map(|&(_, pk)| pk));
                        group_public_offsets.push(group_publics.len());
                    }
                    group_offsets.push(groups.len());
                    signatures.push(claim.signature);
                    indices.push(index);
                }
            }
        }

        let hms = strategy.map_collect_vec(&messages, |(namespace, message)| {
            hash_with_namespace::<V>(V::MESSAGE, namespace, message)
        });
        (
            Self {
                indices,
                publics,
                hms,
                signatures,
                groups,
                group_offsets,
                group_publics,
                group_public_offsets,
            },
            invalid,
        )
    }

    /// A singleton needs no randomization. In particular a zero batch weight
    /// would otherwise turn a valid signature into a rejected identity.
    fn verify_one(&self, index: usize, strategy: &impl Strategy) -> bool {
        let groups = &self.groups[self.group_offsets[index]..self.group_offsets[index + 1]];
        let (publics, hms): (Vec<_>, Vec<_>) = groups
            .iter()
            .map(|&(message, public)| (public, self.hms[message]))
            .unzip();
        V::verify_pairing_product(&publics, &hms, &self.signatures[index], strategy).is_ok()
    }

    /// Verifies the claims and returns the positions of invalid claims.
    ///
    /// The full batch reduces each bucket with a multiplication or MSM. When grouping
    /// by public key with shared messages, it instead caches one scaled hash per claim
    /// and message group and adds it to every contributing key's bucket.
    fn verify(&self, scalars: &[SmallScalar], strategy: &impl Strategy) -> Vec<usize> {
        let claims = self.signatures.len();
        if claims == 1 {
            return if self.verify_one(0, strategy) {
                Vec::new()
            } else {
                vec![0]
            };
        }

        let mut state = VerifyState::new(self.publics.len().max(self.hms.len()));
        let active_publics = state
            .scratch
            .count_distinct(self.group_publics.iter().copied());
        let batch = match active_publics.cmp(&self.hms.len()) {
            Ordering::Less => Grouping::ByPublic,
            Ordering::Greater => Grouping::ByMessage,
            Ordering::Equal => tie_grouping::<V>(),
        };

        // Fast path: check the whole batch before materializing per-claim scaled signatures.
        if self.verify_batch(batch, active_publics, &mut state, scalars, strategy) {
            return Vec::new();
        }

        // Slow path: bisect over claims with the same scalars.
        let signatures = strategy.map_collect_vec(
            self.signatures.iter().zip(scalars),
            |(signature, scalar)| *signature * scalar,
        );
        bisect_ranges(claims, true, |_, range| {
            if range.len() == 1 {
                return self.verify_one(range.start, strategy);
            }
            let signature = signatures[range.clone()]
                .iter()
                .fold(V::Signature::zero(), |sum, signature| sum + signature);
            self.verify_range(batch, range, &signature, &mut state, scalars, strategy)
        })
        .collect()
    }

    /// Verifies the full batch before bisection.
    fn verify_batch(
        &self,
        grouping: Grouping,
        active_publics: usize,
        state: &mut VerifyState<V>,
        scalars: &[SmallScalar],
        strategy: &impl Strategy,
    ) -> bool {
        let claims = self.signatures.len();
        match grouping {
            Grouping::ByMessage => {
                let entries = (0..claims).flat_map(|claim| {
                    let scalar = &scalars[claim];
                    self.groups[self.group_offsets[claim]..self.group_offsets[claim + 1]]
                        .iter()
                        .map(move |&(message, public)| (message, public, scalar.clone()))
                });
                let (combined, hms, publics) =
                    reduce_buckets(&self.hms, entries, &self.signatures, scalars, strategy);
                V::verify_pairing_product(&publics, &hms, &combined, strategy).is_ok()
            }
            Grouping::ByPublic if self.group_publics.len() == self.groups.len() => {
                let entries = (0..claims).flat_map(|claim| {
                    let scalar = &scalars[claim];
                    (self.group_offsets[claim]..self.group_offsets[claim + 1]).map(move |group| {
                        let public = self.group_publics[self.group_public_offsets[group]];
                        let hm = self.hms[self.groups[group].0];
                        (public, hm, scalar.clone())
                    })
                });
                let (combined, publics, hms) =
                    reduce_buckets(&self.publics, entries, &self.signatures, scalars, strategy);
                V::verify_pairing_product(&publics, &hms, &combined, strategy).is_ok()
            }
            Grouping::ByPublic => {
                // Some groups share one message across multiple signers: scale once per
                // (claim, message group) and cache for bisection if the batch fails.
                let (combined, scaled) = strategy.join(
                    || V::Signature::msm(&self.signatures, scalars, strategy),
                    || {
                        state.weights.by_public.scale(
                            0..claims,
                            &self.group_offsets,
                            scalars,
                            |group| self.hms[self.groups[group].0],
                            strategy,
                        )
                    },
                );
                let (publics, hms) = self.group_by_public(
                    0..self.groups.len(),
                    active_publics,
                    scaled,
                    &mut state.scratch,
                );
                V::verify_pairing_product(&publics, &hms, &combined, strategy).is_ok()
            }
        }
    }

    /// Sums pre-scaled message hashes per active public key across `group_range`.
    fn group_by_public(
        &self,
        group_range: Range<usize>,
        active_publics: usize,
        scaled: &[V::Signature],
        scratch: &mut DenseMap,
    ) -> (Vec<V::Public>, Vec<V::Signature>) {
        let epoch = scratch.next_gen();
        let mut publics = Vec::with_capacity(active_publics);
        let mut hms = Vec::with_capacity(active_publics);
        for (group, &point) in group_range.zip(scaled) {
            let pk_range = self.group_public_offsets[group]..self.group_public_offsets[group + 1];
            for &public in &self.group_publics[pk_range] {
                if scratch.stamp[public] != epoch {
                    scratch.stamp[public] = epoch;
                    scratch.slot[public] = publics.len();
                    publics.push(self.publics[public]);
                    hms.push(point);
                } else {
                    hms[scratch.slot[public]] += &point;
                }
            }
        }
        (publics, hms)
    }

    /// Returns whether `signature` matches the product of pairings over the claims in `claims`,
    /// breaking ties in favor of the full batch grouping.
    fn verify_range(
        &self,
        on_tie: Grouping,
        claims: Range<usize>,
        signature: &V::Signature,
        state: &mut VerifyState<V>,
        scalars: &[SmallScalar],
        strategy: &impl Strategy,
    ) -> bool {
        let group_range = self.group_offsets[claims.start]..self.group_offsets[claims.end];
        let pk_range = self.group_public_offsets[group_range.start]
            ..self.group_public_offsets[group_range.end];
        let public_count = state
            .scratch
            .count_distinct(self.group_publics[pk_range].iter().copied());
        let message_count = state.scratch.count_distinct(
            self.groups[group_range.clone()]
                .iter()
                .map(|&(message, _)| message),
        );
        let grouping = match public_count.cmp(&message_count) {
            Ordering::Less => Grouping::ByPublic,
            Ordering::Greater => Grouping::ByMessage,
            Ordering::Equal => on_tie,
        };
        let (publics, hms) = match grouping {
            Grouping::ByPublic => {
                let scaled = state.weights.by_public.scale(
                    claims,
                    &self.group_offsets,
                    scalars,
                    |group| self.hms[self.groups[group].0],
                    strategy,
                );
                self.group_by_public(group_range, public_count, scaled, &mut state.scratch)
            }
            Grouping::ByMessage => {
                let scaled = state.weights.by_message.scale(
                    claims,
                    &self.group_offsets,
                    scalars,
                    |group| self.groups[group].1,
                    strategy,
                );
                let epoch = state.scratch.next_gen();
                let mut publics = Vec::with_capacity(message_count);
                let mut hms = Vec::with_capacity(message_count);
                for (&(message, _), &point) in self.groups[group_range].iter().zip(scaled) {
                    if state.scratch.stamp[message] != epoch {
                        state.scratch.stamp[message] = epoch;
                        state.scratch.slot[message] = publics.len();
                        publics.push(point);
                        hms.push(self.hms[message]);
                    } else {
                        publics[state.scratch.slot[message]] += &point;
                    }
                }
                (publics, hms)
            }
        };
        V::verify_pairing_product(&publics, &hms, signature, strategy).is_ok()
    }
}

/// Reusable generation-stamped index map over dense keys `0..len`.
#[stability(ALPHA)]
struct DenseMap {
    stamp: Vec<u32>,
    slot: Vec<usize>,
    generation: u32,
}

#[stability(ALPHA)]
impl DenseMap {
    fn new(len: usize) -> Self {
        Self {
            stamp: vec![0; len],
            slot: vec![0; len],
            generation: 0,
        }
    }

    fn next_gen(&mut self) -> u32 {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.stamp.fill(0);
            self.generation = 1;
        }
        self.generation
    }

    fn count_distinct(&mut self, keys: impl Iterator<Item = usize>) -> usize {
        let epoch = self.next_gen();
        let mut count = 0;
        for key in keys {
            if self.stamp[key] != epoch {
                self.stamp[key] = epoch;
                count += 1;
            }
        }
        count
    }
}

/// How a pairing product groups its terms.
#[stability(ALPHA)]
#[derive(Clone, Copy)]
enum Grouping {
    /// One pairing `e(pk, sum of r_i * H(m_i))` per distinct public key.
    ByPublic,
    /// One pairing `e(sum of r_i * pk_i, H(m))` per distinct message.
    ByMessage,
}

/// Scaled pairing inputs of both groupings, both indexed per `(claim, message group)`.
#[stability(ALPHA)]
struct Weights<V: Variant> {
    /// Each message group's message hash times its claim's scalar.
    by_public: Scaled<V::Signature>,
    /// Each message group's summed public key times its claim's scalar.
    by_message: Scaled<V::Public>,
}

/// Scaled points for the last range computed with this grouping.
///
/// Bisection visits parents first and finishes each subtree before moving to its sibling.
/// A descendant can reuse a slice of these points. Once a disjoint range needs this grouping,
/// the walk will never revisit the previous range.
#[stability(ALPHA)]
struct Scaled<P> {
    /// Group index of the first cached point.
    start: usize,
    points: Vec<P>,
}

#[stability(ALPHA)]
impl<P> Default for Scaled<P> {
    fn default() -> Self {
        Self {
            start: 0,
            points: Vec::new(),
        }
    }
}

#[stability(ALPHA)]
impl<P: Space<SmallScalar> + Copy> Scaled<P> {
    /// Returns one point per group, scaled by the scalar of the claim that owns it.
    fn scale(
        &mut self,
        claims: Range<usize>,
        offsets: &[usize],
        scalars: &[SmallScalar],
        point: impl Fn(usize) -> P + Send + Sync,
        strategy: &impl Strategy,
    ) -> &[P] {
        let start = offsets[claims.start];
        let end = offsets[claims.end];
        if start < self.start || end > self.start + self.points.len() {
            let groups = claims.flat_map(|claim| {
                (offsets[claim]..offsets[claim + 1]).map(move |group| (group, claim))
            });
            self.points =
                strategy.map_collect_vec(groups, |(group, claim)| point(group) * &scalars[claim]);
            self.start = start;
        }
        &self.points[start - self.start..end - self.start]
    }
}

/// Verifies multiple signatures over multiple messages from a single public key,
/// ensuring each individual signature is valid.
///
/// Each entry is a tuple of (namespace, message, signature).
///
/// # Warning
///
/// This function assumes a group check was already performed on `public` and each `signature`.
/// Duplicate messages are safe because random scalar weights ensure each (message, signature)
/// pair is verified independently.
pub fn verify_same_signer<'a, R, V, I>(
    rng: &mut R,
    public: &V::Public,
    entries: NonEmpty<I>,
    strategy: &impl Strategy,
) -> Result<(), Error>
where
    R: CryptoRng,
    V: Variant,
    I: Iterator<Item = (&'a [u8], &'a [u8], V::Signature)>,
{
    let entries: Vec<_> = entries.into_iter().collect();
    let scalars = random_scalars(rng, entries.len());

    // Hash all messages and collect signatures
    let hms: Vec<V::Signature> = strategy.map_collect_vec(entries.iter(), |(namespace, msg, _)| {
        hash_with_namespace::<V>(V::MESSAGE, namespace, msg)
    });
    let sigs: Vec<V::Signature> = entries.iter().map(|(_, _, sig)| *sig).collect();

    // Compute weighted sums in parallel using MSM with 128-bit scalars.
    let (weighted_hm, weighted_sig) = strategy.join(
        || V::Signature::msm(&hms, &scalars, strategy),
        || V::Signature::msm(&sigs, &scalars, strategy),
    );

    // Verify: e(pk, weighted_hm) == e(weighted_sig, G)
    V::verify(public, &weighted_hm, &weighted_sig)
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            super::group::Scalar, aggregate, hash_with_namespace, keypair, sign_message,
            verify_message,
        },
        *,
    };
    use crate::bls12381::primitives::variant::{MinPk, MinSig};
    use commonware_math::algebra::{Additive, CryptoGroup, Random};
    use commonware_parallel::{Rayon, Sequential, mocks::explore, rayon::ThreadPoolBuilder};
    use commonware_utils::{NZUsize, non_empty, test_rng};

    fn verify_same_signer_correct<V: Variant>() {
        let mut rng = test_rng();
        let (private, public) = keypair::<_, V>(&mut rng);
        let namespace = b"test";
        let messages: &[(&[u8], &[u8])] = &[
            (namespace, b"Message 1"),
            (namespace, b"Message 2"),
            (namespace, b"Message 3"),
        ];
        let entries: Vec<_> = messages
            .iter()
            .map(|(ns, msg)| (*ns, *msg, sign_message::<V>(&private, ns, msg)))
            .collect();

        assert!(
            explore(|strategy| {
                verify_same_signer::<_, V, _>(
                    &mut rng,
                    &public,
                    non_empty![@entries.iter().copied()],
                    strategy,
                )
                .is_ok()
            }),
            "valid signatures must verify"
        );
    }

    #[test]
    fn test_verify_same_signer_correct() {
        verify_same_signer_correct::<MinPk>();
        verify_same_signer_correct::<MinSig>();
    }

    fn verify_same_signer_rejects_identity_signature<V: Variant>() {
        let mut rng = test_rng();
        let (_, public) = keypair::<_, V>(&mut rng);
        let namespace: &[u8] = b"test";
        let message: &[u8] = b"message";
        let entries = [(namespace, message, V::Signature::zero())];

        assert!(matches!(
            verify_same_signer::<_, V, _>(
                &mut rng,
                &public,
                non_empty![@entries.iter().copied()],
                &Sequential,
            ),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn test_verify_same_signer_rejects_identity_signature() {
        verify_same_signer_rejects_identity_signature::<MinPk>();
        verify_same_signer_rejects_identity_signature::<MinSig>();
    }

    fn verify_same_message_detects_identity_signature<V: Variant>() {
        let mut rng = test_rng();
        let (_, public) = keypair::<_, V>(&mut rng);
        let namespace = b"test";
        let message = b"message";
        let entries = [(public, V::Signature::zero())];

        assert_eq!(
            verify_same_message::<_, V, _>(
                &mut rng,
                namespace,
                message,
                non_empty![@entries.iter().copied()],
                &Sequential,
            ),
            vec![0]
        );
    }

    #[test]
    fn test_verify_same_message_detects_identity_signature() {
        verify_same_message_detects_identity_signature::<MinPk>();
        verify_same_message_detects_identity_signature::<MinSig>();
    }

    /// Bisection must report exactly the corrupted entries in every execution shape.
    ///
    /// Entries are corrupted alone and in pairs, at every position, in inputs shorter and longer
    /// than the planning parallelism. Parallel runs include single-entry batches, where assuming
    /// the root invalid would report a valid entry.
    ///
    /// A pair is corrupted by opposite offsets that cancel in an unweighted aggregate, so the test
    /// also checks that bisection runs on the weighted entries.
    fn verify_same_message_finds_corrupted_entries_in_every_shape<V: Variant>() {
        fn find<V: Variant>(
            rng: &mut impl CryptoRng,
            entries: &[(V::Public, V::Signature)],
            strategy: &impl Strategy,
        ) -> Vec<usize> {
            verify_same_message::<_, V, _>(
                rng,
                b"test",
                b"message",
                non_empty![@entries.iter().copied()],
                strategy,
            )
        }
        let mut rng = test_rng();
        for total in 1..=9 {
            let valid: Vec<(V::Public, V::Signature)> = (0..total)
                .map(|_| {
                    let (private, public) = keypair::<_, V>(&mut rng);
                    (public, sign_message::<V>(&private, b"test", b"message"))
                })
                .collect();
            let singles = (0..total).map(|i| vec![i]);
            let pairs = (0..total).flat_map(|i| (i + 1..total).map(move |j| vec![i, j]));
            for corrupted in singles.chain(pairs) {
                let mut entries = valid.clone();
                let offset = V::Signature::generator() * &Scalar::random(&mut rng);
                match corrupted[..] {
                    [index] => entries[index].1 += &offset,
                    [first, second] => {
                        entries[first].1 += &offset;
                        entries[second].1 -= &offset;
                    }
                    _ => unreachable!(),
                }
                let found = explore(|strategy| find::<V>(&mut rng, &entries, strategy));
                assert_eq!(
                    found, corrupted,
                    "bisection must report exactly {corrupted:?} of {total} entries"
                );
            }
        }
    }

    #[test]
    fn test_verify_same_message_finds_corrupted_entries_in_every_shape_min_pk() {
        verify_same_message_finds_corrupted_entries_in_every_shape::<MinPk>();
    }

    #[test]
    fn test_verify_same_message_finds_corrupted_entries_in_every_shape_min_sig() {
        verify_same_message_finds_corrupted_entries_in_every_shape::<MinSig>();
    }

    fn verify_same_signer_wrong_signature<V: Variant>() {
        let mut rng = test_rng();
        let (private, public) = keypair::<_, V>(&mut rng);
        let namespace = b"test";
        let messages: &[(&[u8], &[u8])] = &[
            (namespace, b"Message 1"),
            (namespace, b"Message 2"),
            (namespace, b"Message 3"),
        ];
        let mut entries: Vec<_> = messages
            .iter()
            .map(|(ns, msg)| (*ns, *msg, sign_message::<V>(&private, ns, msg)))
            .collect();

        let random_scalar = Scalar::random(&mut rng);
        entries[1].2 += &(V::Signature::generator() * &random_scalar);

        let result = verify_same_signer::<_, V, _>(
            &mut rng,
            &public,
            non_empty![@entries.iter().copied()],
            &Sequential,
        );
        assert!(result.is_err(), "corrupted signature should be rejected");
    }

    #[test]
    fn test_verify_same_signer_wrong_signature() {
        verify_same_signer_wrong_signature::<MinPk>();
        verify_same_signer_wrong_signature::<MinSig>();
    }

    fn rejects_malleability<V: Variant>() {
        let mut rng = test_rng();
        let (private, public) = keypair::<_, V>(&mut rng);
        let namespace = b"test";
        let msg1: &[u8] = b"message 1";
        let msg2: &[u8] = b"message 2";

        let sig1 = sign_message::<V>(&private, namespace, msg1);
        let sig2 = sign_message::<V>(&private, namespace, msg2);

        verify_message::<V>(&public, namespace, msg1, &sig1).expect("sig1 should be valid");
        verify_message::<V>(&public, namespace, msg2, &sig2).expect("sig2 should be valid");

        // Create forged signatures that cancel out when aggregated
        let random_scalar = Scalar::random(&mut rng);
        let delta = V::Signature::generator() * &random_scalar;
        let forged_sig1 = sig1 - &delta;
        let forged_sig2 = sig2 + &delta;

        // Forged signatures are invalid individually
        assert!(
            verify_message::<V>(&public, namespace, msg1, &forged_sig1).is_err(),
            "forged sig1 should be invalid individually"
        );
        assert!(
            verify_message::<V>(&public, namespace, msg2, &forged_sig2).is_err(),
            "forged sig2 should be invalid individually"
        );

        // But aggregates are identical (the attack)
        let forged_signatures = [forged_sig1, forged_sig2];
        let valid_signatures = [sig1, sig2];
        let forged_agg =
            aggregate::combine_signatures::<V, _>(non_empty![@forged_signatures.iter()]);
        let valid_agg = aggregate::combine_signatures::<V, _>(non_empty![@valid_signatures.iter()]);
        assert_eq!(forged_agg, valid_agg, "aggregates should be equal");

        // Naive aggregate verification accepts forged signatures
        let hm1 = hash_with_namespace::<V>(V::MESSAGE, namespace, msg1);
        let hm2 = hash_with_namespace::<V>(V::MESSAGE, namespace, msg2);
        let hm_sum = hm1 + &hm2;
        V::verify(&public, &hm_sum, forged_agg.inner())
            .expect("naive aggregate verification accepts forged aggregate");

        // Batch verification (with random weights) rejects forged signatures
        let forged_entries: Vec<(&[u8], &[u8], _)> = vec![
            (namespace, msg1, forged_sig1),
            (namespace, msg2, forged_sig2),
        ];
        let result = verify_same_signer::<_, V, _>(
            &mut rng,
            &public,
            non_empty![@forged_entries.iter().copied()],
            &Sequential,
        );
        assert!(
            result.is_err(),
            "batch verification should reject forged signatures"
        );

        // Batch verification accepts valid signatures
        let valid_entries: Vec<(&[u8], &[u8], _)> =
            vec![(namespace, msg1, sig1), (namespace, msg2, sig2)];
        verify_same_signer::<_, V, _>(
            &mut rng,
            &public,
            non_empty![@valid_entries.iter().copied()],
            &Sequential,
        )
        .expect("batch verification should accept valid signatures");
    }

    #[test]
    fn test_rejects_malleability() {
        rejects_malleability::<MinPk>();
        rejects_malleability::<MinSig>();
    }

    #[commonware_macros::stability(ALPHA)]
    mod claims {
        use super::*;

        const CLAIM_NAMESPACE: &[u8] = b"batch-claims";

        fn term<V: Variant>(public: V::Public, message: &'static [u8]) -> Term<'static, V> {
            Term {
                public,
                namespace: CLAIM_NAMESPACE,
                message,
            }
        }

        #[derive(Clone)]
        struct OwnedClaim<'a, V: Variant> {
            signature: V::Signature,
            terms: Vec<Term<'a, V>>,
        }

        fn verify_owned<R: CryptoRng, V: Variant>(
            rng: &mut R,
            claims: &[OwnedClaim<'_, V>],
            strategy: &impl Strategy,
        ) -> Vec<usize> {
            let borrowed: Vec<Claim<'_, V>> = claims
                .iter()
                .map(|claim| Claim {
                    signature: claim.signature,
                    terms: &claim.terms,
                })
                .collect();
            verify_claims(rng, &borrowed, strategy)
        }

        fn claim_fixture<V: Variant>(
            rng: &mut impl rand_core::CryptoRng,
            count: usize,
        ) -> (Vec<V::Public>, Vec<OwnedClaim<'static, V>>) {
            let messages: &'static [&'static [u8]] = &[
                b"message 0",
                b"message 1",
                b"message 2",
                b"message 3",
                b"message 4",
                b"message 5",
                b"message 6",
                b"message 7",
            ];
            let mut publics = Vec::with_capacity(count);
            let mut claims = Vec::with_capacity(count);
            for index in 0..count {
                let (private, public) = keypair::<_, V>(&mut *rng);
                let message = messages[index % messages.len()];
                let signature = sign_message::<V>(&private, CLAIM_NAMESPACE, message);
                publics.push(public);
                claims.push(OwnedClaim::<V> {
                    signature,
                    terms: vec![term(public, message)],
                });
            }
            (publics, claims)
        }

        fn verify_claims_correct<V: Variant>() {
            let mut rng = test_rng();
            assert!(verify_claims::<_, V>(&mut rng, &[], &Sequential).is_empty());

            let (_, claims) = claim_fixture::<V>(&mut rng, 6);
            assert!(
                verify_owned(&mut rng, &claims, &Sequential).is_empty(),
                "valid claims should be accepted"
            );
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
            assert!(
                verify_owned(&mut rng, &claims, &strategy).is_empty(),
                "valid claims should be accepted with parallel strategy"
            );
        }

        #[test]
        fn test_verify_claims_correct() {
            verify_claims_correct::<MinPk>();
            verify_claims_correct::<MinSig>();
        }

        fn verify_claims_isolates_invalid<V: Variant>() {
            let mut rng = test_rng();
            let (_, mut claims) = claim_fixture::<V>(&mut rng, 7);
            let tweak = Scalar::random(&mut rng);
            claims[2].signature += &(V::Signature::generator() * &tweak);
            claims[5].signature += &(V::Signature::generator() * &tweak);
            assert_eq!(
                verify_owned(&mut rng, &claims, &Sequential),
                vec![2, 5],
                "exactly the corrupted claims must be isolated"
            );
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
            assert_eq!(verify_owned(&mut rng, &claims, &strategy), vec![2, 5]);
        }

        #[test]
        fn test_verify_claims_isolates_invalid() {
            verify_claims_isolates_invalid::<MinPk>();
            verify_claims_isolates_invalid::<MinSig>();
        }

        fn verify_claims_prepares_distinct_messages_once<V: Variant>() {
            let mut rng = test_rng();
            let namespaces: [&[u8]; 2] = [b"namespace 0", b"namespace 1"];
            let messages: [&[u8]; 4] = [b"message 0", b"message 1", b"message 2", b"message 3"];
            let distinct = namespaces.len() * messages.len();
            let claim_count = 2 * distinct;
            let mut claims = Vec::with_capacity(claim_count);
            for index in 0..claim_count {
                let pair = index % distinct;
                let namespace = namespaces[pair / messages.len()];
                let message = messages[pair % messages.len()];
                let (private, public) = keypair::<_, V>(&mut rng);
                let mut signature = sign_message::<V>(&private, namespace, message);
                signature += &V::Signature::generator();
                claims.push(OwnedClaim::<V> {
                    signature,
                    terms: vec![Term {
                        public,
                        namespace,
                        message,
                    }],
                });
            }

            let borrowed: Vec<Claim<'_, V>> = claims
                .iter()
                .map(|claim| Claim {
                    signature: claim.signature,
                    terms: &claim.terms,
                })
                .collect();
            let (indexed, invalid) = IndexedClaims::prepare(&borrowed, &Sequential);
            assert!(invalid.is_empty());
            assert_eq!(indexed.hms.len(), distinct);

            // Every claim is invalid, so bisection descends to every leaf
            assert_eq!(
                verify_claims(&mut rng, &borrowed, &Sequential),
                (0..claim_count).collect::<Vec<_>>()
            );
        }

        #[test]
        fn rejected_claims_sharing_terms_do_not_reserve_every_signer() {
            let (_, public) = keypair::<_, MinPk>(&mut test_rng());
            let terms = vec![term::<MinPk>(public, b"duplicate"); 256];
            let claim = Claim::<MinPk> {
                signature: <MinPk as Variant>::Signature::generator(),
                terms: &terms,
            };
            let claims = vec![claim; 64];
            let (indexed, invalid) = IndexedClaims::prepare(&claims, &Sequential);
            assert_eq!(invalid.len(), claims.len());
            assert!(indexed.group_publics.capacity() < claims.len() * terms.len());
        }

        #[test]
        fn test_verify_claims_prepares_distinct_messages_once() {
            verify_claims_prepares_distinct_messages_once::<MinPk>();
            verify_claims_prepares_distinct_messages_once::<MinSig>();
        }

        fn verify_claims_rejects_cross_cancellation<V: Variant>() {
            let mut rng = test_rng();
            let (_, mut claims) = claim_fixture::<V>(&mut rng, 4);
            let delta = V::Signature::generator() * &Scalar::random(&mut rng);
            claims[1].signature += &delta;
            claims[3].signature -= &delta;
            assert_eq!(
                verify_owned(&mut rng, &claims, &Sequential),
                vec![1, 3],
                "cancelling forgeries must both be rejected"
            );
        }

        #[test]
        fn test_verify_claims_rejects_cross_cancellation() {
            verify_claims_rejects_cross_cancellation::<MinPk>();
            verify_claims_rejects_cross_cancellation::<MinSig>();
        }

        fn verify_claims_multi_term_atomic<V: Variant>() {
            let mut rng = test_rng();
            let (private_a, public_a) = keypair::<_, V>(&mut rng);
            let (private_b, public_b) = keypair::<_, V>(&mut rng);
            let sig_a = sign_message::<V>(&private_a, CLAIM_NAMESPACE, b"vote a");
            let sig_b = sign_message::<V>(&private_b, CLAIM_NAMESPACE, b"vote b");
            let valid = OwnedClaim::<V> {
                signature: sig_a + &sig_b,
                terms: vec![term(public_a, b"vote a"), term(public_b, b"vote b")],
            };
            let (_, mut claims) = claim_fixture::<V>(&mut rng, 2);
            claims.push(valid);
            assert!(
                verify_owned(&mut rng, &claims, &Sequential).is_empty(),
                "a valid aggregate claim should be accepted alongside ordinary signatures"
            );

            claims[2].terms[1] = term(public_b, b"vote c");
            assert_eq!(
                verify_owned(&mut rng, &claims, &Sequential),
                vec![2],
                "a broken aggregate claim must not poison ordinary signatures"
            );
        }

        #[test]
        fn test_verify_claims_multi_term_atomic() {
            verify_claims_multi_term_atomic::<MinPk>();
            verify_claims_multi_term_atomic::<MinSig>();
        }

        fn verify_claims_group_both_sides<V: Variant>() {
            let mut rng = test_rng();
            let tweak = V::Signature::generator() * &Scalar::random(&mut rng);

            // One public key over many messages groups by public key
            let messages: [&'static [u8]; 4] = [b"one", b"two", b"three", b"four"];
            let (private, public) = keypair::<_, V>(&mut rng);
            let mut same_public: Vec<_> = messages
                .iter()
                .map(|&message| OwnedClaim::<V> {
                    signature: sign_message::<V>(&private, CLAIM_NAMESPACE, message),
                    terms: vec![term(public, message)],
                })
                .collect();
            assert!(verify_owned(&mut rng, &same_public, &Sequential).is_empty());
            same_public[2].signature += &tweak;
            assert_eq!(verify_owned(&mut rng, &same_public, &Sequential), vec![2]);

            // Many public keys over one message groups by message
            let mut same_message: Vec<_> = (0..4)
                .map(|_| {
                    let (private, public) = keypair::<_, V>(&mut rng);
                    OwnedClaim::<V> {
                        signature: sign_message::<V>(&private, CLAIM_NAMESPACE, b"same"),
                        terms: vec![term(public, b"same")],
                    }
                })
                .collect();
            assert!(verify_owned(&mut rng, &same_message, &Sequential).is_empty());
            same_message[1].signature += &tweak;
            same_message[3].signature += &tweak;
            assert_eq!(
                verify_owned(&mut rng, &same_message, &Sequential),
                vec![1, 3]
            );
        }

        #[test]
        fn test_verify_claims_group_both_sides() {
            verify_claims_group_both_sides::<MinPk>();
            verify_claims_group_both_sides::<MinSig>();
        }

        fn verify_claims_structural_guards<V: Variant>() {
            let mut rng = test_rng();
            let (publics, mut claims) = claim_fixture::<V>(&mut rng, 3);
            claims.push(OwnedClaim::<V> {
                signature: claims[0].signature,
                terms: Vec::new(),
            });
            claims.push(OwnedClaim::<V> {
                signature: V::Signature::zero(),
                terms: vec![term(publics[0], b"message 0")],
            });
            claims.push(OwnedClaim::<V> {
                signature: claims[1].signature,
                terms: vec![term(V::Public::zero(), b"message 1")],
            });
            assert_eq!(
                verify_owned(&mut rng, &claims, &Sequential),
                vec![3, 4, 5],
                "empty, zero-signature, and zero-public claims are invalid"
            );
        }

        #[test]
        fn test_verify_claims_structural_guards() {
            verify_claims_structural_guards::<MinPk>();
            verify_claims_structural_guards::<MinSig>();
        }

        fn verify_claims_rejects_duplicate_publics<V: Variant>() {
            let mut rng = test_rng();
            let (private, public) = keypair::<_, V>(&mut rng);
            let signature = sign_message::<V>(&private, CLAIM_NAMESPACE, b"duplicate");
            let duplicated = OwnedClaim::<V> {
                signature: signature + &signature,
                terms: vec![term(public, b"duplicate"), term(public, b"duplicate")],
            };
            assert_eq!(verify_owned(&mut rng, &[duplicated], &Sequential), vec![0]);
        }

        #[test]
        fn test_verify_claims_rejects_duplicate_publics() {
            verify_claims_rejects_duplicate_publics::<MinPk>();
            verify_claims_rejects_duplicate_publics::<MinSig>();
        }

        fn verify_claims_drops_zero_sum_groups<V: Variant>() {
            let mut rng = test_rng();
            let (base_private, base_public) = keypair::<_, V>(&mut rng);
            let base_signature = sign_message::<V>(&base_private, CLAIM_NAMESPACE, b"base");
            let (_, cancelling_public) = keypair::<_, V>(&mut rng);

            // A zero-sum group contributes nothing to the pairing equation and is dropped.
            let with_base = OwnedClaim::<V> {
                signature: base_signature,
                terms: vec![
                    term(base_public, b"base"),
                    term(cancelling_public, b"extra"),
                    term(-cancelling_public, b"extra"),
                ],
            };
            let mut bad_with_base = with_base.clone();
            bad_with_base.signature += &V::Signature::generator();

            // When every group cancels, the claim is valid iff its signature is the identity.
            let all_cancelled_valid = OwnedClaim::<V> {
                signature: V::Signature::zero(),
                terms: vec![
                    term(cancelling_public, b"extra"),
                    term(-cancelling_public, b"extra"),
                ],
            };
            let all_cancelled_invalid = OwnedClaim::<V> {
                signature: base_signature,
                terms: vec![
                    term(cancelling_public, b"extra"),
                    term(-cancelling_public, b"extra"),
                ],
            };

            // Include extra claims over the same base key to force ByPublic grouping as well.
            let extra1 = OwnedClaim::<V> {
                signature: sign_message::<V>(&base_private, CLAIM_NAMESPACE, b"m1"),
                terms: vec![term(base_public, b"m1")],
            };
            let extra2 = OwnedClaim::<V> {
                signature: sign_message::<V>(&base_private, CLAIM_NAMESPACE, b"m2"),
                terms: vec![term(base_public, b"m2")],
            };

            assert!(
                verify_owned(&mut rng, core::slice::from_ref(&with_base), &Sequential).is_empty()
            );
            assert!(
                verify_owned(
                    &mut rng,
                    core::slice::from_ref(&all_cancelled_valid),
                    &Sequential,
                )
                .is_empty()
            );
            assert_eq!(
                verify_owned(
                    &mut rng,
                    &[
                        with_base,
                        bad_with_base,
                        all_cancelled_valid,
                        all_cancelled_invalid,
                        extra1,
                        extra2,
                    ],
                    &Sequential,
                ),
                vec![1, 3],
            );
        }

        #[test]
        fn test_verify_claims_drops_zero_sum_groups() {
            verify_claims_drops_zero_sum_groups::<MinPk>();
            verify_claims_drops_zero_sum_groups::<MinSig>();
        }

        fn verify_claims_single_claim<V: Variant>() {
            let mut rng = test_rng();
            let (_, mut claims) = claim_fixture::<V>(&mut rng, 1);
            assert!(verify_owned(&mut rng, &claims, &Sequential).is_empty());
            claims[0].signature += &V::Signature::generator();
            assert_eq!(verify_owned(&mut rng, &claims, &Sequential), vec![0]);
        }

        #[test]
        fn test_verify_claims_single_claim() {
            verify_claims_single_claim::<MinPk>();
            verify_claims_single_claim::<MinSig>();
        }

        /// Aggregate claims from a few signers, each over its own message, pair by public key.
        fn verify_claims_bisects_aggregates_by_public<V: Variant>() {
            const SIGNERS: usize = 4;
            const CLAIMS: usize = 8;
            let mut rng = test_rng();
            let keys: Vec<_> = (0..SIGNERS).map(|_| keypair::<_, V>(&mut rng)).collect();
            let messages: Vec<Vec<u8>> = (0..CLAIMS * SIGNERS)
                .map(|index| format!("vote {index}").into_bytes())
                .collect();
            let mut claims: Vec<_> = (0..CLAIMS)
                .map(|claim| {
                    let mut signature = V::Signature::zero();
                    let mut terms = Vec::with_capacity(SIGNERS);
                    for (signer, (private, public)) in keys.iter().enumerate() {
                        let message = messages[claim * SIGNERS + signer].as_slice();
                        signature += &sign_message::<V>(private, CLAIM_NAMESPACE, message);
                        terms.push(Term {
                            public: *public,
                            namespace: CLAIM_NAMESPACE,
                            message,
                        });
                    }
                    OwnedClaim::<V> { signature, terms }
                })
                .collect();
            assert!(verify_owned(&mut rng, &claims, &Sequential).is_empty());

            let tweak = V::Signature::generator() * &Scalar::random(&mut rng);
            claims[3].signature += &tweak;
            claims[5].signature += &tweak;
            assert_eq!(verify_owned(&mut rng, &claims, &Sequential), vec![3, 5]);
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
            assert_eq!(verify_owned(&mut rng, &claims, &strategy), vec![3, 5]);
        }

        #[test]
        fn test_verify_claims_bisects_aggregates_by_public() {
            verify_claims_bisects_aggregates_by_public::<MinPk>();
            verify_claims_bisects_aggregates_by_public::<MinSig>();
        }

        /// One key over distinct messages followed by distinct keys over one message.
        fn mixed_claims<V: Variant>(
            rng: &mut impl CryptoRng,
            certificates: usize,
            votes: usize,
        ) -> Vec<OwnedClaim<'static, V>> {
            const MESSAGES: [&[u8]; 8] = [b"c0", b"c1", b"c2", b"c3", b"c4", b"c5", b"c6", b"c7"];
            let (private, public) = keypair::<_, V>(rng);
            let mut claims: Vec<_> = MESSAGES[..certificates]
                .iter()
                .map(|&message| OwnedClaim::<V> {
                    signature: sign_message::<V>(&private, CLAIM_NAMESPACE, message),
                    terms: vec![term(public, message)],
                })
                .collect();
            for _ in 0..votes {
                let (private, public) = keypair::<_, V>(rng);
                claims.push(OwnedClaim::<V> {
                    signature: sign_message::<V>(&private, CLAIM_NAMESPACE, b"vote"),
                    terms: vec![term(public, b"vote")],
                });
            }
            claims
        }

        fn verify_claims_mixed_shapes<V: Variant>(certificates: usize, votes: usize) {
            let mut rng = test_rng();
            let mut claims = mixed_claims::<V>(&mut rng, certificates, votes);
            assert!(verify_owned(&mut rng, &claims, &Sequential).is_empty());

            let tweak = V::Signature::generator() * &Scalar::random(&mut rng);
            let expected = vec![2, certificates + 1, certificates + 4];
            for &index in &expected {
                claims[index].signature += &tweak;
            }
            assert_eq!(verify_owned(&mut rng, &claims, &Sequential), expected);
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
            assert_eq!(verify_owned(&mut rng, &claims, &strategy), expected);
        }

        #[test]
        fn test_verify_claims_mixed_shapes() {
            // 7 keys and 7 messages tie, so each variant pairs by its cheaper group (ByMessage for
            // MinPk, ByPublic for MinSig) and scales the other half on first use.
            verify_claims_mixed_shapes::<MinPk>(6, 6);
            verify_claims_mixed_shapes::<MinSig>(6, 6);
            // 7 keys and 8 messages pair the batch by public key, so the vote half scales by message
            // on first use.
            verify_claims_mixed_shapes::<MinPk>(7, 6);
            verify_claims_mixed_shapes::<MinSig>(7, 6);
        }

        fn bisect_mixed_claims<V: Variant>() {
            let mut rng = test_rng();
            let mut claims = mixed_claims::<V>(&mut rng, 6, 6);
            // The right half forces a split. The left half groups by public key and
            // must retain independent weights even though its two errors sum to zero.
            let delta = V::Signature::generator();
            claims[1].signature += &delta;
            claims[4].signature -= &delta;
            claims[8].signature += &delta;
            assert_eq!(
                explore(|strategy| verify_owned(&mut rng, &claims, strategy)),
                [1, 4, 8]
            );

            // A zero weight must not turn a valid leaf into an identity signature.
            let pair = [0, 1].map(|i| Claim::<V> {
                signature: claims[i].signature,
                terms: &claims[i].terms,
            });
            let (indexed, invalid) = IndexedClaims::prepare(&pair, &Sequential);
            assert!(invalid.is_empty());
            let weights = [SmallScalar::zero(), SmallScalar::random(&mut rng)];
            assert_eq!(explore(|strategy| indexed.verify(&weights, strategy)), [1]);
        }

        #[test]
        fn test_bisect_mixed_claims() {
            bisect_mixed_claims::<MinPk>();
            bisect_mixed_claims::<MinSig>();
        }

        #[test]
        fn test_verify_claims_switches_grouping_in_both_subtrees() {
            let mut rng = test_rng();
            let mut claims = mixed_claims::<MinPk>(&mut rng, 6, 6);
            // Give the first claim two message groups so group offsets differ from claim indices.
            let vote = claims[6].clone();
            claims[0].signature += &vote.signature;
            claims[0].terms.extend(vote.terms);
            claims.extend_from_within(..);

            // Each half groups by message, then its left child groups by public key. Both
            // children must reuse their own scalars even though the two halves repeat the inputs.
            let invalid = [1, 9, 15, 22];
            for index in invalid {
                claims[index].signature += &<MinPk as Variant>::Signature::generator();
            }
            assert_eq!(verify_owned(&mut rng, &claims, &Sequential), invalid);
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
            assert_eq!(verify_owned(&mut rng, &claims, &strategy), invalid);
        }

        /// Aggregates where several keys sign the same message (the V-QC shape) sum those keys into
        /// one message group, mixed with ordinary votes.
        fn verify_claims_shared_message_aggregates<V: Variant>() {
            const AGGREGATES: usize = 6;
            const SIGNERS: usize = 3;
            let mut rng = test_rng();
            let keys: Vec<_> = (0..5).map(|_| keypair::<_, V>(&mut rng)).collect();
            let messages: Vec<Vec<u8>> = (0..2 * AGGREGATES)
                .map(|index| format!("round {index}").into_bytes())
                .collect();
            let mut claims = Vec::with_capacity(2 * AGGREGATES);
            for (index, message) in messages[..AGGREGATES].iter().enumerate() {
                let mut signature = V::Signature::zero();
                let mut terms = Vec::with_capacity(SIGNERS);
                for (private, public) in keys.iter().cycle().skip(index).take(SIGNERS) {
                    signature += &sign_message::<V>(private, CLAIM_NAMESPACE, message);
                    terms.push(Term {
                        public: *public,
                        namespace: CLAIM_NAMESPACE,
                        message: message.as_slice(),
                    });
                }
                claims.push(OwnedClaim::<V> { signature, terms });
            }
            for (index, message) in messages[AGGREGATES..].iter().enumerate() {
                let (private, public) = &keys[index % keys.len()];
                claims.push(OwnedClaim::<V> {
                    signature: sign_message::<V>(private, CLAIM_NAMESPACE, message),
                    terms: vec![Term {
                        public: *public,
                        namespace: CLAIM_NAMESPACE,
                        message: message.as_slice(),
                    }],
                });
            }
            assert!(verify_owned(&mut rng, &claims, &Sequential).is_empty());
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
            assert!(verify_owned(&mut rng, &claims, &strategy).is_empty());

            let tweak = V::Signature::generator() * &Scalar::random(&mut rng);
            let expected = vec![1, 4, AGGREGATES + 2];
            for &index in &expected {
                claims[index].signature += &tweak;
            }
            assert_eq!(verify_owned(&mut rng, &claims, &Sequential), expected);
            assert_eq!(verify_owned(&mut rng, &claims, &strategy), expected);
        }

        #[test]
        fn test_verify_claims_shared_message_aggregates() {
            verify_claims_shared_message_aggregates::<MinPk>();
            verify_claims_shared_message_aggregates::<MinSig>();
        }

        fn verify_claims_ignores_inactive_publics<V: Variant>() {
            let mut rng = test_rng();
            let (sk_a, pk_a) = keypair::<_, V>(&mut rng);
            let (sk_b, pk_b) = keypair::<_, V>(&mut rng);
            let inactive: Vec<_> = (0..4).map(|_| keypair::<_, V>(&mut rng)).collect();
            let neg_pk = -inactive[0].1;
            let term = |public, message: &'static [u8]| Term {
                public,
                namespace: CLAIM_NAMESPACE,
                message,
            };

            // Two active keys over four distinct messages (2 < 4 -> ByPublic), plus dropped claims
            // that leave inactive keys in the append-only public table (total publics > 4).
            let mut claims = vec![
                // Duplicate key -> structurally invalid; leaves inactive[1] in publics.
                OwnedClaim::<V> {
                    signature: sign_message::<V>(&inactive[1].0, CLAIM_NAMESPACE, b"dup"),
                    terms: vec![term(inactive[1].1, b"dup"), term(inactive[1].1, b"dup2")],
                },
                // Zero signature -> invalid; leaves inactive[2], inactive[3] in publics.
                OwnedClaim::<V> {
                    signature: V::Signature::zero(),
                    terms: vec![term(inactive[2].1, b"z1"), term(inactive[3].1, b"z2")],
                },
                // All-cancelled valid claim; leaves inactive[0], neg_pk in publics.
                OwnedClaim::<V> {
                    signature: V::Signature::zero(),
                    terms: vec![term(inactive[0].1, b"cancel"), term(neg_pk, b"cancel")],
                },
                // Active claims using only pk_a and pk_b over four distinct messages.
                OwnedClaim::<V> {
                    signature: sign_message::<V>(&sk_a, CLAIM_NAMESPACE, b"m0"),
                    terms: vec![term(pk_a, b"m0")],
                },
                OwnedClaim::<V> {
                    signature: sign_message::<V>(&sk_a, CLAIM_NAMESPACE, b"m1"),
                    terms: vec![term(pk_a, b"m1")],
                },
                OwnedClaim::<V> {
                    signature: sign_message::<V>(&sk_b, CLAIM_NAMESPACE, b"m2"),
                    terms: vec![term(pk_b, b"m2")],
                },
                OwnedClaim::<V> {
                    signature: sign_message::<V>(&sk_b, CLAIM_NAMESPACE, b"m3"),
                    terms: vec![term(pk_b, b"m3")],
                },
            ];

            assert_eq!(verify_owned(&mut rng, &claims, &Sequential), vec![0, 1]);

            let tweak = V::Signature::generator() * &Scalar::random(&mut rng);
            claims[5].signature += &tweak;
            assert_eq!(verify_owned(&mut rng, &claims, &Sequential), vec![0, 1, 5]);
        }

        #[test]
        fn test_verify_claims_ignores_inactive_publics() {
            verify_claims_ignores_inactive_publics::<MinPk>();
            verify_claims_ignores_inactive_publics::<MinSig>();
        }
    }

    fn verify_same_message_isolates_invalid<V: Variant>() {
        let mut rng = test_rng();
        let namespace = b"test";
        let message = b"message";
        let mut entries: Vec<_> = (0..7)
            .map(|_| {
                let (private, public) = keypair::<_, V>(&mut rng);
                (public, sign_message::<V>(&private, namespace, message))
            })
            .collect();
        let tweak = V::Signature::generator() * &Scalar::random(&mut rng);
        entries[0].1 += &tweak;
        entries[4].1 += &tweak;
        entries[6].1 += &tweak;
        for strategy in [
            Rayon::new(ThreadPoolBuilder::new(NZUsize!(1))).unwrap(),
            Rayon::new(ThreadPoolBuilder::new(NZUsize!(3))).unwrap(),
        ] {
            assert_eq!(
                verify_same_message::<_, V, _>(
                    &mut rng,
                    namespace,
                    message,
                    non_empty![@entries.iter().copied()],
                    &strategy,
                ),
                vec![0, 4, 6]
            );
        }
    }

    #[test]
    fn test_verify_same_message_isolates_invalid() {
        verify_same_message_isolates_invalid::<MinPk>();
        verify_same_message_isolates_invalid::<MinSig>();
    }
}

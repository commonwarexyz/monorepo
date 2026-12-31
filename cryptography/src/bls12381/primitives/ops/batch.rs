//! Batch verification for BLS12-381 signatures.
//!
//! This module provides batch verification functions that ensure each individual
//! signature is valid (not just the aggregate). Use [`aggregate`](super::aggregate) instead
//! if you only need to verify aggregate validity (more efficient).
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
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_math::algebra::{Additive, Space};
use commonware_parallel::Strategy;
use commonware_utils::iter::NonEmpty;
use core::num::NonZeroUsize;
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
        if self.len == 0 {
            return Vec::new();
        }

        // Initialize stack based on whether root is known invalid. Each node's right child is
        // pushed before its left, so invalid leaves are found in ascending order.
        let mut invalid = Vec::new();
        let mut stack = if root_invalid && self.len > 1 {
            // Skip root, start with its children.
            let mid = self.len / 2;
            vec![(3usize, mid, self.len), (2usize, 0, mid)]
        } else if root_invalid {
            // Single leaf and root is invalid means this leaf is invalid.
            invalid.push(0);
            return invalid;
        } else {
            vec![(1usize, 0usize, self.len)]
        };

        while let Some((node, start, end)) = stack.pop() {
            let (pk, sig) = self.tree[node].expect("node exists");

            // A valid subtree has only valid leaves.
            if V::verify(&pk, hm, &sig).is_ok() {
                continue;
            }

            // Invalid leaf found.
            if end - start == 1 {
                invalid.push(start);
                continue;
            }

            // Recurse into children to find invalid leaves.
            let mid = start + (end - start) / 2;
            stack.push((2 * node + 1, mid, end));
            stack.push((2 * node, start, mid));
        }

        invalid
    }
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
/// Returns the original indices of invalid signatures in ascending order.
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
    // An identity key and signature contribute nothing to either sum. Reject
    // identity signatures before a successful aggregate can hide them.
    let entries = entries.into_iter();
    let capacity = entries.size_hint().0;
    let mut pks = Vec::with_capacity(capacity);
    let mut sigs = Vec::with_capacity(capacity);
    let mut identities = Vec::new();
    for (index, (pk, sig)) in entries.enumerate() {
        if sig == V::Signature::zero() {
            identities.push(index);
        } else {
            pks.push(pk);
            sigs.push(sig);
        }
    }
    if pks.is_empty() {
        return identities;
    }

    // Every entry signs the same message, so hash it once for the shared pairing input.
    let hm = hash_with_namespace::<V>(V::MESSAGE, namespace, message);

    // Generate 128-bit random scalars (sufficient for batch verification security)
    let scalars: Vec<SmallScalar> = (0..pks.len())
        .map(|_| SmallScalar::random(&mut *rng))
        .collect();

    // Compute MSMs for pk and sig in parallel using 128-bit scalars.
    let (sum_pk, sum_sig) = par.join(
        || V::Public::msm(&pks, &scalars, par),
        || V::Signature::msm(&sigs, &scalars, par),
    );

    // A valid aggregate clears all remaining entries.
    if V::verify(&sum_pk, &hm, &sum_sig).is_ok() {
        return identities;
    }

    // Bisect the weighted entries to find other invalid signatures.
    let weighted_entries = par.map_collect_vec(
        scalars.iter().zip(pks.iter().zip(sigs.iter())),
        |(s, (&pk, &sig))| (pk * s, sig * s),
    );
    let failures = bisect::<V>(&weighted_entries, &hm, par);
    if identities.is_empty() {
        return failures;
    }

    // Merge the two sorted lists in input order. Only non-identity entries
    // advance the index into the filtered batch.
    //
    // original    0 1 2 3 4 5    identities at 0, 3
    // filtered    - 0 1 - 2 3    bisection rejects 1, 2
    // invalid     ^   ^ ^ ^
    let total = pks.len() + identities.len();
    let mut identities = identities.into_iter().peekable();
    let mut failures = failures.into_iter().peekable();
    let mut filtered = 0;
    (0..total)
        .filter(|index| {
            if identities.next_if_eq(index).is_some() {
                return true;
            }
            let failed = failures.next_if_eq(&filtered).is_some();
            filtered += 1;
            failed
        })
        .collect()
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

    // Generate 128-bit random scalars (sufficient for batch verification security)
    let scalars: Vec<SmallScalar> = (0..entries.len())
        .map(|_| SmallScalar::random(&mut *rng))
        .collect();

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
    use commonware_math::algebra::{CryptoGroup, Random};
    use commonware_parallel::{Sequential, mocks::explore};
    use commonware_utils::{non_empty, test_rng};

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

    fn invalid_indices<V: Variant>(
        rng: &mut impl CryptoRng,
        entries: &[(V::Public, V::Signature)],
    ) -> Vec<usize> {
        explore(|strategy| {
            verify_same_message::<_, V, _>(
                rng,
                b"test",
                b"message",
                non_empty![@entries.iter().copied()],
                strategy,
            )
        })
    }

    fn verify_same_message_detects_identity_signature<V: Variant>() {
        let mut rng = test_rng();
        let (private, public) = keypair::<_, V>(&mut rng);
        let namespace = b"test";
        let message = b"message";
        let valid = (public, sign_message::<V>(&private, namespace, message));
        let wrong = (public, sign_message::<V>(&private, namespace, b"other"));
        let identity = (V::Public::zero(), V::Signature::zero());
        let mut find = |entries: &[_]| invalid_indices::<V>(&mut rng, entries);

        // An identity signature is invalid even when the other entries verify.
        assert_eq!(find(&[(public, V::Signature::zero())]), [0]);
        assert_eq!(find(&[identity, identity]), [0, 1]);
        assert_eq!(find(&[valid, identity]), [1]);

        // Bisection must preserve the original positions across identity entries.
        assert_eq!(
            find(&[identity, valid, wrong, identity, wrong, valid]),
            [0, 2, 3, 4]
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
                let found = invalid_indices::<V>(&mut rng, &entries);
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
}

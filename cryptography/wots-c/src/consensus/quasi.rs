//! One-time authentication of a single byte for deterministic QUASI.
//!
//! In [deterministic QUASI](https://arxiv.org/abs/2612.06526), honest signers
//! agree on a statement before signing. Each signer authenticates one byte
//! of its encoding. A quorum of distinct coordinates binds the whole statement.
//!
//! ```text
//! byte b       secret             disclosed node            tip
//!    A           * ---- b steps ------> * --- 255-b steps --> *
//!    B           * --- 255-b steps ---> * ---- b steps -----> *
//!                                                             |
//!                                    leaf = hash(address, A, B)
//! ```
//!
//! The chains use the hash family and node width of the companion WOTS+C
//! variant. Labels must bind the epoch, profile and signer position.

use super::{
    CodecError, EpochConfig, EpochRoots, FlatSubtree, KEYGEN_LEAF_CHUNK,
    compute_merkle_root_from_path, slots_per_root, try_path,
};
use crate::{
    Label, PublicKey, SEED_LEN, Variant,
    scheme::{chain_tweak, private::HashSuite},
    simd::{ChainJob, MAX_N},
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use bytes::BufMut;
use commonware_codec::{Buf, Copying, DecodeExt as _, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::Secret;
use commonware_parallel::Strategy;
use core::fmt::{self, Debug};
use zeroize::Zeroizing;

mod rows;
pub use rows::{DecisionRows, RowCertificate, RowPath, VoteRows};

const START: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_QUASI_START";
const CHAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_QUASI_CHAIN";
const LEAF: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_QUASI_LEAF";

fn chains<V: Variant>(
    label: &Label,
    slot: u32,
    seed: &[u8; SEED_LEN],
    steps: [u8; 2],
) -> [ChainJob; 2] {
    // Expand both starts together. The chain index selects a separate step domain.
    let slot = slot.to_be_bytes();
    let key = V::Suite::hash_32(&[CHAIN, label, &slot]);
    let mut starts = Zeroizing::new([0; 2 * MAX_N]);
    V::Suite::expand_chain_starts(&[START, seed, label, &slot], &mut starts[..2 * V::N]);
    core::array::from_fn(|i| {
        let mut val = [0; MAX_N];
        val[..V::N].copy_from_slice(&starts[i * V::N..(i + 1) * V::N]);
        ChainJob {
            key,
            val,
            start_pos: chain_tweak(i, 0),
            steps: steps[i].into(),
        }
    })
}

fn leaf<V: Variant>(pair: &[ChainJob; 2]) -> PublicKey<V> {
    let hash = V::Suite::hash_32(&[
        LEAF,
        &pair[0].key,
        &pair[0].val[..V::N],
        &pair[1].val[..V::N],
    ]);
    PublicKey::decode(Copying(&hash[..V::N])).expect("node has the variant width")
}

/// Derives one batch of public leaves in slot order.
fn leaves<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    first: usize,
    count: usize,
) -> Vec<PublicKey<V>> {
    let mut jobs = Vec::with_capacity(2 * count);
    for slot in first..first + count {
        jobs.extend(chains::<V>(label, slot as u32, seed, [255, 255]));
    }
    V::Suite::run_chains(&mut jobs, V::N, None);
    jobs.as_chunks::<2>().0.iter().map(leaf::<V>).collect()
}

/// Secret seed and public authentication paths for one validator's decisions.
/// The caller owns the durable one-use guard for each slot.
pub struct DecisionTree<V: Variant, Q: EpochConfig> {
    seed: Secret<[u8; SEED_LEN]>,
    roots: EpochRoots<V, Q>,
    subtrees: Vec<FlatSubtree<V, Q>>,
}

impl<V: Variant, Q: EpochConfig> Debug for DecisionTree<V, Q> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecisionTree")
            .field("label", &self.roots.label)
            .finish_non_exhaustive()
    }
}

impl<V: Variant, Q: EpochConfig> DecisionTree<V, Q> {
    /// Builds all public nodes. A flat layout only stores the registered leaves.
    pub fn build(seed: [u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        // Flat registrations need no subtree allocations or sibling paths.
        let seed = Secret::new(seed);
        let per_root = slots_per_root::<Q>();
        let (roots, subtrees) = if per_root == 1 {
            let batches = strategy.map_collect_vec((0..Q::SLOTS).step_by(KEYGEN_LEAF_CHUNK), |i| {
                seed.expose(|s| leaves::<V>(s, &label, i, KEYGEN_LEAF_CHUNK.min(Q::SLOTS - i)))
            });
            (batches.into_iter().flatten().collect(), Vec::new())
        } else {
            // Keep the public levels so a late vote only has to derive its own two chains.
            let trees = strategy.map_collect_vec(0..Q::NUM_ROOTS, |r| {
                let mut nodes = Vec::with_capacity(per_root * V::N);
                for i in (0..per_root).step_by(KEYGEN_LEAF_CHUNK) {
                    let batch = seed.expose(|s| {
                        leaves::<V>(
                            s,
                            &label,
                            r * per_root + i,
                            KEYGEN_LEAF_CHUNK.min(per_root - i),
                        )
                    });
                    for node in batch {
                        nodes.extend_from_slice(node.as_ref());
                    }
                }
                FlatSubtree::<V, Q>::from_leaves(&label, r, nodes)
            });
            (trees.iter().map(FlatSubtree::root).collect(), trees)
        };
        Self {
            seed,
            roots: EpochRoots::new(label, roots).expect("one commitment per subtree"),
            subtrees,
        }
    }

    /// Public commitments to authenticate before voting starts.
    pub const fn roots(&self) -> &EpochRoots<V, Q> {
        &self.roots
    }

    /// Releases the two chain nodes for one reserved slot.
    ///
    /// Call only after spending the corresponding assigned vote slot. Never
    /// request a second byte from the same key, including after recovery.
    pub fn sign_once(&self, slot: u32, byte: u8) -> Option<Share<V, Q>> {
        if slot as usize >= Q::SLOTS {
            return None;
        }

        // Both chains stop at the positions determined by the one signed byte.
        let mut jobs = self
            .seed
            .expose(|seed| chains::<V>(&self.roots.label, slot, seed, [byte, 255 - byte]));
        V::Suite::run_chains(&mut jobs, V::N, None);
        let nodes = jobs.map(|j| {
            PublicKey::decode(Copying(&j.val[..V::N])).expect("node has the variant width")
        });

        // A height-zero tree has an empty path for every key.
        let width = slots_per_root::<Q>();
        let path = if width == 1 {
            Q::build_path(|_| unreachable!("flat trees have no siblings"))
        } else {
            self.subtrees[slot as usize / width].merkle_path(slot as usize % width)
        };
        Some(Share { nodes, path })
    }
}

/// Two disclosed nodes and the authentication path to the registered subtree.
/// The enclosing certificate determines the slot, signer and expected byte.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Share<V: Variant, Q: EpochConfig> {
    nodes: [PublicKey<V>; 2],
    path: Q::Path<PublicKey<V>>,
}

impl<V: Variant, Q: EpochConfig> Share<V, Q> {
    /// Recovers one candidate registered root per share, in input order.
    /// The caller must compare each root or authenticate the whole row.
    pub fn recover<'a>(
        slot: u32,
        shares: impl IntoIterator<Item = (Label, u8, &'a Self)>,
    ) -> Option<Vec<PublicKey<V>>> {
        if slot as usize >= Q::SLOTS {
            return None;
        }

        // Independent signers share the chain evaluation batch.
        let shares: Vec<_> = shares.into_iter().collect();
        let mut jobs = Vec::with_capacity(shares.len() * 2);
        for (label, byte, share) in &shares {
            let key = V::Suite::hash_32(&[CHAIN, label, &slot.to_be_bytes()]);
            for (i, pos) in [*byte, 255 - *byte].into_iter().enumerate() {
                let mut val = [0; MAX_N];
                val[..V::N].copy_from_slice(share.nodes[i].as_ref());
                jobs.push(ChainJob {
                    key,
                    val,
                    start_pos: chain_tweak(i, pos.into()),
                    steps: (255 - pos).into(),
                });
            }
        }
        V::Suite::run_chains(&mut jobs, V::N, None);

        // Bind the two endpoints to their key address before folding the path.
        shares
            .into_iter()
            .zip(jobs.as_chunks::<2>().0)
            .map(|((label, _, share), pair)| {
                let leaf = leaf::<V>(pair);
                let (_, root) = compute_merkle_root_from_path::<V, Q>(
                    &label,
                    slot,
                    leaf.as_ref(),
                    share.path.as_ref(),
                )?;
                PublicKey::decode(Copying(&root[..V::N])).ok()
            })
            .collect()
    }
}

impl<V: Variant, Q: EpochConfig> FixedSize for Share<V, Q> {
    const SIZE: usize = (2 + Q::SUBTREE_HEIGHT) * PublicKey::<V>::SIZE;
}

impl<V: Variant, Q: EpochConfig> Write for Share<V, Q> {
    fn write(&self, buf: &mut impl BufMut) {
        for node in self.nodes.iter().chain(self.path.as_ref()) {
            node.write(buf);
        }
    }
}

impl<V: Variant, Q: EpochConfig> Read for Share<V, Q> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            nodes: [PublicKey::read(buf)?, PublicKey::read(buf)?],
            path: try_path::<V, Q, _>(|| PublicKey::read(buf))?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, Q: EpochConfig> arbitrary::Arbitrary<'_> for Share<V, Q> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            nodes: [u.arbitrary()?, u.arbitrary()?],
            path: try_path::<V, Q, _>(|| u.arbitrary())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TreeLayout, WotsCBlake3W512, WotsCSha3W16, WotsCSha256_192, WotsCSha256_256};
    use commonware_codec::{Encode, FixedSize};
    use commonware_parallel::Sequential;

    fn round_trip<V: Variant, Q: EpochConfig>() {
        let label = [19; 16];
        let tree = DecisionTree::<V, Q>::build([7; 32], label, &Sequential);
        assert_eq!(tree.roots().roots().len(), Q::NUM_ROOTS);
        assert!(tree.sign_once(Q::SLOTS as u32, 1).is_none());

        // Exercise endpoints and interior steps with a fresh key per statement.
        for (slot, byte) in [(0, 0), (1, 17), (2, 250), (3, 255)] {
            let share = tree.sign_once(slot, byte).unwrap();
            let bytes = share.encode();
            assert_eq!(bytes.len(), Share::<V, Q>::SIZE);
            assert!(Share::<V, Q>::decode(bytes.slice(..bytes.len() - 1)).is_err());
            let decoded = Share::<V, Q>::decode(bytes).unwrap();
            assert_eq!(decoded, share);

            // Pool different claimed statements and keep the output order.
            let registered = &tree.roots().roots()[slot as usize >> Q::SUBTREE_HEIGHT];
            let candidates = Share::recover(
                slot,
                [
                    (label, byte ^ 1, &share),
                    (label, byte, &decoded),
                    ([20; 16], byte, &share),
                ],
            )
            .unwrap();
            assert_ne!(&candidates[0], registered);
            assert_eq!(&candidates[1], registered);
            assert_ne!(&candidates[2], registered);
        }
    }

    #[test]
    fn quasi_chains_and_merkle_paths() {
        round_trip::<WotsCBlake3W512, TreeLayout<4, 0>>();
        round_trip::<WotsCSha3W16, TreeLayout<1, 2>>();
        round_trip::<WotsCSha256_192, TreeLayout<2, 1>>();
        round_trip::<WotsCSha256_256, TreeLayout<4, 0>>();
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;
        use commonware_cryptography::ed25519;

        type Layout = TreeLayout<2, 2>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Share<WotsCBlake3W512, Layout>> => 64,
            CodecConformance<RowPath<Layout>> => 64,
            CodecConformance<RowCertificate<ed25519::PublicKey, WotsCBlake3W512, Layout>> => 64,
        }
    }
}

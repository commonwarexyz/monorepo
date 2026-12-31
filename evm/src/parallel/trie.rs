//! Build an Ethereum ordered trie from complete branches of 256 leaves.
//!
//! ```text
//! transaction index     RLP key        worker
//!   1 .. 127             01 .. 7f      |
//!   0                      80          | top
//! 128 .. 255             81 80 .. ff   |
//! 256 .. 511             82 01 | 00 .. ff   A
//! 512 .. 767             82 02 | 00 .. ff   B
//! 768 .. 770             82 03 | 00 .. 02   top
//! ```
//!
//! Above 255, every aligned run of 256 indices shares an RLP prefix
//! and spans every final byte. Its root is a full branch, always large
//! enough for a hash reference. A partial run can contain a compressed
//! path or an inline node, so the top builder takes those leaves directly.

use alloy_primitives::B256;
use alloy_rlp::Encodable as _;
use alloy_trie::{
    HashBuilder, Nibbles, TrieMask,
    nodes::{BranchNodeRef, LeafNodeRef, RlpNode},
    root::adjust_index_for_rlp,
};
use commonware_cryptography_keccak::keccak256_many;
use commonware_parallel::Strategy;

const RADIX: usize = 16;
const WIDTH: usize = RADIX * RADIX;

// A short child is its own RLP reference. Longer children use Keccak-256.
fn references(rlps: &[Vec<u8>; RADIX]) -> [RlpNode; RADIX] {
    let mut hashes = [[0; 32]; RADIX];
    keccak256_many(rlps, &mut hashes);
    std::array::from_fn(|i| {
        if rlps[i].len() < B256::len_bytes() {
            RlpNode::from_rlp(&rlps[i])
        } else {
            RlpNode::word_rlp(&B256::from(hashes[i]))
        }
    })
}

// The last byte selects two branches. All their children exist, so
// every leaf has the empty remaining path. Alloy encodes both levels.
//
//    00 ... 0f     10 ... 1f         f0 ... ff
//     |      |      |      |          |      |
//     +-- 0 -+      +-- 1 -+    ...   +-- f -+
//         |             |                 |
//         +-------------+-----------------+
//                       |
//                     root
fn complete<'a, T, V: AsRef<[u8]>>(items: &'a [T], encode: &impl Fn(&'a T) -> V) -> B256 {
    let full = TrieMask::from(u16::MAX);
    let empty = Nibbles::default();
    let mut leaves: [Vec<u8>; RADIX] = std::array::from_fn(|_| Vec::new());
    let mut branches: [Vec<u8>; RADIX] = std::array::from_fn(|_| Vec::new());

    // Reuse the leaf buffers across the sixteen rows.
    let (rows, _) = items.as_chunks::<RADIX>();
    for (row, parent) in rows.iter().zip(&mut branches) {
        for (item, leaf) in row.iter().zip(&mut leaves) {
            leaf.clear();
            let value = encode(item);
            let node = LeafNodeRef::new(&empty, value.as_ref());
            leaf.reserve(node.length());
            node.encode(leaf);
        }
        BranchNodeRef::new(&references(&leaves), full).encode(parent);
    }
    BranchNodeRef::new(&references(&branches), full)
        .rlp(&mut Vec::new())
        .as_hash()
        .expect("a complete branch has a hash reference")
}

pub(crate) fn root<'a, T: Sync, V: AsRef<[u8]>>(
    items: &'a [T],
    encode: impl Fn(&'a T) -> V + Sync,
    strategy: &impl Strategy,
) -> B256 {
    // Each worker sees only the final byte of the key.
    let (runs, _) = items.as_chunks::<WIDTH>();
    let branches = strategy.map_collect_vec(runs.iter().skip(1), |chunk| complete(chunk, &encode));

    // Only the first run needs to move zero behind 127 in RLP order.
    let key = |index: usize| Nibbles::unpack(alloy_rlp::encode_fixed_size(&index));
    let mut top = HashBuilder::default();
    for i in 0..items.len().min(WIDTH) {
        let index = adjust_index_for_rlp(i, items.len());
        top.add_leaf(key(index), encode(&items[index]).as_ref());
    }

    // Join the complete branches in order and finish the tail.
    let mut start = WIDTH;
    for hash in branches {
        let encoded = alloy_rlp::encode_fixed_size(&start);
        let prefix = Nibbles::unpack(&encoded[..encoded.len() - 1]);
        top.add_branch(prefix, hash, false);
        start += WIDTH;
    }
    for (i, item) in items.iter().enumerate().skip(start) {
        top.add_leaf(key(i), encode(item).as_ref());
    }
    top.root()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_evm_rules::{
        CanonicalReceipt, compute_receipts_root, compute_transactions_root,
    };
    use commonware_parallel::Sequential;

    #[test]
    fn ordered_roots_match_alloy_at_index_widths_and_partial_branches() {
        // Vary both the bytes and the inline-node boundary. The last full
        // branch uses a three-byte index with a different RLP prefix.
        let items: Vec<_> = (0..65_792u32)
            .map(|i| i.to_be_bytes().repeat(i as usize % 10))
            .collect();
        for len in [
            0, 1, 2, 127, 128, 129, 255, 256, 257, 511, 512, 513, 768, 771, 65_792,
        ] {
            let input = &items[..len];
            assert_eq!(
                root(input, Vec::as_slice, &Sequential),
                compute_transactions_root(input),
                "length {len}"
            );
        }

        // Typed receipts include cumulative gas and each receipt's bloom.
        let receipts: Vec<_> = (0..1031)
            .map(|i| {
                CanonicalReceipt::new(
                    if i % 2 == 0 { 0x7a } else { 2 },
                    i % 3 != 0,
                    (i + 1) * 21_000,
                    vec![],
                )
            })
            .collect();
        assert_eq!(
            root(&receipts, CanonicalReceipt::encoded_2718, &Sequential),
            compute_receipts_root(&receipts).1
        );
    }
}

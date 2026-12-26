//! The claims about this crate's hashing. Every function here returns `true` on every input; Lean
//! proves it for each function of this module, and fails if one is missing. Each claim takes one
//! input of [`inputs`], which holds everything it quantifies over.
//!
//! The claims cover `Operation::portable` on the scalar backend, which runs on a machine without a
//! native one, with one lane in the loops over several chunks, parents or output blocks. The paths of the
//! instruction profiles (`x86_v4c`, `neon` and `arm_v9`) and of 256-bit registers are TESTED ONLY, by
//! `all_profiles_agree_*`. No claim covers `hash_many` and the other batch functions, `hash_parts`,
//! `finalize_xof` or `derive_key`.

#[path = "claims/inputs.rs"]
pub(crate) mod inputs;

use super::environment::{
    harness::{concat, fits, is_subtree, same, stream},
    model,
};
use crate::{
    Hasher, hash,
    hazmat::{Mode, hash_subtree_non_root, merge_subtrees_non_root, merge_subtrees_root},
    keyed_hash,
};

/// **One-shot hashing is BLAKE3.** (Safety and liveness.) `hash` of `input.message` returns, and
/// its digest is the one that the definition in `environment::model` gives, unless the message has
/// more than `isize::MAX` bytes, which no Rust slice has. Production has a path of its own for one
/// block, for whole blocks up to a chunk, for shorter messages, and for 4, 8 and 16 chunks; the
/// others walk the tree in batches and merge on a stack. A wrong flag, counter, padding or merge in
/// any of them gives another digest for some message, and so a peer that disagrees.
/// Link to production: calls `Hash::as_bytes`, `hash`.
/// Depends 12% on formal code (statement 1%, assumptions 10%, plumbing 1%) of 1672 lines.
pub(crate) fn hash_is_blake3(input: &inputs::HashIsBlake3) -> bool {
    if !fits(&input.message) {
        return true;
    }
    same(
        hash(&input.message).as_bytes(),
        &model::hash(&input.message),
    )
}

/// **Keyed hashing is BLAKE3.** (Safety and liveness.) `keyed_hash` of `input.message` under
/// `input.key` returns the tag of the `keyed_hash` mode, unless the message has more than
/// `isize::MAX` bytes, which no Rust slice has. The mode has its own flag, which every compression
/// must carry, and its key replaces the initial value in the chunks and in the parents: a kernel
/// that kept either from the unkeyed mode would pass `hash_is_blake3` and fail this claim.
/// Link to production: calls `Hash::as_bytes`, `keyed_hash`.
/// Depends 13% on formal code (statement 1%, assumptions 11%, plumbing 1%) of 1565 lines.
pub(crate) fn keyed_hash_is_blake3(input: &inputs::KeyedHashIsBlake3) -> bool {
    if !fits(&input.message) {
        return true;
    }
    same(
        keyed_hash(&input.key, &input.message).as_bytes(),
        &model::keyed_hash(&input.key, &input.message),
    )
}

/// **Streaming hashes the concatenation of the updates.** (Safety and liveness.) A new `Hasher`
/// that absorbs `input.updates` in order returns the digest of their concatenation, unless its
/// length overflows `usize`, where the definition has no slice to hash. The updates have any
/// lengths, empty ones included, so a buffered chunk can end anywhere, and `update` hashes the
/// aligned subtrees between them in one call and merges them on its stack. A subtree that is not
/// aligned, or a full chunk taken before it is known not to be the last, gives a wrong digest only
/// for some ways to cut a message, which tests with fixed cuts can miss.
/// Link to production: calls `Hash::as_bytes`, `Hasher::finalize`, `Hasher::new`, `Hasher::update`.
/// Depends 9% on formal code (statement 0%, assumptions 7%, plumbing 2%) of 2398 lines.
pub(crate) fn streaming_is_blake3(input: &inputs::StreamingIsBlake3) -> bool {
    let Some(message) = concat(&input.updates) else {
        return true;
    };
    same(
        stream(Hasher::new(), &input.updates).as_bytes(),
        &model::hash(&message),
    )
}

/// **A subtree hashed on its own is that subtree of BLAKE3.** (Safety and liveness.)
/// `hash_subtree_non_root` of `input.bytes` at `input.offset` returns the chaining value that the
/// definition gives the subtree there, unless `is_subtree` rejects the input: production asks for
/// bytes that are not empty, an offset at a chunk, and a length of at most the largest power of two
/// that divides an offset other than zero, and the offsets of the bytes must fit in `u64`. Workers
/// that split a message call this function; a counter relative to the subtree instead of the
/// message, or a root flag, would show only in the merged digest.
/// Link to production: calls `hazmat::hash_subtree_non_root`.
/// Depends 13% on formal code (statement 1%, assumptions 11%, plumbing 1%) of 1611 lines.
pub(crate) fn subtree_is_blake3(input: &inputs::SubtreeIsBlake3) -> bool {
    if !is_subtree(&input.bytes, input.offset) {
        return true;
    }
    same(
        &hash_subtree_non_root(&input.bytes, input.offset, Mode::Hash),
        &model::tree(
            &model::IV,
            &input.bytes,
            input.offset / model::CHUNK as u64,
            0,
            0,
        ),
    )
}

/// **Merging two subtrees is a parent node of BLAKE3.** (Safety and liveness.)
/// `merge_subtrees_non_root` and `merge_subtrees_root` of `input.left` and `input.right` return the
/// inner node and the root of the definition over these two chaining values, whatever they are.
/// With `subtree_is_blake3`, this is what a caller that splits a message needs to know of this
/// crate: the two differ in the root flag alone, and swapping them is a length extension or a wrong
/// digest.
/// Link to production: calls `Hash::as_bytes`, `hazmat::merge_subtrees_non_root`, `hazmat::merge_subtrees_root`.
/// Depends 9% on formal code (statement 1%, assumptions 8%, plumbing 0%) of 1597 lines.
pub(crate) fn merge_is_blake3(input: &inputs::MergeIsBlake3) -> bool {
    let inner = merge_subtrees_non_root(&input.left, &input.right, Mode::Hash);
    let root = merge_subtrees_root(&input.left, &input.right, Mode::Hash);
    same(
        &inner,
        &model::parent(&model::IV, &input.left, &input.right, 0, 0),
    ) && same(
        root.as_bytes(),
        &model::parent(&model::IV, &input.left, &input.right, 0, model::ROOT),
    )
}

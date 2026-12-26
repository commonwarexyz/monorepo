//! The inputs of the claims of [`super`]: one struct per claim, named for it, holding everything
//! the claim quantifies over.

use super::super::alloc::vec::Vec;

/// The input of [`super::hash_is_blake3`].
pub struct HashIsBlake3 {
    /// The message hashed.
    pub message: Vec<u8>,
}

/// The input of [`super::keyed_hash_is_blake3`].
pub struct KeyedHashIsBlake3 {
    /// The key.
    pub key: [u8; 32],
    /// The message authenticated.
    pub message: Vec<u8>,
}

/// The input of [`super::streaming_is_blake3`].
pub struct StreamingIsBlake3 {
    /// The argument of each `update`, in order.
    pub updates: Vec<Vec<u8>>,
}

/// The input of [`super::subtree_is_blake3`].
pub struct SubtreeIsBlake3 {
    /// The bytes of the subtree.
    pub bytes: Vec<u8>,
    /// Where they start in the message.
    pub offset: u64,
}

/// The input of [`super::merge_is_blake3`].
pub struct MergeIsBlake3 {
    /// The chaining value of the left subtree.
    pub left: [u8; 32],
    /// The chaining value of the right subtree.
    pub right: [u8; 32],
}

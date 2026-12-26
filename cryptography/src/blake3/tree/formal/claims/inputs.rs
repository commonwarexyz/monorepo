//! The inputs of the claims of [`super`]: one struct per claim, named for it, holding everything
//! the claim quantifies over.

use super::super::alloc::vec::Vec;

/// The input of [`super::hash_across_is_blake3`].
pub(crate) struct HashAcrossIsBlake3 {
    /// The message.
    pub message: Vec<u8>,
    /// Where the strategy splits the message, in chunks.
    pub cuts: Vec<usize>,
}

/// The input of [`super::hash_many_is_blake3`].
pub(crate) struct HashManyIsBlake3 {
    /// The messages, in order.
    pub messages: Vec<Vec<u8>>,
    /// Where the strategy splits the units of the messages.
    pub cuts: Vec<usize>,
}

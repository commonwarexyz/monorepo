//! What the adversary controls: the shards a malicious encoder or peer hands out, and the values
//! a dishonest encoder commits to in place of a codeword. A claim quantifies over every value of
//! these types, so nothing here constrains the adversary beyond the types themselves.

use super::super::environment::rules::Chunk;

/// Shards an adversary hands out: any bytes, at any index, with any opening `P`.
pub(crate) type Shards<P> = Vec<Chunk<Vec<u8>, P>>;

/// Values a dishonest encoder commits to: any shards, not necessarily a codeword.
pub(crate) type Codeword = Vec<Vec<u8>>;

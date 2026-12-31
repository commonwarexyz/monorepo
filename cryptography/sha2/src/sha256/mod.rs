//! SHA-256 (FIPS 180-4) for messages, Merkle nodes and independent batches.
//!
//! [hash] and [hash_parts] hash a single message. [hash_pair_parts] and [hash_many] interleave
//! independent messages on one thread. Use [Hasher] when the input arrives in pieces.
//!
//! A message must fit the 64-bit length field, which counts bits. The hashing APIs panic
//! if a message reaches 2^61 bytes.
//!
//! ```
//! use commonware_cryptography_sha2::sha256::{hash, hash_many, hash_parts, Hasher};
//!
//! let mut h = Hasher::new();
//! h.update(b"ab").update(b"c");
//! assert_eq!(h.finalize(), hash_parts(&[b"a", b"bc"]));
//!
//! let mut out = [[0; 32]; 2];
//! hash_many(&[b"abc", b"xyz"], &mut out);
//! assert_eq!(out, [hash(b"abc"), hash(b"xyz")]);
//! ```
//!
//! # Packing Merkle nodes and positioned updates
//!
//! `hash_parts` builds compression blocks directly from borrowed fields for binary Merkle tree
//! (BMT) and Merkle mountain range (MMR) parents. The same technique works for QMDB updates. Each
//! row shows one message. Brackets give field sizes in bytes. The last eight bytes encode the total
//! length in bits.
//!
//! ```text
//!                   block 0 (64 bytes)                 block 1 (64 bytes)
//!              +--------------------------------+---------------------------+
//! BMT parent   | left[32] | right[32]           | pad              | 512    |
//! MMR parent   | pos[8] | left[32] | right[24]  | right[8]  | pad  | 576    |
//! QMDB update  | pos[8] | operation[56]         | rest[9]   | pad  | 584    |
//!   + next key | pos[8] | operation[56]         | rest[41]  | pad  | 840    |
//!              +--------------------------------+---------------------------+
//! ```
//!
//! A 32-byte digest and a four- or eight-byte position form a 36- or 40-byte leaf. Both fit in a
//! single padded block. A BMT parent fills the first block exactly, so every BMT parent shares the
//! same padding block and the hardware SHA kernels can reuse its message schedule. An MMR position
//! pushes the last eight bytes of the right child into the second block.
//!
//! The QMDB examples use a one-byte tag, a 32-byte key and a 32-byte value. The ordered update
//! appends a 32-byte next key. Knowing the suffix length lets the kernel pack the last block
//! without joining the slices.
//!
//! `hash_pair_parts` interleaves two parents with the same layout. For `hash_many`, adjacent
//! messages of equal length can share the round loop. NEON processes groups of four, then pairs and
//! singles. On x86v4c, short groups use SHA-NI pairs or a single stream. For larger groups, the
//! kernel transposes up to sixteen messages into AVX-512 lanes.
//!
//! # Block compression
//!
//! Each call advances every state by one 64-byte block. Supply message words in big-endian
//! order and include any padding and length field in the blocks. Start each message with [IV].
//!
//! [compress_scalar] advances a single state without a backend token.
//! [compress_many], [compress_many_x86_v4c], [compress_many_x86_v4c_groups] and [PreparedBlock]
//! group the same word of each message in a vector.
//! [compress_neon] and [compress_sha_ni] group consecutive words of one message in a register.
//!
//! ```text
//!                     register 0          register 1
//!    compress_many    A0 A1 A2 A3 ...     B0 B1 B2 B3 ...
//!    hardware SHA     A0 B0 C0 D0         E0 F0 G0 H0
//! ```
//!
//! Select the compressor once per batch inside the backend's target-feature scope. When passing
//! it to a generic loop, use an `#[inline(always)]` closure so the rounds retain those features.

mod batch;
mod compress;
mod message;
mod stream;

pub use batch::hash_many;
pub(crate) use batch::{hash_group, x86_v4c_min_width};
pub use compress::{
    IV, PreparedBlock, compress_many, compress_many_x86_v4c, compress_many_x86_v4c_groups,
    compress_neon, compress_scalar, compress_sha_ni,
};
pub use message::{hash, hash_pair_parts, hash_parts};
pub use stream::Hasher;

#[inline]
const fn check_length(bytes: u64) {
    assert!(bytes <= u64::MAX / 8, "SHA-256 bit length exceeds u64");
}

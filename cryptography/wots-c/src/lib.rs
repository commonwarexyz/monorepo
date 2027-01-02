//! WOTS+C one-time signatures for individual messages, ordered streams and consensus votes.
//!
//! A [Variant] pairs a [HashFamily] ([Blake3], [Sha256] or [Sha3]) with a [Parameters] profile. The
//! profile sets the node width `n` in bytes, radix `w`, chain count `l` and target digit sum.
//!
//! ```text
//!   profile        chain bits    n     w    l    target sum   sig bytes   chained sig
//!   ------------   ----------   --  ----   --   -----------   ---------   -----------
//!   W2048                 128   16  2048   11        13,300         192           208
//!   W1024                 128   16  1024   12         7,200         208           224
//!   W512                  128   16   512   14         4,900         240           256
//!   W256                  128   16   256   16         2,585         272           288
//!   W256Balanced          128   16   256   16         2,040         272           288
//!   W16                   128   16    16   32           240         528           544
//!   W256_192              192   24   256   24         3,060         600           624
//!   W256_256              256   32   256   32         4,080       1,056         1,088
//! ```
//!
//! The chain nodes have `8 * n` bits. All profiles use a 256-bit message prehash, so classical
//! collision resistance is at most 128 bits.
//!
//! Use each `(seed, label, counter)` with one variant and sign at most once.
//!
//! `commonware-simd` selects the backend for chain evaluation, salt search and batch verification.
//!
//! - [PreparedKey] stores the chain tables for one [PublicKey] and [Signature].
//! - [ChainSigner] and [ChainVerifier] advance one key per [ChainedSignature].
//! - [consensus] and [impl_certificate_wots_c!] authenticate vote keys with epoch Merkle trees.
//! - [commonware-stream-wots-c](https://docs.rs/commonware-stream-wots-c) authenticates ordered
//!   records with chained signatures.
//!
//! # Preparing a signature
//!
//! The message digest and salt determine one digit per chain for a given key. The signer searches
//! for a salt that satisfies the profile's digit constraints. A prepared key stores every chain
//! position, so after the search the signer can gather the selected nodes directly. A stateless
//! signer computes each chain only as far as its digit.
//!
//! For `W16`, each chain has 16 positions. A digit of 5 divides the work between the signer and
//! verifier.
//!
//! ```text
//! position      0 -----------> 5 ---------------------> 15
//!               |    5 steps   |       10 steps          |
//!            secret        signed node                  tip
//!                              |                         |
//!                          signature              public key input
//! ```
//!
//! The 32 digits sum to 240. Verification therefore needs `32 * 15 - 240 = 240` chain steps in
//! total. `verify_batch` checks the digits first, pools chains across signatures that pass this
//! check, then compares each recovered key with the expected key at the original input index.
//!
//! # Searching several salts per compression
//!
//! The salt counter is separate from the counter that identifies the one-time key. For BLAKE3
//! profiles with 16-byte nodes, each keyed output block supplies four candidate digests. The high
//! counter bits select the block number and the low two bits select the digest.
//!
//! ```text
//! input    [48 zero bytes | 12-byte salt prefix | block number 1]
//!                                   |
//!                             keyed BLAKE3
//!                                   |
//! output        [  0..16  | 16..32  | 32..48  | 48..64  ]   bytes
//! counter           4         5         6         7
//!                                       |
//!                          salt = prefix || LE32(6)
//! ```
//!
//! The signer derives the salt prefix from secret key material and the message digest. Both parties
//! derive the BLAKE3 key from the label, one-time key counter and message digest.
//!
//! SIMD lanes test consecutive blocks together. If counter 6 is the first match, the signer appends
//! 6 to the prefix as a little-endian 32-bit integer. The verifier goes directly to bytes 32
//! through 47 of block 1.
//!
//! # Zeroization
//!
//! A signer keeps its seed and the salt key of each prepared key in a
//! [commonware_cryptography::Secret] block, and its chain tables in vectors. All of them are wiped
//! on drop, and moving a signer copies pointers. A chained signer reuses the tables of its last
//! keys and wipes them when it drops. Key generation and signing wipe the buffers that hold the
//! seed, chain nodes or salt keys from one step to the next. Verification handles only public nodes
//! and wipes nothing.
//!
//! Not wiped are:
//!
//! - registers, and copies that the compiler makes on the stack
//! - the input and the output of a single chain step
//! - the chaining values of BLAKE3 when it hashes the chain tips of a [W256_256] key, which cross a
//!   chunk boundary together with the prefix of 58 bytes, and the last block of the first chunk,
//!   which holds 64 bytes of the tips
//!
//! Every function borrows the seed. The caller wipes its own copy.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

// Gate the module directly so its exported macro remains accessible by absolute path.
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
pub mod consensus;
commonware_macros::stability_mod!(ALPHA, pub mod merkle);
commonware_macros::stability_mod!(ALPHA, mod scheme);
commonware_macros::stability_mod!(ALPHA, mod simd);

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;
    use commonware_utils::MAX_ALLOCATION_BYTES;

    /// Low-level hashing for one-time key chains.
    ///
    /// The functions wipe the buffers that they keep secret nodes in, on return and on unwind. The
    /// input and the output of a single step stay on the stack. The caller owns and wipes the jobs, the
    /// table and the expanded starts, for example in [chains::Nodes].
    #[doc(hidden)]
    pub mod chains {
        use crate::scheme::{HashFamily, private::HashSuite as _};
        pub use crate::{
            scheme::{Nodes, chain_tweak as tweak},
            simd::{ChainJob as Job, MAX_N, Visibility},
        };

        /// Expands framed secret key material into concatenated starting chain nodes.
        #[inline]
        pub fn expand_starts<H: HashFamily>(parts: &[&[u8]], out: &mut [u8]) {
            H::Suite::expand_chain_starts(parts, out);
        }

        /// Advances independent chains in place with the hash family `H`.
        ///
        /// Returns immediately when `jobs` is empty. For nonempty jobs, pass a node width `n` of
        /// `16`, `24`, or `32` bytes. [Visibility::Public] wipes nothing.
        #[inline]
        pub fn run<H: HashFamily>(jobs: &mut [Job], n: usize, visibility: Visibility) {
            H::Suite::run_chains(jobs, n, visibility);
        }

        /// Works like [run] for secret nodes and writes each of them to `table`.
        ///
        /// `stride` must be at least `jobs.len()` and `table` must hold at least
        /// `(max_steps + 1) * (n / 4) * stride` words. Each step `completed_steps` (starting at `0` for
        /// the initial node) writes word `w` (`0..n / 4`, little-endian `u32`) of job `j` at index
        /// `(completed_steps * (n / 4) + w) * stride + j`.
        #[inline]
        pub fn fill_table<H: HashFamily>(
            jobs: &mut [Job],
            n: usize,
            table: &mut [u32],
            stride: usize,
        ) {
            H::Suite::fill_table(jobs, n, table, stride);
        }
    }

    /// A forest of `ROOTS` complete binary Merkle trees, each `HEIGHT` edges tall.
    ///
    /// Each path carries one hash per level. The root count must be a power of two
    /// and the total number of keys must fit in a 32-bit slot count.
    ///
    /// ```
    /// use commonware_cryptography_wots_c::TreeLayout;
    ///
    /// type Keys = TreeLayout<4096, 5>;
    /// assert_eq!(Keys::SLOTS, 131_072);
    /// ```
    #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
    pub struct TreeLayout<const ROOTS: usize, const HEIGHT: usize>;

    impl<const ROOTS: usize, const HEIGHT: usize> TreeLayout<ROOTS, HEIGHT> {
        /// Number of one-time keys across all roots.
        pub const SLOTS: usize = {
            assert!(ROOTS.is_power_of_two());
            assert!(HEIGHT < u32::BITS as usize && ROOTS <= (u32::MAX as usize >> HEIGHT));

            // Each packed subtree and the tree above the roots must fit in a single allocation.
            assert!((1usize << HEIGHT) <= MAX_ALLOCATION_BYTES / (2 * simd::MAX_N));
            assert!(ROOTS <= MAX_ALLOCATION_BYTES / (2 * 32));
            ROOTS << HEIGHT
        };
    }

    pub use scheme::{
        BatchItem, Blake3, ChainSigner, ChainVerifier, ChainedSignature, Error, HashFamily, LABEL_LEN, Label,
        Parameters, PreparedKey, PublicKey, SEED_LEN, Sha3, Sha256, Signature, Variant, W16, W256,
        W256_192, W256_256, W256Balanced, W512, W1024, W2048, WotsC, WotsCBlake3_192,
        WotsCBlake3_256, WotsCBlake3W16, WotsCBlake3W256, WotsCBlake3W256Balanced, WotsCBlake3W512,
        WotsCBlake3W1024, WotsCBlake3W2048, WotsCSha3_192, WotsCSha3_256, WotsCSha3W16,
        WotsCSha3W256, WotsCSha3W256Balanced, WotsCSha3W512, WotsCSha3W1024, WotsCSha3W2048,
        WotsCSha256_192, WotsCSha256_256, WotsCSha256W16, WotsCSha256W256, WotsCSha256W256Balanced,
        WotsCSha256W512, WotsCSha256W1024, WotsCSha256W2048, verify_batch,
    };
});

//! BLAKE3 hashing, key derivation and extendable output.
//!
//! The SIMD kernels process multiple chunks or independent messages on one thread. Callers can
//! split work across threads with the `hazmat` subtree API. [Blake3] implements
//! [commonware_cryptography::Hasher] and splits large messages across a caller's strategy.
//!
//! ```
//! use commonware_cryptography::Hasher;
//! use commonware_cryptography_blake3::Blake3;
//!
//! let digest = Blake3::hash(&[b"hello", b" world"]);
//! assert_eq!(digest.as_ref(), commonware_cryptography_blake3::hash(b"hello world").as_bytes());
//! ```
//!
//! # From chunks to parents
//!
//! The sixteen 64-byte blocks of a 1 KiB chunk must run in sequence. Different chunks can advance
//! together. For a 32 KiB message, the AVX-512 kernel runs two groups of sixteen lanes. Each lane
//! has its own chunk counter and produces an eight-word chaining value (CV).
//!
//! ```text
//!                group A                       group B
//! chunks      0     1     2     3   ...     16    17    18    19   ...
//!             |     |     |     |            |     |     |     |
//!            CV0   CV1   CV2   CV3          CV16  CV17  CV18  CV19
//!             +--+--+     +--+--+            +--+--+     +--+--+
//!                v           v                  v           v
//! parent         0           1                  8           9
//! packed lane    0           1                  2           3
//! ```
//!
//! Each parent block holds the left child's eight words followed by the right child's eight. A
//! shuffle takes two sibling pairs from each group, putting parents 0, 1, 8 and 9 in the first four
//! lanes. The next compression reads this layout directly, saving a transpose back to chunk order.
//!
//! The same pairing reduces each level of the tree. Only the last parent of the whole message sets
//! the root flag. A subtree that feeds another parent returns a CV without that flag.
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_mod!(ALPHA, mod compress);
commonware_macros::stability_mod!(ALPHA, mod keyed);
commonware_macros::stability_mod!(ALPHA, mod simd);
commonware_macros::stability_mod!(ALPHA, mod tree);

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    use compress::{
        CHUNK_END, CHUNK_START, CompressBlockOp, CompressPairRootOp, CompressRoot2BlocksOp,
        DERIVE_KEY_MATERIAL, IV, KEYED_HASH, PARENT, ROOT, words_from_le_bytes_32,
    };
    use core::fmt;
    pub use keyed::{KeyedBlocks, KeyedCounterBlocks};
    mod scheme;
    pub use scheme::Blake3;
    use simd::{
        hash_chains_64_16, hash_many_32, hash_many_4k_as_ref, hash_many_equal_single_chunk,
        hash_pair_1_block, hash_pair_2_blocks, hash_pairs_64_root,
    };
    use tree::{
        ChunkState, MAX_STACK_DEPTH, Output, compress_subtree_non_root, derive_context_key,
        hash_one_shot, hash_parts_short, parent_cv, parent_output,
    };
    use subtle::ConstantTimeEq;
    use zeroize::Zeroize;

    /// The default BLAKE3 digest length in bytes (32).
    pub const OUT_LEN: usize = 32;

    /// The BLAKE3 key length in bytes (32).
    pub const KEY_LEN: usize = 32;

    /// The BLAKE3 internal compression block length in bytes (64).
    pub const BLOCK_LEN: usize = 64;

    /// The BLAKE3 Merkle chunk length in bytes (1024).
    pub const CHUNK_LEN: usize = 1024;

    /// A 32-byte BLAKE3 digest.
    ///
    /// `PartialEq` compares all 32 bytes in constant time so [keyed_hash] tags can be checked with
    /// `==`.
    #[derive(Clone, Copy, Eq, Hash, Zeroize)]
    #[allow(clippy::derived_hash_with_manual_eq)]
    #[repr(transparent)]
    pub struct Hash([u8; OUT_LEN]);

    impl PartialEq for Hash {
        #[inline]
        fn eq(&self, other: &Self) -> bool {
            let mut diff = 0u64;
            for (a, b) in self
                .0
                .as_chunks::<8>()
                .0
                .iter()
                .zip(other.0.as_chunks::<8>().0)
            {
                diff |= u64::from_ne_bytes(*a) ^ u64::from_ne_bytes(*b);
            }
            diff.ct_eq(&0).into()
        }
    }

    impl Hash {
        /// Wraps raw digest bytes into a [struct@Hash].
        #[inline]
        pub const fn from_bytes(bytes: [u8; OUT_LEN]) -> Self {
            Self(bytes)
        }

        /// Returns a reference to the 32 digest bytes.
        #[inline]
        pub const fn as_bytes(&self) -> &[u8; OUT_LEN] {
            &self.0
        }
    }

    impl From<[u8; OUT_LEN]> for Hash {
        #[inline]
        fn from(bytes: [u8; OUT_LEN]) -> Self {
            Self(bytes)
        }
    }

    impl From<Hash> for [u8; OUT_LEN] {
        #[inline]
        fn from(hash: Hash) -> Self {
            hash.0
        }
    }

    impl AsRef<[u8]> for Hash {
        #[inline]
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl fmt::Debug for Hash {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Hash(")?;
            for b in self.0 {
                write!(f, "{b:02x}")?;
            }
            write!(f, ")")
        }
    }

    /// Computes the BLAKE3 hash of input.
    #[inline]
    pub fn hash(input: &[u8]) -> Hash {
        if input.len() <= CHUNK_LEN {
            if input.len() == BLOCK_LEN {
                let block: &[u8; BLOCK_LEN] = input.try_into().unwrap();
                return Hash(commonware_simd::dispatch(
                    crate::compress::CompressBlock64RootOp { block },
                ));
            }
            if input.len() > 64 && (input.len() & 63) == 0 {
                return Hash(commonware_simd::dispatch(
                    crate::compress::HashSingleChunkBlocksRootOp {
                        blocks: input.as_chunks::<64>().0,
                    },
                ));
            }
            return Hash(commonware_simd::dispatch(
                crate::compress::HashSingleChunkRootOp { input },
            ));
        }
        Hash(hash_one_shot(&IV, input, 0))
    }

    /// Hashes the concatenation of `parts` in order.
    #[inline]
    pub fn hash_parts(parts: &[&[u8]]) -> Hash {
        // The common Merkle node layouts fit in one or two compression blocks.
        match parts {
            [single] => hash(single),
            [p, l, r] if p.len() == 8 && l.len() == 32 && r.len() == 32 => {
                let mut block0 = [0u8; 64];
                block0[..8].copy_from_slice(p);
                block0[8..40].copy_from_slice(l);
                block0[40..64].copy_from_slice(&r[..24]);
                let mut block1 = [0u8; 64];
                block1[..8].copy_from_slice(&r[24..32]);
                Hash(commonware_simd::dispatch(CompressRoot2BlocksOp {
                    block0: &block0,
                    block1: &block1,
                    block1_len: 8,
                }))
            }
            [a, b] if a.len() == 32 && b.len() == 32 => {
                let left: &[u8; 32] = (*a).try_into().unwrap();
                let right: &[u8; 32] = (*b).try_into().unwrap();
                Hash(commonware_simd::dispatch(CompressPairRootOp { left, right }))
            }
            [p, d] if p.len() == 8 && d.len() == 32 => {
                let mut block = [0u8; 64];
                block[..8].copy_from_slice(p);
                block[8..40].copy_from_slice(d);
                Hash(commonware_simd::dispatch(CompressBlockOp {
                    key: &IV,
                    block: &block,
                    block_len: 40,
                    flags: CHUNK_START | CHUNK_END | ROOT,
                }))
            }
            [p, d] if p.len() == 4 && d.len() == 32 => {
                let mut block = [0u8; 64];
                block[..4].copy_from_slice(p);
                block[4..36].copy_from_slice(d);
                Hash(commonware_simd::dispatch(CompressBlockOp {
                    key: &IV,
                    block: &block,
                    block_len: 36,
                    flags: CHUNK_START | CHUNK_END | ROOT,
                }))
            }
            _ => hash_parts_general(parts),
        }
    }

    #[inline(never)]
    fn hash_parts_general(parts: &[&[u8]]) -> Hash {
        // Count only to choose the short path. Repeated slices can overflow usize even when
        // streaming is possible.
        let mut total = 0usize;
        let mut overflow = false;
        for p in parts {
            match total.checked_add(p.len()) {
                Some(sum) => total = sum,
                None => {
                    overflow = true;
                    break;
                }
            }
        }
        if !overflow && total <= 128 {
            return Hash(hash_parts_short(parts, total));
        }
        let mut hasher = Hasher::new();
        for p in parts {
            hasher.update(p);
        }
        hasher.finalize()
    }

    /// Hashes two independent messages and returns their digests in left-to-right order.
    #[inline]
    pub fn hash_pair_parts(left: &[&[u8]], right: &[&[u8]]) -> (Hash, Hash) {
        // Two messages with matching block counts can share a compression pass.
        match (left, right) {
            ([la, lb], [ra, rb])
                if la.len() == 32 && lb.len() == 32 && ra.len() == 32 && rb.len() == 32 =>
            {
                let mut l_blk = [0u8; 64];
                l_blk[..32].copy_from_slice(la);
                l_blk[32..64].copy_from_slice(lb);
                let mut r_blk = [0u8; 64];
                r_blk[..32].copy_from_slice(ra);
                r_blk[32..64].copy_from_slice(rb);
                let (dl, dr) = hash_pair_1_block(&l_blk, &r_blk, 64, 64);
                (Hash(dl), Hash(dr))
            }
            ([lp, ll, lr], [rp, rl, rr])
                if lp.len() == 8
                    && ll.len() == 32
                    && lr.len() == 32
                    && rp.len() == 8
                    && rl.len() == 32
                    && rr.len() == 32 =>
            {
                let mut l0 = [0u8; 64];
                l0[..8].copy_from_slice(lp);
                l0[8..40].copy_from_slice(ll);
                l0[40..64].copy_from_slice(&lr[..24]);
                let mut l1 = [0u8; 64];
                l1[..8].copy_from_slice(&lr[24..32]);
                let mut r0 = [0u8; 64];
                r0[..8].copy_from_slice(rp);
                r0[8..40].copy_from_slice(rl);
                r0[40..64].copy_from_slice(&rr[..24]);
                let mut r1 = [0u8; 64];
                r1[..8].copy_from_slice(&rr[24..32]);
                let (dl, dr) = hash_pair_2_blocks(&l0, &l1, 8, &r0, &r1, 8);
                (Hash(dl), Hash(dr))
            }
            _ => hash_pair_parts_general(left, right),
        }
    }

    #[inline(never)]
    fn hash_pair_parts_general(left: &[&[u8]], right: &[&[u8]]) -> (Hash, Hash) {
        let l_len = left
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()));
        let r_len = right
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()));
        if let (Some(l), Some(r)) = (l_len, r_len) {
            if l <= 64 && r <= 64 {
                let l_blk = pack_parts_64(left);
                let r_blk = pack_parts_64(right);
                let (dl, dr) = hash_pair_1_block(&l_blk, &r_blk, l as u32, r as u32);
                return (Hash(dl), Hash(dr));
            }
            if l > 64 && l <= 128 && r > 64 && r <= 128 {
                let (l0, l1) = pack_parts_128(left);
                let (r0, r1) = pack_parts_128(right);
                let (dl, dr) = hash_pair_2_blocks(
                    &l0,
                    &l1,
                    (l - 64) as u32,
                    &r0,
                    &r1,
                    (r - 64) as u32,
                );
                return (Hash(dl), Hash(dr));
            }
        }
        (hash_parts(left), hash_parts(right))
    }

    #[inline(always)]
    fn pack_parts_64(parts: &[&[u8]]) -> [u8; 64] {
        let mut blk = [0u8; 64];
        let mut off = 0usize;
        for p in parts {
            blk[off..off + p.len()].copy_from_slice(p);
            off += p.len();
        }
        blk
    }

    #[inline(always)]
    fn pack_parts_128(parts: &[&[u8]]) -> ([u8; 64], [u8; 64]) {
        let mut buf = [0u8; 128];
        let mut off = 0usize;
        for p in parts {
            buf[off..off + p.len()].copy_from_slice(p);
            off += p.len();
        }
        let b0: [u8; 64] = buf[..64].try_into().unwrap();
        let b1: [u8; 64] = buf[64..128].try_into().unwrap();
        (b0, b1)
    }

    /// Computes a BLAKE3 authentication tag for `input` under `key`.
    #[inline]
    pub fn keyed_hash(key: &[u8; KEY_LEN], input: &[u8]) -> Hash {
        let key_words = words_from_le_bytes_32(key);
        Hash(hash_one_shot(&key_words, input, KEYED_HASH))
    }

    /// Derives a 32-byte key from `key_material`. Use a unique `context` for each purpose.
    #[inline]
    pub fn derive_key(context: &str, key_material: &[u8]) -> [u8; OUT_LEN] {
        let ctx_key = derive_context_key(context);
        hash_one_shot(&ctx_key, key_material, DERIVE_KEY_MATERIAL)
    }

    /// Hashes each input independently and writes the digests in input order.
    ///
    /// # Panics
    ///
    /// Panics if inputs.len() != outputs.len().
    pub fn hash_many<T: AsRef<[u8]>>(inputs: &[T], outputs: &mut [[u8; OUT_LEN]]) {
        assert_eq!(inputs.len(), outputs.len());

        // Keep the first view. An input may return different bytes on a second borrow.
        let Some((head, mut rest)) = inputs.split_first() else {
            return;
        };
        let mut first = head.as_ref();
        let mut outputs = outputs;

        loop {
            // Resume the full-block path after each change of length.
            if outputs.len() >= simd::MIN_BLOCKS && first.len() == BLOCK_LEN {
                let (done, next) = block_prefix(first, rest, outputs, false);
                let Some(view) = next else { return };
                first = view;
                rest = &rest[done..];
                outputs = &mut outputs[done..];
            }

            // A singleton needs no array of borrowed views.
            let Some((input, tail)) = rest.split_first() else {
                outputs[0] = if inputs.len() == 1 {
                    hash(first).0
                } else {
                    simd::hash_batch_item(first)
                };
                return;
            };
            let second = input.as_ref();
            if second.len() != first.len() {
                outputs[0] = simd::hash_batch_item(first);
                outputs = &mut outputs[1..];
                first = second;
                rest = tail;
                continue;
            }

            // A pair already has both views.
            if tail.is_empty() {
                hash_run(&[first, second], outputs);
                return;
            }

            // Gather one run without borrowing a mismatched input twice.
            let mut views = [&[][..]; 64];
            views[0] = first;
            views[1] = second;
            let mut n = 2;
            let mut next = None;
            let mut tail = tail.iter();
            for slot in &mut views[2..] {
                let Some(input) = tail.next() else { break };
                let view = input.as_ref();
                if view.len() != first.len() {
                    next = Some(view);
                    break;
                }
                *slot = view;
                n += 1;
            }

            // Advance inputs and output together, accounting for the saved view.
            let (out, remaining) = outputs.split_at_mut(n);
            hash_run(&views[..n], out);
            let Some(view) = next.or_else(|| tail.next().map(AsRef::as_ref)) else {
                return;
            };
            first = view;
            rest = tail.as_slice();
            outputs = remaining;
        }
    }

    // Both batch APIs keep the first unused view so the caller never borrows it twice.
    #[inline(never)]
    fn block_prefix<'a, T: AsRef<[u8]>>(
        first: &'a [u8],
        rest: &'a [T],
        outputs: &mut [[u8; OUT_LEN]],
        handoff: bool,
    ) -> (usize, Option<&'a [u8]>) {
        let Ok(block) = first.try_into() else {
            return (0, Some(first));
        };
        commonware_simd::dispatch(simd::RawBlocks { block, rest, outputs, handoff })
    }

    fn hash_slices(inputs: &[&[u8]], mut outputs: &mut [[u8; OUT_LEN]]) {
        #[cfg(test)]
        tests::record(tests::Kernel::Batch(inputs.len()));

        // Equal lengths let every lane use the same chunk counter and final block size.
        for run in inputs.chunk_by(|a, b| a.len() == b.len()) {
            let (out, rest) = outputs.split_at_mut(run.len());
            outputs = rest;
            hash_run(run, out);
        }
    }

    fn hash_run(run: &[&[u8]], out: &mut [[u8; OUT_LEN]]) {
        // Short messages share a block schedule. Larger ones can share a tree shape.
        let len = run[0].len();
        if len <= CHUNK_LEN && run.len() >= 2 {
            hash_many_equal_single_chunk(run, len, out);
            return;
        }
        if run.len() >= 2 && simd::independent_tree_len(len) {
            commonware_simd::dispatch(simd::Trees { inputs: run, outputs: out });
            return;
        }

        // The four-chunk kernel can leave a single message or decline the whole run.
        let done = if len == 4 * CHUNK_LEN && run.len() >= 2 {
            hash_many_4k_as_ref(run, out)
        } else {
            0
        };
        hash_each(&run[done..], &mut out[done..]);
    }

    fn hash_each(inputs: &[&[u8]], outputs: &mut [[u8; OUT_LEN]]) {
        for (input, digest) in inputs.iter().zip(outputs) {
            *digest = simd::hash_batch_item(input);
        }
    }

    /// Hashes the first `len` bytes of each input and writes the digests in input order.
    ///
    /// # Panics
    ///
    /// Panics if inputs.len() != outputs.len(), len > CHUNK_LEN, or any slice is shorter
    /// than len.
    pub fn hash_many_equal(inputs: &[&[u8]], len: usize, outputs: &mut [[u8; OUT_LEN]]) {
        assert_eq!(inputs.len(), outputs.len());
        assert!(len <= CHUNK_LEN);
        for inp in inputs {
            assert!(inp.len() >= len);
        }
        hash_many_equal_single_chunk(inputs, len, outputs);
    }

    /// Hashes a contiguous array of 32-byte messages in order.
    ///
    /// # Panics
    ///
    /// Panics if inputs.len() != outputs.len().
    pub fn hash_many_packed_32(inputs: &[[u8; 32]], outputs: &mut [[u8; OUT_LEN]]) {
        hash_many_32(inputs, outputs);
    }

    /// Hashes each 64-byte message independently. Each message can hold a pair of Merkle children.
    ///
    /// # Panics
    ///
    /// Panics if pairs.len() != outputs.len().
    pub fn hash_pairs(pairs: &[[u8; 64]], outputs: &mut [[u8; OUT_LEN]]) {
        hash_pairs_64_root(pairs, outputs);
    }

    /// Advances each hash chain by `steps` and updates its address and value in place.
    ///
    /// Step numbers start at `start_step`. Each step writes its big-endian number to
    /// `adrs[i][28..32]`, then replaces `vals[i]` with the first 16 bytes of
    /// `hash(prefix || adrs[i] || vals[i])`.
    ///
    /// # Panics
    ///
    /// Panics if `adrs` and `vals` differ in length or if the last step number exceeds `u32::MAX`,
    /// even when both slices are empty.
    pub fn hash_chains(
        prefix: &[u8; 16],
        adrs: &mut [[u8; 32]],
        vals: &mut [[u8; 16]],
        start_step: u32,
        steps: u32,
    ) {
        hash_chains_64_16(prefix, adrs, vals, start_step, steps);
    }

    // A message that fits one chunk never initializes the left-child stack.
    #[derive(Clone, Zeroize)]
    struct Stack {
        values: [[u8; 32]; MAX_STACK_DEPTH],
        len: u8,
    }

    impl Default for Stack {
        fn default() -> Self {
            Self {
                values: [[0; 32]; MAX_STACK_DEPTH],
                len: 0,
            }
        }
    }

    /// Incremental BLAKE3 hasher supporting standard, keyed, and derive-key modes as well as
    /// extendable output (XOF).
    #[derive(Clone, Zeroize)]
    pub struct Hasher {
        chunk_state: ChunkState,
        key: [u32; 8],
        cv_stack: Option<Stack>,
        initial_chunk_counter: u64,
    }

    impl fmt::Debug for Hasher {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Hasher")
                .field("flags", &self.chunk_state.flags)
                .field("count", &self.count())
                .finish()
        }
    }

    impl Default for Hasher {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl Hasher {
        /// Constructs a new standard BLAKE3 hasher.
        #[inline]
        pub const fn new() -> Self {
            Self::new_internal(IV, 0)
        }

        /// Constructs a new keyed BLAKE3 hasher.
        #[inline]
        pub const fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
            Self::new_internal(words_from_le_bytes_32(key), KEYED_HASH)
        }

        /// Constructs a new key-derivation BLAKE3 hasher for context.
        #[inline]
        pub fn new_derive_key(context: &str) -> Self {
            let ctx_key = derive_context_key(context);
            Self::new_internal(ctx_key, DERIVE_KEY_MATERIAL)
        }

        #[inline]
        const fn new_internal(key: [u32; 8], flags: u32) -> Self {
            Self {
                chunk_state: ChunkState::new(key, 0, flags),
                key,
                cv_stack: None,
                initial_chunk_counter: 0,
            }
        }

        /// Resets the hasher to its initial state while preserving its mode and key.
        #[inline]
        pub const fn reset(&mut self) -> &mut Self {
            self.chunk_state = ChunkState::new(self.key, 0, self.chunk_state.flags);
            self.cv_stack = None;
            self.initial_chunk_counter = 0;
            self
        }

        /// Returns the total number of bytes hashed so far.
        #[inline]
        pub fn count(&self) -> u64 {
            let chunks = self.chunk_state.chunk_counter - self.initial_chunk_counter;
            chunks * (CHUNK_LEN as u64) + (self.chunk_state.len() as u64)
        }

        #[inline]
        fn push_stack(&mut self, cv: [u8; 32]) {
            let stack = self.cv_stack.get_or_insert_default();
            stack.values[usize::from(stack.len)] = cv;
            stack.len += 1;
        }

        #[inline]
        fn merge_stack(&mut self) {
            // Each set bit in the completed chunk count represents one subtree.
            let Some(stack) = &mut self.cv_stack else { return };
            let chunks = self.chunk_state.chunk_counter - self.initial_chunk_counter;
            let wanted = chunks.count_ones() as u8;
            while stack.len > wanted {
                let i = usize::from(stack.len) - 2;
                stack.values[i] = parent_cv(
                    &stack.values[i], &stack.values[i + 1], &self.key, self.chunk_state.flags,
                );
                stack.len -= 1;
            }
        }

        /// Absorbs input into the hasher.
        ///
        /// # Panics
        ///
        /// At a nonzero [input offset](hazmat::HasherExt::set_input_offset), panics if the
        /// total input exceeds the largest power of two that divides the byte offset.
        pub fn update(&mut self, mut input: &[u8]) -> &mut Self {
            if self.initial_chunk_counter != 0 {
                let max_len = (CHUNK_LEN as u64)
                    .checked_shl(self.initial_chunk_counter.trailing_zeros())
                    .unwrap_or(u64::MAX);
                let remaining = max_len.saturating_sub(self.count());
                assert!(
                    (input.len() as u64) <= remaining,
                    "subtree input must not exceed max_subtree_len for input_offset"
                );
            }
            if input.is_empty() {
                return self;
            }

            // Finish the buffered chunk before hashing aligned subtrees.
            if self.chunk_state.len() > 0 {
                let want = CHUNK_LEN - self.chunk_state.len();
                let take = want.min(input.len());
                self.chunk_state.update(&input[..take]);
                input = &input[take..];
                if input.is_empty() {
                    return self;
                }
                self.push_stack(self.chunk_state.output().chaining_value());
                let next_counter = self.chunk_state.chunk_counter + 1;
                self.chunk_state = ChunkState::new(self.key, next_counter, self.chunk_state.flags);
            }

            // Save both children only if neither needs to split on the next update.
            //
            //   chunks   root children   subtrees needed to resume
            //      6         4 + 2               4 + 2
            //      7         4 + 3               4 + 2 + 1
            //      8         4 + 4               4 + 4
            if self.cv_stack.is_none()
                && matches!(input.len() / CHUNK_LEN, 2..=6 | 8)
                && input.len().is_multiple_of(CHUNK_LEN)
                && let Some([left, right]) = commonware_simd::dispatch(simd::ShortChildren {
                    key: &self.key,
                    input,
                    base: self.chunk_state.chunk_counter,
                    flags: self.chunk_state.flags,
                })
            {
                self.push_stack(left);
                self.push_stack(right);
                self.chunk_state.chunk_counter += (input.len() / CHUNK_LEN) as u64;
                return self;
            }

            // With a pending left child, a full subtree can end the update.
            // Keep the final pair separate until more input rules out a root compression.
            //
            //   update(64 KiB)   [32, 32]        -> finalize as a parent
            //   update(64 KiB)   [64, 64]        -> finalize as a parent
            //   update(1 byte)   [128] + 1 byte  -> finalize the open chunk first
            while !input.is_empty() {
                self.merge_stack();
                if input.len() <= CHUNK_LEN {
                    self.chunk_state.update(input);
                    break;
                }
                let reserve = usize::from(self.cv_stack.is_none());
                let remaining_full = (input.len() - reserve) / CHUNK_LEN;
                let ctr = self.chunk_state.chunk_counter;
                let height = remaining_full.ilog2().min(ctr.trailing_zeros());
                let aligned = 1usize << height;
                let subtree_bytes = aligned * CHUNK_LEN;
                let subtree_cv = compress_subtree_non_root(
                    &self.key,
                    &input[..subtree_bytes],
                    ctr,
                    self.chunk_state.flags,
                );
                input = &input[subtree_bytes..];
                self.chunk_state.chunk_counter += aligned as u64;
                self.push_stack(subtree_cv);
            }
            self
        }

        #[inline]
        fn final_output(&self) -> Output {
            self.cv_stack
                .as_ref()
                .map_or_else(|| self.chunk_state.output(), |stack| self.fold_stack(stack))
        }

        fn fold_stack(&self, stack: &Stack) -> Output {
            // A full final subtree has already supplied both children of a parent.
            let mut parent_nodes_remaining = usize::from(stack.len);
            let mut output = if self.chunk_state.len() == 0 {
                parent_nodes_remaining -= 2;
                parent_output(
                    &stack.values[parent_nodes_remaining],
                    &stack.values[parent_nodes_remaining + 1],
                    &self.key,
                    self.chunk_state.flags,
                )
            } else {
                self.chunk_state.output()
            };

            // Fold the remaining left children into the rightmost subtree.
            while parent_nodes_remaining > 0 {
                parent_nodes_remaining -= 1;
                let left = &stack.values[parent_nodes_remaining];
                let right = output.chaining_value();
                output = parent_output(left, &right, &self.key, self.chunk_state.flags);
            }
            output
        }

        /// Finalizes and returns the 32-byte digest without mutating the hasher.
        ///
        /// # Panics
        ///
        /// Panics if [hazmat::HasherExt::set_input_offset] set a nonzero offset.
        #[inline]
        pub fn finalize(&self) -> Hash {
            assert_eq!(
                self.initial_chunk_counter, 0,
                "set_input_offset must be used with finalize_non_root"
            );
            Hash(self.final_output().root_hash_bytes())
        }

        /// Finalizes and returns an extendable-output reader without mutating the hasher.
        ///
        /// # Panics
        ///
        /// Panics if [hazmat::HasherExt::set_input_offset] set a nonzero offset.
        #[inline]
        pub fn finalize_xof(&self) -> OutputReader {
            assert_eq!(
                self.initial_chunk_counter, 0,
                "set_input_offset must be used with finalize_non_root"
            );
            OutputReader {
                inner: self.final_output(),
                block_counter: 0,
                position_within_block: 0,
            }
        }
    }

    /// Extendable-output (XOF) reader produced by [Hasher::finalize_xof].
    #[derive(Clone, Zeroize)]
    pub struct OutputReader {
        inner: Output,
        block_counter: u64,
        position_within_block: u8,
    }

    impl fmt::Debug for OutputReader {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("OutputReader")
                .field("block_counter", &self.block_counter)
                .field("position_within_block", &self.position_within_block)
                .finish()
        }
    }

    impl OutputReader {
        /// Fills out_slice with the next bytes from the XOF stream.
        #[inline]
        pub fn fill(&mut self, out_slice: &mut [u8]) {
            let (block_counter, offset) = self.inner.root_output_bytes(
                self.block_counter,
                self.position_within_block,
                out_slice,
            );
            self.block_counter = block_counter;
            self.position_within_block = offset;
        }

        /// Sets the byte position in the XOF stream.
        #[inline]
        pub const fn set_position(&mut self, position: u64) {
            self.block_counter = position / BLOCK_LEN as u64;
            self.position_within_block = (position % BLOCK_LEN as u64) as u8;
        }
    }

    #[cfg(any(feature = "std", test))]
    impl std::io::Read for OutputReader {
        #[inline]
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.fill(buf);
            Ok(buf.len())
        }
    }

    #[cfg(any(feature = "std", test))]
    impl std::io::Seek for OutputReader {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            let cur_pos = u128::from(self.block_counter) * BLOCK_LEN as u128
                + u128::from(self.position_within_block);
            let new_pos: Option<u64> = match pos {
                std::io::SeekFrom::Start(n) => Some(n),
                std::io::SeekFrom::Current(d) => {
                    let target = if d >= 0 {
                        cur_pos.checked_add(d as u128)
                    } else {
                        cur_pos.checked_sub(d.unsigned_abs() as u128)
                    };
                    target.and_then(|v| u64::try_from(v).ok())
                }
                std::io::SeekFrom::End(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "cannot seek from end of BLAKE3 XOF stream",
                    ));
                }
            };
            let Some(p) = new_pos else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "seek position out of range",
                ));
            };
            self.set_position(p);
            Ok(p)
        }
    }

    /// Primitives for splitting a BLAKE3 tree across workers and merging their results.
    pub mod hazmat {
        use super::*;

        /// A 32-byte intermediate BLAKE3 Merkle chaining value.
        pub type ChainingValue = [u8; OUT_LEN];

        /// Hashing mode for subtree merging.
        #[derive(Clone, Copy)]
        pub enum Mode<'a> {
            /// Standard unkeyed BLAKE3 hashing.
            Hash,

            /// Keyed BLAKE3 hashing.
            KeyedHash(&'a [u8; KEY_LEN]),

            /// Key derivation from a context string.
            DeriveKeyContext(&'a str),
        }

        impl fmt::Debug for Mode<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    Self::Hash => "Hash",
                    Self::KeyedHash(_) => "KeyedHash",
                    Self::DeriveKeyContext(_) => "DeriveKeyContext",
                })
            }
        }

        impl Mode<'_> {
            fn key_and_flags(self) -> ([u32; 8], u32) {
                match self {
                    Mode::Hash => (IV, 0),
                    Mode::KeyedHash(k) => (words_from_le_bytes_32(k), KEYED_HASH),
                    Mode::DeriveKeyContext(ctx) => {
                        (derive_context_key(ctx), DERIVE_KEY_MATERIAL)
                    }
                }
            }
        }

        /// Extension methods on [Hasher] for parallel subtree hashing.
        pub trait HasherExt {
            /// Sets the byte offset of this subtree within the overall message.
            ///
            /// Use [HasherExt::finalize_non_root] at nonzero offsets. Only the subtree at offset
            /// zero can be the root for [Hasher::finalize] or [Hasher::finalize_xof].
            ///
            /// # Panics
            ///
            /// Panics if input_offset is not a multiple of [CHUNK_LEN] or if any bytes
            /// have already been absorbed.
            fn set_input_offset(&mut self, input_offset: u64) -> &mut Self;

            /// Finalizes this subtree as a non-root chaining value.
            ///
            /// # Panics
            ///
            /// Panics if the subtree is empty. Only the root can represent an empty message.
            fn finalize_non_root(&self) -> ChainingValue;
        }

        impl HasherExt for Hasher {
            fn set_input_offset(&mut self, input_offset: u64) -> &mut Self {
                assert_eq!(
                    self.count(),
                    0,
                    "set_input_offset must be called before update"
                );
                assert_eq!(
                    input_offset % (CHUNK_LEN as u64),
                    0,
                    "input_offset must be a multiple of CHUNK_LEN"
                );
                let chunk_counter = input_offset / (CHUNK_LEN as u64);
                self.chunk_state.chunk_counter = chunk_counter;
                self.initial_chunk_counter = chunk_counter;
                self
            }

            fn finalize_non_root(&self) -> ChainingValue {
                assert_ne!(self.count(), 0, "non-root subtree must contain input");
                self.final_output().chaining_value()
            }
        }

        // A nonzero chunk counter limits the largest aligned subtree at this offset.
        #[inline]
        pub(super) fn subtree_counter(input: &[u8], input_offset: u64) -> u64 {
            assert!(!input.is_empty(), "non-root subtree must contain input");
            assert_eq!(
                input_offset % (CHUNK_LEN as u64),
                0,
                "input_offset must be a multiple of CHUNK_LEN"
            );
            let base_counter = input_offset / (CHUNK_LEN as u64);
            if base_counter != 0 {
                let max_len = (CHUNK_LEN as u64)
                    .checked_shl(base_counter.trailing_zeros())
                    .unwrap_or(u64::MAX);
                assert!(
                    (input.len() as u64) <= max_len,
                    "subtree input must not exceed max_subtree_len for input_offset"
                );
            }
            base_counter
        }

        /// Computes the non-root [ChainingValue] for a contiguous subtree at byte position
        /// `input_offset`.
        ///
        /// # Panics
        ///
        /// Panics if `input` is empty or `input_offset` is not a multiple of [CHUNK_LEN].
        /// At a nonzero offset, the input length must also fit within the largest power
        /// of two that divides the byte offset.
        #[inline]
        pub fn hash_subtree_non_root(
            input: &[u8],
            input_offset: u64,
            mode: Mode<'_>,
        ) -> ChainingValue {
            let base_counter = subtree_counter(input, input_offset);
            let (key, flags) = mode.key_and_flags();
            compress_subtree_non_root(&key, input, base_counter, flags)
        }

        /// Merges two child subtree chaining values into a non-root parent chaining value.
        #[inline]
        pub fn merge_subtrees_non_root(
            left_child: &ChainingValue,
            right_child: &ChainingValue,
            mode: Mode<'_>,
        ) -> ChainingValue {
            let (key, flags) = mode.key_and_flags();
            parent_cv(left_child, right_child, &key, flags)
        }

        /// Merges the two top-level subtree chaining values into the final root [struct@Hash].
        #[inline]
        pub fn merge_subtrees_root(
            left_child: &ChainingValue,
            right_child: &ChainingValue,
            mode: Mode<'_>,
        ) -> Hash {
            let (key, flags) = mode.key_and_flags();
            let mut block = [0u8; 64];
            block[0..32].copy_from_slice(left_child);
            block[32..64].copy_from_slice(right_child);
            Hash(commonware_simd::dispatch(
                crate::compress::CompressBlockOp {
                    key: &key,
                    block: &block,
                    block_len: 64,
                    flags: flags | PARENT | ROOT,
                },
            ))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{hazmat::*, *};
        use crate::compress::HashSingleChunkOp;
        use blake3::hazmat::HasherExt as _;
        use commonware_cryptography::Hasher as _;
        use commonware_parallel::{
            Rayon,
            mocks::{Explorer, explore},
            rayon::ThreadPoolBuilder,
        };
        use commonware_simd::{
            ArmV9, Operation, Simd, check_consistent, dispatch, emulated::EmulatedX86V4C,
        };
        use commonware_utils::NZUsize;
        use core::{
            array,
            cell::RefCell,
            sync::atomic::{AtomicBool, Ordering::Relaxed},
        };
        use std::{
            io::{ErrorKind, Read as _, Seek as _, SeekFrom},
            sync::Arc,
        };

        use Kernel::{Batch, Subtree};

        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub(super) enum Kernel {
            Batch(usize),
            Subtree(u64, usize),
            IndependentTrees,
            ThreeRows,
        }

        thread_local! {
            static CALLS: RefCell<Option<Vec<Kernel>>> = const { RefCell::new(None) };
        }

        pub(super) fn record(kernel: Kernel) {
            CALLS.with_borrow_mut(|calls| {
                if let Some(calls) = calls {
                    calls.push(kernel);
                }
            });
        }

        fn kernels(parallelism: usize, run: impl FnOnce(&Explorer) + Send) -> Vec<Kernel> {
            // Run every batch on one worker so the trace belongs to this call alone.
            let pool = Arc::new(ThreadPoolBuilder::new(NZUsize!(1)).build().unwrap());
            let strategy = Rayon::with_pool(pool.clone()).with_parallelism(NZUsize!(parallelism));
            pool.install(|| {
                CALLS.replace(Some(Vec::new()));
                run(&Explorer::parallel(&strategy));
                let mut calls = CALLS.take().unwrap();
                calls.sort_unstable();
                calls
            })
        }

        fn pattern(len: usize) -> Vec<u8> {
            (0..len).map(|i| (i % 251) as u8).collect()
        }

        #[test]
        fn four_chunk_batches_keep_kernel_groups_together() {
            // Only the eight-message kernel groups four-chunk inputs.
            assert_eq!(
                EmulatedX86V4C.execute(simd::BatchWidth(4 * CHUNK_LEN)),
                Some(NZUsize!(8))
            );
            if dispatch(simd::BatchWidth(4 * CHUNK_LEN)).is_none() {
                return;
            }

            // Seven full groups leave a single six-message tail.
            let data = pattern(4 * CHUNK_LEN);
            let expected = commonware_cryptography::Blake3::hash(&[&data]);
            let calls = kernels(8, |strategy| {
                assert_eq!(Blake3::hash_many(&[&data; 62], strategy), [expected; 62]);
            });
            assert_eq!(calls[0], Batch(6));
            assert_eq!(calls[1..], [Batch(8); 7]);
        }

        #[test]
        fn independent_trees_split_at_each_message() {
            // A cut inside a tree would call the subtree kernel instead of hashing a whole batch.
            const LEN: usize = 3 * CHUNK_LEN + 1;
            if dispatch(simd::BatchWidth(LEN)).is_none() {
                return;
            }
            let data = pattern(LEN + 16);
            let messages: [_; 16] = array::from_fn(|i| &data[i..i + LEN]);
            let expected = messages.map(|m| commonware_cryptography::Blake3::hash(&[m]));
            let calls = kernels(8, |strategy| {
                assert_eq!(Blake3::hash_many(&messages[..8], strategy), expected[..8]);
            });
            assert_eq!(calls, [Batch(1); 8]);

            // A whole batch fills at least one vector of independent trees.
            let calls = kernels(1, |strategy| {
                assert_eq!(Blake3::hash_many(&messages, strategy), expected);
            });
            assert!(calls.contains(&Kernel::IndependentTrees));
        }

        #[test]
        fn mixed_batches_reuse_wide_rows() {
            // Unequal lengths send both roots through the single-message fallback.
            let data = pattern(3 * CHUNK_LEN);
            let messages = [&data[1..], &data[..2 * CHUNK_LEN + 1]];
            let expected = messages.map(|m| *blake3::hash(m).as_bytes());

            // An isolated three-chunk root uses the narrow rows on AVX-512.
            let calls = kernels(1, |_| {
                let mut out = [[0; OUT_LEN]];
                hash_many(&messages[..1], &mut out);
                assert_eq!(out[0], expected[0]);
            });
            if dispatch(simd::BatchWidth(4 * CHUNK_LEN)).is_some() {
                assert_eq!(calls, [Kernel::ThreeRows]);
            }

            // Both batch APIs retain input order and avoid the isolated-root kernel.
            let calls = kernels(1, |strategy| {
                let mut out = [[0; OUT_LEN]; 2];
                hash_many(&messages, &mut out);
                assert_eq!(out, expected);
                let digests = Blake3::hash_many(&messages, strategy);
                assert_eq!(digests.iter().map(|d| d.0).collect::<Vec<_>>(), expected);
            });
            assert_eq!(calls, [Batch(2)]);
        }

        #[test]
        fn hash_many_keeps_the_slices_it_measured() {
            struct Message<'a> {
                bytes: &'a [u8],
                seen: AtomicBool,
            }

            impl AsRef<[u8]> for Message<'_> {
                fn as_ref(&self) -> &[u8] {
                    assert!(!self.seen.swap(true, Relaxed), "message borrowed twice");
                    self.bytes
                }
            }

            // Cross a gather boundary, then mix equal runs, empty inputs and splittable trees.
            let data = pattern(17 * CHUNK_LEN);
            let mut slices: Vec<_> = (0..65).map(|i| &data[i..i + 3 * CHUNK_LEN + 1]).collect();
            for (count, len) in [
                (1, 0), (9, 4 * CHUNK_LEN), (8, BLOCK_LEN), (3, CHUNK_LEN + 1),
                (2, 16 * CHUNK_LEN), (5, 2 * CHUNK_LEN - 1), (1, 0),
            ] {
                slices.extend((0..count).map(|i| &data[i..i + len]));
            }

            // Cross a full group before a width change, an empty message or a tree.
            let blocks: [_; 129] = core::array::from_fn(|i| &data[i..i + BLOCK_LEN]);
            let mut mixed = blocks;
            mixed[65] = &data[1..1 + 63];
            mixed[66] = &data[..0];
            mixed[78] = &data[7..7 + 3 * CHUNK_LEN + 1];
            mixed[111] = &data[..4 * CHUNK_LEN];
            let mut tail = blocks;
            tail[128] = &data[..16 * CHUNK_LEN];
            let empty = [&data[..0]; 3];

            // Each schedule gets fresh views of the same overlapping messages.
            let counts = [0, 1, 2, 3, 6, 8, 9, 15, 16, 17, 31, 32, 33, 48, 49, 63, 64, 65, 129];
            for inputs in counts.into_iter().map(|n| &blocks[..n]).chain([
                &empty[..], &mixed[64..66], &mixed[64..80], &mixed[60..69], &mixed[57..66],
                &mixed[..68], &mixed[..80], &mixed[..],
                &tail[65..], &tail[..], &slices[..65], &slices[..],
            ]) {
                let messages = || {
                    inputs.iter().map(|&bytes| Message {
                        bytes,
                        seen: AtomicBool::new(false),
                    }).collect::<Vec<_>>()
                };
                let expected: Vec<_> = inputs.iter().map(|m| *blake3::hash(m).as_bytes()).collect();
                let mut out = vec![[0xa5; OUT_LEN]; inputs.len()];
                hash_many(&messages(), &mut out);
                assert_eq!(out, expected);

                // The scheduler may cut the mixed input inside a message.
                let digests = explore(|s| Blake3::hash_many(&messages(), s));
                assert_eq!(digests.into_iter().map(|d| d.0).collect::<Vec<_>>(), expected);
            }
        }

        #[test]
        fn short_mixed_batches_plan_all_messages() {
            // The first eight messages occupy one unit each. The two large
            // messages occupy eight each, so the cut splits the first tree.
            //
            //   units   0           8      12      16           24
            //   input   [ 8 blocks ][ left | right ][   tree B   ]
            //   batch   [       0          |          1          ]
            const HALF: usize = 4 * CHUNK_LEN;
            let data = pattern(2 * HALF + 1);
            let mut messages = [&data[..BLOCK_LEN]; 10];
            messages[8] = &data[..2 * HALF];
            messages[9] = &data[1..];

            // Changing the leading block width must preserve both subtree cuts.
            for len in [BLOCK_LEN - 1, BLOCK_LEN] {
                messages[0] = &data[..len];
                let expected = messages.map(|m| commonware_cryptography::Blake3::hash(&[m]));
                let mut calls = kernels(2, |strategy| {
                    assert_eq!(Blake3::hash_many(&messages, strategy), expected);
                });
                calls.retain(|call| matches!(call, Subtree(..)));
                assert_eq!(calls, [Subtree(0, HALF), Subtree(4, HALF)], "first length {len}");
            }
        }

        #[test]
        fn block_prefix_preserves_large_subtree_alignment() {
            // The short messages must not shift the cut inside the large tree.
            //
            //    inputs   [ 63 blocks ][       tree       ]
            //    chunks                [ 0..64 | 64..128 ]
            const HALF: usize = 64 * CHUNK_LEN;
            let data = pattern(2 * HALF - 1);
            let mut messages: [_; 64] = array::from_fn(|i| &data[i..i + BLOCK_LEN]);
            messages[63] = &data;
            let expected = messages.map(|m| commonware_cryptography::Blake3::hash(&[m]));

            // Check both the result order and the two aligned subtree dispatches.
            let mut calls = kernels(2, |strategy| {
                assert_eq!(Blake3::hash_many(&messages, strategy), expected);
            });
            calls.retain(|call| matches!(call, Subtree(..)));
            assert_eq!(calls, [Subtree(0, HALF), Subtree(64, HALF - 1)]);
        }

        #[test]
        fn parallel_subtrees_split_only_at_part_boundaries() {
            // Both halves of a contiguous message fit in one dispatch each.
            const HALF: usize = 64 * CHUNK_LEN;
            let data = pattern(2 * HALF - 1);
            let expected = commonware_cryptography::Blake3::hash(&[&data]);
            let calls = kernels(2, |s| {
                assert_eq!(Blake3::hash_across(&[&data], s), expected);
            });
            assert_eq!(calls, [Subtree(0, HALF), Subtree(64, HALF - 1)]);

            // A slice boundary inside the last chunk splits only the right subtree.
            let (body, tail) = data.split_at(data.len() - 8);
            let calls = kernels(2, |s| {
                assert_eq!(Blake3::hash_across(&[body, &[], tail], s), expected);
            });
            assert_eq!(
                calls,
                [Subtree(0, HALF), Subtree(64, HALF / 2), Subtree(96, HALF / 2 - 1)]
            );
        }

        #[test]
        fn streaming_keeps_the_largest_aligned_subtree() {
            // One byte remains for finalization after the entire subtree.
            let data = pattern(128 * CHUNK_LEN + 1);
            let calls = kernels(1, |_| {
                let mut state = Hasher::new();
                state.update(&data);
                assert_eq!(state.finalize().as_bytes(), blake3::hash(&data).as_bytes());
            });
            assert_eq!(calls, [Subtree(0, 128 * CHUNK_LEN)]);
        }

        #[test]
        fn streaming_finalizes_and_resumes_at_subtree_boundaries() {
            // A full first update leaves two possible root children. The next fills a sibling.
            const STEP: usize = 64 * CHUNK_LEN;
            let data = pattern(2 * STEP + 1);
            let key = array::from_fn(|i| i as u8);
            let calls = kernels(1, |_| {
                let mut state = Hasher::new_keyed(&key);
                let mut reference = blake3::Hasher::new_keyed(&key);
                for part in data.chunks(STEP) {
                    state.update(part).update(&[]);
                    reference.update(part);
                    assert_eq!(state.count(), reference.count());
                    assert_eq!(state.finalize().as_bytes(), reference.finalize().as_bytes());

                    // A snapshot can produce more than one output block without consuming input.
                    let mut actual = [0; 97];
                    let mut expected = [0; 97];
                    state.finalize_xof().fill(&mut actual);
                    reference.finalize_xof().fill(&mut expected);
                    assert_eq!(actual, expected);
                }
            });
            assert_eq!(calls, [Subtree(0, STEP / 2), Subtree(32, STEP / 2), Subtree(64, STEP)]);
        }

        #[test]
        fn streaming_resumes_after_short_groups() {
            // Seven chunks need three subtrees to resume. The other groups fit in two.
            let data = pattern(9 * CHUNK_LEN + 1);
            for chunks in 2..=8 {
                let (group, rest) = data.split_at(chunks * CHUNK_LEN);
                let key = [0x47; KEY_LEN];
                let mut state = Hasher::new_keyed(&key);
                let mut reference = blake3::Hasher::new_keyed(&key);

                // Snapshot the group, then add enough input to merge its right edge.
                for part in [group, &[], &rest[..1], &rest[1..]] {
                    state.update(part);
                    reference.update(part);
                    assert_eq!(state.count(), reference.count());
                    assert_eq!(state.finalize().as_bytes(), reference.finalize().as_bytes());
                }
            }
        }

        #[test]
        fn one_shot_and_streaming_match_reference_across_lengths() {
            // Include both sides of block, chunk, and subtree boundaries.
            let mut lengths: Vec<usize> = (0..=260).collect();
            lengths.extend_from_slice(&[
                511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049, 3072, 4095, 4096, 4097, 5120,
                7168, 8192, 15360, 16383, 16384, 16385, 32767, 32768, 32769, 33792, 65535, 65536,
                65537, 102400, 131072, 262144,
            ]);

            // Use the reference digest for both ways of hashing each input.
            for len in lengths {
                let data = pattern(len);
                let expected = blake3::hash(&data);
                assert_eq!(hash(&data).as_bytes(), expected.as_bytes(), "one-shot hash must match the reference for {len} bytes");

                // A single update must also account for every input byte.
                let mut h = Hasher::new();
                h.update(&data);
                assert_eq!(h.count(), len as u64);
                assert_eq!(h.finalize().as_bytes(), expected.as_bytes(), "streaming hash must match the reference for {len} bytes");
            }
        }

        #[test]
        fn chunked_incremental_updates_match_reference() {
            // Keep the message fixed while moving update boundaries across blocks and chunks.
            let data = pattern(70_000);
            let expected = blake3::hash(&data);
            for step in [1, 7, 31, 63, 64, 65, 500, 1023, 1024, 1025, 4096, 16384, 33000] {
                let mut h = Hasher::new();
                for slice in data.chunks(step) {
                    h.update(slice);
                }
                assert_eq!(h.finalize().as_bytes(), expected.as_bytes(), "digest must be independent of update size {step}");
            }
        }

        #[test]
        fn keyed_hash_and_derive_key_match_reference() {
            // Check both keyed modes on empty inputs, full chunks, and partial tails.
            let key = [0x42u8; 32];
            for len in [
                0, 1, 64, 65, 1024, 1025, 2048, 2049, 3072, 4097, 5120, 5121, 16384, 35000,
                128 * CHUNK_LEN + 1,
            ] {
                let data = pattern(len);
                assert_eq!(
                    keyed_hash(&key, &data).as_bytes(),
                    blake3::keyed_hash(&key, &data).as_bytes(),
                    "keyed hash must match the reference for {len} bytes"
                );
                let ctx = "commonware-cryptography-blake3 test context";
                assert_eq!(
                    derive_key(ctx, &data),
                    blake3::derive_key(ctx, &data),
                    "derived key must match the reference for {len} bytes"
                );

                // The streaming API must produce the same keyed digest.
                let mut h = Hasher::new_keyed(&key);
                h.update(&data);
                assert_eq!(h.finalize().as_bytes(), blake3::keyed_hash(&key, &data).as_bytes());

                // Deriving a key through the streaming API must bind the same context.
                let mut hd = Hasher::new_derive_key(ctx);
                hd.update(&data);
                assert_eq!(hd.finalize().as_bytes(), &blake3::derive_key(ctx, &data));
            }
        }

        #[test]
        fn xof_output_and_seek_match_reference() {
            // Start both output readers from the same input.
            for len in [0, 32, 64, 1024, 4096, 35000, 128 * CHUNK_LEN + 1] {
                let data = pattern(len);
                let mut h_ref = blake3::Hasher::new();
                h_ref.update(&data);
                let mut h_our = Hasher::new();
                h_our.update(&data);

                // Seek to block boundaries and to positions inside a block.
                for pos in [0u64, 1, 17, 63, 64, 65, 512, 1024, 1025, 100_000] {
                    let mut ref_r = h_ref.finalize_xof();
                    ref_r.set_position(pos);
                    let mut our_r = h_our.finalize_xof();
                    our_r.set_position(pos);

                    // Compare several consecutive output blocks after each seek.
                    let mut ref_buf = vec![0u8; 2500];
                    let mut our_buf = vec![0u8; 2500];
                    ref_r.fill(&mut ref_buf);
                    our_r.fill(&mut our_buf);
                    assert_eq!(our_buf, ref_buf, "output must match the reference for {len} bytes at position {pos}");
                }
            }
        }

        #[test]
        fn hazmat_mode_debug_hides_key() {
            let key = [0xa5; KEY_LEN];
            assert_eq!(format!("{:?}", Mode::KeyedHash(&key)), "KeyedHash");
        }

        #[test]
        #[should_panic(expected = "non-root subtree must contain input")]
        fn hazmat_finalize_rejects_empty_subtree() {
            let _ = Hasher::new().finalize_non_root();
        }

        #[test]
        #[should_panic(expected = "non-root subtree must contain input")]
        fn hazmat_hash_rejects_empty_subtree() {
            let _ = hash_subtree_non_root(&[], CHUNK_LEN as u64, Mode::Hash);
        }

        #[test]
        fn hazmat_subtree_merge_matches_reference() {
            // Split at the largest complete subtree on the left.
            let data = pattern(96 * 1024 + 123);
            let split = 64 * 1024;
            let mut left = Hasher::new();
            left.set_input_offset(0);
            left.update(&data[..split]);
            let left_cv = left.finalize_non_root();

            // The right subtree starts at its position in the original input.
            let mut right = Hasher::new();
            right.set_input_offset(split as u64);
            right.update(&data[split..]);
            let right_cv = right.finalize_non_root();

            // Only the final merge produces the root digest.
            let merged = merge_subtrees_root(&left_cv, &right_cv, Mode::Hash);
            assert_eq!(merged.as_bytes(), blake3::hash(&data).as_bytes());

            // Hashing a contiguous subtree must agree with streaming its parts.
            assert_eq!(hash_subtree_non_root(&data[..split], 0, Mode::Hash), left_cv);
            assert_eq!(
                hash_subtree_non_root(&data[split..], split as u64, Mode::Hash),
                right_cv
            );

            // Compare both keyed modes with the reference implementation.
            let key = [0x33u8; 32];
            let k_left = hash_subtree_non_root(&data[..split], 0, Mode::KeyedHash(&key));
            let k_right =
                hash_subtree_non_root(&data[split..], split as u64, Mode::KeyedHash(&key));
            assert_eq!(
                merge_subtrees_root(&k_left, &k_right, Mode::KeyedHash(&key)).as_bytes(),
                blake3::keyed_hash(&key, &data).as_bytes()
            );

            // Use the same derivation context for both children and their parent.
            let ctx = "hazmat derive-key subtree test";
            let d_left = hash_subtree_non_root(&data[..split], 0, Mode::DeriveKeyContext(ctx));
            let d_right = hash_subtree_non_root(
                &data[split..],
                split as u64,
                Mode::DeriveKeyContext(ctx),
            );
            assert_eq!(
                merge_subtrees_root(&d_left, &d_right, Mode::DeriveKeyContext(ctx)).as_bytes(),
                &blake3::derive_key(ctx, &data)
            );

            // Exercise the high half of the chunk counter around the 32-bit boundary.
            for hi_chunks in [(1u64 << 32) - 4, 1u64 << 32] {
                let hi_offset = hi_chunks * (CHUNK_LEN as u64);
                let sub = &data[..4 * CHUNK_LEN];
                let mut ref_hi = blake3::Hasher::new();
                ref_hi.set_input_offset(hi_offset);
                ref_hi.update(sub);
                assert_eq!(
                    hash_subtree_non_root(sub, hi_offset, Mode::Hash),
                    ref_hi.finalize_non_root()
                );
            }
        }

        #[test]
        fn hash_parts_qmdb_shapes_match_reference() {
            // Cover QMDB prefixes and digest pairs that straddle a block boundary.
            let msg = pattern(128);
            let cases: &[&[&[u8]]] = &[
                &[&msg[..4], &msg[4..36]],
                &[&msg[..8], &msg[8..40]],
                &[&msg[..32], &msg[32..64]],
                &[&msg[..8], &msg[8..40], &msg[40..72]],
                &[&msg[..64], &msg[64..128]],
                &[&msg[..64], &msg[..64], &msg[..10]],
            ];

            // Compare each layout with separate updates to the reference hasher.
            for parts in cases {
                let mut h_ref = blake3::Hasher::new();
                for p in *parts {
                    h_ref.update(p);
                }
                assert_eq!(hash_parts(parts).as_bytes(), h_ref.finalize().as_bytes());
            }
        }

        #[test]
        fn hash_many_pairs_and_chains_match_reference() {
            // Use an odd batch size to include a tail at each message length.
            for len in [0, 36, 40, 64, 72, 128, 256, 1024, 4096] {
                let msgs: Vec<Vec<u8>> = (0..37)
                    .map(|i| (0..len).map(|j| ((i * 31 + j * 17 + len) & 0xff) as u8).collect())
                    .collect();
                let mut outs = vec![[0u8; 32]; msgs.len()];
                hash_many(&msgs, &mut outs);
                for (m, o) in msgs.iter().zip(&outs) {
                    assert_eq!(o, blake3::hash(m).as_bytes(), "batched hash must match the reference for {len} bytes");
                }
            }

            // A change in length ends a run of 64-byte or 4 KiB messages.
            let mixed: Vec<Vec<u8>> = [64, 64, 4096, 4096, 4096, 32, 64, 4096, 17, 64, 64, 64, 64, 64, 64, 64, 64, 5]
                .into_iter()
                .enumerate()
                .map(|(i, l)| (0..l).map(|j| ((i * 13 + j * 29) & 0xff) as u8).collect())
                .collect();
            let mut mixed_outs = vec![[0u8; 32]; mixed.len()];
            hash_many(&mixed, &mut mixed_outs);
            for (m, o) in mixed.iter().zip(&mixed_outs) {
                assert_eq!(o, blake3::hash(m).as_bytes(), "mixed lengths must preserve digest order");
            }

            // Compare each pair of digests with an independent 64-byte hash.
            let pairs: Vec<[u8; 64]> = (0..67)
                .map(|i| array::from_fn(|j| ((i * 19 + j * 7) & 0xff) as u8))
                .collect();
            let mut pair_outs = vec![[0u8; 32]; pairs.len()];
            hash_pairs(&pairs, &mut pair_outs);
            for (p, o) in pairs.iter().zip(&pair_outs) {
                assert_eq!(o, blake3::hash(p).as_bytes());
            }

            // Exercise the same batch tail with packed 32-byte messages.
            let packed32: Vec<[u8; 32]> = (0..67)
                .map(|i| array::from_fn(|j| ((i * 29 + j * 11) & 0xff) as u8))
                .collect();
            let mut packed_outs = vec![[0u8; 32]; packed32.len()];
            hash_many_packed_32(&packed32, &mut packed_outs);
            for (p, o) in packed32.iter().zip(&packed_outs) {
                assert_eq!(o, blake3::hash(p).as_bytes());
            }

            // Cover matching and mismatched block counts, including 64-byte and 72-byte Merkle
            // nodes.
            let p4 = [0x11u8; 4];
            let p8_a = [0x22u8; 8];
            let p8_b = [0x33u8; 8];
            let d1 = [0x44u8; 32];
            let d2 = [0x55u8; 32];
            let d3 = [0x66u8; 32];
            let d4 = [0x77u8; 32];
            let big = vec![0x99u8; 2048];
            type Parts<'a> = &'a [&'a [u8]];
            let pair_cases: &[(Parts<'_>, Parts<'_>)] = &[
                (&[], &[]),
                (&[&d1, &d2], &[&d3, &d4]),
                (&[&p8_a, &d1, &d2], &[&p8_b, &d3, &d4]),
                (&[&p4, &d1], &[&p8_a, &d2]),
                (&[&d1[..1], &d2, &d3], &[&d4, &d1, &d2, &d3]),
                (&[&d1], &[&p8_a, &d2, &d3]),
                (&[&big], &[&big[..1025], &big[1025..]]),
            ];
            for (l_parts, r_parts) in pair_cases {
                let (got_l, got_r) = hash_pair_parts(l_parts, r_parts);
                let l_flat: Vec<u8> = l_parts.iter().flat_map(|s| s.iter().copied()).collect();
                let r_flat: Vec<u8> = r_parts.iter().flat_map(|s| s.iter().copied()).collect();
                assert_eq!(got_l.as_bytes(), blake3::hash(&l_flat).as_bytes());
                assert_eq!(got_r.as_bytes(), blake3::hash(&r_flat).as_bytes());
            }

            // A single step can use the final counter value. Empty inputs and zero steps leave
            // values alone.
            hash_many::<&[u8]>(&[], &mut []);
            hash_many_packed_32(&[], &mut []);
            hash_pairs(&[], &mut []);
            hash_chains(&[0u8; 16], &mut [], &mut [], 0, 5);
            let mut single_a = [[0x12u8; 32]];
            let mut single_v = [[0x34u8; 16]];
            let orig_a = single_a;
            let orig_v = single_v;
            hash_chains(&[0x5Au8; 16], &mut single_a, &mut single_v, 0, 0);
            assert_eq!(single_a, orig_a);
            assert_eq!(single_v, orig_v);
            hash_chains(&[0x5Au8; 16], &mut single_a, &mut single_v, u32::MAX, 1);
            assert_eq!(&single_a[0][28..32], &u32::MAX.to_be_bytes());

            // Give each chain a distinct address and start partway through the chain.
            let prefix = [0x5Au8; 16];
            let mut adrs: Vec<[u8; 32]> = (0..19)
                .map(|i| {
                    let mut a = [0u8; 32];
                    a[0] = i as u8;
                    a[15] = (i * 3) as u8;
                    a
                })
                .collect();
            let mut vals: Vec<[u8; 16]> = (0..19)
                .map(|i| array::from_fn(|j| ((i * 13 + j * 5) & 0xff) as u8))
                .collect();
            let init_adrs = adrs.clone();
            let init_vals = vals.clone();
            hash_chains(&prefix, &mut adrs, &mut vals, 3, 12);

            // Recompute each step independently and check both the value and the final address.
            for lane in 0..19 {
                let mut cur = init_vals[lane];
                let mut a = init_adrs[lane];
                for s in 3..15u32 {
                    a[28..32].copy_from_slice(&s.to_be_bytes());
                    let mut h = blake3::Hasher::new();
                    h.update(&prefix);
                    h.update(&a);
                    h.update(&cur);
                    cur.copy_from_slice(&h.finalize().as_bytes()[..16]);
                }
                assert_eq!(vals[lane], cur);
                assert_eq!(adrs[lane], a);
            }
        }

        #[test]
        fn all_simd_profiles_agree() {
            // Compare every profile on inputs that fit in one chunk, including the empty input.
            for len in [0, 36, 64, 72, 1024] {
                let data = pattern(len);
                let expected = *blake3::hash(&data).as_bytes();
                check_consistent(|| {
                    struct OwnedSingle(Vec<u8>);
                    impl<S: Simd> Operation<S> for OwnedSingle {
                        type Output = [u8; 32];
                        fn portable(self, simd: S) -> [u8; 32] {
                            HashSingleChunkOp {
                                key: &IV,
                                input: &self.0,
                                chunk_counter: 0,
                                flags: 0,
                                is_root: true,
                            }
                            .portable(simd)
                        }
                        fn arm_v9(self, simd: S) -> [u8; 32]
                        where
                            S: ArmV9,
                        {
                            HashSingleChunkOp {
                                key: &IV,
                                input: &self.0,
                                chunk_counter: 0,
                                flags: 0,
                                is_root: true,
                            }
                            .arm_v9(simd)
                        }
                    }
                    assert_eq!(dispatch(OwnedSingle(data.clone())), expected);
                    OwnedSingle(data.clone())
                });
            }
        }

        #[test]
        fn subtree_non_zero_offset_matches_reference() {
            // Cover aligned offsets with both full and partial final chunks.
            for (offset_chunks, len) in [
                (2u64, CHUNK_LEN + 1),
                (2, 2 * CHUNK_LEN),
                (4, 3 * CHUNK_LEN + 17),
                (4, 4 * CHUNK_LEN),
                (32, 32 * CHUNK_LEN),
                (64, 48 * CHUNK_LEN + 99),
                (256, 256 * CHUNK_LEN),
                (1 << 32, CHUNK_LEN + CHUNK_LEN / 2),
                (1 << 32, CHUNK_LEN + CHUNK_LEN / 2 + 1),
                (1 << 32, 6 * CHUNK_LEN),
                (1 << 32, 128 * CHUNK_LEN + 8),
            ] {
                let offset = offset_chunks * CHUNK_LEN as u64;
                let data = pattern(len);

                // Use the reference chunk counter at the same byte offset.
                let mut ref_h = blake3::Hasher::new();
                ref_h.set_input_offset(offset);
                ref_h.update(&data);
                let expected = ref_h.finalize_non_root();

                // A short prefix leaves a buffered chunk before the first aligned subtree.
                for split in [0, 8] {
                    let mut h = Hasher::new();
                    h.set_input_offset(offset);
                    h.update(&data[..split]).update(&data[split..]);
                    assert_eq!(h.finalize_non_root(), expected);
                }
                assert_eq!(hash_subtree_non_root(&data, offset, Mode::Hash), expected);
            }
        }

        #[test]
        #[should_panic(expected = "max_subtree_len")]
        fn hasher_update_rejects_oversized_subtree() {
            let mut h = Hasher::new();
            h.set_input_offset(2 * CHUNK_LEN as u64);
            h.update(&vec![0u8; 3 * CHUNK_LEN]);
        }

        #[test]
        #[should_panic(expected = "max_subtree_len")]
        fn hash_subtree_non_root_rejects_oversized_subtree() {
            let _ = hash_subtree_non_root(
                &vec![0u8; 3 * CHUNK_LEN],
                2 * CHUNK_LEN as u64,
                Mode::Hash,
            );
        }

        #[test]
        #[should_panic(expected = "finalize_non_root")]
        fn hasher_finalize_rejects_nonzero_input_offset() {
            let mut h = Hasher::new();
            h.set_input_offset(CHUNK_LEN as u64);
            h.update(b"chunk 1");
            let _ = h.finalize();
        }

        #[test]
        #[should_panic(expected = "finalize_non_root")]
        fn hasher_finalize_xof_rejects_nonzero_input_offset() {
            let mut h = Hasher::new();
            h.set_input_offset(CHUNK_LEN as u64);
            h.update(b"chunk 1");
            let _ = h.finalize_xof();
        }

        #[test]
        #[should_panic(expected = "hash_chains step counter must not overflow")]
        fn hash_chains_empty_overflow_panics() {
            hash_chains(&[0u8; 16], &mut [], &mut [], u32::MAX, 2);
        }

        #[test]
        fn xof_reader_crosses_u64_max_without_repeating_block() {
            // Start close enough to the byte position limit to cross it in a single read.
            let start = u64::MAX - 10;
            let mut reader = Hasher::new().update(b"xof-boundary").finalize_xof();
            reader.set_position(start);
            let mut got = [0u8; 96];
            reader.fill(&mut got);

            // Compare the bytes on both sides of the boundary with the reference reader.
            let mut ref_reader = blake3::Hasher::new().update(b"xof-boundary").finalize_xof();
            ref_reader.set_position(start);
            let mut expected = [0u8; 96];
            ref_reader.fill(&mut expected);
            assert_eq!(got, expected);

            // The next read must continue past the byte position limit without repeating a block.
            let mut got_next = [0u8; 64];
            reader.fill(&mut got_next);
            let mut expected_next = [0u8; 64];
            ref_reader.fill(&mut expected_next);
            assert_eq!(got_next, expected_next);
        }

        #[test]
        fn hash_many_equal_prefix_32_on_longer_slices() {
            // Give each input a distinct suffix beyond the requested 32 bytes.
            let storage: Vec<[u8; 48]> = (0..18usize)
                .map(|i| array::from_fn(|j| (i * 19 + j * 7) as u8))
                .collect();
            let refs: Vec<&[u8]> = storage.iter().map(|b| &b[..]).collect();
            let mut out = vec![[0u8; 32]; refs.len()];

            // Only the requested prefix contributes to each digest.
            hash_many_equal(&refs, 32, &mut out);
            for (buf, got) in storage.iter().zip(&out) {
                assert_eq!(*got, *blake3::hash(&buf[..32]).as_bytes());
            }
        }

        #[test]
        fn reset_clears_subtree_state_and_preserves_mode() {
            // Start each mode with a nonzero offset, a completed subtree and a partial chunk.
            let data = pattern(2 * CHUNK_LEN + 1);
            let key = [0x42; KEY_LEN];
            let context = "BLAKE3 reset test";
            let msg = b"new message";
            for (mut hasher, expected) in [
                (Hasher::default(), *blake3::hash(msg).as_bytes()),
                (Hasher::new_keyed(&key), *blake3::keyed_hash(&key, msg).as_bytes()),
                (Hasher::new_derive_key(context), blake3::derive_key(context, msg)),
            ] {
                hasher.set_input_offset(4 * CHUNK_LEN as u64).update(&data);

                // A reset starts a new root with the same key or derivation context.
                assert_eq!(hasher.reset().count(), 0);
                assert_eq!(hasher.update(msg).finalize(), Hash::from_bytes(expected));
            }
        }

        #[test]
        fn xof_seek_errors_preserve_position() {
            // Read across a block boundary and seek relative to the end of that read.
            let mut expected = [0; 128];
            blake3::Hasher::new().finalize_xof().fill(&mut expected);
            let mut reader = Hasher::new().finalize_xof();
            let mut buf = [0; 4];
            assert_eq!(reader.seek(SeekFrom::Start(63)).unwrap(), 63);
            reader.read_exact(&mut buf).unwrap();
            assert_eq!(buf, expected[63..67]);
            assert_eq!(reader.seek(SeekFrom::Current(-8)).unwrap(), 59);
            assert_eq!(reader.seek(SeekFrom::Current(2)).unwrap(), 61);

            // Neither an underflow nor a seek from the end can move the next read.
            for pos in [SeekFrom::Current(-62), SeekFrom::End(0)] {
                assert_eq!(reader.seek(pos).unwrap_err().kind(), ErrorKind::InvalidInput);
            }
            reader.read_exact(&mut buf).unwrap();
            assert_eq!(buf, expected[61..65]);

            // The largest absolute position is valid, but a seek past it must fail.
            reader.seek(SeekFrom::Start(u64::MAX)).unwrap();
            let error = reader.seek(SeekFrom::Current(1)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(reader.stream_position().unwrap(), u64::MAX);
        }

        #[test]
        fn hash_eq_detects_single_bit_difference() {
            let digest = hash(b"hash equality");
            assert_eq!(digest, Hash::from_bytes(*digest.as_bytes()));

            // Flip every bit in each byte separately and compare Hash values directly.
            for byte in 0..OUT_LEN {
                for bit in 0..8u8 {
                    let mut bytes = *digest.as_bytes();
                    bytes[byte] ^= 1 << bit;
                    let flipped = Hash::from_bytes(bytes);
                    assert_ne!(digest, flipped, "mismatch undetected at byte {byte}, bit {bit}");
                    assert_ne!(flipped, digest, "mismatch undetected at byte {byte}, bit {bit}");
                }
            }
        }
    }
});

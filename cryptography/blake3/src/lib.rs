//! BLAKE3 cryptographic hash function built on commonware-simd.
//!
//! SIMD kernels cover AVX-512 (32-way/16-way), AVX2 (8-way), Armv9 SVE2 (XAR), NEON
//! (4-way), and 128-bit single-chunk paths.
//!
//! Multi-threaded execution is left to callers (for example through
//! commonware_parallel::Strategy and the hazmat subtree API).
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(test)]
mod backends;
commonware_macros::stability_mod!(ALPHA, mod compress);
commonware_macros::stability_mod!(ALPHA, mod simd);
commonware_macros::stability_mod!(ALPHA, mod tree);

commonware_macros::stability_scope!(ALPHA {
    use compress::{
        CHUNK_END, CHUNK_START, CompressBlockOp, CompressPairRootOp, CompressRoot2BlocksOp,
        DERIVE_KEY_MATERIAL, IV, KEYED_HASH, PARENT, ROOT, words_from_le_bytes_32,
    };
    use core::fmt;
    use simd::{
        hash_chains_64_16, hash_many_32, hash_many_4k_as_ref, hash_many_64_as_ref,
        hash_many_equal_single_chunk, hash_pair_1_block, hash_pair_2_blocks, hash_pairs_64_root,
    };
    use tree::{
        ChunkState, MAX_STACK_DEPTH, Output, compress_subtree_non_root, derive_context_key,
        hash_one_shot, hash_parts_short, parent_cv, parent_output,
    };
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
    /// Equality compares all 32 bytes in constant time so [keyed_hash] MAC tags can be checked
    /// directly with `==`.
    #[derive(Clone, Copy, Eq, Hash, Zeroize)]
    #[allow(clippy::derived_hash_with_manual_eq)]
    #[repr(transparent)]
    pub struct Hash([u8; OUT_LEN]);

    impl PartialEq for Hash {
        #[inline]
        fn eq(&self, other: &Self) -> bool {
            let mut diff = 0u8;
            for i in 0..OUT_LEN {
                diff |= self.0[i] ^ other.0[i];
            }
            core::hint::black_box(diff) == 0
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

    /// Computes the BLAKE3 hash of the concatenation of parts.
    ///
    /// Specializes hot QMDB Merkle leaf and node shapes (36, 40, 64, and 72 bytes) with
    /// constant-offset copies and single-dispatch fixed-block compression, and falls back to
    /// a zero-allocation stack path for other inputs up to 128 bytes.
    #[inline]
    pub fn hash_parts(parts: &[&[u8]]) -> Hash {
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

    /// Computes the BLAKE3 hashes of two independent multi-part messages simultaneously.
    ///
    /// Uses 2-way SIMD compression when both messages are single-block (<= 64 bytes) or both
    /// are two-block (65..=128 bytes), including 64-byte BMT and 72-byte MMR node pairs.
    #[inline]
    pub fn hash_pair_parts(left: &[&[u8]], right: &[&[u8]]) -> (Hash, Hash) {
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

    /// Computes the keyed BLAKE3 hash (MAC / PRF) of input under key.
    #[inline]
    pub fn keyed_hash(key: &[u8; KEY_LEN], input: &[u8]) -> Hash {
        let key_words = words_from_le_bytes_32(key);
        Hash(hash_one_shot(&key_words, input, KEYED_HASH))
    }

    /// Derives a 32-byte key from context and key_material.
    #[inline]
    pub fn derive_key(context: &str, key_material: &[u8]) -> [u8; OUT_LEN] {
        let ctx_key = derive_context_key(context);
        hash_one_shot(&ctx_key, key_material, DERIVE_KEY_MATERIAL)
    }

    /// Hashes inputs in order, batching adjacent equal-length single-chunk messages
    /// (<= 1024 bytes) across SIMD lanes.
    ///
    /// # Panics
    ///
    /// Panics if inputs.len() != outputs.len().
    pub fn hash_many<T: AsRef<[u8]>>(inputs: &[T], outputs: &mut [[u8; OUT_LEN]]) {
        assert_eq!(inputs.len(), outputs.len());
        let mut i = 0usize;
        while i < inputs.len() {
            let first = inputs[i].as_ref();
            let len = first.len();
            if len == BLOCK_LEN && inputs.len() - i >= 8 {
                let done = hash_many_64_as_ref(&inputs[i..], &mut outputs[i..]);
                if done > 0 {
                    i += done;
                    continue;
                }
            }
            if len == 4 * CHUNK_LEN && inputs.len() - i >= 2 {
                let done = hash_many_4k_as_ref(&inputs[i..], &mut outputs[i..]);
                if done > 0 {
                    i += done;
                    continue;
                }
            }
            if len <= CHUNK_LEN && inputs.len() - i >= 4 {
                let max_take = (inputs.len() - i).min(64);
                let mut ptrs = [&[][..]; 64];
                ptrs[0] = first;
                let mut take = 1usize;
                while take < max_take {
                    let s = inputs[i + take].as_ref();
                    if s.len() != len {
                        break;
                    }
                    ptrs[take] = s;
                    take += 1;
                }
                if take >= 4 {
                    hash_many_equal_single_chunk(&ptrs[..take], len, &mut outputs[i..i + take]);
                    i += take;
                    continue;
                }
                for k in 0..take {
                    outputs[i + k] = hash(ptrs[k]).0;
                }
                i += take;
                continue;
            }
            outputs[i] = hash(first).0;
            i += 1;
        }
    }

    /// Hashes inputs where every slice has at least len bytes (len <= 1024), hashing
    /// the first len bytes of each slice across SIMD lanes.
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

    /// Hashes contiguous 32-byte messages across SIMD lanes without copying.
    ///
    /// # Panics
    ///
    /// Panics if inputs.len() != outputs.len().
    pub fn hash_many_packed_32(inputs: &[[u8; 32]], outputs: &mut [[u8; OUT_LEN]]) {
        hash_many_32(inputs, outputs);
    }

    /// Hashes pairs.len() independent 64-byte messages (such as Merkle node pairs
    /// left || right) across SIMD lanes.
    ///
    /// # Panics
    ///
    /// Panics if pairs.len() != outputs.len().
    pub fn hash_pairs(pairs: &[[u8; 64]], outputs: &mut [[u8; OUT_LEN]]) {
        hash_pairs_64_root(pairs, outputs);
    }

    /// Runs independent 64-byte iterated BLAKE3 chains in SIMD registers.
    ///
    /// For each lane `i` and each step in `start_step..start_step + steps`, sets
    /// `adrs[i][28..32] = step.to_be_bytes()` and replaces `vals[i]` with the first 16 bytes
    /// of `hash(prefix || adrs[i] || vals[i])`.
    ///
    /// # Panics
    ///
    /// Panics if adrs.len() != vals.len(), or if steps > 0 and start_step + (steps - 1) overflows u32.
    pub fn hash_chains(
        prefix: &[u8; 16],
        adrs: &mut [[u8; 32]],
        vals: &mut [[u8; 16]],
        start_step: u32,
        steps: u32,
    ) {
        hash_chains_64_16(prefix, adrs, vals, start_step, steps);
    }

    /// Incremental BLAKE3 hasher supporting standard, keyed, and derive-key modes as well as
    /// extendable output (XOF).
    #[derive(Clone, Zeroize)]
    pub struct Hasher {
        chunk_state: ChunkState,
        key: [u32; 8],
        cv_stack: [[u8; 32]; MAX_STACK_DEPTH],
        cv_stack_len: u8,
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
                cv_stack: [[0u8; 32]; MAX_STACK_DEPTH],
                cv_stack_len: 0,
                initial_chunk_counter: 0,
            }
        }

        /// Resets the hasher to its initial state while preserving its mode and key.
        #[inline]
        pub const fn reset(&mut self) -> &mut Self {
            self.chunk_state = ChunkState::new(self.key, 0, self.chunk_state.flags);
            self.cv_stack_len = 0;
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
            self.cv_stack[usize::from(self.cv_stack_len)] = cv;
            self.cv_stack_len += 1;
        }

        #[inline]
        fn pop_stack(&mut self) -> [u8; 32] {
            self.cv_stack_len -= 1;
            self.cv_stack[usize::from(self.cv_stack_len)]
        }

        #[inline]
        fn add_chunk_chaining_value(&mut self, mut new_cv: [u8; 32], mut total_chunks: u64) {
            while total_chunks & 1 == 0 {
                let left = self.pop_stack();
                new_cv = parent_cv(&left, &new_cv, &self.key, self.chunk_state.flags);
                total_chunks >>= 1;
            }
            self.push_stack(new_cv);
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

            // If a partial chunk is in progress, finish it before taking bulk SIMD subtrees.
            if self.chunk_state.len() > 0 {
                let want = CHUNK_LEN - self.chunk_state.len();
                let take = want.min(input.len());
                self.chunk_state.update(&input[..take]);
                input = &input[take..];
                if !input.is_empty() {
                    let chunk_cv = self.chunk_state.output().chaining_value();
                    let next_counter = self.chunk_state.chunk_counter + 1;
                    self.add_chunk_chaining_value(
                        chunk_cv,
                        next_counter - self.initial_chunk_counter,
                    );
                    self.chunk_state =
                        ChunkState::new(self.key, next_counter, self.chunk_state.flags);
                } else {
                    return self;
                }
            }

            // Bulk SIMD subtrees of up to 32 chunks (32 KiB) whenever at least 1 byte remains.
            while input.len() > CHUNK_LEN {
                let remaining_full = (input.len() - 1) / CHUNK_LEN;
                let ctr = self.chunk_state.chunk_counter;
                let max_batch = remaining_full.min(32);
                let pow2 = 1usize << max_batch.ilog2();
                let aligned = if ctr == 0 {
                    pow2
                } else {
                    pow2.min(1usize << (ctr.trailing_zeros().min(5)))
                };
                let subtree_bytes = aligned * CHUNK_LEN;
                let subtree_cv = compress_subtree_non_root(
                    &self.key,
                    &input[..subtree_bytes],
                    self.chunk_state.chunk_counter,
                    self.chunk_state.flags,
                );
                input = &input[subtree_bytes..];
                self.chunk_state.chunk_counter += aligned as u64;

                let rel_after = self.chunk_state.chunk_counter - self.initial_chunk_counter;
                let mut new_cv = subtree_cv;
                let mut shifted = rel_after >> aligned.trailing_zeros();
                while shifted & 1 == 0 {
                    let left = self.pop_stack();
                    new_cv = parent_cv(&left, &new_cv, &self.key, self.chunk_state.flags);
                    shifted >>= 1;
                }
                self.push_stack(new_cv);
            }

            // Remaining 1..=1024 bytes go into the active ChunkState.
            if !input.is_empty() {
                self.chunk_state.update(input);
            }
            self
        }

        fn final_output(&self) -> Output {
            let mut output = self.chunk_state.output();
            let mut parent_nodes_remaining = usize::from(self.cv_stack_len);
            while parent_nodes_remaining > 0 {
                parent_nodes_remaining -= 1;
                let left = &self.cv_stack[parent_nodes_remaining];
                let right = output.chaining_value();
                output = parent_output(left, &right, &self.key, self.chunk_state.flags);
            }
            output
        }

        /// Finalizes and returns the 32-byte digest without mutating the hasher.
        ///
        /// # Panics
        ///
        /// Panics if a non-zero input offset was configured via [hazmat::HasherExt::set_input_offset].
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
        /// Panics if a non-zero input offset was configured via [hazmat::HasherExt::set_input_offset].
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

    #[cfg(feature = "std")]
    impl std::io::Read for OutputReader {
        #[inline]
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.fill(buf);
            Ok(buf.len())
        }
    }

    #[cfg(feature = "std")]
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

    /// Low-level BLAKE3 Merkle subtree primitives enabling caller-driven parallel tree hashing
    /// (for example through commonware_parallel::Strategy).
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
            /// Non-zero offsets must be finalized with [HasherExt::finalize_non_root],
            /// not [Hasher::finalize] or [Hasher::finalize_xof].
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

        /// Hashes a contiguous subtree starting at `input_offset` (a multiple of [CHUNK_LEN])
        /// into a non-root [ChainingValue] in one single SIMD dispatch.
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

        /// Returns `(min_subtree_len, max_subtree_len, min_split_len)` in bytes tuned for
        /// the active SIMD backend's batch width.
        #[inline]
        pub fn subtree_split_limits() -> (usize, usize, usize) {
            simd::subtree_split_limits()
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
        use commonware_simd::{ArmV9, Operation, Simd, check_consistent};

        fn pattern(len: usize) -> Vec<u8> {
            (0..len).map(|i| (i % 251) as u8).collect()
        }

        #[test]
        fn one_shot_and_streaming_match_reference_across_lengths() {
            let mut lengths: Vec<usize> = (0..=260).collect();
            lengths.extend_from_slice(&[
                511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049, 3072, 4095, 4096, 4097, 5120,
                7168, 8192, 15360, 16383, 16384, 16385, 32767, 32768, 32769, 33792, 65535, 65536,
                65537, 102400, 131072, 262144,
            ]);

            for len in lengths {
                let data = pattern(len);
                let expected = blake3::hash(&data);
                assert_eq!(hash(&data).as_bytes(), expected.as_bytes(), "one-shot len={len}");

                let mut h = Hasher::new();
                h.update(&data);
                assert_eq!(h.count(), len as u64);
                assert_eq!(h.finalize().as_bytes(), expected.as_bytes(), "streaming len={len}");
            }
        }

        #[test]
        fn chunked_incremental_updates_match_reference() {
            let data = pattern(70_000);
            let expected = blake3::hash(&data);
            for step in [1, 7, 31, 63, 64, 65, 500, 1023, 1024, 1025, 4096, 16384, 33000] {
                let mut h = Hasher::new();
                for slice in data.chunks(step) {
                    h.update(slice);
                }
                assert_eq!(h.finalize().as_bytes(), expected.as_bytes(), "step={step}");
            }
        }

        #[test]
        fn keyed_hash_and_derive_key_match_reference() {
            let key = [0x42u8; 32];
            for len in [0, 1, 64, 65, 1024, 1025, 16384, 35000] {
                let data = pattern(len);
                assert_eq!(
                    keyed_hash(&key, &data).as_bytes(),
                    blake3::keyed_hash(&key, &data).as_bytes(),
                    "keyed len={len}"
                );
                let ctx = "commonware-cryptography-blake3 test context";
                assert_eq!(
                    derive_key(ctx, &data),
                    blake3::derive_key(ctx, &data),
                    "derive_key len={len}"
                );

                let mut h = Hasher::new_keyed(&key);
                h.update(&data);
                assert_eq!(h.finalize().as_bytes(), blake3::keyed_hash(&key, &data).as_bytes());

                let mut hd = Hasher::new_derive_key(ctx);
                hd.update(&data);
                assert_eq!(hd.finalize().as_bytes(), &blake3::derive_key(ctx, &data));
            }
        }

        #[test]
        fn xof_output_and_seek_match_reference() {
            for len in [0, 32, 64, 1024, 4096, 35000] {
                let data = pattern(len);
                let mut h_ref = blake3::Hasher::new();
                h_ref.update(&data);
                let mut h_our = Hasher::new();
                h_our.update(&data);

                for pos in [0u64, 1, 17, 63, 64, 65, 512, 1024, 1025, 100_000] {
                    let mut ref_r = h_ref.finalize_xof();
                    ref_r.set_position(pos);
                    let mut our_r = h_our.finalize_xof();
                    our_r.set_position(pos);

                    let mut ref_buf = vec![0u8; 2500];
                    let mut our_buf = vec![0u8; 2500];
                    ref_r.fill(&mut ref_buf);
                    our_r.fill(&mut our_buf);
                    assert_eq!(our_buf, ref_buf, "xof len={len} pos={pos}");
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
            let data = pattern(96 * 1024 + 123);
            let split = 64 * 1024;
            let mut left = Hasher::new();
            left.set_input_offset(0);
            left.update(&data[..split]);
            let left_cv = left.finalize_non_root();

            let mut right = Hasher::new();
            right.set_input_offset(split as u64);
            right.update(&data[split..]);
            let right_cv = right.finalize_non_root();

            let merged = merge_subtrees_root(&left_cv, &right_cv, Mode::Hash);
            assert_eq!(merged.as_bytes(), blake3::hash(&data).as_bytes());

            // Direct single-dispatch subtree helper matches streaming HasherExt.
            assert_eq!(hash_subtree_non_root(&data[..split], 0, Mode::Hash), left_cv);
            assert_eq!(
                hash_subtree_non_root(&data[split..], split as u64, Mode::Hash),
                right_cv
            );

            // Keyed and derive-key subtree modes match reference blake3.
            let key = [0x33u8; 32];
            let k_left = hash_subtree_non_root(&data[..split], 0, Mode::KeyedHash(&key));
            let k_right =
                hash_subtree_non_root(&data[split..], split as u64, Mode::KeyedHash(&key));
            assert_eq!(
                merge_subtrees_root(&k_left, &k_right, Mode::KeyedHash(&key)).as_bytes(),
                blake3::keyed_hash(&key, &data).as_bytes()
            );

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

            // High input_offset aligned to 4 chunks near 2^32 and above 2^32 matches reference.
            use blake3::hazmat::HasherExt as _;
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
            let msg = pattern(128);
            let cases: &[&[&[u8]]] = &[
                &[&msg[..4], &msg[4..36]],
                &[&msg[..8], &msg[8..40]],
                &[&msg[..32], &msg[32..64]],
                &[&msg[..8], &msg[8..40], &msg[40..72]],
                &[&msg[..64], &msg[64..128]],
                &[&msg[..64], &msg[..64], &msg[..10]],
            ];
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
            for len in [0, 36, 40, 64, 72, 128, 256, 1024, 4096] {
                let msgs: Vec<Vec<u8>> = (0..37)
                    .map(|i| (0..len).map(|j| ((i * 31 + j * 17 + len) & 0xff) as u8).collect())
                    .collect();
                let mut outs = vec![[0u8; 32]; msgs.len()];
                hash_many(&msgs, &mut outs);
                for (m, o) in msgs.iter().zip(&outs) {
                    assert_eq!(o, blake3::hash(m).as_bytes(), "hash_many len={len}");
                }
            }
            // Mixed-length batch exercising early breaks out of 64-byte and 4 KiB fast paths.
            let mixed: Vec<Vec<u8>> = [64, 64, 4096, 4096, 4096, 32, 64, 4096, 17, 64, 64, 64, 64, 64, 64, 64, 64, 5]
                .into_iter()
                .enumerate()
                .map(|(i, l)| (0..l).map(|j| ((i * 13 + j * 29) & 0xff) as u8).collect())
                .collect();
            let mut mixed_outs = vec![[0u8; 32]; mixed.len()];
            hash_many(&mixed, &mut mixed_outs);
            for (m, o) in mixed.iter().zip(&mixed_outs) {
                assert_eq!(o, blake3::hash(m).as_bytes(), "hash_many mixed");
            }

            let pairs: Vec<[u8; 64]> = (0..67)
                .map(|i| core::array::from_fn(|j| ((i * 19 + j * 7) & 0xff) as u8))
                .collect();
            let mut pair_outs = vec![[0u8; 32]; pairs.len()];
            hash_pairs(&pairs, &mut pair_outs);
            for (p, o) in pairs.iter().zip(&pair_outs) {
                assert_eq!(o, blake3::hash(p).as_bytes());
            }

            let packed32: Vec<[u8; 32]> = (0..67)
                .map(|i| core::array::from_fn(|j| ((i * 29 + j * 11) & 0xff) as u8))
                .collect();
            let mut packed_outs = vec![[0u8; 32]; packed32.len()];
            hash_many_packed_32(&packed32, &mut packed_outs);
            for (p, o) in packed32.iter().zip(&packed_outs) {
                assert_eq!(o, blake3::hash(p).as_bytes());
            }

            // hash_pair_parts: BMT 64 B, MMR 72 B, asymmetric short, boundary, and multi-chunk.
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

            // Edge cases: empty inputs, steps == 0, and start_step == u32::MAX with steps == 1.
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
                .map(|i| core::array::from_fn(|j| ((i * 13 + j * 5) & 0xff) as u8))
                .collect();
            let init_adrs = adrs.clone();
            let init_vals = vals.clone();
            hash_chains(&prefix, &mut adrs, &mut vals, 3, 12);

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
            for len in [0, 36, 64, 72, 1024] {
                let data = pattern(len);
                let expected = *blake3::hash(&data).as_bytes();
                check_consistent(|| {
                    struct OwnedSingle(Vec<u8>);
                    impl<S: Simd> Operation<S> for OwnedSingle {
                        type Output = [u8; 32];
                        fn portable(self, simd: S) -> [u8; 32] {
                            crate::compress::HashSingleChunkOp {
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
                            crate::compress::HashSingleChunkOp {
                                key: &IV,
                                input: &self.0,
                                chunk_counter: 0,
                                flags: 0,
                                is_root: true,
                            }
                            .arm_v9(simd)
                        }
                    }
                    assert_eq!(
                        commonware_simd::dispatch(OwnedSingle(data.clone())),
                        expected
                    );
                    OwnedSingle(data.clone())
                });
            }
        }

        #[test]
        fn subtree_non_zero_offset_matches_reference() {
            use blake3::hazmat::HasherExt as _;

            // Test aligned non-zero offsets across single-chunk, 2-chunk, and 32-chunk subtrees.
            for (offset_chunks, len) in [
                (2u64, 2 * CHUNK_LEN),
                (4, 3 * CHUNK_LEN + 17),
                (4, 4 * CHUNK_LEN),
                (32, 32 * CHUNK_LEN),
                (64, 48 * CHUNK_LEN + 99),
            ] {
                let offset = offset_chunks * CHUNK_LEN as u64;
                let data = pattern(len);

                let mut ref_h = blake3::Hasher::new();
                ref_h.set_input_offset(offset);
                ref_h.update(&data);
                let expected = ref_h.finalize_non_root();

                let mut h = Hasher::new();
                h.set_input_offset(offset);
                h.update(&data);
                assert_eq!(h.finalize_non_root(), expected);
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
            let start = u64::MAX - 10;
            let mut reader = Hasher::new().update(b"xof-boundary").finalize_xof();
            reader.set_position(start);
            let mut got = [0u8; 96];
            reader.fill(&mut got);

            let mut ref_reader = blake3::Hasher::new().update(b"xof-boundary").finalize_xof();
            ref_reader.set_position(start);
            let mut expected = [0u8; 96];
            ref_reader.fill(&mut expected);
            assert_eq!(got, expected);

            // A subsequent read continues past the boundary instead of replaying the final block.
            let mut got_next = [0u8; 64];
            reader.fill(&mut got_next);
            let mut expected_next = [0u8; 64];
            ref_reader.fill(&mut expected_next);
            assert_eq!(got_next, expected_next);
        }

        #[test]
        fn hash_many_equal_prefix_32_on_longer_slices() {
            let storage: Vec<[u8; 48]> = (0..18usize)
                .map(|i| core::array::from_fn(|j| (i * 19 + j * 7) as u8))
                .collect();
            let refs: Vec<&[u8]> = storage.iter().map(|b| &b[..]).collect();
            let mut out = vec![[0u8; 32]; refs.len()];
            hash_many_equal(&refs, 32, &mut out);
            for (buf, got) in storage.iter().zip(&out) {
                assert_eq!(*got, *blake3::hash(&buf[..32]).as_bytes());
            }
        }
    }
});

//! Incremental BLAKE3 chunks, parent nodes and root output.

use crate::{
    BLOCK_LEN,
    compress::{
        CHUNK_END, CHUNK_START, CompressBlockOp, HashSingleChunkOp, IV, PARENT, compress_cv_scalar,
        le_bytes_from_words_32, words_from_le_bytes_32,
    },
    simd::{fill_xof_blocks, hash_slice_single_dispatch},
};
use commonware_simd::{Neon, Operation, Simd, dispatch};
use zeroize::Zeroize;

/// Maximum Merkle tree depth for a 2^64-byte input (54 chaining values).
pub(crate) const MAX_STACK_DEPTH: usize = 54;

/// The last compression input. A root can produce any output block by varying its counter.
#[derive(Clone)]
pub(crate) struct Output {
    pub input_cv: [u32; 8],
    pub block: [u8; BLOCK_LEN],
    pub block_len: u8,
    pub counter: u64,
    pub flags: u32,
}

impl Zeroize for Output {
    fn zeroize(&mut self) {
        // Assigning whole arrays clears them with vector stores instead of a loop over bytes.
        *self = Self {
            input_cv: [0; 8],
            block: [0; BLOCK_LEN],
            block_len: 0,
            counter: 0,
            flags: 0,
        };
        zeroize::optimization_barrier(self);
    }
}

impl Output {
    #[inline]
    pub(crate) fn chaining_value(&self) -> [u8; 32] {
        let words = compress_cv_scalar(
            &self.input_cv,
            &self.block,
            self.counter,
            self.block_len as u32,
            self.flags,
        );
        le_bytes_from_words_32(&words)
    }

    /// Replaces this node with the parent of `left` and this node.
    ///
    /// The parent reuses the storage, so callers have a single node to clear.
    #[inline]
    pub(crate) fn merge_left(&mut self, left: &[u8; 32], key: &[u32; 8], flags: u32) {
        let right = self.chaining_value();
        self.input_cv = *key;
        self.block[..32].copy_from_slice(left);
        self.block[32..].copy_from_slice(&right);
        self.block_len = BLOCK_LEN as u8;
        self.counter = 0;
        self.flags = flags | PARENT;
    }

    #[inline]
    pub(crate) fn root_hash_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 64];
        self.root_block(&mut out);
        out[..32].try_into().unwrap()
    }

    /// Writes the first output block, which starts with the digest.
    #[inline]
    pub(crate) fn root_block(&self, out: &mut [u8; 64]) {
        debug_assert_eq!(self.counter, 0);
        fill_xof_blocks(
            &self.input_cv,
            &self.block,
            self.block_len as u32,
            self.flags,
            0,
            out,
        );
    }

    pub(crate) fn root_output_bytes(
        &self,
        mut block_counter: u64,
        mut offset: u8,
        mut dest: &mut [u8],
    ) -> (u64, u8) {
        debug_assert_eq!(self.counter, 0);
        debug_assert!((offset as usize) < BLOCK_LEN);
        if dest.is_empty() {
            return (block_counter, offset);
        }

        // Resume inside the block where the previous read or seek stopped.
        let lead_off = usize::from(offset);
        if lead_off != 0 {
            let mut blk = [0u8; 64];
            fill_xof_blocks(
                &self.input_cv,
                &self.block,
                self.block_len as u32,
                self.flags,
                block_counter,
                &mut blk,
            );
            let take = (BLOCK_LEN - lead_off).min(dest.len());
            dest[..take].copy_from_slice(&blk[lead_off..lead_off + take]);
            dest = &mut dest[take..];
            if lead_off + take == BLOCK_LEN {
                block_counter = block_counter
                    .checked_add(1)
                    .expect("BLAKE3 XOF block counter must not overflow");
                offset = 0;
            } else {
                offset = (lead_off + take) as u8;
            }
        }

        // Write whole blocks directly into the destination.
        let full_blocks = dest.len() / BLOCK_LEN;
        if full_blocks > 0 {
            let next_counter = block_counter
                .checked_add(full_blocks as u64)
                .expect("BLAKE3 XOF block counter must not overflow");
            let full_len = full_blocks * BLOCK_LEN;
            fill_xof_blocks(
                &self.input_cv,
                &self.block,
                self.block_len as u32,
                self.flags,
                block_counter,
                &mut dest[..full_len],
            );
            dest = &mut dest[full_len..];
            block_counter = next_counter;
        }

        // Save the byte offset for the next read if this read ends inside a block.
        if !dest.is_empty() {
            let mut blk = [0u8; 64];
            fill_xof_blocks(
                &self.input_cv,
                &self.block,
                self.block_len as u32,
                self.flags,
                block_counter,
                &mut blk,
            );
            dest.copy_from_slice(&blk[..dest.len()]);
            offset = dest.len() as u8;
        }

        (block_counter, offset)
    }
}

/// Overwrites the first of two child chaining values with their parent.
struct MergeOp<'a> {
    key: &'a [u32; 8],
    children: &'a mut [u8; BLOCK_LEN],
    flags: u32,
}

impl MergeOp<'_> {
    #[inline(always)]
    const fn compress(&self) -> CompressBlockOp<'_> {
        CompressBlockOp {
            key: self.key,
            block: self.children,
            block_len: BLOCK_LEN as u32,
            flags: self.flags | PARENT,
        }
    }
}

impl<S: Simd> Operation<S> for MergeOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let parent = self.compress().portable(simd);
        self.children[..32].copy_from_slice(&parent);
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        let parent = self.compress().neon(simd);
        self.children[..32].copy_from_slice(&parent);
    }
}

/// Overwrites the first of two child chaining values with their parent.
#[inline]
pub(crate) fn merge_in_place(children: &mut [u8; BLOCK_LEN], key: &[u32; 8], flags: u32) {
    dispatch(MergeOp {
        key,
        children,
        flags,
    });
}

#[inline]
pub(crate) fn parent_cv(
    left_cv: &[u8; 32],
    right_cv: &[u8; 32],
    key: &[u32; 8],
    flags: u32,
) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[0..32].copy_from_slice(left_cv);
    block[32..64].copy_from_slice(right_cv);
    dispatch(CompressBlockOp {
        key,
        block: &block,
        block_len: 64,
        flags: flags | PARENT,
    })
}

/// Incremental state for a single 1024-byte chunk.
#[derive(Clone)]
pub(crate) struct ChunkState {
    pub cv: [u32; 8],
    pub chunk_counter: u64,
    /// Bytes past `buf_len` are zero, as the padding of the last block requires.
    pub buf: [u8; BLOCK_LEN],
    pub buf_len: u8,
    pub blocks_compressed: u8,
    pub flags: u32,
}

impl ChunkState {
    #[inline]
    pub(crate) const fn new(key: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key,
            chunk_counter,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        BLOCK_LEN * usize::from(self.blocks_compressed) + usize::from(self.buf_len)
    }

    #[inline]
    const fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        // Finish a buffered block only when more input follows.
        if usize::from(self.buf_len) > 0 {
            let want = BLOCK_LEN - usize::from(self.buf_len);
            let take = want.min(input.len());
            self.buf[usize::from(self.buf_len)..usize::from(self.buf_len) + take]
                .copy_from_slice(&input[..take]);
            self.buf_len += take as u8;
            input = &input[take..];
            if !input.is_empty() {
                self.cv = compress_cv_scalar(
                    &self.cv,
                    &self.buf,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                );
                self.blocks_compressed += 1;
                self.buf = [0u8; BLOCK_LEN];
                self.buf_len = 0;
            }
        }

        // Leave the last block for the CHUNK_END flag, even if it is full.
        while input.len() > BLOCK_LEN {
            let blk: &[u8; BLOCK_LEN] = input[..BLOCK_LEN].try_into().unwrap();
            self.cv = compress_cv_scalar(
                &self.cv,
                blk,
                self.chunk_counter,
                BLOCK_LEN as u32,
                self.flags | self.start_flag(),
            );
            self.blocks_compressed += 1;
            input = &input[BLOCK_LEN..];
        }

        // Buffer the bytes that may end this chunk.
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len() as u8;
        }
    }

    #[inline]
    pub(crate) const fn output(&self) -> Output {
        Output {
            input_cv: self.cv,
            block: self.buf,
            block_len: self.buf_len,
            counter: self.chunk_counter,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }

    /// Returns the chaining value of this chunk when it is not the root.
    #[inline]
    pub(crate) fn chaining_value(&self) -> [u8; 32] {
        // Compress from the borrowed state. An [Output] would hold a copy of the last block.
        let words = compress_cv_scalar(
            &self.cv,
            &self.buf,
            self.chunk_counter,
            self.buf_len as u32,
            self.flags | self.start_flag() | CHUNK_END,
        );
        le_bytes_from_words_32(&words)
    }
}

/// Hashes an aligned subtree starting at chunk `base_counter` in one dispatch.
#[inline]
pub(crate) fn compress_subtree_non_root(
    key: &[u32; 8],
    input: &[u8],
    base_counter: u64,
    flags: u32,
    out: &mut [u8; 32],
) {
    #[cfg(test)]
    crate::tests::record(crate::tests::Kernel::Subtree(base_counter, input.len()));

    hash_slice_single_dispatch(key, input, base_counter, flags, false, out);
}

/// Hashes a complete message in one dispatch.
#[inline]
pub(crate) fn hash_one_shot(key: &[u32; 8], input: &[u8], flags: u32) -> [u8; 32] {
    let mut out = [0; 32];
    hash_slice_single_dispatch(key, input, 0, flags, true, &mut out);
    out
}

/// Packs at most 128 input bytes into one or two compression blocks.
#[inline]
pub(crate) fn hash_parts_short(parts: &[&[u8]], total_len: usize) -> [u8; 32] {
    debug_assert!(total_len <= 128);
    let mut buf = [0u8; 128];
    let mut off = 0usize;
    for p in parts {
        buf[off..off + p.len()].copy_from_slice(p);
        off += p.len();
    }
    dispatch(HashSingleChunkOp {
        key: &IV,
        input: &buf[..off],
        chunk_counter: 0,
        flags: 0,
        is_root: true,
    })
}

/// Computes the 32-byte context key for derive_key.
#[inline]
pub(crate) fn derive_context_key(context: &str) -> [u32; 8] {
    let bytes = hash_one_shot(&IV, context.as_bytes(), crate::compress::DERIVE_KEY_CONTEXT);
    words_from_le_bytes_32(&bytes)
}

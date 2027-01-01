//! Multi-lane SHA-256 built on `commonware-simd` for FIPS 205 SHA-2 `PRF` and `F` calls, and
//! `H` calls for `n = 16`.
//!
//! The first SHA-256 block is `PK.seed` padded with zeros to 64 bytes. Reuse its midstate across
//! jobs. The compressed address and message take at most 54 bytes, leaving room for padding and the
//! length in the second block.
//!
//! ```text
//!   word   bytes    content
//!   0..4   0..16    ADRS^c layer, tree, type, key pair, chain high half
//!   4      16..20   chain low half | hash high half
//!   5      20..24   hash low half  | M[0..2]
//!   6..    24..64   M[2..], 0x80, zeros, 64-bit bit length in bytes 56..64
//! ```
//!
//! The message starts mid-word. For WOTS+ chains, splice the big-endian message words `m_i` into
//! the block at a 16-bit offset.
//!
//! ```text
//!   w4 = chain_lo << 16 | hash >> 16
//!   w5 = hash << 16     | m_0 >> 16
//!   w6 = m_0 << 16      | m_1 >> 16      ...      last = m_last << 16 | 0x8000
//! ```
//!
//! The NEON kernel keeps each block in memory and interleaves four streams of SHA-256 instructions.

use super::{
    Adrs,
    lanes::{self, Msgs},
};
use commonware_cryptography::hash::{LaneKernel, MAX_LANES};
use commonware_cryptography_sha2::sha256;
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};
use zeroize::{Zeroize, optimization_barrier};

/// The first block of every PRF, F and SHA-256 H call is the same for a given key.
pub(super) fn sha256_midstate(pk_seed: &[u8], n: usize) -> [u32; 8] {
    struct Midstate([u8; 64]);

    impl<S: Simd> Operation<S> for Midstate {
        type Output = [u32; 8];

        fn portable(self, simd: S) -> Self::Output {
            // Broadcast the common block and read one copy of the resulting state.
            let zero = simd.u32_splat(0);
            let mut block = [zero; 16];
            for (dst, chunk) in block.iter_mut().zip(self.0.as_chunks::<4>().0) {
                *dst = simd.u32_splat(u32::from_be_bytes(*chunk));
            }
            let mut iv = [zero; 8];
            for (dst, &w) in iv.iter_mut().zip(&sha256::IV) {
                *dst = simd.u32_splat(w);
            }
            let state = sha256::compress_many(simd, &iv, block);
            let mut out = [0; 8];
            for (dst, word) in out.iter_mut().zip(state) {
                *dst = simd.u64_extract::<0>(simd.u32_as_u64(word)) as u32;
            }
            out
        }
    }

    let mut block = [0; 64];
    block[..n].copy_from_slice(&pk_seed[..n]);
    dispatch(Midstate(block))
}

/// The messages of a batch, which its outputs replace.
///
/// The backend decides which of the two layouts holds them. A signer wipes both.
// A cache line has 64 bytes. Without the alignment, loads and stores of whole vectors cross lines.
#[repr(align(64))]
pub struct Lanes {
    words: [[u32; MAX_LANES]; 8],
    blocks: [[u8; 64]; HW_LANES],
}

impl Lanes {
    pub(super) const BLANK: Self = Self {
        words: [[0; MAX_LANES]; 8],
        blocks: [[0; 64]; HW_LANES],
    };

    /// Returns whether all buffers hold only zeros.
    #[cfg(test)]
    pub(super) fn is_blank(&self) -> bool {
        self.words == Self::BLANK.words && self.blocks == Self::BLANK.blocks
    }
}

impl Zeroize for Lanes {
    fn zeroize(&mut self) {
        *self = Self::BLANK;
        optimization_barrier(self);
    }
}

/// Lane-parallel state for `NW = n / 4` output words and `MW` message words, one lane per `U32`
/// lane.
struct WordLanes<'a, S: Simd, C, const NW: usize, const MW: usize> {
    compress: C,
    simd: S,
    mid: [S::U32; 8],
    adrs: &'a [Adrs],
    steps: &'a [u8],
    msgs: Msgs<'a>,
    head: [[u32; MAX_LANES]; 4],
    chain_lo: [u32; MAX_LANES],
    hash: [u32; MAX_LANES],
    msg: &'a mut [[u32; MAX_LANES]; MW],
}

impl<S: Simd, C, const NW: usize, const MW: usize> LaneKernel for WordLanes<'_, S, C, NW, MW>
where
    C: Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U32_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) -> u32 {
        let c = self.adrs[job].compressed();
        for (w, chunk) in c[..16].as_chunks::<4>().0.iter().enumerate() {
            self.head[w][lane] = u32::from_be_bytes(*chunk);
        }
        self.chain_lo[lane] = u32::from(u16::from_be_bytes([c[16], c[17]])) << 16;
        self.hash[lane] = u32::from_be_bytes(c[18..22].try_into().unwrap());
        let chunks = self
            .msgs
            .message(job, NW * 4)
            .into_iter()
            .flat_map(|half| half.as_chunks::<4>().0.iter());
        for (words, chunk) in self.msg.iter_mut().zip(chunks) {
            words[lane] = u32::from_be_bytes(*chunk);
        }
        u32::from(self.steps[job])
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        let out = self.msgs.output(job);
        for (chunk, words) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.msg[..NW]) {
            *chunk = words[lane].to_be_bytes();
        }
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize, _: usize) {
        self.hash[lane] = self.hash[lane].wrapping_add(1);
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let zero = simd.u32_splat(0);
        let hash = simd.u32_load(&self.hash);
        let mut m = [zero; MW];
        for (dst, words) in m.iter_mut().zip(self.msg.iter()) {
            *dst = simd.u32_load(words);
        }
        let mut w = [zero; 16];
        for (dst, words) in w.iter_mut().zip(&self.head) {
            *dst = simd.u32_load(words);
        }
        w[4] = simd.u32_or(simd.u32_load(&self.chain_lo), simd.u32_shr::<16>(hash));
        w[5] = simd.u32_or(simd.u32_shl::<16>(hash), simd.u32_shr::<16>(m[0]));
        for (dst, pair) in w[6..5 + MW].iter_mut().zip(m.windows(2)) {
            *dst = simd.u32_or(simd.u32_shl::<16>(pair[0]), simd.u32_shr::<16>(pair[1]));
        }
        w[5 + MW] = simd.u32_or(simd.u32_shl::<16>(m[MW - 1]), simd.u32_splat(0x8000));
        w[15] = simd.u32_splat(((64 + 22 + 4 * MW) * 8) as u32);
        let state = (self.compress)(&self.mid, w);
        for (words, &out) in self.msg.iter_mut().zip(&state[..NW]) {
            simd.u32_store(out, words);
        }
    }
}

/// Blocks hashed side by side by the NEON kernel.
const HW_LANES: usize = 4;

/// Per-block state for `NB = n` output bytes and `MB` message bytes, one lane per block.
struct BlockLanes<'a, S: Neon, const NB: usize, const MB: usize> {
    simd: S,
    mid: [S::U32x4; 2],
    adrs: &'a [Adrs],
    steps: &'a [u8],
    msgs: Msgs<'a>,
    block: &'a mut [[u8; 64]; HW_LANES],
}

impl<S: Neon, const NB: usize, const MB: usize> LaneKernel for BlockLanes<'_, S, NB, MB> {
    #[inline(always)]
    fn lanes(&self) -> usize {
        HW_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) -> u32 {
        let block = &mut self.block[lane];
        block[..22].copy_from_slice(&self.adrs[job].compressed());
        let [first, second] = self.msgs.message(job, NB);
        block[22..22 + NB].copy_from_slice(first);
        block[22 + NB..22 + NB + second.len()].copy_from_slice(second);
        block[22 + MB..].fill(0);
        block[22 + MB] = 0x80;
        block[56..].copy_from_slice(&(((64 + 22 + MB) * 8) as u64).to_be_bytes());
        u32::from(self.steps[job])
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        self.msgs.output(job)[..NB].copy_from_slice(&self.block[lane][22..22 + NB]);
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize, _: usize) {
        let block = &mut self.block[lane];
        let hash = u32::from_be_bytes(block[18..22].try_into().unwrap());
        block[18..22].copy_from_slice(&hash.wrapping_add(1).to_be_bytes());
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let zero = simd.u32x4_load(&[0; 4]);
        let mut w = [[zero; 4]; HW_LANES];
        for (dst, block) in w.iter_mut().zip(self.block.iter()) {
            for (i, word) in dst.iter_mut().enumerate() {
                *word = simd.u32x4_load_be(&block[16 * i..]);
            }
        }
        let state = sha256::compress_neon(simd, &[self.mid; HW_LANES], w);

        // The output replaces the message, keeping the padding after it.
        for (block, [abcd, efgh]) in self.block.iter_mut().zip(state) {
            simd.u32x4_store_be(abcd, &mut block[22..38]);
            if NB > 16 {
                let mut tail = [0u8; 16];
                simd.u32x4_store_be(efgh, &mut tail);
                block[38..22 + NB].copy_from_slice(&tail[..NB - 16]);
            }
        }
    }
}

struct Sha256Jobs<'a> {
    mid: &'a [u32; 8],
    n: usize,
    adrs: &'a [Adrs],
    steps: &'a [u8],
    msgs: Msgs<'a>,
    lanes: &'a mut Lanes,
}

impl Sha256Jobs<'_> {
    #[inline(always)]
    fn run_words<S: Simd>(
        self,
        simd: S,
        compress: impl Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) {
        let mut mid = [simd.u32_splat(0); 8];
        for (dst, &w) in mid.iter_mut().zip(self.mid) {
            *dst = simd.u32_splat(w);
        }
        macro_rules! go {
            ($nw:literal, $mw:literal) => {{
                debug_assert!(S::U32_LANES <= MAX_LANES);
                let mut kernel = WordLanes::<S, _, $nw, $mw> {
                    compress,
                    simd,
                    mid,
                    adrs: self.adrs,
                    steps: self.steps,
                    msgs: self.msgs,
                    head: [[0; MAX_LANES]; 4],
                    chain_lo: [0; MAX_LANES],
                    hash: [0; MAX_LANES],
                    msg: self.lanes.words.first_chunk_mut().unwrap(),
                };
                lanes::run(&mut kernel, self.steps);
            }};
        }
        match (self.n, self.msgs.is_pairs()) {
            (16, false) => go!(4, 4),
            (16, true) => go!(4, 8),
            (24, false) => go!(6, 6),
            (32, false) => go!(8, 8),
            _ => unreachable!("SHA-256 jobs must use a supported width and pairs must have n = 16"),
        }
    }

    #[inline(always)]
    fn run_blocks<S: Neon>(self, simd: S) {
        macro_rules! go {
            ($nb:literal, $mb:literal) => {{
                let mut kernel = BlockLanes::<S, $nb, $mb> {
                    simd,
                    mid: [
                        simd.u32x4_load(&self.mid[..4]),
                        simd.u32x4_load(&self.mid[4..]),
                    ],
                    adrs: self.adrs,
                    steps: self.steps,
                    msgs: self.msgs,
                    block: &mut self.lanes.blocks,
                };
                lanes::run(&mut kernel, self.steps);
            }};
        }
        match (self.n, self.msgs.is_pairs()) {
            (16, false) => go!(16, 16),
            (16, true) => go!(16, 32),
            (24, false) => go!(24, 24),
            (32, false) => go!(32, 32),
            _ => unreachable!("SHA-256 jobs must use a supported width and pairs must have n = 16"),
        }
    }
}

impl<S: Simd> Operation<S> for Sha256Jobs<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many(simd, state, block),
        );
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many_x86_v4c(simd, state, block),
        );
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        self.run_blocks(simd);
    }
}

/// Runs `steps[j]` SHA-256 tweakable-hash calls
/// `SHA-256(PK.seed || 0^{64-n} || ADRS^c || M)[..n]` for every job `j` (at most
/// [lanes::MAX_JOBS]), starting from the midstate `mid` of the first block. Pair jobs require
/// `n = 16`. The last messages and outputs stay in `lanes`.
#[inline]
pub(super) fn hash_jobs(
    mid: &[u32; 8],
    n: usize,
    adrs: &[Adrs],
    steps: &[u8],
    msgs: Msgs<'_>,
    lanes: &mut Lanes,
) {
    msgs.check(adrs, steps);
    assert!(!msgs.is_pairs() || n == 16);
    if msgs.len() == 0 {
        return;
    }
    dispatch(Sha256Jobs {
        mid,
        n,
        adrs,
        steps,
        msgs,
        lanes,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slh_dsa::{ADRS_LEN, MAX_N};
    use commonware_invariants::minifuzz;
    use commonware_simd::check_dispatch;
    use core::array;

    struct RunJobs {
        pk_seed: Vec<u8>,
        adrs: Vec<Adrs>,
        steps: Vec<u8>,
        vals: Vec<[u8; MAX_N]>,
        pairs: bool,
    }

    impl<S: Simd> Operation<S> for &RunJobs {
        type Output = Vec<[u8; MAX_N]>;

        fn portable(self, simd: S) -> Self::Output {
            let n = self.pk_seed.len();
            let mid = sha256_midstate(&self.pk_seed, n);
            let mut out = self.vals.clone();
            let msgs = if self.pairs {
                out.truncate(self.adrs.len());
                Msgs::Pairs {
                    input: &self.vals,
                    out: &mut out,
                }
            } else {
                Msgs::Chain(&mut out)
            };
            let mut lanes = Lanes::BLANK;
            simd.execute(Sha256Jobs {
                mid: &mid,
                n,
                adrs: &self.adrs,
                steps: &self.steps,
                msgs,
                lanes: &mut lanes,
            });
            out
        }
    }

    fn reference(job: &RunJobs, j: usize) -> [u8; MAX_N] {
        // Pad the public seed to one block before hashing the compressed address.
        let n = job.pk_seed.len();
        let mut pad = [0u8; 64];
        pad[..n].copy_from_slice(&job.pk_seed);
        let mut adrs = job.adrs[j];
        let mut out = [0u8; MAX_N];
        if job.pairs {
            let mut h = sha256::Hasher::new();
            h.update(&pad);
            h.update(&adrs.compressed());
            h.update(&job.vals[2 * j][..n]);
            h.update(&job.vals[2 * j + 1][..n]);
            out[..n].copy_from_slice(&h.finalize()[..n]);
            return out;
        }

        // Start each chain at the hash index encoded in its address.
        out = job.vals[j];
        let start = u32::from_be_bytes(adrs.as_bytes()[28..32].try_into().unwrap());
        for s in 0..u32::from(job.steps[j]) {
            adrs.set_hash_address(start + s);
            let mut h = sha256::Hasher::new();
            h.update(&pad);
            h.update(&adrs.compressed());
            h.update(&out[..n]);
            out[..n].copy_from_slice(&h.finalize()[..n]);
        }
        out
    }

    fn check_jobs(job: &RunJobs) {
        let n = job.pk_seed.len();
        let got = check_dispatch(job);
        for (j, got) in got.iter().enumerate().take(job.adrs.len()) {
            assert_eq!(
                got[..n],
                reference(job, j)[..n],
                "SHA-256 job {j} must match the reference"
            );
        }
    }

    /// Every backend must agree with the SHA-256 reference on chains and pairs.
    #[test]
    fn sha256_jobs_match_reference_on_all_backends() {
        // SHA-256 handles every chain width but hashes pairs only for 16-byte nodes.
        for n in [16usize, 24, 32] {
            for pairs in [false, true] {
                if pairs && n != 16 {
                    continue;
                }
                for count in [1usize, 3, 17, 40] {
                    // Set high address bits so compression and byte order both affect the digest.
                    let adrs = (0..count)
                        .map(|j| {
                            let mut a = Adrs::default();
                            a.set_layer_address(5);
                            a.set_tree_address(0x0a0b_0c0d_0e0f + j as u64);
                            a.set_key_pair_address(j as u32 * 3);
                            a.set_chain_address(j as u32 | 0x0001_0000);
                            a.set_hash_address((j % 5) as u32 | ((j as u32 & 1) << 16));
                            a
                        })
                        .collect();
                    let steps = (0..count)
                        .map(|j| if pairs { 1 } else { ((j * 7) % 16) as u8 })
                        .collect();

                    // A parent takes two children, while a chain starts with one value.
                    let inputs = if pairs { 2 * count } else { count };
                    let vals = (0..inputs)
                        .map(|j| array::from_fn(|b| (j * 29 + b * 7 + n) as u8))
                        .collect();
                    check_jobs(&RunJobs {
                        pk_seed: (0..n).map(|b| (b * 5 + 2) as u8).collect(),
                        adrs,
                        steps,
                        vals,
                        pairs,
                    });
                }
            }
        }
    }

    /// Vary job counts, addresses and chain lengths against the scalar SHA-256 reference.
    #[test]
    fn minifuzz_sha256_jobs() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                // Choose a supported job layout and a shared public seed.
                let n = *u.choose(&[16usize, 24, 32])?;
                let pairs = n == 16 && u.arbitrary::<bool>()?;
                let count = u.int_in_range(1usize..=40)?;
                let mut pk_seed = vec![0u8; n];
                u.fill_buffer(&mut pk_seed)?;

                // Vary each starting address and chain length independently.
                let mut adrs = Vec::with_capacity(count);
                let mut steps = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut bytes = [0u8; ADRS_LEN];
                    u.fill_buffer(&mut bytes)?;
                    let mut a = Adrs::default();
                    a.set_layer_address(u32::from_be_bytes(bytes[0..4].try_into().unwrap()));
                    a.set_tree_address(u64::from_be_bytes(bytes[8..16].try_into().unwrap()));
                    a.set_type_and_clear(u.int_in_range(0u32..=6)?);
                    a.set_key_pair_address(u32::from_be_bytes(bytes[20..24].try_into().unwrap()));
                    a.set_chain_address(u32::from_be_bytes(bytes[24..28].try_into().unwrap()));
                    a.set_hash_address(u32::from_be_bytes(bytes[28..32].try_into().unwrap()) >> 8);
                    adrs.push(a);
                    steps.push(if pairs { 1 } else { u.int_in_range(0u8..=15)? });
                }

                // Provide two nodes per parent and one starting value per chain.
                let inputs = if pairs { 2 * count } else { count };
                let mut vals = vec![[0u8; MAX_N]; inputs];
                for v in &mut vals {
                    u.fill_buffer(&mut v[..n])?;
                }
                check_jobs(&RunJobs {
                    pk_seed,
                    adrs,
                    steps,
                    vals,
                    pairs,
                });
                Ok(())
            });
    }
}

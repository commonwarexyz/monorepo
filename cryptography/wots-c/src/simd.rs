//! WOTS+C chain evaluation and salt search with `commonware-simd`.
//!
//! BLAKE3 and SHA-256 process 32-bit words. SHA-256 can also interleave independent streams with
//! SHA-NI on x86v4c or SHA2 instructions on Arm. SHA3-256 uses 64-bit Keccak lanes. On Armv9 an
//! extra state runs in integer registers alongside the two vector lanes.

use crate::scheme::{MAX_L, Parameters as _, W16};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography::hash::{LaneKernel, find_counter, run_chains, run_lockstep};
use commonware_cryptography_blake3::KeyedBlocks;
use commonware_cryptography_keccak as keccak;
use commonware_cryptography_sha2::sha256;
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch};
use core::array;
#[cfg(feature = "std")]
use std::vec::Vec;
use zeroize::Zeroize as _;

/// Largest node in bytes across the supported profiles.
pub(crate) const MAX_N: usize = 32;

/// Maximum `u32` lane count across all `commonware-simd` backends.
const MAX_U32_LANES: usize = 16;

/// Maximum `u64` lane count across all `commonware-simd` backends.
const MAX_U64_LANES: usize = 8;

/// One chain advancement job for cross-chain or cross-signature SIMD batching.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChainJob {
    /// Public tweak shared by all chains of one one-time key.
    pub(crate) key: [u8; 32],
    /// The first `n` bytes hold the node that this job advances in place.
    pub(crate) val: [u8; MAX_N],
    /// Packed chain index and starting position. Each step increments the position by one.
    pub(crate) start_pos: u32,
    /// Number of chain steps to execute.
    pub(crate) steps: u32,
}

/// Writes the digits from low to high and returns their sum. W512 rejects a digest if either of its
/// two high bits is set.
#[inline]
pub(crate) fn extract_digits(digest: &[u8], n: usize, w: usize, out: &mut [u16]) -> Option<u32> {
    let mut sum = 0u32;
    if w == 16 {
        for (i, &b) in digest[..n].iter().enumerate() {
            let lo = u16::from(b & 0x0f);
            let hi = u16::from(b >> 4);
            out[2 * i] = lo;
            out[2 * i + 1] = hi;
            sum += u32::from(lo) + u32::from(hi);
        }
    } else if w == 512 {
        debug_assert_eq!(n, 16);
        let w0 = u32::from_le_bytes(digest[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(digest[4..8].try_into().unwrap());
        let w2 = u32::from_le_bytes(digest[8..12].try_into().unwrap());
        let w3 = u32::from_le_bytes(digest[12..16].try_into().unwrap());
        if (w3 >> 30) != 0 {
            return None;
        }
        let raw = [
            w0 & 0x1ff,
            (w0 >> 9) & 0x1ff,
            (w0 >> 18) & 0x1ff,
            ((w0 >> 27) | (w1 << 5)) & 0x1ff,
            (w1 >> 4) & 0x1ff,
            (w1 >> 13) & 0x1ff,
            (w1 >> 22) & 0x1ff,
            ((w1 >> 31) | (w2 << 1)) & 0x1ff,
            (w2 >> 8) & 0x1ff,
            (w2 >> 17) & 0x1ff,
            ((w2 >> 26) | (w3 << 6)) & 0x1ff,
            (w3 >> 3) & 0x1ff,
            (w3 >> 12) & 0x1ff,
            (w3 >> 21) & 0x1ff,
        ];
        for (i, d) in raw.into_iter().enumerate() {
            out[i] = d as u16;
            sum += d;
        }
    } else {
        for (i, &b) in digest[..n].iter().enumerate() {
            let d = u16::from(b);
            out[i] = d;
            sum += u32::from(d);
        }
    }
    Some(sum)
}

/// Returns zero in a lane exactly when its digit sum matches and all required high bits are zero.
/// The largest supported digit sum is `32 * 255`, so the result fits in 16 bits.
#[inline(always)]
fn simd_digit_diff<S: Simd>(simd: S, words: &[S::U32], w: usize, target_v: S::U32) -> S::U32 {
    if w == 512 {
        // Fourteen nine-bit digits occupy the low 126 bits. Include both spare bits in the
        // rejection test.
        let m9 = simd.u32_splat(0x1FF);
        let d0 = simd.u32_and(words[0], m9);
        let d1 = simd.u32_and(simd.u32_shr::<9>(words[0]), m9);
        let d2 = simd.u32_and(simd.u32_shr::<18>(words[0]), m9);
        let d3 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<27>(words[0]), simd.u32_shl::<5>(words[1])),
            m9,
        );
        let d4 = simd.u32_and(simd.u32_shr::<4>(words[1]), m9);
        let d5 = simd.u32_and(simd.u32_shr::<13>(words[1]), m9);
        let d6 = simd.u32_and(simd.u32_shr::<22>(words[1]), m9);
        let d7 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<31>(words[1]), simd.u32_shl::<1>(words[2])),
            m9,
        );
        let d8 = simd.u32_and(simd.u32_shr::<8>(words[2]), m9);
        let d9 = simd.u32_and(simd.u32_shr::<17>(words[2]), m9);
        let d10 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<26>(words[2]), simd.u32_shl::<6>(words[3])),
            m9,
        );
        let d11 = simd.u32_and(simd.u32_shr::<3>(words[3]), m9);
        let d12 = simd.u32_and(simd.u32_shr::<12>(words[3]), m9);
        let d13 = simd.u32_and(simd.u32_shr::<21>(words[3]), m9);
        let sum = simd.u32_add(
            simd.u32_add(
                simd.u32_add(simd.u32_add(d0, d1), simd.u32_add(d2, d3)),
                simd.u32_add(simd.u32_add(d4, d5), simd.u32_add(d6, d7)),
            ),
            simd.u32_add(
                simd.u32_add(simd.u32_add(d8, d9), simd.u32_add(d10, d11)),
                simd.u32_add(d12, d13),
            ),
        );
        let top2 = simd.u32_shr::<30>(words[3]);
        return simd.u32_or(simd.u32_xor(sum, target_v), top2);
    }
    let mask_ff = simd.u32_splat(0x00FF_00FF);
    let mask_ffff = simd.u32_splat(0x0000_FFFF);
    let mut s_lo = simd.u32_splat(0);
    let mut s_hi = simd.u32_splat(0);
    if w == 16 {
        let mask_0f = simd.u32_splat(0x0F0F_0F0F);
        for &word in words {
            let b = simd.u32_add(
                simd.u32_and(word, mask_0f),
                simd.u32_and(simd.u32_shr::<4>(word), mask_0f),
            );
            s_lo = simd.u32_add(s_lo, simd.u32_and(b, mask_ff));
            s_hi = simd.u32_add(s_hi, simd.u32_and(simd.u32_shr::<8>(b), mask_ff));
        }
    } else {
        for &word in words {
            s_lo = simd.u32_add(s_lo, simd.u32_and(word, mask_ff));
            s_hi = simd.u32_add(s_hi, simd.u32_and(simd.u32_shr::<8>(word), mask_ff));
        }
    }
    let s = simd.u32_add(s_lo, s_hi);
    let sum = simd.u32_add(simd.u32_and(s, mask_ffff), simd.u32_shr::<16>(s));
    simd.u32_xor(sum, target_v)
}

/// Folds both bytes of each 16-bit difference into one byte. Only a zero difference leaves a zero
/// byte after the other three bytes are set to `0xff`.
#[inline(always)]
fn simd_u16_zero_mask<S: Simd>(simd: S, diff: S::U32, hi_ff: S::U32, zero_u8: S::U8) -> S::U8 {
    let folded = simd.u32_or(simd.u32_or(diff, simd.u32_shr::<8>(diff)), hi_ff);
    simd.u8_eq(simd.u32_as_u8(folded), zero_u8)
}

/// Fixed inputs to the salt search. The final four salt bytes hold the winning counter.
pub struct Grind<'a> {
    pub(crate) base_key: &'a [u8; 32],
    pub(crate) salt_prefix: &'a [u8],
    pub(crate) n: usize,
    pub(crate) w: usize,
    pub(crate) target_sum: u32,
}

impl Grind<'_> {
    /// Each lane holds one or more equal slots of little-endian digest words.
    /// Compare the digit sums in parallel and extract bytes only on a match.
    #[inline(always)]
    fn search<S: Simd, const SLOTS: usize, const WORDS: usize>(
        &self,
        simd: S,
        width: usize,
        mut hash: impl FnMut(u32, usize) -> [S::U32; WORDS],
    ) -> (u32, [u8; MAX_N]) {
        let words = self.n / 4;
        let target = simd.u32_splat(self.target_sum);
        let hi_ff = simd.u32_splat(0xFFFF_FF00);
        let zero = simd.u8_splat(0);
        let stride = WORDS / SLOTS;

        // A batch with no matching lane needs no scalar inspection.
        find_counter(
            0..=u32::MAX,
            width,
            #[inline(always)]
            |first, count| {
                let out = hash(first, count);
                let mut any = zero;
                let mut diffs = [simd.u32_splat(0); SLOTS];
                for (slot, dst) in diffs.iter_mut().enumerate() {
                    let start = slot * stride;
                    let diff = simd_digit_diff(simd, &out[start..start + words], self.w, target);
                    any = simd.u8_or(any, simd_u16_zero_mask(simd, diff, hi_ff, zero));
                    *dst = diff;
                }
                if !simd.u8_any(any) {
                    return None;
                }
                let mut rows = [[0; MAX_U32_LANES]; SLOTS];
                for (row, diff) in rows.iter_mut().zip(diffs) {
                    simd.u32_store(diff, row);
                }
                Some((rows, out))
            },
            #[inline(always)]
            |(diffs, out), offset| {
                let lane = offset / SLOTS;
                let slot = offset % SLOTS;
                if diffs[slot][lane] != 0 {
                    return None;
                }
                let mut digest = [0; MAX_N];
                let mut row = [0; MAX_U32_LANES];
                for (dst, &word) in digest[..self.n]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&out[slot * stride..])
                {
                    simd.u32_store(word, &mut row);
                    *dst = row[lane].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
    }

    /// BLAKE3 splits a 64-byte output into four 16-byte or two 32-byte slots.
    ///
    /// ```text
    ///                lane 0       lane 1
    ///     n = 16     0 1 2 3      4 5 6 7
    ///     n = 24/32  0 1          2 3
    /// ```
    #[inline(always)]
    fn blake3<S: Simd, const SLOTS: usize, const WORDS: usize>(
        &self,
        simd: S,
    ) -> (u32, [u8; MAX_N]) {
        const LANE_OFFSETS: [u32; MAX_U32_LANES] = {
            let mut offsets = [0; MAX_U32_LANES];
            let mut i = 0;
            while i < MAX_U32_LANES {
                offsets[i] = i as u32;
                i += 1;
            }
            offsets
        };

        // The salt occupies the end of the keyed block. Only its last word varies.
        let zero = simd.u32_splat(0);
        let mut key = [zero; 8];
        for (word, bytes) in key.iter_mut().zip(self.base_key.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_le_bytes(*bytes));
        }
        let kernel = KeyedBlocks::<S, WORDS>::new(simd, [key]);
        let mut tail = [zero; WORDS];
        for (word, bytes) in tail.iter_mut().zip(self.salt_prefix.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_le_bytes(*bytes));
        }

        // One block number identifies all candidate slots in a lane.
        let offsets = simd.u32_load(&LANE_OFFSETS);
        self.search::<S, SLOTS, 16>(
            simd,
            S::U32_LANES * SLOTS,
            #[inline(always)]
            |first, _| {
                tail[WORDS - 1] = simd.u32_add(simd.u32_splat(first / SLOTS as u32), offsets);
                kernel.hash(&[tail])[0]
            },
        )
    }

    /// The salt, SHA-256 padding and bit length follow a full block holding the base key.
    #[inline(always)]
    fn sha256_block(&self) -> [u32; 16] {
        let mut block = [0; 16];
        let words = self.n / 4;
        for (word, bytes) in block[..words - 1]
            .iter_mut()
            .zip(self.salt_prefix.as_chunks::<4>().0)
        {
            *word = u32::from_be_bytes(*bytes);
        }
        block[words] = 0x8000_0000;
        block[15] = ((64 + self.n) * 8) as u32;
        block
    }
}

pub(crate) struct Blake3GrindOp<'a>(pub(crate) Grind<'a>);

impl<S: Simd> Operation<S> for Blake3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        match self.0.n {
            16 => self.0.blake3::<S, 4, 4>(simd),
            24 => self.0.blake3::<S, 2, 6>(simd),
            32 => self.0.blake3::<S, 2, 8>(simd),
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }
}

/// Advances BLAKE3 chains, optionally retaining intermediate nodes for signing.
struct Blake3ChainsOp<'a> {
    /// Each job advances one node under its own tweak and position.
    jobs: &'a mut [ChainJob],
    /// Active bytes per node.
    n: usize,
    /// Optional table and its row stride in jobs. A row holds one word at one chain position.
    table: Option<(&'a mut [u32], usize)>,
}

/// A group keeps its nodes and step counts in the same lanes until all jobs finish.
#[derive(Clone, Copy)]
struct WordGroup<S: Simd> {
    nodes: [S::U32; 8],
    position: S::U32,
    remaining: S::U32,
}

impl<S: Simd> WordGroup<S> {
    #[inline(always)]
    fn load<const BIG_ENDIAN: bool>(simd: S, jobs: &[ChainJob], words: usize) -> Self {
        // Each row holds the same word from every active lane.
        let mut nodes = [[0; MAX_U32_LANES]; 8];
        let mut positions = [0; MAX_U32_LANES];
        let mut remaining = [0; MAX_U32_LANES];
        for (lane, job) in jobs.iter().enumerate() {
            for (row, &bytes) in nodes[..words].iter_mut().zip(job.val.as_chunks::<4>().0) {
                row[lane] = if BIG_ENDIAN {
                    u32::from_be_bytes(bytes)
                } else {
                    u32::from_le_bytes(bytes)
                };
            }
            positions[lane] = job.start_pos;
            remaining[lane] = job.steps;
        }

        // Clear the temporary copy of the nodes after loading the vectors.
        let mut values = [simd.u32_splat(0); 8];
        for (dst, row) in values.iter_mut().zip(&nodes) {
            *dst = simd.u32_load(row);
        }
        nodes.fill([0; MAX_U32_LANES]);
        zeroize::optimization_barrier(&nodes);
        Self {
            nodes: values,
            position: simd.u32_load(&positions),
            remaining: simd.u32_load(&remaining),
        }
    }

    #[inline(always)]
    fn store<const BIG_ENDIAN: bool>(&mut self, simd: S, jobs: &mut [ChainJob], words: usize) {
        // Ignore padding lanes when scattering the completed nodes.
        for (w, &word) in self.nodes[..words].iter().enumerate() {
            let mut row = [0; MAX_U32_LANES];
            simd.u32_store(word, &mut row);
            for (job, value) in jobs.iter_mut().zip(row) {
                let bytes = if BIG_ENDIAN {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                };
                job.val[w * 4..w * 4 + 4].copy_from_slice(&bytes);
            }
        }

        // Mark the jobs complete and erase the node vectors.
        for job in jobs {
            job.start_pos += job.steps;
            job.steps = 0;
        }
        self.nodes.fill(simd.u32_splat(0));
        zeroize::optimization_barrier(&self.nodes);
    }
}

#[inline(always)]
fn swap_bytes<S: Simd>(simd: S, word: S::U32) -> S::U32 {
    simd.u32_select(
        simd.u32_splat(0xff00_ff00),
        simd.u32_rotate_right::<8>(word),
        simd.u32_rotate_right::<24>(word),
    )
}

/// Split a row into columns of one little-endian word per job.
#[inline(always)]
fn write_row<S: Simd>(simd: S, table: &mut [u32], stride: usize, active: usize, words: &[S::U32]) {
    for (i, &word) in words.iter().enumerate() {
        let dst = &mut table[i * stride..][..active];
        if active == S::U32_LANES {
            simd.u32_store(word, dst);
        } else {
            let mut row = [0; MAX_U32_LANES];
            simd.u32_store(word, &mut row);
            dst.copy_from_slice(&row[..active]);
        }
    }
}

/// Positions in a shared table are relative to the entire input, including earlier groups.
///
/// ```text
/// row     = completed steps * words per node + word
/// column  = first job + group * lanes + lane
/// ```
#[inline(always)]
fn table_writer<S: Simd>(
    simd: S,
    table: &mut Option<(&mut [u32], usize)>,
    first: usize,
) -> impl FnMut(usize, usize, usize, &[S::U32]) {
    #[inline(always)]
    move |group, step, active, row| {
        if let Some((dst, stride)) = table {
            let start = step * row.len() * *stride + first + group * S::U32_LANES;
            write_row(simd, &mut dst[start..], *stride, active, row);
        }
    }
}

/// BLAKE3 and SHA-256 share the lane layout. Each keeps nodes in its compression
/// byte order between steps and converts only when loading or saving a node.
#[inline(always)]
fn word_chains<S: Simd, const GROUPS: usize, const BIG_ENDIAN: bool, K>(
    simd: S,
    jobs: [&mut [ChainJob]; GROUPS],
    words: usize,
    prepare: impl FnOnce([[S::U32; 8]; GROUPS]) -> K,
    hash: impl Fn(&K, &[WordGroup<S>; GROUPS]) -> [[S::U32; 8]; GROUPS],
    mut record: impl FnMut(usize, usize, usize, &[S::U32]),
) {
    // Transpose keys and nodes so each lane can use a distinct tweak.
    let zero = simd.u32_splat(0);
    let one = simd.u32_splat(1);
    let mut keys = [[zero; 8]; GROUPS];
    let mut groups = [WordGroup {
        nodes: [zero; 8],
        position: zero,
        remaining: zero,
    }; GROUPS];
    for g in 0..GROUPS {
        let mut key = [[0; MAX_U32_LANES]; 8];
        for (lane, job) in jobs[g].iter().enumerate() {
            for (row, &bytes) in key.iter_mut().zip(job.key.as_chunks::<4>().0) {
                row[lane] = if BIG_ENDIAN {
                    u32::from_be_bytes(bytes)
                } else {
                    u32::from_le_bytes(bytes)
                };
            }
        }
        for (dst, row) in keys[g].iter_mut().zip(&key) {
            *dst = simd.u32_load(row);
        }
        groups[g] = WordGroup::load::<BIG_ENDIAN>(simd, jobs[g], words);
    }

    // Bind the cached compression state to this batch's keys.
    let kernel = prepare(keys);
    run_lockstep(
        &mut groups,
        jobs.iter()
            .flat_map(|group| group.iter().map(|job| job.steps)),
        #[inline(always)]
        |groups, _, all_active| {
            let next = hash(&kernel, groups);
            for (group, output) in groups.iter_mut().zip(next) {
                if all_active {
                    group.nodes[..words].copy_from_slice(&output[..words]);
                    group.remaining = simd.u32_sub(group.remaining, one);
                } else {
                    let decrement = simd.u32_min(group.remaining, one);
                    let mask = simd.u32_sub(zero, decrement);
                    group.remaining = simd.u32_sub(group.remaining, decrement);
                    for (node, value) in group.nodes[..words].iter_mut().zip(output) {
                        *node = simd.u32_select(mask, value, *node);
                    }
                }
                group.position = simd.u32_add(group.position, one);
            }
        },
        #[inline(always)]
        |groups, step| {
            for (g, group) in groups.iter().enumerate() {
                if BIG_ENDIAN {
                    let mut row = [zero; 8];
                    for (dst, &word) in row[..words].iter_mut().zip(&group.nodes[..words]) {
                        *dst = swap_bytes(simd, word);
                    }
                    record(g, step as usize, jobs[g].len(), &row[..words]);
                } else {
                    record(g, step as usize, jobs[g].len(), &group.nodes[..words]);
                }
            }
        },
    );

    // Preserve the caller's job order.
    for (group, jobs) in groups.iter_mut().zip(jobs) {
        group.store::<BIG_ENDIAN>(simd, jobs, words);
    }
}

/// Each keyed block ends in the node followed by its little-endian position.
#[inline(always)]
fn blake3_groups<S: Simd, const WORDS: usize, const GROUPS: usize>(
    simd: S,
    jobs: [&mut [ChainJob]; GROUPS],
    record: impl FnMut(usize, usize, usize, &[S::U32]),
) {
    word_chains::<_, GROUPS, false, _>(
        simd,
        jobs,
        WORDS - 1,
        #[inline(always)]
        |keys| KeyedBlocks::<S, WORDS, GROUPS>::new(simd, keys),
        #[inline(always)]
        |kernel, groups| {
            let zero = simd.u32_splat(0);
            let mut tails = [[zero; WORDS]; GROUPS];
            for (tail, group) in tails.iter_mut().zip(groups) {
                tail[..WORDS - 1].copy_from_slice(&group.nodes[..WORDS - 1]);
                tail[WORDS - 1] = group.position;
            }
            let hashes = kernel.hash(&tails);
            let mut out = [[zero; 8]; GROUPS];
            for (dst, hash) in out.iter_mut().zip(hashes) {
                dst.copy_from_slice(&hash[..8]);
            }
            out
        },
        record,
    );
}

/// Pair the longest chain with the shortest to minimize the largest pair sum.
/// All chains share a public key tweak. Each still uses its own node and position.
///
/// ```text
///    lengths      step 1 2 3 4 5
///    A=4, B=0          A A A A -
///    C=3, D=2          C C C D D
///    E=2, F=2          E E F F -
/// ```
#[inline(always)]
fn blake3_pairs<S: Simd>(simd: S, jobs: &mut [ChainJob]) {
    // The shared tweak lets a lane switch chains without rebuilding the keyed state.
    let zero = simd.u32_splat(0);
    let mut key = [zero; 8];
    for (word, &bytes) in key.iter_mut().zip(jobs[0].key.as_chunks::<4>().0) {
        *word = simd.u32_splat(u32::from_le_bytes(bytes));
    }
    let kernel = KeyedBlocks::<S, 5>::new(simd, [key]);
    let one = simd.u32_splat(1);

    // The caller supplies chains in decreasing order of length.
    let (long, short) = jobs.split_at_mut(W16::L / 2);
    short.reverse();
    for (a, b) in long
        .chunks_mut(S::U32_LANES)
        .zip(short.chunks_mut(S::U32_LANES))
    {
        let mut steps = 0;
        for (left, right) in a.iter().zip(b.iter()) {
            steps = steps.max(left.steps + right.steps);
        }
        let mut first = WordGroup::load::<false>(simd, a, 4);
        let mut second = WordGroup::load::<false>(simd, b, 4);

        // Each lane switches to its second chain after the first reaches its tip.
        for _ in 0..steps {
            let take_a = simd.u32_min(first.remaining, one);
            let take_b = simd.u32_min(second.remaining, simd.u32_sub(one, take_a));
            let mask = simd.u32_sub(zero, take_a);
            let mut tail = [zero; 5];
            for (w, word) in tail[..4].iter_mut().enumerate() {
                *word = simd.u32_select(mask, first.nodes[w], second.nodes[w]);
            }
            tail[4] = simd.u32_select(mask, first.position, second.position);
            let [hash] = kernel.hash_prefix::<4>(&[tail]);

            // Discard the output of lanes that finished both chains.
            for (group, take) in [(&mut first, take_a), (&mut second, take_b)] {
                let mask = simd.u32_sub(zero, take);
                for (node, &word) in group.nodes[..4].iter_mut().zip(&hash) {
                    *node = simd.u32_select(mask, word, *node);
                }
                group.position = simd.u32_add(group.position, take);
                group.remaining = simd.u32_sub(group.remaining, take);
            }
        }

        // Leave each tip with its original job.
        first.store::<false>(simd, a, 4);
        second.store::<false>(simd, b, 4);
    }
    short.reverse();
}

impl<S: Simd> Operation<S> for Blake3ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(mut self, simd: S) {
        // A single W16 signature has one public tweak and variable chain lengths.
        // A table needs every intermediate node in its original column.
        if self.n == W16::N
            && self.table.is_none()
            && self.jobs.len() == W16::L
            && self.jobs[0].steps != self.jobs[W16::L - 1].steps
            && self.jobs.iter().all(
                #[inline(always)]
                |job| job.steps < W16::W as u32 && job.key == self.jobs[0].key,
            )
        {
            return blake3_pairs(simd, self.jobs);
        }

        // Two independent groups can share the same AVX-512 instruction schedule.
        let lanes = S::U32_LANES;
        let mut rest = self.jobs;
        let mut base = 0;
        if lanes == 16 && self.n == 16 {
            while rest.len() >= 2 * lanes {
                let (pair, tail) = rest.split_at_mut(2 * lanes);
                let (a, b) = pair.split_at_mut(lanes);
                blake3_groups::<_, 5, 2>(simd, [a, b], table_writer(simd, &mut self.table, base));
                rest = tail;
                base += 2 * lanes;
            }
        }

        // A final partial group writes only its active columns.
        for group in rest.chunks_mut(lanes) {
            let record = table_writer(simd, &mut self.table, base);
            match self.n {
                16 => blake3_groups::<_, 5, 1>(simd, [group], record),
                24 => blake3_groups::<_, 7, 1>(simd, [group], record),
                32 => blake3_groups::<_, 9, 1>(simd, [group], record),
                _ => unreachable!("unsupported WOTS+C node length"),
            }
            base += group.len();
        }
    }
}

/// Group similar chain lengths while keeping table columns in input order.
fn grouped_chains(
    jobs: &mut [ChainJob],
    table: Option<(&mut [u32], usize)>,
    run: impl FnOnce(&mut [ChainJob], Option<(&mut [u32], usize)>),
) {
    if jobs.is_empty() {
        return;
    }
    if table.is_some() || jobs.iter().all(|j| j.steps == jobs[0].steps) {
        run(jobs, table);
        return;
    }

    // Keep a single signature on the stack, including its permutation.
    let mut indices;
    let mut heap_order;
    let order: &mut [usize] = if jobs.len() <= MAX_L {
        indices = array::from_fn::<_, MAX_L, _>(|i| i);
        &mut indices[..jobs.len()]
    } else {
        heap_order = (0..jobs.len()).collect::<Vec<_>>();
        &mut heap_order
    };

    // W16 has only sixteen possible lengths. Count them to avoid sorting
    // by comparisons. Only the public step counts determine the permutation.
    if jobs.iter().all(|job| job.steps < W16::W as u32) {
        let mut ends = [0; W16::W];
        for job in jobs.iter() {
            ends[job.steps as usize] += 1;
        }

        // Convert counts into exclusive ends, longest chains first.
        let mut total = 0;
        for end in ends.iter_mut().rev() {
            total += *end;
            *end = total;
        }
        for (i, job) in jobs.iter().enumerate() {
            let end = &mut ends[job.steps as usize];
            *end -= 1;
            order[*end] = i;
        }
    } else {
        order.sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));
    }

    // Gather only the active jobs, preserving each chain's original position.
    let mut local;
    let mut heap_jobs;
    let sorted: &mut [ChainJob] = if jobs.len() <= MAX_L {
        local = [ChainJob::default(); MAX_L];
        for (dst, &index) in local.iter_mut().zip(order.iter()) {
            *dst = jobs[index];
        }
        &mut local[..jobs.len()]
    } else {
        heap_jobs = order.iter().map(|&index| jobs[index]).collect::<Vec<_>>();
        &mut heap_jobs
    };
    run(sorted, None);

    // The barrier keeps the clear observable without a volatile store per byte.
    for (src, &index) in sorted.iter_mut().zip(order.iter()) {
        jobs[index] = *src;
        src.val.fill(0);
    }
    zeroize::optimization_barrier(sorted);
}

pub(crate) fn blake3_run_chains(
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
) {
    if jobs.is_empty() {
        return;
    }
    struct LanesOp;
    impl<S: Simd> Operation<S> for LanesOp {
        type Output = usize;
        #[inline(always)]
        fn portable(self, _simd: S) -> usize {
            S::U32_LANES
        }
    }

    // Sorting cannot reduce the longest chain in a single group.
    let simd_lanes = dispatch(LanesOp);
    if jobs.len() <= simd_lanes {
        dispatch(Blake3ChainsOp { jobs, n, table });
        return;
    }
    grouped_chains(jobs, table, |jobs, table| {
        dispatch(Blake3ChainsOp { jobs, n, table })
    });
}

/// Fills two independent tables for 16 chains of 16-byte nodes per key. AVX-512 can advance both
/// groups together.
struct Blake3TwoKeysOp<'a> {
    jobs_a: &'a mut [ChainJob; 16],
    jobs_b: &'a mut [ChainJob; 16],
    tbl_a: &'a mut [u32],
    tbl_b: &'a mut [u32],
}

impl<S: Simd> Operation<S> for Blake3TwoKeysOp<'_> {
    type Output = ();

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let mut tables = [self.tbl_a, self.tbl_b];
        blake3_groups::<_, 5, 2>(
            simd,
            [self.jobs_a, self.jobs_b],
            #[inline(always)]
            |g, step, active, row| {
                let start = step * row.len() * 16;
                write_row(simd, &mut tables[g][start..], 16, active, row);
            },
        );
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        for (jobs, table) in [(self.jobs_a, self.tbl_a), (self.jobs_b, self.tbl_b)] {
            Blake3ChainsOp {
                jobs,
                n: 16,
                table: Some((table, 16)),
            }
            .portable(simd);
        }
    }
}

pub(crate) fn blake3_run_two_keys_16(
    jobs_a: &mut [ChainJob; 16],
    jobs_b: &mut [ChainJob; 16],
    tbl_a: &mut [u32],
    tbl_b: &mut [u32],
) {
    dispatch(Blake3TwoKeysOp {
        jobs_a,
        jobs_b,
        tbl_a,
        tbl_b,
    });
}

// Each SHA instruction stream holds two state registers and four message registers.
type Sha256State<S> = [<S as Simd>::U32x4; 2];
type Sha256Block<S> = [<S as Simd>::U32x4; 4];

/// Absorb the zero-padded key block once per distinct key.
#[inline(always)]
fn sha256_key_midstate<S: Simd>(
    simd: S,
    key: &[u8; 32],
    compress: impl Fn(&[Sha256State<S>; 1], [Sha256Block<S>; 1]) -> [Sha256State<S>; 1],
) -> Sha256State<S> {
    let iv = [
        simd.u32x4_load(&sha256::IV),
        simd.u32x4_load(&sha256::IV[4..]),
    ];
    let zero = simd.u32x4_load(&[0; 4]);
    let block = [
        simd.u32x4_load_be(key),
        simd.u32x4_load_be(&key[16..]),
        zero,
        zero,
    ];
    compress(&[iv], [block])[0]
}

/// SHA-256 instruction streams share a key midstate when adjacent jobs use the same tweak.
struct Sha256Streams<'a, S: Simd, const L: usize, K, C> {
    simd: S,
    op: Sha256ChainsOp<'a>,
    key_midstate: K,
    compress: C,
    cached: Option<([u8; 32], Sha256State<S>)>,
    mids: [Sha256State<S>; L],
    blocks: [[u32; 16]; L],
}

impl<S: Simd, const L: usize, K, C> Sha256Streams<'_, S, L, K, C> {
    /// Table rows hold one word of the same step across all jobs.
    #[inline(always)]
    fn record(&mut self, lane: usize, job: usize, step: u32) {
        if let Some((ref mut table, total)) = self.op.table {
            let words = self.op.n / 4;
            for (i, &word) in self.blocks[lane][..words].iter().enumerate() {
                table[(step as usize * words + i) * total + job] = word.swap_bytes();
            }
        }
    }
}

impl<S: Simd, const L: usize, K, C> LaneKernel for Sha256Streams<'_, S, L, K, C>
where
    K: Fn(&[u8; 32]) -> Sha256State<S>,
    C: Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        L
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) -> u32 {
        // Record the start row even for a zero-step job.
        let words = self.op.n / 4;
        let input = &self.op.jobs[job];
        for (word, bytes) in self.blocks[lane][..words]
            .iter_mut()
            .zip(input.val.as_chunks::<4>().0)
        {
            *word = u32::from_be_bytes(*bytes);
        }
        let steps = input.steps;
        self.record(lane, job, 0);
        if steps == 0 {
            return 0;
        }

        // The position is a little-endian suffix of the current node.
        let input = &self.op.jobs[job];
        self.blocks[lane][words] = input.start_pos.swap_bytes();
        self.mids[lane] = match self.cached {
            Some((key, mid)) if key == input.key => mid,
            _ => {
                let mid = (self.key_midstate)(&input.key);
                self.cached = Some((input.key, mid));
                mid
            }
        };
        steps
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let zero = simd.u32x4_load(&[0; 4]);
        let mut input = [[zero; 4]; L];
        for (dst, block) in input.iter_mut().zip(&self.blocks) {
            for (q, word) in dst.iter_mut().enumerate() {
                *word = simd.u32x4_load(&block[4 * q..]);
            }
        }
        let out = (self.compress)(&self.mids, input);

        // Retain the position and padding after the truncated digest.
        for (block, [abcd, efgh]) in self.blocks.iter_mut().zip(out) {
            simd.u32x4_store(abcd, block);
            if self.op.n > 16 {
                let mut tail = [0; 4];
                simd.u32x4_store(efgh, &mut tail);
                block[4..self.op.n / 4].copy_from_slice(&tail[..self.op.n / 4 - 4]);
            }
        }
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize, job: usize) {
        let pos = &mut self.blocks[lane][self.op.n / 4];
        let next = pos.swap_bytes() + 1;
        *pos = next.swap_bytes();
        self.record(lane, job, next - self.op.jobs[job].start_pos);
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        self.record(lane, job, self.op.jobs[job].steps);
        let output = &mut self.op.jobs[job];
        for (bytes, word) in output.val[..self.op.n]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.blocks[lane])
        {
            *bytes = word.to_be_bytes();
        }
        output.start_pos += output.steps;
        output.steps = 0;
    }
}

#[inline(always)]
fn sha256_interleaved_chains<S: Simd, const L: usize>(
    simd: S,
    op: Sha256ChainsOp<'_>,
    key_midstate: impl Fn(&[u8; 32]) -> Sha256State<S>,
    compress: impl Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
) {
    // All streams share the padding after the node and position.
    let count = op.jobs.len();
    let mut tail = [0; 16];
    tail[op.n / 4 + 1] = 0x8000_0000;
    tail[15] = ((64 + op.n + 4) * 8) as u32;
    let mut kernel = Sha256Streams {
        simd,
        op,
        key_midstate,
        compress,
        cached: None,
        mids: [[simd.u32x4_load(&[0; 4]); 2]; L],
        blocks: [tail; L],
    };

    // Process jobs in order and clear the buffered nodes.
    run_chains(&mut kernel, 0..count);
    for block in &mut kernel.blocks {
        block.zeroize();
    }
}

pub(crate) struct Sha256GrindOp<'a>(pub(crate) Grind<'a>);

impl<S: Simd> Operation<S> for Sha256GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        // Interleave four streams with the same initial chaining value.
        let op = self.0;
        let mid = sha256_key_midstate(
            simd,
            op.base_key,
            #[inline(always)]
            |mid, blocks| sha256::compress_neon(simd, mid, blocks),
        );
        let mut blocks = [op.sha256_block(); 4];

        // The four counter bytes are little-endian inside a big-endian SHA-256 word.
        op.search::<S, 1, 8>(
            simd,
            blocks.len(),
            #[inline(always)]
            |first, count| {
                for (lane, block) in blocks[..count].iter_mut().enumerate() {
                    block[op.n / 4 - 1] = (first + lane as u32).swap_bytes();
                }
                let zero = simd.u32x4_load(&[0; 4]);
                let mut input = [[zero; 4]; 4];
                for (dst, block) in input.iter_mut().zip(&blocks) {
                    for (q, word) in dst.iter_mut().enumerate() {
                        *word = simd.u32x4_load(&block[4 * q..]);
                    }
                }
                let states = sha256::compress_neon(simd, &[mid; 4], input);

                // Transpose each half of the state into one candidate per lane.
                //
                //     SHA states          Digit input
                //     A0 B0 C0 D0         A0 A1 A2 A3
                //     A1 B1 C1 D1    ->   B0 B1 B2 B3
                //     A2 B2 C2 D2         C0 C1 C2 C3
                //     A3 B3 C3 D3         D0 D1 D2 D3
                let mut out = [simd.u32_splat(0); 8];
                for half in 0..2 {
                    let [a, b, c, d] = [
                        states[0][half],
                        states[1][half],
                        states[2][half],
                        states[3][half],
                    ];
                    let ab = [simd.u32x4_zip_lo(a, b), simd.u32x4_zip_hi(a, b)];
                    let cd = [simd.u32x4_zip_lo(c, d), simd.u32x4_zip_hi(c, d)];
                    for i in 0..2 {
                        let pair = [
                            simd.u32x4_zip64_lo(ab[i], cd[i]),
                            simd.u32x4_zip64_hi(ab[i], cd[i]),
                        ];
                        for (j, word) in pair.into_iter().enumerate() {
                            let mut bytes = [0; 16];
                            simd.u32x4_store_be(word, &mut bytes);
                            out[4 * half + 2 * i + j] = simd.u32_load_le(&bytes);
                        }
                    }
                }
                out
            },
        )
    }

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many(simd, state, block),
        )
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many_x86_v4c(simd, state, block),
        )
    }
}

impl Sha256GrindOp<'_> {
    #[inline(always)]
    fn run_words<S: Simd>(
        self,
        simd: S,
        compress: impl Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) -> (u32, [u8; MAX_N]) {
        // Absorb the common key block before varying the salt.
        let op = self.0;
        let zero = simd.u32_splat(0);
        let mut iv = [zero; 8];
        for (dst, &w) in iv.iter_mut().zip(&sha256::IV) {
            *dst = simd.u32_splat(w);
        }
        let mut key = [zero; 16];
        for (word, bytes) in key.iter_mut().zip(op.base_key.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_be_bytes(*bytes));
        }
        let mid = compress(&iv, key);
        let mut block = [zero; 16];
        for (dst, w) in block.iter_mut().zip(op.sha256_block()) {
            *dst = simd.u32_splat(w);
        }

        // Load a consecutive counter in each active lane.
        op.search::<S, 1, 8>(
            simd,
            S::U32_LANES,
            #[inline(always)]
            |first, count| {
                let mut counters = [0; MAX_U32_LANES];
                for (lane, slot) in counters[..count].iter_mut().enumerate() {
                    *slot = (first + lane as u32).swap_bytes();
                }
                block[op.n / 4 - 1] = simd.u32_load(&counters);

                // Reverse the bytes in each SHA-256 word for the little-endian digit layout.
                let mut state = compress(&mid, block);
                for word in &mut state {
                    *word = swap_bytes(simd, *word);
                }
                state
            },
        )
    }
}

struct Sha256ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
}

impl<S: Simd> Operation<S> for Sha256ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        sha256_interleaved_chains::<S, 4>(
            simd,
            self,
            #[inline(always)]
            |key| {
                sha256_key_midstate(
                    simd,
                    key,
                    #[inline(always)]
                    |mid, blocks| sha256::compress_neon(simd, mid, blocks),
                )
            },
            #[inline(always)]
            |mids, blocks| sha256::compress_neon(simd, mids, blocks),
        );
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        // Each wide group runs as long as its longest chain. Use interleaved
        // SHA-NI when fewer than 5.5 lanes are active on average.
        let steps: u64 = self.jobs.iter().map(|job| u64::from(job.steps)).sum();
        let wide_steps: u64 = self
            .jobs
            .chunks(S::U32_LANES)
            .map(|group| {
                group
                    .iter()
                    .map(|job| u64::from(job.steps))
                    .max()
                    .unwrap_or(0)
            })
            .sum();
        if steps * 2 < wide_steps * 11 {
            sha256_interleaved_chains::<S, 2>(
                simd,
                self,
                #[inline(always)]
                |key| {
                    sha256_key_midstate(
                        simd,
                        key,
                        #[inline(always)]
                        |mid, blocks| sha256::compress_sha_ni(simd, mid, blocks),
                    )
                },
                #[inline(always)]
                |mids, blocks| sha256::compress_sha_ni(simd, mids, blocks),
            );
        } else {
            self.run_words(
                simd,
                #[inline(always)]
                |state, block| sha256::compress_many_x86_v4c(simd, state, block),
            );
        }
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many(simd, state, block),
        );
    }
}

impl Sha256ChainsOp<'_> {
    #[inline(always)]
    fn run_words<S: Simd>(
        mut self,
        simd: S,
        compress: impl Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) {
        // The first block contains the key. The second ends in a position and SHA-256 padding.
        let words = self.n / 4;
        let zero = simd.u32_splat(0);
        let mut iv = [zero; 8];
        for (dst, &w) in iv.iter_mut().zip(&sha256::IV) {
            *dst = simd.u32_splat(w);
        }
        for (i, jobs) in self.jobs.chunks_mut(S::U32_LANES).enumerate() {
            word_chains::<_, 1, true, _>(
                simd,
                [jobs],
                words,
                #[inline(always)]
                |[key]| {
                    let mut block = [zero; 16];
                    block[..8].copy_from_slice(&key);
                    compress(&iv, block)
                },
                #[inline(always)]
                |mid, [group]| {
                    let mut block = [zero; 16];
                    block[..words].copy_from_slice(&group.nodes[..words]);
                    block[words] = swap_bytes(simd, group.position);
                    block[words + 1] = simd.u32_splat(0x8000_0000);
                    block[15] = simd.u32_splat((64 + self.n as u32 + 4) * 8);
                    [compress(mid, block)]
                },
                table_writer(simd, &mut self.table, i * S::U32_LANES),
            );
        }
    }
}

pub(crate) fn sha256_run_chains(
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
) {
    grouped_chains(jobs, table, |jobs, table| {
        dispatch(Sha256ChainsOp { jobs, n, table })
    });
}

/// Bytes absorbed per SHA3-256 permutation, including any padding.
const SHA3_RATE: usize = 136;

/// SHA3-256 absorbs each chain step or salt candidate in a single block.
/// On Armv9 one additional lane runs in integer registers.
type Sha3Words = [u64; MAX_U64_LANES];

struct Sha3Block([Sha3Words; SHA3_RATE / 8]);

impl Sha3Block {
    #[inline(always)]
    fn vectors<S: Simd>(&self, simd: S) -> [S::U64; keccak::WORDS] {
        let mut state = [simd.u64_splat(0); keccak::WORDS];
        for (word, row) in state.iter_mut().zip(&self.0) {
            *word = simd.u64_load(row);
        }
        state
    }

    #[inline(always)]
    fn digest<S: Simd>(simd: S, state: &[S::U64; keccak::WORDS]) -> [Sha3Words; 4] {
        let mut out = [[0; MAX_U64_LANES]; 4];
        for (word, digest) in state.iter().zip(&mut out) {
            simd.u64_store(*word, digest);
        }
        out
    }

    #[inline(always)]
    fn permute_portable<S: Simd>(&self, simd: S) -> [Sha3Words; 4] {
        let mut state = self.vectors(simd);
        keccak::permute_many(simd, &mut state);
        Self::digest(simd, &state)
    }

    #[inline(always)]
    fn permute_arm_v9<S: ArmV9>(&self, simd: S) -> [Sha3Words; 4] {
        // The third lane follows the two vector lanes in each row.
        let mut state = self.vectors(simd);
        let mut extra = [0; keccak::WORDS];
        for (word, row) in extra.iter_mut().zip(&self.0) {
            *word = row[S::U64_LANES];
        }
        keccak::permute_hybrid(simd, &mut state, &mut extra);

        // Preserve lane order so grinding chooses the smallest matching counter.
        let mut digest = Self::digest(simd, &state);
        for (row, word) in digest.iter_mut().zip(extra) {
            row[S::U64_LANES] = word;
        }
        digest
    }
}

pub(crate) struct Sha3GrindOp<'a>(pub(crate) Grind<'a>);

impl Sha3GrindOp<'_> {
    #[inline(always)]
    fn run<S: Simd>(
        self,
        simd: S,
        lanes: usize,
        permute: impl Fn(&Sha3Block) -> [Sha3Words; 4],
    ) -> (u32, [u8; MAX_N]) {
        // The counter occupies the top half of the last salt word.
        let op = self.0;
        let in_len = 32 + op.n;
        let mut base = [0u8; SHA3_RATE];
        base[..32].copy_from_slice(op.base_key);
        base[32..in_len - 4].copy_from_slice(&op.salt_prefix[..op.n - 4]);
        base[in_len] = 0x06;
        base[SHA3_RATE - 1] = 0x80;
        let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
        for (row, bytes) in block.0.iter_mut().zip(base.as_chunks::<8>().0) {
            row.fill(u64::from_le_bytes(*bytes));
        }
        let ctr_word = in_len / 8 - 1;
        let low = block.0[ctr_word][0];

        // A final partial batch can occur with three Armv9 streams.
        op.search::<S, 1, 8>(
            simd,
            lanes,
            #[inline(always)]
            |first, count| {
                for (lane, slot) in block.0[ctr_word][..count].iter_mut().enumerate() {
                    *slot = low | (u64::from(first + lane as u32) << 32);
                }
                let digest = permute(&block);

                // Split each Keccak word into consecutive low and high digit words.
                let mut out = [simd.u32_splat(0); 8];
                for (pair, row) in out.as_chunks_mut::<2>().0.iter_mut().zip(digest) {
                    let mut lo = [0; MAX_U32_LANES];
                    let mut hi = [0; MAX_U32_LANES];
                    for (lane, word) in row.into_iter().enumerate() {
                        lo[lane] = word as u32;
                        hi[lane] = (word >> 32) as u32;
                    }
                    pair[0] = simd.u32_load(&lo);
                    pair[1] = simd.u32_load(&hi);
                }
                out
            },
        )
    }
}

impl<S: Simd> Operation<S> for Sha3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        self.run(
            simd,
            S::U64_LANES,
            #[inline(always)]
            |block| block.permute_portable(simd),
        )
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        self.run(
            simd,
            S::U64_LANES + 1,
            #[inline(always)]
            |block| block.permute_arm_v9(simd),
        )
    }
}

struct Sha3ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
}

impl Sha3ChainsOp<'_> {
    #[inline(always)]
    fn run(mut self, lanes: usize, permute: impl Fn(&Sha3Block) -> [Sha3Words; 4]) {
        let words = self.n / 8;
        let pos = 4 + words;
        for (group, jobs) in self.jobs.chunks_mut(lanes).enumerate() {
            // All steps share the key and the last padding bit.
            let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
            for (lane, job) in jobs.iter().enumerate() {
                for (row, bytes) in block.0.iter_mut().zip(job.key.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                for (row, bytes) in block.0[4..pos].iter_mut().zip(job.val.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                block.0[16][lane] = 1 << 63;
            }

            // Keep each completed node in its column for the remaining table rows.
            run_lockstep(
                &mut block,
                jobs.iter().map(|job| job.steps),
                #[inline(always)]
                |block, step, all_active| {
                    for (lane, job) in jobs.iter().enumerate() {
                        block.0[pos][lane] = u64::from(job.start_pos + step) | (0x06 << 32);
                    }
                    let digest = permute(block);
                    for (lane, job) in jobs.iter().enumerate() {
                        if all_active || step < job.steps {
                            for (row, word) in block.0[4..pos].iter_mut().zip(&digest) {
                                row[lane] = word[lane];
                            }
                        }
                    }
                },
                #[inline(always)]
                |block, step| {
                    if let Some((ref mut table, total)) = self.table {
                        for (i, row) in block.0[4..pos].iter().enumerate() {
                            let offset = 2 * (step as usize * words + i) * total + group * lanes;
                            for (lane, &word) in row[..jobs.len()].iter().enumerate() {
                                table[offset + lane] = word as u32;
                                table[offset + total + lane] = (word >> 32) as u32;
                            }
                        }
                    }
                },
            );

            // Return the last live node of each chain in the original byte order.
            for (lane, job) in jobs.iter_mut().enumerate() {
                for (row, bytes) in block.0[4..pos].iter().zip(job.val.as_chunks_mut::<8>().0) {
                    *bytes = row[lane].to_le_bytes();
                }
                job.start_pos += job.steps;
                job.steps = 0;
            }
            block.0.as_flattened_mut().zeroize();
        }
    }
}

impl<S: Simd> Operation<S> for Sha3ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run(
            S::U64_LANES,
            #[inline(always)]
            |block| block.permute_portable(simd),
        );
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        self.run(
            S::U64_LANES + 1,
            #[inline(always)]
            |block| block.permute_arm_v9(simd),
        );
    }
}

pub(crate) fn sha3_run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
    grouped_chains(jobs, table, |jobs, table| {
        dispatch(Sha3ChainsOp { jobs, n, table })
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{Blake3, Sha3, Sha256, private::HashSuite as _};
    use commonware_invariants::minifuzz;
    use commonware_simd::check_dispatch;
    use sha2::{Digest as _, Sha256 as ReferenceSha256};
    use sha3::Sha3_256;

    /// Computes the first `n` bytes of a keyed BLAKE3 hash over one full block.
    ///
    /// ```text
    ///   zero prefix  |  node  |  position (LE)
    ///   60 - n bytes |  n B   |  4 B
    /// ```
    #[inline]
    fn blake3_chain_step_scalar(key: &[u8; 32], val: &[u8], pos: u32, n: usize, out: &mut [u8]) {
        let mut block = [0u8; 64];
        let val_off = 60 - n;
        block[val_off..60].copy_from_slice(&val[..n]);
        block[60..64].copy_from_slice(&pos.to_le_bytes());
        let h = blake3::keyed_hash(key, &block);
        out[..n].copy_from_slice(&h.as_bytes()[..n]);
    }

    /// Computes `SHA-256(key || 32 zero bytes || node || pos_le)[..n]`.
    #[inline]
    fn sha256_chain_step_scalar(key: &[u8; 32], val: &[u8], pos: u32, n: usize, out: &mut [u8]) {
        let mut pad = [0u8; 64];
        pad[..32].copy_from_slice(key);
        let mut h = ReferenceSha256::new();
        h.update(pad);
        h.update(&val[..n]);
        h.update(pos.to_le_bytes());
        let d = h.finalize();
        out[..n].copy_from_slice(&d[..n]);
    }

    /// Returns the first `n` bytes of `SHA3-256(key || node || pos_le)`.
    #[inline]
    fn sha3_chain_step_scalar(key: &[u8; 32], val: &[u8], pos: u32, n: usize, out: &mut [u8]) {
        let mut h = Sha3_256::new();
        h.update(key);
        h.update(&val[..n]);
        h.update(pos.to_le_bytes());
        let d = h.finalize();
        out[..n].copy_from_slice(&d[..n]);
    }

    fn make_jobs(count: usize, n: usize, same_key: bool) -> Vec<ChainJob> {
        (0..count)
            .map(|i| {
                let mut key = [0u8; 32];
                for (j, b) in key.iter_mut().enumerate() {
                    let k = if same_key { 0 } else { i };
                    *b = ((k * 31 + j * 7 + n) & 0xff) as u8;
                }
                let mut val = [0u8; MAX_N];
                for (j, b) in val.iter_mut().enumerate().take(n) {
                    *b = ((i * 19 + j * 13 + 5) & 0xff) as u8;
                }
                ChainJob {
                    key,
                    val,
                    start_pos: (i % 7) as u32,
                    steps: ((i * 5) % 19) as u32,
                }
            })
            .collect()
    }

    struct RunBlake3Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        with_table: bool,
    }

    impl<S: Simd> Operation<S> for &RunBlake3Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut tbl = if self.with_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * jobs.len()]
            } else {
                Vec::new()
            };
            let total = jobs.len();
            simd.execute(Blake3ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: self.with_table.then_some((&mut tbl[..], total)),
            });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunSha256Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        with_table: bool,
    }

    impl<S: Simd> Operation<S> for &RunSha256Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut tbl = if self.with_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * jobs.len()]
            } else {
                Vec::new()
            };
            let total = jobs.len();
            simd.execute(Sha256ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: self.with_table.then_some((&mut tbl[..], total)),
            });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunSha3Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        with_table: bool,
    }

    impl<S: Simd> Operation<S> for &RunSha3Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut tbl = if self.with_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * jobs.len()]
            } else {
                Vec::new()
            };
            let total = jobs.len();
            simd.execute(Sha3ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: self.with_table.then_some((&mut tbl[..], total)),
            });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunGrind<'a> {
        base_key: &'a [u8; 32],
        salt_prefix: &'a [u8],
        n: usize,
        w: usize,
        target_sum: u32,
        kind: u8,
    }

    impl RunGrind<'_> {
        fn check_first_match(&self) {
            // Pair the selected counter with the scalar hash for this suite.
            let (counter, digest) = check_dispatch(self);
            let hash = match self.kind {
                0 => Blake3::salt_hash,
                1 => Sha256::salt_hash,
                _ => Sha3::salt_hash,
            };

            // Check every earlier counter independently of the batch and slot layout.
            let mut salt = [0; MAX_N];
            salt[..self.n - 4].copy_from_slice(&self.salt_prefix[..self.n - 4]);
            let mut expected = [0; MAX_N];
            for i in 0..=counter {
                salt[self.n - 4..self.n].copy_from_slice(&i.to_le_bytes());
                expected = hash(self.base_key, &salt, self.n);
                assert_eq!(
                    extract_digits(&expected, self.n, self.w, &mut [0; MAX_L])
                        == Some(self.target_sum),
                    i == counter,
                );
            }
            assert_eq!(digest, expected);

            // Flipping any digest bit must change the digit sum or set a forbidden high bit.
            for bit in 0..self.n * 8 {
                let mut changed = digest;
                changed[bit / 8] ^= 1 << (bit % 8);
                assert_ne!(
                    extract_digits(&changed, self.n, self.w, &mut [0; MAX_L]),
                    Some(self.target_sum),
                    "changing bit {bit} left the digest admissible"
                );
            }
        }
    }

    impl<S: Simd> Operation<S> for &RunGrind<'_> {
        type Output = (u32, [u8; MAX_N]);

        fn portable(self, simd: S) -> Self::Output {
            let grind = Grind {
                base_key: self.base_key,
                salt_prefix: self.salt_prefix,
                n: self.n,
                w: self.w,
                target_sum: self.target_sum,
            };
            match self.kind {
                0 => simd.execute(Blake3GrindOp(grind)),
                1 => simd.execute(Sha256GrindOp(grind)),
                _ => simd.execute(Sha3GrindOp(grind)),
            }
        }
    }

    #[test]
    fn blake3_chains_and_grind_match_scalar_and_all_profiles() {
        // Keep the salt prefix fixed while varying node widths and target sums.
        let base_key = [0xABu8; 32];
        let salt_prefix = [0xCDu8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            // Exercise batches that share a key and batches drawn from different keys.
            for same_key in [false, true] {
                let init = make_jobs(20, n, same_key);
                let (got_vals, _) = check_dispatch(&RunBlake3Chains {
                    jobs: &init,
                    n,
                    with_table: false,
                });
                let mut simd_jobs = init.clone();
                blake3_run_chains(&mut simd_jobs, n, None);

                // Recompute each chain independently from its original value and position.
                for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                    let mut cur = orig.val;
                    let mut next = [0u8; MAX_N];
                    for step in 0..orig.steps {
                        blake3_chain_step_scalar(
                            &orig.key,
                            &cur,
                            orig.start_pos + step,
                            n,
                            &mut next,
                        );
                        cur = next;
                    }
                    assert_eq!(&got_api.val[..n], &cur[..n]);
                    assert_eq!(&got_emul[..n], &cur[..n]);
                }
            }

            // Equal step counts fill every table row on all profiles.
            let mut tbl_jobs = make_jobs(16, n, true);
            for j in &mut tbl_jobs {
                j.start_pos = 0;
                j.steps = 5;
            }
            check_dispatch(&RunBlake3Chains {
                jobs: &tbl_jobs,
                n,
                with_table: true,
            });

            // A valid prefix may also consist entirely of zeros.
            for prefix in [&salt_prefix, &[0u8; MAX_N]] {
                RunGrind {
                    base_key: &base_key,
                    salt_prefix: prefix,
                    n,
                    w,
                    target_sum: s,
                    kind: 0,
                }
                .check_first_match();
            }
        }

        // Check one-key pairs, mixed tweaks, longer chains and a partial final group.
        for (count, same_key, short) in [
            (32, true, true),
            (32, false, true),
            (32, true, false),
            (35, true, false),
        ] {
            let mut init = make_jobs(count, 16, same_key);
            if short {
                // Repeated lengths, zero-step chains and lanes that finish early.
                for (i, job) in init.iter_mut().enumerate() {
                    job.steps = [0, 2, 6, 6, 8, 11, 12, 15][i % 8];
                    job.start_pos = ((i as u32) << 16) | (15 - job.steps);
                }
            }

            // Check every backend and the grouping used by the public API.
            let (got_vals, _) = check_dispatch(&RunBlake3Chains {
                jobs: &init,
                n: 16,
                with_table: false,
            });
            let mut simd_jobs = init.clone();
            blake3_run_chains(&mut simd_jobs, 16, None);

            // A scalar chain uses its own tweak and starts from its original position.
            for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    blake3_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, 16, &mut next);
                    cur = next;
                }
                assert_eq!(got_api.start_pos, orig.start_pos + orig.steps);
                assert_eq!(got_api.steps, 0);
                assert_eq!(&got_api.val[..16], &cur[..16]);
                assert_eq!(&got_emul[..16], &cur[..16]);
            }
        }

        // A table keeps the initial columns even when all chains share a key.
        let mut tbl32 = make_jobs(32, 16, true);
        for j in &mut tbl32 {
            j.start_pos = 0;
            j.steps = 5;
        }
        check_dispatch(&RunBlake3Chains {
            jobs: &tbl32,
            n: 16,
            with_table: true,
        });

        // Check each recorded step against the scalar chain. Any rows written beyond the last step
        // must repeat the final node.
        struct RunMixedTable<'a>(&'a [ChainJob]);
        impl<S: Simd> Operation<S> for &RunMixedTable<'_> {
            type Output = Vec<[u8; MAX_N]>;
            fn portable(self, simd: S) -> Self::Output {
                let mut jobs = self.0.to_vec();
                let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
                let total = jobs.len();
                let mut tbl = vec![0u32; (max_steps + 1) * 4 * total];
                simd.execute(Blake3ChainsOp {
                    jobs: &mut jobs,
                    n: 16,
                    table: Some((&mut tbl[..], total)),
                });
                for (idx, orig) in self.0.iter().enumerate() {
                    let mut cur = orig.val;
                    let mut next = [0u8; MAX_N];
                    for step in 0..=max_steps {
                        let mut got = [0u8; 16];
                        for w in 0..4 {
                            let word = tbl[(step * 4 + w) * total + idx];
                            got[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
                        }
                        if step <= orig.steps as usize {
                            assert_eq!(got, &cur[..16]);
                            if step < orig.steps as usize {
                                blake3_chain_step_scalar(
                                    &orig.key,
                                    &cur,
                                    orig.start_pos + step as u32,
                                    16,
                                    &mut next,
                                );
                                cur = next;
                            }
                        } else {
                            assert!(got == [0u8; 16] || got == cur[..16]);
                        }
                    }
                }
                jobs.into_iter().map(|j| j.val).collect()
            }
        }
        // A partial group after two full groups must use the same table stride.
        for (count, same_key) in [(32, true), (35, false)] {
            let mut jobs = make_jobs(count, 16, same_key);
            for (i, job) in jobs.iter_mut().enumerate() {
                job.steps = (i % 6) as u32;
            }
            check_dispatch(&RunMixedTable(&jobs));
        }

        // Compare both tables and both sets of tips with the scalar chains.
        struct RunTwoKeys<'a> {
            ja: &'a [ChainJob; 16],
            jb: &'a [ChainJob; 16],
        }
        impl<S: Simd> Operation<S> for &RunTwoKeys<'_> {
            type Output = (Vec<[u8; MAX_N]>, Vec<[u8; MAX_N]>, Vec<u32>, Vec<u32>);
            fn portable(self, simd: S) -> Self::Output {
                let mut ja = *self.ja;
                let mut jb = *self.jb;
                let w = (ja[0].steps + 1) as usize;
                let mut tbl_a = vec![0u32; w * 4 * 16];
                let mut tbl_b = vec![0u32; w * 4 * 16];
                simd.execute(Blake3TwoKeysOp {
                    jobs_a: &mut ja,
                    jobs_b: &mut jb,
                    tbl_a: &mut tbl_a,
                    tbl_b: &mut tbl_b,
                });
                (
                    ja.iter().map(|j| j.val).collect(),
                    jb.iter().map(|j| j.val).collect(),
                    tbl_a,
                    tbl_b,
                )
            }
        }
        let mut ja_vec = make_jobs(16, 16, true);
        let mut jb_vec = make_jobs(16, 16, true);
        for (i, j) in ja_vec.iter_mut().enumerate() {
            j.key = [0x11u8; 32];
            j.start_pos = (i as u32) << 16;
            j.steps = 7;
        }
        for (i, j) in jb_vec.iter_mut().enumerate() {
            j.key = [0x22u8; 32];
            j.start_pos = (i as u32) << 16;
            j.steps = 7;
        }
        let ja: [ChainJob; 16] = ja_vec.try_into().unwrap();
        let jb: [ChainJob; 16] = jb_vec.try_into().unwrap();
        let (out_a, out_b, _, _) = check_dispatch(&RunTwoKeys { ja: &ja, jb: &jb });
        for i in 0..16 {
            for (orig, got) in [(&ja[i], &out_a[i]), (&jb[i], &out_b[i])] {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    blake3_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, 16, &mut next);
                    cur = next;
                }
                assert_eq!(&got[..16], &cur[..16]);
            }
        }
    }

    #[test]
    fn sha256_chains_and_grind_match_scalar_and_all_profiles() {
        // Use a fixed key and salt prefix for all SHA-256 parameter sets.
        let base_key = [0x42u8; 32];
        let salt_prefix = [0x99u8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            // Compare chains of unequal lengths with independent scalar steps.
            let init = make_jobs(20, n, false);
            let (got_vals, _) = check_dispatch(&RunSha256Chains {
                jobs: &init,
                n,
                with_table: false,
            });
            let mut simd_jobs = init.clone();
            sha256_run_chains(&mut simd_jobs, n, None);
            for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    sha256_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, n, &mut next);
                    cur = next;
                }
                assert_eq!(&got_api.val[..n], &cur[..n]);
                assert_eq!(&got_emul[..n], &cur[..n]);
            }

            // Equal lengths make every row of the precomputed table observable.
            let mut tbl_jobs = make_jobs(16, n, true);
            for j in &mut tbl_jobs {
                j.start_pos = 0;
                j.steps = 5;
            }
            check_dispatch(&RunSha256Chains {
                jobs: &tbl_jobs,
                n,
                with_table: true,
            });

            // Short batches exercise SHA-NI on x86, including an idle final stream.
            for len in 1..=5 {
                check_dispatch(&RunSha256Chains {
                    jobs: &init[..len],
                    n,
                    with_table: false,
                });
            }
            check_dispatch(&RunSha256Chains {
                jobs: &tbl_jobs[..3],
                n,
                with_table: true,
            });

            // The first matching salt counter must be independent of the batch width.
            RunGrind {
                base_key: &base_key,
                salt_prefix: &salt_prefix,
                n,
                w,
                target_sum: s,
                kind: 1,
            }
            .check_first_match();
        }
    }

    #[test]
    fn sha3_chains_and_grind_match_scalar_and_all_profiles() {
        // Use a fixed key and salt prefix for all SHA3-256 parameter sets.
        let base_key = [0x77u8; 32];
        let salt_prefix = [0x11u8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            // Compare chains of unequal lengths with independent scalar steps.
            let init = make_jobs(12, n, false);
            let (got_vals, _) = check_dispatch(&RunSha3Chains {
                jobs: &init,
                n,
                with_table: false,
            });
            let mut simd_jobs = init.clone();
            sha3_run_chains(&mut simd_jobs, n, None);
            for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    sha3_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, n, &mut next);
                    cur = next;
                }
                assert_eq!(&got_api.val[..n], &cur[..n]);
                assert_eq!(&got_emul[..n], &cur[..n]);
            }

            // Equal lengths make every row of the precomputed table observable.
            let mut tbl_jobs = make_jobs(12, n, true);
            for j in &mut tbl_jobs {
                j.start_pos = 0;
                j.steps = 5;
            }
            check_dispatch(&RunSha3Chains {
                jobs: &tbl_jobs,
                n,
                with_table: true,
            });

            // The first matching salt counter must be independent of the batch width.
            RunGrind {
                base_key: &base_key,
                salt_prefix: &salt_prefix,
                n,
                w,
                target_sum: s,
                kind: 2,
            }
            .check_first_match();
        }
    }

    #[test]
    fn minifuzz_wots_c_chains() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(32)
            .test(|u| {
                // Generate chains with either a common key or independent keys.
                let n = *u.choose(&[16usize, 24, 32])?;
                let count = u.int_in_range(1usize..=18)?;
                let same_key: bool = u.arbitrary()?;
                let mut shared_key = [0u8; 32];
                u.fill_buffer(&mut shared_key)?;
                let mut jobs = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut key = shared_key;
                    if !same_key {
                        u.fill_buffer(&mut key)?;
                    }
                    let mut val = [0u8; MAX_N];
                    u.fill_buffer(&mut val[..n])?;
                    jobs.push(ChainJob {
                        key,
                        val,
                        start_pos: u.int_in_range(0u32..=12)?,
                        steps: u.int_in_range(0u32..=6)?,
                    });
                }

                // Run all three hash families on the same initial jobs.
                let (b3_vals, _) = check_dispatch(&RunBlake3Chains {
                    jobs: &jobs,
                    n,
                    with_table: false,
                });
                let (s2_vals, _) = check_dispatch(&RunSha256Chains {
                    jobs: &jobs,
                    n,
                    with_table: false,
                });
                let (s3_vals, _) = check_dispatch(&RunSha3Chains {
                    jobs: &jobs,
                    n,
                    with_table: false,
                });

                // Replay each job one step at a time using its own starting position.
                for i in 0..count {
                    let job = &jobs[i];
                    let (mut c3, mut c2, mut ck) = (job.val, job.val, job.val);
                    let mut next = [0u8; MAX_N];
                    for step in 0..job.steps {
                        let pos = job.start_pos + step;
                        blake3_chain_step_scalar(&job.key, &c3, pos, n, &mut next);
                        c3 = next;
                        sha256_chain_step_scalar(&job.key, &c2, pos, n, &mut next);
                        c2 = next;
                        sha3_chain_step_scalar(&job.key, &ck, pos, n, &mut next);
                        ck = next;
                    }
                    assert_eq!(&b3_vals[i][..n], &c3[..n]);
                    assert_eq!(&s2_vals[i][..n], &c2[..n]);
                    assert_eq!(&s3_vals[i][..n], &ck[..n]);
                }
                Ok(())
            });
    }
}

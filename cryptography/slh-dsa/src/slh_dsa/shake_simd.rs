//! Batched SHAKE256 for the `PRF`, `F` and `H` functions in FIPS 205.
//!
//! The public seed, address and one or two nodes occupy at most 128 bytes. Padding fits in the same
//! 136-byte rate block. One `Keccak-f[1600]` permutation supplies all `n` output bytes.
//!
//! ```text
//!     PK.seed  | ADRS      | M          | padding
//!     n bytes  | 32 bytes  | n or 2n    | 0x1f ... 0x80
//! ```
//!
//! At the maximum input length both padding bytes occupy word 16. For WOTS+ chains the last address
//! word holds the chain and hash indices. The hash index occupies the high 32 bits in big-endian
//! byte order. Only those bits of the address change between steps.

use super::{
    Adrs,
    lanes::{self, Msgs},
};
use commonware_cryptography::hash::LaneKernel;
use commonware_cryptography_keccak::{self as keccak, WORDS};
use commonware_simd::{ArmV9, Operation, Simd, dispatch};
use zeroize::{Zeroize, optimization_barrier};

/// Largest vector group of 64-bit Keccak lanes.
const MAX_U64_LANES: usize = 8;

/// The messages of a batch, which its outputs replace. A signer wipes them.
// A cache line has 64 bytes. Without the alignment, loads and stores of whole vectors cross lines.
#[repr(align(64))]
pub struct Lanes([[u64; MAX_U64_LANES]; 8]);

impl Lanes {
    pub(super) const BLANK: Self = Self([[0; MAX_U64_LANES]; 8]);

    /// Returns whether all buffers hold only zeros.
    #[cfg(test)]
    pub(super) fn is_blank(&self) -> bool {
        self.0 == Self::BLANK.0
    }
}

impl Zeroize for Lanes {
    fn zeroize(&mut self) {
        *self = Self::BLANK;
        optimization_barrier(self);
    }
}

/// The addresses of a batch, aligned like [Lanes].
#[repr(align(64))]
struct AdrsWords([[u64; MAX_U64_LANES]; 4]);

/// One job uses `MW` message words and returns `NW = n / 8` words. Scalar jobs follow the vector
/// lanes.
struct ShakeLanes<'a, S: Simd, F, const NW: usize, const MW: usize, const SCALAR_LANES: usize> {
    simd: S,
    permute: F,
    pk_seed: [S::U64; NW],
    pk_words: [u64; NW],
    adrs: &'a [Adrs],
    steps: &'a [u8],
    msgs: Msgs<'a>,
    adrs_words: AdrsWords,
    msg_words: &'a mut [[u64; MAX_U64_LANES]; MW],
    hash: [u32; MAX_U64_LANES],
}

impl<S: Simd, F, const NW: usize, const MW: usize, const SCALAR_LANES: usize> LaneKernel
    for ShakeLanes<'_, S, F, NW, MW, SCALAR_LANES>
where
    F: Fn(S, &mut [S::U64; WORDS], &mut [[u64; WORDS]; SCALAR_LANES]),
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U64_LANES + SCALAR_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) -> u32 {
        let bytes = self.adrs[job].as_bytes();
        for (w, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
            self.adrs_words.0[w][lane] = u64::from_le_bytes(*chunk);
        }
        self.hash[lane] = u32::from_be_bytes(bytes[28..32].try_into().unwrap());
        let chunks = self
            .msgs
            .message(job, NW * 8)
            .into_iter()
            .flat_map(|half| half.as_chunks::<8>().0.iter());
        for (w, chunk) in chunks.enumerate() {
            self.msg_words[w][lane] = u64::from_le_bytes(*chunk);
        }
        u32::from(self.steps[job])
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        let out = self.msgs.output(job);
        for (chunk, words) in out
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(&self.msg_words[..NW])
        {
            *chunk = words[lane].to_le_bytes();
        }
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize, _: usize) {
        self.hash[lane] = self.hash[lane].wrapping_add(1);
        self.adrs_words.0[3][lane] = (self.adrs_words.0[3][lane] & 0xFFFF_FFFF)
            | (u64::from(self.hash[lane].swap_bytes()) << 32);
    }

    #[inline(always)]
    fn step(&mut self) {
        // Build one rate block per lane, including both padding bytes when they share a word.
        let simd = self.simd;
        let mut a = [simd.u64_splat(0); WORDS];
        a[..NW].copy_from_slice(&self.pk_seed);
        for (dst, words) in a[NW..NW + 4].iter_mut().zip(&self.adrs_words.0) {
            *dst = simd.u64_load(words);
        }
        for (dst, words) in a[NW + 4..NW + 4 + MW].iter_mut().zip(self.msg_words.iter()) {
            *dst = simd.u64_load(words);
        }
        a[NW + 4 + MW] = simd.u64_splat(0x1f);
        a[16] = simd.u64_xor(a[16], simd.u64_splat(0x80 << 56));

        // Use the same padding positions for the optional scalar state.
        let first = S::U64_LANES;
        let mut scalar = [[0u64; WORDS]; SCALAR_LANES];
        for (k, s) in scalar.iter_mut().enumerate() {
            s[..NW].copy_from_slice(&self.pk_words);
            for (dst, words) in s[NW..NW + 4].iter_mut().zip(&self.adrs_words.0) {
                *dst = words[first + k];
            }
            for (dst, words) in s[NW + 4..NW + 4 + MW].iter_mut().zip(self.msg_words.iter()) {
                *dst = words[first + k];
            }
            s[NW + 4 + MW] = 0x1f;
            s[16] ^= 0x80 << 56;
        }

        // Feed each truncated output back into its own lane.
        (self.permute)(simd, &mut a, &mut scalar);
        for (w, words) in self.msg_words.iter_mut().enumerate().take(NW) {
            simd.u64_store(a[w], words);
            for (k, s) in scalar.iter().enumerate() {
                words[first + k] = s[w];
            }
        }
    }
}

struct ShakeJobs<'a> {
    pk_seed: &'a [u8],
    adrs: &'a [Adrs],
    steps: &'a [u8],
    msgs: Msgs<'a>,
    lanes: &'a mut Lanes,
}

impl ShakeJobs<'_> {
    #[inline(always)]
    fn run<S: Simd, const SCALAR_LANES: usize>(
        self,
        simd: S,
        permute: impl Fn(S, &mut [S::U64; WORDS], &mut [[u64; WORDS]; SCALAR_LANES]),
    ) {
        macro_rules! go {
            ($nw:literal, $mw:literal) => {
                self.kernel::<S, _, $nw, $mw, SCALAR_LANES>(simd, permute)
            };
        }
        match (self.pk_seed.len(), self.msgs.is_pairs()) {
            (16, false) => go!(2, 2),
            (16, true) => go!(2, 4),
            (24, false) => go!(3, 3),
            (24, true) => go!(3, 6),
            (32, false) => go!(4, 4),
            (32, true) => go!(4, 8),
            _ => unreachable!("the SLH-DSA hash width must be 16, 24 or 32 bytes"),
        }
    }

    #[inline(always)]
    fn kernel<S: Simd, F, const NW: usize, const MW: usize, const SCALAR_LANES: usize>(
        self,
        simd: S,
        permute: F,
    ) where
        F: Fn(S, &mut [S::U64; WORDS], &mut [[u64; WORDS]; SCALAR_LANES]),
    {
        debug_assert!(S::U64_LANES + SCALAR_LANES <= MAX_U64_LANES);
        let mut pk_words = [0; NW];
        let mut pk_seed = [simd.u64_splat(0); NW];
        for ((dst_word, dst_vec), chunk) in pk_words
            .iter_mut()
            .zip(&mut pk_seed)
            .zip(self.pk_seed.as_chunks::<8>().0)
        {
            let word = u64::from_le_bytes(*chunk);
            *dst_word = word;
            *dst_vec = simd.u64_splat(word);
        }
        let mut kernel = ShakeLanes::<S, F, NW, MW, SCALAR_LANES> {
            simd,
            permute,
            pk_seed,
            pk_words,
            adrs: self.adrs,
            steps: self.steps,
            msgs: self.msgs,
            adrs_words: AdrsWords([[0; MAX_U64_LANES]; 4]),
            msg_words: self.lanes.0.first_chunk_mut().unwrap(),
            hash: [0; MAX_U64_LANES],
        };
        lanes::run(&mut kernel, self.steps);
    }
}

impl<S: Simd> Operation<S> for ShakeJobs<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run::<S, 0>(
            simd,
            #[inline(always)]
            |simd, a, _| keccak::permute_many(simd, a),
        );
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        self.run::<S, 1>(
            simd,
            #[inline(always)]
            |simd, a, scalar| keccak::permute_hybrid(simd, a, &mut scalar[0]),
        );
    }
}

/// Runs `steps[j]` SHAKE256 tweakable-hash calls `SHAKE256(PK.seed || ADRS || M)[..n]` for every
/// job `j` (at most [lanes::MAX_JOBS]), with `n = pk_seed.len()`. The last messages and outputs stay
/// in `lanes`.
#[inline]
pub(super) fn hash_jobs(
    pk_seed: &[u8],
    adrs: &[Adrs],
    steps: &[u8],
    msgs: Msgs<'_>,
    lanes: &mut Lanes,
) {
    msgs.check(adrs, steps);
    if msgs.len() == 0 {
        return;
    }
    dispatch(ShakeJobs {
        pk_seed,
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
            simd.execute(ShakeJobs {
                pk_seed: &self.pk_seed,
                adrs: &self.adrs,
                steps: &self.steps,
                msgs,
                lanes: &mut lanes,
            });
            out
        }
    }

    fn reference(job: &RunJobs, j: usize) -> [u8; MAX_N] {
        // Hash both children under their shared parent address for a pair.
        let n = job.pk_seed.len();
        let mut adrs = job.adrs[j];
        if job.pairs {
            let mut out = [0u8; MAX_N];
            keccak::shake256(
                &[
                    &job.pk_seed,
                    adrs.as_bytes(),
                    &job.vals[2 * j][..n],
                    &job.vals[2 * j + 1][..n],
                ],
                &mut out[..n],
            );
            return out;
        }

        // Advance the hash address once per chain step, starting at the supplied index.
        let mut val = job.vals[j];
        let start = u32::from_be_bytes(adrs.as_bytes()[28..32].try_into().unwrap());
        for s in 0..u32::from(job.steps[j]) {
            adrs.set_hash_address(start + s);
            let input = val;
            keccak::shake256(&[&job.pk_seed, adrs.as_bytes(), &input[..n]], &mut val[..n]);
        }
        val
    }

    fn check_jobs(job: &RunJobs) {
        // Check each backend against a separate SHAKE256 computation for each job.
        let n = job.pk_seed.len();
        let got = check_dispatch(job);
        for (j, got) in got.iter().enumerate().take(job.adrs.len()) {
            assert_eq!(
                got[..n],
                reference(job, j)[..n],
                "SHAKE256 job {j} must match the reference"
            );
        }

        // The dispatched API must preserve the job order for both input layouts.
        let mut api = job.vals.clone();
        let mut lanes = Lanes::BLANK;
        if job.pairs {
            let mut out = vec![[0u8; MAX_N]; job.adrs.len()];
            hash_jobs(
                &job.pk_seed,
                &job.adrs,
                &job.steps,
                Msgs::Pairs {
                    input: &api,
                    out: &mut out,
                },
                &mut lanes,
            );
            api = out;
        } else {
            hash_jobs(
                &job.pk_seed,
                &job.adrs,
                &job.steps,
                Msgs::Chain(&mut api),
                &mut lanes,
            );
        }
        for j in 0..job.adrs.len() {
            assert_eq!(
                api[j][..n],
                got[j][..n],
                "dispatch must preserve the result for job {j}"
            );
        }
    }

    /// Compare SHAKE256 chains and pairs with the scalar reference on each backend.
    #[test]
    fn shake256_jobs_match_reference_on_all_backends() {
        // Cover both input layouts at all three node widths.
        for n in [16usize, 24, 32] {
            for pairs in [false, true] {
                for count in [1usize, 3, 17, 40] {
                    // Vary the tree and chain per job and cycle through five starting indices.
                    let adrs = (0..count)
                        .map(|j| {
                            let mut a = Adrs::default();
                            a.set_layer_address(3);
                            a.set_tree_address(0x0102_0304_0506 + j as u64);
                            a.set_key_pair_address(j as u32 * 7);
                            a.set_chain_address(j as u32);
                            a.set_hash_address((j % 5) as u32);
                            a
                        })
                        .collect();
                    let steps = (0..count)
                        .map(|j| if pairs { 1 } else { ((j * 7) % 16) as u8 })
                        .collect();

                    // A parent takes two children, while a chain starts with one value.
                    let inputs = if pairs { 2 * count } else { count };
                    let vals = (0..inputs)
                        .map(|j| array::from_fn(|b| (j * 41 + b * 11 + n) as u8))
                        .collect();
                    check_jobs(&RunJobs {
                        pk_seed: (0..n).map(|b| (b * 3 + 1) as u8).collect(),
                        adrs,
                        steps,
                        vals,
                        pairs,
                    });
                }
            }
        }
    }

    /// Vary job counts and chain lengths across the vector and scalar lanes.
    #[test]
    fn minifuzz_shake256_jobs() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                // Choose the batch layout and a shared public seed.
                let n = *u.choose(&[16usize, 24, 32])?;
                let pairs = u.arbitrary::<bool>()?;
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
                    a.set_hash_address(u.int_in_range(0u32..=15)?);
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

//! Batched BLAKE3 hashing for WOTS+, FORS and XMSS. Each input fits in two compression blocks and
//! produces at most 32 output bytes.

use super::{
    ADRS_LEN, Adrs, MAX_N,
    lanes::{self, chunks},
};
use commonware_cryptography::hash::LaneKernel;
use zeroize::{Zeroize, optimization_barrier};

/// Largest staged input in bytes, including the public seed and address.
pub(super) const MAX_SIMD_INPUT: usize = 128;

/// The staged inputs, outputs and chain values of a batch. A signer wipes them.
pub struct Lanes {
    /// The messages in full, of which each lane uses a prefix.
    pub(super) inputs: [[u8; MAX_SIMD_INPUT]; 16],
    pub(super) digests: [[u8; 32]; 16],
    vals: [[u8; MAX_N]; 16],
    /// Chain values of 16 bytes.
    short: [[u8; 16]; 16],
}

impl Lanes {
    pub(super) const BLANK: Self = Self {
        inputs: [[0; MAX_SIMD_INPUT]; 16],
        digests: [[0; 32]; 16],
        vals: [[0; MAX_N]; 16],
        short: [[0; 16]; 16],
    };

    /// Returns whether all buffers hold only zeros.
    #[cfg(test)]
    pub(super) fn is_blank(&self) -> bool {
        self.inputs == Self::BLANK.inputs
            && self.digests == Self::BLANK.digests
            && self.vals == Self::BLANK.vals
            && self.short == Self::BLANK.short
    }
}

impl Zeroize for Lanes {
    fn zeroize(&mut self) {
        *self = Self::BLANK;
        optimization_barrier(self);
    }
}

/// Hashes `count <= 16` equal-length inputs (`in_len <= 128`) using unkeyed BLAKE3, writing
/// the 32-byte digest of each lane into `outputs[lane]`.
#[inline]
pub(super) fn hash_many_equal(
    inputs: &[[u8; MAX_SIMD_INPUT]; 16],
    count: usize,
    in_len: usize,
    outputs: &mut [[u8; 32]; 16],
) {
    debug_assert!(count <= 16 && in_len <= MAX_SIMD_INPUT);
    if count == 0 {
        return;
    }
    let refs: [&[u8]; 16] = core::array::from_fn(|i| &inputs[i][..in_len]);
    commonware_cryptography_blake3::hash_many_equal(&refs[..count], in_len, &mut outputs[..count]);
}

/// Advances the first `count <= 16` chains in `lanes.vals` by `steps` steps in parallel.
///
/// For `n = 16`, delegates to `commonware_cryptography_blake3::hash_chains`. For `n = 24` or
/// `n = 32` (2 blocks per step), batches each step through `hash_many_equal`.
#[inline]
pub(super) fn f_chain_batch(
    pk_seed: &[u8],
    adrs_list: &mut [Adrs; 16],
    count: usize,
    start_step: u32,
    steps: u32,
    n: usize,
    lanes: &mut Lanes,
) {
    let Lanes {
        inputs,
        digests,
        vals,
        short,
    } = lanes;
    if count == 0 || steps == 0 {
        return;
    }

    // A 16-byte seed, address and 16-byte value occupy exactly one 64-byte block.
    if n == 16 {
        let prefix: &[u8; 16] = pk_seed[..16].try_into().unwrap();
        let mut adrs_bytes: [[u8; ADRS_LEN]; 16] =
            core::array::from_fn(|i| *adrs_list[i].as_bytes());
        for (short, val) in short.iter_mut().zip(&vals[..count]) {
            short.copy_from_slice(&val[..16]);
        }
        commonware_cryptography_blake3::hash_chains(
            prefix,
            &mut adrs_bytes[..count],
            &mut short[..count],
            start_step,
            steps,
        );
        for lane in 0..count {
            adrs_list[lane].set_hash_address(start_step + steps - 1);
            vals[lane][..16].copy_from_slice(&short[lane]);
        }
        return;
    }

    // Larger profiles need two blocks. Keep the public seed and fixed address fields across steps.
    let in_len = n + ADRS_LEN + n;
    for lane in 0..count {
        inputs[lane][..n].copy_from_slice(&pk_seed[..n]);
        inputs[lane][n..n + ADRS_LEN].copy_from_slice(adrs_list[lane].as_bytes());
        inputs[lane][n + ADRS_LEN..in_len].copy_from_slice(&vals[lane][..n]);
    }

    // Update the hash address and feed each result into the next step.
    for s in 0..steps {
        let hash_be = (start_step + s).to_be_bytes();
        for row in inputs.iter_mut().take(count) {
            row[n + 28..n + 32].copy_from_slice(&hash_be);
        }
        hash_many_equal(inputs, count, in_len, digests);
        for lane in 0..count {
            inputs[lane][n + ADRS_LEN..in_len].copy_from_slice(&digests[lane][..n]);
        }
    }

    // Return the values and the addresses used in the final step.
    for lane in 0..count {
        adrs_list[lane].set_hash_address(start_step + steps - 1);
        vals[lane][..n].copy_from_slice(&inputs[lane][n + ADRS_LEN..in_len]);
    }
}

/// Advances each WOTS+ chain in place from its own starting address. Chains with equal starts and
/// step counts share [f_chain_batch]. The lane scheduler handles mixed chains. The last inputs and
/// outputs stay in `lanes`.
pub(super) fn chains(
    pk_seed: &[u8],
    adrs: &[Adrs],
    steps: &[u8],
    vals: &mut [[u8; MAX_N]],
    lanes: &mut Lanes,
) {
    let n = pk_seed.len();
    let (Some(first), Some(&first_steps)) = (adrs.first(), steps.first()) else {
        return;
    };
    let start = first.hash_address();
    let uniform = adrs
        .iter()
        .zip(steps)
        .all(|(a, &s)| a.hash_address() == start && s == first_steps);

    // With equal starts and lengths, every chain in a group advances in lockstep.
    if uniform {
        for (adrs, vals) in adrs.chunks(16).zip(vals.chunks_mut(16)) {
            let mut lane_adrs = [Adrs::default(); 16];
            lane_adrs[..adrs.len()].copy_from_slice(adrs);
            lanes.vals[..vals.len()].copy_from_slice(vals);
            let steps = u32::from(first_steps);
            f_chain_batch(pk_seed, &mut lane_adrs, adrs.len(), start, steps, n, lanes);
            vals.copy_from_slice(&lanes.vals[..vals.len()]);
        }
        return;
    }

    // Refill individual lanes as shorter chains finish.
    for jobs in chunks(adrs.len()) {
        let mut kernel = Blake3Lanes {
            pk_seed,
            adrs: &adrs[jobs.clone()],
            steps: &steps[jobs.clone()],
            vals: &mut vals[jobs.clone()],
            inputs: &mut lanes.inputs,
            out: &mut lanes.digests,
        };
        lanes::run(&mut kernel, &steps[jobs]);
    }
}

/// Lane state for [chains]: each lane's input is `PK.seed || ADRS || M`.
struct Blake3Lanes<'a> {
    pk_seed: &'a [u8],
    adrs: &'a [Adrs],
    steps: &'a [u8],
    vals: &'a mut [[u8; MAX_N]],
    inputs: &'a mut [[u8; MAX_SIMD_INPUT]; 16],
    out: &'a mut [[u8; 32]; 16],
}

impl LaneKernel for Blake3Lanes<'_> {
    fn lanes(&self) -> usize {
        16
    }

    fn load(&mut self, lane: usize, job: usize) -> u32 {
        let n = self.pk_seed.len();
        let input = &mut self.inputs[lane];
        input[..n].copy_from_slice(self.pk_seed);
        input[n..n + ADRS_LEN].copy_from_slice(self.adrs[job].as_bytes());
        input[n + ADRS_LEN..2 * n + ADRS_LEN].copy_from_slice(&self.vals[job][..n]);
        u32::from(self.steps[job])
    }

    fn save(&mut self, lane: usize, job: usize) {
        let n = self.pk_seed.len();
        self.vals[job][..n].copy_from_slice(&self.out[lane][..n]);
    }

    fn advance(&mut self, lane: usize, _: usize) {
        let n = self.pk_seed.len();
        let input = &mut self.inputs[lane];
        input[n + ADRS_LEN..2 * n + ADRS_LEN].copy_from_slice(&self.out[lane][..n]);
        let hash = &mut input[n + 28..n + ADRS_LEN];
        let next = u32::from_be_bytes((&*hash).try_into().unwrap()).wrapping_add(1);
        hash.copy_from_slice(&next.to_be_bytes());
    }

    fn step(&mut self) {
        hash_many_equal(self.inputs, 16, 2 * self.pk_seed.len() + ADRS_LEN, self.out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography_blake3::{Hasher, hash};
    use commonware_invariants::minifuzz;

    /// Compare complete and partial input groups with independent BLAKE3 digests.
    #[test]
    fn hash_many_matches_blake3() {
        // Vary the input length across the one-block and two-block cases.
        for in_len in [16usize, 64, 80, 96, 128] {
            let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
            for (lane, row) in inputs.iter_mut().enumerate() {
                for (j, byte) in row[..in_len].iter_mut().enumerate() {
                    *byte = ((lane * 37 + j * 13 + in_len) & 0xff) as u8;
                }
            }

            // Compare each lane with an independent hash of its active bytes.
            let mut outputs = [[0u8; 32]; 16];
            hash_many_equal(&inputs, 16, in_len, &mut outputs);
            for lane in 0..16 {
                let expected = hash(&inputs[lane][..in_len]);
                assert_eq!(&outputs[lane], expected.as_bytes());
            }
        }
    }

    /// A batch must reproduce both the final hash and the last address of each scalar chain.
    #[test]
    fn chain_batch_matches_scalar() {
        // Give every chain a distinct address and starting value at each node width.
        for n in [16usize, 24, 32] {
            let pk_seed = [0x5Au8; 32];
            let mut adrs_list = [Adrs::default(); 16];
            let mut init_vals = [[0u8; MAX_N]; 16];
            for lane in 0..16 {
                adrs_list[lane].set_chain_address(lane as u32);
                adrs_list[lane].set_key_pair_address(7);
                for (j, byte) in init_vals[lane].iter_mut().enumerate().take(n) {
                    *byte = (lane * 17 + j + n) as u8;
                }
            }

            // Start at step two to exercise a nonzero hash address.
            let mut lanes = Lanes {
                vals: init_vals,
                ..Lanes::BLANK
            };
            let mut simd_adrs = adrs_list;
            f_chain_batch(&pk_seed[..n], &mut simd_adrs, 16, 2, 13, n, &mut lanes);

            // Replay each chain with scalar hashes to check its final address and value.
            for lane in 0..16 {
                let mut cur = [0u8; MAX_N];
                cur[..n].copy_from_slice(&init_vals[lane][..n]);
                let mut a = adrs_list[lane];
                for s in 2..15u32 {
                    a.set_hash_address(s);
                    let mut h = Hasher::new();
                    h.update(&pk_seed[..n]);
                    h.update(a.as_bytes());
                    h.update(&cur[..n]);
                    cur[..n].copy_from_slice(&h.finalize().as_bytes()[..n]);
                }
                assert_eq!(&lanes.vals[lane][..n], &cur[..n]);
                assert_eq!(simd_adrs[lane], a);
            }
        }
    }

    /// Vary the input length and number of jobs across partial and full batches.
    #[test]
    fn minifuzz_blake3_batch() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                // Compare the active prefix of a random batch with independent BLAKE3 hashes.
                let count = u.int_in_range(1usize..=16)?;
                let in_len = u.int_in_range(1usize..=MAX_SIMD_INPUT)?;
                let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
                for row in inputs.iter_mut().take(count) {
                    u.fill_buffer(&mut row[..in_len])?;
                }
                let mut got = [[0u8; 32]; 16];
                hash_many_equal(&inputs, count, in_len, &mut got);
                for lane in 0..count {
                    assert_eq!(&got[lane], hash(&inputs[lane][..in_len]).as_bytes());
                }

                // Reuse the batch width for chains with arbitrary addresses and starting values.
                let n = *u.choose(&[16usize, 24, 32])?;
                let mut pk_seed = [0u8; MAX_N];
                u.fill_buffer(&mut pk_seed[..n])?;
                let mut adrs_list = [Adrs::default(); 16];
                let mut vals = [[0u8; MAX_N]; 16];
                for lane in 0..count {
                    adrs_list[lane].set_chain_address(u.int_in_range(0u32..=63)?);
                    adrs_list[lane].set_key_pair_address(u.int_in_range(0u32..=15)?);
                    u.fill_buffer(&mut vals[lane][..n])?;
                }
                let start_step = u.int_in_range(0u32..=15)?;
                let steps = u.int_in_range(0u32..=8)?;
                let mut lanes = Lanes {
                    vals,
                    ..Lanes::BLANK
                };
                let mut got_adrs = adrs_list;
                f_chain_batch(
                    &pk_seed[..n],
                    &mut got_adrs,
                    count,
                    start_step,
                    steps,
                    n,
                    &mut lanes,
                );

                // Recompute each active chain, including the case with no steps.
                for lane in 0..count {
                    let mut cur = [0u8; MAX_N];
                    cur[..n].copy_from_slice(&vals[lane][..n]);
                    let mut a = adrs_list[lane];
                    for s in start_step..start_step + steps {
                        a.set_hash_address(s);
                        let mut h = Hasher::new();
                        h.update(&pk_seed[..n]);
                        h.update(a.as_bytes());
                        h.update(&cur[..n]);
                        cur[..n].copy_from_slice(&h.finalize().as_bytes()[..n]);
                    }
                    assert_eq!(&lanes.vals[lane][..n], &cur[..n]);
                }
                Ok(())
            });
    }
}

//! Multi-lane single-chunk BLAKE3 compression built on `commonware-simd` for SLH-DSA
//! internal WOTS+, FORS, and XMSS hashing.
//!
//! All inputs handled by these kernels are at most 128 bytes (2 blocks, 1 BLAKE3 chunk) and
//! produce up to 32 bytes of output, matching `blake3::Hasher::finalize_xof` bit-for-bit.

use super::{ADRS_LEN, Adrs, MAX_N};
use commonware_simd::{ArmV9, Operation, Simd, dispatch};

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const FLAG_CHUNK_START: u32 = 1;
const FLAG_CHUNK_END: u32 = 2;
const FLAG_ROOT: u32 = 8;

const SCHED: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

/// Maximum input length handled by the SIMD multi-lane kernel (2 blocks = 128 bytes).
pub(super) const MAX_SIMD_INPUT: usize = 128;

/// Maximum `u32` lane width supported across all `commonware-simd` backends
/// (`U8_LANES <= 64` implies `U32_LANES <= 16`).
const MAX_LANES: usize = 16;

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn g_portable<S: Simd>(
    simd: S,
    v: &mut [S::U32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: S::U32,
    my: S::U32,
) {
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), mx);
    v[d] = simd.u32_rotate_right::<16>(simd.u32_xor(v[d], v[a]));
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_rotate_right::<12>(simd.u32_xor(v[b], v[c]));
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), my);
    v[d] = simd.u32_rotate_right::<8>(simd.u32_xor(v[d], v[a]));
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_rotate_right::<7>(simd.u32_xor(v[b], v[c]));
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn g_arm_v9<S: ArmV9>(
    simd: S,
    v: &mut [S::U32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: S::U32,
    my: S::U32,
) {
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), mx);
    v[d] = simd.u32_xor_rotate_right::<16>(v[d], v[a]);
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_xor_rotate_right::<12>(v[b], v[c]);
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), my);
    v[d] = simd.u32_xor_rotate_right::<8>(v[d], v[a]);
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_xor_rotate_right::<7>(v[b], v[c]);
}

#[inline(always)]
fn compress_portable<S: Simd>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 8],
    m: &[S::U32; 16],
    blk_len: u32,
    flags: u32,
) {
    let zero = simd.u32_splat(0);
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        iv[0],
        iv[1],
        iv[2],
        iv[3],
        zero,
        zero,
        simd.u32_splat(blk_len),
        simd.u32_splat(flags),
    ];

    for s in &SCHED {
        g_portable(simd, &mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g_portable(simd, &mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g_portable(simd, &mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g_portable(simd, &mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g_portable(simd, &mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g_portable(simd, &mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g_portable(simd, &mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g_portable(simd, &mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn compress_arm_v9<S: ArmV9>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 8],
    m: &[S::U32; 16],
    blk_len: u32,
    flags: u32,
) {
    let zero = simd.u32_splat(0);
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        iv[0],
        iv[1],
        iv[2],
        iv[3],
        zero,
        zero,
        simd.u32_splat(blk_len),
        simd.u32_splat(flags),
    ];

    for s in &SCHED {
        g_arm_v9(simd, &mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g_arm_v9(simd, &mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g_arm_v9(simd, &mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g_arm_v9(simd, &mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g_arm_v9(simd, &mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g_arm_v9(simd, &mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g_arm_v9(simd, &mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g_arm_v9(simd, &mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn load_block<S: Simd>(
    simd: S,
    inputs: &[[u8; MAX_SIMD_INPUT]; 16],
    base: usize,
    active: usize,
    off: usize,
    blk_len: usize,
) -> [S::U32; 16] {
    let mut mw = [[0u32; MAX_LANES]; 16];
    for lane in 0..active {
        let mut block = [0u8; 64];
        block[..blk_len].copy_from_slice(&inputs[base + lane][off..off + blk_len]);
        for w in 0..16 {
            mw[w][lane] = u32::from_le_bytes([
                block[w * 4],
                block[w * 4 + 1],
                block[w * 4 + 2],
                block[w * 4 + 3],
            ]);
        }
    }
    let mut m = [simd.u32_splat(0); 16];
    for w in 0..16 {
        m[w] = simd.u32_load(&mw[w]);
    }
    m
}

#[inline(always)]
fn store_outputs<S: Simd>(
    simd: S,
    cv: &[S::U32; 8],
    outputs: &mut [[u8; 32]; 16],
    base: usize,
    active: usize,
) {
    let mut out_words = [[0u32; MAX_LANES]; 8];
    for w in 0..8 {
        simd.u32_store(cv[w], &mut out_words[w]);
    }
    for lane in 0..active {
        for w in 0..8 {
            outputs[base + lane][w * 4..w * 4 + 4]
                .copy_from_slice(&out_words[w][lane].to_le_bytes());
        }
    }
}

struct HashManyOp<'a> {
    inputs: &'a [[u8; MAX_SIMD_INPUT]; 16],
    count: usize,
    in_len: usize,
    outputs: &'a mut [[u8; 32]; 16],
}

impl<S: Simd> Operation<S> for HashManyOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let mut iv = [simd.u32_splat(0); 8];
        for i in 0..8 {
            iv[i] = simd.u32_splat(BLAKE3_IV[i]);
        }
        let num_blocks = if self.in_len <= 64 { 1 } else { 2 };
        let lanes = S::U32_LANES;

        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut cv = iv;
            for blk in 0..num_blocks {
                let off = blk * 64;
                let blk_len = (self.in_len - off).min(64);
                let mut flags = 0u32;
                if blk == 0 {
                    flags |= FLAG_CHUNK_START;
                }
                if blk + 1 == num_blocks {
                    flags |= FLAG_CHUNK_END | FLAG_ROOT;
                }
                let m = load_block(simd, self.inputs, base, active, off, blk_len);
                compress_portable(simd, &mut cv, &iv, &m, blk_len as u32, flags);
            }
            store_outputs(simd, &cv, self.outputs, base, active);
            base += lanes;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let mut iv = [simd.u32_splat(0); 8];
        for i in 0..8 {
            iv[i] = simd.u32_splat(BLAKE3_IV[i]);
        }
        let num_blocks = if self.in_len <= 64 { 1 } else { 2 };
        let lanes = S::U32_LANES;

        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut cv = iv;
            for blk in 0..num_blocks {
                let off = blk * 64;
                let blk_len = (self.in_len - off).min(64);
                let mut flags = 0u32;
                if blk == 0 {
                    flags |= FLAG_CHUNK_START;
                }
                if blk + 1 == num_blocks {
                    flags |= FLAG_CHUNK_END | FLAG_ROOT;
                }
                let m = load_block(simd, self.inputs, base, active, off, blk_len);
                compress_arm_v9(simd, &mut cv, &iv, &m, blk_len as u32, flags);
            }
            store_outputs(simd, &cv, self.outputs, base, active);
            base += lanes;
        }
    }
}

/// Fused single-block WOTS+ chain advancement for `n = 16` (`in_len = 64`).
///
/// For `n = 16`, `PK.seed (16 B) || ADRS (32 B) || val (16 B)` fills one 64-byte BLAKE3
/// block: `m[0..11]` stay constant across all steps, `m[11]` is the big-endian hash address,
/// and `m[12..16]` are fed directly from `cv[0..4]` of the preceding step in registers.
struct Chain16Op<'a> {
    pk_seed: &'a [u8],
    adrs_list: &'a [Adrs; 16],
    count: usize,
    vals: &'a mut [[u8; MAX_N]; 16],
    start_step: u32,
    steps: u32,
}

impl<S: Simd> Operation<S> for Chain16Op<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let mut iv = [simd.u32_splat(0); 8];
        for i in 0..8 {
            iv[i] = simd.u32_splat(BLAKE3_IV[i]);
        }
        let flags = FLAG_CHUNK_START | FLAG_CHUNK_END | FLAG_ROOT;
        let mut pk_words = [simd.u32_splat(0); 4];
        for w in 0..4 {
            pk_words[w] = simd.u32_splat(u32::from_le_bytes(
                self.pk_seed[w * 4..w * 4 + 4].try_into().unwrap(),
            ));
        }
        let lanes = S::U32_LANES;

        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut m = [simd.u32_splat(0); 16];
            m[..4].copy_from_slice(&pk_words);

            // ADRS[0..28] -> words 4..11 (constant across steps).
            let mut adrs_w = [[0u32; MAX_LANES]; 7];
            let mut val_w = [[0u32; MAX_LANES]; 4];
            for lane in 0..active {
                let ab = self.adrs_list[base + lane].as_bytes();
                for w in 0..7 {
                    adrs_w[w][lane] = u32::from_le_bytes(ab[w * 4..w * 4 + 4].try_into().unwrap());
                }
                let vb = &self.vals[base + lane][..16];
                for w in 0..4 {
                    val_w[w][lane] = u32::from_le_bytes(vb[w * 4..w * 4 + 4].try_into().unwrap());
                }
            }
            for w in 0..7 {
                m[4 + w] = simd.u32_load(&adrs_w[w]);
            }
            for w in 0..4 {
                m[12 + w] = simd.u32_load(&val_w[w]);
            }

            for s in 0..self.steps {
                // Big-endian hash_address occupies bytes 28..32 of ADRS -> word 11 as LE u32.
                m[11] = simd.u32_splat((self.start_step + s).swap_bytes());
                let mut cv = iv;
                compress_portable(simd, &mut cv, &iv, &m, 64, flags);
                m[12] = cv[0];
                m[13] = cv[1];
                m[14] = cv[2];
                m[15] = cv[3];
            }

            for w in 0..4 {
                simd.u32_store(m[12 + w], &mut val_w[w]);
            }
            for lane in 0..active {
                for w in 0..4 {
                    self.vals[base + lane][w * 4..w * 4 + 4]
                        .copy_from_slice(&val_w[w][lane].to_le_bytes());
                }
            }
            base += lanes;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let mut iv = [simd.u32_splat(0); 8];
        for i in 0..8 {
            iv[i] = simd.u32_splat(BLAKE3_IV[i]);
        }
        let flags = FLAG_CHUNK_START | FLAG_CHUNK_END | FLAG_ROOT;
        let mut pk_words = [simd.u32_splat(0); 4];
        for w in 0..4 {
            pk_words[w] = simd.u32_splat(u32::from_le_bytes(
                self.pk_seed[w * 4..w * 4 + 4].try_into().unwrap(),
            ));
        }
        let lanes = S::U32_LANES;

        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut m = [simd.u32_splat(0); 16];
            m[..4].copy_from_slice(&pk_words);

            let mut adrs_w = [[0u32; MAX_LANES]; 7];
            let mut val_w = [[0u32; MAX_LANES]; 4];
            for lane in 0..active {
                let ab = self.adrs_list[base + lane].as_bytes();
                for w in 0..7 {
                    adrs_w[w][lane] = u32::from_le_bytes(ab[w * 4..w * 4 + 4].try_into().unwrap());
                }
                let vb = &self.vals[base + lane][..16];
                for w in 0..4 {
                    val_w[w][lane] = u32::from_le_bytes(vb[w * 4..w * 4 + 4].try_into().unwrap());
                }
            }
            for w in 0..7 {
                m[4 + w] = simd.u32_load(&adrs_w[w]);
            }
            for w in 0..4 {
                m[12 + w] = simd.u32_load(&val_w[w]);
            }

            for s in 0..self.steps {
                m[11] = simd.u32_splat((self.start_step + s).swap_bytes());
                let mut cv = iv;
                compress_arm_v9(simd, &mut cv, &iv, &m, 64, flags);
                m[12] = cv[0];
                m[13] = cv[1];
                m[14] = cv[2];
                m[15] = cv[3];
            }

            for w in 0..4 {
                simd.u32_store(m[12 + w], &mut val_w[w]);
            }
            for lane in 0..active {
                for w in 0..4 {
                    self.vals[base + lane][w * 4..w * 4 + 4]
                        .copy_from_slice(&val_w[w][lane].to_le_bytes());
                }
            }
            base += lanes;
        }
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
    dispatch(HashManyOp {
        inputs,
        count,
        in_len,
        outputs,
    });
}

/// Advances `count <= 16` BLAKE3 WOTS+ chains by `steps` steps in parallel.
///
/// For `n = 16`, runs the fused single-block register-resident loop. For `n = 24` or `n = 32`
/// (2 blocks per step), batches each step through `hash_many_equal`.
#[inline]
pub(super) fn f_chain_batch(
    pk_seed: &[u8],
    adrs_list: &mut [Adrs; 16],
    count: usize,
    vals: &mut [[u8; MAX_N]; 16],
    start_step: u32,
    steps: u32,
    n: usize,
) {
    if count == 0 || steps == 0 {
        return;
    }

    if n == 16 {
        dispatch(Chain16Op {
            pk_seed,
            adrs_list,
            count,
            vals,
            start_step,
            steps,
        });
        for adrs in adrs_list.iter_mut().take(count) {
            adrs.set_hash_address(start_step + steps - 1);
        }
        return;
    }

    let in_len = n + ADRS_LEN + n;
    let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
    for lane in 0..count {
        inputs[lane][..n].copy_from_slice(&pk_seed[..n]);
        inputs[lane][n..n + ADRS_LEN].copy_from_slice(adrs_list[lane].as_bytes());
        inputs[lane][n + ADRS_LEN..in_len].copy_from_slice(&vals[lane][..n]);
    }
    let mut simd_out = [[0u8; 32]; 16];

    for s in 0..steps {
        let hash_be = (start_step + s).to_be_bytes();
        for row in inputs.iter_mut().take(count) {
            row[n + 28..n + 32].copy_from_slice(&hash_be);
        }
        hash_many_equal(&inputs, count, in_len, &mut simd_out);
        for lane in 0..count {
            inputs[lane][n + ADRS_LEN..in_len].copy_from_slice(&simd_out[lane][..n]);
        }
    }

    for lane in 0..count {
        adrs_list[lane].set_hash_address(start_step + steps - 1);
        vals[lane][..n].copy_from_slice(&inputs[lane][n + ADRS_LEN..in_len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends;
    use commonware_invariants::minifuzz;

    struct RunHashMany<'a> {
        inputs: &'a [[u8; MAX_SIMD_INPUT]; 16],
        count: usize,
        in_len: usize,
    }

    impl<S: Simd> Operation<S> for &RunHashMany<'_> {
        type Output = [[u8; 32]; 16];

        fn portable(self, simd: S) -> Self::Output {
            let mut outputs = [[0u8; 32]; 16];
            simd.execute(HashManyOp {
                inputs: self.inputs,
                count: self.count,
                in_len: self.in_len,
                outputs: &mut outputs,
            });
            outputs
        }
    }

    struct RunChain16<'a> {
        pk_seed: &'a [u8; 16],
        adrs_list: &'a [Adrs; 16],
        count: usize,
        vals: &'a [[u8; MAX_N]; 16],
        start_step: u32,
        steps: u32,
    }

    impl<S: Simd> Operation<S> for &RunChain16<'_> {
        type Output = [[u8; MAX_N]; 16];

        fn portable(self, simd: S) -> Self::Output {
            let mut vals = *self.vals;
            simd.execute(Chain16Op {
                pk_seed: self.pk_seed,
                adrs_list: self.adrs_list,
                count: self.count,
                vals: &mut vals,
                start_step: self.start_step,
                steps: self.steps,
            });
            vals
        }
    }

    #[test]
    fn hash_many_matches_blake3_and_all_simd_profiles() {
        for in_len in [16usize, 64, 80, 96, 128] {
            let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
            for (lane, row) in inputs.iter_mut().enumerate() {
                for (j, byte) in row[..in_len].iter_mut().enumerate() {
                    *byte = ((lane * 37 + j * 13 + in_len) & 0xff) as u8;
                }
            }

            let outputs = backends::run!(&RunHashMany {
                inputs: &inputs,
                count: 16,
                in_len,
            });
            for lane in 0..16 {
                let expected = blake3::hash(&inputs[lane][..in_len]);
                assert_eq!(&outputs[lane], expected.as_bytes());
            }
        }
    }

    #[test]
    fn chain16_matches_scalar_and_all_simd_profiles() {
        let pk_seed = [0x5Au8; 16];
        let mut adrs_list = [Adrs::default(); 16];
        let mut init_vals = [[0u8; MAX_N]; 16];
        for lane in 0..16 {
            adrs_list[lane].set_chain_address(lane as u32);
            adrs_list[lane].set_key_pair_address(7);
            for (j, byte) in init_vals[lane].iter_mut().enumerate().take(16) {
                *byte = (lane * 17 + j) as u8;
            }
        }

        let got = backends::run!(&RunChain16 {
            pk_seed: &pk_seed,
            adrs_list: &adrs_list,
            count: 16,
            vals: &init_vals,
            start_step: 2,
            steps: 13,
        });

        let mut simd_vals = init_vals;
        let mut simd_adrs = adrs_list;
        f_chain_batch(&pk_seed, &mut simd_adrs, 16, &mut simd_vals, 2, 13, 16);
        assert_eq!(got, simd_vals);

        for lane in 0..16 {
            let mut cur = [0u8; 16];
            cur.copy_from_slice(&init_vals[lane][..16]);
            let mut a = adrs_list[lane];
            for s in 2..15u32 {
                a.set_hash_address(s);
                let mut h = blake3::Hasher::new();
                h.update(&pk_seed);
                h.update(a.as_bytes());
                h.update(&cur);
                cur.copy_from_slice(&h.finalize().as_bytes()[..16]);
            }
            assert_eq!(&got[lane][..16], &cur);
            assert_eq!(simd_adrs[lane], a);
        }
    }

    #[test]
    fn minifuzz_blake3_simd() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                let count = u.int_in_range(1usize..=16)?;
                let in_len = u.int_in_range(1usize..=MAX_SIMD_INPUT)?;
                let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
                for row in inputs.iter_mut().take(count) {
                    u.fill_buffer(&mut row[..in_len])?;
                }
                let got = backends::run!(&RunHashMany {
                    inputs: &inputs,
                    count,
                    in_len,
                });
                for lane in 0..count {
                    assert_eq!(&got[lane], blake3::hash(&inputs[lane][..in_len]).as_bytes());
                }

                let mut pk_seed = [0u8; 16];
                u.fill_buffer(&mut pk_seed)?;
                let mut adrs_list = [Adrs::default(); 16];
                let mut vals = [[0u8; MAX_N]; 16];
                for lane in 0..count {
                    adrs_list[lane].set_chain_address(u.int_in_range(0u32..=63)?);
                    adrs_list[lane].set_key_pair_address(u.int_in_range(0u32..=15)?);
                    u.fill_buffer(&mut vals[lane][..16])?;
                }
                let start_step = u.int_in_range(0u32..=15)?;
                let steps = u.int_in_range(0u32..=8)?;
                let got_chain = backends::run!(&RunChain16 {
                    pk_seed: &pk_seed,
                    adrs_list: &adrs_list,
                    count,
                    vals: &vals,
                    start_step,
                    steps,
                });
                for lane in 0..count {
                    let mut cur = [0u8; 16];
                    cur.copy_from_slice(&vals[lane][..16]);
                    let mut a = adrs_list[lane];
                    for s in start_step..start_step + steps {
                        a.set_hash_address(s);
                        let mut h = blake3::Hasher::new();
                        h.update(&pk_seed);
                        h.update(a.as_bytes());
                        h.update(&cur);
                        cur.copy_from_slice(&h.finalize().as_bytes()[..16]);
                    }
                    assert_eq!(&got_chain[lane][..16], &cur);
                }
                Ok(())
            });
    }
}

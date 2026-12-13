//! Multi-lane single-rate SHAKE256 permutation built on `commonware-simd` for FIPS 205
//! SHAKE internal `PRF` and `F` calls.
//!
//! Every FIPS 205 SHAKE `PRF` and `F` call absorbs `PK.seed (n) || ADRS (32) || M (n)`,
//! which is 64, 80, or 96 bytes — always strictly smaller than the 136-byte SHAKE256 rate — and
//! squeezes `n <= 32` bytes. Thus each call is a single `Keccak-f[1600]` permutation.

use super::{ADRS_LEN, Adrs, MAX_N};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};

const RATE_BYTES: usize = 136;
const MAX_U64_LANES: usize = 8;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

macro_rules! keccak_f1600 {
    ($simd:expr, $a:expr, $xor_rotl:ident, $chi:ident) => {{
        for &rc in &RC {
            // Theta
            let c0 = $simd.u64_xor3($simd.u64_xor3($a[0], $a[5], $a[10]), $a[15], $a[20]);
            let c1 = $simd.u64_xor3($simd.u64_xor3($a[1], $a[6], $a[11]), $a[16], $a[21]);
            let c2 = $simd.u64_xor3($simd.u64_xor3($a[2], $a[7], $a[12]), $a[17], $a[22]);
            let c3 = $simd.u64_xor3($simd.u64_xor3($a[3], $a[8], $a[13]), $a[18], $a[23]);
            let c4 = $simd.u64_xor3($simd.u64_xor3($a[4], $a[9], $a[14]), $a[19], $a[24]);

            let d0 = $simd.u64_xor(c4, $simd.u64_rotate_left::<1>(c1));
            let d1 = $simd.u64_xor(c0, $simd.u64_rotate_left::<1>(c2));
            let d2 = $simd.u64_xor(c1, $simd.u64_rotate_left::<1>(c3));
            let d3 = $simd.u64_xor(c2, $simd.u64_rotate_left::<1>(c4));
            let d4 = $simd.u64_xor(c3, $simd.u64_rotate_left::<1>(c0));

            // Rho and Pi
            let mut b = [$a[0]; 25];
            b[0] = $simd.u64_xor($a[0], d0);
            b[10] = $xor_rotl!($simd, $a[1], d1, 1);
            b[20] = $xor_rotl!($simd, $a[2], d2, 62);
            b[5] = $xor_rotl!($simd, $a[3], d3, 28);
            b[15] = $xor_rotl!($simd, $a[4], d4, 27);

            b[16] = $xor_rotl!($simd, $a[5], d0, 36);
            b[1] = $xor_rotl!($simd, $a[6], d1, 44);
            b[11] = $xor_rotl!($simd, $a[7], d2, 6);
            b[21] = $xor_rotl!($simd, $a[8], d3, 55);
            b[6] = $xor_rotl!($simd, $a[9], d4, 20);

            b[7] = $xor_rotl!($simd, $a[10], d0, 3);
            b[17] = $xor_rotl!($simd, $a[11], d1, 10);
            b[2] = $xor_rotl!($simd, $a[12], d2, 43);
            b[12] = $xor_rotl!($simd, $a[13], d3, 25);
            b[22] = $xor_rotl!($simd, $a[14], d4, 39);

            b[23] = $xor_rotl!($simd, $a[15], d0, 41);
            b[8] = $xor_rotl!($simd, $a[16], d1, 45);
            b[18] = $xor_rotl!($simd, $a[17], d2, 15);
            b[3] = $xor_rotl!($simd, $a[18], d3, 21);
            b[13] = $xor_rotl!($simd, $a[19], d4, 8);

            b[14] = $xor_rotl!($simd, $a[20], d0, 18);
            b[24] = $xor_rotl!($simd, $a[21], d1, 2);
            b[9] = $xor_rotl!($simd, $a[22], d2, 61);
            b[19] = $xor_rotl!($simd, $a[23], d3, 56);
            b[4] = $xor_rotl!($simd, $a[24], d4, 14);

            // Chi
            for row in 0..5 {
                let r = row * 5;
                $a[r] = $chi!($simd, b[r], b[r + 1], b[r + 2]);
                $a[r + 1] = $chi!($simd, b[r + 1], b[r + 2], b[r + 3]);
                $a[r + 2] = $chi!($simd, b[r + 2], b[r + 3], b[r + 4]);
                $a[r + 3] = $chi!($simd, b[r + 3], b[r + 4], b[r]);
                $a[r + 4] = $chi!($simd, b[r + 4], b[r], b[r + 1]);
            }

            // Iota
            $a[0] = $simd.u64_xor($a[0], $simd.u64_splat(rc));
        }
    }};
}

macro_rules! xor_rotl_portable {
    ($simd:expr, $x:expr, $d:expr, $r:expr) => {
        $simd.u64_rotate_left::<$r>($simd.u64_xor($x, $d))
    };
}

macro_rules! xor_rotl_arm_v9 {
    ($simd:expr, $x:expr, $d:expr, $r:expr) => {
        $simd.u64_xor_rotate_right::<{ 64 - $r }>($x, $d)
    };
}

macro_rules! chi_portable {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u64_xor($x, $simd.u64_andnot($z, $y))
    };
}

macro_rules! chi_x86_v4c {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        // VPTERNLOGQ truth table for a ^ (!b & c):
        // (a,b,c) -> bit index 4a + 2b + c:
        // 000:0, 001:1, 010:0, 011:0, 100:1, 101:0, 110:1, 111:1 -> 0b1101_0010 = 0xD2.
        $simd.u64_ternary::<0xD2>($x, $y, $z)
    };
}

macro_rules! chi_arm_v9 {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u64_bcax($x, $z, $y)
    };
}

#[inline(always)]
fn load_state<S: Simd>(
    simd: S,
    blocks: &[[u8; RATE_BYTES]; 16],
    base: usize,
    active: usize,
) -> [S::U64; 25] {
    let mut state = [simd.u64_splat(0); 25];
    let mut words = [[0u64; MAX_U64_LANES]; 17];
    for lane in 0..active {
        let blk = &blocks[base + lane];
        for w in 0..17 {
            words[w][lane] = u64::from_le_bytes(blk[w * 8..w * 8 + 8].try_into().unwrap());
        }
    }
    for w in 0..17 {
        state[w] = simd.u64_load(&words[w]);
    }
    state
}

#[inline(always)]
fn store_outputs<S: Simd>(
    simd: S,
    state: &[S::U64; 25],
    outputs: &mut [[u8; MAX_N]; 16],
    base: usize,
    active: usize,
    n: usize,
) {
    let out_words = n / 8;
    let mut ow = [[0u64; MAX_U64_LANES]; 4];
    for w in 0..out_words {
        simd.u64_store(state[w], &mut ow[w]);
    }
    for lane in 0..active {
        for w in 0..out_words {
            outputs[base + lane][w * 8..w * 8 + 8].copy_from_slice(&ow[w][lane].to_le_bytes());
        }
    }
}

struct Shake256BatchOp<'a> {
    blocks: &'a [[u8; RATE_BYTES]; 16],
    count: usize,
    n: usize,
    outputs: &'a mut [[u8; MAX_N]; 16],
}

impl<S: Simd> Operation<S> for Shake256BatchOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let lanes = S::U64_LANES;
        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut state = load_state(simd, self.blocks, base, active);
            keccak_f1600!(simd, state, xor_rotl_portable, chi_portable);
            store_outputs(simd, &state, self.outputs, base, active, self.n);
            base += lanes;
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let lanes = S::U64_LANES;
        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut state = load_state(simd, self.blocks, base, active);
            keccak_f1600!(simd, state, xor_rotl_portable, chi_x86_v4c);
            store_outputs(simd, &state, self.outputs, base, active, self.n);
            base += lanes;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let lanes = S::U64_LANES;
        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut state = load_state(simd, self.blocks, base, active);
            keccak_f1600!(simd, state, xor_rotl_arm_v9, chi_arm_v9);
            store_outputs(simd, &state, self.outputs, base, active, self.n);
            base += lanes;
        }
    }
}

/// Evaluates `SHAKE256(PK.seed || ADRS || M)[..n]` on `count <= 16` lanes in parallel.
#[inline]
pub(super) fn hash_batch(
    pk_seed: &[u8],
    adrs_list: &[Adrs; 16],
    count: usize,
    inputs: &[[u8; MAX_N]; 16],
    n: usize,
    outputs: &mut [[u8; MAX_N]; 16],
) {
    if count == 0 {
        return;
    }
    let in_len = n + ADRS_LEN + n;
    debug_assert!(in_len < RATE_BYTES);

    let mut blocks = [[0u8; RATE_BYTES]; 16];
    for lane in 0..count {
        blocks[lane][..n].copy_from_slice(&pk_seed[..n]);
        blocks[lane][n..n + ADRS_LEN].copy_from_slice(adrs_list[lane].as_bytes());
        blocks[lane][n + ADRS_LEN..in_len].copy_from_slice(&inputs[lane][..n]);
        blocks[lane][in_len] = 0x1f;
        blocks[lane][RATE_BYTES - 1] |= 0x80;
    }

    dispatch(Shake256BatchOp {
        blocks: &blocks,
        count,
        n,
        outputs,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends;
    use commonware_invariants::minifuzz;
    use sha3::{
        Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader as _},
    };

    struct RunShake256Batch<'a> {
        blocks: &'a [[u8; RATE_BYTES]; 16],
        count: usize,
        n: usize,
    }

    impl<S: Simd> Operation<S> for &RunShake256Batch<'_> {
        type Output = [[u8; MAX_N]; 16];

        fn portable(self, simd: S) -> Self::Output {
            let mut outputs = [[0u8; MAX_N]; 16];
            simd.execute(Shake256BatchOp {
                blocks: self.blocks,
                count: self.count,
                n: self.n,
                outputs: &mut outputs,
            });
            outputs
        }
    }

    #[test]
    fn shake256_batch_matches_scalar_and_all_simd_profiles() {
        for n in [16usize, 24, 32] {
            let pk_seed = [0x33u8; 32];
            let mut adrs_list = [Adrs::default(); 16];
            let mut inputs = [[0u8; MAX_N]; 16];
            for lane in 0..16 {
                adrs_list[lane].set_chain_address(lane as u32);
                adrs_list[lane].set_hash_address(lane as u32 + 5);
                for (j, byte) in inputs[lane].iter_mut().enumerate().take(n) {
                    *byte = ((lane * 41 + j * 11 + n) & 0xff) as u8;
                }
            }

            let in_len = n + ADRS_LEN + n;
            let mut blocks = [[0u8; RATE_BYTES]; 16];
            for lane in 0..16 {
                blocks[lane][..n].copy_from_slice(&pk_seed[..n]);
                blocks[lane][n..n + ADRS_LEN].copy_from_slice(adrs_list[lane].as_bytes());
                blocks[lane][n + ADRS_LEN..in_len].copy_from_slice(&inputs[lane][..n]);
                blocks[lane][in_len] = 0x1f;
                blocks[lane][RATE_BYTES - 1] |= 0x80;
            }

            let outputs = backends::run!(&RunShake256Batch {
                blocks: &blocks,
                count: 16,
                n,
            });

            let mut api_out = [[0u8; MAX_N]; 16];
            hash_batch(&pk_seed, &adrs_list, 16, &inputs, n, &mut api_out);
            assert_eq!(outputs, api_out);

            for lane in 0..16 {
                let mut h = Shake256::default();
                h.update(&pk_seed[..n]);
                h.update(adrs_list[lane].as_bytes());
                h.update(&inputs[lane][..n]);
                let mut expected = [0u8; MAX_N];
                h.finalize_xof().read(&mut expected[..n]);
                assert_eq!(&outputs[lane][..n], &expected[..n]);
            }
        }
    }

    #[test]
    fn minifuzz_shake256_batch() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                let n = *u.choose(&[16usize, 24, 32])?;
                let count = u.int_in_range(1usize..=16)?;
                let mut pk_seed = [0u8; 32];
                u.fill_buffer(&mut pk_seed[..n])?;
                let mut adrs_list = [Adrs::default(); 16];
                let mut inputs = [[0u8; MAX_N]; 16];
                let in_len = n + ADRS_LEN + n;
                let mut blocks = [[0u8; RATE_BYTES]; 16];
                for lane in 0..count {
                    adrs_list[lane].set_chain_address(u.int_in_range(0u32..=63)?);
                    adrs_list[lane].set_hash_address(u.int_in_range(0u32..=15)?);
                    u.fill_buffer(&mut inputs[lane][..n])?;
                    blocks[lane][..n].copy_from_slice(&pk_seed[..n]);
                    blocks[lane][n..n + ADRS_LEN].copy_from_slice(adrs_list[lane].as_bytes());
                    blocks[lane][n + ADRS_LEN..in_len].copy_from_slice(&inputs[lane][..n]);
                    blocks[lane][in_len] = 0x1f;
                    blocks[lane][RATE_BYTES - 1] |= 0x80;
                }
                let got = backends::run!(&RunShake256Batch {
                    blocks: &blocks,
                    count,
                    n,
                });
                for lane in 0..count {
                    let mut h = Shake256::default();
                    h.update(&pk_seed[..n]);
                    h.update(adrs_list[lane].as_bytes());
                    h.update(&inputs[lane][..n]);
                    let mut expected = [0u8; MAX_N];
                    h.finalize_xof().read(&mut expected[..n]);
                    assert_eq!(&got[lane][..n], &expected[..n]);
                }
                Ok(())
            });
    }
}

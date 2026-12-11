//! FAEST v3.0 random oracles (H0, H1, H2_0..H2_3, H3, H4, H5) over SHAKE128 / SHAKE256.
//!
//! Batched H1 leaf-tree hashing, H5 VOLE mask hashing, and H2_3 challenge grinding run through
//! multi-lane Keccak-p[1600, 24] on `commonware-simd` (8-way AVX-512, 4-way AVX2, 2-way Armv9/NEON,
//! 1-way scalar).

use super::params::{IV_SIZE, MAX_LAMBDA_BYTES, N_MASK, N_MASK_BYTES};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use sha3::{
    Shake128, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroize;

const KECCAK_WORDS: usize = 25;
const STREAMS: usize = 8;
const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;
const SHAKE_PAD: u8 = 0x1f;

const ROUND_CONSTANTS: [u64; 24] = [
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

#[inline(always)]
const fn shake_rate(lambda: usize) -> usize {
    if lambda == 128 {
        SHAKE128_RATE
    } else {
        SHAKE256_RATE
    }
}

// In-place reverse traversal of the single 24-lane rho+pi cycle using one temporary register,
// keeping peak live vectors <= 31 so all 25 lanes remain in registers without stack spills.
macro_rules! rho_pi_inplace {
    ($a:ident, $d:ident, $step:ident) => {
        $a[0] = $step!($a[0], $d[0], 0);
        let saved = $step!($a[1], $d[1], 1);
        $a[1] = $step!($a[6], $d[1], 44);
        $a[6] = $step!($a[9], $d[4], 20);
        $a[9] = $step!($a[22], $d[2], 61);
        $a[22] = $step!($a[14], $d[4], 39);
        $a[14] = $step!($a[20], $d[0], 18);
        $a[20] = $step!($a[2], $d[2], 62);
        $a[2] = $step!($a[12], $d[2], 43);
        $a[12] = $step!($a[13], $d[3], 25);
        $a[13] = $step!($a[19], $d[4], 8);
        $a[19] = $step!($a[23], $d[3], 56);
        $a[23] = $step!($a[15], $d[0], 41);
        $a[15] = $step!($a[4], $d[4], 27);
        $a[4] = $step!($a[24], $d[4], 14);
        $a[24] = $step!($a[21], $d[1], 2);
        $a[21] = $step!($a[8], $d[3], 55);
        $a[8] = $step!($a[16], $d[1], 45);
        $a[16] = $step!($a[5], $d[0], 36);
        $a[5] = $step!($a[3], $d[3], 28);
        $a[3] = $step!($a[18], $d[3], 21);
        $a[18] = $step!($a[17], $d[2], 15);
        $a[17] = $step!($a[11], $d[1], 10);
        $a[11] = $step!($a[7], $d[2], 6);
        $a[7] = $step!($a[10], $d[0], 3);
        $a[10] = saved;
    };
}

#[inline(always)]
fn keccak_round_portable<S: Simd>(simd: S, a: &mut [S::U64; KECCAK_WORDS], rc: u64) {
    let c0 = simd.u64_xor3(simd.u64_xor3(a[0], a[5], a[10]), a[15], a[20]);
    let c1 = simd.u64_xor3(simd.u64_xor3(a[1], a[6], a[11]), a[16], a[21]);
    let c2 = simd.u64_xor3(simd.u64_xor3(a[2], a[7], a[12]), a[17], a[22]);
    let c3 = simd.u64_xor3(simd.u64_xor3(a[3], a[8], a[13]), a[18], a[23]);
    let c4 = simd.u64_xor3(simd.u64_xor3(a[4], a[9], a[14]), a[19], a[24]);
    let d = [
        simd.u64_xor(c4, simd.u64_rotate_left::<1>(c1)),
        simd.u64_xor(c0, simd.u64_rotate_left::<1>(c2)),
        simd.u64_xor(c1, simd.u64_rotate_left::<1>(c3)),
        simd.u64_xor(c2, simd.u64_rotate_left::<1>(c4)),
        simd.u64_xor(c3, simd.u64_rotate_left::<1>(c0)),
    ];
    macro_rules! step_portable {
        ($x:expr, $dk:expr, 0) => {
            simd.u64_xor($x, $dk)
        };
        ($x:expr, $dk:expr, $rot:literal) => {
            simd.u64_rotate_left::<$rot>(simd.u64_xor($x, $dk))
        };
    }
    rho_pi_inplace!(a, d, step_portable);
    for row in [0usize, 5, 10, 15, 20] {
        let [r0, r1, r2, r3, r4] = [a[row], a[row + 1], a[row + 2], a[row + 3], a[row + 4]];
        a[row] = simd.u64_xor(r0, simd.u64_andnot(r2, r1));
        a[row + 1] = simd.u64_xor(r1, simd.u64_andnot(r3, r2));
        a[row + 2] = simd.u64_xor(r2, simd.u64_andnot(r4, r3));
        a[row + 3] = simd.u64_xor(r3, simd.u64_andnot(r0, r4));
        a[row + 4] = simd.u64_xor(r4, simd.u64_andnot(r1, r0));
    }
    a[0] = simd.u64_xor(a[0], simd.u64_splat(rc));
}

#[inline(always)]
fn keccak_round_x86_v4c<S: X86V4C>(simd: S, a: &mut [S::U64; KECCAK_WORDS], rc: u64) {
    let c0 = simd.u64_ternary::<0x96>(simd.u64_ternary::<0x96>(a[0], a[5], a[10]), a[15], a[20]);
    let c1 = simd.u64_ternary::<0x96>(simd.u64_ternary::<0x96>(a[1], a[6], a[11]), a[16], a[21]);
    let c2 = simd.u64_ternary::<0x96>(simd.u64_ternary::<0x96>(a[2], a[7], a[12]), a[17], a[22]);
    let c3 = simd.u64_ternary::<0x96>(simd.u64_ternary::<0x96>(a[3], a[8], a[13]), a[18], a[23]);
    let c4 = simd.u64_ternary::<0x96>(simd.u64_ternary::<0x96>(a[4], a[9], a[14]), a[19], a[24]);
    let d = [
        simd.u64_xor(c4, simd.u64_rotate_left::<1>(c1)),
        simd.u64_xor(c0, simd.u64_rotate_left::<1>(c2)),
        simd.u64_xor(c1, simd.u64_rotate_left::<1>(c3)),
        simd.u64_xor(c2, simd.u64_rotate_left::<1>(c4)),
        simd.u64_xor(c3, simd.u64_rotate_left::<1>(c0)),
    ];
    macro_rules! step_x86 {
        ($x:expr, $dk:expr, 0) => {
            simd.u64_xor($x, $dk)
        };
        ($x:expr, $dk:expr, $rot:literal) => {
            simd.u64_rotate_left::<$rot>(simd.u64_xor($x, $dk))
        };
    }
    rho_pi_inplace!(a, d, step_x86);
    for row in [0usize, 5, 10, 15, 20] {
        let [r0, r1, r2, r3, r4] = [a[row], a[row + 1], a[row + 2], a[row + 3], a[row + 4]];
        // 0xd2 = a ^ (!b & c)
        a[row] = simd.u64_ternary::<0xd2>(r0, r1, r2);
        a[row + 1] = simd.u64_ternary::<0xd2>(r1, r2, r3);
        a[row + 2] = simd.u64_ternary::<0xd2>(r2, r3, r4);
        a[row + 3] = simd.u64_ternary::<0xd2>(r3, r4, r0);
        a[row + 4] = simd.u64_ternary::<0xd2>(r4, r0, r1);
    }
    a[0] = simd.u64_xor(a[0], simd.u64_splat(rc));
}

// Compiled outside NativeArmV9::execute's +sve2 target_feature scope so LLVM does not fuse
// plain NEON EOR/BIC into single-pipe SVE2 EOR3/BCAX on Neoverse V2. Only rho uses SVE2 XAR.
#[inline(never)]
fn keccak_p1600_arm_v9_xar<S: ArmV9>(simd: S, a: &mut [S::U64; KECCAK_WORDS]) {
    for rc in ROUND_CONSTANTS {
        let c0 = simd.u64_xor(
            simd.u64_xor(simd.u64_xor(a[0], a[5]), simd.u64_xor(a[10], a[15])),
            a[20],
        );
        let c1 = simd.u64_xor(
            simd.u64_xor(simd.u64_xor(a[1], a[6]), simd.u64_xor(a[11], a[16])),
            a[21],
        );
        let c2 = simd.u64_xor(
            simd.u64_xor(simd.u64_xor(a[2], a[7]), simd.u64_xor(a[12], a[17])),
            a[22],
        );
        let c3 = simd.u64_xor(
            simd.u64_xor(simd.u64_xor(a[3], a[8]), simd.u64_xor(a[13], a[18])),
            a[23],
        );
        let c4 = simd.u64_xor(
            simd.u64_xor(simd.u64_xor(a[4], a[9]), simd.u64_xor(a[14], a[19])),
            a[24],
        );
        let d = [
            simd.u64_xor(c4, simd.u64_rotate_left::<1>(c1)),
            simd.u64_xor(c0, simd.u64_rotate_left::<1>(c2)),
            simd.u64_xor(c1, simd.u64_rotate_left::<1>(c3)),
            simd.u64_xor(c2, simd.u64_rotate_left::<1>(c4)),
            simd.u64_xor(c3, simd.u64_rotate_left::<1>(c0)),
        ];
        macro_rules! step_arm {
            ($x:expr, $dk:expr, 0) => {
                simd.u64_xor($x, $dk)
            };
            ($x:expr, $dk:expr, $rot:literal) => {
                simd.u64_xor_rotate_right::<{ 64 - $rot }>($x, $dk)
            };
        }
        rho_pi_inplace!(a, d, step_arm);
        for row in [0usize, 5, 10, 15, 20] {
            let [r0, r1, r2, r3, r4] = [a[row], a[row + 1], a[row + 2], a[row + 3], a[row + 4]];
            a[row] = simd.u64_xor(r0, simd.u64_andnot(r2, r1));
            a[row + 1] = simd.u64_xor(r1, simd.u64_andnot(r3, r2));
            a[row + 2] = simd.u64_xor(r2, simd.u64_andnot(r4, r3));
            a[row + 3] = simd.u64_xor(r3, simd.u64_andnot(r0, r4));
            a[row + 4] = simd.u64_xor(r4, simd.u64_andnot(r1, r0));
        }
        a[0] = simd.u64_xor(a[0], simd.u64_splat(rc));
    }
}

// Interleaves 2 Armv9 vector lanes with 1 scalar u64 state so integer ALU pipes run in parallel
// with the single-pipe XAR and 4-wide NEON EOR/BIC pipes on Neoverse V2.
#[inline(never)]
fn keccak_p1600_arm_v9_hybrid<S: ArmV9>(
    simd: S,
    a: &mut [S::U64; KECCAK_WORDS],
    s: &mut [u64; KECCAK_WORDS],
) {
    let mut h: [(S::U64, u64); KECCAK_WORDS] = core::array::from_fn(|i| (a[i], s[i]));
    for rc in ROUND_CONSTANTS {
        let mut c = [h[0]; 5];
        for x in 0..5 {
            let v0 = simd.u64_xor(simd.u64_xor(h[x].0, h[x + 5].0), h[x + 10].0);
            let s0 = h[x].1 ^ h[x + 5].1 ^ h[x + 10].1;
            let v1 = simd.u64_xor(simd.u64_xor(v0, h[x + 15].0), h[x + 20].0);
            let s1 = s0 ^ h[x + 15].1 ^ h[x + 20].1;
            c[x] = (v1, s1);
        }
        let mut d = c;
        for x in [0, 2, 4, 1, 3] {
            let p = c[(x + 4) % 5];
            let n = c[(x + 1) % 5];
            d[x] = (
                simd.u64_xor(p.0, simd.u64_rotate_left::<1>(n.0)),
                p.1 ^ n.1.rotate_left(1),
            );
        }
        let mut b = h;
        macro_rules! rho_pi_hybrid {
            ($($from:literal => $to:literal, $rot:literal;)*) => {$(
                let x = h[$from];
                let dk = d[$from % 5];
                b[$to] = if $rot == 0 {
                    (simd.u64_xor(x.0, dk.0), x.1 ^ dk.1)
                } else {
                    (
                        simd.u64_xor_rotate_right::<{ (64 - $rot) % 64 }>(x.0, dk.0),
                        (x.1 ^ dk.1).rotate_left($rot),
                    )
                };
            )*};
        }
        rho_pi_hybrid! {
            0 => 0, 0; 1 => 10, 1; 2 => 20, 62; 3 => 5, 28; 4 => 15, 27;
            5 => 16, 36; 6 => 1, 44; 7 => 11, 6; 8 => 21, 55; 9 => 6, 20;
            10 => 7, 3; 11 => 17, 10; 12 => 2, 43; 13 => 12, 25; 14 => 22, 39;
            15 => 23, 41; 16 => 8, 45; 17 => 18, 15; 18 => 3, 21; 19 => 13, 8;
            20 => 14, 18; 21 => 24, 2; 22 => 9, 61; 23 => 19, 56; 24 => 4, 14;
        }
        for row in (0..KECCAK_WORDS).step_by(5) {
            for x in 0..5 {
                let r0 = b[row + x];
                let r1 = b[row + (x + 1) % 5];
                let r2 = b[row + (x + 2) % 5];
                h[row + x] = (
                    simd.u64_xor(r0.0, simd.u64_andnot(r2.0, r1.0)),
                    r0.1 ^ (!r1.1 & r2.1),
                );
            }
        }
        h[0] = (simd.u64_xor(h[0].0, simd.u64_splat(rc)), h[0].1 ^ rc);
    }
    for i in 0..KECCAK_WORDS {
        a[i] = h[i].0;
        s[i] = h[i].1;
    }
}

trait KeccakBackend: Copy {
    type Simd: Simd;

    const BATCH_STREAMS: usize;
    const H5_PROVER_PAIRS: usize;

    fn simd(self) -> Self::Simd;

    fn permute(self, a: &mut [<Self::Simd as Simd>::U64; KECCAK_WORDS]);

    fn permute_streams(self, states: &mut [[u64; STREAMS]; KECCAK_WORDS], count: usize);
}

#[derive(Clone, Copy)]
struct PortableKeccak<S: Simd>(S);

impl<S: Simd> KeccakBackend for PortableKeccak<S> {
    type Simd = S;
    const BATCH_STREAMS: usize = S::U64_LANES;
    const H5_PROVER_PAIRS: usize = if S::U64_LANES >= 2 {
        S::U64_LANES / 2
    } else {
        1
    };

    #[inline(always)]
    fn simd(self) -> S {
        self.0
    }

    #[inline(always)]
    fn permute(self, a: &mut [S::U64; KECCAK_WORDS]) {
        for rc in ROUND_CONSTANTS {
            keccak_round_portable(self.0, a, rc);
        }
    }

    #[inline(always)]
    fn permute_streams(self, states: &mut [[u64; STREAMS]; KECCAK_WORDS], count: usize) {
        let simd = self.0;
        const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
        for first in (0..count).step_by(S::U64_LANES) {
            let mut a = [simd.u64_splat(0); KECCAK_WORDS];
            for (aw, row) in a.iter_mut().zip(states.iter()) {
                *aw = simd.u64_load(&row[first..]);
            }
            self.permute(&mut a);
            for (aw, row) in a.into_iter().zip(states.iter_mut()) {
                simd.u64_store(aw, &mut row[first..]);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct X86V4CKeccak<S: X86V4C>(S);

impl<S: X86V4C> KeccakBackend for X86V4CKeccak<S> {
    type Simd = S;
    const BATCH_STREAMS: usize = S::U64_LANES;
    const H5_PROVER_PAIRS: usize = S::U64_LANES / 2;

    #[inline(always)]
    fn simd(self) -> S {
        self.0
    }

    #[inline(always)]
    fn permute(self, a: &mut [S::U64; KECCAK_WORDS]) {
        for rc in ROUND_CONSTANTS {
            keccak_round_x86_v4c(self.0, a, rc);
        }
    }

    #[inline(always)]
    fn permute_streams(self, states: &mut [[u64; STREAMS]; KECCAK_WORDS], count: usize) {
        let simd = self.0;
        const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
        for first in (0..count).step_by(S::U64_LANES) {
            let mut a = [simd.u64_splat(0); KECCAK_WORDS];
            for (aw, row) in a.iter_mut().zip(states.iter()) {
                *aw = simd.u64_load(&row[first..]);
            }
            self.permute(&mut a);
            for (aw, row) in a.into_iter().zip(states.iter_mut()) {
                simd.u64_store(aw, &mut row[first..]);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ArmV9Keccak<S: ArmV9>(S);

impl<S: ArmV9> KeccakBackend for ArmV9Keccak<S> {
    type Simd = S;
    const BATCH_STREAMS: usize = 3;
    const H5_PROVER_PAIRS: usize = 3;

    #[inline(always)]
    fn simd(self) -> S {
        self.0
    }

    #[inline(always)]
    fn permute(self, a: &mut [S::U64; KECCAK_WORDS]) {
        keccak_p1600_arm_v9_xar(self.0, a);
    }

    #[inline(always)]
    fn permute_streams(self, states: &mut [[u64; STREAMS]; KECCAK_WORDS], count: usize) {
        let simd = self.0;
        let mut first = 0usize;
        while first + 3 <= count {
            let mut a = [simd.u64_splat(0); KECCAK_WORDS];
            let mut s = [0u64; KECCAK_WORDS];
            for ((aw, sw), row) in a.iter_mut().zip(s.iter_mut()).zip(states.iter()) {
                *aw = simd.u64_load(&row[first..]);
                *sw = row[first + 2];
            }
            keccak_p1600_arm_v9_hybrid(simd, &mut a, &mut s);
            for ((aw, sw), row) in a.into_iter().zip(s).zip(states.iter_mut()) {
                simd.u64_store(aw, &mut row[first..]);
                row[first + 2] = sw;
            }
            first += 3;
        }
        if first + 2 <= count {
            let mut a = [simd.u64_splat(0); KECCAK_WORDS];
            for (aw, row) in a.iter_mut().zip(states.iter()) {
                *aw = simd.u64_load(&row[first..]);
            }
            keccak_p1600_arm_v9_xar(simd, &mut a);
            for (aw, row) in a.into_iter().zip(states.iter_mut()) {
                simd.u64_store(aw, &mut row[first..]);
            }
            first += 2;
        }
        if first < count {
            let mut s = [0u64; KECCAK_WORDS];
            for (sw, row) in s.iter_mut().zip(states.iter()) {
                *sw = row[first];
            }
            keccak_p1600_scalar(&mut s);
            for (sw, row) in s.into_iter().zip(states.iter_mut()) {
                row[first] = sw;
            }
        }
    }
}

#[inline(always)]
fn keccak_p1600_streams<B: KeccakBackend>(
    backend: B,
    states: &mut [[u64; STREAMS]; KECCAK_WORDS],
    count: usize,
) {
    backend.permute_streams(states, count);
}

#[inline(always)]
fn keccak_p1600_scalar(a: &mut [u64; KECCAK_WORDS]) {
    for rc in ROUND_CONSTANTS {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        let mut b = [0u64; KECCAK_WORDS];
        macro_rules! rho_pi {
            ($($from:literal => $to:literal, $offset:literal;)*) => {$(
                b[$to] = (a[$from] ^ d[$from % 5]).rotate_left($offset);
            )*};
        }
        rho_pi! {
            0 => 0, 0; 1 => 10, 1; 2 => 20, 62; 3 => 5, 28; 4 => 15, 27;
            5 => 16, 36; 6 => 1, 44; 7 => 11, 6; 8 => 21, 55; 9 => 6, 20;
            10 => 7, 3; 11 => 17, 10; 12 => 2, 43; 13 => 12, 25; 14 => 22, 39;
            15 => 23, 41; 16 => 8, 45; 17 => 18, 15; 18 => 3, 21; 19 => 13, 8;
            20 => 14, 18; 21 => 24, 2; 22 => 9, 61; 23 => 19, 56; 24 => 4, 14;
        }
        for row in (0..KECCAK_WORDS).step_by(5) {
            for x in 0..5 {
                a[row + x] = b[row + x] ^ (!b[row + (x + 1) % 5] & b[row + (x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

#[inline(always)]
fn extract_lane_bytes(states: &[[u64; STREAMS]; KECCAK_WORDS], lane: usize, dst: &mut [u8]) {
    let mut off = 0usize;
    let mut w = 0usize;
    while off < dst.len() {
        let bytes = states[w][lane].to_le_bytes();
        let take = (dst.len() - off).min(8);
        dst[off..off + take].copy_from_slice(&bytes[..take]);
        off += take;
        w += 1;
    }
}

#[inline(always)]
pub(crate) fn check_trailing_zero_bits(buf: &[u8], start: usize, lb: usize) -> bool {
    let mut res = if !start.is_multiple_of(8) {
        buf[start / 8] >> (start % 8)
    } else {
        0
    };
    for &b in &buf[start.div_ceil(8)..lb] {
        res |= b;
    }
    res == 0
}

#[derive(Clone)]
pub(crate) enum ShakeCtx {
    S128(Shake128),
    S256(Shake256),
}

impl ShakeCtx {
    #[inline]
    pub(crate) fn new(lambda: usize) -> Self {
        if lambda == 128 {
            Self::S128(Shake128::default())
        } else {
            Self::S256(Shake256::default())
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::S128(h) => h.update(data),
            Self::S256(h) => h.update(data),
        }
    }

    #[inline]
    pub(crate) fn finalize_domain(mut self, domain_sep: u8, out: &mut [u8]) {
        self.update(&[domain_sep]);
        match self {
            Self::S128(h) => h.finalize_xof().read(out),
            Self::S256(h) => h.finalize_xof().read(out),
        }
    }

    #[inline]
    pub(crate) fn finalize_h3(mut self, root_key: &mut [u8], iv_pre: &mut [u8; IV_SIZE]) {
        self.update(&[3u8]);
        match self {
            Self::S128(h) => {
                let mut reader = h.finalize_xof();
                reader.read(root_key);
                reader.read(iv_pre);
            }
            Self::S256(h) => {
                let mut reader = h.finalize_xof();
                reader.read(root_key);
                reader.read(iv_pre);
            }
        }
    }
}

pub(crate) const DOMAIN_H0: u8 = 0;
pub(crate) const DOMAIN_H1: u8 = 1;
pub(crate) const DOMAIN_H2_0: u8 = 8;
pub(crate) const DOMAIN_H2_1: u8 = 9;
pub(crate) const DOMAIN_H2_2: u8 = 10;
pub(crate) const DOMAIN_H2_3: u8 = 11;
pub(crate) const DOMAIN_H4: u8 = 4;
pub(crate) const DOMAIN_H5: u8 = 5;

#[inline]
pub(crate) fn h4(iv_pre: &[u8; IV_SIZE], mu: &[u8], lambda: usize) -> [u8; IV_SIZE] {
    let mut ctx = ShakeCtx::new(lambda);
    ctx.update(iv_pre);
    ctx.update(mu);
    let mut iv = [0u8; IV_SIZE];
    ctx.finalize_domain(DOMAIN_H4, &mut iv);
    iv
}

/// Evaluates `H1(input[k] || DOMAIN_H1)` for equal-length slices in 8-way SIMD Keccak batches.
pub(crate) fn shake_h1_batch(
    inputs: &[&[u8]],
    lambda: usize,
    out: &mut [[u8; MAX_LAMBDA_BYTES * 2]],
) {
    struct H1BatchOp<'a> {
        inputs: &'a [&'a [u8]],
        lambda: usize,
        out: &'a mut [[u8; MAX_LAMBDA_BYTES * 2]],
    }

    impl H1BatchOp<'_> {
        #[inline(always)]
        fn run<B: KeccakBackend>(self, backend: B) {
            if self.inputs.is_empty() {
                return;
            }
            let simd = backend.simd();
            let lanes = B::Simd::U64_LANES;
            const { assert!(STREAMS.is_multiple_of(B::Simd::U64_LANES)) };
            let rate = shake_rate(self.lambda);
            let rate_words = rate / 8;
            let out_len = 2 * (self.lambda / 8);
            let out_words = out_len / 8;
            let msg_len = self.inputs[0].len();
            let full_blocks = msg_len / rate;
            let rem = msg_len % rate;
            let mut wbuf = [0u64; STREAMS];
            let mut tail_words = [[0u64; STREAMS]; SHAKE128_RATE / 8];

            let mut base = 0usize;
            while base < self.inputs.len() {
                let count = (self.inputs.len() - base).min(lanes);
                let mut a = [simd.u64_splat(0); KECCAK_WORDS];

                if lanes == 2 && count == 2 {
                    let in0 = self.inputs[base];
                    let in1 = self.inputs[base + 1];
                    for blk in 0..full_blocks {
                        let off = blk * rate;
                        for (w, aw) in a.iter_mut().enumerate().take(rate_words) {
                            let woff = off + w * 8;
                            let v0 = u64::from_le_bytes(in0[woff..woff + 8].try_into().unwrap());
                            let v1 = u64::from_le_bytes(in1[woff..woff + 8].try_into().unwrap());
                            *aw = simd.u64_xor(*aw, simd.u64_load(&[v0, v1]));
                        }
                        backend.permute(&mut a);
                    }
                } else if lanes == 8 && count == 8 {
                    let ins = [
                        self.inputs[base],
                        self.inputs[base + 1],
                        self.inputs[base + 2],
                        self.inputs[base + 3],
                        self.inputs[base + 4],
                        self.inputs[base + 5],
                        self.inputs[base + 6],
                        self.inputs[base + 7],
                    ];
                    for blk in 0..full_blocks {
                        let off = blk * rate;
                        for (w, aw) in a.iter_mut().enumerate().take(rate_words) {
                            let woff = off + w * 8;
                            let words = [
                                u64::from_le_bytes(ins[0][woff..woff + 8].try_into().unwrap()),
                                u64::from_le_bytes(ins[1][woff..woff + 8].try_into().unwrap()),
                                u64::from_le_bytes(ins[2][woff..woff + 8].try_into().unwrap()),
                                u64::from_le_bytes(ins[3][woff..woff + 8].try_into().unwrap()),
                                u64::from_le_bytes(ins[4][woff..woff + 8].try_into().unwrap()),
                                u64::from_le_bytes(ins[5][woff..woff + 8].try_into().unwrap()),
                                u64::from_le_bytes(ins[6][woff..woff + 8].try_into().unwrap()),
                                u64::from_le_bytes(ins[7][woff..woff + 8].try_into().unwrap()),
                            ];
                            *aw = simd.u64_xor(*aw, simd.u64_load(&words));
                        }
                        backend.permute(&mut a);
                    }
                } else {
                    for blk in 0..full_blocks {
                        let off = blk * rate;
                        for (w, aw) in a.iter_mut().enumerate().take(rate_words) {
                            let woff = off + w * 8;
                            for (lane, slot) in wbuf.iter_mut().enumerate().take(count) {
                                let src = &self.inputs[base + lane][woff..woff + 8];
                                *slot = u64::from_le_bytes(src.try_into().unwrap());
                            }
                            *aw = simd.u64_xor(*aw, simd.u64_load(&wbuf));
                        }
                        backend.permute(&mut a);
                    }
                }

                let tail_off = full_blocks * rate;
                for slot in tail_words[..rate_words].iter_mut() {
                    slot.fill(0);
                }
                for lane in 0..count {
                    let tail = &self.inputs[base + lane][tail_off..];
                    for (idx, &b) in tail.iter().enumerate() {
                        tail_words[idx >> 3][lane] ^= u64::from(b) << ((idx & 7) * 8);
                    }
                    tail_words[rem >> 3][lane] ^= u64::from(DOMAIN_H1) << ((rem & 7) * 8);
                }
                if rem + 1 == rate {
                    for w in 0..rate_words {
                        a[w] = simd.u64_xor(a[w], simd.u64_load(&tail_words[w]));
                    }
                    backend.permute(&mut a);
                    a[0] = simd.u64_xor(a[0], simd.u64_splat(u64::from(SHAKE_PAD)));
                    let last_w = (rate - 1) >> 3;
                    let last_bit = 0x80u64 << (((rate - 1) & 7) * 8);
                    a[last_w] = simd.u64_xor(a[last_w], simd.u64_splat(last_bit));
                } else {
                    let pad_pos = rem + 1;
                    let pad_w = pad_pos >> 3;
                    let pad_val = u64::from(SHAKE_PAD) << ((pad_pos & 7) * 8);
                    let last_w = (rate - 1) >> 3;
                    let last_val = 0x80u64 << (((rate - 1) & 7) * 8);
                    for lane in 0..count {
                        tail_words[pad_w][lane] ^= pad_val;
                        tail_words[last_w][lane] ^= last_val;
                    }
                    for w in 0..rate_words {
                        a[w] = simd.u64_xor(a[w], simd.u64_load(&tail_words[w]));
                    }
                }
                backend.permute(&mut a);

                for (w, &aw) in a.iter().enumerate().take(out_words) {
                    simd.u64_store(aw, &mut wbuf);
                    let woff = w * 8;
                    for (lane, &word) in wbuf.iter().enumerate().take(count) {
                        self.out[base + lane][woff..woff + 8].copy_from_slice(&word.to_le_bytes());
                    }
                }
                base += count;
            }
        }
    }

    impl<S: Simd> Operation<S> for H1BatchOp<'_> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            self.run(PortableKeccak(simd));
        }

        #[inline(always)]
        fn x86_v4c(self, simd: S)
        where
            S: X86V4C,
        {
            self.run(X86V4CKeccak(simd));
        }

        #[inline(always)]
        fn arm_v9(self, simd: S)
        where
            S: ArmV9,
        {
            if self.inputs.is_empty() {
                return;
            }
            let rate = shake_rate(self.lambda);
            let rate_words = rate / 8;
            let out_len = 2 * (self.lambda / 8);
            let out_words = out_len / 8;
            let msg_len = self.inputs[0].len();
            let full_blocks = msg_len / rate;
            let rem = msg_len % rate;
            let mut wbuf = [0u64; 2];
            let mut tail_words = [[0u64; 3]; SHAKE128_RATE / 8];
            let last_w = (rate - 1) >> 3;
            let last_bit = 0x80u64 << (((rate - 1) & 7) * 8);

            let mut base = 0usize;
            while base + 3 <= self.inputs.len() {
                let in0 = self.inputs[base];
                let in1 = self.inputs[base + 1];
                let in2 = self.inputs[base + 2];
                let mut a = [simd.u64_splat(0); KECCAK_WORDS];
                let mut s = [0u64; KECCAK_WORDS];

                for blk in 0..full_blocks {
                    let off = blk * rate;
                    for ((w, aw), sw) in a.iter_mut().enumerate().take(rate_words).zip(s.iter_mut())
                    {
                        let woff = off + w * 8;
                        let v0 = u64::from_le_bytes(in0[woff..woff + 8].try_into().unwrap());
                        let v1 = u64::from_le_bytes(in1[woff..woff + 8].try_into().unwrap());
                        let v2 = u64::from_le_bytes(in2[woff..woff + 8].try_into().unwrap());
                        *aw = simd.u64_xor(*aw, simd.u64_load(&[v0, v1]));
                        *sw ^= v2;
                    }
                    keccak_p1600_arm_v9_hybrid(simd, &mut a, &mut s);
                }

                let tail_off = full_blocks * rate;
                for slot in tail_words[..rate_words].iter_mut() {
                    *slot = [0; 3];
                }
                for (lane, inp) in [in0, in1, in2].into_iter().enumerate() {
                    for (idx, &b) in inp[tail_off..].iter().enumerate() {
                        tail_words[idx >> 3][lane] ^= u64::from(b) << ((idx & 7) * 8);
                    }
                    tail_words[rem >> 3][lane] ^= u64::from(DOMAIN_H1) << ((rem & 7) * 8);
                }
                if rem + 1 == rate {
                    for ((aw, sw), tw) in a
                        .iter_mut()
                        .zip(s.iter_mut())
                        .zip(tail_words[..rate_words].iter())
                    {
                        *aw = simd.u64_xor(*aw, simd.u64_load(&tw[..2]));
                        *sw ^= tw[2];
                    }
                    keccak_p1600_arm_v9_hybrid(simd, &mut a, &mut s);
                    a[0] = simd.u64_xor(a[0], simd.u64_splat(u64::from(SHAKE_PAD)));
                    a[last_w] = simd.u64_xor(a[last_w], simd.u64_splat(last_bit));
                    s[0] ^= u64::from(SHAKE_PAD);
                    s[last_w] ^= last_bit;
                } else {
                    let pad_pos = rem + 1;
                    let pad_w = pad_pos >> 3;
                    let pad_val = u64::from(SHAKE_PAD) << ((pad_pos & 7) * 8);
                    for lane in 0..3 {
                        tail_words[pad_w][lane] ^= pad_val;
                        tail_words[last_w][lane] ^= last_bit;
                    }
                    for ((aw, sw), tw) in a
                        .iter_mut()
                        .zip(s.iter_mut())
                        .zip(tail_words[..rate_words].iter())
                    {
                        *aw = simd.u64_xor(*aw, simd.u64_load(&tw[..2]));
                        *sw ^= tw[2];
                    }
                }
                keccak_p1600_arm_v9_hybrid(simd, &mut a, &mut s);

                for ((w, &aw), &sw) in a.iter().enumerate().take(out_words).zip(s.iter()) {
                    simd.u64_store(aw, &mut wbuf);
                    let woff = w * 8;
                    self.out[base][woff..woff + 8].copy_from_slice(&wbuf[0].to_le_bytes());
                    self.out[base + 1][woff..woff + 8].copy_from_slice(&wbuf[1].to_le_bytes());
                    self.out[base + 2][woff..woff + 8].copy_from_slice(&sw.to_le_bytes());
                }
                base += 3;
            }
            if base < self.inputs.len() {
                H1BatchOp {
                    inputs: &self.inputs[base..],
                    lambda: self.lambda,
                    out: &mut self.out[base..],
                }
                .run(ArmV9Keccak(simd));
            }
        }
    }

    dispatch(H1BatchOp {
        inputs,
        lambda,
        out,
    });
}

#[inline(always)]
const fn mask_h5_tail(buf: &mut [u8; N_MASK_BYTES]) {
    if !N_MASK.is_multiple_of(8) {
        buf[N_MASK_BYTES - 1] &= (1u8 << (N_MASK % 8)) - 1;
    }
}

#[inline(always)]
fn load_h5_lane(
    states: &mut [[u64; STREAMS]; KECCAK_WORDS],
    lane: usize,
    iv_words: [u64; 2],
    e: u32,
    l_e: &[u8],
    lb: usize,
    rate: usize,
) {
    // Input is iv (16B) || e (4B) || l_e (lb B) || DOMAIN_H5 (1B), at most 53 bytes (< 136).
    states[0][lane] = iv_words[0];
    states[1][lane] = iv_words[1];
    let w2 = u64::from(e) | (u64::from(u32::from_le_bytes(l_e[0..4].try_into().unwrap())) << 32);
    states[2][lane] = w2;
    let mut pos = 24usize;
    let mut src = 4usize;
    while src + 8 <= lb {
        states[pos >> 3][lane] = u64::from_le_bytes(l_e[src..src + 8].try_into().unwrap());
        pos += 8;
        src += 8;
    }
    let mut tail = 0u64;
    let mut shift = 0u32;
    while src < lb {
        tail |= u64::from(l_e[src]) << shift;
        shift += 8;
        src += 1;
    }
    tail |= u64::from(DOMAIN_H5) << shift;
    tail |= u64::from(SHAKE_PAD) << (shift + 8);
    states[pos >> 3][lane] = tail;
    states[(rate - 1) >> 3][lane] ^= 0x80u64 << (((rate - 1) & 7) * 8);
}

/// Evaluates `H5(iv, e, l0[e])` and `H5(iv, e, l0[e] ^ u)` for `e in 0..n_mult` in 8-way batches.
pub(crate) fn h5_batch_prover(
    iv: &[u8; IV_SIZE],
    l0: &[[u8; MAX_LAMBDA_BYTES]],
    u: &[u8],
    v_tilde: &mut [u8],
    c_mult_diff: &mut [u8],
    lambda: usize,
) {
    struct H5ProverOp<'a> {
        iv: &'a [u8; IV_SIZE],
        l0: &'a [[u8; MAX_LAMBDA_BYTES]],
        u: &'a [u8],
        v_tilde: &'a mut [u8],
        c_mult_diff: &'a mut [u8],
        lambda: usize,
    }

    impl H5ProverOp<'_> {
        #[inline(always)]
        fn run<B: KeccakBackend>(self, backend: B) {
            let lb = self.lambda / 8;
            let rate = shake_rate(self.lambda);
            let iv0 = u64::from_le_bytes(self.iv[0..8].try_into().unwrap());
            let iv1 = u64::from_le_bytes(self.iv[8..16].try_into().unwrap());
            let max_pairs = B::H5_PROVER_PAIRS;
            let mut states = [[0u64; STREAMS]; KECCAK_WORDS];
            let mut l1 = [0u8; MAX_LAMBDA_BYTES];
            let mut vt = [0u8; N_MASK_BYTES];
            let mut h1 = [0u8; N_MASK_BYTES];

            let mut e = 0usize;
            while e < self.l0.len() {
                let pairs = (self.l0.len() - e).min(max_pairs);
                states.fill([0u64; STREAMS]);
                for p in 0..pairs {
                    let idx = e + p;
                    load_h5_lane(
                        &mut states,
                        2 * p,
                        [iv0, iv1],
                        idx as u32,
                        &self.l0[idx][..lb],
                        lb,
                        rate,
                    );
                    for j in 0..lb {
                        l1[j] = self.l0[idx][j] ^ self.u[j];
                    }
                    load_h5_lane(
                        &mut states,
                        2 * p + 1,
                        [iv0, iv1],
                        idx as u32,
                        &l1[..lb],
                        lb,
                        rate,
                    );
                }
                keccak_p1600_streams(backend, &mut states, 2 * pairs);
                for p in 0..pairs {
                    let idx = e + p;
                    extract_lane_bytes(&states, 2 * p, &mut vt);
                    extract_lane_bytes(&states, 2 * p + 1, &mut h1);
                    mask_h5_tail(&mut vt);
                    mask_h5_tail(&mut h1);
                    let off = idx * N_MASK_BYTES;
                    self.v_tilde[off..off + N_MASK_BYTES].copy_from_slice(&vt);
                    for j in 0..N_MASK_BYTES {
                        self.c_mult_diff[off + j] = vt[j] ^ h1[j];
                    }
                }
                e += pairs;
            }
            for w in &mut states {
                w.zeroize();
            }
            l1.zeroize();
            vt.zeroize();
            h1.zeroize();
        }
    }

    impl<S: Simd> Operation<S> for H5ProverOp<'_> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            self.run(PortableKeccak(simd));
        }

        #[inline(always)]
        fn x86_v4c(self, simd: S)
        where
            S: X86V4C,
        {
            self.run(X86V4CKeccak(simd));
        }

        #[inline(always)]
        fn arm_v9(self, simd: S)
        where
            S: ArmV9,
        {
            self.run(ArmV9Keccak(simd));
        }
    }

    dispatch(H5ProverOp {
        iv,
        l0,
        u,
        v_tilde,
        c_mult_diff,
        lambda,
    });
}

/// Evaluates `H5(iv, e, l_prime[e])` for `e in 0..n_mult` in 8-way SIMD Keccak batches.
pub(crate) fn h5_batch_verifier(
    iv: &[u8; IV_SIZE],
    l_prime: &[[u8; MAX_LAMBDA_BYTES]],
    gamma_masks: &[u8],
    c_mult_by_e: &[u8],
    q_tilde: &mut [u8],
    lambda: usize,
) {
    struct H5VerifierOp<'a> {
        iv: &'a [u8; IV_SIZE],
        l_prime: &'a [[u8; MAX_LAMBDA_BYTES]],
        gamma_masks: &'a [u8],
        c_mult_by_e: &'a [u8],
        q_tilde: &'a mut [u8],
        lambda: usize,
    }

    impl H5VerifierOp<'_> {
        #[inline(always)]
        fn run<B: KeccakBackend>(self, backend: B) {
            let lb = self.lambda / 8;
            let rate = shake_rate(self.lambda);
            let iv0 = u64::from_le_bytes(self.iv[0..8].try_into().unwrap());
            let iv1 = u64::from_le_bytes(self.iv[8..16].try_into().unwrap());
            let batch = B::BATCH_STREAMS;
            let mut states = [[0u64; STREAMS]; KECCAK_WORDS];
            let mut h_e = [0u8; N_MASK_BYTES];

            let mut e = 0usize;
            while e < self.l_prime.len() {
                let count = (self.l_prime.len() - e).min(batch);
                states.fill([0u64; STREAMS]);
                for lane in 0..count {
                    let idx = e + lane;
                    load_h5_lane(
                        &mut states,
                        lane,
                        [iv0, iv1],
                        idx as u32,
                        &self.l_prime[idx][..lb],
                        lb,
                        rate,
                    );
                }
                keccak_p1600_streams(backend, &mut states, count);
                for lane in 0..count {
                    let idx = e + lane;
                    extract_lane_bytes(&states, lane, &mut h_e);
                    mask_h5_tail(&mut h_e);
                    let mask = self.gamma_masks[idx];
                    let off = idx * N_MASK_BYTES;
                    for j in 0..N_MASK_BYTES {
                        self.q_tilde[off + j] = h_e[j] ^ (self.c_mult_by_e[off + j] & mask);
                    }
                }
                e += count;
            }
        }
    }

    impl<S: Simd> Operation<S> for H5VerifierOp<'_> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            self.run(PortableKeccak(simd));
        }

        #[inline(always)]
        fn x86_v4c(self, simd: S)
        where
            S: X86V4C,
        {
            self.run(X86V4CKeccak(simd));
        }

        #[inline(always)]
        fn arm_v9(self, simd: S)
        where
            S: ArmV9,
        {
            self.run(ArmV9Keccak(simd));
        }
    }

    dispatch(H5VerifierOp {
        iv,
        l_prime,
        gamma_masks,
        c_mult_by_e,
        q_tilde,
        lambda,
    });
}

/// Pre-absorbed prefix state for 8-way SIMD `H2_3` challenge grinding.
pub(crate) struct GrindCtx {
    base_padded: [u64; KECCAK_WORDS],
    ctr_word: usize,
    lambda: usize,
}

impl GrindCtx {
    /// Absorbs `prefix` (whose trailing partial block is 8-byte aligned with room for 4-byte
    /// counter + domain + pad).
    pub(crate) fn new(prefix: &[u8], lambda: usize) -> Self {
        let rate = shake_rate(lambda);
        let rate_words = rate / 8;
        let full_blocks = prefix.len() / rate;
        let rem = prefix.len() % rate;
        assert!(rem.is_multiple_of(8) && rem + 6 <= rate);

        let mut base = [0u64; KECCAK_WORDS];
        for blk in 0..full_blocks {
            let off = blk * rate;
            for w in 0..rate_words {
                base[w] ^=
                    u64::from_le_bytes(prefix[off + w * 8..off + (w + 1) * 8].try_into().unwrap());
            }
            keccak_p1600_scalar(&mut base);
        }

        let tail = &prefix[full_blocks * rate..];
        for (idx, &b) in tail.iter().enumerate() {
            base[idx >> 3] ^= u64::from(b) << ((idx & 7) * 8);
        }
        // Pre-absorb domain separator and SHAKE padding around the 4-byte counter slot at `rem`.
        let dom_pos = rem + 4;
        let pad_pos = rem + 5;
        base[dom_pos >> 3] ^= u64::from(DOMAIN_H2_3) << ((dom_pos & 7) * 8);
        base[pad_pos >> 3] ^= u64::from(SHAKE_PAD) << ((pad_pos & 7) * 8);
        base[(rate - 1) >> 3] ^= 0x80u64 << (((rate - 1) & 7) * 8);

        Self {
            base_padded: base,
            ctr_word: rem >> 3,
            lambda,
        }
    }

    /// Finds the smallest `ctr >= start_ctr` whose `H2_3` output has `w_grind` trailing zero bits.
    pub(crate) fn find_next_candidate(
        &self,
        start_ctr: u32,
        zero_start_bit: usize,
    ) -> (u32, [u8; MAX_LAMBDA_BYTES]) {
        struct GrindSearchOp<'a> {
            ctx: &'a GrindCtx,
            start_ctr: u32,
            zero_start_bit: usize,
        }

        impl GrindSearchOp<'_> {
            #[inline(always)]
            fn run<B: KeccakBackend>(self, backend: B) -> (u32, [u8; MAX_LAMBDA_BYTES]) {
                let lb = self.ctx.lambda / 8;
                let w_ctr = self.ctx.ctr_word;
                let batch = B::BATCH_STREAMS;
                let mut states = [[0u64; STREAMS]; KECCAK_WORDS];
                let mut cand = [0u8; MAX_LAMBDA_BYTES];
                let mut ctr = self.start_ctr;

                loop {
                    let count = (u32::MAX - ctr).min((batch - 1) as u32) as usize + 1;
                    for w in 0..KECCAK_WORDS {
                        states[w] = [self.ctx.base_padded[w]; STREAMS];
                    }
                    for (lane, slot) in states[w_ctr].iter_mut().enumerate().take(count) {
                        *slot ^= u64::from(ctr + lane as u32);
                    }
                    keccak_p1600_streams(backend, &mut states, count);
                    for lane in 0..count {
                        extract_lane_bytes(&states, lane, &mut cand[..lb]);
                        if check_trailing_zero_bits(&cand, self.zero_start_bit, lb) {
                            return (ctr + lane as u32, cand);
                        }
                    }
                    ctr = ctr
                        .checked_add(count as u32)
                        .expect("FAEST grinding counter must not overflow");
                }
            }
        }

        impl<S: Simd> Operation<S> for GrindSearchOp<'_> {
            type Output = (u32, [u8; MAX_LAMBDA_BYTES]);

            #[inline(always)]
            fn portable(self, simd: S) -> Self::Output {
                self.run(PortableKeccak(simd))
            }

            #[inline(always)]
            fn x86_v4c(self, simd: S) -> Self::Output
            where
                S: X86V4C,
            {
                self.run(X86V4CKeccak(simd))
            }

            #[inline(always)]
            fn arm_v9(self, simd: S) -> Self::Output
            where
                S: ArmV9,
            {
                self.run(ArmV9Keccak(simd))
            }
        }

        dispatch(GrindSearchOp {
            ctx: self,
            start_ctr,
            zero_start_bit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_consistent;

    #[test]
    fn keccak_streams_consistent_across_profiles() {
        let init: [[u64; STREAMS]; KECCAK_WORDS] = core::array::from_fn(|w| {
            core::array::from_fn(|lane| {
                ((w as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    ^ ((lane as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9))
            })
        });
        check_consistent(|| {
            struct Wrap([[u64; STREAMS]; KECCAK_WORDS]);
            impl<S: Simd> Operation<S> for Wrap {
                type Output = [[u64; STREAMS]; KECCAK_WORDS];
                fn portable(mut self, simd: S) -> Self::Output {
                    keccak_p1600_streams(PortableKeccak(simd), &mut self.0, STREAMS);
                    self.0
                }
                fn x86_v4c(mut self, simd: S) -> Self::Output
                where
                    S: X86V4C,
                {
                    keccak_p1600_streams(X86V4CKeccak(simd), &mut self.0, STREAMS);
                    self.0
                }
                fn arm_v9(mut self, simd: S) -> Self::Output
                where
                    S: ArmV9,
                {
                    keccak_p1600_streams(ArmV9Keccak(simd), &mut self.0, STREAMS);
                    self.0
                }
            }
            Wrap(init)
        });
    }
}

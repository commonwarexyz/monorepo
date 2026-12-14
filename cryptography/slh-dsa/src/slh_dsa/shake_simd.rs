//! Multi-lane SHAKE256 built on `commonware-simd` for FIPS 205 SHAKE `PRF`, `F`, and `H` calls.
//!
//! Each call absorbs `PK.seed (n) || ADRS (32) || M` with `M` of `n` or `2 * n` bytes. That is
//! at most 128 bytes, below the 136-byte SHAKE256 rate, so each call is one `Keccak-f[1600]`
//! permutation and the `n`-byte output is the first `n / 8` state words. A lane's input words:
//!
//! ```text
//!   word   0 .. NW     NW .. NW+4   NW+4 .. NW+4+MW   NW+4+MW   ..   16
//!          PK.seed     ADRS         M                 0x1f      0    0x80 << 56
//! ```
//!
//! ADRS word 3 holds the chain address in its low half and the big-endian hash address in its
//! high half, so a chain step rewrites one word per lane.

use super::{
    Adrs,
    lanes::{self, LaneKernel, Msgs},
};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::marker::PhantomData;
use zeroize::Zeroize as _;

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

/// One `Keccak-f[1600]` round on `$a: [U64; 25]` with round constant `$rc`, using
/// backend-specific column parity, theta, rho, and chi steps.
macro_rules! keccak_round {
    ($simd:expr, $a:expr, $rc:expr, $parity:ident, $rotl1_xor:ident, $xor_rotl:ident, $chi:ident) => {{
        // Theta
        let c0 = $parity!($simd, $a[0], $a[5], $a[10], $a[15], $a[20]);
        let c1 = $parity!($simd, $a[1], $a[6], $a[11], $a[16], $a[21]);
        let c2 = $parity!($simd, $a[2], $a[7], $a[12], $a[17], $a[22]);
        let c3 = $parity!($simd, $a[3], $a[8], $a[13], $a[18], $a[23]);
        let c4 = $parity!($simd, $a[4], $a[9], $a[14], $a[19], $a[24]);

        let d0 = $rotl1_xor!($simd, c4, c1);
        let d1 = $rotl1_xor!($simd, c0, c2);
        let d2 = $rotl1_xor!($simd, c1, c3);
        let d3 = $rotl1_xor!($simd, c2, c4);
        let d4 = $rotl1_xor!($simd, c3, c0);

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
        $a[0] = $simd.u64_xor($a[0], $simd.u64_splat($rc));
    }};
}

/// Runs `$body` for each of the 24 rounds with `$rc` bound to the round constant, unrolled. Pi
/// moves every lane with period 24, so a rolled loop must shuffle all 25 state registers back
/// into place each iteration.
macro_rules! unrolled_rounds {
    ($rc:ident => $body:block) => {
        unrolled_rounds!(@ $rc $body; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23)
    };
    (@ $rc:ident $body:block; $($i:literal)*) => {$({
        let $rc = RC[$i];
        $body
    })*};
}

macro_rules! parity_xor3 {
    ($simd:expr, $a:expr, $b:expr, $c:expr, $d:expr, $e:expr) => {
        $simd.u64_xor3($simd.u64_xor3($a, $b, $c), $d, $e)
    };
}

macro_rules! rotl1_xor_portable {
    ($simd:expr, $x:expr, $y:expr) => {
        $simd.u64_xor($x, $simd.u64_rotate_left::<1>($y))
    };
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

macro_rules! chi_arm_v9 {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u64_bcax($x, $z, $y)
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

/// Most scalar lanes a [Permute] implementation adds to the vector lanes.
const MAX_SCALAR_LANES: usize = 1;

/// A `Keccak-f[1600]` implementation for backend `S`, permuting the vector state `a` and
/// [Self::SCALAR_LANES] scalar states `scalar` side by side.
trait Permute<S: Simd> {
    const SCALAR_LANES: usize;

    fn permute(simd: S, a: &mut [S::U64; 25], scalar: &mut [[u64; 25]; MAX_SCALAR_LANES]);
}

struct Portable;
struct X86;
struct Arm;

impl<S: Simd> Permute<S> for Portable {
    const SCALAR_LANES: usize = 0;

    #[inline(always)]
    fn permute(simd: S, a: &mut [S::U64; 25], _: &mut [[u64; 25]; MAX_SCALAR_LANES]) {
        for &rc in &RC {
            keccak_round!(
                simd,
                a,
                rc,
                parity_xor3,
                rotl1_xor_portable,
                xor_rotl_portable,
                chi_portable
            );
        }
    }
}

impl<S: X86V4C> Permute<S> for X86 {
    const SCALAR_LANES: usize = 0;

    #[inline(always)]
    fn permute(simd: S, a: &mut [S::U64; 25], _: &mut [[u64; 25]; MAX_SCALAR_LANES]) {
        unrolled_rounds!(rc => {
            keccak_round!(
                simd,
                a,
                rc,
                parity_xor3,
                rotl1_xor_portable,
                xor_rotl_portable,
                chi_x86_v4c
            );
        });
    }
}

/// On Armv9 cores such as Neoverse V2, EOR3, BCAX, and XAR issue on a single vector pipeline,
/// one per cycle, and a vector round needs 59 of them. The compiler also fuses plain EOR and BIC
/// sequences into these instructions, so the vector round stays bound by that pipeline while the
/// integer pipelines sit idle. Each round therefore also advances a scalar lane, which the core
/// overlaps with the vector round:
///
/// ```text
///   vector pipe   | EOR3 x10 | XAR x24 | BCAX x25 |      2 lanes
///   integer pipes | scalar round                  |      1 lane, in the same cycles
/// ```
///
/// A second scalar lane exceeds the integer registers and spills. Unlike [X86], the rounds stay
/// rolled: here the register moves at each iteration's end issue on idle pipelines, and the
/// unrolled vector and scalar rounds together grow the code enough to run slower.
impl<S: ArmV9> Permute<S> for Arm {
    const SCALAR_LANES: usize = 1;

    #[inline(always)]
    fn permute(simd: S, a: &mut [S::U64; 25], scalar: &mut [[u64; 25]; MAX_SCALAR_LANES]) {
        for &rc in &RC {
            keccak_round!(
                simd,
                a,
                rc,
                parity_xor3,
                rotl1_xor_portable,
                xor_rotl_arm_v9,
                chi_arm_v9
            );
            for state in scalar.iter_mut() {
                keccak_round!(
                    Scalar,
                    state,
                    rc,
                    parity_xor3,
                    rotl1_xor_portable,
                    xor_rotl_portable,
                    chi_portable
                );
            }
        }
    }
}

/// Scalar `u64` operations named like their [Simd] counterparts, so [keccak_round] can run on
/// a scalar state.
#[derive(Clone, Copy)]
struct Scalar;

impl Scalar {
    #[inline(always)]
    const fn u64_xor(self, a: u64, b: u64) -> u64 {
        a ^ b
    }

    #[inline(always)]
    const fn u64_xor3(self, a: u64, b: u64, c: u64) -> u64 {
        a ^ b ^ c
    }

    #[inline(always)]
    const fn u64_andnot(self, a: u64, b: u64) -> u64 {
        a & !b
    }

    #[inline(always)]
    const fn u64_rotate_left<const N: u32>(self, a: u64) -> u64 {
        a.rotate_left(N)
    }

    #[inline(always)]
    const fn u64_splat(self, a: u64) -> u64 {
        a
    }
}

/// Lane state for `NW = n / 8` output words and `MW` message words, one lane per `U64` lane.
struct ShakeLanes<'a, S: Simd, P, const NW: usize, const MW: usize> {
    simd: S,
    pk_seed: [S::U64; NW],
    pk_words: [u64; NW],
    adrs: &'a [Adrs],
    msgs: Msgs<'a>,
    adrs_words: [[u64; MAX_U64_LANES]; 4],
    msg_words: [[u64; MAX_U64_LANES]; MW],
    hash: [u32; MAX_U64_LANES],
    permute: PhantomData<P>,
}

impl<S: Simd, P: Permute<S>, const NW: usize, const MW: usize> LaneKernel
    for ShakeLanes<'_, S, P, NW, MW>
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U64_LANES + P::SCALAR_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) {
        let bytes = self.adrs[job].as_bytes();
        for (w, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
            self.adrs_words[w][lane] = u64::from_le_bytes(*chunk);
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
    fn advance(&mut self, lane: usize) {
        self.hash[lane] = self.hash[lane].wrapping_add(1);
        self.adrs_words[3][lane] = (self.adrs_words[3][lane] & 0xFFFF_FFFF)
            | (u64::from(self.hash[lane].swap_bytes()) << 32);
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let mut a = [simd.u64_splat(0); 25];
        a[..NW].copy_from_slice(&self.pk_seed);
        for (dst, words) in a[NW..NW + 4].iter_mut().zip(&self.adrs_words) {
            *dst = simd.u64_load(words);
        }
        for (dst, words) in a[NW + 4..NW + 4 + MW].iter_mut().zip(&self.msg_words) {
            *dst = simd.u64_load(words);
        }
        a[NW + 4 + MW] = simd.u64_splat(0x1f);
        a[16] = simd.u64_xor(a[16], simd.u64_splat(0x80 << 56));

        // Scalar lanes follow the vector lanes.
        let first = S::U64_LANES;
        let mut scalar = [[0u64; 25]; MAX_SCALAR_LANES];
        for (k, s) in scalar.iter_mut().enumerate().take(P::SCALAR_LANES) {
            s[..NW].copy_from_slice(&self.pk_words);
            for (dst, words) in s[NW..NW + 4].iter_mut().zip(&self.adrs_words) {
                *dst = words[first + k];
            }
            for (dst, words) in s[NW + 4..NW + 4 + MW].iter_mut().zip(&self.msg_words) {
                *dst = words[first + k];
            }
            s[NW + 4 + MW] = 0x1f;
            s[16] ^= 0x80 << 56;
        }

        P::permute(simd, &mut a, &mut scalar);
        for (w, words) in self.msg_words.iter_mut().enumerate().take(NW) {
            simd.u64_store(a[w], words);
            for (k, s) in scalar.iter().enumerate().take(P::SCALAR_LANES) {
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
}

impl ShakeJobs<'_> {
    #[inline(always)]
    fn run<S: Simd, P: Permute<S>>(self, simd: S) {
        macro_rules! go {
            ($nw:literal, $mw:literal) => {
                self.kernel::<S, P, $nw, $mw>(simd)
            };
        }
        match (self.pk_seed.len(), self.msgs.is_pairs()) {
            (16, false) => go!(2, 2),
            (16, true) => go!(2, 4),
            (24, false) => go!(3, 3),
            (24, true) => go!(3, 6),
            (32, false) => go!(4, 4),
            (32, true) => go!(4, 8),
            _ => unreachable!("SLH-DSA n is 16, 24, or 32"),
        }
    }

    #[inline(always)]
    fn kernel<S: Simd, P: Permute<S>, const NW: usize, const MW: usize>(self, simd: S) {
        debug_assert!(S::U64_LANES + P::SCALAR_LANES <= MAX_U64_LANES);
        let pk_words: [u64; NW] = core::array::from_fn(|w| {
            u64::from_le_bytes(self.pk_seed[8 * w..8 * w + 8].try_into().unwrap())
        });
        let mut kernel = ShakeLanes::<S, P, NW, MW> {
            simd,
            pk_seed: pk_words.map(|w| simd.u64_splat(w)),
            pk_words,
            adrs: self.adrs,
            msgs: self.msgs,
            adrs_words: [[0; MAX_U64_LANES]; 4],
            msg_words: [[0; MAX_U64_LANES]; MW],
            hash: [0; MAX_U64_LANES],
            permute: PhantomData,
        };
        lanes::run(&mut kernel, self.steps);
        kernel.msg_words.zeroize();
    }
}

impl<S: Simd> Operation<S> for ShakeJobs<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run::<S, Portable>(simd);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.run::<S, X86>(simd);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        self.run::<S, Arm>(simd);
    }
}

/// Runs `steps[j]` SHAKE256 tweakable-hash calls `SHAKE256(PK.seed || ADRS || M)[..n]` for every
/// job `j` (at most [lanes::MAX_JOBS]), with `n = pk_seed.len()`.
#[inline]
pub(super) fn hash_jobs(pk_seed: &[u8], adrs: &[Adrs], steps: &[u8], msgs: Msgs<'_>) {
    msgs.check(adrs, steps);
    if msgs.len() == 0 {
        return;
    }
    dispatch(ShakeJobs {
        pk_seed,
        adrs,
        steps,
        msgs,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        backends,
        slh_dsa::{ADRS_LEN, MAX_N},
    };
    use commonware_invariants::minifuzz;
    use sha3::{
        Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader as _},
    };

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
            simd.execute(ShakeJobs {
                pk_seed: &self.pk_seed,
                adrs: &self.adrs,
                steps: &self.steps,
                msgs,
            });
            out
        }
    }

    fn reference(job: &RunJobs, j: usize) -> [u8; MAX_N] {
        let n = job.pk_seed.len();
        let mut adrs = job.adrs[j];
        if job.pairs {
            let mut h = Shake256::default();
            h.update(&job.pk_seed);
            h.update(adrs.as_bytes());
            h.update(&job.vals[2 * j][..n]);
            h.update(&job.vals[2 * j + 1][..n]);
            let mut out = [0u8; MAX_N];
            h.finalize_xof().read(&mut out[..n]);
            return out;
        }
        let mut val = job.vals[j];
        let start = u32::from_be_bytes(adrs.as_bytes()[28..32].try_into().unwrap());
        for s in 0..u32::from(job.steps[j]) {
            adrs.set_hash_address(start + s);
            let mut h = Shake256::default();
            h.update(&job.pk_seed);
            h.update(adrs.as_bytes());
            h.update(&val[..n]);
            h.finalize_xof().read(&mut val[..n]);
        }
        val
    }

    fn check_jobs(job: &RunJobs) {
        let n = job.pk_seed.len();
        let got = backends::run!(job);
        for (j, got) in got.iter().enumerate().take(job.adrs.len()) {
            assert_eq!(got[..n], reference(job, j)[..n], "job {j}");
        }
        let mut api = job.vals.clone();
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
            );
            api = out;
        } else {
            hash_jobs(&job.pk_seed, &job.adrs, &job.steps, Msgs::Chain(&mut api));
        }
        for j in 0..job.adrs.len() {
            assert_eq!(api[j][..n], got[j][..n], "job {j}");
        }
    }

    #[test]
    fn shake256_jobs_match_reference_on_all_backends() {
        for n in [16usize, 24, 32] {
            for pairs in [false, true] {
                for count in [1usize, 3, 17, 40] {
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
                    let inputs = if pairs { 2 * count } else { count };
                    let vals = (0..inputs)
                        .map(|j| core::array::from_fn(|b| (j * 41 + b * 11 + n) as u8))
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

    #[test]
    fn minifuzz_shake256_jobs() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                let n = *u.choose(&[16usize, 24, 32])?;
                let pairs = u.arbitrary::<bool>()?;
                let count = u.int_in_range(1usize..=40)?;
                let mut pk_seed = vec![0u8; n];
                u.fill_buffer(&mut pk_seed)?;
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

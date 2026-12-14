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
    Adrs, clear_rows,
    lanes::{self, LaneKernel, MAX_LANES, Msgs},
};
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};
use core::marker::PhantomData;

/// Initial SHA-256 state before absorbing the padded public seed.
const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants in schedule order.
const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// The first block of every PRF, F and SHA-256 H call is the same for a given key.
pub(super) fn sha256_midstate(pk_seed: &[u8], n: usize) -> [u32; 8] {
    struct Midstate([u8; 64]);

    impl<S: Simd> Operation<S> for Midstate {
        type Output = [u32; 8];

        fn portable(self, simd: S) -> Self::Output {
            // Broadcast the common block and read one copy of the resulting state.
            let (words, _) = self.0.as_chunks::<4>();
            let block = core::array::from_fn(|i| simd.u32_splat(u32::from_be_bytes(words[i])));
            Portable::compress(simd, &SHA256_IV, block)
                .map(|word| simd.u64_extract::<0>(simd.u32_as_u64(word)) as u32)
        }
    }

    let mut block = [0; 64];
    block[..n].copy_from_slice(&pk_seed[..n]);
    dispatch(Midstate(block))
}

/// Lane-parallel SHA-256 compression of one block per lane, starting from `mid`.
trait Compress<S: Simd> {
    fn compress(simd: S, mid: &[u32; 8], w: [S::U32; 16]) -> [S::U32; 8];
}

struct Portable;
struct X86;

macro_rules! sha256_rounds {
    ($simd:expr, $mid:expr, $w:expr, $xor3:ident, $ch:ident, $maj:ident) => {{
        let simd = $simd;
        let mid: &[u32; 8] = $mid;
        let mut w = $w;
        let mut a = simd.u32_splat(mid[0]);
        let mut b = simd.u32_splat(mid[1]);
        let mut c = simd.u32_splat(mid[2]);
        let mut d = simd.u32_splat(mid[3]);
        let mut e = simd.u32_splat(mid[4]);
        let mut f = simd.u32_splat(mid[5]);
        let mut g = simd.u32_splat(mid[6]);
        let mut h = simd.u32_splat(mid[7]);

        macro_rules! round {
            ($q:expr, $r:expr) => {{
                if $q > 0 {
                    let w15 = w[($r + 1) & 15];
                    let w2 = w[($r + 14) & 15];
                    let s0 = $xor3!(
                        simd,
                        simd.u32_rotate_right::<7>(w15),
                        simd.u32_rotate_right::<18>(w15),
                        simd.u32_shr::<3>(w15)
                    );
                    let s1 = $xor3!(
                        simd,
                        simd.u32_rotate_right::<17>(w2),
                        simd.u32_rotate_right::<19>(w2),
                        simd.u32_shr::<10>(w2)
                    );
                    w[$r] =
                        simd.u32_add(simd.u32_add(w[$r], s0), simd.u32_add(w[($r + 9) & 15], s1));
                }
                let s1 = $xor3!(
                    simd,
                    simd.u32_rotate_right::<6>(e),
                    simd.u32_rotate_right::<11>(e),
                    simd.u32_rotate_right::<25>(e)
                );
                let t1 = simd.u32_add(
                    simd.u32_add(simd.u32_add(h, s1), $ch!(simd, e, f, g)),
                    simd.u32_add(simd.u32_splat(SHA256_K[16 * $q + $r]), w[$r]),
                );
                let s0 = $xor3!(
                    simd,
                    simd.u32_rotate_right::<2>(a),
                    simd.u32_rotate_right::<13>(a),
                    simd.u32_rotate_right::<22>(a)
                );
                let t2 = simd.u32_add(s0, $maj!(simd, a, b, c));
                h = g;
                g = f;
                f = e;
                e = simd.u32_add(d, t1);
                d = c;
                c = b;
                b = a;
                a = simd.u32_add(t1, t2);
            }};
        }

        for q in 0..4 {
            round!(q, 0);
            round!(q, 1);
            round!(q, 2);
            round!(q, 3);
            round!(q, 4);
            round!(q, 5);
            round!(q, 6);
            round!(q, 7);
            round!(q, 8);
            round!(q, 9);
            round!(q, 10);
            round!(q, 11);
            round!(q, 12);
            round!(q, 13);
            round!(q, 14);
            round!(q, 15);
        }

        [
            simd.u32_add(a, simd.u32_splat(mid[0])),
            simd.u32_add(b, simd.u32_splat(mid[1])),
            simd.u32_add(c, simd.u32_splat(mid[2])),
            simd.u32_add(d, simd.u32_splat(mid[3])),
            simd.u32_add(e, simd.u32_splat(mid[4])),
            simd.u32_add(f, simd.u32_splat(mid[5])),
            simd.u32_add(g, simd.u32_splat(mid[6])),
            simd.u32_add(h, simd.u32_splat(mid[7])),
        ]
    }};
}

macro_rules! xor3_portable {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u32_xor($simd.u32_xor($x, $y), $z)
    };
}

macro_rules! ch_portable {
    ($simd:expr, $e:expr, $f:expr, $g:expr) => {
        $simd.u32_select($e, $f, $g)
    };
}

macro_rules! maj_portable {
    ($simd:expr, $a:expr, $b:expr, $c:expr) => {
        $simd.u32_or(
            $simd.u32_and($a, $b),
            $simd.u32_and($c, $simd.u32_or($a, $b)),
        )
    };
}

// VPTERNLOGD truth tables, indexed by 4a + 2b + c: parity 0x96, choose 0xCA, majority 0xE8.

macro_rules! xor3_x86_v4c {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u32_ternary::<0x96>($x, $y, $z)
    };
}

macro_rules! ch_x86_v4c {
    ($simd:expr, $e:expr, $f:expr, $g:expr) => {
        $simd.u32_ternary::<0xCA>($e, $f, $g)
    };
}

macro_rules! maj_x86_v4c {
    ($simd:expr, $a:expr, $b:expr, $c:expr) => {
        $simd.u32_ternary::<0xE8>($a, $b, $c)
    };
}

impl<S: Simd> Compress<S> for Portable {
    #[inline(always)]
    fn compress(simd: S, mid: &[u32; 8], w: [S::U32; 16]) -> [S::U32; 8] {
        sha256_rounds!(simd, mid, w, xor3_portable, ch_portable, maj_portable)
    }
}

impl<S: X86V4C> Compress<S> for X86 {
    #[inline(always)]
    fn compress(simd: S, mid: &[u32; 8], w: [S::U32; 16]) -> [S::U32; 8] {
        sha256_rounds!(simd, mid, w, xor3_x86_v4c, ch_x86_v4c, maj_x86_v4c)
    }
}

/// Lane-parallel state for `NW = n / 4` output words and `MW` message words, one lane per `U32`
/// lane.
struct WordLanes<'a, S: Simd, C, const NW: usize, const MW: usize> {
    simd: S,
    mid: &'a [u32; 8],
    adrs: &'a [Adrs],
    msgs: Msgs<'a>,
    head: [[u32; MAX_LANES]; 4],
    chain_lo: [u32; MAX_LANES],
    hash: [u32; MAX_LANES],
    msg: [[u32; MAX_LANES]; MW],
    compress: PhantomData<C>,
}

impl<S: Simd, C: Compress<S>, const NW: usize, const MW: usize> LaneKernel
    for WordLanes<'_, S, C, NW, MW>
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U32_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) {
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
        for (w, chunk) in chunks.enumerate() {
            self.msg[w][lane] = u32::from_be_bytes(*chunk);
        }
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        let out = self.msgs.output(job);
        for (chunk, words) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.msg[..NW]) {
            *chunk = words[lane].to_be_bytes();
        }
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize) {
        self.hash[lane] = self.hash[lane].wrapping_add(1);
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let hash = simd.u32_load(&self.hash);
        let m: [S::U32; MW] = core::array::from_fn(|i| simd.u32_load(&self.msg[i]));
        let mut w = [simd.u32_splat(0); 16];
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
        let state = C::compress(simd, self.mid, w);
        for (words, &out) in self.msg.iter_mut().zip(&state[..NW]) {
            simd.u32_store(out, words);
        }
    }
}

/// Blocks hashed side by side by the NEON kernel.
const HW_LANES: usize = 4;

/// Compresses `L` independent blocks from the same midstate. Interleaving lets a round on one block
/// overlap a dependency in another.
#[inline(always)]
fn compress_hw<S: Neon, const L: usize>(
    simd: S,
    mid: [S::U32x4; 2],
    mut w: [[S::U32x4; 4]; L],
) -> [[S::U32x4; 2]; L] {
    let mut abcd = [mid[0]; L];
    let mut efgh = [mid[1]; L];
    for q in 0..4 {
        for r in 0..4 {
            let k = simd.u32x4_load(&SHA256_K[16 * q + 4 * r..]);
            for ((w, abcd), efgh) in w.iter_mut().zip(&mut abcd).zip(&mut efgh) {
                if q > 0 {
                    let s0 = simd.sha256_su0(w[r], w[(r + 1) % 4]);
                    w[r] = simd.sha256_su1(s0, w[(r + 2) % 4], w[(r + 3) % 4]);
                }
                let wk = simd.u32x4_add(w[r], k);
                let prev = *abcd;
                *abcd = simd.sha256_h(prev, *efgh, wk);
                *efgh = simd.sha256_h2(*efgh, prev, wk);
            }
        }
    }
    core::array::from_fn(|l| {
        [
            simd.u32x4_add(abcd[l], mid[0]),
            simd.u32x4_add(efgh[l], mid[1]),
        ]
    })
}

/// Per-block state for `NB = n` output bytes and `MB` message bytes, one lane per block.
struct BlockLanes<'a, S: Neon, const NB: usize, const MB: usize> {
    simd: S,
    mid: [S::U32x4; 2],
    adrs: &'a [Adrs],
    msgs: Msgs<'a>,
    block: [[u8; 64]; HW_LANES],
}

impl<S: Neon, const NB: usize, const MB: usize> LaneKernel for BlockLanes<'_, S, NB, MB> {
    #[inline(always)]
    fn lanes(&self) -> usize {
        HW_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) {
        let block = &mut self.block[lane];
        block[..22].copy_from_slice(&self.adrs[job].compressed());
        let [first, second] = self.msgs.message(job, NB);
        block[22..22 + NB].copy_from_slice(first);
        block[22 + NB..22 + NB + second.len()].copy_from_slice(second);
        block[22 + MB..].fill(0);
        block[22 + MB] = 0x80;
        block[56..].copy_from_slice(&(((64 + 22 + MB) * 8) as u64).to_be_bytes());
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        self.msgs.output(job)[..NB].copy_from_slice(&self.block[lane][22..22 + NB]);
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize) {
        let block = &mut self.block[lane];
        let hash = u32::from_be_bytes(block[18..22].try_into().unwrap());
        block[18..22].copy_from_slice(&hash.wrapping_add(1).to_be_bytes());
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let w = core::array::from_fn(|l| {
            core::array::from_fn(|i| simd.u32x4_load_be(&self.block[l][16 * i..]))
        });
        let state = compress_hw::<S, HW_LANES>(simd, self.mid, w);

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
}

impl Sha256Jobs<'_> {
    #[inline(always)]
    fn run_words<S: Simd, C: Compress<S>>(self, simd: S) {
        macro_rules! go {
            ($nw:literal, $mw:literal) => {{
                debug_assert!(S::U32_LANES <= MAX_LANES);
                let mut kernel = WordLanes::<S, C, $nw, $mw> {
                    simd,
                    mid: self.mid,
                    adrs: self.adrs,
                    msgs: self.msgs,
                    head: [[0; MAX_LANES]; 4],
                    chain_lo: [0; MAX_LANES],
                    hash: [0; MAX_LANES],
                    msg: [[0; MAX_LANES]; $mw],
                    compress: PhantomData,
                };
                lanes::run(&mut kernel, self.steps);
                clear_rows(&mut kernel.msg);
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
                    msgs: self.msgs,
                    block: [[0; 64]; HW_LANES],
                };
                lanes::run(&mut kernel, self.steps);
                clear_rows(&mut kernel.block);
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
        self.run_words::<S, Portable>(simd);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.run_words::<S, X86>(simd);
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
/// `n = 16`.
#[inline]
pub(super) fn hash_jobs(mid: &[u32; 8], n: usize, adrs: &[Adrs], steps: &[u8], msgs: Msgs<'_>) {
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
    use sha2::{Digest as _, Sha256};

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
            simd.execute(Sha256Jobs {
                mid: &mid,
                n,
                adrs: &self.adrs,
                steps: &self.steps,
                msgs,
            });
            out
        }
    }

    fn reference(job: &RunJobs, j: usize) -> [u8; MAX_N] {
        let n = job.pk_seed.len();
        let mut pad = [0u8; 64];
        pad[..n].copy_from_slice(&job.pk_seed);
        let mut adrs = job.adrs[j];
        let mut out = [0u8; MAX_N];
        if job.pairs {
            let mut h = Sha256::new();
            h.update(pad);
            h.update(adrs.compressed());
            h.update(&job.vals[2 * j][..n]);
            h.update(&job.vals[2 * j + 1][..n]);
            out[..n].copy_from_slice(&h.finalize()[..n]);
            return out;
        }
        out = job.vals[j];
        let start = u32::from_be_bytes(adrs.as_bytes()[28..32].try_into().unwrap());
        for s in 0..u32::from(job.steps[j]) {
            adrs.set_hash_address(start + s);
            let mut h = Sha256::new();
            h.update(pad);
            h.update(adrs.compressed());
            h.update(&out[..n]);
            out[..n].copy_from_slice(&h.finalize()[..n]);
        }
        out
    }

    fn check_jobs(job: &RunJobs) {
        let n = job.pk_seed.len();
        let got = backends::run!(job);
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
        for n in [16usize, 24, 32] {
            for pairs in [false, true] {
                if pairs && n != 16 {
                    continue;
                }
                for count in [1usize, 3, 17, 40] {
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
                    let inputs = if pairs { 2 * count } else { count };
                    let vals = (0..inputs)
                        .map(|j| core::array::from_fn(|b| (j * 29 + b * 7 + n) as u8))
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
                let n = *u.choose(&[16usize, 24, 32])?;
                let pairs = n == 16 && u.arbitrary::<bool>()?;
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
                    a.set_hash_address(u32::from_be_bytes(bytes[28..32].try_into().unwrap()) >> 8);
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

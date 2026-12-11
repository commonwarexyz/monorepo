//! FAEST v3.0 random oracles (H0, H1, H2_0..H2_3, H3, H4, H5) over SHAKE128 / SHAKE256.
//!
//! Batched H1 leaf-tree hashing, H5 VOLE mask hashing, and H2_3 challenge grinding run through
//! multi-lane Keccak-p[1600, 24] on `commonware-simd` (8-way AVX-512, 4-way AVX2, 2-way NEON/SVE2,
//! 1-way scalar) with zero `unsafe` code.

use super::params::{IV_SIZE, MAX_LAMBDA_BYTES, N_MASK, N_MASK_BYTES};
use commonware_simd::{Operation, Simd, dispatch};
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

#[inline(always)]
fn keccak_round_simd<S: Simd>(simd: S, a: &mut [S::U64; KECCAK_WORDS], rc: u64) {
    let mut c = [a[0]; 5];
    for x in 0..5 {
        let low = simd.u64_xor3(a[x], a[x + 5], a[x + 10]);
        c[x] = simd.u64_xor3(low, a[x + 15], a[x + 20]);
    }
    let mut d = c;
    for x in [0, 2, 4, 1, 3] {
        d[x] = simd.u64_xor(c[(x + 4) % 5], simd.u64_rotate_left::<1>(c[(x + 1) % 5]));
    }
    let mut b = *a;
    macro_rules! rho_pi {
        ($($from:literal => $to:literal, $offset:literal;)*) => {$(
            b[$to] = simd.u64_rotate_left::<$offset>(simd.u64_xor(a[$from], d[$from % 5]));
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
            let unmasked = simd.u64_andnot(b[row + (x + 2) % 5], b[row + (x + 1) % 5]);
            a[row + x] = simd.u64_xor(b[row + x], unmasked);
        }
    }
    a[0] = simd.u64_xor(a[0], simd.u64_splat(rc));
}

#[inline(always)]
fn keccak_p1600_streams<S: Simd>(simd: S, states: &mut [[u64; STREAMS]; KECCAK_WORDS], count: usize) {
    const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
    for first in (0..count).step_by(S::U64_LANES) {
        let mut a = [simd.u64_splat(0); KECCAK_WORDS];
        for w in 0..KECCAK_WORDS {
            a[w] = simd.u64_load(&states[w][first..]);
        }
        for rc in ROUND_CONSTANTS {
            keccak_round_simd(simd, &mut a, rc);
        }
        for w in 0..KECCAK_WORDS {
            simd.u64_store(a[w], &mut states[w][first..]);
        }
    }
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
fn xor_byte_lane(states: &mut [[u64; STREAMS]; KECCAK_WORDS], lane: usize, byte_pos: usize, b: u8) {
    states[byte_pos >> 3][lane] ^= u64::from(b) << ((byte_pos & 7) * 8);
}

#[inline(always)]
fn extract_lane_bytes(
    states: &[[u64; STREAMS]; KECCAK_WORDS],
    lane: usize,
    dst: &mut [u8],
) {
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
fn check_trailing_zero_bits(buf: &[u8], start: usize, lb: usize) -> bool {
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

    impl<S: Simd> Operation<S> for H1BatchOp<'_> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            if self.inputs.is_empty() {
                return;
            }
            let rate = shake_rate(self.lambda);
            let rate_words = rate / 8;
            let out_len = 2 * (self.lambda / 8);
            let msg_len = self.inputs[0].len();
            let full_blocks = msg_len / rate;
            let rem = msg_len % rate;
            let mut states = [[0u64; STREAMS]; KECCAK_WORDS];

            let mut base = 0usize;
            while base < self.inputs.len() {
                let count = (self.inputs.len() - base).min(STREAMS);
                states.fill([0u64; STREAMS]);
                for blk in 0..full_blocks {
                    let off = blk * rate;
                    for lane in 0..count {
                        let chunk = &self.inputs[base + lane][off..off + rate];
                        for w in 0..rate_words {
                            let word =
                                u64::from_le_bytes(chunk[w * 8..(w + 1) * 8].try_into().unwrap());
                            states[w][lane] ^= word;
                        }
                    }
                    keccak_p1600_streams(simd, &mut states, count);
                }

                let tail_off = full_blocks * rate;
                for lane in 0..count {
                    let tail = &self.inputs[base + lane][tail_off..];
                    for (idx, &b) in tail.iter().enumerate() {
                        xor_byte_lane(&mut states, lane, idx, b);
                    }
                    xor_byte_lane(&mut states, lane, rem, DOMAIN_H1);
                }
                if rem + 1 == rate {
                    keccak_p1600_streams(simd, &mut states, count);
                    for lane in 0..count {
                        xor_byte_lane(&mut states, lane, 0, SHAKE_PAD);
                        xor_byte_lane(&mut states, lane, rate - 1, 0x80);
                    }
                } else {
                    for lane in 0..count {
                        xor_byte_lane(&mut states, lane, rem + 1, SHAKE_PAD);
                        xor_byte_lane(&mut states, lane, rate - 1, 0x80);
                    }
                }
                keccak_p1600_streams(simd, &mut states, count);

                for lane in 0..count {
                    extract_lane_bytes(&states, lane, &mut self.out[base + lane][..out_len]);
                }
                base += count;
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
    let w2 = u64::from(e)
        | (u64::from(u32::from_le_bytes(l_e[0..4].try_into().unwrap())) << 32);
    states[2][lane] = w2;
    let mut pos = 24usize;
    let mut src = 4usize;
    while src + 8 <= lb {
        states[pos >> 3][lane] =
            u64::from_le_bytes(l_e[src..src + 8].try_into().unwrap());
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

    impl<S: Simd> Operation<S> for H5ProverOp<'_> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            let lb = self.lambda / 8;
            let rate = shake_rate(self.lambda);
            let iv0 = u64::from_le_bytes(self.iv[0..8].try_into().unwrap());
            let iv1 = u64::from_le_bytes(self.iv[8..16].try_into().unwrap());
            let mut states = [[0u64; STREAMS]; KECCAK_WORDS];
            let mut l1 = [0u8; MAX_LAMBDA_BYTES];
            let mut vt = [0u8; N_MASK_BYTES];
            let mut h1 = [0u8; N_MASK_BYTES];

            let mut e = 0usize;
            while e < self.l0.len() {
                let pairs = (self.l0.len() - e).min(STREAMS / 2);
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
                keccak_p1600_streams(simd, &mut states, 2 * pairs);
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

    impl<S: Simd> Operation<S> for H5VerifierOp<'_> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            let lb = self.lambda / 8;
            let rate = shake_rate(self.lambda);
            let iv0 = u64::from_le_bytes(self.iv[0..8].try_into().unwrap());
            let iv1 = u64::from_le_bytes(self.iv[8..16].try_into().unwrap());
            let mut states = [[0u64; STREAMS]; KECCAK_WORDS];
            let mut h_e = [0u8; N_MASK_BYTES];

            let mut e = 0usize;
            while e < self.l_prime.len() {
                let count = (self.l_prime.len() - e).min(STREAMS);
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
                keccak_p1600_streams(simd, &mut states, count);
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
    ctr_byte_off: usize,
    lambda: usize,
}

impl GrindCtx {
    /// Absorbs `prefix` (whose trailing partial block has room for 4-byte counter + domain + pad).
    pub(crate) fn new(prefix: &[u8], lambda: usize) -> Self {
        let rate = shake_rate(lambda);
        let rate_words = rate / 8;
        let full_blocks = prefix.len() / rate;
        let rem = prefix.len() % rate;
        debug_assert!(rem + 6 <= rate);

        let mut base = [0u64; KECCAK_WORDS];
        for blk in 0..full_blocks {
            let off = blk * rate;
            for w in 0..rate_words {
                base[w] ^= u64::from_le_bytes(prefix[off + w * 8..off + (w + 1) * 8].try_into().unwrap());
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
            ctr_byte_off: rem,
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

        impl<S: Simd> Operation<S> for GrindSearchOp<'_> {
            type Output = (u32, [u8; MAX_LAMBDA_BYTES]);

            #[inline(always)]
            fn portable(self, simd: S) -> Self::Output {
                let lb = self.ctx.lambda / 8;
                let byte_off = self.ctx.ctr_byte_off;
                let w_ctr = byte_off >> 3;
                let bit_shift = (byte_off & 7) * 8;
                let mut states = [[0u64; STREAMS]; KECCAK_WORDS];
                let mut cand = [0u8; MAX_LAMBDA_BYTES];
                let mut ctr = self.start_ctr;

                loop {
                    let count = (u32::MAX - ctr).min((STREAMS - 1) as u32) as usize + 1;
                    for w in 0..KECCAK_WORDS {
                        states[w] = [self.ctx.base_padded[w]; STREAMS];
                    }
                    for lane in 0..count {
                        let c = ctr + lane as u32;
                        let lo = u64::from(c) << bit_shift;
                        states[w_ctr][lane] ^= lo;
                        if bit_shift > 32 {
                            states[w_ctr + 1][lane] ^= u64::from(c) >> (64 - bit_shift);
                        }
                    }
                    keccak_p1600_streams(simd, &mut states, count);
                    for lane in 0..count {
                        extract_lane_bytes(&states, lane, &mut cand[..lb]);
                        if check_trailing_zero_bits(&cand, self.zero_start_bit, lb) {
                            return (ctr + lane as u32, cand);
                        }
                    }
                    ctr = ctr
                        .checked_add(count as u32)
                        .expect("FAEST grinding counter exhausted");
                }
            }
        }

        dispatch(GrindSearchOp {
            ctx: self,
            start_ctr,
            zero_start_bit,
        })
    }
}

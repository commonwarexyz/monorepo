//! FAEST v3.0 random oracles (H0, H1, H2_0..H2_3, H3, H4, H5) over SHAKE128 / SHAKE256.
//!
//! Batched H1 leaf-tree hashing, H5 VOLE mask hashing, and H2_3 challenge grinding run through
//! the shared `Keccak-f[1600]` permutation. Armv9 overlaps two vector lanes with a scalar state.

use super::params::{IV_SIZE, MAX_LAMBDA_BYTES, N_MASK, N_MASK_BYTES};
use commonware_cryptography::{hash::find_counter, secret::WipeOnDrop};
use commonware_cryptography_keccak::{
    self as keccak, SHAKE128, SHAKE256, Sponge, WORDS as KECCAK_WORDS,
};
use commonware_simd::{ArmV9, Operation, Simd, dispatch};
use core::cell::RefCell;
pub(crate) use h1::shake_h1_batch;
use zeroize::{Zeroize, optimization_barrier};

/// Maximum number of independent states in the permutation buffer.
const STREAMS: usize = 8;

/// SHAKE domain suffix including the first padding bit.
const SHAKE_PAD: u8 = 0x1f;

#[inline(always)]
const fn shake_rate(lambda: usize) -> usize {
    if lambda == 128 { SHAKE128 } else { SHAKE256 }
}

/// Number of states in one batch of independent hashes.
struct BatchStreams;

impl<S: Simd> Operation<S> for BatchStreams {
    type Output = usize;

    #[inline(always)]
    fn portable(self, _: S) -> usize {
        S::U64_LANES
    }

    #[inline(always)]
    fn arm_v9(self, _: S) -> usize
    where
        S: ArmV9,
    {
        3
    }
}

/// Number of pairs of H5 inputs to process together for the prover.
struct H5ProverPairs;

impl<S: Simd> Operation<S> for H5ProverPairs {
    type Output = usize;

    #[inline(always)]
    fn portable(self, _: S) -> usize {
        if S::U64_LANES >= 2 {
            S::U64_LANES / 2
        } else {
            1
        }
    }

    #[inline(always)]
    fn arm_v9(self, _: S) -> usize
    where
        S: ArmV9,
    {
        3
    }
}

/// Vectors with a word of several states in each. The prover wipes them.
struct StateVectors<S: Simd> {
    simd: S,
    words: [S::U64; KECCAK_WORDS],
}

impl<S: Simd> StateVectors<S> {
    #[inline(always)]
    fn blank(simd: S) -> Self {
        Self {
            simd,
            words: [simd.u64_splat(0); KECCAK_WORDS],
        }
    }
}

impl<S: Simd> Zeroize for StateVectors<S> {
    #[inline(always)]
    fn zeroize(&mut self) {
        self.words = [self.simd.u64_splat(0); KECCAK_WORDS];
        optimization_barrier(&self.words);
    }
}

/// Permutes the first `count` independent Keccak states in `states`.
///
/// The kernels work in `vectors`, and an Armv9 kernel keeps one state in `scalar`.
struct PermuteStreams<'a, S: Simd> {
    states: &'a mut [[u64; STREAMS]; KECCAK_WORDS],
    vectors: &'a mut StateVectors<S>,
    scalar: &'a mut [u64; KECCAK_WORDS],
    count: usize,
}

impl<S: Simd> Operation<S> for PermuteStreams<'_, S> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self {
            states,
            vectors,
            count,
            ..
        } = self;
        let a = &mut vectors.words;
        const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
        for first in (0..count).step_by(S::U64_LANES) {
            for (aw, row) in a.iter_mut().zip(states.iter()) {
                *aw = simd.u64_load(&row[first..]);
            }
            keccak::permute_many(simd, a);
            for (aw, row) in a.iter().zip(states.iter_mut()) {
                simd.u64_store(*aw, &mut row[first..]);
            }
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let Self {
            states,
            vectors,
            scalar: s,
            count,
        } = self;
        let a = &mut vectors.words;

        // Process triples as a vector pair and one independent scalar state.
        let mut first = 0usize;
        while first + 3 <= count {
            for ((aw, sw), row) in a.iter_mut().zip(s.iter_mut()).zip(states.iter()) {
                *aw = simd.u64_load(&row[first..]);
                *sw = row[first + 2];
            }
            keccak::permute_hybrid(simd, a, s);
            for ((aw, sw), row) in a.iter().zip(s.iter()).zip(states.iter_mut()) {
                simd.u64_store(*aw, &mut row[first..]);
                row[first + 2] = *sw;
            }
            first += 3;
        }

        // A remainder of two fills a vector. A single state uses the scalar permutation.
        if first + 2 <= count {
            for (aw, row) in a.iter_mut().zip(states.iter()) {
                *aw = simd.u64_load(&row[first..]);
            }
            keccak::permute_many(simd, a);
            for (aw, row) in a.iter().zip(states.iter_mut()) {
                simd.u64_store(*aw, &mut row[first..]);
            }
            first += 2;
        }
        if first < count {
            for (sw, row) in s.iter_mut().zip(states.iter()) {
                *sw = row[first];
            }
            keccak::permute(s);
            for (sw, row) in s.iter().zip(states.iter_mut()) {
                row[first] = *sw;
            }
        }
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

/// A SHAKE computation at the rate of a parameter set.
///
/// It has no destructor, because a verifier uses it too. An owner that hashes a secret wipes it.
pub(crate) enum ShakeCtx {
    S128(Sponge<SHAKE128>),
    S256(Sponge<SHAKE256>),
}

impl ShakeCtx {
    #[inline]
    pub(crate) const fn new(lambda: usize) -> Self {
        if lambda == 128 {
            Self::S128(Sponge::new())
        } else {
            Self::S256(Sponge::new())
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::S128(h) => h.update(data),
            Self::S256(h) => h.update(data),
        }
    }

    /// Ends the input with a domain and fills the outputs in turn.
    #[inline]
    fn finalize<const N: usize>(&mut self, domain_sep: u8, outs: [&mut [u8]; N]) {
        self.update(&[domain_sep]);
        match self {
            Self::S128(h) => {
                let mut reader = h.finish();
                outs.into_iter().for_each(|out| reader.read(out));
            }
            Self::S256(h) => {
                let mut reader = h.finish();
                outs.into_iter().for_each(|out| reader.read(out));
            }
        }
    }

    #[inline]
    pub(crate) fn finalize_domain(&mut self, domain_sep: u8, out: &mut [u8]) {
        self.finalize(domain_sep, [out]);
    }

    #[inline]
    pub(crate) fn finalize_h3(&mut self, root_key: &mut [u8], iv_pre: &mut [u8; IV_SIZE]) {
        self.finalize(DOMAIN_H3, [root_key, iv_pre]);
    }
}

/// Domain for deriving the leaf hash key from the IV.
pub(crate) const DOMAIN_H0: u8 = 0;

/// Domain for tree commitments and their combined digest.
pub(crate) const DOMAIN_H1: u8 = 1;

/// Domain for the public key and message digest.
pub(crate) const DOMAIN_H2_0: u8 = 8;

/// Domain for the commitment challenge.
pub(crate) const DOMAIN_H2_1: u8 = 9;

/// Domain for the VOLE consistency challenge.
pub(crate) const DOMAIN_H2_2: u8 = 10;

/// Domain for the opening challenge and its grinding counter.
pub(crate) const DOMAIN_H2_3: u8 = 11;

/// Domain for deriving the root seed and the input of the IV.
const DOMAIN_H3: u8 = 3;

/// Domain for deriving the seed expansion IV.
pub(crate) const DOMAIN_H4: u8 = 4;

/// Domain for the mask bits of a multiplication gate.
pub(crate) const DOMAIN_H5: u8 = 5;

/// Derives the IV with a new `ctx`.
#[inline]
pub(crate) fn h4(ctx: &mut ShakeCtx, iv_pre: &[u8; IV_SIZE], mu: &[u8]) -> [u8; IV_SIZE] {
    ctx.update(iv_pre);
    ctx.update(mu);
    let mut iv = [0u8; IV_SIZE];
    ctx.finalize_domain(DOMAIN_H4, &mut iv);
    iv
}

mod h1 {
    use super::{
        DOMAIN_H1, KECCAK_WORDS, MAX_LAMBDA_BYTES, SHAKE_PAD, SHAKE128, STREAMS, keccak, shake_rate,
    };
    use commonware_simd::{ArmV9, Operation, Simd, dispatch};

    /// Hashes equal-length inputs, appending the H1 domain byte before SHAKE padding.
    pub(crate) fn shake_h1_batch(
        inputs: &[&[u8]],
        lambda: usize,
        out: &mut [[u8; MAX_LAMBDA_BYTES * 2]],
    ) {
        dispatch(H1BatchOp {
            inputs,
            lambda,
            out,
        });
    }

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
            let lanes = S::U64_LANES;
            const { assert!(STREAMS.is_multiple_of(S::U64_LANES)) };
            let rate = shake_rate(self.lambda);
            let rate_words = rate / 8;
            let out_len = 2 * (self.lambda / 8);
            let out_words = out_len / 8;
            let msg_len = self.inputs[0].len();
            let full_blocks = msg_len / rate;
            let rem = msg_len % rate;
            let mut wbuf = [0u64; STREAMS];
            let mut tail_words = [[0u64; STREAMS]; SHAKE128 / 8];

            // Absorb complete blocks together. A partially filled group must read only active
            // inputs.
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
                        keccak::permute_many(simd, &mut a);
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
                        keccak::permute_many(simd, &mut a);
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
                        keccak::permute_many(simd, &mut a);
                    }
                }

                // Append the H1 domain byte. If it fills the block, SHAKE padding starts in the
                // next block.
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
                    keccak::permute_many(simd, &mut a);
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
                keccak::permute_many(simd, &mut a);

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
            let mut tail_words = [[0u64; 3]; SHAKE128 / 8];
            let last_w = (rate - 1) >> 3;
            let last_bit = 0x80u64 << (((rate - 1) & 7) * 8);

            // Keep the same two vector lanes and one scalar lane across all blocks of a triple.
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
                    keccak::permute_hybrid(simd, &mut a, &mut s);
                }

                // Append the domain and padding at the same byte offsets in all three states.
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
                    keccak::permute_hybrid(simd, &mut a, &mut s);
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
                keccak::permute_hybrid(simd, &mut a, &mut s);

                for ((w, &aw), &sw) in a.iter().enumerate().take(out_words).zip(s.iter()) {
                    simd.u64_store(aw, &mut wbuf);
                    let woff = w * 8;
                    self.out[base][woff..woff + 8].copy_from_slice(&wbuf[0].to_le_bytes());
                    self.out[base + 1][woff..woff + 8].copy_from_slice(&wbuf[1].to_le_bytes());
                    self.out[base + 2][woff..woff + 8].copy_from_slice(&sw.to_le_bytes());
                }
                base += 3;
            }

            // Use the vector path for the last one or two inputs.
            if base < self.inputs.len() {
                H1BatchOp {
                    inputs: &self.inputs[base..],
                    lambda: self.lambda,
                    out: &mut self.out[base..],
                }
                .portable(simd);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{super::ShakeCtx, *};
        use commonware_simd::check_consistent;
        use core::array;

        struct Check<'a> {
            inputs: &'a [&'a [u8]],
            lambda: usize,
        }

        impl<S: Simd> Operation<S> for &Check<'_> {
            type Output = Vec<[u8; 2 * MAX_LAMBDA_BYTES]>;

            fn portable(self, simd: S) -> Self::Output {
                let mut out = vec![[0; 2 * MAX_LAMBDA_BYTES]; self.inputs.len()];
                simd.execute(H1BatchOp {
                    inputs: self.inputs,
                    lambda: self.lambda,
                    out: &mut out,
                });
                out
            }
        }

        #[test]
        fn batches_match_individual_hashes() {
            // Offset each input so a lane swap changes the digest.
            let data: [u8; 2 * SHAKE128 + STREAMS] = array::from_fn(|i| i as u8);
            for lambda in [128, 192, 256] {
                let rate = shake_rate(lambda);
                for len in [0, rate - 2, rate - 1, rate, 2 * rate - 1, 2 * rate] {
                    let inputs: [&[u8]; STREAMS + 1] = array::from_fn(|i| &data[i..i + len]);

                    // A domain byte at the end of a block pushes padding into the next one.
                    let expected = inputs.map(|input| {
                        let mut hash = ShakeCtx::new(lambda);
                        hash.update(input);
                        let mut digest = [0; 2 * MAX_LAMBDA_BYTES];
                        hash.finalize_domain(DOMAIN_H1, &mut digest[..2 * (lambda / 8)]);
                        digest
                    });

                    // Include incomplete vector groups and both tails of an Armv9 triple.
                    for count in 0..=inputs.len() {
                        let check = Check {
                            inputs: &inputs[..count],
                            lambda,
                        };
                        assert_eq!(check_consistent(|| &check), expected[..count]);
                    }
                }
            }
        }
    }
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
    // Even the largest H5 input fits in a single SHAKE block (53 bytes before padding).
    //
    //     IV (16) | e (4, little-endian) | l_e (16, 24 or 32) | domain (1)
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

/// Working values of [h5_batch_prover].
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct H5Scratch {
    states: [[u64; STREAMS]; KECCAK_WORDS],
    scalar: [u64; KECCAK_WORDS],
    l1: [u8; MAX_LAMBDA_BYTES],
    vt: [u8; N_MASK_BYTES],
    h1: [u8; N_MASK_BYTES],
}

impl H5Scratch {
    pub(crate) const fn blank() -> Self {
        Self {
            states: [[0; STREAMS]; KECCAK_WORDS],
            scalar: [0; KECCAK_WORDS],
            l1: [0; MAX_LAMBDA_BYTES],
            vt: [0; N_MASK_BYTES],
            h1: [0; N_MASK_BYTES],
        }
    }
}

/// Evaluates `H5(iv, e, l0[e])` and `H5(iv, e, l0[e] ^ u)` for `e in 0..n_mult` in SIMD batches.
pub(crate) fn h5_batch_prover(
    scratch: &mut H5Scratch,
    iv: &[u8; IV_SIZE],
    l0: &[[u8; MAX_LAMBDA_BYTES]],
    u: &[u8],
    v_tilde: &mut [u8],
    c_mult_diff: &mut [u8],
    lambda: usize,
) {
    struct H5ProverOp<'a> {
        scratch: &'a mut H5Scratch,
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
            let max_pairs = simd.execute(H5ProverPairs);
            let H5Scratch {
                states,
                scalar,
                l1,
                vt,
                h1,
            } = self.scratch;
            let mut vectors = StateVectors::blank(simd);
            let mut vectors = WipeOnDrop::new(&mut vectors);

            let mut e = 0usize;

            // Keep the two hash inputs for each gate in adjacent lanes.
            while e < self.l0.len() {
                let pairs = (self.l0.len() - e).min(max_pairs);
                states.fill([0u64; STREAMS]);
                for p in 0..pairs {
                    let idx = e + p;
                    load_h5_lane(
                        states,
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
                        states,
                        2 * p + 1,
                        [iv0, iv1],
                        idx as u32,
                        &l1[..lb],
                        lb,
                        rate,
                    );
                }

                // The first result supplies the mask. The XOR of the pair supplies its correction.
                simd.execute(PermuteStreams {
                    states,
                    vectors: &mut vectors,
                    scalar,
                    count: 2 * pairs,
                });
                for p in 0..pairs {
                    let idx = e + p;
                    extract_lane_bytes(states, 2 * p, vt);
                    extract_lane_bytes(states, 2 * p + 1, h1);
                    mask_h5_tail(vt);
                    mask_h5_tail(h1);
                    let off = idx * N_MASK_BYTES;
                    self.v_tilde[off..off + N_MASK_BYTES].copy_from_slice(vt);
                    for j in 0..N_MASK_BYTES {
                        self.c_mult_diff[off + j] = vt[j] ^ h1[j];
                    }
                }
                e += pairs;
            }
        }
    }

    dispatch(H5ProverOp {
        scratch,
        iv,
        l0,
        u,
        v_tilde,
        c_mult_diff,
        lambda,
    });
}

/// Evaluates `H5(iv, e, l_prime[e])` for `e in 0..n_mult` in SIMD batches.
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
            let batch = simd.execute(BatchStreams);
            let mut states = [[0u64; STREAMS]; KECCAK_WORDS];
            let mut vectors = StateVectors::blank(simd);
            let mut scalar = [0u64; KECCAK_WORDS];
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

                // Apply the correction for each gate under its challenge mask.
                simd.execute(PermuteStreams {
                    states: &mut states,
                    vectors: &mut vectors,
                    scalar: &mut scalar,
                    count,
                });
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

/// Working values of [GrindCtx].
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct GrindScratch {
    /// State that absorbed the prefix, with the domain and the padding.
    base: [u64; KECCAK_WORDS],
    states: [[u64; STREAMS]; KECCAK_WORDS],
    scalar: [u64; KECCAK_WORDS],
}

impl GrindScratch {
    pub(crate) const fn blank() -> Self {
        Self {
            base: [0; KECCAK_WORDS],
            states: [[0; STREAMS]; KECCAK_WORDS],
            scalar: [0; KECCAK_WORDS],
        }
    }
}

/// Pre-absorbed prefix state for batched `H2_3` challenge grinding.
///
/// Only a signer searches for a counter. It wipes the scratch, because the prefix has proof values
/// that the signature does not contain.
pub(crate) struct GrindCtx<'a> {
    scratch: &'a mut GrindScratch,
    ctr_word: usize,
    lambda: usize,
}

impl<'a> GrindCtx<'a> {
    /// Absorbs the fixed prefix. It must end on a word boundary with room for the four-byte
    /// counter, domain byte and SHAKE padding in the final block.
    pub(crate) fn new(scratch: &'a mut GrindScratch, prefix: &[u8], lambda: usize) -> Self {
        let rate = shake_rate(lambda);
        let rate_words = rate / 8;
        let full_blocks = prefix.len() / rate;
        let rem = prefix.len() % rate;
        assert!(rem.is_multiple_of(8) && rem + 6 <= rate);

        // Absorb all complete blocks once for the entire counter search.
        let base = &mut scratch.base;
        base.fill(0);
        for blk in 0..full_blocks {
            let off = blk * rate;
            for w in 0..rate_words {
                base[w] ^=
                    u64::from_le_bytes(prefix[off + w * 8..off + (w + 1) * 8].try_into().unwrap());
            }
            keccak::permute(base);
        }

        let tail = &prefix[full_blocks * rate..];
        for (idx, &b) in tail.iter().enumerate() {
            base[idx >> 3] ^= u64::from(b) << ((idx & 7) * 8);
        }

        // Leave the counter word ready for the four-byte counter. The domain and padding are common
        // to all candidates.
        let dom_pos = rem + 4;
        let pad_pos = rem + 5;
        base[dom_pos >> 3] ^= u64::from(DOMAIN_H2_3) << ((dom_pos & 7) * 8);
        base[pad_pos >> 3] ^= u64::from(SHAKE_PAD) << ((pad_pos & 7) * 8);
        base[(rate - 1) >> 3] ^= 0x80u64 << (((rate - 1) & 7) * 8);

        Self {
            scratch,
            ctr_word: rem >> 3,
            lambda,
        }
    }

    /// Returns the first challenge with the required zero bits whose opening fits.
    pub(crate) fn find_opening(
        self,
        zero_start_bit: usize,
        open: impl FnMut(&[u8]) -> bool,
    ) -> (u32, [u8; MAX_LAMBDA_BYTES]) {
        struct GrindSearchOp<'a, F> {
            ctx: GrindCtx<'a>,
            zero_start_bit: usize,
            open: F,
        }

        impl<S: Simd, F: FnMut(&[u8]) -> bool> Operation<S> for GrindSearchOp<'_, F> {
            type Output = (u32, [u8; MAX_LAMBDA_BYTES]);

            #[inline(always)]
            fn portable(mut self, simd: S) -> Self::Output {
                let lb = self.ctx.lambda / 8;
                let batch = simd.execute(BatchStreams);
                let GrindScratch {
                    base,
                    states,
                    scalar,
                } = self.ctx.scratch;
                let mut vectors = StateVectors::blank(simd);
                let mut vectors = WipeOnDrop::new(&mut vectors);

                // One closure fills the states and the other reads them.
                let states = RefCell::new(states);
                find_counter(
                    0..=u32::MAX,
                    batch,
                    #[inline(always)]
                    |first, count| {
                        // All states share the padded prefix up to the counter.
                        let mut states = states.borrow_mut();
                        for (row, &word) in states.iter_mut().zip(base.iter()) {
                            *row = [word; STREAMS];
                        }
                        let counters = &mut states[self.ctx.ctr_word][..count];
                        for (lane, slot) in counters.iter_mut().enumerate() {
                            *slot ^= u64::from(first + lane as u32);
                        }
                        simd.execute(PermuteStreams {
                            states: &mut states,
                            vectors: &mut vectors,
                            scalar,
                            count,
                        });
                        Some(())
                    },
                    #[inline(always)]
                    |(), lane| {
                        // A rejected opening leaves the other lanes available.
                        let mut challenge = [0; MAX_LAMBDA_BYTES];
                        extract_lane_bytes(&states.borrow(), lane, &mut challenge[..lb]);
                        (check_trailing_zero_bits(&challenge, self.zero_start_bit, lb)
                            && (self.open)(&challenge[..lb]))
                        .then_some(challenge)
                    },
                )
                .expect("FAEST grinding counter must not overflow")
            }
        }

        dispatch(GrindSearchOp {
            ctx: self,
            zero_start_bit,
            open,
        })
    }
}

#[cfg(test)]
impl PartialEq for ShakeCtx {
    /// Compares the outputs of both states. It panics if one of them is finished.
    fn eq(&self, other: &Self) -> bool {
        let digest = |ctx: &Self| {
            let mut ctx = match ctx {
                Self::S128(h) => Self::S128(h.clone()),
                Self::S256(h) => Self::S256(h.clone()),
            };
            let mut digest = [0u8; 32];
            ctx.finalize_domain(DOMAIN_H1, &mut digest);
            digest
        };
        digest(self) == digest(other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_consistent;
    use core::array;

    #[test]
    fn rejected_opening_preserves_counter_order() {
        // With no grinding bits every counter reaches the opening check.
        let prefix = [0x37; 192];
        for lambda in [128, 192, 256] {
            let mut scratch = GrindScratch::blank();
            let grind = GrindCtx::new(&mut scratch, &prefix, lambda);
            let mut next = 0u32;
            let (counter, _) = grind.find_opening(lambda, |candidate| {
                let mut hash = ShakeCtx::new(lambda);
                hash.update(&prefix);
                hash.update(&next.to_le_bytes());
                let mut expected = [0; MAX_LAMBDA_BYTES];
                hash.finalize_domain(DOMAIN_H2_3, &mut expected[..lambda / 8]);
                assert_eq!(candidate, &expected[..lambda / 8]);
                next += 1;
                next == 11
            });
            assert_eq!(counter, 10);
        }
    }

    /// A partially filled final group must produce the same active states on every backend.
    #[test]
    fn keccak_streams_consistent_across_profiles() {
        // Distinguish every stream and word so a transposition changes the output.
        let init: [[u64; STREAMS]; KECCAK_WORDS] = array::from_fn(|w| {
            array::from_fn(|lane| {
                ((w as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    ^ ((lane as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9))
            })
        });

        // Compare active lanes across counts that exercise full groups, partial vectors, and the
        // Armv9 3 + 1 scalar tail.
        for count in [1, 2, 3, 4, STREAMS] {
            check_consistent(|| {
                struct Wrap([[u64; STREAMS]; KECCAK_WORDS], usize);
                impl<S: Simd> Operation<S> for Wrap {
                    type Output = [[u64; STREAMS]; KECCAK_WORDS];
                    fn portable(mut self, simd: S) -> Self::Output {
                        simd.execute(PermuteStreams {
                            states: &mut self.0,
                            vectors: &mut StateVectors::blank(simd),
                            scalar: &mut [0; KECCAK_WORDS],
                            count: self.1,
                        });
                        for row in &mut self.0 {
                            row[self.1..].fill(0);
                        }
                        self.0
                    }
                }
                Wrap(init, count)
            });
        }
    }
}

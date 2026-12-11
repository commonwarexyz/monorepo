//! 4-way VAES kernels built on `commonware-simd` (`X86V4C`) with portable fallbacks.

use crate::cipher::{
    AES_ROUNDS_128, AES_ROUNDS_192, AES_ROUNDS_256, BLOCK_SIZE, RCON, encrypt_block_portable,
    expand_key_words,
};
use commonware_simd::{Operation, Simd, X86V4C, dispatch};
use zeroize::Zeroize;

/// Maximum bytes producible by a single AES-CTR stream with a 32-bit block counter (64 GiB).
const MAX_CTR_BYTES: u64 = (1u64 << 32) * (BLOCK_SIZE as u64);

const SHUF_SHL4: [u8; 64] = tile16([
    0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
]);
const SHUF_SHL8: [u8; 64] = tile16([
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3, 4, 5, 6, 7,
]);
const SHUF_ROT_W3: [u8; 64] = tile16([
    13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12,
]);
const SHUF_SUB_W3: [u8; 64] = tile16([
    12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15,
]);
const SHUF_ROT_W1: [u8; 64] = tile16([5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4]);
const CTR_INC1_U32: [u32; 16] = [1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0];
const CTR_INIT4_U32: [u32; 16] = [0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
const CTR_INC4_U32: [u32; 16] = [4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0];
const CTR_INC8_U32: [u32; 16] = [8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0];
const CTR_INC12_U32: [u32; 16] = [12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0];
const CTR_INC16_U32: [u32; 16] = [16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0];

/// Parameters for a tweaked AES-CTR batch.
///
/// For entry `i` (`0 <= i < count`), the initial 16-byte counter block is `iv` with
/// `base_tweak.wrapping_add((i as u32).wrapping_mul(tweak_step))` added modulo `2^32` to the
/// little-endian 32-bit word `iv[12..16]`. Subsequent blocks increment `iv[0..4]` modulo `2^32`.
#[derive(Clone, Copy, Debug)]
pub struct TweakedCtr {
    /// Base 16-byte initialization vector.
    pub iv: [u8; BLOCK_SIZE],
    /// Starting tweak added to `iv[12..16]` for entry 0.
    pub base_tweak: u32,
    /// Per-entry tweak increment added to `base_tweak`.
    pub tweak_step: u32,
}

const fn tile16(pat: [u8; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = pat[i % 16];
        i += 1;
    }
    out
}

/// Returns `true` if `len` fits within `2^32` AES-CTR blocks (64 GiB).
#[inline]
pub(crate) const fn ctr_len_valid(len: u64) -> bool {
    len <= MAX_CTR_BYTES
}

#[inline(always)]
fn iv_with_tweak(iv: &[u8; BLOCK_SIZE], tweak: u32) -> [u8; BLOCK_SIZE] {
    let mut out = *iv;
    let w3 = u32::from_le_bytes(out[12..16].try_into().unwrap()).wrapping_add(tweak);
    out[12..16].copy_from_slice(&w3.to_le_bytes());
    out
}

#[inline(always)]
fn increment_iv_le32(iv: &mut [u8; BLOCK_SIZE]) {
    let w0 = u32::from_le_bytes(iv[0..4].try_into().unwrap()).wrapping_add(1);
    iv[0..4].copy_from_slice(&w0.to_le_bytes());
}

#[inline(always)]
fn ctr_le32_single_portable<const RK: usize>(
    round_keys: &[[u32; 4]; RK],
    mut ctr: [u8; BLOCK_SIZE],
    out: &mut [u8],
) {
    let full = out.len() / BLOCK_SIZE;
    for b in 0..full {
        encrypt_block_portable(
            round_keys,
            &ctr,
            &mut out[b * BLOCK_SIZE..(b + 1) * BLOCK_SIZE],
        );
        increment_iv_le32(&mut ctr);
    }
    let rem = out.len() % BLOCK_SIZE;
    if rem != 0 {
        let mut last = [0u8; BLOCK_SIZE];
        encrypt_block_portable(round_keys, &ctr, &mut last);
        out[full * BLOCK_SIZE..].copy_from_slice(&last[..rem]);
        last.zeroize();
    }
}

#[inline(always)]
fn prefix_xor_4w<S: X86V4C>(simd: S, x: S::U8, shl4: S::U8, shl8: S::U8) -> S::U8 {
    let t = simd.u8_xor(x, simd.u8_shuffle128(x, shl4));
    simd.u8_xor(t, simd.u8_shuffle128(t, shl8))
}

#[inline(always)]
fn expand_keys_x4_128<S: X86V4C>(simd: S, k0: S::U8) -> [S::U8; AES_ROUNDS_128 + 1] {
    let zero = simd.u8_splat(0);
    let shl4 = simd.u8_load(&SHUF_SHL4);
    let shl8 = simd.u8_load(&SHUF_SHL8);
    let rot_w3 = simd.u8_load(&SHUF_ROT_W3);

    let mut rk = [zero; AES_ROUNDS_128 + 1];
    rk[0] = k0;
    for r in 0..AES_ROUNDS_128 {
        let prev = rk[r];
        let pref = prefix_xor_4w(simd, prev, shl4, shl8);
        // Repeating one 4-byte word across all four columns makes ShiftRows a no-op, so
        // VAESENCLAST with zero round key computes SubWord on all four lanes.
        let rot = simd.u8_shuffle128(prev, rot_w3);
        let sub = simd.aes_enc_last(rot, zero);
        let rc = simd.u32_as_u8(simd.u32_splat(u32::from(RCON[r])));
        rk[r + 1] = simd.u8_xor(pref, simd.u8_xor(sub, rc));
    }
    rk
}

#[inline(always)]
fn expand_keys_x4_192<S: X86V4C>(
    simd: S,
    k_lo: S::U8,
    k_hi: S::U8,
) -> [S::U8; AES_ROUNDS_192 + 1] {
    let zero = simd.u8_splat(0);
    let shl4 = simd.u8_load(&SHUF_SHL4);
    let shl8 = simd.u8_load(&SHUF_SHL8);
    let rot_w1 = simd.u8_load(&SHUF_ROT_W1);
    let sub_w3 = simd.u8_load(&SHUF_SUB_W3);

    let mut rk = [zero; AES_ROUNDS_192 + 1];
    let mut a = k_lo;
    let mut b = k_hi;
    rk[0] = a;

    // Each step advances by 6 key words: a_next holds words 0..4, b_next low half holds words 4..6.
    // Two steps emit three 128-bit round keys packed across the 6-word boundaries.
    for s in 0..4 {
        let (a1, b1) = {
            let pref_a = prefix_xor_4w(simd, a, shl4, shl8);
            let rot = simd.u8_shuffle128(b, rot_w1);
            let sub = simd.aes_enc_last(rot, zero);
            let rc = simd.u32_as_u8(simd.u32_splat(u32::from(RCON[2 * s])));
            let a_next = simd.u8_xor(pref_a, simd.u8_xor(sub, rc));
            let b_pref = simd.u8_xor(b, simd.u8_shuffle128(b, shl4));
            let w3_splat = simd.u8_shuffle128(a_next, sub_w3);
            (a_next, simd.u8_xor(b_pref, w3_splat))
        };
        rk[3 * s + 1] =
            simd.u32_as_u8(simd.u32_unpacklo64(simd.u8_as_u32(b), simd.u8_as_u32(a1)));
        rk[3 * s + 2] = simd.u32_as_u8(
            simd.u32_shuffle2_128::<0x4e>(simd.u8_as_u32(a1), simd.u8_as_u32(b1)),
        );
        let (a2, b2) = {
            let pref_a = prefix_xor_4w(simd, a1, shl4, shl8);
            let rot = simd.u8_shuffle128(b1, rot_w1);
            let sub = simd.aes_enc_last(rot, zero);
            let rc = simd.u32_as_u8(simd.u32_splat(u32::from(RCON[2 * s + 1])));
            let a_next = simd.u8_xor(pref_a, simd.u8_xor(sub, rc));
            let b_pref = simd.u8_xor(b1, simd.u8_shuffle128(b1, shl4));
            let w3_splat = simd.u8_shuffle128(a_next, sub_w3);
            (a_next, simd.u8_xor(b_pref, w3_splat))
        };
        rk[3 * s + 3] = a2;
        a = a2;
        b = b2;
    }
    rk
}

#[inline(always)]
fn expand_keys_x4_256<S: X86V4C>(simd: S, k0: S::U8, k1: S::U8) -> [S::U8; AES_ROUNDS_256 + 1] {
    let zero = simd.u8_splat(0);
    let shl4 = simd.u8_load(&SHUF_SHL4);
    let shl8 = simd.u8_load(&SHUF_SHL8);
    let rot_w3 = simd.u8_load(&SHUF_ROT_W3);
    let sub_w3 = simd.u8_load(&SHUF_SUB_W3);

    let mut rk = [zero; AES_ROUNDS_256 + 1];
    rk[0] = k0;
    rk[1] = k1;
    for s in 0..7 {
        let pref0 = prefix_xor_4w(simd, rk[2 * s], shl4, shl8);
        let rot = simd.u8_shuffle128(rk[2 * s + 1], rot_w3);
        let sub = simd.aes_enc_last(rot, zero);
        let rc = simd.u32_as_u8(simd.u32_splat(u32::from(RCON[s])));
        rk[2 * s + 2] = simd.u8_xor(pref0, simd.u8_xor(sub, rc));
        if 2 * s + 3 < AES_ROUNDS_256 + 1 {
            let pref1 = prefix_xor_4w(simd, rk[2 * s + 1], shl4, shl8);
            let sub_in = simd.u8_shuffle128(rk[2 * s + 2], sub_w3);
            let sub2 = simd.aes_enc_last(sub_in, zero);
            rk[2 * s + 3] = simd.u8_xor(pref1, sub2);
        }
    }
    rk
}

#[inline(always)]
fn encrypt_x4_rounds<S: X86V4C, const RK: usize>(
    simd: S,
    block: S::U8,
    rk: &[S::U8; RK],
) -> S::U8 {
    let mut s = simd.u8_xor(block, rk[0]);
    let mut r = 1;
    while r < RK - 1 {
        s = simd.aes_enc_round(s, rk[r]);
        r += 1;
    }
    simd.aes_enc_last(s, rk[RK - 1])
}

#[inline(always)]
fn encrypt_x16_rounds<S: X86V4C, const RK: usize>(
    simd: S,
    b0: S::U8,
    b1: S::U8,
    b2: S::U8,
    b3: S::U8,
    rk: &[S::U8; RK],
) -> (S::U8, S::U8, S::U8, S::U8) {
    let rk0 = rk[0];
    let mut s0 = simd.u8_xor(b0, rk0);
    let mut s1 = simd.u8_xor(b1, rk0);
    let mut s2 = simd.u8_xor(b2, rk0);
    let mut s3 = simd.u8_xor(b3, rk0);
    let mut r = 1;
    while r < RK - 1 {
        let rkr = rk[r];
        s0 = simd.aes_enc_round(s0, rkr);
        s1 = simd.aes_enc_round(s1, rkr);
        s2 = simd.aes_enc_round(s2, rkr);
        s3 = simd.aes_enc_round(s3, rkr);
        r += 1;
    }
    let rkl = rk[RK - 1];
    (
        simd.aes_enc_last(s0, rkl),
        simd.aes_enc_last(s1, rkl),
        simd.aes_enc_last(s2, rkl),
        simd.aes_enc_last(s3, rkl),
    )
}

#[inline(always)]
fn broadcast_round_keys<S: X86V4C, const RK: usize>(
    simd: S,
    round_keys: &[[u32; 4]; RK],
) -> [S::U8; RK] {
    let mut out = [simd.u8_splat(0); RK];
    let mut r = 0;
    while r < RK {
        let w = round_keys[r];
        let tiled = [
            w[0], w[1], w[2], w[3], w[0], w[1], w[2], w[3], w[0], w[1], w[2], w[3], w[0], w[1],
            w[2], w[3],
        ];
        out[r] = simd.u32_as_u8(simd.u32_load(&tiled));
        r += 1;
    }
    out
}

pub(crate) struct EcbOp<'a, const RK: usize> {
    pub(crate) round_keys: &'a [[u32; 4]; RK],
    pub(crate) blocks: &'a mut [[u8; BLOCK_SIZE]],
}

impl<S: Simd, const RK: usize> Operation<S> for EcbOp<'_, RK> {
    type Output = ();

    fn portable(self, _simd: S) {
        for blk in self.blocks.iter_mut() {
            let mut pt = *blk;
            encrypt_block_portable(self.round_keys, &pt, blk);
            pt.zeroize();
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let rks = broadcast_round_keys(simd, self.round_keys);
        let bytes = self.blocks.as_flattened_mut();
        let (chunks, rem) = bytes.as_chunks_mut::<256>();
        for chunk in chunks {
            let (c0, c1, c2, c3) = encrypt_x16_rounds(
                simd,
                simd.u8_load(&chunk[0..64]),
                simd.u8_load(&chunk[64..128]),
                simd.u8_load(&chunk[128..192]),
                simd.u8_load(&chunk[192..256]),
                &rks,
            );
            simd.u8_store(c0, &mut chunk[0..64]);
            simd.u8_store(c1, &mut chunk[64..128]);
            simd.u8_store(c2, &mut chunk[128..192]);
            simd.u8_store(c3, &mut chunk[192..256]);
        }
        for chunk in rem.chunks_mut(64) {
            let ct = encrypt_x4_rounds(simd, simd.u8_load_partial(chunk), &rks);
            simd.u8_store_partial(ct, chunk);
        }
    }
}

pub(crate) fn encrypt_blocks_ecb<const RK: usize>(
    round_keys: &[[u32; 4]; RK],
    blocks: &mut [[u8; BLOCK_SIZE]],
) {
    dispatch(EcbOp { round_keys, blocks });
}

#[inline(always)]
fn run_tweaked_single_x16<S: X86V4C, const RK: usize>(
    simd: S,
    rk: &[S::U8; RK],
    mut ctr: S::U32,
    out: &mut [u8],
) {
    let inc4 = simd.u32_load(&CTR_INC4_U32);
    let inc8 = simd.u32_load(&CTR_INC8_U32);
    let inc12 = simd.u32_load(&CTR_INC12_U32);
    let inc16 = simd.u32_load(&CTR_INC16_U32);
    let (chunks, rem) = out.as_chunks_mut::<256>();
    for chunk in chunks {
        let ctr1 = simd.u32_add(ctr, inc4);
        let ctr2 = simd.u32_add(ctr, inc8);
        let ctr3 = simd.u32_add(ctr, inc12);
        let (c0, c1, c2, c3) = encrypt_x16_rounds(
            simd,
            simd.u32_as_u8(ctr),
            simd.u32_as_u8(ctr1),
            simd.u32_as_u8(ctr2),
            simd.u32_as_u8(ctr3),
            rk,
        );
        simd.u8_store(c0, &mut chunk[0..64]);
        simd.u8_store(c1, &mut chunk[64..128]);
        simd.u8_store(c2, &mut chunk[128..192]);
        simd.u8_store(c3, &mut chunk[192..256]);
        ctr = simd.u32_add(ctr, inc16);
    }
    for chunk in rem.chunks_mut(64) {
        let ct = encrypt_x4_rounds(simd, simd.u32_as_u8(ctr), rk);
        simd.u8_store_partial(ct, chunk);
        ctr = simd.u32_add(ctr, inc4);
    }
}

#[inline(always)]
fn run_tweaked_batch_x4<S: X86V4C, const RK: usize>(
    simd: S,
    rk: &[S::U8; RK],
    mut ctr: S::U32,
    outs: &mut [u8],
    out_stride: usize,
    lanes: usize,
    blk: &mut [u8; 64],
) {
    let inc1 = simd.u32_load(&CTR_INC1_U32);
    let full = out_stride / BLOCK_SIZE;
    let rem = out_stride % BLOCK_SIZE;

    for b in 0..full {
        let ct = encrypt_x4_rounds(simd, simd.u32_as_u8(ctr), rk);
        simd.u8_store(ct, blk);
        let off = b * BLOCK_SIZE;
        for lane in 0..lanes {
            outs[lane * out_stride + off..lane * out_stride + off + BLOCK_SIZE]
                .copy_from_slice(&blk[lane * 16..(lane + 1) * 16]);
        }
        ctr = simd.u32_add(ctr, inc1);
    }
    if rem != 0 {
        let ct = encrypt_x4_rounds(simd, simd.u32_as_u8(ctr), rk);
        simd.u8_store(ct, blk);
        let off = full * BLOCK_SIZE;
        for lane in 0..lanes {
            outs[lane * out_stride + off..lane * out_stride + off + rem]
                .copy_from_slice(&blk[lane * 16..lane * 16 + rem]);
        }
    }
}

pub(crate) trait KeyScheduleSpec {
    const KEY_BYTES: usize;
    const KEY_WORDS: usize;
    const RK: usize;
}

pub(crate) struct Aes128Spec;
impl KeyScheduleSpec for Aes128Spec {
    const KEY_BYTES: usize = 16;
    const KEY_WORDS: usize = 4;
    const RK: usize = AES_ROUNDS_128 + 1;
}

pub(crate) struct Aes192Spec;
impl KeyScheduleSpec for Aes192Spec {
    const KEY_BYTES: usize = 24;
    const KEY_WORDS: usize = 6;
    const RK: usize = AES_ROUNDS_192 + 1;
}

pub(crate) struct Aes256Spec;
impl KeyScheduleSpec for Aes256Spec {
    const KEY_BYTES: usize = 32;
    const KEY_WORDS: usize = 8;
    const RK: usize = AES_ROUNDS_256 + 1;
}

pub(crate) struct TweakedBatchOp<'a, K: KeyScheduleSpec> {
    pub(crate) keys: &'a [u8],
    pub(crate) key_stride: usize,
    pub(crate) ctr: TweakedCtr,
    pub(crate) outs: &'a mut [u8],
    pub(crate) out_stride: usize,
    pub(crate) count: usize,
    pub(crate) _spec: core::marker::PhantomData<K>,
}

fn validate_batch_bounds(
    key_bytes: usize,
    keys_len: usize,
    key_stride: usize,
    outs_len: usize,
    out_stride: usize,
    count: usize,
) {
    assert!(
        ctr_len_valid(out_stride as u64),
        "AES-CTR out_stride exceeds 2^32 blocks (64 GiB)"
    );
    let required_out = count
        .checked_mul(out_stride)
        .expect("AES-CTR batch output size overflow");
    assert!(
        outs_len >= required_out,
        "AES-CTR batch output buffer too short"
    );
    if count > 0 {
        let required_keys = (count - 1)
            .checked_mul(key_stride)
            .and_then(|off| off.checked_add(key_bytes))
            .expect("AES-CTR batch key size overflow");
        assert!(
            keys_len >= required_keys,
            "AES-CTR batch key buffer too short"
        );
    }
}

macro_rules! impl_tweaked_batch_op {
    ($spec:ty, $expand_x4:ident, $hi_bytes:literal) => {
        impl<S: Simd> Operation<S> for TweakedBatchOp<'_, $spec> {
            type Output = ();

            fn portable(self, _simd: S) {
                for idx in 0..self.count {
                    let k = &self.keys[idx * self.key_stride
                        ..idx * self.key_stride + <$spec as KeyScheduleSpec>::KEY_BYTES];
                    let mut rks = expand_key_words::<4, { <$spec as KeyScheduleSpec>::RK }>(
                        k,
                        <$spec as KeyScheduleSpec>::KEY_WORDS,
                    );
                    let tweak = self
                        .ctr
                        .base_tweak
                        .wrapping_add((idx as u32).wrapping_mul(self.ctr.tweak_step));
                    let iv = iv_with_tweak(&self.ctr.iv, tweak);
                    let dst = &mut self.outs[idx * self.out_stride..(idx + 1) * self.out_stride];
                    ctr_le32_single_portable(&rks, iv, dst);
                    rks.zeroize();
                }
            }

            #[inline(always)]
            fn x86_v4c(self, simd: S)
            where
                S: X86V4C,
            {
                let mut k0_buf = [0u8; 64];
                let mut k1_buf = [0u8; 64];
                let mut iv_buf = [0u8; 64];
                let mut blk = [0u8; 64];
                let mut idx = 0usize;
                while idx < self.count {
                    let lanes = (self.count - idx).min(4);
                    if lanes == 1 {
                        // Broadcast the single stream's key and IV across all four lanes so
                        // single-stream calls and odd tails use all 16-block VAES pipelines.
                        let off = idx * self.key_stride;
                        let tweak = self
                            .ctr
                            .base_tweak
                            .wrapping_add((idx as u32).wrapping_mul(self.ctr.tweak_step));
                        let iv0 = iv_with_tweak(&self.ctr.iv, tweak);
                        if $hi_bytes > 0 {
                            k1_buf.fill(0);
                        }
                        for lane in 0..4 {
                            k0_buf[lane * 16..(lane + 1) * 16]
                                .copy_from_slice(&self.keys[off..off + 16]);
                            if $hi_bytes > 0 {
                                k1_buf[lane * 16..lane * 16 + $hi_bytes]
                                    .copy_from_slice(&self.keys[off + 16..off + 16 + $hi_bytes]);
                            }
                            iv_buf[lane * 16..(lane + 1) * 16].copy_from_slice(&iv0);
                        }
                        let rk = $expand_x4(simd, &k0_buf, &k1_buf);
                        let ctr = simd.u32_add(
                            simd.u8_as_u32(simd.u8_load(&iv_buf)),
                            simd.u32_load(&CTR_INIT4_U32),
                        );
                        run_tweaked_single_x16(
                            simd,
                            &rk,
                            ctr,
                            &mut self.outs[idx * self.out_stride..(idx + 1) * self.out_stride],
                        );
                        idx += 1;
                        continue;
                    }
                    k0_buf.fill(0);
                    if $hi_bytes > 0 {
                        k1_buf.fill(0);
                    }
                    iv_buf.fill(0);
                    for lane in 0..lanes {
                        let i = idx + lane;
                        let off = i * self.key_stride;
                        k0_buf[lane * 16..(lane + 1) * 16]
                            .copy_from_slice(&self.keys[off..off + 16]);
                        if $hi_bytes > 0 {
                            k1_buf[lane * 16..lane * 16 + $hi_bytes]
                                .copy_from_slice(&self.keys[off + 16..off + 16 + $hi_bytes]);
                        }
                        let tweak = self
                            .ctr
                            .base_tweak
                            .wrapping_add((i as u32).wrapping_mul(self.ctr.tweak_step));
                        iv_buf[lane * 16..(lane + 1) * 16]
                            .copy_from_slice(&iv_with_tweak(&self.ctr.iv, tweak));
                    }
                    let rk = $expand_x4(simd, &k0_buf, &k1_buf);
                    let ctr = simd.u8_as_u32(simd.u8_load(&iv_buf));
                    run_tweaked_batch_x4(
                        simd,
                        &rk,
                        ctr,
                        &mut self.outs[idx * self.out_stride..(idx + lanes) * self.out_stride],
                        self.out_stride,
                        lanes,
                        &mut blk,
                    );
                    idx += lanes;
                }
                blk.zeroize();
                k0_buf.zeroize();
                k1_buf.zeroize();
            }
        }
    };
}

#[inline(always)]
fn expand_128_buf<S: X86V4C>(simd: S, k0: &[u8; 64], _k1: &[u8; 64]) -> [S::U8; AES_ROUNDS_128 + 1] {
    expand_keys_x4_128(simd, simd.u8_load(k0))
}

#[inline(always)]
fn expand_192_buf<S: X86V4C>(simd: S, k0: &[u8; 64], k1: &[u8; 64]) -> [S::U8; AES_ROUNDS_192 + 1] {
    expand_keys_x4_192(simd, simd.u8_load(k0), simd.u8_load(k1))
}

#[inline(always)]
fn expand_256_buf<S: X86V4C>(simd: S, k0: &[u8; 64], k1: &[u8; 64]) -> [S::U8; AES_ROUNDS_256 + 1] {
    expand_keys_x4_256(simd, simd.u8_load(k0), simd.u8_load(k1))
}

impl_tweaked_batch_op!(Aes128Spec, expand_128_buf, 0);
impl_tweaked_batch_op!(Aes192Spec, expand_192_buf, 8);
impl_tweaked_batch_op!(Aes256Spec, expand_256_buf, 16);

/// Evaluates `count` independent AES-128-CTR streams with per-entry tweaked IVs.
///
/// Entry `i` reads a 16-byte key at `keys[i * key_stride..i * key_stride + 16]` and writes
/// `out_stride` bytes at `outs[i * out_stride..(i + 1) * out_stride]`.
///
/// # Panics
///
/// Panics before writing any byte if `out_stride > 2^32 * 16`, `outs.len() < count * out_stride`,
/// or `count > 0 && keys.len() < (count - 1) * key_stride + 16`.
pub fn ctr_le32_tweaked_batch_128(
    keys: &[u8],
    key_stride: usize,
    ctr: TweakedCtr,
    outs: &mut [u8],
    out_stride: usize,
    count: usize,
) {
    validate_batch_bounds(16, keys.len(), key_stride, outs.len(), out_stride, count);
    if count == 0 || out_stride == 0 {
        return;
    }
    dispatch(TweakedBatchOp::<Aes128Spec> {
        keys,
        key_stride,
        ctr,
        outs,
        out_stride,
        count,
        _spec: core::marker::PhantomData,
    });
}

/// Evaluates `count` independent AES-192-CTR streams with per-entry tweaked IVs.
///
/// Entry `i` reads a 24-byte key at `keys[i * key_stride..i * key_stride + 24]` and writes
/// `out_stride` bytes at `outs[i * out_stride..(i + 1) * out_stride]`.
///
/// # Panics
///
/// Panics before writing any byte if `out_stride > 2^32 * 16`, `outs.len() < count * out_stride`,
/// or `count > 0 && keys.len() < (count - 1) * key_stride + 24`.
pub fn ctr_le32_tweaked_batch_192(
    keys: &[u8],
    key_stride: usize,
    ctr: TweakedCtr,
    outs: &mut [u8],
    out_stride: usize,
    count: usize,
) {
    validate_batch_bounds(24, keys.len(), key_stride, outs.len(), out_stride, count);
    if count == 0 || out_stride == 0 {
        return;
    }
    dispatch(TweakedBatchOp::<Aes192Spec> {
        keys,
        key_stride,
        ctr,
        outs,
        out_stride,
        count,
        _spec: core::marker::PhantomData,
    });
}

/// Evaluates `count` independent AES-256-CTR streams with per-entry tweaked IVs.
///
/// Entry `i` reads a 32-byte key at `keys[i * key_stride..i * key_stride + 32]` and writes
/// `out_stride` bytes at `outs[i * out_stride..(i + 1) * out_stride]`.
///
/// # Panics
///
/// Panics before writing any byte if `out_stride > 2^32 * 16`, `outs.len() < count * out_stride`,
/// or `count > 0 && keys.len() < (count - 1) * key_stride + 32`.
pub fn ctr_le32_tweaked_batch_256(
    keys: &[u8],
    key_stride: usize,
    ctr: TweakedCtr,
    outs: &mut [u8],
    out_stride: usize,
    count: usize,
) {
    validate_batch_bounds(32, keys.len(), key_stride, outs.len(), out_stride, count);
    if count == 0 || out_stride == 0 {
        return;
    }
    dispatch(TweakedBatchOp::<Aes256Spec> {
        keys,
        key_stride,
        ctr,
        outs,
        out_stride,
        count,
        _spec: core::marker::PhantomData,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Aes128, Aes192, Aes256};
    use commonware_simd::check_consistent;

    #[test]
    fn fips_197_appendix_c_vectors() {
        let pt: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);

        let k128: [u8; 16] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            Aes128::new(&k128).encrypt_block(&pt),
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70,
                0xb4, 0xc5, 0x5a,
            ]
        );

        let k192: [u8; 24] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            Aes192::new(&k192).encrypt_block(&pt),
            [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec,
                0x0d, 0x71, 0x91,
            ]
        );

        let k256: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            Aes256::new(&k256).encrypt_block(&pt),
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b,
                0x49, 0x60, 0x89,
            ]
        );
    }

    #[test]
    fn production_ecb_ctr_and_batches_consistent_across_profiles() {
        let k128: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(1));
        let a128 = Aes128::new(&k128);

        // Multi-block ECB across 0, 1, 3, 4, 5, 8 blocks exercising the actual EcbOp.
        for n in [0usize, 1, 3, 4, 5, 8] {
            let init: Vec<[u8; 16]> = (0..n)
                .map(|b| core::array::from_fn(|i| ((b * 16 + i) as u8).wrapping_mul(13)))
                .collect();
            check_consistent(|| {
                struct Wrap<'a> {
                    rks: &'a [[u32; 4]; 11],
                    blocks: Vec<[u8; 16]>,
                }
                impl<S: Simd> Operation<S> for Wrap<'_> {
                    type Output = Vec<[u8; 16]>;
                    fn portable(mut self, simd: S) -> Self::Output {
                        EcbOp {
                            round_keys: self.rks,
                            blocks: &mut self.blocks,
                        }
                        .portable(simd);
                        self.blocks
                    }
                    fn x86_v4c(mut self, simd: S) -> Self::Output
                    where
                        S: X86V4C,
                    {
                        EcbOp {
                            round_keys: self.rks,
                            blocks: &mut self.blocks,
                        }
                        .x86_v4c(simd);
                        self.blocks
                    }
                }
                Wrap {
                    rks: a128.round_keys(),
                    blocks: init.clone(),
                }
            });
            let mut via_api = init.clone();
            a128.encrypt_blocks(&mut via_api);
            let mut expected = init;
            for blk in &mut expected {
                *blk = a128.encrypt_block(blk);
            }
            assert_eq!(via_api, expected);
        }

        // Tweaked batches exercising the ACTUAL production TweakedBatchOp for 128, 192, 256
        // with wrapping starting counter 0xFFFFFFFF and wrapping tweak.
        let batch_ctr = TweakedCtr {
            iv: [
                0xff, 0xff, 0xff, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xfe,
                0xff, 0xff, 0xff,
            ],
            base_tweak: 0xffff_fffe,
            tweak_step: 3,
        };
        let keys: [u8; 32 * 7] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));

        macro_rules! check_batch_spec {
            ($spec:ty, $stride:expr, $api:ident) => {
                check_consistent(|| {
                    struct Wrap<'a> {
                        keys: &'a [u8],
                        ctr: TweakedCtr,
                    }
                    impl<S: Simd> Operation<S> for Wrap<'_> {
                        type Output = Vec<u8>;
                        fn portable(self, simd: S) -> Self::Output {
                            let mut outs = vec![0u8; 7 * $stride];
                            TweakedBatchOp::<$spec> {
                                keys: self.keys,
                                key_stride: <$spec as KeyScheduleSpec>::KEY_BYTES,
                                ctr: self.ctr,
                                outs: &mut outs,
                                out_stride: $stride,
                                count: 7,
                                _spec: core::marker::PhantomData,
                            }
                            .portable(simd);
                            outs
                        }
                        fn x86_v4c(self, simd: S) -> Self::Output
                        where
                            S: X86V4C,
                        {
                            let mut outs = vec![0u8; 7 * $stride];
                            TweakedBatchOp::<$spec> {
                                keys: self.keys,
                                key_stride: <$spec as KeyScheduleSpec>::KEY_BYTES,
                                ctr: self.ctr,
                                outs: &mut outs,
                                out_stride: $stride,
                                count: 7,
                                _spec: core::marker::PhantomData,
                            }
                            .x86_v4c(simd);
                            outs
                        }
                    }
                    Wrap {
                        keys: &keys[..7 * <$spec as KeyScheduleSpec>::KEY_BYTES],
                        ctr: batch_ctr,
                    }
                });
                let mut via_api = vec![0u8; 7 * $stride];
                $api(
                    &keys[..7 * <$spec as KeyScheduleSpec>::KEY_BYTES],
                    <$spec as KeyScheduleSpec>::KEY_BYTES,
                    batch_ctr,
                    &mut via_api,
                    $stride,
                    7,
                );
                let mut expected = vec![0u8; 7 * $stride];
                TweakedBatchOp::<$spec> {
                    keys: &keys[..7 * <$spec as KeyScheduleSpec>::KEY_BYTES],
                    key_stride: <$spec as KeyScheduleSpec>::KEY_BYTES,
                    ctr: batch_ctr,
                    outs: &mut expected,
                    out_stride: $stride,
                    count: 7,
                    _spec: core::marker::PhantomData,
                }
                .portable(commonware_simd::emulated::EmulatedScalar);
                assert_eq!(via_api, expected);
            };
        }

        check_batch_spec!(Aes128Spec, 37, ctr_le32_tweaked_batch_128);
        check_batch_spec!(Aes192Spec, 64, ctr_le32_tweaked_batch_192);
        check_batch_spec!(Aes256Spec, 135, ctr_le32_tweaked_batch_256);
    }

    #[test]
    fn ctr_bounds_and_zero_stride_preflight() {
        assert!(ctr_len_valid(1u64 << 36));
        assert!(!ctr_len_valid((1u64 << 36) + 1));

        // Zero output stride with huge count and zero key stride returns immediately without work.
        let key = [0x42u8; 16];
        let ctr = TweakedCtr {
            iv: [0u8; 16],
            base_tweak: 0,
            tweak_step: 1,
        };
        ctr_le32_tweaked_batch_128(&key, 0, ctr, &mut [], 0, usize::MAX);

        // Short key buffer panics before writing any byte to outs.
        let mut outs = [0xaau8; 32];
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctr_le32_tweaked_batch_128(&key, 16, ctr, &mut outs, 16, 2);
        }));
        assert!(res.is_err());
        assert_eq!(outs, [0xaau8; 32]);

        // Short output buffer panics before writing any byte to outs.
        let keys2 = [0x42u8; 32];
        let mut short_out = [0xbbu8; 31];
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctr_le32_tweaked_batch_128(&keys2, 16, ctr, &mut short_out, 16, 2);
        }));
        assert!(res.is_err());
        assert_eq!(short_out, [0xbbu8; 31]);
    }
}

//! Hash suites for SLH-DSA: FIPS 205 SHA-2 (Section 11.2), FIPS 205 SHAKE (Section 11.1),
//! and PQC Suite B BLAKE3 (`SLH-DSA-B`).

use super::{
    ADRS_COMPRESSED_LEN, ADRS_LEN, Adrs, MAX_N,
    blake3_simd::{self, MAX_SIMD_INPUT},
    sha2_simd, shake_simd,
};
use core::fmt::Debug;
use sha2::{Digest as _, Sha256, Sha512};
use sha3::{
    Shake256,
    digest::{ExtendableOutput as _, XofReader as _},
};

/// Internal SLH-DSA tweakable hash suite.
pub trait HashSuite: Copy + Debug + Ord + Send + Sync + 'static {
    /// Precomputed per-key context (for example, SHA-2 `PK.seed || pad` midstates).
    type Context: Clone + Send + Sync;

    /// Builds a reusable hash context for `pk_seed` (of length `n`).
    fn context(pk_seed: &[u8], n: usize) -> Self::Context;

    /// `PRF_msg(SK.prf, opt_rand, prefix || msg)` -> `out[..n]`.
    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], prefix: &[u8], msg: &[u8], n: usize, out: &mut [u8]);

    /// `H_msg(R, PK.seed, PK.root, prefix || msg)` -> `out[..m]`.
    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        prefix: &[u8],
        msg: &[u8],
        n: usize,
        out: &mut [u8],
    );

    /// `PRF(PK.seed, SK.seed, ADRS)` -> `out[..n]`.
    fn prf(ctx: &Self::Context, sk_seed: &[u8], adrs: &Adrs, n: usize, out: &mut [u8]);

    /// `F(PK.seed, ADRS, M1)` -> `out[..n]`.
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]);

    /// `H(PK.seed, ADRS, M1 || M2)` -> `out[..n]`.
    fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]);

    /// `T_l(PK.seed, ADRS, M)` where `M` holds `l * n` contiguous bytes -> `out[..n]`.
    fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]);

    /// Batched `PRF` over `count <= 16` addresses.
    fn prf_batch(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs_list: &[Adrs; 16],
        count: usize,
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        for i in 0..count {
            Self::prf(ctx, sk_seed, &adrs_list[i], n, &mut outputs[i][..n]);
        }
    }

    /// Batched `F` over `count <= 16` address/message pairs.
    fn f_batch(
        ctx: &Self::Context,
        adrs_list: &[Adrs; 16],
        count: usize,
        inputs: &[[u8; MAX_N]; 16],
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        for i in 0..count {
            Self::f(ctx, &adrs_list[i], &inputs[i][..n], n, &mut outputs[i][..n]);
        }
    }

    /// Batched `F` chain advancement: runs `steps` sequential steps on `count <= 16` chains
    /// simultaneously, updating `adrs_list[i]`'s hash-address field from `start_step` to
    /// `start_step + steps - 1`.
    fn f_chain_batch(
        ctx: &Self::Context,
        adrs_list: &mut [Adrs; 16],
        count: usize,
        vals: &mut [[u8; MAX_N]; 16],
        start_step: u32,
        steps: u32,
        n: usize,
    ) {
        let mut next = [[0u8; MAX_N]; 16];
        for s in 0..steps {
            let hash_idx = start_step + s;
            for adrs in adrs_list.iter_mut().take(count) {
                adrs.set_hash_address(hash_idx);
            }
            Self::f_batch(ctx, adrs_list, count, vals, n, &mut next);
            for i in 0..count {
                vals[i][..n].copy_from_slice(&next[i][..n]);
            }
        }
    }
}

/// FIPS 205 SHA-2 hash suite (Section 11.2).
///
/// Uses SHA-256 for Category 1 (`n = 16`), and SHA-256 (for `F`, `PRF`) paired with SHA-512
/// (for `H`, `T_l`, `H_msg`, `PRF_msg`) for Categories 3 and 5 (`n = 24, 32`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha2;

/// Precomputed SHA-2 midstates after absorbing `PK.seed || 0^{block - n}`.
#[derive(Clone)]
pub struct Sha2Context {
    sha256: Sha256,
    sha256_mid: [u32; 8],
    sha512: Option<Sha512>,
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = Sha512::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn mgf1_sha256(seed: &[u8], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(seed);
        h.update((counter as u32).to_be_bytes());
        let digest = h.finalize();
        chunk.copy_from_slice(&digest[..chunk.len()]);
    }
}

fn mgf1_sha512(seed: &[u8], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(64).enumerate() {
        let mut h = Sha512::new();
        h.update(seed);
        h.update((counter as u32).to_be_bytes());
        let digest = h.finalize();
        chunk.copy_from_slice(&digest[..chunk.len()]);
    }
}

impl HashSuite for Sha2 {
    type Context = Sha2Context;

    fn context(pk_seed: &[u8], n: usize) -> Self::Context {
        let mut block64 = [0u8; 64];
        block64[..n].copy_from_slice(&pk_seed[..n]);
        let mut sha256 = Sha256::new();
        sha256.update(block64);

        let sha512 = if n > 16 {
            let mut block128 = [0u8; 128];
            block128[..n].copy_from_slice(&pk_seed[..n]);
            let mut h = Sha512::new();
            h.update(block128);
            Some(h)
        } else {
            None
        };

        let sha256_mid = sha2_simd::sha256_midstate(pk_seed, n);
        Sha2Context {
            sha256,
            sha256_mid,
            sha512,
        }
    }

    fn prf_msg(
        sk_prf: &[u8],
        opt_rand: &[u8],
        prefix: &[u8],
        msg: &[u8],
        n: usize,
        out: &mut [u8],
    ) {
        if n == 16 {
            let mac = hmac_sha256(&sk_prf[..n], &[&opt_rand[..n], prefix, msg]);
            out[..n].copy_from_slice(&mac[..n]);
        } else {
            let mac = hmac_sha512(&sk_prf[..n], &[&opt_rand[..n], prefix, msg]);
            out[..n].copy_from_slice(&mac[..n]);
        }
    }

    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        prefix: &[u8],
        msg: &[u8],
        n: usize,
        out: &mut [u8],
    ) {
        if n == 16 {
            let mut h = Sha256::new();
            h.update(&r[..n]);
            h.update(&pk_seed[..n]);
            h.update(&pk_root[..n]);
            h.update(prefix);
            h.update(msg);
            let digest = h.finalize();
            let mut seed = [0u8; 16 + 16 + 32];
            seed[..16].copy_from_slice(&r[..16]);
            seed[16..32].copy_from_slice(&pk_seed[..16]);
            seed[32..64].copy_from_slice(&digest);
            mgf1_sha256(&seed, out);
        } else {
            let mut h = Sha512::new();
            h.update(&r[..n]);
            h.update(&pk_seed[..n]);
            h.update(&pk_root[..n]);
            h.update(prefix);
            h.update(msg);
            let digest = h.finalize();
            let mut seed = [0u8; MAX_N * 2 + 64];
            seed[..n].copy_from_slice(&r[..n]);
            seed[n..2 * n].copy_from_slice(&pk_seed[..n]);
            seed[2 * n..2 * n + 64].copy_from_slice(&digest);
            mgf1_sha512(&seed[..2 * n + 64], out);
        }
    }

    #[inline]
    fn prf(ctx: &Self::Context, sk_seed: &[u8], adrs: &Adrs, n: usize, out: &mut [u8]) {
        let mut h = ctx.sha256.clone();
        let c: [u8; ADRS_COMPRESSED_LEN] = adrs.compressed();
        h.update(c);
        h.update(&sk_seed[..n]);
        let digest = h.finalize();
        out[..n].copy_from_slice(&digest[..n]);
    }

    #[inline]
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]) {
        let mut h = ctx.sha256.clone();
        let c: [u8; ADRS_COMPRESSED_LEN] = adrs.compressed();
        h.update(c);
        h.update(&m1[..n]);
        let digest = h.finalize();
        out[..n].copy_from_slice(&digest[..n]);
    }

    #[inline]
    fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]) {
        let c: [u8; ADRS_COMPRESSED_LEN] = adrs.compressed();
        if let Some(ref base) = ctx.sha512 {
            let mut h = base.clone();
            h.update(c);
            h.update(&m1[..n]);
            h.update(&m2[..n]);
            let digest = h.finalize();
            out[..n].copy_from_slice(&digest[..n]);
        } else {
            let mut h = ctx.sha256.clone();
            h.update(c);
            h.update(&m1[..n]);
            h.update(&m2[..n]);
            let digest = h.finalize();
            out[..n].copy_from_slice(&digest[..n]);
        }
    }

    #[inline]
    fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]) {
        let c: [u8; ADRS_COMPRESSED_LEN] = adrs.compressed();
        if let Some(ref base) = ctx.sha512 {
            let mut h = base.clone();
            h.update(c);
            h.update(m);
            let digest = h.finalize();
            out[..n].copy_from_slice(&digest[..n]);
        } else {
            let mut h = ctx.sha256.clone();
            h.update(c);
            h.update(m);
            let digest = h.finalize();
            out[..n].copy_from_slice(&digest[..n]);
        }
    }

    fn prf_batch(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs_list: &[Adrs; 16],
        count: usize,
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        let mut inputs = [[0u8; MAX_N]; 16];
        for row in inputs.iter_mut().take(count) {
            row[..n].copy_from_slice(&sk_seed[..n]);
        }
        sha2_simd::hash_batch(&ctx.sha256_mid, adrs_list, count, &inputs, n, outputs);
    }

    fn f_batch(
        ctx: &Self::Context,
        adrs_list: &[Adrs; 16],
        count: usize,
        inputs: &[[u8; MAX_N]; 16],
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        sha2_simd::hash_batch(&ctx.sha256_mid, adrs_list, count, inputs, n, outputs);
    }
}

/// FIPS 205 SHAKE256 (SHA-3) hash suite (Section 11.1).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Shake;

#[derive(Clone)]
pub struct SeedContext {
    pk_seed: [u8; MAX_N],
}

impl HashSuite for Shake {
    type Context = SeedContext;

    fn context(pk_seed: &[u8], n: usize) -> Self::Context {
        let mut buf = [0u8; MAX_N];
        buf[..n].copy_from_slice(&pk_seed[..n]);
        SeedContext { pk_seed: buf }
    }

    fn prf_msg(
        sk_prf: &[u8],
        opt_rand: &[u8],
        prefix: &[u8],
        msg: &[u8],
        n: usize,
        out: &mut [u8],
    ) {
        let mut h = Shake256::default();
        sha3::digest::Update::update(&mut h, &sk_prf[..n]);
        sha3::digest::Update::update(&mut h, &opt_rand[..n]);
        sha3::digest::Update::update(&mut h, prefix);
        sha3::digest::Update::update(&mut h, msg);
        h.finalize_xof().read(&mut out[..n]);
    }

    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        prefix: &[u8],
        msg: &[u8],
        n: usize,
        out: &mut [u8],
    ) {
        let mut h = Shake256::default();
        sha3::digest::Update::update(&mut h, &r[..n]);
        sha3::digest::Update::update(&mut h, &pk_seed[..n]);
        sha3::digest::Update::update(&mut h, &pk_root[..n]);
        sha3::digest::Update::update(&mut h, prefix);
        sha3::digest::Update::update(&mut h, msg);
        h.finalize_xof().read(out);
    }

    #[inline]
    fn prf(ctx: &Self::Context, sk_seed: &[u8], adrs: &Adrs, n: usize, out: &mut [u8]) {
        let mut h = Shake256::default();
        sha3::digest::Update::update(&mut h, &ctx.pk_seed[..n]);
        sha3::digest::Update::update(&mut h, adrs.as_bytes());
        sha3::digest::Update::update(&mut h, &sk_seed[..n]);
        h.finalize_xof().read(&mut out[..n]);
    }

    #[inline]
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]) {
        let mut h = Shake256::default();
        sha3::digest::Update::update(&mut h, &ctx.pk_seed[..n]);
        sha3::digest::Update::update(&mut h, adrs.as_bytes());
        sha3::digest::Update::update(&mut h, &m1[..n]);
        h.finalize_xof().read(&mut out[..n]);
    }

    #[inline]
    fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]) {
        let mut h = Shake256::default();
        sha3::digest::Update::update(&mut h, &ctx.pk_seed[..n]);
        sha3::digest::Update::update(&mut h, adrs.as_bytes());
        sha3::digest::Update::update(&mut h, &m1[..n]);
        sha3::digest::Update::update(&mut h, &m2[..n]);
        h.finalize_xof().read(&mut out[..n]);
    }

    #[inline]
    fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]) {
        let mut h = Shake256::default();
        sha3::digest::Update::update(&mut h, &ctx.pk_seed[..n]);
        sha3::digest::Update::update(&mut h, adrs.as_bytes());
        sha3::digest::Update::update(&mut h, m);
        h.finalize_xof().read(&mut out[..n]);
    }

    fn prf_batch(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs_list: &[Adrs; 16],
        count: usize,
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        let mut inputs = [[0u8; MAX_N]; 16];
        for row in inputs.iter_mut().take(count) {
            row[..n].copy_from_slice(&sk_seed[..n]);
        }
        shake_simd::hash_batch(&ctx.pk_seed[..n], adrs_list, count, &inputs, n, outputs);
    }

    fn f_batch(
        ctx: &Self::Context,
        adrs_list: &[Adrs; 16],
        count: usize,
        inputs: &[[u8; MAX_N]; 16],
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        shake_simd::hash_batch(&ctx.pk_seed[..n], adrs_list, count, inputs, n, outputs);
    }
}

/// PQC Suite B BLAKE3 hash suite (`SLH-DSA-B`).
///
/// Mirrors the FIPS 205 SHAKE instantiation with unkeyed BLAKE3 XOF and full 32-byte addresses.
/// On `x86_64`, batched WOTS+ and FORS hashing uses 16-lane AVX-512 or 8-lane AVX2 compression.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3;

#[inline]
fn blake3_short_into(parts: &[&[u8]], out: &mut [u8]) {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    if total <= 128 && out.len() <= 32 {
        let mut buf = [0u8; 128];
        let mut off = 0;
        for p in parts {
            buf[off..off + p.len()].copy_from_slice(p);
            off += p.len();
        }
        let hash = blake3::hash(&buf[..off]);
        out.copy_from_slice(&hash.as_bytes()[..out.len()]);
        return;
    }
    let mut h = blake3::Hasher::new();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().fill(out);
}

impl HashSuite for Blake3 {
    type Context = SeedContext;

    fn context(pk_seed: &[u8], n: usize) -> Self::Context {
        let mut buf = [0u8; MAX_N];
        buf[..n].copy_from_slice(&pk_seed[..n]);
        SeedContext { pk_seed: buf }
    }

    fn prf_msg(
        sk_prf: &[u8],
        opt_rand: &[u8],
        prefix: &[u8],
        msg: &[u8],
        n: usize,
        out: &mut [u8],
    ) {
        blake3_short_into(&[&sk_prf[..n], &opt_rand[..n], prefix, msg], &mut out[..n]);
    }

    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        prefix: &[u8],
        msg: &[u8],
        n: usize,
        out: &mut [u8],
    ) {
        blake3_short_into(&[&r[..n], &pk_seed[..n], &pk_root[..n], prefix, msg], out);
    }

    #[inline]
    fn prf(ctx: &Self::Context, sk_seed: &[u8], adrs: &Adrs, n: usize, out: &mut [u8]) {
        blake3_short_into(
            &[&ctx.pk_seed[..n], adrs.as_bytes(), &sk_seed[..n]],
            &mut out[..n],
        );
    }

    #[inline]
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]) {
        blake3_short_into(
            &[&ctx.pk_seed[..n], adrs.as_bytes(), &m1[..n]],
            &mut out[..n],
        );
    }

    #[inline]
    fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]) {
        blake3_short_into(
            &[&ctx.pk_seed[..n], adrs.as_bytes(), &m1[..n], &m2[..n]],
            &mut out[..n],
        );
    }

    #[inline]
    fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]) {
        let mut h = blake3::Hasher::new();
        h.update(&ctx.pk_seed[..n]);
        h.update(adrs.as_bytes());
        h.update(m);
        let digest = h.finalize();
        out[..n].copy_from_slice(&digest.as_bytes()[..n]);
    }

    fn prf_batch(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs_list: &[Adrs; 16],
        count: usize,
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        let in_len = n + ADRS_LEN + n;
        let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
        for lane in 0..count {
            inputs[lane][..n].copy_from_slice(&ctx.pk_seed[..n]);
            inputs[lane][n..n + ADRS_LEN].copy_from_slice(adrs_list[lane].as_bytes());
            inputs[lane][n + ADRS_LEN..in_len].copy_from_slice(&sk_seed[..n]);
        }
        let mut simd_out = [[0u8; 32]; 16];
        blake3_simd::hash_many_equal(&inputs, count, in_len, &mut simd_out);
        for lane in 0..count {
            outputs[lane][..n].copy_from_slice(&simd_out[lane][..n]);
        }
    }

    fn f_batch(
        ctx: &Self::Context,
        adrs_list: &[Adrs; 16],
        count: usize,
        inputs_n: &[[u8; MAX_N]; 16],
        n: usize,
        outputs: &mut [[u8; MAX_N]; 16],
    ) {
        let in_len = n + ADRS_LEN + n;
        let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
        for lane in 0..count {
            inputs[lane][..n].copy_from_slice(&ctx.pk_seed[..n]);
            inputs[lane][n..n + ADRS_LEN].copy_from_slice(adrs_list[lane].as_bytes());
            inputs[lane][n + ADRS_LEN..in_len].copy_from_slice(&inputs_n[lane][..n]);
        }
        let mut simd_out = [[0u8; 32]; 16];
        blake3_simd::hash_many_equal(&inputs, count, in_len, &mut simd_out);
        for lane in 0..count {
            outputs[lane][..n].copy_from_slice(&simd_out[lane][..n]);
        }
    }

    fn f_chain_batch(
        ctx: &Self::Context,
        adrs_list: &mut [Adrs; 16],
        count: usize,
        vals: &mut [[u8; MAX_N]; 16],
        start_step: u32,
        steps: u32,
        n: usize,
    ) {
        blake3_simd::f_chain_batch(
            &ctx.pk_seed[..n],
            adrs_list,
            count,
            vals,
            start_step,
            steps,
            n,
        );
    }
}

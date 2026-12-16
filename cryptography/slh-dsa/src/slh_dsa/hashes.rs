//! Hash suites for SLH-DSA: FIPS 205 SHA-2 (Section 11.2), FIPS 205 SHAKE (Section 11.1),
//! and PQC Suite B BLAKE3 (`SLH-DSA-B`).

use super::{
    ADRS_COMPRESSED_LEN, ADRS_LEN, Adrs, MAX_N,
    blake3_simd::{self, MAX_SIMD_INPUT},
    clear_rows,
    lanes::{Msgs, ONE_STEP, chunks},
    sha2_simd, shake_simd,
};
use commonware_cryptography_keccak::shake256;
use commonware_cryptography_sha256 as sha256;
use core::fmt::Debug;
use sha2::{Digest as _, Sha512};
use zeroize::{Zeroize as _, Zeroizing};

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

    /// `F(PK.seed, ADRS, M1)` -> `out[..n]`.
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]);

    /// `H(PK.seed, ADRS, M1 || M2)` -> `out[..n]`.
    fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]);

    /// `T_l(PK.seed, ADRS, M)` where `M` holds `l * n` contiguous bytes -> `out[..n]`.
    fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]);

    /// `out[j] = PRF(PK.seed, SK.seed, adrs[j])` for every job.
    fn prf_many(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs: &[Adrs],
        n: usize,
        out: &mut [[u8; MAX_N]],
    );

    /// Advances each chain `j` in place with `steps[j]` calls to `F`, starting at the hash address
    /// in `adrs[j]`. Only the chain value is written back.
    fn chains(ctx: &Self::Context, adrs: &[Adrs], steps: &[u8], n: usize, vals: &mut [[u8; MAX_N]]);

    /// `out[j] = H(PK.seed, adrs[j], input[2 * j] || input[2 * j + 1])` for every job.
    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
    );
}

/// [HashSuite::h_pairs] with one [HashSuite::h] call per job.
fn h_pairs_one_by_one<H: HashSuite>(
    ctx: &H::Context,
    adrs: &[Adrs],
    input: &[[u8; MAX_N]],
    n: usize,
    out: &mut [[u8; MAX_N]],
) {
    for (j, (a, o)) in adrs.iter().zip(out.iter_mut()).enumerate() {
        H::h(
            ctx,
            a,
            &input[2 * j][..n],
            &input[2 * j + 1][..n],
            n,
            &mut o[..n],
        );
    }
}

/// SHA-2 functions for FIPS 205 Section 11.2.
///
/// ```text
///     n (bytes)    F, PRF     H, T_l, H_msg, PRF_msg
///     16           SHA-256    SHA-256
///     24 or 32     SHA-256    SHA-512
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha2;

/// Precomputed SHA-2 midstates after absorbing `PK.seed || 0^{block - n}`.
#[derive(Clone)]
pub struct Sha2Context {
    sha256: sha256::Hasher,
    sha256_mid: [u32; 8],
    sha512: Option<Sha512>,
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // The PRF key is at most 32 bytes, so it always fits in one block.
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }

    // Hash the inner pad and message before erasing the keyed state.
    let mut inner = Zeroizing::new(sha256::Hasher::new());
    inner.update(&ipad);
    ipad.zeroize();
    for p in parts {
        inner.update(p);
    }
    let mut inner_hash = inner.finalize();

    // Bind the inner digest to the outer pad.
    let mut outer = Zeroizing::new(sha256::Hasher::new());
    outer.update(&opad);
    opad.zeroize();
    outer.update(&inner_hash);
    inner_hash.zeroize();
    outer.finalize()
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
    ipad.zeroize();
    for p in parts {
        inner.update(p);
    }
    let mut inner_hash: [u8; 64] = inner.finalize().into();

    let mut outer = Sha512::new();
    outer.update(opad);
    opad.zeroize();
    outer.update(inner_hash);
    inner_hash.zeroize();
    outer.finalize().into()
}

fn mgf1_sha256(seed: &[u8], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(32).enumerate() {
        let digest = sha256::hash_parts(&[seed, &(counter as u32).to_be_bytes()]);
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
        let mut sha256 = sha256::Hasher::new();
        sha256.update(&block64);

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
        // Use the same digest size for the message hash and the MGF1 expansion.
        if n == 16 {
            let digest = sha256::hash_parts(&[&r[..n], &pk_seed[..n], &pk_root[..n], prefix, msg]);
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
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]) {
        let mut h = ctx.sha256.clone();
        let c: [u8; ADRS_COMPRESSED_LEN] = adrs.compressed();
        h.update(&c);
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
            h.update(&c);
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
            h.update(&c);
            h.update(m);
            let digest = h.finalize();
            out[..n].copy_from_slice(&digest[..n]);
        }
    }

    fn prf_many(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs: &[Adrs],
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        for row in out.iter_mut() {
            row[..n].copy_from_slice(&sk_seed[..n]);
        }
        for jobs in chunks(adrs.len()) {
            sha2_simd::hash_jobs(
                &ctx.sha256_mid,
                n,
                &adrs[jobs.clone()],
                &ONE_STEP[..jobs.len()],
                Msgs::Chain(&mut out[jobs]),
            );
        }
    }

    fn chains(
        ctx: &Self::Context,
        adrs: &[Adrs],
        steps: &[u8],
        n: usize,
        vals: &mut [[u8; MAX_N]],
    ) {
        for jobs in chunks(adrs.len()) {
            sha2_simd::hash_jobs(
                &ctx.sha256_mid,
                n,
                &adrs[jobs.clone()],
                &steps[jobs.clone()],
                Msgs::Chain(&mut vals[jobs]),
            );
        }
    }

    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        // Categories 3 and 5 compute H with SHA-512.
        if n != 16 {
            return h_pairs_one_by_one::<Self>(ctx, adrs, input, n, out);
        }
        for jobs in chunks(adrs.len()) {
            sha2_simd::hash_jobs(
                &ctx.sha256_mid,
                n,
                &adrs[jobs.clone()],
                &ONE_STEP[..jobs.len()],
                Msgs::Pairs {
                    input: &input[2 * jobs.start..2 * jobs.end],
                    out: &mut out[jobs],
                },
            );
        }
    }
}

/// SHAKE256 functions for FIPS 205 Section 11.1.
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
        shake256(&[&sk_prf[..n], &opt_rand[..n], prefix, msg], &mut out[..n]);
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
        shake256(&[&r[..n], &pk_seed[..n], &pk_root[..n], prefix, msg], out);
    }

    #[inline]
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]) {
        shake256(
            &[&ctx.pk_seed[..n], adrs.as_bytes(), &m1[..n]],
            &mut out[..n],
        );
    }

    #[inline]
    fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]) {
        shake256(
            &[&ctx.pk_seed[..n], adrs.as_bytes(), &m1[..n], &m2[..n]],
            &mut out[..n],
        );
    }

    #[inline]
    fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]) {
        shake256(&[&ctx.pk_seed[..n], adrs.as_bytes(), m], &mut out[..n]);
    }

    fn prf_many(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs: &[Adrs],
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        for row in out.iter_mut() {
            row[..n].copy_from_slice(&sk_seed[..n]);
        }
        for jobs in chunks(adrs.len()) {
            shake_simd::hash_jobs(
                &ctx.pk_seed[..n],
                &adrs[jobs.clone()],
                &ONE_STEP[..jobs.len()],
                Msgs::Chain(&mut out[jobs]),
            );
        }
    }

    fn chains(
        ctx: &Self::Context,
        adrs: &[Adrs],
        steps: &[u8],
        n: usize,
        vals: &mut [[u8; MAX_N]],
    ) {
        for jobs in chunks(adrs.len()) {
            shake_simd::hash_jobs(
                &ctx.pk_seed[..n],
                &adrs[jobs.clone()],
                &steps[jobs.clone()],
                Msgs::Chain(&mut vals[jobs]),
            );
        }
    }

    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        for jobs in chunks(adrs.len()) {
            shake_simd::hash_jobs(
                &ctx.pk_seed[..n],
                &adrs[jobs.clone()],
                &ONE_STEP[..jobs.len()],
                Msgs::Pairs {
                    input: &input[2 * jobs.start..2 * jobs.end],
                    out: &mut out[jobs],
                },
            );
        }
    }
}

/// PQC Suite B BLAKE3 hash suite (`SLH-DSA-B`).
///
/// Mirrors the FIPS 205 SHAKE instantiation with unkeyed BLAKE3 XOF and full 32-byte addresses.
/// Batches independent WOTS+ chains and Merkle tree nodes on `commonware-simd`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3;

#[inline]
fn blake3_short_into(parts: &[&[u8]], out: &mut [u8]) {
    // One BLAKE3 digest supplies up to 32 bytes. Longer message digests need extendable output.
    if out.len() <= 32 {
        let hash = commonware_cryptography_blake3::hash_parts(parts);
        out.copy_from_slice(&hash.as_bytes()[..out.len()]);
        return;
    }
    let mut h = commonware_cryptography_blake3::Hasher::new();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().fill(out);
}

/// Hash one or two nodes per address, with a common public seed.
///
/// ```text
/// PRF  PK.seed || ADRS || SK.seed
/// H    PK.seed || ADRS || left || right
/// ```
fn blake3_nodes(
    pk_seed: &[u8],
    adrs: &[Adrs],
    node_bytes: usize,
    out: &mut [[u8; MAX_N]],
    write_nodes: impl Fn(usize, &mut [u8]),
) {
    let n = pk_seed.len();
    let offset = n + ADRS_LEN;
    let len = offset + node_bytes;
    let mut inputs = [[0u8; MAX_SIMD_INPUT]; 16];
    let mut digests = [[0u8; 32]; 16];

    // Each group has the same input length, including a partial last group.
    for (group, (addresses, outputs)) in adrs.chunks(16).zip(out.chunks_mut(16)).enumerate() {
        for (lane, (input, a)) in inputs.iter_mut().zip(addresses).enumerate() {
            input[..n].copy_from_slice(pk_seed);
            input[n..offset].copy_from_slice(a.as_bytes());
            write_nodes(group * 16 + lane, &mut input[offset..len]);
        }
        blake3_simd::hash_many_equal(&inputs, addresses.len(), len, &mut digests);
        for (output, digest) in outputs.iter_mut().zip(&digests) {
            output[..n].copy_from_slice(&digest[..n]);
        }
    }

    // PRF inputs include the secret seed.
    clear_rows(&mut inputs);
    clear_rows(&mut digests);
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
        let mut h = commonware_cryptography_blake3::Hasher::new();
        h.update(&sk_prf[..n]);
        h.update(&opt_rand[..n]);
        h.update(prefix);
        h.update(msg);
        let hash = h.finalize();
        h.zeroize();
        out[..n].copy_from_slice(&hash.as_bytes()[..n]);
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
        let digest =
            commonware_cryptography_blake3::hash_parts(&[&ctx.pk_seed[..n], adrs.as_bytes(), m]);
        out[..n].copy_from_slice(&digest.as_bytes()[..n]);
    }

    fn prf_many(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs: &[Adrs],
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        blake3_nodes(&ctx.pk_seed[..n], adrs, n, out, |_, bytes| {
            bytes.copy_from_slice(&sk_seed[..n]);
        });
    }

    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        // Hash fewer than four pairs directly to skip staging a batch.
        if adrs.len() < 4 {
            return h_pairs_one_by_one::<Self>(ctx, adrs, input, n, out);
        }
        blake3_nodes(&ctx.pk_seed[..n], adrs, 2 * n, out, |j, bytes| {
            bytes[..n].copy_from_slice(&input[2 * j][..n]);
            bytes[n..].copy_from_slice(&input[2 * j + 1][..n]);
        });
    }

    fn chains(
        ctx: &Self::Context,
        adrs: &[Adrs],
        steps: &[u8],
        n: usize,
        vals: &mut [[u8; MAX_N]],
    ) {
        blake3_simd::chains(&ctx.pk_seed[..n], adrs, steps, vals);
    }
}

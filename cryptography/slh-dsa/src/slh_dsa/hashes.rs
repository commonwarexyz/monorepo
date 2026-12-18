//! Hash suites for SLH-DSA: FIPS 205 SHA-2 (Section 11.2), FIPS 205 SHAKE (Section 11.1),
//! and PQC Suite B BLAKE3 (`SLH-DSA-B`).

use super::{
    ADRS_COMPRESSED_LEN, ADRS_LEN, Adrs, MAX_N,
    blake3_simd::{self, MAX_SIMD_INPUT},
    clear_rows,
    lanes::{Msgs, ONE_STEP, chunks},
    sha2_simd, shake_simd,
};
use commonware_cryptography_keccak::native::shake256;
use commonware_cryptography_sha2::native::{sha256, sha512};
use core::fmt::Debug;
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
    sha512: Option<sha512::Hasher>,
}

/// The SLH-DSA PRF key is at most 32 bytes, so it fits both SHA-2 block sizes.
macro_rules! hmac {
    ($name:ident, $hash:ident, $block:literal, $size:literal) => {
        fn $name(key: &[u8], parts: &[&[u8]]) -> [u8; $size] {
            // Bind the key to separate inner and outer hash domains.
            let mut ipad = [0x36u8; $block];
            let mut opad = [0x5cu8; $block];
            for (i, &b) in key.iter().enumerate() {
                ipad[i] ^= b;
                opad[i] ^= b;
            }

            // Keep both keyed states and the inner digest in zeroizing storage.
            let mut inner = Zeroizing::new($hash::Hasher::new());
            inner.update(&ipad);
            ipad.zeroize();
            for part in parts {
                inner.update(part);
            }
            let inner_hash = Zeroizing::new(inner.finalize());

            // Bind the inner digest to the outer pad.
            let mut outer = Zeroizing::new($hash::Hasher::new());
            outer.update(&opad);
            opad.zeroize();
            outer.update(&*inner_hash);
            outer.finalize()
        }
    };
}

hmac!(hmac_sha256, sha256, 64, 32);
hmac!(hmac_sha512, sha512, 128, 64);

/// Expand R, PK.seed and the message digest with a big-endian MGF1 counter.
fn mgf1<const SIZE: usize>(
    hash: fn(&[&[u8]]) -> [u8; SIZE],
    r: &[u8],
    pk_seed: &[u8],
    digest: &[u8; SIZE],
    out: &mut [u8],
) {
    for (counter, chunk) in out.chunks_mut(SIZE).enumerate() {
        let block = hash(&[r, pk_seed, digest, &(counter as u32).to_be_bytes()]);
        chunk.copy_from_slice(&block[..chunk.len()]);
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
            let mut h = sha512::Hasher::new();
            h.update(&block128);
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
        let parts = [&r[..n], &pk_seed[..n], &pk_root[..n], prefix, msg];
        if n == 16 {
            let digest = sha256::hash_parts(&parts);
            mgf1(sha256::hash_parts, parts[0], parts[1], &digest, out);
        } else {
            let digest = sha512::hash_parts(&parts);
            mgf1(sha512::hash_parts, parts[0], parts[1], &digest, out);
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
            h.update(&c);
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
            h.update(&c);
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
        // The public seed fills the first SHA-512 block. Each remaining
        // message fits one padded block, even with two 32-byte children.
        //
        //     block 0             block 1
        //     PK.seed | zeros     ADRS^c[22] | left[n] | right[n] | padding
        if let Some(base) = &ctx.sha512 {
            let mut suffixes = [[0u8; ADRS_COMPRESSED_LEN + 2 * MAX_N]; 8];
            let mut digests = [[0u8; 64]; 8];
            let width = ADRS_COMPRESSED_LEN + 2 * n;
            for (batch, parents) in adrs.chunks(8).enumerate() {
                let first = 8 * batch;
                for (i, addr) in parents.iter().enumerate() {
                    let j = 2 * (first + i);
                    let (address, children) = suffixes[i].split_at_mut(ADRS_COMPRESSED_LEN);
                    address.copy_from_slice(&addr.compressed());
                    children[..n].copy_from_slice(&input[j][..n]);
                    children[n..2 * n].copy_from_slice(&input[j + 1][..n]);
                }

                // All parents share the precomputed seed and preserve their input order.
                let refs = suffixes.each_ref().map(|s| &s[..width]);
                base.finalize_many(&refs[..parents.len()], &mut digests[..parents.len()]);
                for (dst, digest) in out[first..first + parents.len()].iter_mut().zip(&digests) {
                    dst[..n].copy_from_slice(&digest[..n]);
                }
            }
            return;
        }

        // Category 1 uses the same SHA-256 kernel as the chain jobs.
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
        let hash = commonware_cryptography_blake3::native::hash_parts(parts);
        out.copy_from_slice(&hash.as_bytes()[..out.len()]);
        return;
    }
    let mut h = commonware_cryptography_blake3::native::Hasher::new();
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
        let mut h = commonware_cryptography_blake3::native::Hasher::new();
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
        let digest = commonware_cryptography_blake3::native::hash_parts(&[
            &ctx.pk_seed[..n],
            adrs.as_bytes(),
            m,
        ]);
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::array;

    #[test]
    fn sha2_parent_batches_match_individual_nodes() {
        // Distinct child values and addresses expose swaps within and across batches.
        let input: [[u8; MAX_N]; 34] = array::from_fn(|i| [i as u8; MAX_N]);
        let addresses: [Adrs; 17] = array::from_fn(|i| {
            let mut address = Adrs::default();
            address.set_tree_index(i as u32);
            address
        });

        // Check each digest width, including partial groups after a full batch.
        for n in [16, 24, 32] {
            let ctx = Sha2::context(&[0x53; MAX_N], n);
            let mut expected = [[0; MAX_N]; 17];
            h_pairs_one_by_one::<Sha2>(&ctx, &addresses, &input, n, &mut expected);
            for count in [1, 2, 7, 8, 9, 16, 17] {
                let mut actual = [[0; MAX_N]; 17];
                Sha2::h_pairs(
                    &ctx,
                    &addresses[..count],
                    &input[..2 * count],
                    n,
                    &mut actual[..count],
                );
                assert_eq!(actual[..count], expected[..count]);
            }
        }
    }
}

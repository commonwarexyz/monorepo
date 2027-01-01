//! Hash suites for SLH-DSA: FIPS 205 SHA-2 (Section 11.2), FIPS 205 SHAKE (Section 11.1),
//! and PQC Suite B BLAKE3 (`SLH-DSA-B`).

use super::{
    ADRS_COMPRESSED_LEN, ADRS_LEN, Adrs, MAX_N, Message, blake3_simd,
    lanes::{Msgs, ONE_STEP, chunks},
    sha2_simd, shake_simd,
};
use commonware_cryptography::{Digest, SecretHasher, secret::WipeOnDrop};
use commonware_cryptography_keccak::{SHAKE256, Sponge, shake256};
use commonware_cryptography_sha2::{Sha256, Sha512, sha256, sha512};
use core::fmt::Debug;
use zeroize::{Zeroize, optimization_barrier};

/// Internal SLH-DSA tweakable hash suite.
pub trait HashSuite: Copy + Debug + Ord + Send + Sync + 'static {
    /// Precomputed per-key context (for example, SHA-2 `PK.seed || pad` midstates).
    type Context: Clone + Send + Sync;

    /// Buffers that a batch leaves its last messages and outputs in. A signer wipes them after the
    /// last batch. A verifier does not.
    type Lanes: Zeroize;

    /// Lanes that no batch has used.
    const BLANK: Self::Lanes;

    /// Builds a reusable hash context for `pk_seed` (of length `n`).
    fn context(pk_seed: &[u8], n: usize) -> Self::Context;

    /// `PRF_msg(SK.prf, opt_rand, message)` -> `out[..n]`. This wipes every buffer that it uses.
    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], message: &Message<'_>, n: usize, out: &mut [u8]);

    /// `H_msg(R, PK.seed, PK.root, message)` -> `out[..m]` for a message that is public.
    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
        n: usize,
        out: &mut [u8],
    );

    /// Computes [Self::h_msg] and wipes the buffers that hold a part of the message.
    fn h_msg_secret(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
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
        lanes: &mut Self::Lanes,
    );

    /// Advances each chain `j` in place with `steps[j]` calls to `F`, starting at the hash address
    /// in `adrs[j]`. Only the chain value is written back.
    fn chains(
        ctx: &Self::Context,
        adrs: &[Adrs],
        steps: &[u8],
        n: usize,
        vals: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
    );

    /// `out[j] = H(PK.seed, adrs[j], input[2 * j] || input[2 * j + 1])` for every job.
    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
    );
}

/// The parts of the input of `H_msg`.
fn h_msg_parts<'a>(
    r: &'a [u8],
    pk_seed: &'a [u8],
    pk_root: &'a [u8],
    message: &Message<'a>,
    n: usize,
) -> [&'a [u8]; 8] {
    let [m0, m1, m2, m3, m4] = *message;
    [&r[..n], &pk_seed[..n], &pk_root[..n], m0, m1, m2, m3, m4]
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

/// The working values of [hmac].
struct HmacScratch<H: SecretHasher, const BLOCK: usize> {
    hasher: H,
    pad: [u8; BLOCK],
    /// The inner digest, and then the whole code.
    digest: H::Digest,
}

impl<H: SecretHasher, const BLOCK: usize> HmacScratch<H, BLOCK> {
    fn new() -> Self {
        Self {
            hasher: H::default(),
            pad: [0; BLOCK],
            digest: H::Digest::EMPTY,
        }
    }
}

impl<H: SecretHasher, const BLOCK: usize> Zeroize for HmacScratch<H, BLOCK> {
    fn zeroize(&mut self) {
        self.hasher.zeroize();
        self.pad = [0; BLOCK];
        self.digest = H::Digest::EMPTY;
        optimization_barrier(self);
    }
}

/// Fills `out` with the start of the HMAC of the parts, and wipes `scratch` on return and unwind.
///
/// The SLH-DSA PRF key is at most 32 bytes, so it fits both SHA-2 block sizes.
fn hmac<H: SecretHasher, const BLOCK: usize>(
    key: &[u8],
    parts: &[&[u8]],
    out: &mut [u8],
    scratch: &mut HmacScratch<H, BLOCK>,
) {
    let mut scratch = WipeOnDrop::new(scratch);
    let HmacScratch {
        hasher,
        pad,
        digest,
    } = &mut *scratch;

    // Bind the key to separate inner and outer hash domains.
    pad[..key.len()].copy_from_slice(key);
    for byte in pad.iter_mut() {
        *byte ^= 0x36;
    }
    hasher.update(pad);
    for part in parts {
        hasher.update(part);
    }
    *digest = hasher.snapshot();

    // Bind the inner digest to the outer pad.
    *hasher = H::default();
    for byte in pad.iter_mut() {
        *byte ^= 0x36 ^ 0x5c;
    }
    hasher.update(pad).update(digest);
    *digest = hasher.snapshot();
    out.copy_from_slice(&digest[..out.len()]);
}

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

/// `H_msg` for SHA-2. `first` hashes the message, and `hash` expands its digest.
fn h_msg_sha2<const SIZE: usize>(
    first: fn(&[&[u8]]) -> [u8; SIZE],
    hash: fn(&[&[u8]]) -> [u8; SIZE],
    parts: &[&[u8]; 8],
    out: &mut [u8],
) {
    let digest = first(parts);
    mgf1(hash, parts[0], parts[1], &digest, out);
}

impl HashSuite for Sha2 {
    type Context = Sha2Context;
    type Lanes = sha2_simd::Lanes;

    const BLANK: Self::Lanes = sha2_simd::Lanes::BLANK;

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

    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], message: &Message<'_>, n: usize, out: &mut [u8]) {
        let [m0, m1, m2, m3, m4] = *message;
        let parts = [&opt_rand[..n], m0, m1, m2, m3, m4];
        let (key, out) = (&sk_prf[..n], &mut out[..n]);
        if n == 16 {
            hmac(key, &parts, out, &mut HmacScratch::<Sha256, 64>::new());
        } else {
            hmac(key, &parts, out, &mut HmacScratch::<Sha512, 128>::new());
        }
    }

    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
        n: usize,
        out: &mut [u8],
    ) {
        // Use the same digest size for the message hash and the MGF1 expansion.
        let parts = h_msg_parts(r, pk_seed, pk_root, message, n);
        if n == 16 {
            h_msg_sha2(sha256::hash_parts, sha256::hash_parts, &parts, out);
        } else {
            h_msg_sha2(sha512::hash_parts, sha512::hash_parts, &parts, out);
        }
    }

    fn h_msg_secret(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
        n: usize,
        out: &mut [u8],
    ) {
        let parts = h_msg_parts(r, pk_seed, pk_root, message, n);
        if n == 16 {
            let first = |parts: &[&[u8]]| Sha256::hash_secret(parts).0;
            h_msg_sha2(first, sha256::hash_parts, &parts, out);
        } else {
            let first = |parts: &[&[u8]]| Sha512::hash_secret(parts).0;
            h_msg_sha2(first, sha512::hash_parts, &parts, out);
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
        lanes: &mut Self::Lanes,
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
                lanes,
            );
        }
    }

    fn chains(
        ctx: &Self::Context,
        adrs: &[Adrs],
        steps: &[u8],
        n: usize,
        vals: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
    ) {
        for jobs in chunks(adrs.len()) {
            sha2_simd::hash_jobs(
                &ctx.sha256_mid,
                n,
                &adrs[jobs.clone()],
                &steps[jobs.clone()],
                Msgs::Chain(&mut vals[jobs]),
                lanes,
            );
        }
    }

    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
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
                lanes,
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

/// Computes [shake256] over public `parts` and does not wipe the state.
fn shake256_public(parts: &[&[u8]], output: &mut [u8]) {
    let mut sponge = Sponge::<SHAKE256>::new();
    for part in parts {
        sponge.update(part);
    }
    sponge.finish().read(output);
}

impl HashSuite for Shake {
    type Context = SeedContext;
    type Lanes = shake_simd::Lanes;

    const BLANK: Self::Lanes = shake_simd::Lanes::BLANK;

    fn context(pk_seed: &[u8], n: usize) -> Self::Context {
        let mut buf = [0u8; MAX_N];
        buf[..n].copy_from_slice(&pk_seed[..n]);
        SeedContext { pk_seed: buf }
    }

    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], message: &Message<'_>, n: usize, out: &mut [u8]) {
        let [m0, m1, m2, m3, m4] = *message;
        shake256(
            &[&sk_prf[..n], &opt_rand[..n], m0, m1, m2, m3, m4],
            &mut out[..n],
        );
    }

    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
        n: usize,
        out: &mut [u8],
    ) {
        shake256_public(&h_msg_parts(r, pk_seed, pk_root, message, n), out);
    }

    fn h_msg_secret(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
        n: usize,
        out: &mut [u8],
    ) {
        shake256(&h_msg_parts(r, pk_seed, pk_root, message, n), out);
    }

    #[inline]
    fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]) {
        shake256_public(
            &[&ctx.pk_seed[..n], adrs.as_bytes(), &m1[..n]],
            &mut out[..n],
        );
    }

    #[inline]
    fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]) {
        shake256_public(
            &[&ctx.pk_seed[..n], adrs.as_bytes(), &m1[..n], &m2[..n]],
            &mut out[..n],
        );
    }

    #[inline]
    fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]) {
        shake256_public(&[&ctx.pk_seed[..n], adrs.as_bytes(), m], &mut out[..n]);
    }

    fn prf_many(
        ctx: &Self::Context,
        sk_seed: &[u8],
        adrs: &[Adrs],
        n: usize,
        out: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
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
                lanes,
            );
        }
    }

    fn chains(
        ctx: &Self::Context,
        adrs: &[Adrs],
        steps: &[u8],
        n: usize,
        vals: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
    ) {
        for jobs in chunks(adrs.len()) {
            shake_simd::hash_jobs(
                &ctx.pk_seed[..n],
                &adrs[jobs.clone()],
                &steps[jobs.clone()],
                Msgs::Chain(&mut vals[jobs]),
                lanes,
            );
        }
    }

    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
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
                lanes,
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
    lanes: &mut blake3_simd::Lanes,
    write_nodes: impl Fn(usize, &mut [u8]),
) {
    let n = pk_seed.len();
    let offset = n + ADRS_LEN;
    let len = offset + node_bytes;
    let blake3_simd::Lanes {
        inputs, digests, ..
    } = lanes;

    // Each group has the same input length, including a partial last group.
    for (group, (addresses, outputs)) in adrs.chunks(16).zip(out.chunks_mut(16)).enumerate() {
        for (lane, (input, a)) in inputs.iter_mut().zip(addresses).enumerate() {
            input[..n].copy_from_slice(pk_seed);
            input[n..offset].copy_from_slice(a.as_bytes());
            write_nodes(group * 16 + lane, &mut input[offset..len]);
        }
        blake3_simd::hash_many_equal(inputs, addresses.len(), len, digests);
        for (output, digest) in outputs.iter_mut().zip(digests.iter()) {
            output[..n].copy_from_slice(&digest[..n]);
        }
    }
}

/// Fills `out` like [blake3_short_into], and wipes the hasher, the reader and the output block.
///
/// The output has at most one block of 64 bytes. The rest of the block can be a part of a PRF output
/// that no signature holds.
fn blake3_secret_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = commonware_cryptography_blake3::Hasher::new();
    let mut h = WipeOnDrop::new(&mut h);
    for part in parts {
        h.update(part);
    }
    let mut reader = h.finalize_xof();
    let mut reader = WipeOnDrop::new(&mut reader);

    // The reader writes a whole block to its destination and has no copy of it.
    let mut block = [0u8; 64];
    let mut block = WipeOnDrop::new(&mut block);
    reader.fill(&mut block[..]);
    out.copy_from_slice(&block[..out.len()]);
}

impl HashSuite for Blake3 {
    type Context = SeedContext;
    type Lanes = blake3_simd::Lanes;

    const BLANK: Self::Lanes = blake3_simd::Lanes::BLANK;

    fn context(pk_seed: &[u8], n: usize) -> Self::Context {
        let mut buf = [0u8; MAX_N];
        buf[..n].copy_from_slice(&pk_seed[..n]);
        SeedContext { pk_seed: buf }
    }

    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], message: &Message<'_>, n: usize, out: &mut [u8]) {
        let [m0, m1, m2, m3, m4] = *message;
        blake3_secret_into(
            &[&sk_prf[..n], &opt_rand[..n], m0, m1, m2, m3, m4],
            &mut out[..n],
        );
    }

    fn h_msg(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
        n: usize,
        out: &mut [u8],
    ) {
        blake3_short_into(&h_msg_parts(r, pk_seed, pk_root, message, n), out);
    }

    fn h_msg_secret(
        r: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &Message<'_>,
        n: usize,
        out: &mut [u8],
    ) {
        blake3_secret_into(&h_msg_parts(r, pk_seed, pk_root, message, n), out);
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
        lanes: &mut Self::Lanes,
    ) {
        blake3_nodes(&ctx.pk_seed[..n], adrs, n, out, lanes, |_, bytes| {
            bytes.copy_from_slice(&sk_seed[..n]);
        });
    }

    fn h_pairs(
        ctx: &Self::Context,
        adrs: &[Adrs],
        input: &[[u8; MAX_N]],
        n: usize,
        out: &mut [[u8; MAX_N]],
        lanes: &mut Self::Lanes,
    ) {
        // Hash fewer than four pairs directly to skip staging a batch.
        if adrs.len() < 4 {
            return h_pairs_one_by_one::<Self>(ctx, adrs, input, n, out);
        }
        blake3_nodes(&ctx.pk_seed[..n], adrs, 2 * n, out, lanes, |j, bytes| {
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
        lanes: &mut Self::Lanes,
    ) {
        blake3_simd::chains(&ctx.pk_seed[..n], adrs, steps, vals, lanes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::array;

    /// Computes an HMAC and returns whether its scratch is as if it had been wiped without use.
    fn hmac_wipes<H: SecretHasher, const BLOCK: usize>(out: &mut [u8]) -> bool {
        let mut blank = HmacScratch::<H, BLOCK>::new();
        blank.zeroize();
        let mut scratch = HmacScratch::<H, BLOCK>::new();
        hmac(&[7; 32], &[b"a ", b"message"], out, &mut scratch);
        scratch.pad == [0; BLOCK]
            && scratch.digest == H::Digest::EMPTY
            && scratch.hasher.snapshot() == blank.hasher.snapshot()
    }

    #[test]
    fn hmac_wipes_its_scratch() {
        let mut out = [0; 24];
        assert!(hmac_wipes::<Sha256, 64>(&mut out));
        assert!(hmac_wipes::<Sha512, 128>(&mut out));
        assert_ne!(out, [0; 24]);
    }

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
                let mut lanes = Sha2::BLANK;
                Sha2::h_pairs(
                    &ctx,
                    &addresses[..count],
                    &input[..2 * count],
                    n,
                    &mut actual[..count],
                    &mut lanes,
                );
                assert_eq!(actual[..count], expected[..count]);
            }
        }
    }
}

//! Key generation, signing, and verification (FIPS 204, Section 6).
//!
//! # Scheme
//!
//! A key pair starts from a matrix `A` of `K` rows and `L` columns of polynomials, and from two
//! vectors `s1` and `s2` whose coefficients are between `-eta` and `eta`. Key generation computes
//! `t = A * s1 + s2` and splits each coefficient of `t` into its low `d` bits `t0` and the bits
//! above them `t1`. The public key holds `t1` and the seed `rho` of `A`. The private key holds
//! `s1`, `s2`, and `t0`.
//!
//! A signer draws a mask `y`, computes `w = A * y`, and hashes the message and the high bits `w1`
//! of `w` into the challenge hash `c~`. The hash expands to the challenge `c`, a polynomial with
//! `tau` coefficients of `1` or `-1`. The signature holds `c~`, the response `z = y + c * s1`, and
//! a hint.
//!
//! A verifier computes `A * z - c * t1 * 2^d`, which equals `w - c * s2 + c * t0`. The hint tells
//! the verifier where `c * t0` changed the high bits, so the verifier recovers `w1`. It accepts if
//! the hash of the message and `w1` is `c~`.
//!
//! A signer checks every mask before it returns a signature. `z` must be within a bound under which
//! its distribution does not depend on `s1`. Subtracting `c * s2` must leave the high bits of `w`
//! as they are. `c * t0` must be small enough for a hint to correct it, and the hint must mark at
//! most `omega` coefficients. The signer drops a mask that fails a check and draws the next one.
//!
//! # Representation
//!
//! [SigningKey] holds `A`, `s1`, `s2`, and `t0` in the domain of the NTT, where two polynomials
//! multiply value by value. In each attempt the signer transforms `y` and `c`, multiplies in that
//! domain, and transforms each product back.
#[cfg(test)]
use super::field::Q;
use super::{
    encode,
    keccak::{SHAKE256, Shake},
    ntt,
    params::{D, Parameters},
    poly::{self, N, Poly},
    round, sample,
};
#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec, vec::Vec};
use commonware_simd::Simd;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length in bytes of the seed `xi` that a key pair expands from.
pub const SEED: usize = 32;

/// Bits of an encoded coefficient of `t1`: a coefficient is below `q < 2^23`, and `t1` drops its
/// low `d` bits.
const T1_BITS: u32 = 23 - D;

/// Length in bytes of the longest challenge hash, that of ML-DSA-87.
const CHALLENGE: usize = 64;

/// The signing randomness `rnd` of the deterministic variant.
const RND: [u8; 32] = [0; 32];

/// A private key, expanded once so that every signature starts from the matrix and from the
/// transforms of the private vectors.
///
/// The secret parts of the key are zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningKey<const K: usize, const L: usize> {
    /// The seed `rho` of the matrix, which only the encoding of the key in tests needs.
    #[cfg(test)]
    rho: [u8; 32],

    /// The seed `K` of the masks.
    key: [u8; 32],

    /// The hash `tr` of the public key.
    #[zeroize(skip)]
    tr: [u8; 64],

    /// The matrix `A`, in the domain of the NTT. Like `tr`, it is public.
    #[zeroize(skip)]
    a: Box<[[Poly; L]]>,

    /// Private NTT vectors in signing order. Keep them in place as the key moves.
    ///
    /// ```text
    /// [ s1 | s2 | t0 ]
    ///   L    K    K    polynomials
    /// ```
    vectors: Box<[Poly]>,
}

#[cfg(feature = "fuzz")]
impl<const K: usize, const L: usize> SigningKey<K, L> {
    /// Returns the bytes of the matrix and of `tr` as the key holds them.
    pub fn public(&self) -> Vec<Vec<u8>> {
        let polys = self.a.as_flattened().iter();
        polys
            .map(|poly| poly.0.iter().flat_map(|c| c.to_ne_bytes()).collect())
            .chain([self.tr.to_vec()])
            .collect()
    }
}

/// Returns SHAKE256 of the concatenation of `parts`, the function `H` of FIPS 204.
fn h<S: Simd, const LEN: usize>(simd: S, parts: &[&[u8]]) -> [u8; LEN] {
    let mut shake = Shake::<SHAKE256>::new();
    for part in parts {
        shake.absorb(simd, part);
    }
    let mut output = [0; LEN];
    shake.finish().squeeze(simd, &mut output);
    output
}

/// Returns the message representative `mu`, the hash of `tr` and of the message that pure ML-DSA
/// signs. Algorithm 2 of FIPS 204 forms that message from a zero byte, the length of the context,
/// the context, and the message. Algorithm 7 hashes it with `tr`.
///
/// # Panics
///
/// Panics if `context` holds more than 255 bytes.
fn representative<S: Simd>(simd: S, tr: &[u8; 64], context: &[u8], message: &[u8]) -> [u8; 64] {
    let context_length =
        u8::try_from(context.len()).expect("a context must hold at most 255 bytes");
    h(simd, &[tr, &[0, context_length], context, message])
}

/// Fills `challenge` with the challenge hash `c~`, which commits to the message and to the high
/// bits `w1`.
///
/// The `w1` of a signer is secret until its attempt passes the checks, so the function zeroizes the
/// buffer that holds its encoding.
fn commit<S: Simd, P: Parameters>(simd: S, mu: &[u8; 64], w1: &[Poly], challenge: &mut [u8]) {
    let mut shake = Shake::<SHAKE256>::new();
    shake.absorb(simd, mu);
    // Six bits is the widest coefficient of w1, that of ML-DSA-44.
    let mut encoded = [0; N * 6 / 8];
    let encoded = &mut encoded[..N * P::W1_BITS as usize / 8];
    for w1 in w1 {
        encode::pack(w1, P::W1_BITS, encoded);
        shake.absorb(simd, encoded);
    }
    encoded.zeroize();
    shake.finish().squeeze(simd, challenge);
}

/// Returns a matrix of `K` rows of zeros, which lives on the heap because it is too large for the
/// stack of some targets.
fn matrix<const K: usize, const L: usize>() -> Box<[[Poly; L]]> {
    vec![[Poly::ZERO; L]; K].into_boxed_slice()
}

/// Multiplies `c` by each polynomial of `vector` and writes the coefficients of the product to the
/// polynomial of `output` at the same position.
///
/// `c` and the polynomials of `vector` are outputs of [ntt::forward], below `17q`, and [ntt::dot]
/// accepts the product of two such values. The coefficients written are below `q`. They carry no
/// factor of `2^32`, because [ntt::inverse] multiplies by the factor that [ntt::dot] divides by.
fn multiply<S: Simd>(simd: S, c: &Poly, vector: &[Poly], output: &mut [Poly]) {
    for (factor, output) in vector.iter().zip(output.iter_mut()) {
        ntt::dot(
            simd,
            core::slice::from_ref(c),
            core::slice::from_ref(factor),
            output,
        );
    }
    ntt::inverse(simd, output);
}

/// Expands the seed `xi` into a private key and an encoded public key (FIPS 204, Algorithm 6).
pub fn generate<S: Simd, P: Parameters, const K: usize, const L: usize>(
    simd: S,
    xi: &[u8; SEED],
) -> (SigningKey<K, L>, Vec<u8>) {
    const { assert!(K == P::K && L == P::L) };

    // Split the hash of the seed into the seeds of the matrix, of the private vectors, and of the
    // masks.
    let seeds = Zeroizing::new(h::<S, 128>(simd, &[xi, &[K as u8, L as u8]]));
    let (rho, seeds) = seeds
        .split_first_chunk::<32>()
        .expect("the hash of the seed must hold 128 bytes");
    let (rho_prime, key) = seeds
        .split_first_chunk::<64>()
        .expect("the hash of the seed must hold 128 bytes");
    let mut key = SigningKey {
        #[cfg(test)]
        rho: *rho,
        key: key
            .try_into()
            .expect("the hash of the seed must hold 128 bytes"),
        tr: [0; 64],
        a: matrix::<K, L>(),
        vectors: vec![Poly::ZERO; L + 2 * K].into_boxed_slice(),
    };

    // Expand both private vectors in one sequence of streams.
    sample::expand_a(simd, rho, &mut key.a, None);
    let (s, t0) = key.vectors.split_at_mut(L + K);
    sample::expand_s::<S, P>(simd, rho_prime, s);
    let (s1, s2) = s.split_at_mut(L);

    // t = A * s1 + s2. The public key holds its high bits t1 and the private key its low bits t0.
    ntt::forward(simd, s1);
    for (row, t) in key.a.iter().zip(t0.iter_mut()) {
        ntt::dot(simd, row, s1, t);
    }
    ntt::inverse(simd, t0);
    poly::add(simd, t0, s2);
    let mut t1 = [Poly::ZERO; K];
    round::power2round(simd, t0, &mut t1);
    let mut public_key = vec![0; P::PUBLIC_KEY];
    let (public_rho, encoded) = public_key.split_at_mut(32);
    public_rho.copy_from_slice(rho);
    for (t1, encoded) in t1.iter().zip(encoded.as_chunks_mut::<{ N * 10 / 8 }>().0) {
        encode::pack(t1, T1_BITS, encoded);
    }
    key.tr = h(simd, &[&public_key]);

    // Signing multiplies the private vectors in the domain of the NTT.
    ntt::forward(simd, &mut key.vectors[L..]);
    (key, public_key)
}

/// Signs `message` under `context` with the deterministic variant of pure ML-DSA and returns the
/// encoded signature (FIPS 204, Algorithms 2 and 7).
///
/// The time taken depends on how many masks the loop rejects, on which check rejects each, and on
/// the challenge of each attempt. The arithmetic on the private key and on a mask takes time that
/// does not depend on their values.
///
/// # Panics
///
/// Panics if `context` holds more than 255 bytes, or if none of the attempts that the 16-bit
/// counter of FIPS 204 numbers passes the checks. The counter numbers more than 9000 attempts, and
/// 814 attempts all fail with probability below `2^-256` (FIPS 204, Appendix C).
pub fn sign<S: Simd, P: Parameters, const K: usize, const L: usize>(
    simd: S,
    key: &SigningKey<K, L>,
    context: &[u8],
    message: &[u8],
) -> Vec<u8> {
    const { assert!(K == P::K && L == P::L) };

    // Borrow the three transforms without copying the expanded key.
    let (s1, rest) = key.vectors.split_at(L);
    let (s2, t0) = rest.split_at(K);

    // Bind the message and context to this public key.
    let mu = representative(simd, &key.tr, context, message);

    // The seed `rho''` of FIPS 204, which every mask of this signature expands from.
    let mask_seed = Zeroizing::new(h::<S, 64>(simd, &[&key.key, &RND, &mu]));

    // A mask and every value computed from it are secret, so signing zeroizes the buffers that hold
    // them, with three exceptions. Each attempt overwrites `z` and `w1`, and each attempt that
    // reaches the hint overwrites `hint`. A signature reveals the three of the attempt that passed:
    // it holds `z` and the hint, and any verifier recomputes `w1`.
    let mut masks = Zeroizing::new(vec![0; L * sample::MASK_BYTES]);
    let (masks, _) = masks.as_chunks_mut::<{ sample::MASK_BYTES }>();
    let mut y = Zeroizing::new([Poly::ZERO; L]);
    let mut w = Zeroizing::new([Poly::ZERO; K]);
    let mut r = Zeroizing::new([Poly::ZERO; K]);
    let mut scratch = Zeroizing::new([Poly::ZERO; K]);
    let mut z = [Poly::ZERO; L];
    let mut w1 = [Poly::ZERO; K];
    let mut hint = [Poly::ZERO; K];
    let mut challenge = Zeroizing::new([0; CHALLENGE]);
    let challenge = &mut challenge[..P::CHALLENGE];
    let mut c = Zeroizing::new(Poly::ZERO);

    // Each attempt numbers the `L` polynomials of its mask from `kappa`. The loop ends while
    // `kappa + L - 1` still fits the 16 bits of the counter, so no two attempts draw the same mask.
    for kappa in (0..=u16::MAX - (L as u16 - 1)).step_by(L) {
        // Commit to a fresh mask y with the high bits of w = A * y.
        sample::expand_mask::<S, P>(simd, &mask_seed, kappa, &mut *y, masks);
        z.clone_from_slice(&*y);
        ntt::forward(simd, &mut z);
        for (row, w) in key.a.iter().zip(w.iter_mut()) {
            ntt::dot(simd, row, &z, w);
        }
        ntt::inverse(simd, &mut *w);
        round::high_bits::<S, P>(simd, &*w, &mut w1);
        commit::<S, P>(simd, &mu, &w1, challenge);
        sample::sample_in_ball::<S, P>(simd, challenge, &mut c);
        ntt::forward(simd, core::slice::from_mut(&mut *c));

        // z = y + c * s1 must hide s1.
        multiply(simd, &c, s1, &mut z);
        poly::add(simd, &mut z, &*y);
        if poly::norm(simd, &z) >= P::GAMMA1 - P::BETA {
            continue;
        }

        // Subtracting c * s2 must not change the high bits of w.
        multiply(simd, &c, s2, &mut *r);
        poly::sub_from(simd, &*w, &mut *r);
        round::low_bits::<S, P>(simd, &*r, &mut *scratch);
        if poly::norm(simd, &*scratch) >= P::GAMMA2 - P::BETA {
            continue;
        }

        // The hint lets a verifier, who lacks t0, recover those high bits.
        let ct0 = &mut *scratch;
        multiply(simd, &c, t0, ct0);
        if poly::norm(simd, ct0) >= P::GAMMA2 {
            continue;
        }
        // The hint marks where adding c * t0 to r = w - c * s2 changes the high bits, which is
        // MakeHint(-c * t0, w - c * s2 + c * t0) of Algorithm 7.
        if round::make_hint::<S, P>(simd, &*r, ct0, &mut hint) > P::OMEGA {
            continue;
        }

        let mut signature = vec![0; P::SIGNATURE];
        let (encoded_challenge, encoded) = signature.split_at_mut(P::CHALLENGE);
        encoded_challenge.copy_from_slice(challenge);
        let (encoded_z, encoded_hint) = encoded.split_at_mut(L * N * P::Z_BITS as usize / 8);
        let chunks = encoded_z.chunks_exact_mut(N * P::Z_BITS as usize / 8);
        for (z, encoded) in z.iter().zip(chunks) {
            encode::pack_signed(z, P::GAMMA1, P::Z_BITS, encoded);
        }
        encode::pack_hint(&hint, P::OMEGA, encoded_hint);
        return signature;
    }
    panic!("a mask must pass the checks within the range of the 16-bit counter");
}

/// Verifies `signature` over `message` under `context` with pure ML-DSA (FIPS 204, Algorithms 3 and
/// 8).
///
/// # Panics
///
/// Panics if `public_key` or `signature` does not have the length of the parameter set, or if
/// `context` holds more than 255 bytes.
pub fn verify<S: Simd, P: Parameters, const K: usize, const L: usize>(
    simd: S,
    public_key: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    const { assert!(K == P::K && L == P::L) };
    assert_eq!(public_key.len(), P::PUBLIC_KEY);
    assert_eq!(signature.len(), P::SIGNATURE);

    // Decode the signature. Any bytes decode to a challenge hash and to a z. A hint decodes only
    // from its one encoding.
    let (challenge, encoded) = signature.split_at(P::CHALLENGE);
    let (encoded_z, encoded_hint) = encoded.split_at(L * N * P::Z_BITS as usize / 8);
    let mut z = [Poly::ZERO; L];
    let chunks = encoded_z.chunks_exact(N * P::Z_BITS as usize / 8);
    for (z, encoded) in z.iter_mut().zip(chunks) {
        encode::unpack_signed(encoded, P::GAMMA1, P::Z_BITS, z);
    }
    let mut hint = [Poly::ZERO; K];
    if !encode::unpack_hint(encoded_hint, P::OMEGA, &mut hint) {
        return false;
    }
    if poly::norm(simd, &z) >= P::GAMMA1 - P::BETA {
        return false;
    }

    // Decode the public key, any bytes of which decode, and scale t1 back by 2^d. A coefficient of
    // t1 is below 2^10, so the scaled coefficient is at most (2^10 - 1) * 2^13 = q - 1, which
    // ntt::forward accepts.
    let (rho, encoded) = public_key
        .split_first_chunk::<32>()
        .expect("a public key must start with the 32 bytes of its seed");
    let mut t1 = [Poly::ZERO; K];
    for (t1, encoded) in t1.iter_mut().zip(encoded.as_chunks::<{ N * 10 / 8 }>().0) {
        encode::unpack(encoded, T1_BITS, t1);
        for coefficient in &mut t1.0 {
            *coefficient <<= D;
        }
    }

    // On Armv9 the public key hash can share permutations with matrix expansion. Finish any
    // remaining input on every backend.
    let mut a = matrix::<K, L>();
    let mut hash = Shake::<SHAKE256>::new();
    let mut unhashed = public_key;
    sample::expand_a(simd, rho, &mut a, Some((&mut hash, &mut unhashed)));
    hash.absorb(simd, unhashed);
    let mut tr = [0; 64];
    hash.finish().squeeze(simd, &mut tr);

    // Recover w1 from w' = A * z - c * t1 * 2^d and the hint.
    let mut c = Poly::ZERO;
    sample::sample_in_ball::<S, P>(simd, challenge, &mut c);
    ntt::forward(simd, core::slice::from_mut(&mut c));
    ntt::forward(simd, &mut z);
    ntt::forward(simd, &mut t1);
    let mut w = [Poly::ZERO; K];
    let mut product = Poly::ZERO;
    for ((row, t1), w) in a.iter().zip(&t1).zip(w.iter_mut()) {
        ntt::dot(simd, row, &z, w);
        ntt::dot(
            simd,
            core::slice::from_ref(&c),
            core::slice::from_ref(t1),
            &mut product,
        );
        // Both products carry the factor 2^-32 of ntt::dot, so their difference does too, and
        // ntt::inverse removes it.
        poly::sub(
            simd,
            core::slice::from_mut(w),
            core::slice::from_ref(&product),
        );
    }
    ntt::inverse(simd, &mut w);
    round::use_hint::<S, P>(simd, &hint, &mut w);

    // The signature is valid if the signer committed to the same w1.
    let mu = representative(simd, &tr, context, message);
    let mut expected = [0; CHALLENGE];
    let expected = &mut expected[..P::CHALLENGE];
    commit::<S, P>(simd, &mu, &w, expected);
    challenge == expected
}

#[cfg(test)]
impl<const K: usize, const L: usize> SigningKey<K, L> {
    /// Bits of an encoded coefficient of `t0`.
    const T0_BITS: u32 = D;

    /// Returns the bits of an encoded coefficient of `s1` or `s2`, which is at most `eta` from
    /// zero.
    const fn eta_bits<P: Parameters>() -> u32 {
        (2 * P::ETA).ilog2() + 1
    }

    /// Decodes the private key `sk` of FIPS 204 (Algorithm 25).
    pub fn decode<S: Simd, P: Parameters>(simd: S, bytes: &[u8]) -> Self {
        // Separate the seeds, the public key hash and the packed polynomials.
        let (rho, bytes) = bytes.split_first_chunk::<32>().unwrap();
        let (key, bytes) = bytes.split_first_chunk::<32>().unwrap();
        let (tr, bytes) = bytes.split_first_chunk::<64>().unwrap();
        let (eta_bytes, t0_bytes) = (
            N * Self::eta_bits::<P>() as usize / 8,
            N * Self::T0_BITS as usize / 8,
        );
        let (s_bytes, bytes) = bytes.split_at((L + K) * eta_bytes);
        assert_eq!(bytes.len(), K * t0_bytes);

        // Decode both short vectors before the low bits of the product.
        let mut vectors = vec![Poly::ZERO; L + 2 * K].into_boxed_slice();
        let (s, t0) = vectors.split_at_mut(L + K);
        for (poly, encoded) in s.iter_mut().zip(s_bytes.chunks_exact(eta_bytes)) {
            encode::unpack_signed(encoded, P::ETA, Self::eta_bits::<P>(), poly);
        }
        for (poly, encoded) in t0.iter_mut().zip(bytes.chunks_exact(t0_bytes)) {
            encode::unpack_signed(encoded, 1 << (D - 1), Self::T0_BITS, poly);
        }

        // Restore the matrix and transforms used by signing.
        let mut a = matrix::<K, L>();
        sample::expand_a(simd, rho, &mut a, None);
        ntt::forward(simd, &mut vectors);
        Self {
            rho: *rho,
            key: *key,
            tr: *tr,
            a,
            vectors,
        }
    }

    /// Encodes the key as the private key `sk` of FIPS 204 (Algorithm 24).
    pub fn encode<P: Parameters>(&self) -> Vec<u8> {
        // The key holds transforms, which the reference inverts one reduction at a time.
        let coefficients = |poly: &Poly| {
            let mut coefficients = poly.0.map(|value| value % Q);
            ntt::fuzz::reference_inverse(&mut coefficients);
            Poly(coefficients)
        };
        let mut bytes = [&self.rho[..], &self.key, &self.tr].concat();

        // Pack both short vectors before the low bits of the product.
        let (s, t0) = self.vectors.split_at(L + K);
        for poly in s {
            let mut encoded = vec![0; N * Self::eta_bits::<P>() as usize / 8];
            encode::pack_signed(
                &coefficients(poly),
                P::ETA,
                Self::eta_bits::<P>(),
                &mut encoded,
            );
            bytes.extend(encoded);
        }
        for poly in t0 {
            let mut encoded = vec![0; N * Self::T0_BITS as usize / 8];
            encode::pack_signed(
                &coefficients(poly),
                1 << (D - 1),
                Self::T0_BITS,
                &mut encoded,
            );
            bytes.extend(encoded);
        }
        bytes
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks that every backend generates the same keys and signatures, accepts them, and rejects
    //! public keys and signatures of arbitrary bytes.

    use super::*;
    use crate::native::{MlDsa44, MlDsa65, MlDsa87};
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::{Operation, check_dispatch};
    use core::marker::PhantomData;

    /// Generates a key from a seed, signs a message, and verifies the signature and the signature
    /// with one bit flipped.
    #[derive(Debug)]
    struct Scheme<P, const K: usize, const L: usize> {
        seed: [u8; SEED],
        context: Vec<u8>,
        message: Vec<u8>,

        /// Bit to flip in the signature, modulo its length in bits.
        flip: usize,
        parameters: PhantomData<P>,
    }

    impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S> for &Scheme<P, K, L> {
        /// The public key, the signature, and whether the signature and the signature with one bit
        /// flipped verify.
        type Output = (Vec<u8>, Vec<u8>, bool, bool);

        fn portable(self, simd: S) -> Self::Output {
            let (key, public_key) = generate::<S, P, K, L>(simd, &self.seed);
            let signature = sign::<S, P, K, L>(simd, &key, &self.context, &self.message);
            let verify = |signature: &[u8]| {
                verify::<S, P, K, L>(simd, &public_key, &self.context, &self.message, signature)
            };
            let mut changed = signature.clone();
            let bit = self.flip % (8 * changed.len());
            changed[bit / 8] ^= 1 << (bit % 8);
            let (valid, changed) = (verify(&signature), verify(&changed));
            (public_key, signature, valid, changed)
        }
    }

    impl<P: Parameters, const K: usize, const L: usize> Scheme<P, K, L> {
        /// Draws a seed, a context of any length FIPS 204 allows, and a message.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let seed = u.arbitrary()?;
            let flip = u.arbitrary()?;
            let context_length = u.int_in_range(0..=255)?;
            let context = u.bytes(context_length)?.to_vec();
            let message_length = u.int_in_range(0..=512)?;
            let message = u.bytes(message_length)?.to_vec();
            Ok(Self {
                seed,
                context,
                message,
                flip,
                parameters: PhantomData,
            })
        }

        /// Checks that every backend agrees, accepts the signature, and rejects the signature with
        /// one bit flipped.
        fn check(self) {
            let (public_key, signature, valid, changed) = check_dispatch(&self);
            assert_eq!(public_key.len(), P::PUBLIC_KEY);
            assert_eq!(signature.len(), P::SIGNATURE);
            assert!(valid, "a signature must verify under its key");
            assert!(!changed, "a signature with a flipped bit must not verify");
        }
    }

    /// Verifies a signature of arbitrary bytes under a public key of arbitrary bytes.
    #[derive(Debug)]
    struct Untrusted<P, const K: usize, const L: usize> {
        public_key: Vec<u8>,
        context: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
        parameters: PhantomData<P>,
    }

    impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S> for &Untrusted<P, K, L> {
        /// Whether the signature verifies.
        type Output = bool;

        fn portable(self, simd: S) -> bool {
            verify::<S, P, K, L>(
                simd,
                &self.public_key,
                &self.context,
                &self.message,
                &self.signature,
            )
        }
    }

    impl<P: Parameters, const K: usize, const L: usize> Untrusted<P, K, L> {
        /// Draws a context, a message, a public key, and a signature. The hint at the end of the
        /// signature is either arbitrary bytes, which seldom decode, or the encoding of a hint
        /// that marks arbitrary positions, which takes verification on to the challenge.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let context_length = u.int_in_range(0..=255)?;
            let message_length = u.int_in_range(0..=512)?;
            let marks = if u.arbitrary()? {
                Some(u.int_in_range(0..=P::OMEGA)?)
            } else {
                None
            };
            let context = u.bytes(context_length)?.to_vec();
            let message = u.bytes(message_length)?.to_vec();
            let public_key = u.bytes(P::PUBLIC_KEY)?.to_vec();
            let mut signature = u.bytes(P::SIGNATURE)?.to_vec();
            if let Some(marks) = marks {
                let mut hint = [Poly::ZERO; K];
                for _ in 0..marks {
                    hint[u.choose_index(K)?].0[u.choose_index(N)?] = 1;
                }
                encode::pack_hint(
                    &hint,
                    P::OMEGA,
                    &mut signature[P::SIGNATURE - P::OMEGA - K..],
                );
            }
            Ok(Self {
                public_key,
                context,
                message,
                signature,
                parameters: PhantomData,
            })
        }

        /// Checks that every backend agrees and rejects the signature. Accepting it would take a
        /// forgery.
        fn check(self) {
            let valid = check_dispatch(&self);
            assert!(!valid, "a signature of arbitrary bytes must not verify");
        }
    }

    /// A check of the scheme on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check ML-DSA-44.
        MlDsa44,
        /// Check ML-DSA-65.
        MlDsa65,
        /// Check ML-DSA-87.
        MlDsa87,
        /// Check the verification of arbitrary bytes with ML-DSA-44.
        UntrustedMlDsa44,
        /// Check the verification of arbitrary bytes with ML-DSA-65.
        UntrustedMlDsa65,
        /// Check the verification of arbitrary bytes with ML-DSA-87.
        UntrustedMlDsa87,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::MlDsa44 => Scheme::<MlDsa44, 4, 4>::arbitrary(u)?.check(),
                Self::MlDsa65 => Scheme::<MlDsa65, 6, 5>::arbitrary(u)?.check(),
                Self::MlDsa87 => Scheme::<MlDsa87, 8, 7>::arbitrary(u)?.check(),
                Self::UntrustedMlDsa44 => Untrusted::<MlDsa44, 4, 4>::arbitrary(u)?.check(),
                Self::UntrustedMlDsa65 => Untrusted::<MlDsa65, 6, 5>::arbitrary(u)?.check(),
                Self::UntrustedMlDsa87 => Untrusted::<MlDsa87, 8, 7>::arbitrary(u)?.check(),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;
        use commonware_simd::emulated::EmulatedScalar;

        /// Checks that verification accepts a `z` whose infinity norm is one below `gamma1 - beta`
        /// and rejects a `z` whose norm reaches it, as FIPS 204 requires.
        ///
        /// A signer never writes the second signature, so the test builds both under the public key
        /// of the private key whose vectors are zero. Under that key, `w` is `A * z` and the hint
        /// is empty, so the challenge hash of any `z` is the hash of the message and the high bits
        /// of `A * z`.
        fn verifies_z_below_bound<P: Parameters, const K: usize, const L: usize>() {
            let simd = EmulatedScalar;
            let public_key = vec![0; P::PUBLIC_KEY];
            let message = b"message";
            let mu = representative(simd, &h(simd, &[&public_key]), &[], message);
            let mut a = matrix::<K, L>();
            sample::expand_a(simd, &[0; 32], &mut a, None);
            let bound = P::GAMMA1 - P::BETA;
            for (coefficient, valid) in [
                (bound - 1, true),
                (bound, false),
                (Q - (bound - 1), true),
                (Q - bound, false),
            ] {
                // Commit to w = A * z for a z with one nonzero coefficient.
                let mut z = [Poly::ZERO; L];
                z[L - 1].0[N - 1] = coefficient;
                let mut transformed = z.clone();
                ntt::forward(simd, &mut transformed);
                let mut w = [Poly::ZERO; K];
                for (row, w) in a.iter().zip(w.iter_mut()) {
                    ntt::dot(simd, row, &transformed, w);
                }
                ntt::inverse(simd, &mut w);
                let mut w1 = [Poly::ZERO; K];
                round::high_bits::<_, P>(simd, &w, &mut w1);
                let mut signature = vec![0; P::CHALLENGE];
                commit::<_, P>(simd, &mu, &w1, &mut signature);
                for z in &z {
                    let mut encoded = vec![0; N * P::Z_BITS as usize / 8];
                    encode::pack_signed(z, P::GAMMA1, P::Z_BITS, &mut encoded);
                    signature.extend(encoded);
                }
                signature.resize(P::SIGNATURE, 0);

                assert_eq!(
                    verify::<_, P, K, L>(simd, &public_key, &[], message, &signature),
                    valid,
                    "coefficient {coefficient}"
                );
            }
        }

        #[test]
        fn verifies_z_below_bound_ml_dsa_44() {
            verifies_z_below_bound::<MlDsa44, 4, 4>();
        }

        #[test]
        fn verifies_z_below_bound_ml_dsa_65() {
            verifies_z_below_bound::<MlDsa65, 6, 5>();
        }

        #[test]
        fn verifies_z_below_bound_ml_dsa_87() {
            verifies_z_below_bound::<MlDsa87, 8, 7>();
        }

        #[test]
        fn minifuzz_ml_dsa_44() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(16)
                .test(|u| Plan::MlDsa44.run(u));
        }

        #[test]
        fn minifuzz_ml_dsa_65() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(16)
                .test(|u| Plan::MlDsa65.run(u));
        }

        #[test]
        fn minifuzz_ml_dsa_87() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(16)
                .test(|u| Plan::MlDsa87.run(u));
        }

        #[test]
        fn minifuzz_untrusted_ml_dsa_44() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::UntrustedMlDsa44.run(u));
        }

        #[test]
        fn minifuzz_untrusted_ml_dsa_65() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::UntrustedMlDsa65.run(u));
        }

        #[test]
        fn minifuzz_untrusted_ml_dsa_87() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::UntrustedMlDsa87.run(u));
        }
    }
}

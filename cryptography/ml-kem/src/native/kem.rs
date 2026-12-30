//! Key generation, encapsulation, and decapsulation (FIPS 203, Sections 5 and 6).
//!
//! # Scheme
//!
//! A key pair starts from a square matrix `A` of `K` rows of polynomials, and from two vectors
//! `s` and `e` with small coefficients. The encapsulation key holds `t = A * s + e` and the seed
//! `rho` of `A`. The decapsulation key holds `s`.
//!
//! To encrypt a message of 256 bits, a sender draws small vectors `y` and `e1` and a small
//! polynomial `e2`. The ciphertext holds `u = A^T * y + e1` and `v = t^T * y + e2 + mu`, where
//! coefficient `i` of `mu` is `q / 2` rounded if bit `i` of the message is set, and zero if not.
//! The ciphertext keeps each coefficient of `u` rounded to `d_u` bits and each coefficient of `v`
//! to `d_v` bits (see [encode::compress]).
//!
//! The receiver computes `v - s^T * u`. That is `mu` plus `e^T * y + e2 - s^T * e1` plus the
//! error of the rounding, and the last two are small. Each coefficient therefore lies near
//! `q / 2` or near zero modulo `q`, and which of the two it lies near gives a bit of the message.
//!
//! Encapsulation encrypts a random message. It derives `y`, `e1`, and `e2` from a hash of the
//! message and of the encapsulation key, and the same hash gives the shared secret. Decapsulation
//! decrypts, encrypts the result again in the same way, and compares the two ciphertexts. If they
//! are equal it returns the shared secret of that hash. If they differ it returns a hash of the
//! ciphertext and of a seed `z` that only the decapsulation key holds.
//!
//! # Representation
//!
//! [DecapsulationKey] holds `A`, `t`, and `s` in the domain of the NTT, where two polynomials
//! multiply remainder by remainder (see [ntt]). Encryption transforms `y`, multiplies in that
//! domain, and transforms each product back.
use super::{
    MlKem1024, encode, ntt,
    params::Parameters,
    poly::{self, Poly},
    stream::{self, Stream},
};
#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
use commonware_cryptography_keccak::Sha3;
use commonware_simd::Simd;
use subtle::{Choice, ConditionallySelectable as _, ConstantTimeEq as _};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length in bytes of a seed, of a hash of an encapsulation key, and of a shared secret.
const SEED: usize = 32;

/// Length in bytes of the seed `d || z` that a key pair expands from.
const KEY_SEED: usize = 2 * SEED;

/// Largest number of rows of the matrix, that of ML-KEM-1024.
const MAX_K: usize = <MlKem1024 as Parameters>::K;

/// Length in bytes of the longest ciphertext, that of ML-KEM-1024.
const MAX_CIPHERTEXT: usize = <MlKem1024 as Parameters>::CIPHERTEXT;

/// Bits of a coefficient of a key.
const KEY_BITS: u32 = 12;

/// Length in bytes of a packed polynomial of a key.
const KEY_POLY: usize = encode::bytes(KEY_BITS);

/// A decapsulation key, expanded once so that decapsulation starts from the matrix and from the
/// transforms of `s` and `t`.
///
/// Dropping the key zeroizes `s`, its twist, and `z`.
pub struct DecapsulationKey<const K: usize>(Box<Expanded<K>>);

// The allocation owns the secrets and wipes them before releasing its storage.
impl<const K: usize> ZeroizeOnDrop for DecapsulationKey<K> {}

/// A single allocation keeps the matrix and vectors in place when the key moves.
#[derive(ZeroizeOnDrop)]
struct Expanded<const K: usize> {
    /// The seed `rho` of the matrix, which only the encoding of the key in tests needs.
    #[cfg(test)]
    #[zeroize(skip)]
    rho: [u8; SEED],

    /// The matrix `A`, in the domain of the NTT. It is public, as are `t` and `h`.
    #[zeroize(skip)]
    a: [[Poly; K]; K],

    /// The vector `t` of the encapsulation key, in the domain of the NTT.
    #[zeroize(skip)]
    t: [Poly; K],

    /// The hash of the encapsulation key.
    #[zeroize(skip)]
    h: [u8; SEED],

    /// The secret vector `s`, in the domain of the NTT.
    s: [Poly; K],

    /// The [ntt::twist] of `s`.
    s_twisted: [Poly; K],

    /// The seed `z` of the secret that decapsulation returns for a ciphertext it rejects.
    z: [u8; SEED],
}

#[cfg(feature = "fuzz")]
impl<const K: usize> DecapsulationKey<K> {
    /// Returns the bytes of the matrix, of `t`, and of `h` as the key holds them.
    pub fn public(&self) -> Vec<Vec<u8>> {
        let polys = self.0.a.as_flattened().iter().chain(&self.0.t);
        polys
            .map(|poly| poly.0.iter().flat_map(|c| c.to_ne_bytes()).collect())
            .chain([self.0.h.to_vec()])
            .collect()
    }
}

impl<const K: usize> Expanded<K> {
    /// Returns a key with every part zero.
    fn zero() -> Box<Self> {
        Box::new(Self {
            #[cfg(test)]
            rho: [0; SEED],
            a: [const { [Poly::ZERO; K] }; K],
            t: [Poly::ZERO; K],
            h: [0; SEED],
            s: [Poly::ZERO; K],
            s_twisted: [Poly::ZERO; K],
            z: [0; SEED],
        })
    }
}

/// Returns the two halves of the output of the function `G` of FIPS 203.
fn halves(hash: &[u8; 2 * SEED]) -> (&[u8; SEED], &[u8; SEED]) {
    let (first, second) = hash.split_at(SEED);
    (
        first.try_into().expect("a half must hold 32 bytes"),
        second.try_into().expect("a half must hold 32 bytes"),
    )
}

/// Returns the streams that expand `rho` into the rows `a` of the matrix (FIPS 203, Algorithm 13,
/// lines 3 to 7).
fn matrix<'a, const K: usize>(
    rho: &'a [u8; SEED],
    a: &'a mut [[Poly; K]],
) -> impl Iterator<Item = Stream<'a>> {
    a.as_flattened_mut()
        .iter_mut()
        .zip(0..)
        .map(move |(poly, index)| Stream::matrix(rho, index / K as u8, index % K as u8, poly))
}

/// Returns the streams that expand `seed` into `polys`, with coefficients between `-eta` and
/// `eta`. Polynomial `n` comes from `PRF(seed, first + n)`.
fn noise<'a>(
    seed: &'a [u8; SEED],
    first: u8,
    eta: usize,
    polys: &'a mut [Poly],
) -> impl Iterator<Item = Stream<'a>> {
    polys
        .iter_mut()
        .zip(first..)
        .map(move |(poly, nonce)| Stream::noise(seed, nonce, eta, poly))
}

/// Returns whether `a` and `b` hold the same bytes. The time taken does not depend on the bytes.
///
/// # Panics
///
/// Panics if `a` and `b` differ in length, or if the length is not a multiple of eight bytes, which
/// the length of every ciphertext is.
fn equal(a: &[u8], b: &[u8]) -> Choice {
    let (a, a_rest) = a.as_chunks::<8>();
    let (b, b_rest) = b.as_chunks::<8>();
    assert!(a.len() == b.len() && a_rest.is_empty() && b_rest.is_empty());

    // Gather the differences between all the bytes in one word, eight bytes at a time. The slice
    // comparison of `subtle` puts a barrier against the optimizer after each pair of bytes. This
    // loop needs one barrier, that of the comparison of the word with zero.
    let mut differences = 0;
    for (a, b) in a.iter().zip(b) {
        differences |= u64::from_le_bytes(*a) ^ u64::from_le_bytes(*b);
    }
    differences.ct_eq(&0)
}

/// Expands the seed `d || z` into a decapsulation key, and writes the encapsulation key to `ek`
/// (`ML-KEM.KeyGen_internal`, FIPS 203, Algorithm 16).
///
/// # Panics
///
/// Panics if `ek` does not hold exactly the bytes of an encapsulation key.
pub fn generate<S: Simd, P: Parameters, const K: usize>(
    simd: S,
    seed: &[u8; KEY_SEED],
    ek: &mut [u8],
) -> DecapsulationKey<K> {
    const { assert!(K == P::K && K <= MAX_K) };
    assert_eq!(ek.len(), P::ENCAPSULATION_KEY);
    let (d, z) = seed.split_at(SEED);

    // Split `G(d || k)` into the seed `rho` of the matrix and the seed `sigma` of `s` and `e`.
    let mut seeds = Zeroizing::new([0; 2 * SEED]);
    simd.execute(Sha3 {
        parts: &[d, &[K as u8]],
        output: &mut seeds,
    });
    let (rho, sigma) = halves(&seeds);

    // Expand the polynomials of the matrix in the same permutations as those of `s` and then
    // `e`.
    let mut key = Expanded::zero();
    let mut secrets = [const { [Poly::ZERO; K] }; 2];
    stream::run(
        simd,
        matrix(rho, &mut key.a).chain(noise(sigma, 0, P::ETA1, secrets.as_flattened_mut())),
    );

    // t = A * s + e, in the domain of the NTT.
    ntt::forward(simd, secrets.as_flattened_mut());
    let [s, e] = &secrets;
    ntt::twist(simd, s, &mut key.s_twisted);
    for (row, t) in key.a.iter().zip(key.t.iter_mut()) {
        ntt::dot(simd, &row.each_ref(), s, &key.s_twisted, t);
    }
    ntt::scale(simd, &mut key.t);
    poly::add(simd, &mut key.t, e);
    key.s.clone_from(s);
    secrets.as_flattened_mut().iter_mut().zeroize();

    // The encapsulation key is `t` and then `rho`.
    let (packed, public_rho) = ek.split_at_mut(KEY_POLY * K);
    for (t, packed) in key.t.iter().zip(packed.as_chunks_mut::<KEY_POLY>().0) {
        encode::pack(t, KEY_BITS, packed);
    }
    public_rho.copy_from_slice(rho);
    #[cfg(test)]
    key.rho.copy_from_slice(rho);
    simd.execute(Sha3 {
        parts: &[ek],
        output: &mut key.h,
    });
    key.z.copy_from_slice(z);
    DecapsulationKey(key)
}

/// Encrypts the message `m` to the key that holds the matrix `a` and the vector `t`, with the
/// randomness that `r` expands to, and writes the ciphertext to `ct` (`K-PKE.Encrypt`, FIPS 203,
/// Algorithm 14, from line 9).
///
/// The stream `alongside`, if there is one, runs in the same permutations as the streams that
/// expand `r`. The function zeroizes the polynomials that it computes from `m` and `r`.
fn encrypt<S: Simd, P: Parameters, const K: usize>(
    simd: S,
    a: &[[Poly; K]],
    t: &[Poly; K],
    m: &[u8; SEED],
    r: &[u8; SEED],
    ct: &mut [u8],
    alongside: Option<Stream<'_>>,
) {
    // The nonces of the streams count the polynomials of `y`, then those of `e1`, then `e2`. `e`
    // holds `e1` in its first `K` polynomials and `e2` in the next.
    let mut y = [Poly::ZERO; K];
    let mut e = [Poly::ZERO; MAX_K + 1];
    let e = &mut e[..K + 1];
    stream::run(
        simd,
        alongside
            .into_iter()
            .chain(noise(r, 0, P::ETA1, &mut y))
            .chain(noise(r, K as u8, P::ETA2, e)),
    );
    ntt::forward(simd, &mut y);
    let mut y_twisted = [Poly::ZERO; K];
    ntt::twist(simd, &y, &mut y_twisted);

    // The first `K` products are `A^T * y`, and the last is `t^T * y`. Row `i` of `A^T` is column
    // `i` of `A`.
    let mut products = [Poly::ZERO; MAX_K + 1];
    let products = &mut products[..K + 1];
    for (i, product) in products[..K].iter_mut().enumerate() {
        let column: [&Poly; K] = core::array::from_fn(|row| &a[row][i]);
        ntt::dot(simd, &column, &y, &y_twisted, product);
    }
    ntt::dot(simd, &t.each_ref(), &y, &y_twisted, &mut products[K]);
    ntt::inverse(simd, products);

    // u = A^T * y + e1, and v = t^T * y + e2 + mu.
    poly::add(simd, products, e);
    let mut mu = Poly::ZERO;
    encode::unpack(m, 1, &mut mu);
    encode::decompress(simd, core::slice::from_mut(&mut mu), 1);
    let (u, v) = products.split_at_mut(K);
    poly::add(simd, v, core::slice::from_ref(&mu));

    encode::compress(simd, u, P::DU);
    encode::compress(simd, v, P::DV);
    let (c1, c2) = ct.split_at_mut(encode::bytes(P::DU) * K);
    for (u, packed) in u.iter().zip(c1.chunks_exact_mut(encode::bytes(P::DU))) {
        encode::pack(u, P::DU, packed);
    }
    encode::pack(&v[0], P::DV, c2);

    y.zeroize();
    y_twisted.zeroize();
    e.iter_mut().zeroize();
    products.iter_mut().zeroize();
    mu.zeroize();
}

/// Encapsulates a shared secret to the encapsulation key `ek` from the seed `m`, writes the
/// ciphertext to `ct`, and returns the secret (`ML-KEM.Encaps_internal`, FIPS 203, Algorithm 17).
///
/// Returns `None` if a coefficient of `ek` is not below `q`, the modulus check that FIPS 203
/// requires of an encapsulation key (Section 7.2).
///
/// # Panics
///
/// Panics if `ek` or `ct` does not hold exactly the bytes of an encapsulation key or of a
/// ciphertext.
pub fn encapsulate<S: Simd, P: Parameters, const K: usize>(
    simd: S,
    ek: &[u8],
    m: &[u8; SEED],
    ct: &mut [u8],
) -> Option<Zeroizing<[u8; SEED]>> {
    const { assert!(K == P::K && K <= MAX_K) };
    assert_eq!(ek.len(), P::ENCAPSULATION_KEY);
    assert_eq!(ct.len(), P::CIPHERTEXT);
    let (packed, rho) = ek.split_at(KEY_POLY * K);
    let mut t = [Poly::ZERO; K];
    for (t, packed) in t.iter_mut().zip(packed.as_chunks::<KEY_POLY>().0) {
        encode::unpack(packed, KEY_BITS, t);
    }
    if !encode::is_canonical(&t) {
        return None;
    }
    let rho = rho.try_into().expect("a seed must hold 32 bytes");

    // Hash the key in the same permutations that expand the matrix from its `rho`.
    let mut a = [const { [Poly::ZERO; K] }; K];
    let mut h = [0; SEED];
    stream::run(
        simd,
        core::iter::once(Stream::sha3_256(ek, &[], &mut h)).chain(matrix(rho, &mut a)),
    );

    // The hash of the message and of the key gives the secret and the seed of the randomness.
    let mut hashes = Zeroizing::new([0; 2 * SEED]);
    simd.execute(Sha3 {
        parts: &[m, &h],
        output: &mut hashes,
    });
    let (secret, r) = halves(&hashes);
    encrypt::<S, P, K>(simd, &a, &t, m, r, ct, None);
    Some(Zeroizing::new(*secret))
}

/// Decapsulates the ciphertext `ct` (`ML-KEM.Decaps_internal`, FIPS 203, Algorithm 18).
///
/// Returns the secret that the sender encapsulated or, if no encapsulation to this key gives
/// `ct`, a secret that depends on `ct` and on the seed `z` of the key. The time taken does not
/// depend on which of the two it returns.
///
/// # Panics
///
/// Panics if `ct` does not hold exactly the bytes of a ciphertext.
pub fn decapsulate<S: Simd, P: Parameters, const K: usize>(
    simd: S,
    DecapsulationKey(key): &DecapsulationKey<K>,
    ct: &[u8],
) -> Zeroizing<[u8; SEED]> {
    const { assert!(K == P::K && K <= MAX_K) };
    assert_eq!(ct.len(), P::CIPHERTEXT);

    // Decrypt: a bit of the message is a coefficient of `v - s^T * u` compressed to one bit, which
    // is one if the coefficient is nearer to `q / 2` than to zero modulo `q` (`K-PKE.Decrypt`,
    // FIPS 203, Algorithm 15).
    let (c1, c2) = ct.split_at(encode::bytes(P::DU) * K);
    let mut u = [Poly::ZERO; K];
    for (u, packed) in u.iter_mut().zip(c1.chunks_exact(encode::bytes(P::DU))) {
        encode::unpack(packed, P::DU, u);
    }
    encode::decompress(simd, &mut u, P::DU);
    let mut v = Poly::ZERO;
    encode::unpack(c2, P::DV, &mut v);
    encode::decompress(simd, core::slice::from_mut(&mut v), P::DV);
    ntt::forward(simd, &mut u);
    let mut w = Poly::ZERO;
    ntt::dot(simd, &u.each_ref(), &key.s, &key.s_twisted, &mut w);
    ntt::inverse(simd, core::slice::from_mut(&mut w));
    poly::sub_from(
        simd,
        core::slice::from_ref(&v),
        core::slice::from_mut(&mut w),
    );
    encode::compress(simd, core::slice::from_mut(&mut w), 1);
    let mut m = Zeroizing::new([0; SEED]);
    encode::pack(&w, 1, m.as_mut_slice());
    w.zeroize();

    // Encrypt the message again, as the sender of `ct` would have. Hash `z` and `ct` into the
    // secret of a rejected ciphertext in the same permutations that expand `r`.
    let mut hashes = Zeroizing::new([0; 2 * SEED]);
    simd.execute(Sha3 {
        parts: &[m.as_slice(), &key.h],
        output: &mut hashes,
    });
    let (secret, r) = halves(&hashes);
    let mut rejection = Zeroizing::new([0; SEED]);
    let mut expected = [0; MAX_CIPHERTEXT];
    encrypt::<S, P, K>(
        simd,
        &key.a,
        &key.t,
        &m,
        r,
        &mut expected[..ct.len()],
        Some(Stream::shake256(&key.z, ct, &mut rejection)),
    );

    // Return the secret of the sender if the two ciphertexts agree, and the secret of a rejected
    // ciphertext if not. Neither the comparison nor the choice branches on a secret.
    let accept = equal(ct, &expected[..ct.len()]);
    let mut output = Zeroizing::new([0; SEED]);
    for ((output, secret), rejection) in output.iter_mut().zip(secret).zip(&*rejection) {
        *output = u8::conditional_select(rejection, secret, accept);
    }

    // Zeroize the second ciphertext, which the decrypted message determines. The compiler stores
    // the zeros as whole vectors, and the barrier makes it keep the store.
    expected = [0; MAX_CIPHERTEXT];
    zeroize::optimization_barrier(&expected);
    output
}

#[cfg(test)]
impl<const K: usize> DecapsulationKey<K> {
    /// Encodes the key as the decapsulation key `dk` of FIPS 203: `s`, the encapsulation key,
    /// its hash, and `z`.
    pub fn encode(&self) -> Vec<u8> {
        // Encode the secret vector followed by the public vector.
        let key = &self.0;
        let mut dk = vec![0; 2 * KEY_POLY * K];
        for (poly, packed) in key
            .s
            .iter()
            .chain(&key.t)
            .zip(dk.as_chunks_mut::<KEY_POLY>().0)
        {
            encode::pack(poly, KEY_BITS, packed);
        }

        // Append the remaining public key bytes, its hash and the rejection seed.
        dk.extend_from_slice(&key.rho);
        dk.extend_from_slice(&key.h);
        dk.extend_from_slice(&key.z);
        dk
    }

    /// Decodes the decapsulation key `dk` of FIPS 203, whose coefficients must be below `q`.
    ///
    /// Only tests decode a key, so the function skips the hash check of FIPS 203 (Section 7.3)
    /// and trusts the hash of the encapsulation key that `dk` holds.
    ///
    /// # Panics
    ///
    /// Panics if `dk` does not hold exactly the bytes of a decapsulation key, or if one of its
    /// coefficients is not below `q`.
    pub fn decode<S: Simd>(simd: S, dk: &[u8]) -> Self {
        // Separate the packed polynomials from the fixed-size suffix.
        assert_eq!(dk.len(), 2 * KEY_POLY * K + 3 * SEED);
        let (packed, seeds) = dk.split_at(2 * KEY_POLY * K);

        // Restore the secrets and public values in their final allocation.
        let mut key = Expanded::zero();
        key.rho.copy_from_slice(&seeds[..SEED]);
        key.h.copy_from_slice(&seeds[SEED..2 * SEED]);
        key.z.copy_from_slice(&seeds[2 * SEED..]);
        for (poly, packed) in key
            .s
            .iter_mut()
            .chain(&mut key.t)
            .zip(packed.as_chunks::<KEY_POLY>().0)
        {
            encode::unpack(packed, KEY_BITS, poly);
        }
        assert!(encode::is_canonical(&key.s) && encode::is_canonical(&key.t));

        // Reconstruct the two derived parts of the expansion.
        ntt::twist(simd, &key.s, &mut key.s_twisted);
        stream::run(simd, matrix(&key.rho, &mut key.a));
        Self(key)
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks that an exchange agrees on a secret on every backend.
    //!
    //! No plan here compares with another implementation. The tests of the crate compare whole
    //! keys, ciphertexts, and secrets with the ACVP vectors of NIST and with known answers.

    use super::*;
    use crate::native::{MlKem512, MlKem768};
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::{Operation, check_dispatch};
    use core::marker::PhantomData;
    use sha3::{
        Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader as _},
    };

    /// What one exchange produces.
    #[derive(Debug, PartialEq, Eq)]
    struct Outcome {
        /// The encapsulation key.
        ek: Vec<u8>,
        /// The ciphertext.
        ct: Vec<u8>,
        /// The secret of the sender.
        sent: [u8; SEED],
        /// The secret that the receiver decapsulates from the ciphertext.
        received: [u8; SEED],
        /// The secret that the receiver decapsulates from the ciphertext with one bit flipped.
        rejected: [u8; SEED],
    }

    /// Generates a key pair, encapsulates to it, and decapsulates the ciphertext and then the
    /// ciphertext with the bit `flip` flipped.
    struct Exchange<P, const K: usize> {
        key_seed: [u8; KEY_SEED],
        m: [u8; SEED],
        flip: usize,
        parameters: PhantomData<P>,
    }

    /// Returns `ct` with the bit `flip` flipped, counted from the first bit and wrapped at the
    /// last.
    fn flipped(ct: &[u8], flip: usize) -> Vec<u8> {
        let mut flipped = ct.to_vec();
        flipped[flip / 8 % ct.len()] ^= 1 << (flip % 8);
        flipped
    }

    /// Returns the secret that FIPS 203 derives from the seed `z` for a ciphertext that
    /// decapsulation rejects (the function `J` on `z || ct`).
    fn reference_rejection(z: &[u8], ct: &[u8]) -> [u8; SEED] {
        let mut shake = Shake256::default();
        shake.update(z);
        shake.update(ct);
        let mut secret = [0; SEED];
        shake.finalize_xof().read(&mut secret);
        secret
    }

    impl<P: Parameters, const K: usize> Exchange<P, K> {
        /// Draws the bit to flip and then the seeds, so that a short input still chooses the bit.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            let flip = u.arbitrary()?;
            Ok(Self {
                key_seed: u.arbitrary()?,
                m: u.arbitrary()?,
                flip,
                parameters: PhantomData,
            })
        }

        /// Checks that every backend agrees, that the receiver gets the secret of the sender, and
        /// that decapsulation rejects the ciphertext with the flipped bit.
        fn check(self) {
            let outcome = check_dispatch(&self);
            assert_eq!(outcome.received, outcome.sent);
            assert_eq!(
                outcome.rejected,
                reference_rejection(&self.key_seed[SEED..], &flipped(&outcome.ct, self.flip))
            );
        }
    }

    impl<S: Simd, P: Parameters, const K: usize> Operation<S> for &Exchange<P, K> {
        type Output = Outcome;

        fn portable(self, simd: S) -> Outcome {
            let mut ek = vec![0; P::ENCAPSULATION_KEY];
            let key = generate::<S, P, K>(simd, &self.key_seed, &mut ek);
            let mut ct = vec![0; P::CIPHERTEXT];
            let sent = encapsulate::<S, P, K>(simd, &ek, &self.m, &mut ct)
                .expect("a generated key must pass the modulus check");
            let received = decapsulate::<S, P, K>(simd, &key, &ct);
            let rejected = decapsulate::<S, P, K>(simd, &key, &flipped(&ct, self.flip));
            Outcome {
                ek,
                ct,
                sent: *sent,
                received: *received,
                rejected: *rejected,
            }
        }
    }

    /// A check of an exchange on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check an exchange of ML-KEM-512.
        MlKem512,
        /// Check an exchange of ML-KEM-768.
        MlKem768,
        /// Check an exchange of ML-KEM-1024.
        MlKem1024,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::MlKem512 => Exchange::<MlKem512, 2>::arbitrary(u)?.check(),
                Self::MlKem768 => Exchange::<MlKem768, 3>::arbitrary(u)?.check(),
                Self::MlKem1024 => Exchange::<MlKem1024, 4>::arbitrary(u)?.check(),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;
        use commonware_simd::emulated::EmulatedScalar;
        use rstest::rstest;

        /// Checks that decapsulation rejects a ciphertext with any bit in the selected quarter
        /// flipped.
        ///
        /// Most flips leave the message that the ciphertext decrypts to unchanged. Decapsulation
        /// then encrypts the message again, into the ciphertext of the sender, and only the
        /// comparison of the two ciphertexts rejects the flip. A comparison that missed the bit
        /// would return the secret of the sender. The test of a plan flips one bit in each of its
        /// exchanges, too few to meet every position.
        ///
        /// The comparison computes on no vectors, so the test runs on one backend.
        fn rejects_every_flipped_bit<P: Parameters, const K: usize>(quarter: usize) {
            let simd = EmulatedScalar;
            let key_seed = [1; KEY_SEED];
            let mut ek = vec![0; P::ENCAPSULATION_KEY];
            let key = generate::<_, P, K>(simd, &key_seed, &mut ek);
            let mut ct = vec![0; P::CIPHERTEXT];
            let sent = encapsulate::<_, P, K>(simd, &ek, &[2; SEED], &mut ct)
                .expect("a generated key must pass the modulus check");
            assert_eq!(decapsulate::<_, P, K>(simd, &key, &ct), sent);
            let total = 8 * ct.len();
            let chunk = total.div_ceil(4);
            let start = quarter * chunk;
            let end = (start + chunk).min(total);
            for flip in start..end {
                let flipped = flipped(&ct, flip);
                assert_eq!(
                    *decapsulate::<_, P, K>(simd, &key, &flipped),
                    reference_rejection(&key_seed[SEED..], &flipped),
                    "bit {flip}"
                );
            }
        }

        #[rstest]
        fn rejects_every_flipped_bit_ml_kem_512(#[values(0, 1, 2, 3)] quarter: usize) {
            rejects_every_flipped_bit::<MlKem512, 2>(quarter);
        }

        #[rstest]
        fn rejects_every_flipped_bit_ml_kem_768(#[values(0, 1, 2, 3)] quarter: usize) {
            rejects_every_flipped_bit::<MlKem768, 3>(quarter);
        }

        #[rstest]
        fn rejects_every_flipped_bit_ml_kem_1024(#[values(0, 1, 2, 3)] quarter: usize) {
            rejects_every_flipped_bit::<MlKem1024, 4>(quarter);
        }

        #[test]
        fn minifuzz_ml_kem_512() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlKem512.run(u));
        }

        #[test]
        fn minifuzz_ml_kem_768() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlKem768.run(u));
        }

        #[test]
        fn minifuzz_ml_kem_1024() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlKem1024.run(u));
        }
    }
}

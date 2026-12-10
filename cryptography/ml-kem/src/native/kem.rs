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
//! The ciphertext keeps only the top bits of each coefficient.
//!
//! The receiver computes `v - s^T * u`. That is `mu` plus `e^T * y + e2 - s^T * e1` and what the
//! rounding of the ciphertext changed, all of which is small. Each coefficient is therefore nearer
//! to `q / 2` or to zero, which gives a bit of the message.
//!
//! Encapsulation encrypts a random message. It derives `y`, `e1`, and `e2` from a hash of the
//! message and of the encapsulation key, and the same hash gives the shared secret. Decapsulation
//! decrypts, encrypts the result again in the same way, and compares the two ciphertexts. If they
//! differ, no one encapsulated the ciphertext to this key, and decapsulation returns a secret
//! derived from the ciphertext and from a seed `z` that only the decapsulation key holds.
//!
//! # Representation
//!
//! [DecapsulationKey] holds `A`, `t`, and `s` in the domain of the NTT, where two polynomials
//! multiply value by value. Encryption transforms `y`, multiplies in that domain, and transforms
//! each product back.
use super::{
    encode,
    keccak::{SHA3, SHA3_256, SHA3_512, SHAKE, SHAKE256, Sponge},
    ntt,
    params::Parameters,
    poly::{self, Poly},
    sample,
};
#[cfg(all(test, not(feature = "std")))]
use alloc::vec::Vec;
#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec};
use commonware_simd::Simd;
use subtle::{ConditionallySelectable as _, ConstantTimeEq as _};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length in bytes of a seed, of a hash of an encapsulation key, and of a shared secret.
pub const SEED: usize = 32;

/// Length in bytes of the seed `d || z` that a key pair expands from.
pub const KEY_SEED: usize = 2 * SEED;

/// Largest number of rows of the matrix, that of ML-KEM-1024.
const MAX_K: usize = 4;

/// Bits of a coefficient of a key.
const KEY_BITS: u32 = 12;

/// Length in bytes of a packed polynomial of a key.
const KEY_POLY: usize = encode::bytes(KEY_BITS);

/// A decapsulation key, expanded once so that decapsulation starts from the matrix and from the
/// transforms of `s` and `t`.
///
/// The secret parts of the key are zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecapsulationKey<const K: usize> {
    /// The seed `rho` of the matrix, which only the encoding of the key in tests needs.
    #[cfg(test)]
    #[zeroize(skip)]
    rho: [u8; SEED],

    /// The matrix `A`, in the domain of the NTT. It is public, as are `t` and `h`.
    #[zeroize(skip)]
    a: Box<[[Poly; K]]>,

    /// The vector `t` of the encapsulation key, in the domain of the NTT.
    #[zeroize(skip)]
    t: [Poly; K],

    /// The hash of the encapsulation key.
    #[zeroize(skip)]
    h: [u8; SEED],

    /// The secret vector `s`, in the domain of the NTT, and its [ntt::twist].
    s: [Poly; K],
    s_twisted: [Poly; K],

    /// The seed `z` of the secret that decapsulation returns for a ciphertext it rejects.
    z: [u8; SEED],
}

impl<const K: usize> DecapsulationKey<K> {
    /// Returns a key with every part zero.
    fn zero() -> Self {
        Self {
            #[cfg(test)]
            rho: [0; SEED],
            a: vec![const { [Poly::ZERO; K] }; K].into_boxed_slice(),
            t: [Poly::ZERO; K],
            h: [0; SEED],
            s: [Poly::ZERO; K],
            s_twisted: [Poly::ZERO; K],
            z: [0; SEED],
        }
    }
}

/// Returns SHA3-256 of `input`, the function `H` of FIPS 203.
fn h<S: Simd>(simd: S, input: &[u8]) -> [u8; SEED] {
    let mut sponge = Sponge::<SHA3_256, SHA3>::new();
    sponge.absorb(simd, input);
    let mut output = [0; SEED];
    sponge.finish().squeeze(simd, &mut output);
    output
}

/// Returns the two halves of SHA3-512 of the concatenation of `parts`, the function `G` of
/// FIPS 203.
fn g<S: Simd>(simd: S, parts: &[&[u8]]) -> Zeroizing<[[u8; SEED]; 2]> {
    let mut sponge = Sponge::<SHA3_512, SHA3>::new();
    for part in parts {
        sponge.absorb(simd, part);
    }
    let mut output = Zeroizing::new([[0; SEED]; 2]);
    sponge.finish().squeeze(simd, output.as_flattened_mut());
    output
}

/// Returns 32 bytes of SHAKE256 of the concatenation of `parts`, the function `J` of FIPS 203.
fn j<S: Simd>(simd: S, parts: &[&[u8]]) -> Zeroizing<[u8; SEED]> {
    let mut sponge = Sponge::<SHAKE256, SHAKE>::new();
    for part in parts {
        sponge.absorb(simd, part);
    }
    let mut output = Zeroizing::new([0; SEED]);
    sponge.finish().squeeze(simd, output.as_mut_slice());
    output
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

    // Split the hash of `d` into the seed of the matrix and the seed of `s` and `e`.
    let seeds = g(simd, &[d, &[K as u8]]);
    let [rho, sigma] = &*seeds;
    let mut key = DecapsulationKey::zero();
    sample::expand_a(simd, rho, &mut key.a);
    let mut noise = [const { [Poly::ZERO; K] }; 2];
    sample::expand_noise(simd, sigma, 0, P::ETA1, noise.as_flattened_mut());

    // t = A * s + e, in the domain of the NTT.
    ntt::forward(simd, noise.as_flattened_mut());
    let [s, e] = &noise;
    ntt::twist(simd, s, &mut key.s_twisted);
    for (row, t) in key.a.iter().zip(key.t.iter_mut()) {
        ntt::dot(simd, &row.each_ref(), s, &key.s_twisted, t);
    }
    ntt::scale(simd, &mut key.t);
    poly::add(simd, &mut key.t, e);
    key.s.clone_from(s);
    noise.as_flattened_mut().iter_mut().zeroize();

    // The encapsulation key is `t` and then `rho`.
    let (packed, public_rho) = ek.split_at_mut(KEY_POLY * K);
    for (t, packed) in key.t.iter().zip(packed.as_chunks_mut::<KEY_POLY>().0) {
        encode::pack(t, KEY_BITS, packed);
    }
    public_rho.copy_from_slice(rho);
    #[cfg(test)]
    key.rho.copy_from_slice(rho);
    key.h = h(simd, ek);
    key.z.copy_from_slice(z);
    key
}

/// Encrypts the message `m` to the key that holds the matrix `a` and the vector `t`, with the
/// randomness that `r` expands to, and writes the ciphertext to `ct` (`K-PKE.Encrypt`, FIPS 203,
/// Algorithm 14, from line 9).
///
/// The function zeroizes what it computes from `m` and `r` other than the ciphertext.
fn encrypt<S: Simd, P: Parameters, const K: usize>(
    simd: S,
    a: &[[Poly; K]],
    t: &[Poly; K],
    m: &[u8; SEED],
    r: &[u8; SEED],
    ct: &mut [u8],
) {
    // The index of a stream counts the polynomials of `y`, then those of `e1`, then `e2`. The
    // last polynomial of `e` in use is `e2`.
    let mut y = [Poly::ZERO; K];
    let mut e = [Poly::ZERO; MAX_K + 1];
    let e = &mut e[..K + 1];
    sample::expand_noise(simd, r, 0, P::ETA1, &mut y);
    sample::expand_noise(simd, r, K as u8, P::ETA2, e);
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
    let mut a = [const { [Poly::ZERO; K] }; K];
    sample::expand_a(simd, rho, &mut a);

    // The hash of the message and of the key gives the secret and the seed of the randomness.
    let mut hashes = g(simd, &[m, &h(simd, ek)]);
    let [secret, r] = &mut *hashes;
    encrypt::<S, P, K>(simd, &a, &t, m, r, ct);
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
    key: &DecapsulationKey<K>,
    ct: &[u8],
) -> Zeroizing<[u8; SEED]> {
    const { assert!(K == P::K && K <= MAX_K) };
    assert_eq!(ct.len(), P::CIPHERTEXT);

    // Decrypt: the message is the top bit of each coefficient of `v - s^T * u` (`K-PKE.Decrypt`,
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

    // Encrypt the message again, as the sender of `ct` would have.
    let mut hashes = g(simd, &[m.as_slice(), &key.h]);
    let [secret, r] = &mut *hashes;
    let mut expected = [0; encode::bytes(11) * MAX_K + encode::bytes(5)];
    let expected = &mut expected[..ct.len()];
    encrypt::<S, P, K>(simd, &key.a, &key.t, &m, r, expected);

    // Return the secret of the sender if the two ciphertexts agree, and the secret of a rejected
    // ciphertext if not. Neither the comparison nor the choice branches on a secret.
    let rejection = j(simd, &[&key.z, ct]);
    let accept = ct.ct_eq(expected);
    let mut output = Zeroizing::new([0; SEED]);
    for ((output, secret), rejection) in output.iter_mut().zip(&*secret).zip(&*rejection) {
        *output = u8::conditional_select(rejection, secret, accept);
    }
    expected.zeroize();
    output
}

#[cfg(test)]
impl<const K: usize> DecapsulationKey<K> {
    /// Encodes the key as the decapsulation key `dk` of FIPS 203: `s`, the encapsulation key,
    /// its hash, and `z`.
    pub fn encode(&self) -> Vec<u8> {
        let mut dk = vec![0; 2 * KEY_POLY * K];
        for (poly, packed) in self
            .s
            .iter()
            .chain(&self.t)
            .zip(dk.as_chunks_mut::<KEY_POLY>().0)
        {
            encode::pack(poly, KEY_BITS, packed);
        }
        dk.extend_from_slice(&self.rho);
        dk.extend_from_slice(&self.h);
        dk.extend_from_slice(&self.z);
        dk
    }

    /// Decodes the decapsulation key `dk` of FIPS 203, or returns `None` if the hash that `dk`
    /// holds is not the hash of the encapsulation key that it holds (the hash check of FIPS 203,
    /// Section 7.3).
    pub fn decode<S: Simd>(simd: S, dk: &[u8]) -> Option<Self> {
        let packed = &dk[..2 * KEY_POLY * K];
        let (ek, rest) = dk[KEY_POLY * K..].split_at(KEY_POLY * K + SEED);
        let mut key = Self::zero();
        key.rho.copy_from_slice(&ek[KEY_POLY * K..]);
        key.h.copy_from_slice(&rest[..SEED]);
        key.z.copy_from_slice(&rest[SEED..]);
        if h(simd, ek) != key.h {
            return None;
        }
        for (poly, packed) in key
            .s
            .iter_mut()
            .chain(&mut key.t)
            .zip(packed.as_chunks::<KEY_POLY>().0)
        {
            encode::unpack(packed, KEY_BITS, poly);
        }
        ntt::twist(simd, &key.s, &mut key.s_twisted);
        sample::expand_a(simd, &key.rho, &mut key.a);
        Some(key)
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks that an exchange agrees on a secret on every backend.
    //!
    //! No plan here compares with another implementation. The tests of the crate compare whole
    //! keys, ciphertexts, and secrets with the ACVP vectors of NIST and with aws-lc.

    use super::*;
    use crate::{MlKem512, MlKem768, MlKem1024, native::backends};
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::Operation;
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

    impl<P: Parameters, const K: usize> Exchange<P, K> {
        /// Returns `ct` with the bit `flip` flipped, counted from the first bit and wrapped at
        /// the last.
        fn modified(&self, ct: &[u8]) -> Vec<u8> {
            let mut modified = ct.to_vec();
            modified[self.flip / 8 % ct.len()] ^= 1 << (self.flip % 8);
            modified
        }

        /// Draws the seeds and the bit to flip.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            Ok(Self {
                key_seed: u.arbitrary()?,
                m: u.arbitrary()?,
                flip: u.arbitrary()?,
                parameters: PhantomData,
            })
        }

        /// Checks that every backend agrees, that the receiver gets the secret of the sender, and
        /// that the modified ciphertext gives the secret that FIPS 203 derives from it and from
        /// `z`.
        fn check(self) {
            let outcome = backends::run!(&self);
            assert_eq!(outcome.received, outcome.sent);
            let mut shake = Shake256::default();
            shake.update(&self.key_seed[SEED..]);
            shake.update(&self.modified(&outcome.ct));
            let mut expected = [0; SEED];
            shake.finalize_xof().read(&mut expected);
            assert_eq!(outcome.rejected, expected);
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
            let rejected = decapsulate::<S, P, K>(simd, &key, &self.modified(&ct));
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
        use super::Plan;
        use commonware_invariants::minifuzz;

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

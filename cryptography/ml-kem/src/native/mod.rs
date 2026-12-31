//! Native ML-KEM on [commonware_simd].
//!
//! [MlKem512], [MlKem768], and [MlKem1024] implement ML-KEM-512, ML-KEM-768, and ML-KEM-1024. Given
//! the same seeds, they derive the same keys, ciphertexts, and shared secrets as the aws-lc
//! variants at the [crate] root. The variants share encapsulation key and ciphertext types. See the
//! crate documentation for timing and zeroization.
//!
//! # Filling idle Keccak states
//!
//! Decapsulation computes both possible shared secrets. Re-encryption expands a seed into the noise
//! polynomials `y`, `e1` and `e2`. Independently, SHAKE256 hashes the secret seed `z` and the
//! received ciphertext to obtain the rejection secret. Each stream gets a Keccak state. When a
//! stream finishes, the next one can take its slot.
//!
//! For ML-KEM-512, the rejection hash absorbs a 32-byte seed and a 768-byte ciphertext in six
//! blocks of up to 136 bytes. Each `y` polynomial needs 192 bytes of SHAKE output. Each error
//! polynomial needs 128. On Armv9 the first three streams start together.
//!
//! ```text
//! permutation      1         2         3         4         5         6
//! slot 0        [          z || ciphertext, including SHAKE padding      ]
//! slot 1        [     y[0]      ]  [e1[0]]     [e2]
//! slot 2        [     y[1]      ]  [e1[1]]
//! ```
//!
//! The first three permutations use two vector lanes and one scalar state. The fourth uses a vector
//! pair, then the rejection hash finishes alone. This schedule is the same for valid and invalid
//! ciphertexts. After re-encryption, the decapsulator compares the entire ciphertext and selects
//! the secret without branching on the result.

// # Implementation
//
// `Native` runs key generation, encapsulation, and decapsulation, each as one `Operation` that
// `dispatch` runs on the backend of the CPU. The three share the kernels of these modules:
//
//   module   contents
//   ------   ---------------------------------------------------------------
//   kem      key generation, encapsulation, and decapsulation
//   stream   the hashes of an operation, side by side in the states of Keccak
//   sample   expansion of seeds into the matrix and the noise
//   encode   polynomials as bytes, and the compression of a ciphertext
//   ntt      the number-theoretic transform and products in its domain
//   poly     polynomials and their sums and differences
//   field    arithmetic modulo q
//   keccak   eight states of SHA-3 and SHAKE, and their permutation
//   params   the three parameter sets
//
// # Coefficients
//
// A `poly::Poly` stores the 256 coefficients of a polynomial as `u16`s. A `u16` stands for the
// residue of its coefficient modulo `q = 3329`, so a negative coefficient, such as one of the
// noise, is stored as its residue. `q` has 12 bits and a `u16` holds any number below `19q`, so a
// kernel skips a reduction where the next step accepts the larger number. Each kernel states how
// large its inputs may be and how large its outputs get. The comments call the 256 numbers of a
// polynomial in the domain of the NTT its values, and the small polynomials `s`, `e`, `y`, `e1`,
// and `e2` of FIPS 203 the noise.
//
// # Backends
//
// A kernel is generic over a `Simd` backend and computes on the vectors of that backend. A
// vector holds 32 coefficients on AVX-512, sixteen on AVX2, eight on NEON and SVE2, and four on
// scalar words. A kernel enters the backend through `Simd::execute`, which compiles the kernel
// with the instructions of the backend enabled. The vector helpers that a kernel calls are
// `#[inline(always)]`, so the compiler builds them with the same instructions. `encode` packs
// and unpacks bytes in 64-bit words on every backend.
//
// Backend-specific operations can replace the portable kernel. Matrix sampling packs accepted
// candidates with AVX-512 compression or NEON table lookups. The field kernel uses NEON to take the
// upper half of a product.
//
// The stream scheduler has three state slots on Armv9 and eight on other backends. The portable
// Keccak kernel handles a lone active state in integer registers. AVX-512 can use ternary logic
// and vector rotations even for a single state.
//
// # Tests
//
// Every module of kernels but `field` ends in a `fuzz` module. Its `Plan` draws inputs and
// compares the output of a kernel with a reference: the same computation written from FIPS 203
// one coefficient or one bit at a time, or the `sha3` crate. A plan runs a kernel that computes
// on vectors on every emulated backend and on the backend of the CPU, and checks that the
// backends agree. The draws favor the inputs at the ends of what a kernel accepts, such as the
// largest coefficient, a candidate equal to `q`, or an input that ends where a block does. The
// plan of `kem` has no reference for a whole exchange. It checks that the receiver gets the
// secret of the sender and that a modified ciphertext gives the secret of a rejection, and the
// tests of the crate compare whole keys, ciphertexts, and secrets with the ACVP vectors of NIST
// and with known answers that every implementation of the crate must give.
//
// The tests of a module run its plans from a fixed seed, and the fuzz target of the crate runs
// them on the inputs of the fuzzer.
//
// When a kernel takes few enough inputs, a test checks all of them instead of drawing some:
// every product of `field::mul_shoup`, every input of `field::reduce`, and every coefficient of
// `encode::compress` and of `encode::decompress`. Another test flips each bit of one ciphertext
// of each parameter set in turn and checks that decapsulation rejects it.

pub use crate::scheme::native::{MlKem512, MlKem768, MlKem1024};
use crate::scheme::{
    ENCAPSULATION_SEED_LENGTH, KEY_SEED_LENGTH, SHARED_SECRET_LENGTH, private::Backend,
};
use commonware_cryptography::{
    Secret,
    secret::{Scrub, Stack},
};
use commonware_simd::{Operation, Simd, dispatch};
use core::marker::PhantomData;
use kem::DecapsulationKey;
use params::Parameters;
use zeroize::Zeroizing;

pub(crate) mod encode;
mod field;
pub(crate) mod keccak;
pub(crate) mod kem;
pub(crate) mod ntt;
mod params;
pub(crate) mod poly;
pub(crate) mod sample;
pub(crate) mod stream;

// The variants name `Native` as their backend, so it must be public, and the private module keeps
// it out of the API.
mod implementation {
    /// The implementation of FIPS 203 in this crate.
    pub struct Native;
}
pub(crate) use implementation::Native;

/// [kem::generate] as an operation that [dispatch] runs on the backend of the CPU.
struct Generate<'a, P, const K: usize> {
    seed: &'a [u8; KEY_SEED_LENGTH],
    ek: &'a mut [u8],
    parameters: PhantomData<P>,
}

impl<S: Simd, P: Parameters, const K: usize> Operation<S> for Generate<'_, P, K> {
    type Output = DecapsulationKey<K>;

    fn portable(self, simd: S) -> Self::Output {
        kem::generate::<S, P, K>(simd, self.seed, self.ek)
    }
}

/// [kem::encapsulate] as an operation that [dispatch] runs on the backend of the CPU.
struct Encapsulate<'a, P, const K: usize> {
    ek: &'a [u8],
    seed: &'a [u8; ENCAPSULATION_SEED_LENGTH],
    ct: &'a mut [u8],
    parameters: PhantomData<P>,
}

impl<S: Simd, P: Parameters, const K: usize> Operation<S> for Encapsulate<'_, P, K> {
    type Output = Option<Zeroizing<[u8; SHARED_SECRET_LENGTH]>>;

    fn portable(self, simd: S) -> Self::Output {
        kem::encapsulate::<S, P, K>(simd, self.ek, self.seed, self.ct)
    }
}

/// [kem::decapsulate] as an operation that [dispatch] runs on the backend of the CPU.
struct Decapsulate<'a, P, const K: usize> {
    key: &'a DecapsulationKey<K>,
    ct: &'a [u8],
    parameters: PhantomData<P>,
}

impl<S: Simd, P: Parameters, const K: usize> Operation<S> for Decapsulate<'_, P, K> {
    type Output = Zeroizing<[u8; SHARED_SECRET_LENGTH]>;

    fn portable(self, simd: S) -> Self::Output {
        kem::decapsulate::<S, P, K>(simd, self.key, self.ct)
    }
}

/// [DecapsulationKey::decode] as an operation that [dispatch] runs on the backend of the CPU.
#[cfg(test)]
struct Decode<'a, const K: usize>(&'a [u8]);

#[cfg(test)]
impl<S: Simd, const K: usize> Operation<S> for Decode<'_, K> {
    type Output = DecapsulationKey<K>;

    fn portable(self, simd: S) -> Self::Output {
        DecapsulationKey::decode(simd, self.0)
    }
}

/// Implements [Backend] for [Native] and the parameter set `$variant`, whose matrix has `$k`
/// rows. The last argument gives the KiB of stack that each operation clears.
macro_rules! impl_backend {
    (
        $variant:ty, $k:literal,
        [$generate:literal, $encapsulate:literal, $decapsulate:literal]
    ) => {
        impl Backend<$variant> for Native {
            type DecapsulationKey = DecapsulationKey<$k>;

            const GENERATE: Stack = Stack::bytes::<{ $generate << 10 }>();
            const ENCAPSULATE: Stack = Stack::bytes::<{ $encapsulate << 10 }>();
            const DECAPSULATE: Stack = Stack::bytes::<{ $decapsulate << 10 }>();

            fn generate(
                _: Scrub<'_>,
                seed: &[u8; KEY_SEED_LENGTH],
                ek: &mut [u8],
            ) -> Self::DecapsulationKey {
                dispatch(Generate::<$variant, $k> {
                    seed,
                    ek,
                    parameters: PhantomData,
                })
            }

            fn encapsulate(
                scrub: Scrub<'_>,
                ek: &[u8],
                seed: &[u8; ENCAPSULATION_SEED_LENGTH],
                ct: &mut [u8],
            ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
                let secret = dispatch(Encapsulate::<$variant, $k> {
                    ek,
                    seed,
                    ct,
                    parameters: PhantomData,
                })?;
                Some(Secret::new(scrub, *secret))
            }

            fn decapsulate(
                scrub: Scrub<'_>,
                dk: Self::DecapsulationKey,
                ct: &[u8],
            ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
                let secret = dispatch(Decapsulate::<$variant, $k> {
                    key: &dk,
                    ct,
                    parameters: PhantomData,
                });
                Some(Secret::new(scrub, *secret))
            }

            #[cfg(feature = "fuzz")]
            fn public(dk: &Self::DecapsulationKey) -> Vec<Vec<u8>> {
                dk.public()
            }

            #[cfg(test)]
            fn decode(dk: &[u8]) -> Self::DecapsulationKey {
                dispatch(Decode::<$k>(dk))
            }

            #[cfg(test)]
            fn encode(dk: &Self::DecapsulationKey) -> Vec<u8> {
                dk.encode()
            }
        }
    };
}

impl_backend!(MlKem512, 2, [30, 32, 30]);
impl_backend!(MlKem768, 3, [37, 39, 32]);
impl_backend!(MlKem1024, 4, [44, 47, 34]);

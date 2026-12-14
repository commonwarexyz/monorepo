//! ML-DSA on the implementation of this crate, which computes on the vector instructions of
//! [commonware_simd].
//!
//! [MlDsa44], [MlDsa65], and [MlDsa87] run ML-DSA-44, ML-DSA-65, and ML-DSA-87 on it. From the same
//! seeds and messages they derive the same keys and signatures as the variants at the root of the
//! crate, and they accept the same signatures. The [crate] documentation gives the instructions
//! that the implementation uses on each CPU.

// # Implementation
//
// `Native` runs key generation, signing, and verification, each as one `Operation` that `dispatch`
// runs on the backend of the CPU. The three share the kernels of these modules:
//
//   module   contents
//   ------   ------------------------------------------------------------
//   dsa      key generation, signing, and verification
//   sample   expansion of seeds into the matrix, vectors, and challenges
//   round    high and low bits of coefficients, and hints
//   encode   polynomials and hints as bytes
//   ntt      the number-theoretic transform and products in its domain
//   poly     polynomials and their sums, differences, and norms
//   field    arithmetic modulo q
//   keccak   SHAKE128 and SHAKE256
//   params   the three parameter sets
//
// # Coefficients
//
// A `poly::Poly` stores the 256 coefficients of a polynomial as words of 32 bits. A word stands
// for the residue of its coefficient modulo `q = 8380417`, so a negative coefficient, such as one
// of a private vector, is stored as its residue. `q` has 23 bits and a word holds any number below
// `512q`, so a kernel skips a reduction where the next step accepts the larger number. Each kernel
// states how large its inputs may be and how large its outputs get.
//
// # Backends
//
// Every kernel is generic over a `Simd` backend and computes on the vectors of that backend. A
// vector holds sixteen coefficients on AVX-512, eight on AVX2, four on NEON and SVE2, and two on
// scalar words. A kernel enters the backend through `Simd::execute`, which compiles the kernel
// with the instructions of the backend enabled. The helpers that a kernel calls are
// `#[inline(always)]`, so the compiler builds them with the same instructions.
//
// An `Operation` can carry a second method for one backend beside the portable one, for a kernel
// that an instruction of that backend speeds up. `sample` packs the candidates it keeps with one
// instruction of AVX-512 and with table lookups of NEON, and `field` takes the high half of a
// product with one instruction of NEON. On Armv9, `keccak` rotates with XAR and permutes one more
// state in 64-bit registers alongside each vector.
//
// # Tests
//
// Every module of kernels but `field` ends in a `fuzz` module. Its `Plan` draws inputs, runs a
// kernel on every emulated backend and on the backend of the CPU, and checks that the backends
// agree. A plan also compares the output with a reference: the same computation written from
// FIPS 204 one coefficient at a time, or the `sha3` crate. The plan of `dsa` has no reference. It
// checks that a signature verifies, and that neither a signature with one bit flipped nor a
// signature of arbitrary bytes under a public key of arbitrary bytes does. The tests of the crate
// compare whole keys and signatures with the ACVP vectors of NIST and with known answers that
// every implementation of the crate must give.
//
// The tests of a module run its plans from a fixed seed, and the fuzz target of the crate runs
// them on the inputs of the fuzzer.

pub use crate::scheme::native::{MlDsa44, MlDsa65, MlDsa87};
use crate::scheme::{SEED_LENGTH, private::Backend};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_simd::{Operation, Simd, dispatch};
use core::marker::PhantomData;
use dsa::SigningKey;
use params::Parameters;

pub(crate) mod dsa;
pub(crate) mod encode;
mod field;
pub(crate) mod keccak;
pub(crate) mod ntt;
mod params;
pub(crate) mod poly;
pub(crate) mod round;
pub(crate) mod sample;

#[cfg(any(test, feature = "fuzz"))]
mod backends;

// The variants name `Native` as their backend, so it must be public, and the private module keeps
// it out of the API.
mod implementation {
    /// Backend that signs and verifies with the implementation of this crate.
    pub struct Native;
}
pub(crate) use implementation::Native;

/// [dsa::generate] as an operation that [dispatch] runs on the backend of the CPU.
struct Generate<'a, P, const K: usize, const L: usize>(&'a [u8; SEED_LENGTH], PhantomData<P>);

impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S>
    for Generate<'_, P, K, L>
{
    type Output = (SigningKey<K, L>, Vec<u8>);

    fn portable(self, simd: S) -> Self::Output {
        dsa::generate::<S, P, K, L>(simd, self.0)
    }
}

/// [dsa::sign] as an operation that [dispatch] runs on the backend of the CPU.
struct Sign<'a, P, const K: usize, const L: usize> {
    key: &'a SigningKey<K, L>,
    context: &'a [u8],
    message: &'a [u8],
    parameters: PhantomData<P>,
}

impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S> for Sign<'_, P, K, L> {
    type Output = Vec<u8>;

    fn portable(self, simd: S) -> Vec<u8> {
        dsa::sign::<S, P, K, L>(simd, self.key, self.context, self.message)
    }
}

/// [dsa::verify] as an operation that [dispatch] runs on the backend of the CPU.
struct Verify<'a, P, const K: usize, const L: usize> {
    public_key: &'a [u8],
    context: &'a [u8],
    message: &'a [u8],
    signature: &'a [u8],
    parameters: PhantomData<P>,
}

impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S> for Verify<'_, P, K, L> {
    type Output = bool;

    fn portable(self, simd: S) -> bool {
        dsa::verify::<S, P, K, L>(
            simd,
            self.public_key,
            self.context,
            self.message,
            self.signature,
        )
    }
}

/// [SigningKey::decode] as an operation that [dispatch] runs on the backend of the CPU.
#[cfg(test)]
struct Decode<'a, P, const K: usize, const L: usize>(&'a [u8], PhantomData<P>);

#[cfg(test)]
impl<S: Simd, P: Parameters, const K: usize, const L: usize> Operation<S> for Decode<'_, P, K, L> {
    type Output = SigningKey<K, L>;

    fn portable(self, simd: S) -> Self::Output {
        SigningKey::decode::<S, P>(simd, self.0)
    }
}

/// Implements [Backend] for [Native] and the parameter set `$variant`, whose matrix has `$k` rows
/// and `$l` columns.
macro_rules! impl_backend {
    ($variant:ty, $k:literal, $l:literal) => {
        impl Backend<$variant> for Native {
            type SigningKey = SigningKey<$k, $l>;

            fn expand(seed: &[u8; SEED_LENGTH]) -> (Self::SigningKey, Vec<u8>) {
                dispatch(Generate::<$variant, $k, $l>(seed, PhantomData))
            }

            fn sign(key: &Self::SigningKey, context: &[u8], message: &[u8]) -> Vec<u8> {
                dispatch(Sign::<$variant, $k, $l> {
                    key,
                    context,
                    message,
                    parameters: PhantomData,
                })
            }

            fn verify(public_key: &[u8], context: &[u8], message: &[u8], signature: &[u8]) -> bool {
                dispatch(Verify::<$variant, $k, $l> {
                    public_key,
                    context,
                    message,
                    signature,
                    parameters: PhantomData,
                })
            }

            #[cfg(test)]
            fn decode(signing_key: &[u8]) -> Self::SigningKey {
                dispatch(Decode::<$variant, $k, $l>(signing_key, PhantomData))
            }

            #[cfg(test)]
            fn encode(key: &Self::SigningKey) -> Vec<u8> {
                key.encode::<$variant>()
            }
        }
    };
}

impl_backend!(MlDsa44, 4, 4);
impl_backend!(MlDsa65, 6, 5);
impl_backend!(MlDsa87, 8, 7);

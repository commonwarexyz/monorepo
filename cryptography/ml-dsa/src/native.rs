//! Implementation of FIPS 204 in this crate, on the vector instructions of [commonware_simd].
//!
//! Every kernel is generic over a [commonware_simd::Simd] backend, so the same code runs on
//! AVX-512, AVX2, NEON, and scalar words. [Native] picks the backend of the CPU once per key
//! generation, signature, or verification.
//!
//! ```text
//!   module   contents
//!   ------   ------------------------------------------------------------
//!   dsa      key generation, signing, and verification
//!   sample   expansion of seeds into the matrix, vectors, and challenges
//!   round    high and low bits of coefficients, and hints
//!   encode   polynomials and hints as bytes
//!   ntt      the number-theoretic transform and products in its domain
//!   poly     polynomials and their sums, differences, and norms
//!   field    arithmetic modulo q
//!   keccak   SHAKE128 and SHAKE256
//!   params   the three parameter sets
//! ```

use crate::{
    MlDsa44, MlDsa65, MlDsa87,
    scheme::{SEED_LENGTH, private::Backend},
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_simd::{Operation, Simd, dispatch};
use core::marker::PhantomData;
use dsa::SigningKey;
use params::Parameters;

pub mod dsa;
pub mod encode;
mod field;
pub mod keccak;
pub mod ntt;
mod params;
pub mod poly;
pub mod round;
pub mod sample;

#[cfg(any(test, feature = "fuzz"))]
mod backends;

/// Backend that signs and verifies with the implementation of this crate.
pub struct Native;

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

/// Implements [Backend] for [Native] and the parameter set `$variant`, whose matrix has `$k`
/// rows and `$l` columns.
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

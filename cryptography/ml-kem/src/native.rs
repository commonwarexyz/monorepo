//! Implementation of FIPS 203 in this crate, on the vector instructions of [commonware_simd].
use crate::{
    MlKem512, MlKem768, MlKem1024,
    scheme::{ENCAPSULATION_SEED_LENGTH, KEY_SEED_LENGTH, SHARED_SECRET_LENGTH, private::Backend},
};
#[cfg(all(test, not(feature = "std")))]
use alloc::vec::Vec;
use commonware_cryptography::Secret;
use commonware_simd::{Operation, Simd, dispatch};
use core::marker::PhantomData;
use kem::DecapsulationKey;
use params::Parameters;
use zeroize::Zeroizing;

pub mod encode;
mod field;
pub mod keccak;
pub mod kem;
pub mod ntt;
mod params;
pub mod poly;
pub mod sample;
pub mod stream;

#[cfg(any(test, feature = "fuzz"))]
mod backends;

/// Backend that generates keys, encapsulates, and decapsulates with the implementation of this
/// crate.
pub struct Native;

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
    type Output = Option<DecapsulationKey<K>>;

    fn portable(self, simd: S) -> Self::Output {
        DecapsulationKey::decode(simd, self.0)
    }
}

/// Implements [Backend] for [Native] and the parameter set `$variant`, whose matrix has `$k`
/// rows.
macro_rules! impl_backend {
    ($variant:ty, $k:literal) => {
        impl Backend<$variant> for Native {
            type DecapsulationKey = DecapsulationKey<$k>;

            fn generate(seed: &[u8; KEY_SEED_LENGTH], ek: &mut [u8]) -> Self::DecapsulationKey {
                dispatch(Generate::<$variant, $k> {
                    seed,
                    ek,
                    parameters: PhantomData,
                })
            }

            fn encapsulate(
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
                Some(Secret::new(*secret))
            }

            fn decapsulate(
                dk: Self::DecapsulationKey,
                ct: &[u8],
            ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
                let secret = dispatch(Decapsulate::<$variant, $k> {
                    key: &dk,
                    ct,
                    parameters: PhantomData,
                });
                Some(Secret::new(*secret))
            }

            #[cfg(test)]
            fn decode(dk: &[u8]) -> Option<Self::DecapsulationKey> {
                dispatch(Decode::<$k>(dk))
            }

            #[cfg(test)]
            fn encode(dk: &Self::DecapsulationKey) -> Vec<u8> {
                dk.encode()
            }
        }
    };
}

impl_backend!(MlKem512, 2);
impl_backend!(MlKem768, 3);
impl_backend!(MlKem1024, 4);

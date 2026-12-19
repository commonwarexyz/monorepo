//! RustCrypto SHA3-256 and Keccak-256 use distinct digest suffixes and SHAKE256 for noise.

use crate::{
    Hasher,
    keccak256::{Digest as KeccakDigest, Keccak256},
    sha3_256::{Digest as Sha3Digest, Sha3_256},
    transcript,
};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    cmp::Ordering,
    convert::Infallible,
    fmt::{Debug, Display},
    ops::Deref,
};
use rand_core::{CryptoRng, TryCryptoRng, TryRng, utils::next_word_via_fill};
use sha3::{
    Digest as _, Shake256, Shake256Reader,
    digest::{ExtendableOutput as _, Update, XofReader as _},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

macro_rules! impl_variant {
    ($hasher:ident, $digest:ident) => {
        impl Hasher for $hasher {
            type Digest = $digest;

            fn hash(parts: &[&[u8]]) -> Self::Digest {
                let mut state = Self::default();
                for part in parts {
                    state.update(part);
                }
                state.finalize().1
            }

            fn hash_pair(
                left: &[&[u8]],
                right: &[&[u8]],
                _: &impl Strategy,
            ) -> (Self::Digest, Self::Digest) {
                (Self::hash(left), Self::hash(right))
            }

            fn update(&mut self, message: &[u8]) -> &mut Self {
                Update::update(&mut self.0, message);
                self
            }

            fn finalize(mut self) -> (Self, Self::Digest) {
                let digest = self.0.finalize_reset();
                (self, $digest(digest.into()))
            }
        }

        impl Zeroize for $hasher {
            fn zeroize(&mut self) {
                // Dropping the RustCrypto state wipes both the sponge and the partial block.
                *self = Self::default();
            }
        }

        impl transcript::Hasher for $hasher {
            fn snapshot(&self) -> [u8; 32] {
                self.0.clone().finalize().into()
            }

            fn noise(
                tag: u8,
                parent: &[u8; 32],
                [label, length]: [&[u8]; 2],
            ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
                let mut shake = Shake256::default();
                shake.update(&[tag]);
                shake.update(parent);
                shake.update(label);
                shake.update(length);
                Noise(shake.finalize_xof())
            }
        }

        impl Ord for $digest {
            #[inline]
            fn cmp(&self, other: &Self) -> Ordering {
                FixedBytes::new(self.0).cmp(&FixedBytes::new(other.0))
            }
        }

        impl PartialOrd for $digest {
            #[inline]
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        #[cfg(feature = "arbitrary")]
        impl<'a> arbitrary::Arbitrary<'a> for $digest {
            fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
                let len = u.int_in_range(0..=256)?;
                let data = u.bytes(len)?;
                Ok($hasher::hash(&[data]))
            }
        }

        impl Write for $digest {
            fn write(&self, buf: &mut impl BufMut) {
                self.0.write(buf);
            }
        }

        impl Read for $digest {
            type Cfg = ();

            fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                let array = <[u8; 32]>::read(buf)?;
                Ok(Self(array))
            }
        }

        impl FixedSize for $digest {
            const SIZE: usize = 32;
        }

        impl Span for $digest {}

        impl Array for $digest {}

        impl AsRef<[u8]> for $digest {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Deref for $digest {
            type Target = [u8];
            fn deref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Debug for $digest {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}", Hex(&self.0))
            }
        }

        impl Display for $digest {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}", Hex(&self.0))
            }
        }

        impl crate::Digest for $digest {
            const EMPTY: Self = Self([0u8; 32]);
        }

        impl Random for $digest {
            fn random(mut rng: impl CryptoRng) -> Self {
                let mut array = [0u8; 32];
                rng.fill_bytes(&mut array);
                Self(array)
            }
        }
    };
}

impl_variant!(Keccak256, KeccakDigest);
impl_variant!(Sha3_256, Sha3Digest);

struct Noise(Shake256Reader);

// The sha3 zeroize feature clears both the reader core and its buffered output on drop.
impl ZeroizeOnDrop for Noise {}

impl TryRng for Noise {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl TryCryptoRng for Noise {}

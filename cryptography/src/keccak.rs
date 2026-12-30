//! RustCrypto SHA3-256 and Keccak-256 use distinct digest suffixes and SHAKE256 for noise.

use crate::{
    Hasher, SecretHasher,
    keccak256::{Digest as KeccakDigest, Keccak256},
    secret::{Scrub, Stack, drop_and_wipe, updates},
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
    mem::MaybeUninit,
    ops::Deref,
};
use rand_core::{CryptoRng, TryCryptoRng, TryRng, utils::next_word_via_fill};
use sha3::{
    Digest as _, Shake256, Shake256Reader,
    digest::{
        ExtendableOutputReset as _, Update, XofReader as _,
        block_api::{Buffer, CoreProxy},
    },
};
use zeroize::{Zeroize, ZeroizeOnDrop};

// Enabling `sha3/zeroize` would wipe ordinary SHA-2 and SHA-3 buffers on drop. Clear the full
// block here because resetting the cursor leaves partial input in place.
fn wipe<H: CoreProxy<Core: Default>>(hasher: &mut H) {
    let mut block = Buffer::<H::Core>::default();
    block.set(Default::default(), 0);
    *hasher = H::compose(H::Core::default(), block);
    zeroize::optimization_barrier(hasher);
}

// Borrow the working state so installing the guard does not move a second copy.
struct WipeOnDrop<'a, H: CoreProxy<Core: Default>>(&'a mut H);

impl<H: CoreProxy<Core: Default>> Drop for WipeOnDrop<'_, H> {
    fn drop(&mut self) {
        wipe(self.0);
    }
}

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
                wipe(&mut self.0);
            }
        }

        impl SecretHasher for $hasher {
            fn stack(_: usize) -> Stack {
                Stack::bytes::<{ 5 << 10 }>()
            }

            fn snapshot(&self, _: Scrub<'_>) -> Self::Digest {
                let state = WipeOnDrop(&mut self.0.clone());
                $digest(state.0.finalize_reset().into())
            }
        }

        impl transcript::Hasher for $hasher {
            fn label_stack(_: usize) -> Stack {
                Stack::bytes::<{ 7 << 10 }>()
            }

            fn noise(
                _: Scrub<'_>,
                tag: u8,
                parent: &[u8; 32],
                [label, length]: [&[u8]; 2],
            ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
                let shake = WipeOnDrop(&mut Shake256::default());
                shake.0.update(&[tag]);
                shake.0.update(parent);
                for piece in updates(&[label, length]) {
                    shake.0.update(piece);
                }
                Noise(MaybeUninit::new(shake.0.finalize_xof_reset()))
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
            fn random(rng: &mut impl CryptoRng) -> Self {
                let mut array = [0u8; 32];
                rng.fill_bytes(&mut array);
                Self(array)
            }
        }
    };
}

impl_variant!(Keccak256, KeccakDigest);
impl_variant!(Sha3_256, Sha3Digest);

// The reader stores both the sponge and unread output inline and has no method that clears them.
// The wiped bytes need not represent a valid reader.
struct Noise(MaybeUninit<Shake256Reader>);

impl Drop for Noise {
    fn drop(&mut self) {
        // SAFETY: The reader is initialized and this is its only drop.
        unsafe { drop_and_wipe(self.0.as_mut_ptr()) };
    }
}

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
        // SAFETY: The reader stays initialized until the drop.
        unsafe { self.0.assume_init_mut() }.read(dest);
        Ok(())
    }
}

impl TryCryptoRng for Noise {}

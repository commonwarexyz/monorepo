//! Cases for ML-KEM, ML-DSA and WOTS+C.
//!
//! A scan counts every byte that depends on the secret, public ones included. Each case therefore
//! lists the values that become public with the call: what it returns in the clear, and the public
//! part of its key. The checks skip bytes of these values only. Everything else counts, also a
//! value that a verifier could recompute, such as the high bits that an ML-DSA signature commits
//! to. The checks include the value that a call returns, which drops in place.

use crate::{
    cases::{Case, Scrub},
    scan::{Public, Secret, Setup, below, watched},
};
use bytes::{BufMut, Bytes, buf::UninitSlice};
use commonware_codec::{Copying, DecodeExt as _, FixedSize, ReadExt as _, Write as _};
use commonware_cryptography::{
    Kem as _, Signer as _,
    certificate::{StatefulSigner as _, Subject},
    ed25519,
    secret::{BUFFER_STACK, GENERATOR_STACK, Stack},
    sha256,
};
use commonware_cryptography_ml_dsa::{self as ml_dsa, PrivateKey};
use commonware_cryptography_ml_kem::{self as ml_kem, Ciphertext, EncapsulationKey};
use commonware_cryptography_wots_c::{
    self as wots_c, ChainSigner, PreparedKey, TreeLayout, WotsC,
    consensus::{EpochConfig, EpochRoots, EpochTree, SlotSigner},
};
use commonware_math::algebra::Random as _;
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::{N3f1, ordered::BiMap};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, Infallible, SeedableRng as _, TryCryptoRng, TryRng};
use std::{
    cmp::Ordering,
    fmt,
    hint::black_box,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, Mutex},
    thread,
};
use zeroize::{Zeroizing, optimization_barrier};

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";

/// Stack that the frames of a callback need next to the depth that it is given.
const FRAMES: usize = 512;

/// A random number generator that returns the secret, over and over.
struct Replay<'a>(&'a Secret, usize);

impl<'a> Replay<'a> {
    const fn new(secret: &'a Secret) -> Self {
        Self(secret, 0)
    }
}

/// Implements the traits of a generator that fills a buffer with `$fill`.
macro_rules! generator {
    (impl[$($generics:tt)*] $generator:ty, $fill:expr) => {
        impl<$($generics)*> TryRng for $generator {
            type Error = Infallible;

            fn try_next_u32(&mut self) -> Result<u32, Infallible> {
                rand_core::utils::next_word_via_fill(self)
            }

            fn try_next_u64(&mut self) -> Result<u64, Infallible> {
                rand_core::utils::next_word_via_fill(self)
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
                $fill(self, dest);
                Ok(())
            }
        }

        impl<$($generics)*> TryCryptoRng for $generator {}
    };
}

impl Replay<'_> {
    /// Leaves a copy of the secret on the stack, as a generator that computes its output does.
    #[inline(never)]
    fn fill(&mut self, dest: &mut [u8]) {
        let output = *self.0;
        optimization_barrier(&output);
        for byte in dest {
            *byte = output[self.1 % output.len()];
            self.1 += 1;
        }
    }
}

generator!(impl[] Replay<'_>, Self::fill);

/// A random number generator that computes the secret below `DEPTH` bytes of other stack.
struct Deep<'a, const DEPTH: usize>(Replay<'a>);

generator!(impl[const DEPTH: usize] Deep<'_, DEPTH>, |rng: &mut Self, dest: &mut [u8]| {
    below::<DEPTH, _>(|| rng.0.fill(dest));
});

/// A random number generator that computes the secret as deep as it may and then unwinds.
///
/// The frames of the unwinder overwrite copies that lie higher.
struct Unwinds<'a>(Deep<'a, { GENERATOR_STACK - FRAMES }>);

impl<'a> Unwinds<'a> {
    const fn new(secret: &'a Secret) -> Self {
        Self(Deep(Replay::new(secret)))
    }
}

generator!(impl[] Unwinds<'_>, |rng: &mut Self, dest: &mut [u8]| {
    let Ok(()) = rng.0.try_fill_bytes(dest);
    // A panic hook would run on the scanned stack, so unwind without one.
    resume_unwind(Box::new(()))
});

/// A random number generator that keeps the block of output that it computed last.
struct Buffered {
    secret: *const Secret,
    block: Secret,
    unwinds: bool,
}

generator!(impl[] Buffered, |rng: &mut Self, dest: &mut [u8]| {
    // SAFETY: the case keeps the secret alive for as long as the call runs.
    rng.block = unsafe { *rng.secret };
    dest.copy_from_slice(&rng.block[..dest.len()]);
    if rng.unwinds {
        resume_unwind(Box::new(()));
    }
});

/// A buffer that leaves a copy of what it receives on the stack, below `DEPTH` bytes of other
/// stack.
struct Copies<'a, const DEPTH: usize>(&'a mut [u8]);

// SAFETY: every method forwards to the slice.
unsafe impl<const DEPTH: usize> BufMut for Copies<'_, DEPTH> {
    fn remaining_mut(&self) -> usize {
        self.0.remaining_mut()
    }

    unsafe fn advance_mut(&mut self, count: usize) {
        // SAFETY: the caller upholds the same contract.
        unsafe { self.0.advance_mut(count) }
    }

    fn chunk_mut(&mut self) -> &mut UninitSlice {
        self.0.chunk_mut()
    }

    fn put_slice(&mut self, bytes: &[u8]) {
        #[inline(never)]
        fn put(mut dest: &mut [u8], bytes: &[u8]) {
            let copy: [u8; 32] = bytes.try_into().unwrap();
            optimization_barrier(&copy);
            dest.put_slice(&copy);
        }

        below::<DEPTH, _>(|| put(self.0, bytes));
    }
}

/// A call without a counterpart that skips the scrub.
pub struct Call {
    pub name: &'static str,
    pub setup: Setup,
    pub public: Arc<Public>,
}

/// Runs an operation that may unwind.
fn catches<S: 'static, T: 'static>(
    unwinds: bool,
    setup: fn(&Secret) -> S,
    operation: impl Fn(&mut S) -> T + Copy + Sync + 'static,
) -> Setup {
    Box::new(move |secret| {
        let mut state = Box::new(setup(secret));
        Box::new(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                // The frames that run after the unwind reuse this room first.
                below::<{ 4 << 10 }, _>(|| {
                    black_box(&mut operation(&mut state));
                });
            }));
            assert_eq!(result.is_err(), unwinds);
        })
    })
}

/// Returns calls that draw a secret from a generator which then unwinds.
pub fn unwinding_generators() -> Vec<Call> {
    let call = |name, setup| Call {
        name,
        setup,
        public: nothing(),
    };
    vec![
        call(
            "ml-kem-768 generate",
            catches(true, Clone::clone, |secret| {
                ml_kem::native::MlKem768::generate(&mut Unwinds::new(secret))
            }),
        ),
        call(
            "ml-kem-768 encapsulate",
            catches(
                true,
                with_fixed_key::<ml_kem::native::MlKem768>,
                |(secret, ek)| ml_kem::native::MlKem768::encapsulate(&mut Unwinds::new(secret), ek),
            ),
        ),
        call(
            "ml-dsa-65 random",
            catches(true, Clone::clone, |secret| {
                PrivateKey::<ml_dsa::native::MlDsa65>::random(&mut Unwinds::new(secret))
            }),
        ),
    ]
}

/// Returns calls that own a generator which keeps the seed, and which return or unwind.
///
/// The last one owns a generator whose key is the secret, so the argument is secret before the
/// call.
pub fn owned_generators() -> Vec<Call> {
    type V = ml_kem::native::MlKem768;

    fn keyed(secret: &Secret) -> ChaCha20Rng {
        ChaCha20Rng::from_seed(*seed(secret))
    }

    const fn buffered(secret: &Secret, unwinds: bool) -> Buffered {
        Buffered {
            secret,
            block: [0; 64],
            unwinds,
        }
    }

    let mut calls = Vec::new();
    for unwinds in [false, true] {
        calls.push(Call {
            name: "ml-kem-768 generate",
            setup: catches(unwinds, Clone::clone, move |secret| {
                V::generate(&mut buffered(secret, unwinds))
            }),
            public: Public::new(kem_key::<V>),
        });
        calls.push(Call {
            name: "ml-kem-768 encapsulate",
            setup: catches(unwinds, with_fixed_key::<V>, move |(secret, ek)| {
                V::encapsulate(&mut buffered(secret, unwinds), ek)
            }),
            public: Public::new(kem_ciphertext::<V>),
        });
        calls.push(Call {
            name: "ml-dsa-65 random",
            setup: catches(unwinds, Clone::clone, move |secret| {
                PrivateKey::<ml_dsa::native::MlDsa65>::random(&mut buffered(secret, unwinds))
            }),
            public: Public::new(dsa_key::<ml_dsa::native::MlDsa65>),
        });
    }
    calls.push(Call {
        name: "ml-kem-768 generate, keyed generator",
        // The generator moves from its box into the call, so the case keeps no copy of the key.
        setup: catches(
            false,
            |secret| Some(Box::new(keyed(secret))),
            |rng| V::generate(&mut *rng.take().unwrap()),
        ),
        public: Public::new(|secret| kem_key_from::<V>(&mut keyed(secret))),
    });
    calls
}

fn deep_kem<V: ml_kem::Variant, const DEPTH: usize>() -> [Call; 2] {
    [
        Call {
            name: "generate",
            setup: catches(false, Clone::clone, |secret| {
                V::generate(&mut Deep::<DEPTH>(Replay::new(secret)))
            }),
            public: Public::new(kem_key::<V>),
        },
        Call {
            name: "encapsulate",
            setup: catches(false, with_fixed_key::<V>, |(secret, ek)| {
                V::encapsulate(&mut Deep::<DEPTH>(Replay::new(secret)), ek)
            }),
            public: Public::new(kem_ciphertext::<V>),
        },
    ]
}

fn deep_dsa<V: ml_dsa::Variant, const GENERATOR: usize, const BUFFER: usize>() -> [Call; 2] {
    [
        Call {
            name: "random",
            setup: catches(false, Clone::clone, |secret| {
                PrivateKey::<V>::random(&mut Deep::<GENERATOR>(Replay::new(secret)))
            }),
            public: Public::new(dsa_key::<V>),
        },
        Call {
            name: "write",
            setup: catches(
                false,
                |secret| (signing_key::<V>(secret), Zeroizing::new([0u8; 32])),
                |(key, bytes)| key.write(&mut Copies::<BUFFER>(&mut bytes[..])),
            ),
            public: nothing(),
        },
    ]
}

/// Returns calls whose generator or buffer goes as deep as it may. The variants of ML-DSA that are
/// not here clear more.
pub fn deep_callbacks() -> Vec<Call> {
    const GENERATOR: usize = GENERATOR_STACK - FRAMES;
    const BUFFER: usize = BUFFER_STACK - FRAMES;

    let mut calls = Vec::new();
    calls.extend(deep_kem::<ml_kem::native::MlKem512, GENERATOR>());
    calls.extend(deep_kem::<ml_kem::native::MlKem768, GENERATOR>());
    calls.extend(deep_kem::<ml_kem::native::MlKem1024, GENERATOR>());
    calls.extend(deep_dsa::<ml_dsa::native::MlDsa44, GENERATOR, BUFFER>());
    calls.extend(deep_dsa::<ml_dsa::native::MlDsa65, GENERATOR, BUFFER>());
    calls.extend(deep_dsa::<ml_dsa::native::MlDsa87, GENERATOR, BUFFER>());
    calls.extend(deep_dsa::<
        ml_dsa::fuzz::bare::RustCrypto44,
        GENERATOR,
        BUFFER,
    >());
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        calls.extend(deep_kem::<ml_kem::MlKem512, GENERATOR>());
        calls.extend(deep_kem::<ml_kem::MlKem768, GENERATOR>());
        calls.extend(deep_kem::<ml_kem::MlKem1024, GENERATOR>());
        calls.extend(deep_dsa::<ml_dsa::MlDsa44, GENERATOR, BUFFER>());
    }
    calls
}

/// Returns calls whose generator or buffer goes below the scrub.
pub fn too_deep_callbacks() -> Vec<Call> {
    let mut calls = Vec::new();
    calls.extend(deep_kem::<ml_kem::native::MlKem512, { 64 << 10 }>());
    calls.extend(deep_dsa::<
        ml_dsa::native::MlDsa44,
        { 64 << 10 },
        { 16 << 10 },
    >());
    calls
}

/// Returns a call that generates a key and leaves a signature of it on the stack, with the list of
/// key generation and with that of signing.
pub fn stray_signature() -> [Call; 2] {
    type V = ml_dsa::native::MlDsa44;

    #[inline(never)]
    fn leave(signature: &[u8]) {
        let copy: [u8; 2420] = signature.try_into().unwrap();
        optimization_barrier(&copy);
    }

    [
        ("key generation", dsa_key::<V> as fn(&Secret) -> _),
        ("signing", dsa_signature::<V>),
    ]
    .map(|(name, public)| Call {
        name,
        setup: catches(
            false,
            |secret| {
                let signature = signing_key::<V>(secret).sign(NAMESPACE, MESSAGE);
                (*secret, signature)
            },
            |(secret, signature)| {
                let key = PrivateKey::<V>::random(&mut Replay::new(secret));
                leave(signature.as_ref());
                key
            },
        ),
        public: Public::new(public),
    })
}

/// A secret that every run shares.
const FIXED: Secret = [7; 64];

/// Decodes a value of zeros.
fn zeros<T: FixedSize + commonware_codec::Read<Cfg = ()>>() -> T {
    T::decode(Copying(&vec![0; T::SIZE])).unwrap()
}

/// Returns the 32 bytes of a seed.
fn seed(secret: &Secret) -> &[u8; 32] {
    secret.first_chunk().unwrap()
}

/// The list of a call that makes nothing public.
fn nothing() -> Arc<Public> {
    Public::new(|_| Vec::new())
}

/// One operation of a scheme on a state of type `T`.
struct Operation<T, O> {
    call: &'static str,
    /// The constant that sizes the scrub, and its value.
    scrub: (&'static str, Stack),
    setup: fn(&Secret) -> T,
    scrubbed: fn(&mut T) -> O,
    /// The same operation without the scrub.
    bare: fn(&mut T) -> O,
    public: Arc<Public>,
}

impl<T: 'static, O: 'static> Operation<T, O> {
    fn case(self, subject: &'static str) -> Case {
        let setup = self.setup;
        let run = move |operation: fn(&mut T) -> O| -> Setup {
            Box::new(move |secret| {
                let mut state = Box::new(setup(secret));
                Box::new(move || {
                    black_box(&mut operation(&mut state));
                })
            })
        };
        Case {
            subject,
            call: self.call.into(),
            scrub: Scrub {
                method: self.scrub.0.into(),
                size: self.scrub.1.size(),
            },
            scrubbed: run(self.scrubbed),
            bare: run(self.bare),
            public: self.public,
            leaves_nothing: None,
        }
    }

    /// Returns a case that may leave nothing without its scrub.
    fn case_that_leaves_nothing(self, subject: &'static str, reason: &'static str) -> Case {
        Case {
            leaves_nothing: Some(reason),
            ..self.case(subject)
        }
    }
}

/// Returns the secret and an encapsulation key that does not depend on it.
fn with_fixed_key<V: ml_kem::Variant>(secret: &Secret) -> (Zeroizing<Secret>, EncapsulationKey<V>) {
    (
        Zeroizing::new(*secret),
        V::generate(&mut Replay::new(&FIXED)).1,
    )
}

/// Returns the public values of the key that the secret generates.
fn kem_key<V: ml_kem::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    kem_key_from::<V>(&mut Replay::new(secret))
}

/// Returns the public values of the key that a generator produces.
fn kem_key_from<V: ml_kem::Variant>(rng: &mut impl CryptoRng) -> Vec<Vec<u8>> {
    let (dk, ek) = V::generate(rng);
    let mut public = ml_kem::fuzz::bare::public(&dk);
    public.push(ek.to_vec());
    public
}

/// Returns the ciphertext of the secret that the secret encapsulates to a fixed key.
fn kem_ciphertext<V: ml_kem::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let (secret, ek) = with_fixed_key::<V>(secret);
    let (ct, _) = V::encapsulate(&mut Replay::new(&secret), &ek).unwrap();
    vec![ct.to_vec()]
}

/// Adds the ciphertext that a fixed secret encapsulates to the key.
fn kem_received<V: ml_kem::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = kem_key::<V>(secret);
    let (_, ek) = V::generate(&mut Replay::new(secret));
    let (ct, _) = V::encapsulate(&mut Replay::new(&FIXED), &ek).unwrap();
    public.push(ct.to_vec());
    public
}

fn kem<V: ml_kem::Variant>(subject: &'static str) -> Vec<Case> {
    use ml_kem::fuzz::bare;

    let [generate, encapsulate, decapsulate] = bare::stacks::<V>();
    vec![
        Operation {
            call: "generate",
            scrub: ("GENERATE", generate),
            setup: |secret| Zeroizing::new(*secret),
            scrubbed: |secret| V::generate(&mut Replay::new(secret)),
            bare: |secret| bare::generate::<V>(&mut Replay::new(secret)),
            public: Public::new(kem_key::<V>),
        }
        .case(subject),
        Operation {
            call: "encapsulate",
            scrub: ("ENCAPSULATE", encapsulate),
            setup: with_fixed_key::<V>,
            scrubbed: |(secret, ek)| V::encapsulate(&mut Replay::new(secret), ek),
            bare: |(secret, ek)| bare::encapsulate::<V>(&mut Replay::new(secret), ek),
            public: Public::new(kem_ciphertext::<V>),
        }
        .case(subject),
        Operation {
            call: "decapsulate",
            scrub: ("DECAPSULATE", decapsulate),
            setup: |secret| {
                let (dk, ek) = V::generate(&mut Replay::new(secret));
                let (ct, _) = V::encapsulate(&mut Replay::new(&FIXED), &ek).unwrap();
                (Some(dk), ct)
            },
            scrubbed: |(dk, ct)| V::decapsulate(dk.take().unwrap(), ct),
            bare: |(dk, ct)| bare::decapsulate::<V>(dk.take().unwrap(), ct),
            public: Public::new(kem_received::<V>),
        }
        .case(subject),
        // Only the seed of the rejection secret changes, so every byte that differs is secret.
        Operation {
            call: "decapsulate, rejected",
            scrub: ("DECAPSULATE", decapsulate),
            setup: |secret| {
                let mut pair = FIXED;
                pair[32..].copy_from_slice(seed(secret));
                let (dk, _) = V::generate(&mut Replay::new(&pair));
                (Some(dk), zeros::<Ciphertext<V>>())
            },
            scrubbed: |(dk, ct)| V::decapsulate(dk.take().unwrap(), ct),
            bare: |(dk, ct)| bare::decapsulate::<V>(dk.take().unwrap(), ct),
            public: nothing(),
        }
        .case(subject),
    ]
}

fn signing_key<V: ml_dsa::Variant>(secret: &Secret) -> PrivateKey<V> {
    PrivateKey::random(&mut Replay::new(secret))
}

/// Returns the public values of the key that the secret generates.
fn dsa_key<V: ml_dsa::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let key = signing_key::<V>(secret);
    let mut public = ml_dsa::fuzz::bare::public(&key);
    public.push(key.public_key().to_vec());
    public
}

/// Adds the signature of the message.
fn dsa_signature<V: ml_dsa::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = dsa_key::<V>(secret);
    public.push(signing_key::<V>(secret).sign(NAMESPACE, MESSAGE).to_vec());
    public
}

fn dsa<V: ml_dsa::Variant>(subject: &'static str) -> Vec<Case> {
    use ml_dsa::fuzz::bare;

    let [expand, sign, encode, compare] = bare::stacks::<V>();
    let key = Public::new(dsa_key::<V>);
    vec![
        Operation {
            call: "random",
            scrub: ("EXPAND", expand),
            setup: |secret| Zeroizing::new(*secret),
            scrubbed: |secret| PrivateKey::<V>::random(&mut Replay::new(secret)),
            bare: |secret| bare::random::<V>(&mut Replay::new(secret)),
            public: key.clone(),
        }
        .case(subject),
        Operation {
            call: "read",
            scrub: ("EXPAND", expand),
            setup: |secret| Bytes::from_owner(Zeroizing::new(*seed(secret))),
            scrubbed: |bytes| PrivateKey::<V>::read(bytes),
            bare: |bytes| bare::read::<V>(bytes),
            public: key.clone(),
        }
        .case(subject),
        Operation {
            call: "write",
            scrub: ("ENCODE", encode),
            setup: |secret| (signing_key::<V>(secret), Zeroizing::new([0u8; 32])),
            scrubbed: |(key, bytes)| key.write(&mut Copies::<0>(&mut bytes[..])),
            bare: |(key, bytes)| bare::write(key, &mut Copies::<0>(&mut bytes[..])),
            public: key.clone(),
        }
        .case(subject),
        Operation {
            call: "eq",
            scrub: ("COMPARE", compare),
            setup: |secret| [(); 2].map(|()| signing_key::<V>(secret)),
            scrubbed: |[a, b]| assert!(a == b),
            bare: |[a, b]| assert!(bare::eq(a, b)),
            public: key,
        }
        .case_that_leaves_nothing(
            subject,
            "on AArch64 the comparison keeps every byte of the seeds out of memory",
        ),
        Operation {
            call: "sign",
            scrub: ("SIGN", sign),
            setup: signing_key::<V>,
            scrubbed: |key| key.sign(NAMESPACE, MESSAGE),
            bare: |key| bare::sign(key, NAMESPACE, MESSAGE),
            public: Public::new(dsa_signature::<V>),
        }
        .case(subject),
    ]
}

const LABEL: wots_c::Label = [3; 16];

fn prepared<V: wots_c::Variant>(secret: &Secret) -> PreparedKey<V> {
    PreparedKey::generate(seed(secret), LABEL, 0)
}

fn chain<V: wots_c::Variant>(secret: &Secret) -> ChainSigner<V> {
    ChainSigner::new(*seed(secret), LABEL)
}

/// Returns the first `N` public keys.
fn public_keys<V: wots_c::Variant, const N: u64>(secret: &Secret) -> Vec<Vec<u8>> {
    let key = |slot| PreparedKey::<V>::public_key_only(seed(secret), LABEL, slot).to_vec();
    (0..N).map(key).collect()
}

/// Returns the first public key and a signature by it.
fn signature<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = public_keys::<V, 1>(secret);
    public.push(prepared::<V>(secret).sign(NAMESPACE, MESSAGE).to_vec());
    public
}

/// Returns the first four public keys, the first chained signature and the digest that it covers.
fn chained_signature<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = public_keys::<V, 4>(secret);
    let next = prepared_after_first::<V>(secret).public_key();
    public.push(wots_c::fuzz::bare::chained_digest(&next, NAMESPACE, MESSAGE).to_vec());
    let chained = chain::<V>(secret).sign(NAMESPACE, MESSAGE).unwrap();
    public.push(chained.to_vec());
    public
}

fn prepared_after_first<V: wots_c::Variant>(secret: &Secret) -> PreparedKey<V> {
    PreparedKey::generate(seed(secret), LABEL, 1)
}

/// Returns the calls that derive keys.
fn keys<V: wots_c::Variant>(subject: &'static str) -> Vec<Case> {
    use wots_c::fuzz::bare::{self, consensus};

    let [derive, _] = bare::stacks::<V>();
    let first = Public::new(public_keys::<V, 1>);
    let tree = Public::new(tree_nodes::<V, Epoch>);
    vec![
        Operation {
            call: "generate",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::generate(seed, LABEL, 0),
            bare: |seed| bare::generate::<V>(seed, LABEL, 0),
            public: first.clone(),
        }
        .case(subject),
        Operation {
            call: "public_key_only",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::public_key_only(seed, LABEL, 0),
            bare: |seed| bare::public_key_only::<V>(seed, LABEL, 0),
            public: first,
        }
        .case(subject),
        Operation {
            call: "chain new",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| ChainSigner::<V>::new(**seed, LABEL),
            bare: |seed| bare::chain::<V>(seed, LABEL),
            public: Public::new(public_keys::<V, 2>),
        }
        .case(subject),
        Operation {
            call: "epoch build",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| drop(EpochTree::<V, Epoch>::build(**seed, LABEL)),
            bare: |seed| consensus::build::<V, Epoch>(seed, LABEL),
            public: tree.clone(),
        }
        .case(subject),
        Operation {
            call: "epoch build_prefix",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| {
                drop(EpochTree::<V, Epoch>::build_prefix(
                    **seed,
                    LABEL,
                    2,
                    &Sequential,
                ));
            },
            bare: |seed| consensus::build::<V, Epoch>(seed, LABEL),
            public: tree.clone(),
        }
        .case(subject),
        Operation {
            call: "epoch from_roots",
            scrub: ("DERIVE", derive),
            setup: |secret| {
                (
                    Zeroizing::new(*seed(secret)),
                    Some(tree_of::<V, Epoch>(secret).roots()),
                )
            },
            scrubbed: |(seed, roots)| {
                assert!(EpochTree::from_roots(**seed, roots.take().unwrap()).is_some());
            },
            bare: |(seed, _)| consensus::build::<V, Epoch>(seed, LABEL),
            public: tree.clone(),
        }
        .case(subject),
        Operation {
            call: "epoch prepare_next_subtree",
            scrub: ("DERIVE", derive),
            setup: registered::<V>,
            scrubbed: |scheme| assert_eq!(scheme.prepare_next_subtree(2), 2),
            bare: |scheme| assert_eq!(consensus::prepare_next_subtree(&scheme.generic, 2), 2),
            public: tree,
        }
        .case(subject),
    ]
}

/// Returns the calls that sign, and the one that needs a signature first.
fn signing<V: wots_c::Variant>(subject: &'static str) -> Vec<Case> {
    use wots_c::fuzz::bare::{self, consensus};

    let [derive, sign] = bare::stacks::<V>();
    let signature = Public::new(signature::<V>);
    let chained = Public::new(chained_signature::<V>);
    vec![
        Operation {
            call: "sign",
            scrub: ("SIGN", sign),
            setup: |secret| Some(prepared::<V>(secret)),
            scrubbed: |key| key.take().unwrap().sign(NAMESPACE, MESSAGE),
            bare: |key| bare::sign(key.take().unwrap(), NAMESPACE, MESSAGE),
            public: signature.clone(),
        }
        .case(subject),
        Operation {
            call: "sign_stateless",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::sign_stateless(seed, LABEL, 0, NAMESPACE, MESSAGE),
            bare: |seed| bare::sign_stateless::<V>(seed, LABEL, 0, NAMESPACE, MESSAGE),
            public: signature,
        }
        .case(subject),
        Operation {
            call: "chain prepare_next",
            scrub: ("DERIVE", derive),
            setup: |secret| {
                let mut signer = chain::<V>(secret);
                signer.sign_deferred(NAMESPACE, MESSAGE).unwrap();
                signer
            },
            scrubbed: ChainSigner::prepare_next,
            bare: bare::prepare_next,
            public: Public::new(public_keys::<V, 4>),
        }
        .case(subject),
        Operation {
            call: "chain sign_deferred",
            scrub: ("SIGN", sign),
            setup: chain::<V>,
            scrubbed: |signer| signer.sign_deferred(NAMESPACE, MESSAGE),
            bare: |signer| Ok(bare::sign_deferred(signer, NAMESPACE, MESSAGE)),
            public: chained.clone(),
        }
        .case(subject),
        // The signer has one more key, so this also derives the next ones.
        Operation {
            call: "chain sign",
            scrub: ("DERIVE", derive),
            setup: chain::<V>,
            scrubbed: |signer| signer.sign(NAMESPACE, MESSAGE),
            bare: |signer| Ok(bare::sign_record(signer, NAMESPACE, MESSAGE)),
            public: chained,
        }
        .case(subject),
        // The last slot belongs to the subtree that the signer has not built yet.
        Operation {
            call: "epoch sign, given slot",
            scrub: ("DERIVE", derive),
            setup: assigned::<V>,
            scrubbed: |signer| signer.sign(3, Vote),
            bare: |signer| consensus::sign(signer, 3, Vote),
            public: Public::new(|secret| {
                let mut public = tree_nodes::<V, Epoch>(secret);
                let vote = assigned::<V>(secret).sign(3, Vote).unwrap();
                public.push(vote.signature.to_vec());
                public
            }),
        }
        .case(subject),
        Operation {
            call: "epoch sign, next slot",
            scrub: ("DERIVE", derive),
            setup: registered::<V>,
            scrubbed: |scheme| {
                let attestation = scheme.sign_after::<sha256::Digest>(Vote, 0);
                attestation.map(|attestation| attestation.signature.get().unwrap().clone())
            },
            bare: |scheme| consensus::sign_next(&scheme.generic, Vote),
            public: Public::new(|secret| {
                let mut public = tree_nodes::<V, Epoch>(secret);
                let vote = assigned::<V>(secret).sign(0, Vote).unwrap();
                public.push(vote.signature.to_vec());
                public
            }),
        }
        .case(subject),
    ]
}

/// Two subtrees of two keys, so that public keys and roots are the only nodes.
type Epoch = TreeLayout<2, 1>;

type Identity = ed25519::PublicKey;
type Assigned<V> = SlotSigner<Identity, V, Epoch, Vec<u8>>;

#[derive(Clone, Copy, Debug)]
pub struct Vote;

impl Subject for Vote {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::from_static(MESSAGE)
    }
}

wots_c::impl_certificate_wots_c!(Vote, Vec<u8>, N3f1);

fn tree_of<V: wots_c::Variant, E: EpochConfig>(secret: &Secret) -> EpochTree<V, E> {
    EpochTree::build(*seed(secret), LABEL)
}

/// Returns the leaves and the roots of a tree whose subtrees have two leaves.
fn tree_nodes<V: wots_c::Variant, E: EpochConfig>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = public_keys::<V, 4>(secret);
    let roots = tree_of::<V, E>(secret).roots();
    public.extend(roots.roots().iter().map(|root| root.to_vec()));
    public
}

fn participants<V: wots_c::Variant>(
    tree: &EpochTree<V, Epoch>,
) -> BiMap<Identity, EpochRoots<V, Epoch>> {
    let identity = ed25519::PrivateKey::from_seed(0).public_key();
    BiMap::try_from([(identity, tree.roots())]).unwrap()
}

fn assigned<V: wots_c::Variant>(secret: &Secret) -> Assigned<V> {
    let tree = tree_of(secret);
    SlotSigner::new(NAMESPACE, &participants(&tree), tree).unwrap()
}

fn registered<V: wots_c::Variant>(secret: &Secret) -> Scheme<Identity, V, Epoch> {
    let tree = tree_of(secret);
    Scheme::signer(NAMESPACE, participants(&tree), tree).unwrap()
}

/// Returns calls that take a seed by value and leave early or unwind.
///
/// These cover the wipe of the argument in the calls that share the rest of their code with others:
/// [EpochTree::build_parallel] with [EpochTree::build_prefix], and [EpochTree::from_roots_prefix]
/// with [EpochTree::from_roots].
pub fn seeds_by_value() -> Vec<Call> {
    type V = WotsC<wots_c::Blake3, wots_c::W16>;

    fn with_roots(secret: &Secret) -> (Secret, Option<EpochRoots<V, Epoch>>) {
        (*secret, Some(tree_of(secret).roots()))
    }

    let call = |name, setup| Call {
        name,
        setup,
        public: Public::new(tree_nodes::<V, Epoch>),
    };
    vec![
        call(
            "chain new",
            catches(false, Clone::clone, |secret| {
                // A caller that sees this function pass the seed on without a write lends the
                // original instead of a copy.
                let new: fn(_, _) -> _ = black_box(ChainSigner::<V>::new);
                new(*seed(secret), LABEL)
            }),
        ),
        call(
            "build_parallel, unwinds",
            catches(true, Clone::clone, |secret| {
                EpochTree::<V, Epoch>::build_parallel(*seed(secret), LABEL, &Workers::unwinding())
            }),
        ),
        call(
            "build_prefix, unwinds",
            catches(true, Clone::clone, |secret| {
                EpochTree::<V, Epoch>::build_prefix(*seed(secret), LABEL, 2, &Workers::unwinding())
            }),
        ),
        call(
            "from_roots, other roots",
            catches(
                false,
                |secret| (*secret, Some(tree_of::<V, Epoch>(&FIXED).roots())),
                |(secret, roots)| {
                    let roots = roots.take().unwrap();
                    assert!(EpochTree::<V, Epoch>::from_roots(*seed(secret), roots).is_none());
                },
            ),
        ),
        call(
            "from_roots_prefix, no active root",
            catches(false, with_roots, |(secret, roots)| {
                let roots = roots.take().unwrap();
                let tree = EpochTree::<V, Epoch>::from_roots_prefix(*seed(secret), roots, 0);
                assert!(tree.is_none());
            }),
        ),
        call(
            "from_roots_prefix",
            catches(false, with_roots, |(secret, roots)| {
                let roots = roots.take().unwrap();
                EpochTree::<V, Epoch>::from_roots_prefix(*seed(secret), roots, 1).unwrap()
            }),
        ),
    ]
}

/// Runs each item of a map on a thread of its own and keeps what the item left on the stack of that
/// thread.
#[derive(Clone)]
struct Workers {
    left: Arc<Mutex<Vec<u8>>>,
    unwinds: bool,
}

impl fmt::Debug for Workers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Workers")
    }
}

impl Workers {
    /// Stack of a worker that a scan reads, which covers every key derivation of WOTS+C.
    const WINDOW: usize = 64 << 10;

    fn new() -> Self {
        Self {
            left: Arc::default(),
            unwinds: false,
        }
    }

    /// Returns a strategy that unwinds instead of running a map.
    fn unwinding() -> Self {
        Self {
            unwinds: true,
            ..Self::new()
        }
    }
}

impl Strategy for Workers {
    fn spawn<F, T>(&self, _: usize, f: F) -> impl Future<Output = T> + Send + 'static + use<F, T>
    where
        F: FnOnce(Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        std::future::ready(f(self.clone()))
    }

    fn try_spawn<F, R, E>(
        &self,
        len: usize,
        f: F,
    ) -> impl Future<Output = Result<R, E>> + Send + 'static + use<F, R, E>
    where
        F: FnOnce(Self) -> Result<R, E> + Send + 'static,
        R: Send + 'static,
        E: Send + 'static,
    {
        self.spawn(len, f)
    }

    fn fork(&self) -> Self {
        self.clone()
    }

    fn run<R, SEQ, PAR>(&self, _: usize, serial: SEQ, _: PAR) -> R
    where
        R: Send,
        SEQ: FnOnce() -> R + Send,
        PAR: FnOnce() -> R + Send,
    {
        serial()
    }

    fn try_run<R, E, SEQ, PAR>(&self, _: usize, serial: SEQ, _: PAR) -> Result<R, E>
    where
        R: Send,
        E: Send,
        SEQ: FnOnce() -> Result<R, E> + Send,
        PAR: FnOnce() -> Result<R, E> + Send,
    {
        serial()
    }

    fn fold_init<I, INIT, T, R, ID, F, RD>(
        &self,
        iter: I,
        init: INIT,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> R
    where
        I: IntoIterator<Item: Send>,
        INIT: Fn() -> T + Send + Sync,
        T: Send,
        R: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
    }

    fn try_fold<I, R, E, ID, F, RD>(
        &self,
        iter: I,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> Result<R, E>
    where
        I: IntoIterator<Item: Send>,
        R: Send,
        E: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.try_fold(iter, identity, fold_op, reduce_op)
    }

    fn map_collect_vec<I, F, T>(&self, iter: I, map_op: F) -> Vec<T>
    where
        I: IntoIterator<Item: Send>,
        F: Fn(I::Item) -> T + Send + Sync,
        T: Send,
    {
        if self.unwinds {
            resume_unwind(Box::new(()));
        }
        let run = |item| {
            thread::scope(|scope| {
                let map_op = &map_op;
                scope
                    .spawn(move || {
                        let mut item = Some(item);
                        let mut output = None;
                        let left = watched(Self::WINDOW, &mut || {
                            output = Some(map_op(item.take().unwrap()));
                        });
                        self.left.lock().unwrap().extend(left);
                        output.unwrap()
                    })
                    .join()
                    .unwrap()
            })
        };
        iter.into_iter().map(run).collect()
    }

    fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        (a(), b())
    }

    fn sort_by<T, C>(&self, items: &mut [T], compare: C)
    where
        T: Send,
        C: Fn(&T, &T) -> Ordering + Send + Sync,
    {
        items.sort_by(compare);
    }
}

/// What a tree leaves on the stacks of the threads that build its subtrees.
pub struct Spread {
    pub subject: &'static str,
    /// Builds a tree and returns the stacks of the workers.
    pub build: fn(&Secret) -> Vec<u8>,
    pub public: Arc<Public>,
}

/// Returns trees that build every subtree after the first on a thread of its own.
pub fn workers() -> Vec<Spread> {
    fn build<V: wots_c::Variant>(secret: &Secret) -> Vec<u8> {
        let workers = Workers::new();
        drop(EpochTree::<V, TreeLayout<4, 1>>::build_parallel(
            *seed(secret),
            LABEL,
            &workers,
        ));
        let left = std::mem::take(&mut *workers.left.lock().unwrap());
        assert_eq!(left.len(), 3 * Workers::WINDOW);
        left
    }

    fn spread<V: wots_c::Variant>(subject: &'static str) -> Spread {
        Spread {
            subject,
            build: build::<V>,
            public: Public::new(|secret| {
                let mut public = public_keys::<V, 8>(secret);
                let roots = tree_of::<V, TreeLayout<4, 1>>(secret).roots();
                public.extend(roots.roots().iter().map(|root| root.to_vec()));
                public
            }),
        }
    }

    vec![
        spread::<WotsC<wots_c::Blake3, wots_c::W16>>("blake3 W16"),
        spread::<WotsC<wots_c::Sha256, wots_c::W16>>("sha256 W16"),
        spread::<WotsC<wots_c::Sha3, wots_c::W16>>("sha3 W16"),
    ]
}

/// Returns the calls of the ML-KEM variants.
pub fn ml_kem() -> Vec<Case> {
    let mut cases = kem::<ml_kem::native::MlKem512>("ml-kem-512");
    cases.extend(kem::<ml_kem::native::MlKem768>("ml-kem-768"));
    cases.extend(kem::<ml_kem::native::MlKem1024>("ml-kem-1024"));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        cases.extend(kem::<ml_kem::MlKem512>("aws-lc ml-kem-512"));
        cases.extend(kem::<ml_kem::MlKem768>("aws-lc ml-kem-768"));
        cases.extend(kem::<ml_kem::MlKem1024>("aws-lc ml-kem-1024"));
    }
    cases
}

/// Returns the calls of the ML-DSA variants.
pub fn ml_dsa() -> Vec<Case> {
    let mut cases = dsa::<ml_dsa::native::MlDsa44>("ml-dsa-44");
    cases.extend(dsa::<ml_dsa::native::MlDsa65>("ml-dsa-65"));
    cases.extend(dsa::<ml_dsa::native::MlDsa87>("ml-dsa-87"));
    cases.extend(dsa::<ml_dsa::fuzz::bare::RustCrypto44>(
        "rustcrypto ml-dsa-44",
    ));
    cases.extend(dsa::<ml_dsa::fuzz::bare::RustCrypto65>(
        "rustcrypto ml-dsa-65",
    ));
    cases.extend(dsa::<ml_dsa::fuzz::bare::RustCrypto87>(
        "rustcrypto ml-dsa-87",
    ));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        cases.extend(dsa::<ml_dsa::MlDsa44>("aws-lc ml-dsa-44"));
        cases.extend(dsa::<ml_dsa::MlDsa65>("aws-lc ml-dsa-65"));
        cases.extend(dsa::<ml_dsa::MlDsa87>("aws-lc ml-dsa-87"));
    }
    cases
}

/// Adds the cases that each function returns for a hash family and a profile.
macro_rules! variants {
    ($($family:ident $profile:ident: $($cases:ident)*;)*) => {{
        let mut cases = Vec::new();
        $($(
            cases.extend($cases::<WotsC<wots_c::$family, wots_c::$profile>>(
                concat!("wots-c ", stringify!($family), " ", stringify!($profile)),
            ));
        )*)*
        cases
    }};
}

/// Returns the calls of the profile with the shortest chains and, for the fastest hash family, of
/// one with long chains.
pub fn wots_c() -> Vec<Case> {
    variants!(
        Blake3 W16: keys signing;
        Sha256 W16: keys signing;
        Sha3 W16: keys signing;
        Blake3 W256: keys signing;
    )
}

/// Returns the key derivations of the other hash families for long chains. Each family sizes its
/// own scrubs, so each needs them on every processor.
pub fn wots_c_long_chains() -> Vec<Case> {
    variants!(
        Sha256 W256: keys;
        Sha3 W256: keys;
    )
}

/// Returns the calls that [wots_c()] and [wots_c_long_chains()] do not cover.
///
/// They are slow under emulation. Signing with the profiles from `W512` on searches for a salt
/// for up to 40 ms. The family changes only the hash there, so only the fastest one signs.
pub fn wots_c_profiles() -> Vec<Case> {
    variants!(
        Sha256 W256: signing;
        Sha3 W256: signing;
        Blake3 W256Balanced: keys signing;
        Sha256 W256Balanced: keys signing;
        Sha3 W256Balanced: keys signing;
        Blake3 W256_192: keys signing;
        Sha256 W256_192: keys signing;
        Sha3 W256_192: keys signing;
        Blake3 W256_256: keys signing;
        Sha256 W256_256: keys signing;
        Sha3 W256_256: keys signing;
        Blake3 W512: keys signing;
        Sha256 W512: keys;
        Sha3 W512: keys;
        Blake3 W1024: keys signing;
        Sha256 W1024: keys;
        Sha3 W1024: keys;
        Blake3 W2048: keys signing;
        Sha256 W2048: keys;
        Sha3 W2048: keys;
    )
}

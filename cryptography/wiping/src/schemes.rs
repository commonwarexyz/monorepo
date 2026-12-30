//! Cases for ML-KEM, ML-DSA and WOTS+C.
//!
//! A scan counts every byte that depends on the secret, public ones included. Each case therefore
//! lists the public values that the call computes, such as a public key, and the checks skip bytes
//! of them. Everything else counts, also a value that a verifier could recompute, such as the high
//! bits that an ML-DSA signature commits to. The checks include the value that a call returns,
//! which drops in place.

use crate::{
    cases::{Case, Scrub},
    scan::{Public, Secret, Setup},
};
use bytes::{BufMut, Bytes, buf::UninitSlice};
use commonware_codec::{Copying, DecodeExt as _, FixedSize, ReadExt as _, Write as _};
use commonware_cryptography::{
    Kem as _, Signer as _, certificate::Subject, ed25519, secret::Stack,
};
use commonware_cryptography_ml_dsa::{self as ml_dsa, PrivateKey};
use commonware_cryptography_ml_kem::{self as ml_kem, Ciphertext, EncapsulationKey};
use commonware_cryptography_wots_c::{
    self as wots_c, ChainSigner, PreparedKey, TreeLayout, WotsC,
    consensus::{EpochRoots, EpochTree, Generic, SlotSigner},
};
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_utils::ordered::BiMap;
use rand_core::{Infallible, TryCryptoRng, TryRng};
use std::{
    hint::black_box,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
};
use zeroize::{Zeroizing, optimization_barrier};

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";

/// A random number generator that returns the secret, over and over.
struct Replay<'a>(&'a Secret, usize);

impl<'a> Replay<'a> {
    const fn new(secret: &'a Secret) -> Self {
        Self(secret, 0)
    }
}

impl TryRng for Replay<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        rand_core::utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        rand_core::utils::next_word_via_fill(self)
    }

    /// Leaves a copy of the secret on the stack, as a generator that computes its output does.
    #[inline(never)]
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        let output = *self.0;
        optimization_barrier(&output);
        for byte in dest {
            *byte = output[self.1 % output.len()];
            self.1 += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for Replay<'_> {}

/// A random number generator that returns the secret and then unwinds.
struct Unwinds<'a>(Replay<'a>);

impl TryRng for Unwinds<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.0.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        self.0.try_fill_bytes(dest)?;
        // A panic hook would run on the scanned stack, so unwind without one.
        resume_unwind(Box::new(()))
    }
}

impl TryCryptoRng for Unwinds<'_> {}

/// A buffer that leaves a copy of what it receives on the stack, as one that encrypts does.
struct Copies<'a>(&'a mut [u8]);

// SAFETY: every method forwards to the slice.
unsafe impl BufMut for Copies<'_> {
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

    #[inline(never)]
    fn put_slice(&mut self, bytes: &[u8]) {
        let copy: [u8; 32] = bytes.try_into().unwrap();
        optimization_barrier(&copy);
        self.0.put_slice(&copy);
    }
}

/// Runs an operation that unwinds after it drew the secret.
fn unwinds<T>(operation: fn(Unwinds<'_>) -> T) -> Setup
where
    T: 'static,
{
    Box::new(move |secret| {
        let secret = Box::new(*secret);
        Box::new(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                operation(Unwinds(Replay::new(&secret)));
            }));
            assert!(result.is_err());
        })
    })
}

/// Returns calls that unwind after they drew a secret from their random number generator.
pub fn unwound() -> Vec<(&'static str, Setup)> {
    vec![
        (
            "ml-kem-768 generate",
            unwinds(|mut rng| ml_kem::native::MlKem768::generate(&mut rng)),
        ),
        (
            "ml-kem-768 encapsulate",
            unwinds(|mut rng| {
                let ek = zeros::<EncapsulationKey<ml_kem::native::MlKem768>>();
                ml_kem::native::MlKem768::encapsulate(&mut rng, &ek)
            }),
        ),
        (
            "ml-dsa-65 random",
            unwinds(|mut rng| PrivateKey::<ml_dsa::native::MlDsa65>::random(&mut rng)),
        ),
    ]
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

/// One operation of a scheme on a state of type `T`.
struct Operation<T, O> {
    call: &'static str,
    /// The constant that sizes the scrub, and its value.
    scrub: (&'static str, Stack),
    setup: fn(&Secret) -> T,
    scrubbed: fn(&mut T) -> O,
    /// The same operation without the scrub.
    bare: fn(&mut T) -> O,
}

impl<T: 'static, O: 'static> Operation<T, O> {
    fn case(self, subject: &'static str, public: &Arc<Public>) -> Case {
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
            public: public.clone(),
        }
    }
}

fn kem_public<V: ml_kem::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let (dk, ek) = V::generate(&mut Replay::new(secret));
    let (_, fixed) = V::generate(&mut Replay::new(&FIXED));
    let (ct, _) = V::encapsulate(&mut Replay::new(secret), &fixed).unwrap();
    let (sent, _) = V::encapsulate(&mut Replay::new(&FIXED), &ek).unwrap();
    let mut public = ml_kem::fuzz::bare::public(&dk);
    public.extend([ek.to_vec(), ct.to_vec(), sent.to_vec()]);
    public
}

fn kem<V: ml_kem::Variant>(subject: &'static str) -> Vec<Case> {
    use ml_kem::fuzz::bare;

    let [generate, encapsulate, decapsulate] = bare::stacks::<V>();
    let public = Public::new(kem_public::<V>);
    vec![
        Operation {
            call: "generate",
            scrub: ("GENERATE", generate),
            setup: |secret| Zeroizing::new(*secret),
            scrubbed: |secret| V::generate(&mut Replay::new(secret)),
            bare: |secret| bare::generate::<V>(&mut Replay::new(secret)),
        }
        .case(subject, &public),
        Operation {
            call: "encapsulate",
            scrub: ("ENCAPSULATE", encapsulate),
            setup: |secret| {
                (
                    Zeroizing::new(*secret),
                    V::generate(&mut Replay::new(&FIXED)).1,
                )
            },
            scrubbed: |(secret, ek)| V::encapsulate(&mut Replay::new(secret), ek),
            bare: |(secret, ek)| bare::encapsulate::<V>(&mut Replay::new(secret), ek),
        }
        .case(subject, &public),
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
        }
        .case(subject, &public),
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
        }
        .case(subject, &public),
    ]
}

fn signing_key<V: ml_dsa::Variant>(secret: &Secret) -> PrivateKey<V> {
    PrivateKey::random(&mut Replay::new(secret))
}

fn dsa_public<V: ml_dsa::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let key = signing_key::<V>(secret);
    let mut public = ml_dsa::fuzz::bare::public(&key);
    public.push(key.public_key().to_vec());
    public.push(key.sign(NAMESPACE, MESSAGE).to_vec());
    public
}

fn dsa<V: ml_dsa::Variant>(subject: &'static str) -> Vec<Case> {
    use ml_dsa::fuzz::bare;

    let [expand, sign, encode] = bare::stacks::<V>();
    let public = Public::new(dsa_public::<V>);
    vec![
        Operation {
            call: "random",
            scrub: ("EXPAND", expand),
            setup: |secret| Zeroizing::new(*secret),
            scrubbed: |secret| PrivateKey::<V>::random(&mut Replay::new(secret)),
            bare: |secret| bare::random::<V>(&mut Replay::new(secret)),
        }
        .case(subject, &public),
        Operation {
            call: "read",
            scrub: ("EXPAND", expand),
            setup: |secret| Bytes::from_owner(Zeroizing::new(*seed(secret))),
            scrubbed: |bytes| PrivateKey::<V>::read(bytes),
            bare: |bytes| bare::read::<V>(bytes),
        }
        .case(subject, &public),
        Operation {
            call: "write",
            scrub: ("SEED", encode),
            setup: |secret| (signing_key::<V>(secret), Zeroizing::new([0u8; 32])),
            scrubbed: |(key, bytes)| key.write(&mut Copies(&mut bytes[..])),
            bare: |(key, bytes)| bare::write(key, &mut Copies(&mut bytes[..])),
        }
        .case(subject, &public),
        Operation {
            call: "eq",
            scrub: ("SEED", encode),
            setup: |secret| [(); 2].map(|()| signing_key::<V>(secret)),
            scrubbed: |[a, b]| assert!(a == b),
            bare: |[a, b]| assert!(bare::eq(a, b)),
        }
        .case(subject, &public),
        Operation {
            call: "sign",
            scrub: ("SIGN", sign),
            setup: signing_key::<V>,
            scrubbed: |key| key.sign(NAMESPACE, MESSAGE),
            bare: |key| bare::sign(key, NAMESPACE, MESSAGE),
        }
        .case(subject, &public),
    ]
}

const LABEL: wots_c::Label = [3; 16];

fn prepared<V: wots_c::Variant>(secret: &Secret) -> PreparedKey<V> {
    PreparedKey::generate(seed(secret), LABEL, 0)
}

fn chain<V: wots_c::Variant>(secret: &Secret) -> ChainSigner<V> {
    ChainSigner::new(*seed(secret), LABEL)
}

/// Returns the public keys and the roots.
fn key_public<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let key = |slot| PreparedKey::<V>::public_key_only(seed(secret), LABEL, slot).to_vec();
    let mut public: Vec<_> = (0..4).map(key).collect();
    let roots = EpochTree::<V, Epoch>::build(*seed(secret), LABEL).roots();
    public.extend(roots.roots().iter().map(|root| root.to_vec()));
    public
}

/// Adds the signatures of the cases, and the digest that a chained signature covers.
fn signature_public<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = key_public::<V>(secret);
    let next = PreparedKey::<V>::generate(seed(secret), LABEL, 1).public_key();
    public.push(wots_c::fuzz::bare::chained_digest(&next, NAMESPACE, MESSAGE).to_vec());
    public.push(prepared::<V>(secret).sign(NAMESPACE, MESSAGE).to_vec());
    let chained = chain::<V>(secret).sign(NAMESPACE, MESSAGE).unwrap();
    public.push(chained.to_vec());
    let vote = assigned::<V>(secret).sign(3, Vote).unwrap();
    public.push(vote.signature.to_vec());
    public
}

fn wots<V: wots_c::Variant>(subject: &'static str, public: &Arc<Public>) -> Vec<Case> {
    use wots_c::fuzz::bare;

    let [derive, sign] = bare::stacks::<V>();
    vec![
        Operation {
            call: "generate",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::generate(seed, LABEL, 0),
            bare: |seed| bare::generate::<V>(seed, LABEL, 0),
        }
        .case(subject, public),
        Operation {
            call: "public_key_only",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::public_key_only(seed, LABEL, 0),
            bare: |seed| bare::public_key_only::<V>(seed, LABEL, 0),
        }
        .case(subject, public),
        Operation {
            call: "sign",
            scrub: ("SIGN", sign),
            setup: |secret| Some(prepared::<V>(secret)),
            scrubbed: |key| key.take().unwrap().sign(NAMESPACE, MESSAGE),
            bare: |key| bare::sign(key.take().unwrap(), NAMESPACE, MESSAGE),
        }
        .case(subject, public),
        Operation {
            call: "sign_stateless",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::sign_stateless(seed, LABEL, 0, NAMESPACE, MESSAGE),
            bare: |seed| bare::sign_stateless::<V>(seed, LABEL, 0, NAMESPACE, MESSAGE),
        }
        .case(subject, public),
        Operation {
            call: "chain new",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| ChainSigner::<V>::new(**seed, LABEL),
            bare: |seed| bare::chain::<V>(seed, LABEL),
        }
        .case(subject, public),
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
        }
        .case(subject, public),
        Operation {
            call: "chain sign_deferred",
            scrub: ("SIGN", sign),
            setup: chain::<V>,
            scrubbed: |signer| signer.sign_deferred(NAMESPACE, MESSAGE),
            bare: |signer| Ok(bare::sign_deferred(signer, NAMESPACE, MESSAGE)),
        }
        .case(subject, public),
    ]
}

/// Two subtrees of two keys, so that public keys and roots are the only nodes.
type Epoch = TreeLayout<2, 1>;

type Identity = ed25519::PublicKey;
type Participants<V> = BiMap<Identity, EpochRoots<V, Epoch>>;
type Assigned<V> = SlotSigner<Identity, V, Epoch, Vec<u8>>;
type Counted<V> = Generic<Identity, V, Epoch, Vec<u8>>;

#[derive(Clone, Copy, Debug)]
struct Vote;

impl Subject for Vote {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::from_static(MESSAGE)
    }
}

fn tree<V: wots_c::Variant>(secret: &Secret) -> (Participants<V>, EpochTree<V, Epoch>) {
    let tree = EpochTree::build(*seed(secret), LABEL);
    let identity = ed25519::PrivateKey::from_seed(0).public_key();
    (BiMap::try_from([(identity, tree.roots())]).unwrap(), tree)
}

fn assigned<V: wots_c::Variant>(secret: &Secret) -> Assigned<V> {
    let (participants, tree) = tree(secret);
    SlotSigner::new(NAMESPACE, &participants, tree).unwrap()
}

fn epoch<V: wots_c::Variant>(subject: &'static str, public: &Arc<Public>) -> Vec<Case> {
    use wots_c::fuzz::bare::{self, consensus};

    let [derive, _] = bare::stacks::<V>();
    vec![
        Operation {
            call: "epoch build",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| drop(EpochTree::<V, Epoch>::build(**seed, LABEL)),
            bare: |seed| consensus::build::<V, Epoch>(seed, LABEL),
        }
        .case(subject, public),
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
        }
        .case(subject, public),
        Operation {
            call: "epoch from_roots",
            scrub: ("DERIVE", derive),
            setup: |secret| {
                (
                    Zeroizing::new(*seed(secret)),
                    Some(tree::<V>(secret).1.roots()),
                )
            },
            scrubbed: |(seed, roots)| {
                assert!(EpochTree::from_roots(**seed, roots.take().unwrap()).is_some());
            },
            bare: |(seed, _)| consensus::build::<V, Epoch>(seed, LABEL),
        }
        .case(subject, public),
        // The last slot belongs to the subtree that the signer has not built yet.
        Operation {
            call: "epoch sign",
            scrub: ("DERIVE", derive),
            setup: assigned::<V>,
            scrubbed: |signer| signer.sign(3, Vote),
            bare: |signer| consensus::sign(signer, 3, Vote),
        }
        .case(subject, public),
        Operation {
            call: "epoch prepare_next_subtree",
            scrub: ("DERIVE", derive),
            setup: |secret| {
                let (participants, tree) = tree::<V>(secret);
                Counted::signer(NAMESPACE, participants, tree).unwrap()
            },
            scrubbed: |signer| assert_eq!(signer.prepare_next_subtree(2), 2),
            bare: |signer| assert_eq!(consensus::prepare_next_subtree(signer, 2), 2),
        }
        .case(subject, public),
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

/// Returns the calls of a WOTS+C variant.
fn one_time<V: wots_c::Variant>(subject: &'static str) -> Vec<Case> {
    let public = Public::new(signature_public::<V>);
    let mut cases = wots::<V>(subject, &public);
    cases.extend(epoch::<V>(subject, &public));
    cases
}

/// Returns the calls of a WOTS+C variant that do not search for a salt.
fn keys<V: wots_c::Variant>(subject: &'static str) -> Vec<Case> {
    let public = Public::new(key_public::<V>);
    let mut cases = wots::<V>(subject, &public);
    cases.extend(epoch::<V>(subject, &public));
    cases.retain(|case| !case.call.contains("sign") && case.call != "chain prepare_next");
    cases
}

/// Applies a function to the variants of every hash family with a profile.
macro_rules! families {
    ($($cases:ident $profile:ident),* $(,)?) => {{
        let mut cases = Vec::new();
        $(
            cases.extend($cases::<WotsC<wots_c::Blake3, wots_c::$profile>>(
                concat!("wots-c blake3 ", stringify!($profile)),
            ));
            cases.extend($cases::<WotsC<wots_c::Sha256, wots_c::$profile>>(
                concat!("wots-c sha256 ", stringify!($profile)),
            ));
            cases.extend($cases::<WotsC<wots_c::Sha3, wots_c::$profile>>(
                concat!("wots-c sha3 ", stringify!($profile)),
            ));
        )*
        cases
    }};
}

/// Returns the calls of the profile with the shortest chains, and of the fastest hash family with a
/// profile that prepares two keys at once.
pub fn wots_c() -> Vec<Case> {
    let mut cases = families!(one_time W16);
    cases.extend(one_time::<WotsC<wots_c::Blake3, wots_c::W256>>(
        "wots-c blake3 W256",
    ));
    cases
}

/// Returns the calls of the other profiles.
///
/// These calls are slow under emulation. Signing with the last three takes up to 40 ms, almost all
/// of it in the search for a salt. The code is the same as for the other profiles, so only the
/// fastest hash family signs with them.
pub fn wots_c_profiles() -> Vec<Case> {
    let mut cases = families!(
        one_time W256,
        one_time W256Balanced,
        one_time W256_192,
        one_time W256_256,
        keys W512,
        keys W1024,
        keys W2048,
    );
    cases.extend(one_time::<WotsC<wots_c::Blake3, wots_c::W512>>(
        "wots-c blake3 W512",
    ));
    cases.extend(one_time::<WotsC<wots_c::Blake3, wots_c::W1024>>(
        "wots-c blake3 W1024",
    ));
    cases.extend(one_time::<WotsC<wots_c::Blake3, wots_c::W2048>>(
        "wots-c blake3 W2048",
    ));
    cases
}

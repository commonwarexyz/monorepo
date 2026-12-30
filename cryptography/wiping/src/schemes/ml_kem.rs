//! Cases for ML-KEM.

use super::{
    callbacks::{Generator, Replay, Site},
    support::{Call, FIXED, Operation, catches, nothing, seed, zeros},
};
use crate::{
    cases::Case,
    scan::{Public, Secret},
};
use commonware_cryptography::{Kem as _, secret::GENERATOR_STACK};
use commonware_cryptography_ml_kem::{self as ml_kem, Ciphertext, EncapsulationKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng as _};
use zeroize::Zeroizing;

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

/// Returns the calls of the ML-KEM variants.
pub fn cases() -> Vec<Case> {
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

/// Returns a call that owns a generator whose key is the secret, so the argument is secret before
/// the call.
pub fn keyed_generator() -> Call {
    type V = ml_kem::native::MlKem768;

    fn keyed(secret: &Secret) -> ChaCha20Rng {
        ChaCha20Rng::from_seed(*seed(secret))
    }

    Call {
        name: "ml-kem-768 generate",
        // The generator moves from its box into the call, so the case keeps no copy of the key.
        setup: catches(
            false,
            |secret| Some(Box::new(keyed(secret))),
            |rng| V::generate(&mut *rng.take().unwrap()),
        ),
        public: Public::new(|secret| kem_key_from::<V>(&mut keyed(secret))),
    }
}

fn sites<V: ml_kem::Variant>(subject: &'static str) -> [Site; 2] {
    [
        Site::new(
            subject,
            "generate",
            GENERATOR_STACK,
            |_| (),
            |(), state| V::generate(&mut Generator::new(state)),
            Public::new(kem_key::<V>),
        ),
        Site::new(
            subject,
            "encapsulate",
            GENERATOR_STACK,
            with_fixed_key::<V>,
            |(_, ek), state| V::encapsulate(&mut Generator::new(state), ek),
            Public::new(kem_ciphertext::<V>),
        ),
    ]
}

/// Returns every call of ML-KEM that uses a callback.
pub fn callbacks() -> Vec<Site> {
    let mut sites = Vec::new();
    sites.extend(self::sites::<ml_kem::native::MlKem512>("ml-kem-512"));
    sites.extend(self::sites::<ml_kem::native::MlKem768>("ml-kem-768"));
    sites.extend(self::sites::<ml_kem::native::MlKem1024>("ml-kem-1024"));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        sites.extend(self::sites::<ml_kem::MlKem512>("aws-lc ml-kem-512"));
        sites.extend(self::sites::<ml_kem::MlKem768>("aws-lc ml-kem-768"));
        sites.extend(self::sites::<ml_kem::MlKem1024>("aws-lc ml-kem-1024"));
    }
    sites
}

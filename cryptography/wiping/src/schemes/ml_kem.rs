//! Cases for ML-KEM.

use super::{
    callbacks::{Generator, Replay, Site},
    support::{FIXED, Operation, nothing, seed, zeros},
};
use crate::{
    cases::Case,
    owners::{Cases, drops, moves},
    scan::{Public, Secret},
};
use commonware_cryptography::secret::GENERATOR_STACK;
use commonware_cryptography_ml_kem::{self as ml_kem, Ciphertext, EncapsulationKey};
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
    let (dk, ek) = V::generate(&mut Replay::new(secret));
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

/// Adds the cases that move and drop a decapsulation key.
fn owner<V: ml_kem::Variant>(cases: &mut Cases, subject: &'static str) {
    let key = Public::new(kem_key::<V>);
    let name = format!("{subject} decapsulation key");
    let make = moves(name.clone(), |secret| {
        let secret = Box::new(Zeroizing::new(*secret));
        move || V::generate(&mut Replay::new(&secret)).0
    });
    let last = drops(name, |secret| V::generate(&mut Replay::new(secret)).0);
    cases.moves.push(make.with_public(&key));
    cases.drops.push(last.with_public(&key));
}

/// Returns the cases that move and drop the keys of ML-KEM.
pub fn owners() -> Cases {
    let mut cases = Cases::default();
    owner::<ml_kem::native::MlKem512>(&mut cases, "ml-kem-512");
    owner::<ml_kem::native::MlKem768>(&mut cases, "ml-kem-768");
    owner::<ml_kem::native::MlKem1024>(&mut cases, "ml-kem-1024");
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        owner::<ml_kem::MlKem512>(&mut cases, "aws-lc ml-kem-512");
        owner::<ml_kem::MlKem768>(&mut cases, "aws-lc ml-kem-768");
        owner::<ml_kem::MlKem1024>(&mut cases, "aws-lc ml-kem-1024");
    }
    cases
}

fn sites<V: ml_kem::Variant>(subject: &'static str) -> [Site; 2] {
    [
        Site::new(
            subject,
            "generate",
            GENERATOR_STACK,
            |_| (),
            |(), state| V::generate(&mut Generator(state)),
            Public::new(kem_key::<V>),
        ),
        Site::new(
            subject,
            "encapsulate",
            GENERATOR_STACK,
            with_fixed_key::<V>,
            |(_, ek), state| V::encapsulate(&mut Generator(state), ek),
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

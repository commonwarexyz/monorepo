//! Cases for ML-DSA.

use super::{
    callbacks::{Copies, Generator, Replay, Sink, Site, Source},
    support::{Call, MESSAGE, NAMESPACE, Operation, catches, nothing, seed},
};
use crate::{
    cases::Case,
    owners::{self, Cases, drops, moves},
    scan::{Public, Secret},
};
use bytes::Bytes;
use commonware_codec::{ReadExt as _, Write as _};
use commonware_cryptography::{
    Signer as _,
    secret::{BUFFER_STACK, GENERATOR_STACK},
};
use commonware_cryptography_ml_dsa::{self as ml_dsa, PrivateKey};
use commonware_math::algebra::Random as _;
use zeroize::{Zeroizing, optimization_barrier};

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
            scrubbed: |(key, bytes)| key.write(&mut Copies(&mut bytes[..])),
            bare: |(key, bytes)| bare::write(key, &mut Copies(&mut bytes[..])),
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

/// Returns the calls of the ML-DSA variants.
pub fn cases() -> Vec<Case> {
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

/// Adds the cases that move a private key and drop its last clone.
fn owner<V: ml_dsa::Variant>(
    cases: &mut Cases,
    subject: &'static str,
    skips_heap: Option<&'static str>,
) {
    let key = Public::new(dsa_key::<V>);
    let name = format!("{subject} private key");
    let make = moves(name.clone(), |secret| {
        let secret = Box::new(Zeroizing::new(*secret));
        move || signing_key::<V>(&secret)
    });
    let last = drops(name, |secret| {
        let key = signing_key::<V>(secret);
        drop(key.clone());
        key
    });
    let finish = |case: owners::Case| match skips_heap {
        Some(reason) => case.with_public(&key).without_heap(reason),
        None => case.with_public(&key),
    };
    cases.moves.push(finish(make));
    cases.drops.push(finish(last));
}

/// Returns the cases that move and drop the keys of ML-DSA.
pub fn owners() -> Cases {
    use ml_dsa::fuzz::bare::{RustCrypto44, RustCrypto65, RustCrypto87};

    const MATRIX: Option<&str> =
        Some("the ml-dsa crate does not expose the public matrix it frees");
    let mut cases = Cases::default();
    owner::<ml_dsa::native::MlDsa44>(&mut cases, "ml-dsa-44", None);
    owner::<ml_dsa::native::MlDsa65>(&mut cases, "ml-dsa-65", None);
    owner::<ml_dsa::native::MlDsa87>(&mut cases, "ml-dsa-87", None);
    owner::<RustCrypto44>(&mut cases, "rustcrypto ml-dsa-44", MATRIX);
    owner::<RustCrypto65>(&mut cases, "rustcrypto ml-dsa-65", MATRIX);
    owner::<RustCrypto87>(&mut cases, "rustcrypto ml-dsa-87", MATRIX);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        owner::<ml_dsa::MlDsa44>(&mut cases, "aws-lc ml-dsa-44", None);
        owner::<ml_dsa::MlDsa65>(&mut cases, "aws-lc ml-dsa-65", None);
        owner::<ml_dsa::MlDsa87>(&mut cases, "aws-lc ml-dsa-87", None);
    }
    cases
}

fn sites<V: ml_dsa::Variant>(subject: &'static str) -> [Site; 3] {
    let key = Public::new(dsa_key::<V>);
    [
        Site::new(
            subject,
            "random",
            GENERATOR_STACK,
            |_| (),
            |(), state| PrivateKey::<V>::random(&mut Generator(state)),
            key.clone(),
        ),
        Site::new(
            subject,
            "read",
            BUFFER_STACK,
            |_| (),
            |(), state| PrivateKey::<V>::read(&mut Source { state, read: 0 }),
            key,
        ),
        Site::new(
            subject,
            "write",
            BUFFER_STACK,
            |secret| (signing_key::<V>(secret), Zeroizing::new([0u8; 32])),
            |(key, bytes), state| {
                key.write(&mut Sink {
                    state,
                    bytes: &mut bytes[..],
                });
            },
            nothing(),
        ),
    ]
}

/// Returns every call of ML-DSA that uses a callback.
pub fn callbacks() -> Vec<Site> {
    use ml_dsa::fuzz::bare::{RustCrypto44, RustCrypto65, RustCrypto87};

    let mut sites = Vec::new();
    sites.extend(self::sites::<ml_dsa::native::MlDsa44>("ml-dsa-44"));
    sites.extend(self::sites::<ml_dsa::native::MlDsa65>("ml-dsa-65"));
    sites.extend(self::sites::<ml_dsa::native::MlDsa87>("ml-dsa-87"));
    sites.extend(self::sites::<RustCrypto44>("rustcrypto ml-dsa-44"));
    sites.extend(self::sites::<RustCrypto65>("rustcrypto ml-dsa-65"));
    sites.extend(self::sites::<RustCrypto87>("rustcrypto ml-dsa-87"));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        sites.extend(self::sites::<ml_dsa::MlDsa44>("aws-lc ml-dsa-44"));
        sites.extend(self::sites::<ml_dsa::MlDsa65>("aws-lc ml-dsa-65"));
        sites.extend(self::sites::<ml_dsa::MlDsa87>("aws-lc ml-dsa-87"));
    }
    sites
}

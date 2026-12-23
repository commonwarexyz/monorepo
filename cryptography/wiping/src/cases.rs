//! The secret entry points of the workspace.
//!
//! Every function that wraps its work in [scrubbed](commonware_cryptography::secret::scrubbed)
//! belongs in this list.
//!
//! A case wipes an output in the place where the call returned it. Passing the output to a function
//! such as [drop] would move it and leave a copy in the frame of the case.

use crate::scan::{Secret, Setup};
use commonware_cryptography::{
    Digest, SecretHasher, Signer, Verifier, ed25519,
    transcript::{self, Transcript, Version},
};
use commonware_math::algebra::Random;
use commonware_utils::NZU64;
use rand_core::CryptoRng;
use std::hint::black_box;
use zeroize::{Zeroize as _, Zeroizing};

/// Messages that reach every kernel of a hasher, from one block to wide batches of chunks.
const MESSAGES: [usize; 5] = [64, 1024, 8 << 10, 64 << 10, (1 << 20) + 1];

/// Labels on both sides of the length that selects the larger scrub.
const LABELS: [&[u8]; 2] = [&[7; 1024], &[7; 9 << 10]];

fn message(secret: &Secret, len: usize) -> Zeroizing<Vec<u8>> {
    let mut message = Zeroizing::new(Vec::with_capacity(len));
    message.extend(secret.iter().cycle().take(len));
    message
}

/// Returns a transcript of `secret` on the heap, with a partial packet if `open`.
fn transcript<H: transcript::Hasher>(secret: &Secret, open: bool) -> Box<Transcript<H>> {
    let mut transcript = Box::new(Transcript::new(b"wiping", Version::V1));
    transcript.commit(&secret[..]);
    if open {
        transcript.append(&secret[..40]);
    }
    transcript
}

fn hash_secret<H: SecretHasher>(len: usize) -> Setup {
    Box::new(move |secret| {
        let message = message(secret, len);
        Box::new(move || {
            let mut digest = H::hash_secret(&[&message[..len / 3], &message[len / 3..]]);
            black_box(&mut digest);
            digest = H::Digest::EMPTY;
            black_box(&mut digest);
        })
    })
}

fn summarize<H: transcript::Hasher>(open: bool) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
        Box::new(move || {
            let mut summary = transcript.summarize();
            black_box(&mut summary);
            summary.zeroize();
        })
    })
}

fn fork<H: transcript::Hasher>(label: &'static [u8]) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, true);
        Box::new(move || {
            let mut fork = transcript.fork(label);
            black_box(&mut fork);
        })
    })
}

fn noise<H: transcript::Hasher>(label: &'static [u8]) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, true);
        Box::new(move || {
            let mut noise = transcript.noise(label);
            black_box(&mut noise);
        })
    })
}

fn resume<H: transcript::Hasher>() -> Setup {
    Box::new(move |secret| {
        let summary = Box::new(Zeroizing::new(transcript::<H>(secret, true).summarize()));
        Box::new(move || {
            let mut resumed = Transcript::<H>::resume(**summary, Version::V1);
            black_box(&mut resumed);
        })
    })
}

fn sample<H: transcript::Hasher>() -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, true);
        Box::new(move || {
            let mut sample = transcript.sample(b"label", NZU64!(u64::MAX));
            black_box(&mut sample);
            sample.zeroize();
        })
    })
}

fn shuffle<H: transcript::Hasher>() -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, true);
        let mut items = Zeroizing::new((0u8..64).collect::<Vec<_>>());
        Box::new(move || transcript.shuffle(b"label", &mut items))
    })
}

/// Signs and verifies without touching the message, so only the transcript can leave a secret.
#[derive(Clone)]
struct Constant {
    signature: ed25519::Signature,
    public_key: ed25519::PublicKey,
}

impl Constant {
    fn new() -> Self {
        let signer = ed25519::PrivateKey::from_seed(0);
        Self {
            signature: signer.sign(b"wiping", b"constant"),
            public_key: signer.public_key(),
        }
    }
}

impl Random for Constant {
    fn random(_: &mut impl CryptoRng) -> Self {
        Self::new()
    }
}

impl Signer for Constant {
    type Signature = ed25519::Signature;
    type PublicKey = ed25519::PublicKey;

    fn public_key(&self) -> Self::PublicKey {
        self.public_key.clone()
    }

    fn sign(&self, _: &[u8], _: &[u8]) -> Self::Signature {
        self.signature.clone()
    }
}

impl Verifier for Constant {
    type Signature = ed25519::Signature;

    fn verify(&self, _: &[u8], _: &[u8], signature: &Self::Signature) -> bool {
        *signature == self.signature
    }
}

fn sign<H: transcript::Hasher>() -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, true);
        let signer = Box::new(Constant::new());
        Box::new(move || {
            black_box(transcript.sign(&*signer));
        })
    })
}

fn verify<H: transcript::Hasher>() -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, true);
        let verifier = Box::new(Constant::new());
        Box::new(move || {
            assert!(transcript.verify(&*verifier, &verifier.signature));
        })
    })
}

/// A call to an entry point on one hasher.
pub struct Case {
    pub hasher: &'static str,
    pub call: String,
    pub setup: Setup,
}

fn hasher<H: SecretHasher>() -> Vec<(String, Setup)> {
    MESSAGES
        .map(|len| (format!("hash_secret {len}"), hash_secret::<H>(len)))
        .into()
}

fn transcripts<H: transcript::Hasher>() -> Vec<(String, Setup)> {
    let mut calls = hasher::<H>();
    calls.extend([
        ("summarize".into(), summarize::<H>(false)),
        ("summarize open".into(), summarize::<H>(true)),
        ("resume".into(), resume::<H>()),
        ("sample".into(), sample::<H>()),
        ("shuffle".into(), shuffle::<H>()),
        ("sign".into(), sign::<H>()),
        ("verify".into(), verify::<H>()),
    ]);
    for label in LABELS {
        calls.push((format!("fork {}", label.len()), fork::<H>(label)));
        calls.push((format!("noise {}", label.len()), noise::<H>(label)));
    }
    calls
}

/// Returns every scanned call.
pub fn all() -> Vec<Case> {
    use commonware_cryptography as external;
    use commonware_cryptography_blake3 as blake3;
    use commonware_cryptography_keccak as keccak;
    use commonware_cryptography_sha2 as sha2;

    [
        ("sha256", hasher::<sha2::Sha256>()),
        ("blake3", transcripts::<blake3::Blake3>()),
        ("sha3_256", transcripts::<keccak::Sha3_256>()),
        ("keccak256", transcripts::<keccak::Keccak256>()),
        ("external blake3", transcripts::<external::Blake3>()),
        ("external sha3_256", transcripts::<external::Sha3_256>()),
        ("external keccak256", transcripts::<external::Keccak256>()),
    ]
    .into_iter()
    .flat_map(|(hasher, calls)| {
        calls.into_iter().map(move |(call, setup)| Case {
            hasher,
            call,
            setup,
        })
    })
    .collect()
}

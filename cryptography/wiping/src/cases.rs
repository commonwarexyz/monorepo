//! The secret entry points of the hashers and of transcripts.
//!
//! Every function that wraps its work in [scrubbed](commonware_cryptography::secret::scrubbed)
//! belongs in this list or in one of those in [schemes](crate::schemes).
//!
//! Each case also needs the call without its scrub, to show that it leaves something without one. A
//! hasher supplies the size of its scrub, so [Bare] can replace it. A call with a constant size
//! cannot do that. Its crate keeps the work in an unscrubbed function and exports that function
//! under a test feature such as `fuzz`. The shipped call then has no branch that turns the scrub
//! off.
//!
//! A case wipes an output in the place where the call returned it. Passing the output to a function
//! such as [drop] would move it and leave a copy in the frame of the case.

use crate::{
    scan::{Public, Secret, Setup, stream},
    wrap::{Bare, Wrap},
};
use commonware_codec::varint::MAX_U64_VARINT_SIZE;
use commonware_cryptography::{
    Digest, SecretHasher, Signer, Verifier, ed25519,
    secret::{MAX_UPDATE, scrubbed},
    transcript::{self, Transcript, Version},
};
use commonware_math::algebra::Random;
use commonware_utils::NZU64;
use rand_core::{CryptoRng, Rng as _};
use std::{hint::black_box, sync::Arc};
use zeroize::{Zeroize as _, Zeroizing};

/// Length from which a case costs much, because a scan repeats it for every secret and pass.
const LONG: usize = MAX_UPDATE;

/// Message lengths on both sides of every length that selects another scrub or another kernel.
const MESSAGES: [usize; 9] = [
    64,
    1024,
    1025,
    32 << 10,
    (32 << 10) + 1,
    64 << 10,
    (64 << 10) + 1,
    LONG,
    LONG + 1,
];

/// Labels of the longest length for the smaller scrub, and of a length that takes two updates.
const LABELS: [&[u8]; 2] = [&[7; 1024], &[7; LONG + 1]];

/// Namespace lengths.
///
/// A new transcript absorbs a tag of one byte, the namespace and its encoded length. For the first
/// three these are 66, 137 and 1,024 bytes. The first two cross the end of a BLAKE3 block and of a
/// SHA-3 block, and the third fills a BLAKE3 chunk. The last two need the largest scrub.
const NAMESPACES: [usize; 5] = [64, 134, 1021, 64 << 10, LONG];

/// Bytes that a [transcript] has absorbed before its open packet: a tag, a namespace, the secret
/// and the length of the two packets.
const ABSORBED: usize = 1 + NAMESPACE.len() + 1 + size_of::<Secret>() + 1;

const NAMESPACE: &[u8] = b"wiping";

/// Length of an open packet whose length completes a SHA-3 block when the packet is closed.
const FILLS_BLOCK: usize = 135 - ABSORBED;

/// Length of an open packet whose length starts another BLAKE3 chunk when the packet is closed.
const FILLS_CHUNK: usize = 1023 - ABSORBED;

/// Expands `secret` to `len` bytes.
fn message(secret: &Secret, len: usize) -> Zeroizing<Vec<u8>> {
    let mut message = Zeroizing::new(Vec::with_capacity(len));
    message.extend(stream(u64::from_le_bytes(*secret.first_chunk().unwrap())).take(len));
    message
}

/// Returns a transcript of `secret` on the heap, with an open packet of `open` bytes.
fn transcript<H: transcript::Hasher>(secret: &Secret, open: usize) -> Box<Transcript<H>> {
    let mut transcript = Box::new(Transcript::new(NAMESPACE, Version::V1));
    transcript.commit(&secret[..]);
    transcript.append(&message(secret, open)[..]);
    transcript
}

/// Hashes a message in two parts, of which the first has `split` bytes.
fn hash_secret<H: SecretHasher>(len: usize, split: usize) -> Setup {
    Box::new(move |secret| {
        let message = message(secret, len);
        Box::new(move || {
            let mut digest = H::hash_secret(&[&message[..split], &message[split..]]);
            black_box(&mut digest);
            digest = H::Digest::EMPTY;
            black_box(&mut digest);
        })
    })
}

fn new<H: transcript::Hasher>(len: usize) -> Setup {
    Box::new(move |secret| {
        let namespace = message(secret, len);
        Box::new(move || {
            let mut transcript = Transcript::<H>::new(&namespace, Version::V1);
            black_box(&mut transcript);
        })
    })
}

fn summarize<H: transcript::Hasher>(open: usize) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
        Box::new(move || {
            let mut summary = transcript.summarize();
            black_box(&mut summary);
            summary.zeroize();
        })
    })
}

fn fork<H: transcript::Hasher>(open: usize, label: &'static [u8]) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
        Box::new(move || {
            let mut fork = transcript.fork(label);
            black_box(&mut fork);
        })
    })
}

fn noise<H: transcript::Hasher>(open: usize, label: &'static [u8]) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
        Box::new(move || {
            let mut noise = transcript.noise(label);
            black_box(&mut noise);
        })
    })
}

/// Commits a secret packet the way that [Transcript] documents.
fn commit<H: transcript::Hasher>(len: usize) -> Setup {
    Box::new(move |secret| {
        let mut transcript = transcript::<H>(secret, 0);
        let packet = message(secret, len);
        Box::new(move || {
            scrubbed(H::stack(len + LENGTH), |_| {
                transcript.commit(&packet[..]);
            });
        })
    })
}

/// Reads a secret from a noise stream the way that [Transcript] documents.
fn read<H: transcript::Hasher>(len: usize) -> Setup {
    Box::new(move |secret| {
        let mut noise = Box::new(transcript::<H>(secret, 0).noise(b"label"));
        let mut output = Zeroizing::new(vec![0; len]);
        Box::new(move || scrubbed(H::label_stack(0), |_| noise.fill_bytes(&mut output)))
    })
}

fn resume<H: transcript::Hasher>() -> Setup {
    Box::new(move |secret| {
        let summary = Box::new(Zeroizing::new(transcript::<H>(secret, 0).summarize()));
        Box::new(move || {
            let mut resumed = Transcript::<H>::resume(&summary, Version::V1);
            black_box(&mut resumed);
        })
    })
}

fn sample<H: transcript::Hasher>(open: usize) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
        Box::new(move || {
            let mut sample = transcript.sample(b"label", NZU64!(u64::MAX));
            black_box(&mut sample);
            sample.zeroize();
        })
    })
}

fn shuffle<H: transcript::Hasher>(open: usize) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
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

fn sign<H: transcript::Hasher>(open: usize) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
        let signer = Box::new(Constant::new());
        Box::new(move || {
            black_box(transcript.sign(&*signer));
        })
    })
}

fn verify<H: transcript::Hasher>(open: usize) -> Setup {
    Box::new(move |secret| {
        let transcript = transcript::<H>(secret, open);
        let verifier = Box::new(Constant::new());
        Box::new(move || {
            assert!(transcript.verify(&*verifier, &verifier.signature));
        })
    })
}

/// Longest encoding of the length of a packet.
const LENGTH: usize = MAX_U64_VARINT_SIZE;

/// The scrub of a call, by the method of the hasher that sizes it.
pub struct Scrub {
    pub method: String,
    pub size: usize,
}

fn stack<H: SecretHasher>(len: usize) -> Scrub {
    Scrub {
        method: format!("stack({len})"),
        size: H::stack(len).size(),
    }
}

fn label_stack<H: transcript::Hasher>(len: usize) -> Scrub {
    Scrub {
        method: format!("label_stack({len})"),
        size: H::label_stack(len).size(),
    }
}

/// A call to an entry point of one implementation.
pub struct Case {
    pub subject: &'static str,
    pub call: String,
    /// Every scrub of the call, in order. A size that repeats appears once.
    pub scrubs: Vec<Scrub>,
    pub scrubbed: Setup,
    /// The same call without the scrub.
    pub bare: Setup,
    /// Values that are public although they depend on the secret, which the checks do not count.
    pub public: Arc<Public>,
    /// Why the call may leave nothing even without its scrub. The check of the scrub is then
    /// vacuous.
    pub leaves_nothing: Option<&'static str>,
}

type Call = (String, Scrub, Setup);

/// Returns the longest message to test with `H`.
///
/// A hasher that uses the same stack for every length needs no [LONG] input.
fn longest<H: SecretHasher>() -> usize {
    if H::stack(LONG).size() > H::stack(1).size() {
        usize::MAX
    } else {
        LONG - 1
    }
}

fn hasher<H: SecretHasher>(longest: usize) -> Vec<Call> {
    let mut calls = Vec::new();
    for len in MESSAGES.into_iter().filter(|len| *len <= longest) {
        calls.push((
            format!("hash_secret {len}"),
            stack::<H>(len),
            hash_secret::<H>(len, 0),
        ));
    }
    for len in [1024, 64 << 10] {
        calls.push((
            format!("hash_secret {len} split"),
            stack::<H>(len),
            hash_secret::<H>(len, len / 3),
        ));
    }
    calls
}

fn transcripts<H: transcript::Hasher>(longest: usize) -> Vec<Call> {
    let mut calls = hasher::<H>(longest);
    for len in NAMESPACES.into_iter().filter(|len| *len <= longest) {
        calls.push((
            format!("new {len}"),
            stack::<H>(1 + len + LENGTH),
            new::<H>(len),
        ));
    }
    for len in [64, 1024, 64 << 10] {
        calls.push((
            format!("wrapped commit {len}"),
            stack::<H>(len + LENGTH),
            commit::<H>(len),
        ));
    }
    for len in [32, 1024, 64 << 10] {
        calls.push((
            format!("wrapped read {len}"),
            label_stack::<H>(0),
            read::<H>(len),
        ));
    }
    calls.extend([
        ("resume".into(), stack::<H>(33), resume::<H>()),
        ("summarize".into(), stack::<H>(0), summarize::<H>(0)),
        ("sign".into(), stack::<H>(LENGTH), sign::<H>(FILLS_BLOCK)),
        (
            "verify".into(),
            stack::<H>(LENGTH),
            verify::<H>(FILLS_BLOCK),
        ),
        (
            "sample".into(),
            label_stack::<H>(5),
            sample::<H>(FILLS_BLOCK),
        ),
        (
            "shuffle".into(),
            label_stack::<H>(5),
            shuffle::<H>(FILLS_BLOCK),
        ),
    ]);
    for (open, labels) in [(FILLS_BLOCK, &LABELS[..]), (FILLS_CHUNK, &LABELS[..1])] {
        calls.push((
            format!("summarize, {open} open"),
            stack::<H>(LENGTH),
            summarize::<H>(open),
        ));
        for label in labels {
            let len = label.len();
            calls.push((
                format!("fork {len}, {open} open"),
                label_stack::<H>(len),
                fork::<H>(open, label),
            ));
            calls.push((
                format!("noise {len}, {open} open"),
                label_stack::<H>(len),
                noise::<H>(open, label),
            ));
        }
    }
    calls
}

/// Returns the calls that hash a secret or use a transcript.
pub fn hashers() -> Vec<Case> {
    use commonware_cryptography as external;
    use commonware_cryptography_blake3 as blake3;
    use commonware_cryptography_keccak as keccak;
    use commonware_cryptography_sha2 as sha2;

    macro_rules! calls {
        ($list:ident, $hasher:ty) => {
            (
                $list::<$hasher>(longest::<$hasher>()),
                $list::<Wrap<$hasher, Bare>>(longest::<$hasher>()),
            )
        };
    }
    // No output of these calls is public.
    let public = Public::new(|_| Vec::new());
    [
        ("sha256", calls!(hasher, sha2::Sha256)),
        ("blake3", calls!(transcripts, blake3::Blake3)),
        ("sha3_256", calls!(transcripts, keccak::Sha3_256)),
        ("keccak256", calls!(transcripts, keccak::Keccak256)),
        ("external blake3", calls!(transcripts, external::Blake3)),
        ("external sha3_256", calls!(transcripts, external::Sha3_256)),
        (
            "external keccak256",
            calls!(transcripts, external::Keccak256),
        ),
    ]
    .into_iter()
    .flat_map(|(subject, (scrubbed, bare))| {
        let public = public.clone();
        scrubbed
            .into_iter()
            .zip(bare)
            .map(move |((call, scrub, scrubbed), (same, _, bare))| {
                assert_eq!(call, same);
                Case {
                    subject,
                    call,
                    scrubs: vec![scrub],
                    scrubbed,
                    bare,
                    public: public.clone(),
                    leaves_nothing: None,
                }
            })
    })
    .collect()
}

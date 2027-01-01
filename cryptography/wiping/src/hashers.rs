//! Hashes secrets with every secret hasher, and runs every operation of a transcript.
//!
//! The buffers that a snapshot is computed in live on the stack. Only the case for extendable
//! output reads it.

use crate::{
    handshake::below,
    owners::{assert_clean, case},
    recorder::freed,
    residue::{Seed, bytes, nothing},
};
use commonware_codec::Encode as _;
use commonware_cryptography::{
    self as external, Hasher, SecretHasher,
    blake3::{XofReader, XofRng},
    bls12381::{
        primitives::{
            ops,
            variant::{MinPk, MinSig, Variant},
        },
        tle::{self, Block},
    },
    transcript::{self, Transcript, Version},
};
use commonware_cryptography_blake3 as blake3;
use commonware_cryptography_keccak as keccak;
use commonware_cryptography_sha2 as sha2;
use commonware_parallel::Strategy;
use commonware_utils::{NZU64, TestRng};
use rand_core::{CryptoRng, Rng as _};
use std::{cell::Cell, collections::HashSet, hint::black_box};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Runs a check for every transcript hasher.
macro_rules! transcript_hashers {
    ($check:ident) => {
        $check::<blake3::Blake3>("blake3");
        $check::<keccak::Sha3_256>("sha3_256");
        $check::<keccak::Keccak256>("keccak256");
        $check::<external::Blake3>("external blake3");
        $check::<external::Sha3_256>("external sha3_256");
        $check::<external::Keccak256>("external keccak256");
    };
}

/// Checks a hash of a secret, and a state that holds part of a block and gave a snapshot.
fn hasher<H: SecretHasher>(name: &'static str) {
    assert_clean([
        case(name, nothing, |seed| {
            let secret = bytes(seed);
            black_box(H::hash_secret(&[&secret[..], &secret[..7]]));
        }),
        case(name, nothing, |seed| {
            let mut state = external::Secret::new(H::default());
            state.expose_mut(|state| {
                state.update(&bytes(seed)[..]).update(b"partial");
                black_box(state.snapshot());
            });
            state
        }),
    ]);
}

#[test]
fn hashers_wipe_their_state() {
    hasher::<sha2::Sha256>("sha256");
    hasher::<sha2::Sha512>("sha512");
    transcript_hashers!(hasher);
}

/// Extendable output does not go through buffers that nothing wipes. A backend has such buffers for
/// several blocks, and one of them holds the last block of the secret.
///
/// The compression function itself can leave a block. It does so where it keeps its vectors in memory.
/// So the secret is compared with what a digest leaves, and the output with what one block of it leaves.
#[test]
fn extendable_output_leaves_no_more_than_one_block_does() {
    /// Returns how many words of a value a run leaves on the stack, at any position.
    fn left(value: &[u8], run: impl FnOnce()) -> usize {
        let stack = below(1 << 15, run);
        let held: HashSet<_> = stack.windows(4).collect();
        let words = value.as_chunks::<4>().0.iter();
        words.filter(|word| held.contains(&word[..])).count()
    }

    let secret = bytes(Seed::new(0));
    let mut hasher = blake3::Hasher::new();
    hasher.update(&secret[..]);
    let mut state = blake3::Blake3::default();
    state.update(&secret[..]);
    let digest = left(&secret[..], || {
        black_box(state.snapshot());
    });

    // The output goes to the heap, where the count does not see it.
    let counts = |size| {
        let mut output = vec![0; size];
        hasher.snapshot_xof(&mut output);
        let mut again = vec![0; size];
        [&secret[..], &output].map(|value| left(value, || hasher.snapshot_xof(&mut again)))
    };
    let [_, block] = counts(64);
    for size in [32, 64, 500, 512, 1024, 4096] {
        let [secret, output] = counts(size);
        assert!(
            secret <= digest && output <= block,
            "{secret} words of the secret and {output} of the output for {size} bytes"
        );
    }
}

/// Returns a transcript of the secret with an open packet.
fn open<H: transcript::Hasher>(seed: Seed) -> Transcript<H> {
    let mut transcript = Transcript::new(b"wiping", Version::V1);
    let secret = bytes(seed);
    transcript.commit(&secret[..]);
    transcript.append(&secret[..24]);
    transcript
}

/// Checks what every operation of a transcript returns and frees.
fn operations<H: transcript::Hasher>(name: &'static str) {
    assert_clean([
        case(name, nothing, |seed| {
            Transcript::<H>::new(&bytes(seed)[..], Version::V1)
        }),
        case(name, nothing, open::<H>),
        case(name, nothing, |seed| open::<H>(seed).fork(b"label")),
        case(name, nothing, |seed| {
            Transcript::<H>::resume(open::<H>(seed).summarize(), Version::V1)
        }),
        case(name, nothing, |seed| {
            // A short read leaves part of a block in the stream.
            let mut noise = open::<H>(seed).noise(b"label");
            noise.fill_bytes(&mut [0; 24]);
            noise
        }),
        case(name, nothing, |seed| {
            let transcript = open::<H>(seed);
            black_box(transcript.sample(b"label", NZU64!(u64::MAX)));
            let mut items = Zeroizing::new([0u8, 1, 2, 3, 4, 5, 6, 7]);
            transcript.shuffle(b"label", &mut items[..]);
        }),
    ]);
}

#[test]
fn transcripts_wipe_their_state() {
    transcript_hashers!(operations);
}

thread_local! {
    /// Where the last call to a [Probe] or a [HeapReader] found its state.
    static PLACE: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Records the address of the state that a call works on.
fn record<T>(state: &T) {
    PLACE.set(Some((&raw const *state).addr()));
}

/// Size of the heap block of a [Probe] or a [HeapReader]. No other block of their cases has it.
const OWNED: usize = 77;

/// A BLAKE3 hasher that keeps its last input in a heap block, which its destructor clears.
#[derive(Clone, Zeroize)]
struct Probe(external::Blake3, Zeroizing<Vec<u8>>);

impl Default for Probe {
    fn default() -> Self {
        Self(external::Blake3::default(), Zeroizing::new(vec![0; OWNED]))
    }
}

impl Hasher for Probe {
    type Digest = external::blake3::Digest;

    fn hash(parts: &[&[u8]]) -> Self::Digest {
        external::Blake3::hash(parts)
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        external::Blake3::hash_pair(left, right, strategy)
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        let len = bytes.len().min(self.1.len());
        self.1[..len].copy_from_slice(&bytes[..len]);
        self
    }

    fn finalize(self) -> (Self, Self::Digest) {
        (Self::default(), self.0.finalize().1)
    }
}

impl SecretHasher for Probe {
    fn snapshot(&self) -> Self::Digest {
        record(self);
        self.0.snapshot()
    }
}

impl transcript::Hasher for Probe {
    fn derive(&mut self, tag: u8, parent: &[u8; 32]) {
        record(self);
        self.0.derive(tag, parent);
    }

    fn noise(
        tag: u8,
        parent: &[u8; 32],
        label: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        <external::Blake3 as transcript::Hasher>::noise(tag, parent, label)
    }
}

/// A reader that repeats its key, which it keeps in a heap block.
struct HeapReader(Zeroizing<Vec<u8>>);

impl XofReader for HeapReader {
    fn fill(&mut self, dest: &mut [u8]) {
        record(self);
        dest.copy_from_slice(&self.0[..dest.len()]);
    }
}

/// Returns a stream that repeats the secret.
fn stream(seed: Seed) -> XofRng<HeapReader> {
    XofRng::new(HeapReader(Zeroizing::new(vec![0; OWNED])), |reader| {
        record(reader);
        reader.0[..64].copy_from_slice(&bytes(seed)[..]);
    })
}

/// Returns a transcript whose hasher holds the secret in its heap block.
fn probe(seed: Seed) -> Transcript<Probe> {
    let mut transcript = Transcript::new(b"wiping", Version::V1);
    transcript.append(&bytes(seed)[..]);
    transcript
}

/// Dropping a transcript or a stream must run the destructor of what it holds. A destructor that is
/// skipped leaks the block, which leaves no residue, so the block must also be freed once.
#[test]
fn transcripts_and_streams_drop_their_state() {
    assert_clean([
        case("Probe", nothing, probe),
        case("HeapReader", nothing, stream),
    ]);

    fn owned(run: impl FnOnce() + Send) -> Vec<Vec<u8>> {
        let mut blocks = freed(run);
        blocks.retain(|block| block.len() == OWNED);
        blocks
    }
    let wiped = [vec![0; OWNED]];
    assert_eq!(owned(|| drop(probe(TestRng::new(0)))), wiped);
    assert_eq!(owned(|| drop(stream(TestRng::new(0)))), wiped);
}

/// A state that is keyed elsewhere and then moved leaves a copy on the stack, where [case] does not
/// look. The state must therefore be keyed in the place where later calls find it.
#[test]
fn transcripts_and_streams_are_keyed_in_place() {
    let parent = Transcript::<Probe>::new(b"wiping", Version::V1);
    let resumed = Transcript::<Probe>::resume(parent.summarize(), Version::V1);
    let keyed = PLACE.take();
    resumed.summarize();
    assert_eq!(PLACE.take(), keyed);

    let fork = parent.fork(b"label");
    let keyed = PLACE.take();
    fork.summarize();
    assert_eq!(PLACE.take(), keyed);

    let mut stream = stream(TestRng::new(0));
    let keyed = PLACE.take();
    stream.fill_bytes(&mut [0; 24]);
    assert_eq!(PLACE.take(), keyed);
}

/// Encrypts a secret block under a fixed key. Returns the ciphertext with the signature that
/// opens it.
fn encrypted<V: Variant>(mut seed: Seed) -> (tle::Ciphertext<V>, V::Signature) {
    const TARGET: &[u8] = b"target";
    let (private, public) = ops::keypair::<_, V>(&mut TestRng::new(0));
    let mut message = Zeroizing::new([0; 32]);
    seed.fill_bytes(&mut message[..]);
    let ciphertext = tle::encrypt::<_, V>(
        &mut seed,
        public,
        (b"wiping", TARGET),
        &Block::new(*message),
    )
    .unwrap();
    let signature = ops::sign_message::<V>(&private, b"wiping", TARGET);
    (ciphertext, signature)
}

/// Checks a message that decrypts and a ciphertext that is rejected.
fn timelock<V: Variant>() {
    fn public<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
        vec![encrypted::<V>(seed).0.encode().to_vec()]
    }

    assert_clean([
        case("encrypt and decrypt", public::<V>, |seed| {
            let (ciphertext, signature) = encrypted::<V>(seed);
            let mut message = tle::decrypt(&signature, &ciphertext).unwrap();
            message.zeroize();
        }),
        case("failed decrypt", public::<V>, |seed| {
            let (mut ciphertext, signature) = encrypted::<V>(seed);
            ciphertext.w = Block::new([0; 32]);
            assert!(tle::decrypt(&signature, &ciphertext).is_none());
        }),
    ]);
}

#[test]
fn timelock_wipes_its_buffers() {
    timelock::<MinPk>();
    timelock::<MinSig>();
}

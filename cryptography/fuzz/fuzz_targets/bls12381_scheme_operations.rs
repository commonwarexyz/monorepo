#![no_main]

//! Runs one operation on the public API of the BLS12-381 signature scheme
//! (`bls12381::{PrivateKey, PublicKey, Signature}`, the min-pk variant) and checks it against
//! what the scheme promises:
//! - a signature verifies under its key, namespace and message, and signing is deterministic;
//! - a BLS signature is unique: for a key and a payload, the one signature the key makes is the
//!   only one that verifies. So a changed signature, public key, namespace or message verifies
//!   exactly when it decodes to the honest value;
//! - the identity elements, which only the conversions from group elements build, never decode
//!   and never verify, alone or in a batch;
//! - batch verification accepts exactly when the batch is not empty and every entry verifies
//!   alone, whatever shape the strategy cuts the batch into;
//! - keys and signatures decode back to themselves and convert to and from their group
//!   elements, a private key never shows its bytes, and ordering, equality, hashing and
//!   formatting follow the encoding;
//! - the `Arbitrary` values are valid keys and signatures.
//!
//! The target is pure computation. The batch runs on the sequential strategy and on a
//! one-worker pool whose explorer cuts it as a multi-core verifier does.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode, FixedSize as _};
use commonware_cryptography::{
    BatchEntry, BatchVerifier, Signer as _, Verifier as _,
    bls12381::{
        PrivateKey, PublicKey, Signature,
        primitives::{
            group::{G1, G2, Private},
            ops::compute_public,
            variant::MinPk,
        },
    },
};
use commonware_formatting::hex;
use commonware_math::algebra::{Additive as _, Random as _};
use commonware_parallel::{
    Rayon, Sequential, Strategy,
    mocks::{self, Explorer},
};
use commonware_utils::{Array, FuzzRng, NZUsize};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    sync::LazyLock,
};

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_BLS12381_SCHEME_OPERATIONS_FUZZ";

const MAX_BATCH: usize = 4;
const MAX_NAMESPACE_LEN: usize = 16;
const MAX_MESSAGE_LEN: usize = 64;
const MAX_EDITS: usize = 4;

/// Bytes handed to the `Arbitrary` implementations: a seed, a length and a message.
const MAX_ARBITRARY_LEN: usize = 96;

const SEED_LEN: usize = 32;

/// Bytes the operation is drawn from: the largest operation, a full batch, takes about 410. A
/// longer input is cut to this length.
const STREAM_LEN: usize = 512;

const PLANNED_TASKS: usize = 4;

/// A one-worker pool that plans for several tasks, built once. The explorer on it cuts a batch
/// into shards as a multi-core verifier does, and runs them one after another.
static POOL: LazyLock<Rayon> = LazyLock::new(|| mocks::inline(NZUsize!(PLANNED_TASKS)));

/// Sets the byte at `index` (modulo the length) to `value`.
#[derive(Arbitrary, Clone, Copy, Debug)]
struct Edit {
    index: u16,
    value: u8,
}

impl Edit {
    fn apply(&self, bytes: &mut [u8]) {
        let at = usize::from(self.index) % bytes.len();
        bytes[at] = self.value;
    }
}

#[derive(Clone, Copy, Debug)]
enum KeySource {
    Decode,
    Random,
    FromSeed,
    FromPrivate,
}

#[derive(Clone, Debug)]
enum Change {
    Signature(Vec<Edit>),
    PublicKey(Vec<Edit>),
    /// Verifies under the key whose seed is the signer's plus this offset: 0 is the signer.
    Key(u8),
    /// The signature of the key whose seed is the signer's plus this offset, over the same
    /// payload: 0 is the signer.
    Signer(u8),
    /// Moves one byte across the boundary between namespace and message.
    ShiftNamespace,
    /// Replaces the public key, the signature or both with the identity element.
    Identity {
        public: bool,
        signature: bool,
    },
}

/// A signature to verify. Keys are made from one-byte seeds.
#[derive(Clone, Debug)]
struct Entry {
    key: u8,
    namespace: Vec<u8>,
    message: Vec<u8>,
    change: Option<Change>,
}

#[derive(Debug)]
enum Op {
    Sign {
        key: u8,
        namespace: Vec<u8>,
        message: Vec<u8>,
    },
    Tamper(Entry),
    Batch {
        entries: Vec<Entry>,
        /// Seeds the batch weights and the shape the explorer cuts the batch into.
        seed: u64,
    },
    Keygen {
        source: KeySource,
        seed: [u8; SEED_LEN],
    },
    Compare {
        a: u8,
        b: u8,
        message: Vec<u8>,
    },
    Arbitrary {
        bytes: Vec<u8>,
    },
}

#[derive(Debug)]
struct FuzzInput {
    op: Op,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    (0..len).map(|_| u.arbitrary()).collect()
}

fn bounded<'a, T: Arbitrary<'a>>(
    u: &mut Unstructured<'a>,
    min: usize,
    max: usize,
) -> arbitrary::Result<Vec<T>> {
    let len = u.int_in_range(min..=max)?;
    (0..len).map(|_| u.arbitrary()).collect()
}

// The variant selectors below take one byte, so short inputs reach every variant.

impl<'a> Arbitrary<'a> for KeySource {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=3)? {
            0 => Self::Decode,
            1 => Self::Random,
            2 => Self::FromSeed,
            _ => Self::FromPrivate,
        })
    }
}

impl<'a> Arbitrary<'a> for Change {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=5)? {
            0 => Self::Signature(bounded(u, 1, MAX_EDITS)?),
            1 => Self::PublicKey(bounded(u, 1, MAX_EDITS)?),
            2 => Self::Key(u.arbitrary()?),
            3 => Self::Signer(u.arbitrary()?),
            4 => Self::ShiftNamespace,
            _ => {
                let (public, signature) = match u.int_in_range(0..=2)? {
                    0 => (true, false),
                    1 => (false, true),
                    _ => (true, true),
                };
                Self::Identity { public, signature }
            }
        })
    }
}

impl<'a> Arbitrary<'a> for Entry {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            key: u.arbitrary()?,
            namespace: bounded_bytes(u, MAX_NAMESPACE_LEN)?,
            message: bounded_bytes(u, MAX_MESSAGE_LEN)?,
            change: u.arbitrary()?,
        })
    }
}

impl<'a> Arbitrary<'a> for Op {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=5)? {
            0 => Self::Sign {
                key: u.arbitrary()?,
                namespace: bounded_bytes(u, MAX_NAMESPACE_LEN)?,
                message: bounded_bytes(u, MAX_MESSAGE_LEN)?,
            },
            1 => Self::Tamper(u.arbitrary()?),
            2 => Self::Batch {
                entries: bounded(u, 0, MAX_BATCH)?,
                seed: u.arbitrary()?,
            },
            3 => Self::Keygen {
                source: u.arbitrary()?,
                seed: u.arbitrary()?,
            },
            4 => Self::Compare {
                a: u.arbitrary()?,
                b: u.arbitrary()?,
                message: bounded_bytes(u, MAX_MESSAGE_LEN)?,
            },
            _ => Self::Arbitrary {
                bytes: bounded_bytes(u, MAX_ARBITRARY_LEN)?,
            },
        })
    }
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The input is the start of the bytes the operation is drawn from. A short input is
        // extended by `FuzzRng` from its own bytes, so it still draws a whole operation.
        let mut stream = u.bytes(u.len().min(STREAM_LEN))?.to_vec();
        if stream.len() < STREAM_LEN {
            let mut tail = vec![0u8; STREAM_LEN - stream.len()];
            FuzzRng::new(stream.clone()).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        Ok(Self {
            op: Unstructured::new(&stream).arbitrary()?,
        })
    }
}

/// A key and its public key.
struct Key {
    private: PrivateKey,
    public: PublicKey,
}

impl Key {
    /// Checks the encoding, conversions and formatting of a key and of its public key.
    fn new(private: PrivateKey) -> Self {
        let encoded = private.encode();
        assert_eq!(encoded.len(), PrivateKey::SIZE);
        let decoded = PrivateKey::decode(encoded.clone()).expect("an encoded key decodes");
        assert_eq!(
            decoded, private,
            "a private key changed through its encoding"
        );
        let scalar = Private::decode(encoded.clone()).expect("a key is a scalar");
        assert_eq!(PrivateKey::from(scalar.clone()), private);
        check_private_key_hidden(&private, &encoded);

        let public = private.public_key();
        assert_eq!(PublicKey::from(private.clone()), public);
        assert_eq!(
            PublicKey::from(compute_public::<MinPk>(&scalar)),
            public,
            "a public key is not its scalar times the generator"
        );
        let element: &G1 = public.as_ref();
        assert_eq!(PublicKey::from(*element), public);
        check_array(&public);
        Self { private, public }
    }

    /// A key without the checks of `new`, which keygen, sign and the `Arbitrary` values run.
    fn from_seed(seed: u8) -> Self {
        let private = PrivateKey::from_seed(u64::from(seed));
        let public = private.public_key();
        Self { private, public }
    }
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Formatting a private key shows neither its hex nor its bytes.
fn check_private_key_hidden(key: &PrivateKey, encoded: &[u8]) {
    let secret_hex = hex(encoded);
    let secret_bytes = format!("{encoded:?}");
    for shown in [format!("{key}"), format!("{key:?}")] {
        assert!(
            !shown.contains(&secret_hex) && !shown.contains(&secret_bytes),
            "formatting a private key shows its bytes"
        );
    }
}

/// An array type decodes back to itself, and its views and formatting are its encoding.
fn check_array<T: Array>(value: &T) {
    let encoded = value.encode();
    let decoded = T::decode(encoded.clone()).expect("an encoded value decodes");
    assert_eq!(&decoded, value, "a value changed through its encoding");
    assert_eq!(hash_of(&decoded), hash_of(value), "equal values hash apart");
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(value.as_ref(), encoded.as_ref());
    assert_eq!(&value[..], encoded.as_ref());
    assert_eq!(format!("{value}"), hex(&encoded));
    assert_eq!(format!("{value:?}"), hex(&encoded));
}

/// Ordering and equality of two values follow their encodings, and equal values hash equally.
fn check_order<T: Array>(x: &T, y: &T) {
    let order = x.encode().as_ref().cmp(y.encode().as_ref());
    assert_eq!(x.cmp(y), order, "ordering differs from the encoding order");
    assert_eq!(x.partial_cmp(y), Some(order));
    assert_eq!(x == y, order.is_eq());
    if x == y {
        assert_eq!(hash_of(x), hash_of(y), "equal values hash apart");
    }
}

/// Signs and checks that the signature verifies.
fn sign(key: &Key, namespace: &[u8], message: &[u8]) -> Signature {
    let signature = key.private.sign(namespace, message);
    assert!(
        key.public.verify(namespace, message, &signature),
        "a signature does not verify under its key"
    );
    signature
}

/// What one batch entry holds, and whether it verifies alone.
struct Verified {
    namespace: Vec<u8>,
    message: Vec<u8>,
    public: PublicKey,
    signature: Signature,
    valid: bool,
}

/// Signs the entry, applies its change, and verifies the result alone. A changed value that
/// does not decode is skipped. The expected verdict comes from uniqueness: the changed triple
/// verifies exactly when it still holds the honest key and signature over the honest payload.
fn verify_entry(entry: Entry) -> Option<Verified> {
    let Entry {
        key: seed,
        mut namespace,
        mut message,
        change,
    } = entry;
    let key = Key::from_seed(seed);
    let honest = sign(&key, &namespace, &message);
    let mut public = key.public.clone();
    let mut signature = honest.clone();
    let mut same_payload = true;
    match change {
        None => {}
        Some(Change::Signature(edits)) => {
            let mut bytes = signature.encode().to_vec();
            for edit in edits {
                edit.apply(&mut bytes);
            }
            signature = decode_changed::<Signature>(&bytes)?;
        }
        Some(Change::PublicKey(edits)) => {
            let mut bytes = public.encode().to_vec();
            for edit in edits {
                edit.apply(&mut bytes);
            }
            public = decode_changed::<PublicKey>(&bytes)?;
        }
        Some(Change::Key(offset)) => public = Key::from_seed(seed.wrapping_add(offset)).public,
        Some(Change::Signer(offset)) => {
            let signer = Key::from_seed(seed.wrapping_add(offset));
            signature = sign(&signer, &namespace, &message);
        }
        Some(Change::ShiftNamespace) => {
            same_payload = false;
            if let Some(byte) = namespace.pop() {
                message.insert(0, byte);
            } else if !message.is_empty() {
                namespace.push(message.remove(0));
            } else {
                namespace.push(0);
            }
        }
        Some(Change::Identity {
            public: zero_public,
            signature: zero_signature,
        }) => {
            if zero_public {
                public = PublicKey::from(G1::zero());
                assert!(
                    PublicKey::decode(public.encode()).is_err(),
                    "the identity decodes as a public key"
                );
            }
            if zero_signature {
                signature = Signature::from(G2::zero());
                assert!(
                    Signature::decode(signature.encode()).is_err(),
                    "the identity decodes as a signature"
                );
            }
        }
    }
    let valid = same_payload && public == key.public && signature == honest;
    assert_eq!(
        public.verify(&namespace, &message, &signature),
        valid,
        "a changed signature verifies exactly when it is the honest one"
    );
    Some(Verified {
        namespace,
        message,
        public,
        signature,
        valid,
    })
}

/// Changed bytes that decode encode back to the same bytes.
fn decode_changed<T: Array>(bytes: &[u8]) -> Option<T> {
    let value = T::decode(Copying(bytes)).ok()?;
    assert_eq!(
        value.encode().as_ref(),
        bytes,
        "a value has a second encoding"
    );
    Some(value)
}

fn sign_op(key: &Key, namespace: &[u8], message: &[u8]) {
    let signature = sign(key, namespace, message);
    assert_eq!(
        key.private.sign(namespace, message),
        signature,
        "signing the same message twice gave two signatures"
    );
    let element: &G2 = signature.as_ref();
    assert_eq!(Signature::from(*element), signature);
    check_array(&signature);

    // The same signature over a longer namespace or message is rejected.
    let mut longer_namespace = namespace.to_vec();
    longer_namespace.push(0);
    let mut longer_message = message.to_vec();
    longer_message.push(0);
    assert!(!key.public.verify(&longer_namespace, message, &signature));
    assert!(!key.public.verify(namespace, &longer_message, &signature));
}

fn verify_batch_with(rng: &mut FuzzRng, batch: &[Verified], strategy: &impl Strategy) -> bool {
    PublicKey::verify_batch(
        rng,
        batch,
        |index, entry| {
            assert!(
                core::ptr::eq(&batch[index], entry),
                "a batch entry comes with another entry's index"
            );
            BatchEntry {
                namespace: &entry.namespace,
                message: &entry.message,
                public_key: &entry.public,
                signature: &entry.signature,
            }
        },
        strategy,
    )
}

fn batch(entries: Vec<Entry>, seed: u64) {
    let batch: Vec<Verified> = entries.into_iter().filter_map(verify_entry).collect();
    let expected = !batch.is_empty() && batch.iter().all(|entry| entry.valid);
    let mut rng = FuzzRng::new(seed.to_le_bytes().to_vec());
    assert_eq!(
        verify_batch_with(&mut rng, &batch, &Sequential),
        expected,
        "a batch verifies against its entries alone"
    );
    assert_eq!(
        verify_batch_with(&mut rng, &batch, &Explorer::seeded(&POOL, seed)),
        expected,
        "a batch verdict depends on the execution shape"
    );
}

fn keygen(source: KeySource, seed: [u8; SEED_LEN]) {
    let private = match source {
        KeySource::Decode => {
            // A key is exactly `SEED_LEN` bytes: one byte fewer or more never decodes.
            let mut longer = seed.to_vec();
            longer.push(0);
            assert!(PrivateKey::decode(Copying(&seed[..SEED_LEN - 1])).is_err());
            assert!(PrivateKey::decode(Copying(longer.as_slice())).is_err());
            let Ok(private) = PrivateKey::decode(Copying(&seed)) else {
                assert!(Private::decode(Copying(&seed)).is_err());
                return;
            };
            assert_eq!(private.encode().as_ref(), seed.as_slice());
            private
        }
        KeySource::Random => PrivateKey::random(FuzzRng::new(seed.to_vec())),
        KeySource::FromSeed => {
            let word = seed[..size_of::<u64>()]
                .try_into()
                .expect("a seed holds a u64");
            PrivateKey::from_seed(u64::from_le_bytes(word))
        }
        KeySource::FromPrivate => PrivateKey::from(Private::random(FuzzRng::new(seed.to_vec()))),
    };
    sign_op(&Key::new(private), NAMESPACE, &seed);
}

fn compare(a: u8, b: u8, message: &[u8]) {
    let (a, b) = (Key::from_seed(a), Key::from_seed(b));
    assert_eq!(
        a.private == b.private,
        a.private.encode() == b.private.encode()
    );
    check_order(&a.public, &b.public);
    let x = sign(&a, NAMESPACE, message);
    let y = sign(&b, NAMESPACE, message);
    check_order(&x, &y);
}

fn arbitrary_values(bytes: &[u8]) {
    let private =
        PrivateKey::arbitrary(&mut Unstructured::new(bytes)).expect("any bytes make a private key");
    let public =
        PublicKey::arbitrary(&mut Unstructured::new(bytes)).expect("any bytes make a public key");
    check_array(&public);
    let key = Key::new(private);
    sign(&key, NAMESPACE, bytes);

    let signature =
        Signature::arbitrary(&mut Unstructured::new(bytes)).expect("any bytes make a signature");
    check_array(&signature);
}

fn fuzz(input: FuzzInput) {
    match input.op {
        Op::Sign {
            key,
            namespace,
            message,
        } => sign_op(
            &Key::new(PrivateKey::from_seed(u64::from(key))),
            &namespace,
            &message,
        ),
        Op::Tamper(entry) => {
            verify_entry(entry);
        }
        Op::Batch { entries, seed } => batch(entries, seed),
        Op::Keygen { source, seed } => keygen(source, seed),
        Op::Compare { a, b, message } => compare(a, b, &message),
        Op::Arbitrary { bytes } => arbitrary_values(&bytes),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

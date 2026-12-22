#![no_main]

//! Runs one operation on the public API of `secp256r1`: the `standard` and `recoverable`
//! flavors and the individual certificate scheme of `impl_certificate_secp256r1!`. Each
//! operation is checked against what the scheme promises:
//! - a signature verifies under its key, namespace and message, a recoverable signature
//!   recovers its signer, signing is deterministic, and both flavors sign the same `(r, s)`;
//! - a changed namespace, message or key is rejected, while the unchanged one is accepted;
//! - finding a second valid signature for a key and a payload is a forgery. So a changed
//!   signature, recovery id or payload verifies, and recovers the signer, exactly when it is
//!   the honest one, and a high-S signature or an out-of-range recovery id never decodes. A key
//!   that a changed recoverable signature recovers verifies its `(r, s)`;
//! - keys and signatures decode back to themselves and convert from and to `p256` values, both
//!   flavors make the same key from one seed, a private key never shows its bytes, and
//!   ordering, equality, hashing and formatting follow the encoding;
//! - the `Arbitrary` values of both flavors decode back to themselves;
//! - a certificate holds a quorum of attestations that verify under their signers' keys, and a
//!   certificate with changed signatures verifies exactly when every signature in it is still
//!   the honest one.
//!
//! The target is pure computation: the certificate scheme runs with the sequential strategy.
//! `p256` only builds inputs: a high-S signature and the values the conversions take.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, Decode as _, DecodeExt, Encode, FixedSize as _};
use commonware_cryptography::{
    Recoverable as _, Signer as _, Verifier as _,
    certificate::{AssemblyError, Attester as _, Roster as _, Signer as _, Subject, Verifier as _},
    secp256r1::{certificate::Certificate, recoverable, standard},
    sha256::Digest as Sha256Digest,
};
use commonware_formatting::hex;
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_utils::{
    Array, Faults as _, FuzzRng, N3f1, TryCollect as _, iter::NonEmpty, ordered::BiMap,
};
use libfuzzer_sys::fuzz_target;
use p256::ecdsa::{Signature as RefSignature, SigningKey};
use rand_core::Rng as _;
use std::hash::{DefaultHasher, Hash, Hasher};

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SECP256R1_OPERATIONS_FUZZ";

/// Participants of a certificate.
const NUM_KEYS: usize = 4;

const MAX_NAMESPACE_LEN: usize = 16;
const MAX_MESSAGE_LEN: usize = 64;
const MAX_EDITS: usize = 4;

/// Bytes handed to the `Arbitrary` implementations.
const MAX_ARBITRARY_LEN: usize = 96;

const SEED_LEN: usize = 32;

/// Bytes the operation is drawn from: the largest operation takes under 100. A longer input is
/// cut to this length.
const STREAM_LEN: usize = 128;

/// Recovery ids are 0 to 3: the parity of `y` and whether `x` was reduced.
const RECOVERY_IDS: u8 = 4;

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
    FromReference,
}

#[derive(Clone, Debug)]
enum Change {
    /// The same edits of `(r, s)` in both flavors.
    Signature(Vec<Edit>),
    /// Sets the recovery id byte of the recoverable signature.
    RecoveryId(u8),
    /// Negates `s`: the same signature in its high-S form.
    HighS,
    /// Verifies under the key whose seed is the signer's plus this offset: 0 is the signer.
    Key(u8),
    /// Moves one byte across the boundary between namespace and message.
    ShiftNamespace,
}

#[derive(Clone, Debug)]
enum CertificateChange {
    None,
    Signature(u8, Vec<Edit>),
    Swap(u8, u8),
    /// The signer's signature over another message.
    OtherMessage(u8),
}

/// Keys are made from one-byte seeds, so two keys of an operation are often the same.
#[derive(Debug)]
enum Op {
    Sign {
        key: u8,
        namespace: Vec<u8>,
        message: Vec<u8>,
    },
    Tamper {
        key: u8,
        namespace: Vec<u8>,
        message: Vec<u8>,
        change: Change,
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
    Certify {
        /// Bit `i` set lets participant `i` attest.
        signers: u8,
        message: Vec<u8>,
        change: CertificateChange,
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
            _ => Self::FromReference,
        })
    }
}

impl<'a> Arbitrary<'a> for Change {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=4)? {
            0 => Self::Signature(bounded(u, 1, MAX_EDITS)?),
            // Half of the ids are valid, so a changed id usually decodes and recovers a key.
            1 => Self::RecoveryId(if u.arbitrary()? {
                u.int_in_range(0..=RECOVERY_IDS - 1)?
            } else {
                u.int_in_range(RECOVERY_IDS..=u8::MAX)?
            }),
            2 => Self::HighS,
            3 => Self::Key(u.arbitrary()?),
            _ => Self::ShiftNamespace,
        })
    }
}

impl<'a> Arbitrary<'a> for CertificateChange {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=3)? {
            0 => Self::None,
            1 => Self::Signature(u.arbitrary()?, bounded(u, 1, MAX_EDITS)?),
            2 => Self::Swap(u.arbitrary()?, u.arbitrary()?),
            _ => Self::OtherMessage(u.arbitrary()?),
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
            1 => Self::Tamper {
                key: u.arbitrary()?,
                namespace: bounded_bytes(u, MAX_NAMESPACE_LEN)?,
                message: bounded_bytes(u, MAX_MESSAGE_LEN)?,
                change: u.arbitrary()?,
            },
            2 => Self::Keygen {
                source: u.arbitrary()?,
                seed: u.arbitrary()?,
            },
            3 => Self::Compare {
                a: u.arbitrary()?,
                b: u.arbitrary()?,
                message: bounded_bytes(u, MAX_MESSAGE_LEN)?,
            },
            4 => Self::Arbitrary {
                bytes: bounded_bytes(u, MAX_ARBITRARY_LEN)?,
            },
            _ => Self::Certify {
                signers: u.arbitrary()?,
                message: bounded_bytes(u, MAX_MESSAGE_LEN)?,
                change: u.arbitrary()?,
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

/// The message a certificate is over: the namespace is the scheme's own.
#[derive(Clone, Copy, Debug)]
pub struct FuzzSubject<'a> {
    message: &'a [u8],
}

impl Subject for FuzzSubject<'_> {
    type Namespace = Vec<u8>;

    fn namespace<'b>(&self, derived: &'b Self::Namespace) -> &'b [u8] {
        derived
    }

    fn message(&self) -> bytes::Bytes {
        bytes::Bytes::copy_from_slice(self.message)
    }
}

// The macro also emits a test fixture when the mocks of `commonware-cryptography` are on.
#[allow(dead_code, unexpected_cfgs)]
mod scheme {
    use super::FuzzSubject;

    commonware_cryptography::impl_certificate_secp256r1!(
        FuzzSubject<'a>,
        Vec<u8>,
        commonware_utils::N3f1
    );
}

/// Participants are named by their own signing keys.
type Scheme = scheme::Scheme<standard::PublicKey>;

/// One key in both flavors.
struct Key {
    standard: standard::PrivateKey,
    recoverable: recoverable::PrivateKey,
    standard_public: standard::PublicKey,
    recoverable_public: recoverable::PublicKey,
}

impl Key {
    /// Builds both flavors from the encoding of `standard`, and checks their encodings and
    /// conversions.
    fn new(standard: standard::PrivateKey) -> Self {
        let encoded = standard.encode();
        assert_eq!(encoded.len(), standard::PrivateKey::SIZE);
        assert_eq!(
            standard::PrivateKey::decode(encoded.clone()).expect("an encoded key decodes"),
            standard,
            "a private key changed through its encoding"
        );
        let recoverable = recoverable::PrivateKey::decode(encoded.clone())
            .expect("a standard key decodes as a recoverable key");
        assert_eq!(recoverable.encode(), encoded);
        check_private_key_hidden(&standard, &encoded);
        check_private_key_hidden(&recoverable, &encoded);

        let standard_public = standard.public_key();
        let recoverable_public = recoverable.public_key();
        assert_eq!(
            standard_public.as_ref(),
            recoverable_public.as_ref(),
            "the two flavors derive two public keys from one key"
        );
        assert_eq!(standard::PublicKey::from(standard.clone()), standard_public);
        assert_eq!(
            recoverable::PublicKey::from(recoverable.clone()),
            recoverable_public
        );
        check_array(&standard_public);
        check_array(&recoverable_public);

        // The keys convert from the `p256` keys they wrap.
        let reference = SigningKey::from_slice(&encoded).expect("an encoded key is a scalar");
        assert_eq!(standard::PrivateKey::from(reference.clone()), standard);
        assert_eq!(
            recoverable::PrivateKey::from(reference.clone()),
            recoverable
        );
        let verifying = *reference.verifying_key();
        assert_eq!(standard::PublicKey::from(verifying), standard_public);
        assert_eq!(recoverable::PublicKey::from(verifying), recoverable_public);

        Self {
            standard,
            recoverable,
            standard_public,
            recoverable_public,
        }
    }

    fn from_seed(seed: u8) -> Self {
        Self::new(standard::PrivateKey::from_seed(u64::from(seed)))
    }
}

/// A signature of one key over one namespace and message, in both flavors.
struct Record {
    standard: standard::Signature,
    recoverable: recoverable::Signature,
}

/// What a changed signature is checked against: the key that signed, the key that verifies,
/// the payload, and whether the payload is the one signed.
struct Claim<'a> {
    signer: &'a Key,
    verifier: &'a Key,
    namespace: &'a [u8],
    message: &'a [u8],
    same_payload: bool,
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Formatting a private key shows neither its hex nor its bytes.
fn check_private_key_hidden<T: core::fmt::Debug + core::fmt::Display>(key: &T, encoded: &[u8]) {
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

/// The `(r, s)` of a recoverable signature is a standard signature that verifies under the
/// standard form of `public`.
fn check_recoverable_as_standard(
    public: &recoverable::PublicKey,
    namespace: &[u8],
    message: &[u8],
    signature: &recoverable::Signature,
) {
    let public = standard::PublicKey::decode(public.encode()).expect("a public key decodes");
    let signature = standard::Signature::decode(Copying(&signature[1..]))
        .expect("the (r, s) of a recoverable signature decodes");
    assert!(
        public.verify(namespace, message, &signature),
        "the (r, s) of a recoverable signature does not verify as a standard signature"
    );
}

/// Moves one byte across the boundary between namespace and message, or adds one when both
/// are empty.
fn shift(namespace: &mut Vec<u8>, message: &mut Vec<u8>) {
    if let Some(byte) = namespace.pop() {
        message.insert(0, byte);
    } else if !message.is_empty() {
        namespace.push(message.remove(0));
    } else {
        namespace.push(0);
    }
}

/// Signs in both flavors and checks the honest signatures.
fn sign(key: &Key, namespace: &[u8], message: &[u8]) -> Record {
    let standard = key.standard.sign(namespace, message);
    assert!(
        key.standard_public.verify(namespace, message, &standard),
        "a standard signature does not verify under its key"
    );
    let recoverable = key.recoverable.sign(namespace, message);
    assert!(
        key.recoverable_public
            .verify(namespace, message, &recoverable),
        "a recoverable signature does not verify under its key"
    );
    assert_eq!(
        recoverable.recover_signer(namespace, message),
        Some(key.recoverable_public.clone()),
        "a recoverable signature does not recover its signer"
    );
    assert_eq!(
        standard.as_ref(),
        &recoverable[1..],
        "the two flavors sign different (r, s)"
    );
    Record {
        standard,
        recoverable,
    }
}

fn sign_op(key: &Key, namespace: &[u8], message: &[u8]) {
    let record = sign(key, namespace, message);
    assert_eq!(
        key.standard.sign(namespace, message),
        record.standard,
        "signing the same message twice gave two signatures"
    );
    assert_eq!(key.recoverable.sign(namespace, message), record.recoverable);
    check_array(&record.standard);
    check_array(&record.recoverable);

    // The same signature over a longer namespace or message is rejected.
    let mut longer_namespace = namespace.to_vec();
    longer_namespace.push(0);
    let mut longer_message = message.to_vec();
    longer_message.push(0);
    for (namespace, message) in [
        (longer_namespace.as_slice(), message),
        (namespace, longer_message.as_slice()),
    ] {
        assert!(
            !key.standard_public
                .verify(namespace, message, &record.standard),
            "a standard signature verifies for another payload"
        );
        assert!(
            !key.recoverable_public
                .verify(namespace, message, &record.recoverable),
            "a recoverable signature verifies for another payload"
        );
        assert_ne!(
            record.recoverable.recover_signer(namespace, message),
            Some(key.recoverable_public.clone()),
            "a recoverable signature recovers its signer for another payload"
        );
    }
}

/// A changed standard signature that decodes verifies exactly when it is the honest one under
/// the signer's key over the signed payload.
fn check_standard(claim: &Claim<'_>, honest: &standard::Signature, bytes: &[u8]) {
    let Some(signature) = decode_changed::<standard::Signature>(bytes) else {
        return;
    };
    let valid = claim.same_payload
        && claim.verifier.standard_public == claim.signer.standard_public
        && &signature == honest;
    assert_eq!(
        claim
            .verifier
            .standard_public
            .verify(claim.namespace, claim.message, &signature),
        valid,
        "a changed standard signature verifies exactly when it is the honest one"
    );
}

/// A changed recoverable signature that decodes recovers the signer exactly when it is the
/// honest one over the signed payload, and a key it recovers verifies its `(r, s)` as a
/// standard signature.
fn check_recoverable(claim: &Claim<'_>, honest: &recoverable::Signature, bytes: &[u8]) {
    if bytes[0] >= RECOVERY_IDS {
        assert!(
            recoverable::Signature::decode(Copying(bytes)).is_err(),
            "a recovery id out of range decodes"
        );
        return;
    }
    let Some(signature) = decode_changed::<recoverable::Signature>(bytes) else {
        return;
    };
    let same = claim.same_payload && &signature == honest;
    let recovered = signature.recover_signer(claim.namespace, claim.message);
    assert_eq!(
        recovered.as_ref() == Some(&claim.signer.recoverable_public),
        same,
        "a changed recoverable signature recovers its signer exactly when it is the honest one"
    );
    if let Some(recovered) = &recovered {
        check_recoverable_as_standard(recovered, claim.namespace, claim.message, &signature);
    }
    assert_eq!(
        claim
            .verifier
            .recoverable_public
            .verify(claim.namespace, claim.message, &signature),
        same && claim.verifier.recoverable_public == claim.signer.recoverable_public,
        "a changed recoverable signature verifies exactly when it is the honest one"
    );
}

fn tamper(seed: u8, namespace: &[u8], message: &[u8], change: Change) {
    let signer = Key::from_seed(seed);
    let record = sign(&signer, namespace, message);
    let mut standard = record.standard.encode().to_vec();
    let mut recoverable = record.recoverable.encode().to_vec();
    let (mut namespace, mut message) = (namespace.to_vec(), message.to_vec());
    let mut same_payload = true;
    let mut verifier = None;
    match change {
        Change::Signature(edits) => {
            for edit in edits {
                edit.apply(&mut standard);
                edit.apply(&mut recoverable[1..]);
            }
        }
        Change::RecoveryId(value) => recoverable[0] = value,
        Change::HighS => {
            let low =
                RefSignature::from_slice(record.standard.as_ref()).expect("a valid signature");
            let (r, s) = low.split_scalars();
            let high = RefSignature::from_scalars(r, -s).expect("a negated scalar is a valid s");
            assert_eq!(
                standard::Signature::try_from(low).expect("a low-S signature converts"),
                record.standard
            );
            assert!(
                standard::Signature::try_from(high).is_err(),
                "a high-S signature converts"
            );
            let high: [u8; standard::Signature::SIZE] = high.to_bytes().into();
            standard.copy_from_slice(&high);
            recoverable[1..].copy_from_slice(&high);
            assert!(
                standard::Signature::decode(Copying(&standard)).is_err(),
                "a high-S standard signature decodes"
            );
            assert!(
                recoverable::Signature::decode(Copying(&recoverable)).is_err(),
                "a high-S recoverable signature decodes"
            );
        }
        Change::Key(offset) => verifier = Some(Key::from_seed(seed.wrapping_add(offset))),
        Change::ShiftNamespace => {
            same_payload = false;
            shift(&mut namespace, &mut message);
        }
    }
    let claim = Claim {
        signer: &signer,
        verifier: verifier.as_ref().unwrap_or(&signer),
        namespace: &namespace,
        message: &message,
        same_payload,
    };
    check_standard(&claim, &record.standard, &standard);
    check_recoverable(&claim, &record.recoverable, &recoverable);
}

fn keygen(source: KeySource, seed: [u8; SEED_LEN]) {
    let key = match source {
        KeySource::Decode => {
            let decoded = standard::PrivateKey::decode(Copying(&seed));
            assert_eq!(
                recoverable::PrivateKey::decode(Copying(&seed)).is_ok(),
                decoded.is_ok(),
                "the two flavors decode different private keys"
            );
            let Ok(key) = decoded else {
                return;
            };
            assert_eq!(key.encode().as_ref(), seed.as_slice());
            key
        }
        KeySource::Random => {
            let key = standard::PrivateKey::random(FuzzRng::new(seed.to_vec()));
            let other = recoverable::PrivateKey::random(FuzzRng::new(seed.to_vec()));
            assert_eq!(
                other.encode(),
                key.encode(),
                "the two flavors make two keys from one random stream"
            );
            key
        }
        KeySource::FromSeed => {
            let word = u64::from_le_bytes(
                seed[..size_of::<u64>()]
                    .try_into()
                    .expect("a seed holds a u64"),
            );
            let key = standard::PrivateKey::from_seed(word);
            assert_eq!(
                standard::PrivateKey::from_seed(word),
                key,
                "one seed made two keys"
            );
            assert_eq!(
                recoverable::PrivateKey::from_seed(word).encode(),
                key.encode(),
                "the two flavors make two keys from one seed"
            );
            key
        }
        KeySource::FromReference => {
            let Ok(reference) = SigningKey::from_slice(&seed) else {
                return;
            };
            standard::PrivateKey::from(reference)
        }
    };
    sign_op(&Key::new(key), NAMESPACE, &seed);
}

fn compare(a: u8, b: u8, message: &[u8]) {
    let (a, b) = (Key::from_seed(a), Key::from_seed(b));
    assert_eq!(
        a.standard == b.standard,
        a.standard.encode() == b.standard.encode()
    );
    assert_eq!(
        a.recoverable == b.recoverable,
        a.recoverable.encode() == b.recoverable.encode()
    );
    check_order(&a.standard_public, &b.standard_public);
    check_order(&a.recoverable_public, &b.recoverable_public);
    let x = sign(&a, NAMESPACE, message);
    let y = sign(&b, NAMESPACE, message);
    check_order(&x.standard, &y.standard);
    check_order(&x.recoverable, &y.recoverable);
}

fn arbitrary_values(bytes: &[u8]) {
    let standard_public = standard::PublicKey::arbitrary(&mut Unstructured::new(bytes))
        .expect("any bytes make a public key");
    check_array(&standard_public);
    let recoverable_public = recoverable::PublicKey::arbitrary(&mut Unstructured::new(bytes))
        .expect("any bytes make a public key");
    check_array(&recoverable_public);

    let standard = standard::Signature::arbitrary(&mut Unstructured::new(bytes))
        .expect("any bytes make a signature");
    check_array(&standard);
    let recoverable = recoverable::Signature::arbitrary(&mut Unstructured::new(bytes))
        .expect("any bytes make a signature");
    check_array(&recoverable);
}

fn certify(signers: u8, message: &[u8], change: CertificateChange) {
    let keys: Vec<standard::PrivateKey> = (0..NUM_KEYS as u64)
        .map(standard::PrivateKey::from_seed)
        .collect();
    let participants = keys
        .iter()
        .map(|key| (key.public_key(), key.public_key()))
        .try_collect::<BiMap<_, _>>()
        .expect("participants have distinct keys");
    let verifier = Scheme::verifier(NAMESPACE, participants.clone());
    let committee: Vec<&standard::PrivateKey> = verifier
        .participants()
        .iter()
        .map(|name| {
            keys.iter()
                .find(|key| &key.public_key() == name)
                .expect("a participant has a key")
        })
        .collect();
    let schemes: Vec<Scheme> = committee
        .iter()
        .map(|key| {
            Scheme::signer(NAMESPACE, participants.clone(), (*key).clone())
                .expect("a participant signs")
        })
        .collect();

    let subject = FuzzSubject { message };
    let mut rng = FuzzRng::new(message.to_vec());
    let attestations: Vec<_> = schemes
        .iter()
        .enumerate()
        .filter(|(index, _)| signers & (1 << index) != 0)
        .map(|(_, scheme)| {
            scheme
                .sign::<Sha256Digest>(subject)
                .expect("a signer attests")
        })
        .collect();
    for attestation in &attestations {
        let key = committee[usize::from(attestation.signer)];
        let signature = attestation.signature.get().expect("an attestation decodes");
        assert!(
            key.public_key().verify(NAMESPACE, message, signature),
            "an attestation does not verify under its signer's key"
        );
        assert!(verifier.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            subject,
            attestation,
            &Sequential
        ));
    }

    let signed = attestations.len();
    let quorum = N3f1::quorum(commonware_utils::NZU32!(
        u32::try_from(NUM_KEYS).expect("committee size fits in u32")
    )) as usize;
    let Some(attestations) = NonEmpty::try_new(attestations.into_iter()) else {
        return;
    };
    let assembled = verifier.assemble(attestations, &Sequential);
    if signed < quorum {
        assert_eq!(
            assembled,
            Err(AssemblyError::InsufficientAttestations(
                quorum as u32,
                signed as u32
            ))
        );
        return;
    }
    let certificate: Certificate = assembled.expect("a quorum of attestations assembles");
    assert!(verifier.verify_certificate::<_, Sha256Digest>(
        &mut rng,
        subject,
        &certificate,
        &Sequential
    ));

    // The signatures are the last bytes of the encoding, one after another.
    let honest = certificate.encode().to_vec();
    let mut encoded = honest.clone();
    let size = standard::Signature::SIZE;
    let start = encoded.len() - signed * size;
    let mut signatures: Vec<&mut [u8]> = encoded[start..].chunks_mut(size).collect();
    match change {
        CertificateChange::None => {}
        CertificateChange::Signature(which, edits) => {
            for edit in edits {
                edit.apply(signatures[usize::from(which) % signed]);
            }
        }
        CertificateChange::Swap(i, j) => {
            let (i, j) = (usize::from(i) % signed, usize::from(j) % signed);
            let first = signatures[i].to_vec();
            let second = signatures[j].to_vec();
            signatures[i].copy_from_slice(&second);
            signatures[j].copy_from_slice(&first);
        }
        CertificateChange::OtherMessage(which) => {
            let which = usize::from(which) % signed;
            let signer = certificate
                .signers()
                .iter()
                .nth(which)
                .expect("a signer per signature");
            let mut other = message.to_vec();
            other.push(0);
            let signature = committee[usize::from(signer)].sign(NAMESPACE, &other);
            signatures[which].copy_from_slice(signature.as_ref());
        }
    }

    let changed = Certificate::decode_cfg(
        Copying(encoded.as_slice()),
        &verifier.certificate_codec_config(),
    )
    .expect("a certificate with changed signatures decodes");
    assert_eq!(changed.encode().as_ref(), encoded.as_slice());
    assert!(changed.encode().len() <= Scheme::max_certificate_size(NUM_KEYS as u32));
    assert_eq!(
        verifier.verify_certificate::<_, Sha256Digest>(&mut rng, subject, &changed, &Sequential),
        encoded == honest,
        "a changed certificate verifies exactly when its signatures are the honest ones"
    );
    // After verification decoded them lazily, the signatures decode as plain signatures do.
    for signature in changed.signatures() {
        let bytes = signature.encode();
        assert_eq!(
            signature.get().is_some(),
            standard::Signature::decode(bytes).is_ok(),
            "a certificate signature decodes unlike a signature"
        );
    }
}

fn fuzz(input: FuzzInput) {
    match input.op {
        Op::Sign {
            key,
            namespace,
            message,
        } => sign_op(&Key::from_seed(key), &namespace, &message),
        Op::Tamper {
            key,
            namespace,
            message,
            change,
        } => tamper(key, &namespace, &message, change),
        Op::Keygen { source, seed } => keygen(source, seed),
        Op::Compare { a, b, message } => compare(a, b, &message),
        Op::Arbitrary { bytes } => arbitrary_values(&bytes),
        Op::Certify {
            signers,
            message,
            change,
        } => certify(signers, &message, change),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

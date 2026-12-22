#![no_main]

//! Exercises FAEST signing, verification, key validation, fixed-size codecs, byte-array
//! conversions, and certificates under every parameter set. Each input chooses one operation;
//! cached signatures keep verification cheap.

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_codec::{
    Copying, Decode as _, DecodeExt, Encode as _, Error as CodecError, FixedSize, types::lazy::Lazy,
};
use commonware_cryptography::{
    Signer as _, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Attester as _, Membership, Roster as _, Signer as _, Subject,
        UnboundedCodec, Verifier as _,
    },
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_faest::{
    Faest128f, Faest128s, Faest192f, Faest192s, Faest256f, Faest256s, FaestEm128f, FaestEm128s,
    FaestEm192f, FaestEm192s, FaestEm256f, FaestEm256s, PrivateKey, PublicKey, Signature, Variant,
    certificate::Certificate,
};
use commonware_cryptography_fuzz::fixed_bytes::check_array;
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_utils::{FuzzRng, Participant, TryCollect as _, iter::NonEmpty, ordered::BiMap};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::sync::OnceLock;

const MAX_INPUT_BYTES: usize = 320;
const STREAM_BYTES: usize = 384;
const MAX_NAMESPACE_LEN: usize = 16;
const MAX_MESSAGE_LEN: usize = 64;
const MAX_FILL_LEN: usize = 64;
const MAX_KEY_LEN: usize = 64;
const VARIANTS: u8 = 12;
const F128_VARIANTS: u8 = 2;
const F_VARIANTS: u8 = 4;
const S_VARIANTS: u8 = VARIANTS - F128_VARIANTS - F_VARIANTS;
const CERT_PARTICIPANTS: usize = 3;
const BASELINE_NAMESPACE: &[u8] = b"faest-fuzz";
const BASELINE_MESSAGE: &[u8] = b"baseline";
// FAEST rejects a private key whose first key byte has both low bits set.
const KEY_CONSTRAINT: u8 = 0x03;

#[derive(Clone, Copy, Debug)]
enum Op {
    Sign,
    Tamper,
    Decode,
    Keygen,
    Certify,
}

#[derive(Clone, Copy, Debug)]
enum Codec {
    PublicKey,
    Signature,
    PrivateKey,
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Message,
    Namespace,
    Shift,
    PublicKey,
    Signature,
}

#[derive(Debug)]
struct FuzzInput {
    variant: u8,
    op: Op,
    codec: Codec,
    change: Change,
    index: u16,
    mask: u8,
    length: i8,
    key_source: u8,
    key: [u8; MAX_KEY_LEN],
    namespace: Vec<u8>,
    message: Vec<u8>,
    fill: Vec<u8>,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    Ok(u.bytes(len)?.to_vec())
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw = u.bytes(u.len().min(MAX_INPUT_BYTES))?.to_vec();
        let mut selector = Unstructured::new(&raw);
        let variant_choice = selector.arbitrary::<u8>()?;
        let op = match selector.int_in_range(0..=127u8)? {
            0..=7 => Op::Sign,
            8..=79 => Op::Tamper,
            80..=119 => Op::Decode,
            120..=126 => Op::Keygen,
            _ => Op::Certify,
        };
        let codec = match selector.int_in_range(0..=7u8)? {
            0..=3 => Codec::Signature,
            4..=5 => Codec::PublicKey,
            _ => Codec::PrivateKey,
        };
        // Signing and verification cost grows with the security level and is highest for the
        // `s` sets, so operations that sign or verify mostly use the 128-bit `f` sets. A
        // certificate signs once per participant, so it uses only those. Bit 1 picks between
        // the two 128-bit `f` sets, so the empty input and a newline reach both.
        let f128 = (variant_choice >> 1) % F128_VARIANTS;
        let variant = match (op, codec) {
            (Op::Decode, Codec::PrivateKey) => variant_choice % VARIANTS,
            (Op::Certify, _) => f128,
            _ => match variant_choice {
                0..=191 => f128,
                192..=239 => F128_VARIANTS + (variant_choice - 192) % F_VARIANTS,
                _ => F128_VARIANTS + F_VARIANTS + (variant_choice - 240) % S_VARIANTS,
            },
        };
        let mut stream = selector.take_rest().to_vec();
        if stream.len() < STREAM_BYTES {
            let mut tail = vec![0; STREAM_BYTES - stream.len()];
            FuzzRng::new(raw).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let mut u = Unstructured::new(&stream);
        let change = match u.int_in_range(0..=4u8)? {
            0 => Change::Message,
            1 => Change::Namespace,
            2 => Change::Shift,
            3 => Change::PublicKey,
            _ => Change::Signature,
        };
        Ok(Self {
            variant,
            op,
            codec,
            change,
            index: u.arbitrary()?,
            mask: u.arbitrary::<u8>()?.max(1),
            length: match u.int_in_range(0..=2u8)? {
                0 => 0,
                1 => -1,
                _ => 1,
            },
            key_source: u.int_in_range(0..=2u8)?,
            key: u.arbitrary()?,
            namespace: bounded_bytes(&mut u, MAX_NAMESPACE_LEN)?,
            message: bounded_bytes(&mut u, MAX_MESSAGE_LEN)?,
            fill: bounded_bytes(&mut u, MAX_FILL_LEN)?,
        })
    }
}

struct Record<V: Variant> {
    key: PrivateKey<V>,
    public_key: PublicKey<V>,
    signature: Signature<V>,
}

/// Per-variant caches and the OWF key length of the FAEST specification.
trait Cached: Variant {
    /// `lambda / 8`: the private key is `owf_input || owf_key` with an `owf_key` of this length.
    const KEY_BYTES: usize;

    fn record() -> &'static OnceLock<Record<Self>>;
    fn cert_keys() -> &'static OnceLock<[PrivateKey<Self>; CERT_PARTICIPANTS]>;

    fn owf_input_len() -> usize {
        PrivateKey::<Self>::SIZE - Self::KEY_BYTES
    }
}

macro_rules! cache_variants {
    ($($variant:ty => $key_bytes:expr),+ $(,)?) => {$ (
        impl Cached for $variant {
            const KEY_BYTES: usize = $key_bytes;

            fn record() -> &'static OnceLock<Record<Self>> {
                static RECORD: OnceLock<Record<$variant>> = OnceLock::new();
                &RECORD
            }
            fn cert_keys() -> &'static OnceLock<[PrivateKey<Self>; CERT_PARTICIPANTS]> {
                static KEYS: OnceLock<[PrivateKey<$variant>; CERT_PARTICIPANTS]> = OnceLock::new();
                &KEYS
            }
        }
    )+ };
}

cache_variants!(
    Faest128f => 16,
    FaestEm128f => 16,
    Faest128s => 16,
    FaestEm128s => 16,
    Faest192f => 24,
    FaestEm192f => 24,
    Faest256f => 32,
    FaestEm256f => 32,
    Faest192s => 24,
    FaestEm192s => 24,
    Faest256s => 32,
    FaestEm256s => 32,
);

fn record<V: Cached>() -> &'static Record<V> {
    V::record().get_or_init(|| {
        let key = PrivateKey::<V>::decode(vec![0; PrivateKey::<V>::SIZE]).expect("zeros decode");
        let public_key = key.public_key();
        let signature = key.sign(BASELINE_NAMESPACE, BASELINE_MESSAGE);
        assert!(public_key.verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, &signature));
        Record {
            key,
            public_key,
            signature,
        }
    })
}

fn flip(bytes: &mut [u8], index: u16, mask: u8) {
    bytes[usize::from(index) % bytes.len()] ^= mask;
}

/// Returns `raw` with the key constraint satisfied, clearing the lowest bit when both are set.
fn valid_key<V: Cached>(raw: &[u8]) -> Vec<u8> {
    let mut key = raw[..PrivateKey::<V>::SIZE].to_vec();
    let at = V::owf_input_len();
    if key[at] & KEY_CONSTRAINT == KEY_CONSTRAINT {
        key[at] &= !0x01;
    }
    key
}

fn check_codec<
    T: commonware_codec::Encode + DecodeExt<()> + FixedSize + PartialEq + core::fmt::Debug,
>(
    value: &T,
    fill: &[u8],
    length: i8,
) -> Option<T> {
    let encoded = value.encode();
    assert_eq!(encoded.len(), T::SIZE);
    assert_eq!(&T::decode(encoded).expect("an encoding decodes"), value);

    let mut raw = vec![0; T::SIZE];
    let copied = raw.len().min(fill.len());
    raw[..copied].copy_from_slice(&fill[..copied]);
    if length < 0 {
        raw.pop();
    } else if length > 0 {
        raw.push(0);
    }
    let decoded = T::decode(Copying(raw.as_slice()));
    if length < 0 {
        assert!(matches!(decoded, Err(CodecError::EndOfBuffer)));
        None
    } else if length > 0 {
        assert!(matches!(decoded, Err(CodecError::ExtraData(1))));
        None
    } else {
        let decoded = decoded.expect("all full-size bytes decode");
        assert_eq!(decoded.encode().as_ref(), raw.as_slice());
        Some(decoded)
    }
}

/// Checks that `key` signs `namespace || message` so that only that framing verifies.
fn check_signature<V: Cached>(key: &PrivateKey<V>, input: &FuzzInput) -> Signature<V> {
    let public_key = key.public_key();
    let sig = key.sign(&input.namespace, &input.message);
    assert!(public_key.verify(&input.namespace, &input.message, &sig));
    let mut changed_message = input.message.clone();
    changed_message.push(input.mask);
    assert!(!public_key.verify(&input.namespace, &changed_message, &sig));
    let mut changed_namespace = input.namespace.clone();
    changed_namespace.push(input.mask);
    assert!(!public_key.verify(&changed_namespace, &input.message, &sig));
    if let Some((&first, remaining)) = input.message.split_first() {
        let mut shifted_namespace = input.namespace.clone();
        shifted_namespace.push(first);
        assert!(!public_key.verify(&shifted_namespace, remaining, &sig));
    } else if let Some((&last, remaining)) = input.namespace.split_last() {
        assert!(!public_key.verify(remaining, &[last], &sig));
    }
    sig
}

#[derive(Clone, Copy, Debug)]
pub struct FuzzSubject<'a> {
    message: &'a [u8],
}

impl Subject for FuzzSubject<'_> {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::copy_from_slice(self.message)
    }
}

#[allow(dead_code)]
mod scheme {
    use super::FuzzSubject;

    commonware_cryptography_faest::impl_certificate_faest!(
        FuzzSubject<'a>,
        Vec<u8>,
        commonware_utils::N3f1
    );
}

type CertScheme<V> = scheme::Scheme<PublicKey<V>, V>;

fn certify<V: Cached>(input: &FuzzInput) {
    let mut keys = V::cert_keys()
        .get_or_init(|| {
            std::array::from_fn(|i| {
                let raw = valid_key::<V>(&[i as u8; MAX_KEY_LEN]);
                PrivateKey::<V>::decode(Copying(raw.as_slice()))
                    .expect("a key that meets the constraint decodes")
            })
        })
        .to_vec();
    keys.sort_by_key(|key| key.public_key());
    let participants: BiMap<PublicKey<V>, PublicKey<V>> = keys
        .iter()
        .map(|key| (key.public_key(), key.public_key()))
        .try_collect()
        .expect("certificate keys are distinct");
    let signer: Vec<CertScheme<V>> = keys
        .iter()
        .map(|key| {
            CertScheme::<V>::signer(&input.namespace, participants.clone(), key.clone())
                .expect("committee key makes a signer")
        })
        .collect();
    let verifier = CertScheme::<V>::verifier(&input.namespace, participants.clone());
    let subject = FuzzSubject {
        message: &input.message,
    };
    assert!(CertScheme::<V>::is_attributable());
    assert!(!CertScheme::<V>::is_batchable());
    let roster = verifier.participants();
    assert_eq!(roster.len(), CERT_PARTICIPANTS);
    assert_eq!(verifier.me(), None);
    for (key, member) in keys.iter().zip(&signer) {
        let name = key.public_key();
        let index = Participant::from_usize(roster.position(&name).expect("a committee member"));
        assert_eq!(member.me(), Some(Membership::Signer(index)));
        let observer = CertScheme::<V>::member(&input.namespace, participants.clone(), &name)
            .expect("a committee name makes a member");
        assert_eq!(observer.me(), Some(Membership::Member(index)));
        assert!(observer.sign::<Sha256Digest>(subject).is_none());
    }
    let outsider = PrivateKey::<V>::decode(Copying(valid_key::<V>(&input.key).as_slice()))
        .expect("a key that meets the constraint decodes");
    let name = outsider.public_key();
    let listed = keys.iter().any(|key| key.public_key() == name);
    assert_eq!(
        CertScheme::<V>::member(&input.namespace, participants.clone(), &name).is_some(),
        listed
    );
    assert_eq!(
        CertScheme::<V>::signer(&input.namespace, participants, outsider).is_some(),
        listed
    );
    assert!(verifier.sign::<Sha256Digest>(subject).is_none());
    let strategy = Sequential;
    let mut rng = FuzzRng::new(input.key.to_vec());
    let attestations: Vec<Attestation<CertScheme<V>>> = signer
        .iter()
        .map(|member| member.sign::<Sha256Digest>(subject).expect("member signs"))
        .collect();
    for attestation in &attestations {
        assert!(verifier.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            subject,
            attestation,
            &strategy
        ));
    }
    let verified = verifier.verify_attestations::<_, Sha256Digest, _>(
        &mut rng,
        subject,
        attestations.clone(),
        &strategy,
    );
    assert_eq!(verified.verified, attestations);
    assert!(verified.invalid.is_empty());
    let mut invalid = attestations[0].clone();
    if input.index.is_multiple_of(2) {
        let mut raw = invalid.signature.get().unwrap().encode().to_vec();
        flip(&mut raw, input.index >> 1, input.mask);
        invalid.signature = Lazy::from(Signature::<V>::decode(raw).unwrap());
    } else {
        invalid.signer = Participant::from_usize(CERT_PARTICIPANTS);
    }
    assert!(
        !verifier.verify_attestation::<_, Sha256Digest>(&mut rng, subject, &invalid, &strategy)
    );
    let mut mixed = attestations[1..].to_vec();
    mixed.push(invalid.clone());
    let checked =
        verifier.verify_attestations::<_, Sha256Digest, _>(&mut rng, subject, mixed, &strategy);
    assert_eq!(checked.verified, attestations[1..]);
    assert_eq!(checked.invalid, vec![invalid.signer]);
    let certificate = verifier
        .assemble(
            NonEmpty::try_new(attestations.clone().into_iter()).unwrap(),
            &strategy,
        )
        .expect("honest quorum assembles");
    assert!(matches!(
        verifier.assemble(
            NonEmpty::try_new(vec![attestations[0].clone(), attestations[0].clone()].into_iter())
                .unwrap(),
            &strategy
        ),
        Err(AssemblyError::DuplicateSigner(_))
    ));
    let mut unknown = attestations[0].clone();
    unknown.signer = Participant::from_usize(CERT_PARTICIPANTS);
    assert!(matches!(
        verifier.assemble(
            NonEmpty::try_new(vec![unknown].into_iter()).unwrap(),
            &strategy
        ),
        Err(AssemblyError::UnknownSigner(_))
    ));
    assert!(matches!(
        verifier.assemble(
            NonEmpty::try_new(vec![attestations[0].clone()].into_iter()).unwrap(),
            &strategy
        ),
        Err(AssemblyError::InsufficientAttestations(_, _))
    ));
    let Ok(optimistic) = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
        &mut rng,
        subject,
        attestations[..1].to_vec(),
        attestations[1..].iter(),
        &strategy,
    ) else {
        panic!("honest pending and verified attestations assemble");
    };
    assert_eq!(optimistic, certificate);
    assert!(
        verifier
            .optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                subject,
                vec![invalid],
                attestations[1..].iter(),
                &strategy,
            )
            .is_err()
    );
    assert!(verifier.verify_certificate::<_, Sha256Digest>(
        &mut rng,
        subject,
        &certificate,
        &strategy
    ));
    let encoded = certificate.encode();
    assert!(encoded.len() <= CertScheme::<V>::max_certificate_size(CERT_PARTICIPANTS as u32));
    let decoded =
        Certificate::<V>::decode_cfg(encoded.clone(), &verifier.certificate_codec_config())
            .expect("certificate round trips");
    assert_eq!(decoded, certificate);
    let unbounded = Certificate::<V>::decode_cfg(
        encoded.clone(),
        &CertScheme::<V>::certificate_codec_config_unbounded(),
    )
    .expect("certificate round trips without a bound");
    assert_eq!(unbounded, certificate);
    let unbounded = Certificate::<V>::decode_cfg(
        encoded.clone(),
        &<CertScheme<V> as UnboundedCodec>::certificate_codec_config_unbounded(),
    )
    .expect("certificate round trips without a bound");
    assert_eq!(unbounded, certificate);
    let mut signatures = certificate.signatures().to_vec();
    let mut raw_signature = signatures[0].get().unwrap().encode().to_vec();
    flip(&mut raw_signature, input.index, input.mask);
    signatures[0] = Lazy::from(Signature::<V>::decode(raw_signature).unwrap());
    let corrupted = Certificate::<V>::new(certificate.signers().clone(), signatures);
    assert!(
        !verifier.verify_certificate::<_, Sha256Digest>(&mut rng, subject, &corrupted, &strategy)
    );
    assert_eq!(
        verifier.verify_certificates::<_, Sha256Digest>(
            &mut rng,
            &[(subject, &certificate), (subject, &corrupted)],
            &strategy,
        ),
        vec![true, false]
    );
    assert!(matches!(
        Certificate::<V>::decode_cfg(
            Copying(&encoded[..encoded.len() - 1]),
            &verifier.certificate_codec_config()
        ),
        Err(CodecError::EndOfBuffer)
    ));
    let mut long = encoded.to_vec();
    long.push(input.mask);
    assert!(matches!(
        Certificate::<V>::decode_cfg(
            Copying(long.as_slice()),
            &verifier.certificate_codec_config()
        ),
        Err(CodecError::ExtraData(1))
    ));
    let mut mutated = encoded.to_vec();
    flip(&mut mutated, input.index, input.mask);
    if let Ok(probed) = Certificate::<V>::decode_cfg(
        Copying(mutated.as_slice()),
        &verifier.certificate_codec_config(),
    ) {
        assert_eq!(
            verifier.verify_certificate::<_, Sha256Digest>(&mut rng, subject, &probed, &strategy),
            probed == certificate
        );
    }
    let mut changed = input.message.clone();
    changed.push(input.mask);
    assert!(!verifier.verify_certificate::<_, Sha256Digest>(
        &mut rng,
        FuzzSubject { message: &changed },
        &decoded,
        &strategy
    ));
}

fn check<V: Cached>(input: &FuzzInput)
where
    for<'a> PublicKey<V>: TryFrom<&'a [u8], Error = CodecError>,
    for<'a> Signature<V>: TryFrom<&'a [u8], Error = CodecError>,
{
    match input.op {
        Op::Sign => {
            let baseline = record::<V>();
            let sig = check_signature(&baseline.key, input);
            if input.index.is_multiple_of(8) {
                assert_eq!(sig, baseline.key.sign(&input.namespace, &input.message));
            }
        }
        Op::Tamper => {
            let baseline = record::<V>();
            let pk = &baseline.public_key;
            let sig = &baseline.signature;
            assert!(pk.verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, sig));
            match input.change {
                Change::Message => {
                    let mut msg = BASELINE_MESSAGE.to_vec();
                    if input.index.is_multiple_of(2) {
                        flip(&mut msg, input.index >> 1, input.mask);
                    } else {
                        msg.push(input.mask);
                    }
                    assert!(!pk.verify(BASELINE_NAMESPACE, &msg, sig));
                }
                Change::Namespace => {
                    let mut namespace = BASELINE_NAMESPACE.to_vec();
                    if input.index.is_multiple_of(2) {
                        flip(&mut namespace, input.index >> 1, input.mask);
                    } else {
                        namespace.push(input.mask);
                    }
                    assert!(!pk.verify(&namespace, BASELINE_MESSAGE, sig));
                }
                Change::Shift => {
                    let mut joined = BASELINE_NAMESPACE.to_vec();
                    joined.extend_from_slice(BASELINE_MESSAGE);
                    let mut split = usize::from(input.index) % joined.len();
                    if split == BASELINE_NAMESPACE.len() {
                        split += 1;
                    }
                    assert!(!pk.verify(&joined[..split], &joined[split..], sig));
                }
                Change::PublicKey => {
                    let mut raw = pk.encode().to_vec();
                    flip(&mut raw, input.index, input.mask);
                    let changed = PublicKey::<V>::decode(raw).expect("a full key decodes");
                    assert!(!changed.verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, sig));
                }
                Change::Signature => {
                    let mut raw = sig.encode().to_vec();
                    flip(&mut raw, input.index, input.mask);
                    let changed = Signature::<V>::decode(raw).expect("a full signature decodes");
                    assert!(!pk.verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, &changed));
                }
            }
        }
        Op::Decode => match input.codec {
            Codec::PublicKey => {
                let baseline = record::<V>();
                assert!(baseline.public_key.verify(
                    BASELINE_NAMESPACE,
                    BASELINE_MESSAGE,
                    &baseline.signature
                ));
                if let Some(pk) = check_codec(&baseline.public_key, &input.fill, input.length) {
                    assert_eq!(
                        pk.verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, &baseline.signature),
                        pk == baseline.public_key
                    );
                    assert_eq!(PublicKey::<V>::try_from(pk.as_ref()).unwrap(), pk);
                }
                let mut u = Unstructured::new(&input.fill);
                let arbitrary = PublicKey::<V>::arbitrary(&mut u).expect("key bytes fill");
                assert_eq!(
                    PublicKey::<V>::decode(arbitrary.encode()).unwrap(),
                    arbitrary
                );
            }
            Codec::Signature => {
                let baseline = record::<V>();
                assert!(baseline.public_key.verify(
                    BASELINE_NAMESPACE,
                    BASELINE_MESSAGE,
                    &baseline.signature
                ));
                if let Some(sig) = check_codec(&baseline.signature, &input.fill, input.length) {
                    let valid =
                        baseline
                            .public_key
                            .verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, &sig);
                    assert_eq!(valid, sig == baseline.signature);
                    assert_eq!(Signature::<V>::try_from(sig.as_ref()).unwrap(), sig);
                }
                let mut u = Unstructured::new(&input.fill);
                let arbitrary = Signature::<V>::arbitrary(&mut u).expect("signature bytes fill");
                assert_eq!(
                    Signature::<V>::decode(arbitrary.encode()).unwrap(),
                    arbitrary
                );
            }
            Codec::PrivateKey => {
                let raw = &input.key[..PrivateKey::<V>::SIZE];
                let owf_input = V::owf_input_len();
                let fixed = valid_key::<V>(raw);
                let key = PrivateKey::<V>::decode(Copying(fixed.as_slice()))
                    .expect("a key that meets the constraint decodes");
                assert_eq!(key.encode().as_ref(), fixed.as_slice());
                assert_eq!(&key.public_key()[..owf_input], &fixed[..owf_input]);
                if input.length < 0 {
                    assert!(matches!(
                        PrivateKey::<V>::decode(Copying(&fixed[..fixed.len() - 1])),
                        Err(CodecError::EndOfBuffer)
                    ));
                } else if input.length > 0 {
                    let mut long = fixed.clone();
                    long.push(input.mask);
                    assert!(matches!(
                        PrivateKey::<V>::decode(Copying(long.as_slice())),
                        Err(CodecError::ExtraData(1))
                    ));
                }
                let decoded = PrivateKey::<V>::decode(Copying(raw));
                if raw[owf_input] & KEY_CONSTRAINT == KEY_CONSTRAINT {
                    assert!(matches!(decoded, Err(CodecError::Invalid(_, _))));
                } else {
                    assert!(decoded.expect("a key that meets the constraint decodes") == key);
                }
                // A different key that meets the constraint: the flip may break it, and
                // repairing it may undo the flip, in which case a bit outside the constraint
                // changes instead.
                let mut other = fixed.clone();
                flip(&mut other, input.index, input.mask);
                if other[owf_input] & KEY_CONSTRAINT == KEY_CONSTRAINT {
                    other[owf_input] &= !0x01;
                }
                if other == fixed {
                    other[owf_input] ^= 0x04;
                }
                let other = PrivateKey::<V>::decode(Copying(other.as_slice()))
                    .expect("a key that meets the constraint decodes");
                assert!(key != other);
            }
        },
        Op::Keygen => {
            let size = PrivateKey::<V>::SIZE;
            let raw = &input.key[..size];
            let (key, expected) = match input.key_source {
                0 => {
                    let expected = valid_key::<V>(raw);
                    let key = PrivateKey::<V>::decode(Copying(expected.as_slice()))
                        .expect("a key that meets the constraint decodes");
                    (key, expected)
                }
                1 => (
                    PrivateKey::<V>::arbitrary(&mut Unstructured::new(raw))
                        .expect("key bytes fill"),
                    valid_key::<V>(raw),
                ),
                _ => {
                    let key = PrivateKey::<V>::random(FuzzRng::new(raw.to_vec()));
                    let mut rng = FuzzRng::new(raw.to_vec());
                    let mut expected = vec![0; size];
                    loop {
                        rng.fill_bytes(&mut expected);
                        if expected[V::owf_input_len()] & KEY_CONSTRAINT != KEY_CONSTRAINT {
                            break;
                        }
                    }
                    (key, expected)
                }
            };
            let encoded = key.encode();
            assert_eq!(encoded.as_ref(), expected.as_slice());
            let public_key = key.public_key();
            assert_eq!(PublicKey::<V>::from(key.clone()), public_key);
            let owf_input = V::owf_input_len();
            assert_eq!(&public_key[..owf_input], &expected[..owf_input]);
            let restored = PrivateKey::<V>::decode(encoded).unwrap();
            assert!(restored == key);
            assert_eq!(format!("{key:?}"), "PrivateKey(Secret([REDACTED]))");
            assert_eq!(format!("{key}"), "PrivateKey(Secret([REDACTED]))");
            check_signature(&key, input);
        }
        Op::Certify => certify::<V>(input),
    }
}

/// Runs the input's operation under one parameter set. The crate implements the byte-array
/// conversions for each concrete key and signature type, so the decode operation checks them
/// here, where their sizes are known.
macro_rules! check_variant {
    ($variant:ty, $input:expr) => {{
        let input = $input;
        check::<$variant>(input);
        match (input.op, input.codec) {
            (Op::Decode, Codec::PublicKey) => check_array::<
                PublicKey<$variant>,
                { PublicKey::<$variant>::SIZE },
            >(
                &input.fill, input.length, input.index, input.mask
            ),
            (Op::Decode, Codec::Signature) => check_array::<
                Signature<$variant>,
                { Signature::<$variant>::SIZE },
            >(
                &input.fill, input.length, input.index, input.mask
            ),
            _ => {}
        }
    }};
}

fn fuzz(input: FuzzInput) {
    match input.variant {
        0 => check_variant!(Faest128f, &input),
        1 => check_variant!(FaestEm128f, &input),
        2 => check_variant!(Faest192f, &input),
        3 => check_variant!(FaestEm192f, &input),
        4 => check_variant!(Faest256f, &input),
        5 => check_variant!(FaestEm256f, &input),
        6 => check_variant!(Faest128s, &input),
        7 => check_variant!(FaestEm128s, &input),
        8 => check_variant!(Faest192s, &input),
        9 => check_variant!(FaestEm192s, &input),
        10 => check_variant!(Faest256s, &input),
        _ => check_variant!(FaestEm256s, &input),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

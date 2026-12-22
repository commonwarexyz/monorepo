#![no_main]

//! Exercises SLH-DSA signing, verification, key generation, fixed-size codecs, and byte-array
//! conversions under every parameter set. Each input chooses one operation; cached signatures
//! keep verification cheap.

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_codec::{
    Copying, Decode as _, DecodeExt, Encode as _, Error as CodecError, FixedSize, types::lazy::Lazy,
};
use commonware_cryptography::{
    Signer as _, Verifier as _,
    certificate::{AssemblyError, Attestation, Attester as _, Signer as _, Subject, Verifier as _},
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_fuzz::fixed_bytes::check_array;
use commonware_cryptography_slh_dsa::{
    PrivateKey, PublicKey, Signature, SlhDsaBlake3_128f, SlhDsaBlake3_128s, SlhDsaBlake3_192f,
    SlhDsaBlake3_192s, SlhDsaBlake3_256f, SlhDsaBlake3_256s, SlhDsaSha2_128f, SlhDsaSha2_128s,
    SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f,
    SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s, Variant,
    certificate::Certificate,
};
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
const MAX_SEED_LEN: usize = <SlhDsaBlake3_256f as Variant>::Seed::SIZE;
const FAST_VARIANTS: u8 = 9;
const CERT_PARTICIPANTS: usize = 3;
const BASELINE_NAMESPACE: &[u8] = b"slh-dsa-fuzz";
const BASELINE_MESSAGE: &[u8] = b"baseline";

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
    seed: [u8; MAX_SEED_LEN],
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
            0..=3 => Op::Sign,
            4..=94 => Op::Tamper,
            95..=125 => Op::Decode,
            126 => Op::Keygen,
            _ => Op::Certify,
        };
        let codec = match selector.int_in_range(0..=7u8)? {
            0..=3 => Codec::Signature,
            4..=6 => Codec::PublicKey,
            _ => Codec::PrivateKey,
        };
        let expensive = matches!(op, Op::Sign | Op::Keygen | Op::Certify)
            || matches!((op, codec), (Op::Decode, Codec::PrivateKey));
        let variant = if matches!(op, Op::Certify) {
            (variant_choice % 3) * 2
        } else if expensive {
            match variant_choice {
                0..=239 => (variant_choice % 3) * 2,
                240..=246 => 6 + ((variant_choice - 240) % 6) * 2,
                _ => (variant_choice - 247) * 2 + 1,
            }
        } else {
            match variant_choice {
                0..=191 => (variant_choice % 3) * 2,
                192..=239 => 6 + ((variant_choice - 192) % 6) * 2,
                _ => ((variant_choice - 240) % FAST_VARIANTS) * 2 + 1,
            }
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
            seed: u.arbitrary()?,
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

trait Cached: Variant {
    fn record() -> &'static OnceLock<Record<Self>>;
    fn cert_keys() -> &'static OnceLock<[PrivateKey<Self>; CERT_PARTICIPANTS]>;
}

macro_rules! cache_variants {
    ($($variant:ty),+ $(,)?) => {$ (
        impl Cached for $variant {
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
    SlhDsaBlake3_128f,
    SlhDsaBlake3_128s,
    SlhDsaBlake3_192f,
    SlhDsaBlake3_192s,
    SlhDsaBlake3_256f,
    SlhDsaBlake3_256s,
    SlhDsaSha2_128f,
    SlhDsaSha2_128s,
    SlhDsaSha2_192f,
    SlhDsaSha2_192s,
    SlhDsaSha2_256f,
    SlhDsaSha2_256s,
    SlhDsaShake128f,
    SlhDsaShake128s,
    SlhDsaShake192f,
    SlhDsaShake192s,
    SlhDsaShake256f,
    SlhDsaShake256s,
);

fn record<V: Cached>() -> &'static Record<V> {
    V::record().get_or_init(|| {
        let seed = vec![0; V::Seed::SIZE];
        let key = PrivateKey::<V>::decode(seed).expect("a seed decodes");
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
    match length {
        -1 => raw.pop().map(|_| ()),
        1 => {
            raw.push(0);
            None
        }
        _ => None,
    };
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

    commonware_cryptography_slh_dsa::impl_certificate_slh_dsa!(
        FuzzSubject<'a>,
        Vec<u8>,
        commonware_utils::N3f1
    );
}

type CertScheme<V> = scheme::Scheme<PublicKey<V>, V>;

fn certify<V: Cached>(input: &FuzzInput) {
    let mut keys = V::cert_keys()
        .get_or_init(|| {
            std::array::from_fn(|i| PrivateKey::<V>::decode(vec![i as u8; V::Seed::SIZE]).unwrap())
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
    let verifier = CertScheme::<V>::verifier(&input.namespace, participants);
    let subject = FuzzSubject {
        message: &input.message,
    };
    let strategy = Sequential;
    let mut rng = FuzzRng::new(input.seed.to_vec());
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
    let decoded =
        Certificate::<V>::decode_cfg(certificate.encode(), &verifier.certificate_codec_config())
            .expect("certificate round trips");
    assert_eq!(decoded, certificate);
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
    let encoded = certificate.encode();
    assert!(
        Certificate::<V>::decode_cfg(
            Copying(&encoded[..encoded.len() - 1]),
            &verifier.certificate_codec_config()
        )
        .is_err()
    );
    let mut long = encoded.to_vec();
    long.push(input.mask);
    assert!(
        Certificate::<V>::decode_cfg(
            Copying(long.as_slice()),
            &verifier.certificate_codec_config()
        )
        .is_err()
    );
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

fn check<V: Cached>(input: &FuzzInput) {
    let baseline = match input.op {
        Op::Sign | Op::Tamper => Some(record::<V>()),
        Op::Decode if !matches!(input.codec, Codec::PrivateKey) => Some(record::<V>()),
        _ => None,
    };
    match input.op {
        Op::Sign => {
            let baseline = baseline.unwrap();
            let sig = baseline.key.sign(&input.namespace, &input.message);
            assert!(
                baseline
                    .public_key
                    .verify(&input.namespace, &input.message, &sig)
            );
            let mut changed_message = input.message.clone();
            changed_message.push(input.mask);
            assert!(
                !baseline
                    .public_key
                    .verify(&input.namespace, &changed_message, &sig)
            );
            let mut changed_namespace = input.namespace.clone();
            changed_namespace.push(input.mask);
            assert!(
                !baseline
                    .public_key
                    .verify(&changed_namespace, &input.message, &sig)
            );
            if let Some((&first, remaining)) = input.message.split_first() {
                let mut shifted_namespace = input.namespace.clone();
                shifted_namespace.push(first);
                assert!(
                    !baseline
                        .public_key
                        .verify(&shifted_namespace, remaining, &sig)
                );
            } else if let Some((&last, remaining)) = input.namespace.split_last() {
                assert!(!baseline.public_key.verify(remaining, &[last], &sig));
            }
            if input.variant.is_multiple_of(2) && input.index.is_multiple_of(8) {
                assert_eq!(sig, baseline.key.sign(&input.namespace, &input.message));
            }
            assert_eq!(
                PublicKey::<V>::from(baseline.key.clone()),
                baseline.public_key
            );
        }
        Op::Tamper => {
            let baseline = baseline.unwrap();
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
                let baseline = baseline.unwrap();
                assert!(baseline.public_key.verify(
                    BASELINE_NAMESPACE,
                    BASELINE_MESSAGE,
                    &baseline.signature
                ));
                let decoded = check_codec(&baseline.public_key, &input.fill, input.length);
                if let Some(pk) = decoded {
                    assert_eq!(
                        pk.verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, &baseline.signature),
                        pk == baseline.public_key
                    );
                }
                let mut u = Unstructured::new(&input.fill);
                let arbitrary = PublicKey::<V>::arbitrary(&mut u).expect("key bytes fill");
                assert_eq!(
                    PublicKey::<V>::decode(arbitrary.encode()).unwrap(),
                    arbitrary
                );
            }
            Codec::Signature => {
                let baseline = baseline.unwrap();
                assert!(baseline.public_key.verify(
                    BASELINE_NAMESPACE,
                    BASELINE_MESSAGE,
                    &baseline.signature
                ));
                let decoded = check_codec(&baseline.signature, &input.fill, input.length);
                if let Some(sig) = decoded {
                    let valid =
                        baseline
                            .public_key
                            .verify(BASELINE_NAMESPACE, BASELINE_MESSAGE, &sig);
                    assert_eq!(valid, sig == baseline.signature);
                }
                let mut u = Unstructured::new(&input.fill);
                let arbitrary = Signature::<V>::arbitrary(&mut u).expect("signature bytes fill");
                assert_eq!(
                    Signature::<V>::decode(arbitrary.encode()).unwrap(),
                    arbitrary
                );
            }
            Codec::PrivateKey => {
                let seed = &input.seed[..V::Seed::SIZE];
                if input.length < 0 {
                    assert!(matches!(
                        PrivateKey::<V>::decode(Copying(&seed[..seed.len() - 1])),
                        Err(CodecError::EndOfBuffer)
                    ));
                } else if input.length > 0 {
                    let mut long = seed.to_vec();
                    long.push(input.mask);
                    assert!(matches!(
                        PrivateKey::<V>::decode(Copying(long.as_slice())),
                        Err(CodecError::ExtraData(1))
                    ));
                } else {
                    let key = PrivateKey::<V>::decode(Copying(seed)).expect("seed bytes decode");
                    assert_eq!(key.encode().as_ref(), seed);
                    assert!(key == PrivateKey::<V>::decode(Copying(seed)).unwrap());
                    let mut other = seed.to_vec();
                    flip(&mut other, input.index, input.mask);
                    assert!(key != PrivateKey::<V>::decode(Copying(other.as_slice())).unwrap());
                }
            }
        },
        Op::Keygen => {
            let seed = &input.seed[..V::Seed::SIZE];
            let key = match input.key_source {
                0 => PrivateKey::<V>::decode(Copying(seed)).expect("seed bytes decode"),
                1 => PrivateKey::<V>::arbitrary(&mut Unstructured::new(seed))
                    .expect("seed bytes fill"),
                _ => PrivateKey::<V>::random(FuzzRng::new(seed.to_vec())),
            };
            let encoded = key.encode();
            assert_eq!(encoded.len(), PrivateKey::<V>::SIZE);
            if input.key_source < 2 {
                assert_eq!(encoded.as_ref(), seed);
            } else {
                let mut expected = vec![0; V::Seed::SIZE];
                FuzzRng::new(seed.to_vec()).fill_bytes(&mut expected);
                assert_eq!(encoded.as_ref(), expected);
            }
            let public_key = key.public_key();
            assert_eq!(PublicKey::<V>::from(key.clone()), public_key);
            let n = V::Seed::SIZE / 3;
            assert_eq!(&public_key.as_ref()[..n], &encoded[2 * n..3 * n]);
            assert_eq!(format!("{key:?}"), "PrivateKey(Secret([REDACTED]))");
            assert_eq!(format!("{key}"), "PrivateKey(Secret([REDACTED]))");
            if input.variant <= 4 && input.variant.is_multiple_of(2) {
                let restored = PrivateKey::<V>::decode(encoded).unwrap();
                assert_eq!(restored.public_key(), public_key);
            }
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
        0 => check_variant!(SlhDsaBlake3_128f, &input),
        1 => check_variant!(SlhDsaBlake3_128s, &input),
        2 => check_variant!(SlhDsaSha2_128f, &input),
        3 => check_variant!(SlhDsaSha2_128s, &input),
        4 => check_variant!(SlhDsaShake128f, &input),
        5 => check_variant!(SlhDsaShake128s, &input),
        6 => check_variant!(SlhDsaBlake3_192f, &input),
        7 => check_variant!(SlhDsaBlake3_192s, &input),
        8 => check_variant!(SlhDsaSha2_192f, &input),
        9 => check_variant!(SlhDsaSha2_192s, &input),
        10 => check_variant!(SlhDsaShake192f, &input),
        11 => check_variant!(SlhDsaShake192s, &input),
        12 => check_variant!(SlhDsaBlake3_256f, &input),
        13 => check_variant!(SlhDsaBlake3_256s, &input),
        14 => check_variant!(SlhDsaSha2_256f, &input),
        15 => check_variant!(SlhDsaSha2_256s, &input),
        16 => check_variant!(SlhDsaShake256f, &input),
        _ => check_variant!(SlhDsaShake256s, &input),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

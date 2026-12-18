#![no_main]

//! Checks standalone signatures, batch verification, chained signatures, fixed-size codecs, and
//! byte-array conversions under every WOTS+C hash family and parameter set.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode as _, Error as CodecError, FixedSize};
use commonware_cryptography_fuzz::fixed_bytes::{check_array, check_format};
use commonware_cryptography_wots_c::{
    BatchItem, ChainSigner, ChainVerifier, ChainedSignature, LABEL_LEN, Label, PreparedKey,
    PublicKey, SEED_LEN, Signature, Variant, WotsCBlake3_192, WotsCBlake3_256, WotsCBlake3W16,
    WotsCBlake3W256, WotsCBlake3W256Balanced, WotsCBlake3W512, WotsCSha3_192, WotsCSha3_256,
    WotsCSha3W16, WotsCSha3W256, WotsCSha3W256Balanced, WotsCSha3W512, WotsCSha256_192,
    WotsCSha256_256, WotsCSha256W16, WotsCSha256W256, WotsCSha256W256Balanced, WotsCSha256W512,
    verify_batch,
};
use commonware_utils::FuzzRng;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;

const MAX_INPUT_BYTES: usize = 320;
const STREAM_BYTES: usize = 512;
const MAX_NAMESPACE_LEN: usize = 16;
const MAX_MESSAGE_LEN: usize = 64;
const MAX_FILL_LEN: usize = 64;
const MAX_BATCH_ITEMS: u8 = 6;
const MIN_BATCH_ITEMS: u8 = 3;
const MAX_CHAIN_STEPS: u8 = 5;
const VARIANTS: u8 = 18;

#[derive(Clone, Copy, Debug)]
enum Scenario {
    Standalone,
    Batch,
    Chain,
    Decode,
}

#[derive(Clone, Copy, Debug)]
enum Codec {
    PublicKey,
    Signature,
    ChainedSignature,
}

#[derive(Debug)]
struct FuzzInput {
    variant: u8,
    scenario: Scenario,
    codec: Codec,
    length: i8,
    mask: u8,
    index: u16,
    steps: u8,
    batch_count: u8,
    methods: [u8; MAX_CHAIN_STEPS as usize],
    seed: [u8; SEED_LEN],
    label: Label,
    counter: u64,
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
        let variant = selector.int_in_range(0..=VARIANTS - 1)?;
        let scenario = match selector.int_in_range(0..=3u8)? {
            0 => Scenario::Standalone,
            1 => Scenario::Batch,
            2 => Scenario::Chain,
            _ => Scenario::Decode,
        };
        let mut stream = selector.take_rest().to_vec();
        if stream.len() < STREAM_BYTES {
            let mut tail = vec![0; STREAM_BYTES - stream.len()];
            FuzzRng::new(raw).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let mut u = Unstructured::new(&stream);
        let codec = match u.int_in_range(0..=2u8)? {
            0 => Codec::PublicKey,
            1 => Codec::Signature,
            _ => Codec::ChainedSignature,
        };
        Ok(Self {
            variant,
            scenario,
            codec,
            length: match u.int_in_range(0..=2u8)? {
                0 => 0,
                1 => -1,
                _ => 1,
            },
            mask: u.arbitrary::<u8>()?.max(1),
            index: u.arbitrary()?,
            steps: MAX_CHAIN_STEPS - u.int_in_range(0..=MAX_CHAIN_STEPS - 1)?,
            batch_count: MIN_BATCH_ITEMS + u.int_in_range(0..=MAX_BATCH_ITEMS - MIN_BATCH_ITEMS)?,
            methods: u.arbitrary()?,
            seed: u.arbitrary()?,
            label: u.arbitrary()?,
            counter: u.arbitrary()?,
            namespace: bounded_bytes(&mut u, MAX_NAMESPACE_LEN)?,
            message: bounded_bytes(&mut u, MAX_MESSAGE_LEN)?,
            fill: bounded_bytes(&mut u, MAX_FILL_LEN)?,
        })
    }
}

fn flip(bytes: &mut [u8], index: u16, mask: u8) {
    let at = usize::from(index) % bytes.len();
    bytes[at] ^= mask;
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

fn standalone<V: Variant>(input: &FuzzInput) {
    let ns = input.namespace.as_slice();
    let msg = input.message.as_slice();
    let prepared = PreparedKey::<V>::generate(&input.seed, input.label, input.counter);
    assert_eq!(prepared.label(), input.label);
    assert_eq!(prepared.counter(), input.counter);
    let pk = prepared.public_key();
    assert_eq!(
        pk,
        PreparedKey::<V>::public_key_only(&input.seed, input.label, input.counter)
    );
    let sig = prepared.sign(ns, msg);
    assert_eq!(
        sig,
        PreparedKey::<V>::sign_stateless(&input.seed, input.label, input.counter, ns, msg)
    );
    assert!(pk.verify(input.label, input.counter, ns, msg, &sig));
    assert_eq!(
        sig.recover_public_key(input.label, input.counter, ns, msg),
        Some(pk.clone())
    );
    check_codec(&pk, &input.fill, input.length);
    check_codec(&sig, &input.fill, input.length);

    let mut changed_msg = input.message.clone();
    changed_msg.push(input.mask);
    assert!(!pk.verify(input.label, input.counter, ns, &changed_msg, &sig));
    let mut changed_ns = input.namespace.clone();
    changed_ns.push(input.mask);
    assert!(!pk.verify(input.label, input.counter, &changed_ns, msg, &sig));
    let mut changed_label = input.label;
    changed_label[usize::from(input.index) % LABEL_LEN] ^= input.mask;
    assert!(!pk.verify(changed_label, input.counter, ns, msg, &sig));
    assert!(!pk.verify(input.label, input.counter.wrapping_add(1), ns, msg, &sig));
    if let Some((&first, rest)) = msg.split_first() {
        let mut shifted_ns = input.namespace.clone();
        shifted_ns.push(first);
        assert!(!pk.verify(input.label, input.counter, &shifted_ns, rest, &sig));
    } else if let Some((&last, rest)) = ns.split_last() {
        let mut shifted_msg = vec![last];
        shifted_msg.extend_from_slice(msg);
        assert!(!pk.verify(input.label, input.counter, rest, &shifted_msg, &sig));
    }
    let mut changed_pk = pk.encode().to_vec();
    flip(&mut changed_pk, input.index, input.mask);
    let changed_pk = PublicKey::<V>::decode(changed_pk).expect("a full key decodes");
    assert!(!changed_pk.verify(input.label, input.counter, ns, msg, &sig));
    let mut changed_sig = sig.encode().to_vec();
    flip(&mut changed_sig, input.index, input.mask);
    let changed_sig = Signature::<V>::decode(changed_sig).expect("a full signature decodes");
    assert!(!pk.verify(input.label, input.counter, ns, msg, &changed_sig));
}

fn batch<V: Variant>(input: &FuzzInput) {
    assert!(verify_batch::<V>(&[]).is_empty());
    let count = usize::from(input.batch_count);
    let mut keys = Vec::with_capacity(count);
    let mut signatures = Vec::with_capacity(count);
    let mut messages = Vec::with_capacity(count);
    let mut counters = Vec::with_capacity(count);
    for i in 0..count {
        let counter = input.counter.wrapping_add(i as u64);
        let mut msg = input.message.clone();
        msg.push(i as u8);
        let pk = PreparedKey::<V>::public_key_only(&input.seed, input.label, counter);
        let sig = PreparedKey::<V>::sign_stateless(
            &input.seed,
            input.label,
            counter,
            &input.namespace,
            &msg,
        );
        assert!(pk.verify(input.label, counter, &input.namespace, &msg, &sig));
        let sig = if i % 3 == 0 {
            sig
        } else {
            let mut raw = sig.encode().to_vec();
            let at = if i % 3 == 1 {
                0
            } else {
                V::N + usize::from(input.index) % (raw.len() - V::N)
            };
            raw[at] ^= input.mask;
            Signature::<V>::decode(raw).expect("a full signature decodes")
        };
        keys.push(pk);
        signatures.push(sig);
        messages.push(msg);
        counters.push(counter);
    }
    let items: Vec<_> = (0..count)
        .map(|i| BatchItem {
            public_key: &keys[i],
            label: input.label,
            counter: counters[i],
            namespace: &input.namespace,
            message: &messages[i],
            signature: &signatures[i],
        })
        .collect();
    let individual: Vec<_> = items
        .iter()
        .map(|item| {
            item.public_key.verify(
                item.label,
                item.counter,
                item.namespace,
                item.message,
                item.signature,
            )
        })
        .collect();
    for (i, &accepted) in individual.iter().enumerate() {
        assert_eq!(accepted, i % 3 == 0);
    }
    assert_eq!(verify_batch(&items), individual);
}

fn chain<V: Variant>(input: &FuzzInput) {
    let mut signer = ChainSigner::<V>::new(input.seed, input.label);
    let mut verifier = ChainVerifier::new(input.label, signer.public_key());
    assert_eq!(signer.label(), input.label);
    assert_eq!(verifier.label(), input.label);
    for i in 0..u64::from(input.steps) {
        let current = signer.public_key();
        assert_eq!(signer.counter(), i);
        assert_eq!(
            current,
            PreparedKey::<V>::public_key_only(&input.seed, input.label, i)
        );
        let mut msg = input.message.clone();
        msg.push(i as u8);
        let sig = match input.methods[i as usize] % 3 {
            0 => signer.sign(&input.namespace, &msg),
            1 => {
                let sig = signer.sign_deferred(&input.namespace, &msg);
                if !input.index.is_multiple_of(2) {
                    signer.prepare_next();
                }
                sig
            }
            _ => {
                let split = usize::from(input.index >> 1) % (msg.len() + 1);
                let sig =
                    signer.sign_deferred_parts(&input.namespace, &[&msg[..split], &msg[split..]]);
                if !input.index.is_multiple_of(2) {
                    signer.prepare_next();
                }
                sig
            }
        }
        .expect("a fresh chain can sign");
        assert_eq!(signer.counter(), i + 1);
        assert_eq!(sig.next_public_key(), signer.public_key());
        assert_eq!(
            signer.public_key(),
            PreparedKey::<V>::public_key_only(&input.seed, input.label, i + 1)
        );
        let raw = sig.encode();
        assert_eq!(
            sig.salt_counter().to_le_bytes(),
            raw[2 * V::N - 4..2 * V::N]
        );
        check_codec(&sig, &input.fill, input.length);

        let mut checkpoint = ChainVerifier::from_counter(input.label, i, current.clone());
        assert!(checkpoint.verify(&input.namespace, &msg, &sig));
        assert_eq!(checkpoint.expected_public_key(), &signer.public_key());
        let mut wrong_label = input.label;
        wrong_label[usize::from(input.index) % LABEL_LEN] ^= input.mask;
        let mut wrong_label_verifier = ChainVerifier::from_counter(wrong_label, i, current.clone());
        assert!(!wrong_label_verifier.verify(&input.namespace, &msg, &sig));
        assert_eq!(wrong_label_verifier.counter(), i);
        assert_eq!(wrong_label_verifier.expected_public_key(), &current);
        let mut wrong_counter =
            ChainVerifier::from_counter(input.label, i.wrapping_add(1), current.clone());
        assert!(!wrong_counter.verify(&input.namespace, &msg, &sig));
        assert_eq!(wrong_counter.counter(), i + 1);
        assert_eq!(wrong_counter.expected_public_key(), &current);
        if let Some((&first, rest)) = msg.split_first() {
            let mut shifted_ns = input.namespace.clone();
            shifted_ns.push(first);
            assert!(!verifier.verify(&shifted_ns, rest, &sig));
        }
        let mut changed_msg = msg.clone();
        changed_msg.push(input.mask);
        assert!(!verifier.verify(&input.namespace, &changed_msg, &sig));
        let mut changed_ns = input.namespace.clone();
        changed_ns.push(input.mask);
        assert!(!verifier.verify(&changed_ns, &msg, &sig));
        assert_eq!(verifier.counter(), i);
        assert_eq!(verifier.expected_public_key(), &current);
        if i == 0 {
            let mut changed_raw = sig.encode().to_vec();
            flip(&mut changed_raw, input.index, input.mask);
            let changed = ChainedSignature::<V>::decode(changed_raw).unwrap();
            assert!(!verifier.verify(&input.namespace, &msg, &changed));
            assert_eq!(verifier.counter(), i);
        }
        assert!(verifier.verify(&input.namespace, &msg, &sig));
        assert_eq!(verifier.counter(), i + 1);
        assert!(!verifier.verify(&input.namespace, &msg, &sig));
        assert_eq!(verifier.counter(), i + 1);
    }
    let mut exhausted = ChainVerifier::from_counter(input.label, u64::MAX, signer.public_key());
    let expected = exhausted.expected_public_key().clone();
    let sig = signer
        .sign(&input.namespace, &input.message)
        .expect("chain has a next key");
    assert!(!exhausted.verify(&input.namespace, &input.message, &sig));
    assert_eq!(exhausted.counter(), u64::MAX);
    assert_eq!(exhausted.expected_public_key(), &expected);
}

fn decode<V: Variant>(input: &FuzzInput) {
    let pk = PreparedKey::<V>::public_key_only(&input.seed, input.label, input.counter);
    match input.codec {
        Codec::PublicKey => {
            check_codec(&pk, &input.fill, input.length);
            let arbitrary = PublicKey::<V>::arbitrary(&mut Unstructured::new(&input.fill)).unwrap();
            assert_eq!(
                PublicKey::<V>::decode(arbitrary.encode()).unwrap(),
                arbitrary
            );
        }
        Codec::Signature => {
            let sig = PreparedKey::<V>::sign_stateless(
                &input.seed,
                input.label,
                input.counter,
                &input.namespace,
                &input.message,
            );
            assert!(pk.verify(
                input.label,
                input.counter,
                &input.namespace,
                &input.message,
                &sig,
            ));
            if let Some(decoded) = check_codec(&sig, &input.fill, input.length) {
                let accepted = pk.verify(
                    input.label,
                    input.counter,
                    &input.namespace,
                    &input.message,
                    &decoded,
                );
                assert_eq!(accepted, decoded == sig);
            }
            let arbitrary = Signature::<V>::arbitrary(&mut Unstructured::new(&input.fill)).unwrap();
            assert_eq!(
                Signature::<V>::decode(arbitrary.encode()).unwrap(),
                arbitrary
            );
        }
        Codec::ChainedSignature => {
            let mut signer = ChainSigner::<V>::new(input.seed, input.label);
            let initial = signer.public_key();
            let sig = signer.sign(&input.namespace, &input.message).unwrap();
            let mut honest = ChainVerifier::new(input.label, initial.clone());
            assert!(honest.verify(&input.namespace, &input.message, &sig));
            check_format(&sig);
            if let Some(decoded) = check_codec(&sig, &input.fill, input.length) {
                let mut verifier = ChainVerifier::new(input.label, initial);
                let accepted = verifier.verify(&input.namespace, &input.message, &decoded);
                assert_eq!(accepted, decoded == sig);
            }
            let arbitrary =
                ChainedSignature::<V>::arbitrary(&mut Unstructured::new(&input.fill)).unwrap();
            assert_eq!(
                ChainedSignature::<V>::decode(arbitrary.encode()).unwrap(),
                arbitrary
            );
        }
    }
}

fn check<V: Variant>(input: &FuzzInput) {
    match input.scenario {
        Scenario::Standalone => standalone::<V>(input),
        Scenario::Batch => batch::<V>(input),
        Scenario::Chain => chain::<V>(input),
        Scenario::Decode => decode::<V>(input),
    }
}

/// Runs the input's scenario under one variant. The crate implements the byte-array
/// conversions for each concrete key and signature type, so the decode scenario checks them
/// here, where their sizes are known.
macro_rules! check_variant {
    ($variant:ty, $input:expr) => {{
        let input = $input;
        check::<$variant>(input);
        if matches!(input.scenario, Scenario::Decode) {
            match input.codec {
                Codec::Signature => check_array::<
                    Signature<$variant>,
                    { Signature::<$variant>::SIZE },
                >(
                    &input.fill, input.length, input.index, input.mask
                ),
                _ => check_array::<PublicKey<$variant>, { PublicKey::<$variant>::SIZE }>(
                    &input.fill,
                    input.length,
                    input.index,
                    input.mask,
                ),
            }
        }
    }};
}

fn fuzz(input: FuzzInput) {
    match input.variant {
        0 => check_variant!(WotsCBlake3W16, &input),
        1 => check_variant!(WotsCBlake3W256, &input),
        2 => check_variant!(WotsCBlake3W256Balanced, &input),
        3 => check_variant!(WotsCBlake3W512, &input),
        4 => check_variant!(WotsCBlake3_192, &input),
        5 => check_variant!(WotsCBlake3_256, &input),
        6 => check_variant!(WotsCSha256W16, &input),
        7 => check_variant!(WotsCSha256W256, &input),
        8 => check_variant!(WotsCSha256W256Balanced, &input),
        9 => check_variant!(WotsCSha256W512, &input),
        10 => check_variant!(WotsCSha256_192, &input),
        11 => check_variant!(WotsCSha256_256, &input),
        12 => check_variant!(WotsCSha3W16, &input),
        13 => check_variant!(WotsCSha3W256, &input),
        14 => check_variant!(WotsCSha3W256Balanced, &input),
        15 => check_variant!(WotsCSha3W512, &input),
        16 => check_variant!(WotsCSha3_192, &input),
        _ => check_variant!(WotsCSha3_256, &input),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

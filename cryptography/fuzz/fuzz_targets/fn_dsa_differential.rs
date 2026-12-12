#![no_main]

//! Compares FN-DSA verification of `commonware-cryptography-fn-dsa` with upstream
//! `fn-dsa-vrfy` 0.4.0, which the crate vendors and changes.
//!
//! Each input picks one of a few key pairs and signs a message with the crate, then verifies
//! the valid triple and mutated copies of it (signature, public key, message, swapped key, random
//! signature) with both implementations. Upstream verifies `union_unique(namespace, message)`
//! as a raw message with the empty context, which is the `mu` the crate computes.
//!
//! For every case:
//! - both public key decoders accept or both reject;
//! - the crate's signature decoder accepts exactly upstream's signature size. The crate parses
//!   the encoding (header, compressed `s2`, padding) only inside verification, so that parser
//!   is checked through the verifier result: a signature upstream's parser rejects must not be
//!   accepted by the crate;
//! - both verifiers return the same result;
//! - the unchanged triple is accepted;
//! - a changed triple is rejected: a public key and a signature have one encoding each, so
//!   an accepted change is a forgery or a second encoding.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_fn_dsa::{
    FnDsa512, FnDsa1024, PrivateKey, PublicKey, Signature, Variant,
};
use commonware_formatting::hex;
use commonware_math::algebra::Random;
use commonware_utils::{Entropy, FuzzRng, union_unique};
use fn_dsa_comm::codec::{B_INF, comp_decode, comp_encode};
use fn_dsa_vrfy::{
    DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, VerifyingKey, VerifyingKey512,
    VerifyingKey1024, signature_size,
};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::sync::OnceLock;

/// Key generation costs several signatures, so each parameter set has a few keys, made once
/// per process. Key `i` is always the key `FuzzRng` makes from the byte `i`.
const NUM_KEYS: usize = 32;

const MAX_NAMESPACE_LEN: usize = 16;
const MAX_MESSAGE_LEN: usize = 64;
const MAX_CASES: usize = 8;
const MAX_EXTENSION: usize = 16;
const MAX_COEFFICIENT_DELTA: i32 = 2 * B_INF;

/// Bytes of the header and the salt in front of the compressed `s2` of a signature.
const SIGNATURE_PREFIX_LEN: usize = 41;

/// A signature header is this value plus `logn`.
const SIGNATURE_HEADER_BASE: u8 = 0x30;

/// Bits of one packed public key coefficient.
const COEFFICIENT_BITS: u32 = 14;

/// Coefficients packed into one group of `COEFFICIENT_GROUP_BYTES` bytes.
const COEFFICIENTS_PER_GROUP: usize = 4;
const COEFFICIENT_GROUP_BYTES: usize = 7;

#[derive(Clone, Copy, Debug)]
enum ParameterSet {
    FnDsa512,
    FnDsa1024,
}

#[derive(Arbitrary, Clone, Debug)]
enum Mutation {
    None,
    SignatureBit {
        index: u16,
        bit: u8,
    },
    SignatureByte {
        index: u16,
        value: u8,
    },
    /// Changes one `s2` coefficient and encodes the signature again, so it reaches the
    /// verification kernel.
    SignatureCoefficient {
        index: u16,
        delta: i16,
    },
    SignatureTruncate {
        len: u16,
    },
    SignatureExtend {
        count: u8,
        value: u8,
    },
    PublicKeyBit {
        index: u16,
        bit: u8,
    },
    PublicKeyByte {
        index: u16,
        value: u8,
    },
    /// Writes a 14-bit value (any value, also one not below the modulus) into one packed
    /// coefficient of `h`.
    PublicKeyCoefficient {
        index: u16,
        value: u16,
    },
    PublicKeyTruncate {
        len: u16,
    },
    PublicKeyExtend {
        count: u8,
        value: u8,
    },
    MessageBit {
        index: u16,
        bit: u8,
    },
    MessageTruncate {
        len: u8,
    },
    MessageExtend {
        count: u8,
        value: u8,
    },
    /// Moves one byte across the boundary between namespace and message.
    NamespaceShift {
        into_namespace: bool,
    },
    SwapKey {
        other: u8,
    },
    RandomSignature {
        keep_header: bool,
    },
    SignatureHeader {
        value: u8,
    },
    PublicKeyHeader {
        value: u8,
    },
}

#[derive(Debug)]
struct FuzzInput {
    parameter_set: ParameterSet,
    key: u8,
    namespace: Vec<u8>,
    message: Vec<u8>,
    cases: Vec<Mutation>,
    entropy: Entropy,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    (0..len).map(|_| u.arbitrary()).collect()
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // One byte selects the parameter set, so one-byte inputs reach both.
        let parameter_set = if u.arbitrary()? {
            ParameterSet::FnDsa1024
        } else {
            ParameterSet::FnDsa512
        };
        let key = u.arbitrary()?;
        let namespace = bounded_bytes(u, MAX_NAMESPACE_LEN)?;
        let message = bounded_bytes(u, MAX_MESSAGE_LEN)?;
        let num_cases = u.int_in_range(1..=MAX_CASES)?;
        let cases = (0..num_cases)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        let entropy = u.arbitrary()?;
        Ok(Self {
            parameter_set,
            key,
            namespace,
            message,
            cases,
            entropy,
        })
    }
}

/// One triple handed to both verifiers.
#[derive(Clone, PartialEq, Eq)]
struct Case {
    public_key: Vec<u8>,
    signature: Vec<u8>,
    namespace: Vec<u8>,
    message: Vec<u8>,
}

impl core::fmt::Debug for Case {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Case")
            .field("public_key", &hex(&self.public_key))
            .field("signature", &hex(&self.signature))
            .field("namespace", &hex(&self.namespace))
            .field("message", &hex(&self.message))
            .finish()
    }
}

fn flip_bit(bytes: &mut [u8], index: u16, bit: u8) {
    if bytes.is_empty() {
        return;
    }
    let i = usize::from(index) % bytes.len();
    bytes[i] ^= 1 << (bit % 8);
}

fn set_byte(bytes: &mut [u8], index: u16, value: u8) {
    if bytes.is_empty() {
        return;
    }
    let i = usize::from(index) % bytes.len();
    bytes[i] = value;
}

fn extend(bytes: &mut Vec<u8>, count: u8, value: u8) {
    let count = 1 + usize::from(count) % MAX_EXTENSION;
    bytes.extend(core::iter::repeat_n(value, count));
}

/// Adds `delta` to one `s2` coefficient, clamped to the encodable range, and encodes the
/// signature again with upstream's encoder. Leaves the signature unchanged when it does not
/// decode or the new `s2` does not fit.
fn change_coefficient(signature: &mut [u8], n: usize, index: u16, delta: i16) {
    let mut s2 = vec![0i16; n];
    if !comp_decode(&signature[SIGNATURE_PREFIX_LEN..], &mut s2) {
        return;
    }
    let i = usize::from(index) % n;
    let delta = i32::from(delta) % (MAX_COEFFICIENT_DELTA + 1);
    let value = (i32::from(s2[i]) + delta).clamp(-B_INF, B_INF);
    s2[i] = i16::try_from(value).expect("clamped to the encodable range");
    let mut encoded = vec![0u8; signature.len() - SIGNATURE_PREFIX_LEN];
    if comp_encode(&s2, &mut encoded) {
        signature[SIGNATURE_PREFIX_LEN..].copy_from_slice(&encoded);
    }
}

/// Writes the low 14 bits of `value` into packed coefficient `index` of the public key.
fn set_coefficient(public_key: &mut [u8], n: usize, index: u16, value: u16) {
    let i = usize::from(index) % n;
    let start = 1 + (i / COEFFICIENTS_PER_GROUP) * COEFFICIENT_GROUP_BYTES;
    let group = &mut public_key[start..start + COEFFICIENT_GROUP_BYTES];
    let mut word = [0u8; 8];
    word[..COEFFICIENT_GROUP_BYTES].copy_from_slice(group);
    let mut word = u64::from_le_bytes(word);
    let shift = (i % COEFFICIENTS_PER_GROUP) as u32 * COEFFICIENT_BITS;
    let mask = ((1u64 << COEFFICIENT_BITS) - 1) << shift;
    word = (word & !mask) | ((u64::from(value) << shift) & mask);
    group.copy_from_slice(&word.to_le_bytes()[..COEFFICIENT_GROUP_BYTES]);
}

type KeyCache<V> = [OnceLock<PrivateKey<V>>; NUM_KEYS];

static KEYS_512: KeyCache<FnDsa512> = [const { OnceLock::new() }; NUM_KEYS];
static KEYS_1024: KeyCache<FnDsa1024> = [const { OnceLock::new() }; NUM_KEYS];

fn key<V: Variant>(keys: &KeyCache<V>, index: u8) -> &PrivateKey<V> {
    let index = usize::from(index) % NUM_KEYS;
    keys[index].get_or_init(|| {
        let index = u8::try_from(index).expect("fewer than 256 keys");
        PrivateKey::random(FuzzRng::new(vec![index]))
    })
}

fn mutate<V: Variant>(
    original: &Case,
    mutation: &Mutation,
    logn: u32,
    keys: &KeyCache<V>,
    key_index: u8,
    rng: &mut FuzzRng,
) -> Case {
    let n = 1usize << logn;
    let mut case = original.clone();
    match *mutation {
        Mutation::None => {}
        Mutation::SignatureBit { index, bit } => flip_bit(&mut case.signature, index, bit),
        Mutation::SignatureByte { index, value } => set_byte(&mut case.signature, index, value),
        Mutation::SignatureCoefficient { index, delta } => {
            change_coefficient(&mut case.signature, n, index, delta)
        }
        Mutation::SignatureTruncate { len } => case
            .signature
            .truncate(usize::from(len) % case.signature.len()),
        Mutation::SignatureExtend { count, value } => extend(&mut case.signature, count, value),
        Mutation::PublicKeyBit { index, bit } => flip_bit(&mut case.public_key, index, bit),
        Mutation::PublicKeyByte { index, value } => set_byte(&mut case.public_key, index, value),
        Mutation::PublicKeyCoefficient { index, value } => {
            set_coefficient(&mut case.public_key, n, index, value)
        }
        Mutation::PublicKeyTruncate { len } => case
            .public_key
            .truncate(usize::from(len) % case.public_key.len()),
        Mutation::PublicKeyExtend { count, value } => extend(&mut case.public_key, count, value),
        Mutation::MessageBit { index, bit } => {
            if case.message.is_empty() {
                flip_bit(&mut case.namespace, index, bit)
            } else {
                flip_bit(&mut case.message, index, bit)
            }
        }
        Mutation::MessageTruncate { len } => {
            let len = usize::from(len) % (case.message.len() + 1);
            case.message.truncate(len)
        }
        Mutation::MessageExtend { count, value } => extend(&mut case.message, count, value),
        Mutation::NamespaceShift { into_namespace } => {
            if into_namespace && !case.message.is_empty() {
                let byte = case.message.remove(0);
                case.namespace.push(byte);
            } else if let Some(byte) = case.namespace.pop() {
                case.message.insert(0, byte);
            } else {
                case.namespace.push(0);
            }
        }
        Mutation::SwapKey { other } => {
            let mut other = usize::from(other) % NUM_KEYS;
            if other == usize::from(key_index) % NUM_KEYS {
                other = (other + 1) % NUM_KEYS;
            }
            let other = u8::try_from(other).expect("fewer than 256 keys");
            case.public_key = key(keys, other).public_key().as_ref().to_vec()
        }
        Mutation::SignatureHeader { value } => case.signature[0] = value,
        Mutation::PublicKeyHeader { value } => case.public_key[0] = value,
        Mutation::RandomSignature { keep_header } => {
            rng.fill_bytes(&mut case.signature);
            if keep_header {
                case.signature[0] = original.signature[0];
            }
        }
    }
    case
}

/// Upstream's signature parsing, the steps its `verify` takes before any arithmetic.
fn upstream_parses(signature: &[u8], logn: u32) -> bool {
    let mut s2 = vec![0i16; 1usize << logn];
    signature.len() == signature_size(logn)
        && u32::from(signature[0]) == u32::from(SIGNATURE_HEADER_BASE) + logn
        && comp_decode(&signature[SIGNATURE_PREFIX_LEN..], &mut s2)
}

fn check<V: Variant, U: VerifyingKey>(
    original: &Case,
    mutation: &Mutation,
    case: &Case,
    logn: u32,
) {
    let upstream_parse = upstream_parses(&case.signature, logn);
    let ours_signature = Signature::<V>::decode(Copying(&case.signature)).ok();
    assert_eq!(
        ours_signature.is_some(),
        case.signature.len() == signature_size(logn),
        "signature decoders disagree on the size: upstream parses = {upstream_parse}, \
         {mutation:?} {case:?}"
    );

    let ours_key = PublicKey::<V>::decode(Copying(&case.public_key)).ok();
    let upstream_key = U::decode(&case.public_key);
    assert_eq!(
        ours_key.is_some(),
        upstream_key.is_some(),
        "public key decoders disagree: upstream parses = {upstream_parse}, \
         {mutation:?} {case:?}"
    );
    let (Some(ours_key), Some(upstream_key)) = (ours_key, upstream_key) else {
        return;
    };

    let ours = ours_signature
        .is_some_and(|signature| ours_key.verify(&case.namespace, &case.message, &signature));
    let upstream = upstream_key.verify(
        &case.signature,
        &DOMAIN_NONE,
        &HASH_ID_RAW,
        &union_unique(&case.namespace, &case.message),
    );
    assert!(
        upstream_parse || !ours,
        "accepted a signature upstream does not parse: upstream parses = {upstream_parse}, \
         {mutation:?} {case:?}"
    );
    assert_eq!(
        ours, upstream,
        "verifiers disagree (ours, upstream), upstream parses = {upstream_parse}: \
         {mutation:?} {case:?}"
    );
    assert_eq!(
        ours,
        case == original,
        "accepted a changed triple or rejected the signed one: upstream parses = {upstream_parse}, \
         {mutation:?} {case:?}"
    );
}

fn run<V: Variant, U: VerifyingKey>(input: FuzzInput, logn: u32, keys: &KeyCache<V>) {
    let mut rng = FuzzRng::from(input.entropy);
    let private_key = key(keys, input.key);
    let signature = private_key.sign(&input.namespace, &input.message);
    let original = Case {
        public_key: private_key.public_key().as_ref().to_vec(),
        signature: signature.as_ref().to_vec(),
        namespace: input.namespace,
        message: input.message,
    };
    for mutation in &input.cases {
        let case = mutate(&original, mutation, logn, keys, input.key, &mut rng);
        check::<V, U>(&original, mutation, &case, logn);
    }
}

fn fuzz(input: FuzzInput) {
    match input.parameter_set {
        ParameterSet::FnDsa512 => {
            run::<FnDsa512, VerifyingKey512>(input, FN_DSA_LOGN_512, &KEYS_512)
        }
        ParameterSet::FnDsa1024 => {
            run::<FnDsa1024, VerifyingKey1024>(input, FN_DSA_LOGN_1024, &KEYS_1024)
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

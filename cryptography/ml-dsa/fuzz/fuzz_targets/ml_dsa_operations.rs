#![no_main]

//! Signs one message under one parameter set on the public API of
//! `commonware-cryptography-ml-dsa`, on aws-lc (the variants at the crate root) and on the
//! implementation of the crate (the variants in `native`), and checks that:
//! - a seed decodes to the same public key on both, and a private key encodes back to its seed;
//! - signing is deterministic and both give the same signature, which verifies on both;
//! - both reject the signature under a changed signature, public key, namespace or message: a
//!   key and a signature have one encoding each, so an accepted change is a forgery or a second
//!   encoding;
//! - both reject the signature under the same bytes split at another point between namespace
//!   and message: the signature binds where the namespace ends;
//! - public keys and signatures decode from their encodings and from slices, and bytes of
//!   another length do not decode.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, Error as CodecError};
use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, PrivateKey, PublicKey, Signature, Variant, native,
};
use libfuzzer_sys::fuzz_target;

const SEED_LEN: usize = 32;
const MAX_NAMESPACE_LEN: usize = 16;
const MAX_MESSAGE_LEN: usize = 64;

/// Largest distance from the encoded size of a length that does not decode.
const LENGTH_SLACK: u16 = 2;

#[derive(Clone, Copy, Debug)]
enum ParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// Flips at least one bit of the byte at `index` (modulo the length).
#[derive(Arbitrary, Clone, Copy, Debug)]
struct Flip {
    index: u16,
    mask: u8,
}

impl Flip {
    fn apply(&self, bytes: &mut [u8]) {
        let at = usize::from(self.index) % bytes.len();
        bytes[at] ^= self.mask.max(1);
    }
}

#[derive(Debug)]
struct FuzzInput {
    parameter_set: ParameterSet,
    signature_flip: Flip,
    public_key_flip: Flip,
    /// Byte appended to the namespace and to the message for the changed ones.
    extension: u8,
    /// Distance of the wrong length from the encoded size, below it when `shorter`.
    distance: u16,
    shorter: bool,
    seed: [u8; SEED_LEN],
    namespace: Vec<u8>,
    message: Vec<u8>,
}

/// Draws up to `max` bytes, fewer when the input has run out.
fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?.min(u.len());
    Ok(u.bytes(len)?.to_vec())
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let parameter_set = match u.int_in_range(0..=2u8)? {
            0 => ParameterSet::MlDsa44,
            1 => ParameterSet::MlDsa65,
            _ => ParameterSet::MlDsa87,
        };
        // The small fields come first, so that short inputs vary them.
        Ok(Self {
            parameter_set,
            signature_flip: u.arbitrary()?,
            public_key_flip: u.arbitrary()?,
            extension: u.arbitrary()?,
            distance: u.int_in_range(1..=LENGTH_SLACK)?,
            shorter: u.arbitrary()?,
            seed: u.arbitrary()?,
            namespace: bounded_bytes(u, MAX_NAMESPACE_LEN)?,
            message: bounded_bytes(u, MAX_MESSAGE_LEN)?,
        })
    }
}

impl FuzzInput {
    /// `bytes` cut or extended with zeros to a length that is not `bytes.len()`.
    fn wrong_length(&self, bytes: &[u8]) -> Vec<u8> {
        let distance = usize::from(self.distance);
        let mut wrong = bytes.to_vec();
        if self.shorter {
            wrong.truncate(bytes.len() - distance);
        } else {
            wrong.resize(bytes.len() + distance, 0);
        }
        wrong
    }
}

/// `namespace || message` split one byte later, or one byte earlier when `message` is empty.
/// Both empty have no other split.
fn shift(namespace: &[u8], message: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if let Some((first, rest)) = message.split_first() {
        let mut namespace = namespace.to_vec();
        namespace.push(*first);
        Some((namespace, rest.to_vec()))
    } else {
        let (last, rest) = namespace.split_last()?;
        Some((rest.to_vec(), vec![*last]))
    }
}

/// Checks the codec of the public key and the signature of the variant `V`, and returns them
/// decoded from slices with the flips of `input` applied.
fn changed<V: Variant>(
    input: &FuzzInput,
    public_key: &PublicKey<V>,
    signature: &Signature<V>,
) -> (PublicKey<V>, Signature<V>)
where
    for<'b> PublicKey<V>: TryFrom<&'b [u8], Error = CodecError>,
    for<'b> Signature<V>: TryFrom<&'b [u8], Error = CodecError>,
{
    let encoded = public_key.encode();
    assert_eq!(
        &PublicKey::<V>::decode(Copying(&encoded)).expect("an encoding decodes"),
        public_key
    );
    assert!(PublicKey::<V>::decode(Copying(&input.wrong_length(&encoded))).is_err());
    let encoded = signature.encode();
    assert_eq!(
        &Signature::<V>::try_from(encoded.as_ref()).expect("an encoding decodes"),
        signature
    );
    assert!(Signature::<V>::try_from(input.wrong_length(&encoded).as_slice()).is_err());

    let mut public_key = public_key.to_vec();
    input.public_key_flip.apply(&mut public_key);
    let mut signature = signature.to_vec();
    input.signature_flip.apply(&mut signature);
    (
        PublicKey::<V>::try_from(public_key.as_slice()).expect("any bytes of its size decode"),
        Signature::<V>::try_from(signature.as_slice()).expect("any bytes of its size decode"),
    )
}

/// Checks the variant `A` of aws-lc against the variant `N` of the implementation of the crate,
/// both of one parameter set.
fn check<A: Variant, N: Variant>(input: &FuzzInput)
where
    for<'b> PublicKey<A>: TryFrom<&'b [u8], Error = CodecError>,
    for<'b> Signature<A>: TryFrom<&'b [u8], Error = CodecError>,
    for<'b> PublicKey<N>: TryFrom<&'b [u8], Error = CodecError>,
    for<'b> Signature<N>: TryFrom<&'b [u8], Error = CodecError>,
{
    let (namespace, message) = (input.namespace.as_slice(), input.message.as_slice());

    let private_key_a = PrivateKey::<A>::decode(Copying(&input.seed)).expect("any seed decodes");
    let private_key_n = PrivateKey::<N>::decode(Copying(&input.seed)).expect("any seed decodes");
    assert_eq!(private_key_a.encode().as_ref(), &input.seed);
    assert_eq!(private_key_n.encode().as_ref(), &input.seed);
    let public_key_a = private_key_a.public_key();
    let public_key_n = private_key_n.public_key();
    assert_eq!(
        public_key_a.as_ref(),
        public_key_n.as_ref(),
        "backends derive different public keys from one seed"
    );
    assert_eq!(PublicKey::from(private_key_a.clone()), public_key_a);

    let signature_a = private_key_a.sign(namespace, message);
    let signature_n = private_key_n.sign(namespace, message);
    assert_eq!(
        signature_a,
        private_key_a.sign(namespace, message),
        "aws-lc signing is not deterministic"
    );
    assert_eq!(
        signature_a.as_ref(),
        signature_n.as_ref(),
        "backends sign one message differently"
    );
    assert!(public_key_a.verify(namespace, message, &signature_a));
    assert!(public_key_n.verify(namespace, message, &signature_n));

    let mut extended = message.to_vec();
    extended.push(input.extension);
    assert!(!public_key_a.verify(namespace, &extended, &signature_a));
    assert!(!public_key_n.verify(namespace, &extended, &signature_n));
    let mut extended = namespace.to_vec();
    extended.push(input.extension);
    assert!(!public_key_a.verify(&extended, message, &signature_a));
    assert!(!public_key_n.verify(&extended, message, &signature_n));

    let (changed_key_a, changed_signature_a) = changed(input, &public_key_a, &signature_a);
    let (changed_key_n, changed_signature_n) = changed(input, &public_key_n, &signature_n);
    assert!(!public_key_a.verify(namespace, message, &changed_signature_a));
    assert!(!public_key_n.verify(namespace, message, &changed_signature_n));
    assert!(!changed_key_a.verify(namespace, message, &signature_a));
    assert!(!changed_key_n.verify(namespace, message, &signature_n));

    // An empty namespace and message have no other split, so they sign one more byte for
    // this check.
    let (namespace, message, signature_a, signature_n) = match shift(namespace, message) {
        Some(_) => (
            namespace.to_vec(),
            message.to_vec(),
            signature_a,
            signature_n,
        ),
        None => {
            let message = vec![input.extension];
            let signature_a = private_key_a.sign(&[], &message);
            let signature_n = private_key_n.sign(&[], &message);
            assert_eq!(
                signature_a.as_ref(),
                signature_n.as_ref(),
                "backends sign one message differently"
            );
            assert!(public_key_a.verify(&[], &message, &signature_a));
            assert!(public_key_n.verify(&[], &message, &signature_n));
            (Vec::new(), message, signature_a, signature_n)
        }
    };
    let (shifted_namespace, shifted_message) =
        shift(&namespace, &message).expect("namespace or message is not empty");
    assert!(!public_key_a.verify(&shifted_namespace, &shifted_message, &signature_a));
    assert!(!public_key_n.verify(&shifted_namespace, &shifted_message, &signature_n));
}

fn fuzz(input: FuzzInput) {
    match input.parameter_set {
        ParameterSet::MlDsa44 => check::<MlDsa44, native::MlDsa44>(&input),
        ParameterSet::MlDsa65 => check::<MlDsa65, native::MlDsa65>(&input),
        ParameterSet::MlDsa87 => check::<MlDsa87, native::MlDsa87>(&input),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

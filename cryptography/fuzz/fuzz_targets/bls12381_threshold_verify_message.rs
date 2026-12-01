#![no_main]

//! Verify partial signatures against the sharing their shares come from.
//!
//! A dealing gives a sharing and one share for each participant. A participant signs a message
//! with its share. `threshold::verify_message` must accept the partial signature against the
//! sharing, and must reject it once one thing is wrong: the message, the namespace, the index it
//! claims, or the dealing its share comes from.

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_cryptography::bls12381::{
    dkg::feldman_desmedt as dkg,
    primitives::{
        Error,
        ops::threshold,
        sharing::Mode,
        variant::{MinPk, MinSig, Variant},
    },
};
use commonware_utils::{N3f1, Participant, TestRng};
use libfuzzer_sys::fuzz_target;
use std::num::NonZeroU32;

/// With two participants there is always another index to claim.
const MIN_PARTICIPANTS: u32 = 2;
const MAX_PARTICIPANTS: u32 = 8;
const MAX_NAMESPACE: usize = 16;
const MAX_MESSAGE: usize = 64;

/// Indexes above the participants that a partial signature may claim.
const MAX_UNKNOWN: u32 = 4;

#[derive(Clone, Copy, Debug)]
enum Curve {
    MinPk,
    MinSig,
}

#[derive(Debug)]
struct FuzzInput {
    curve: Curve,
    participants: u32,
    signer: u32,
    seed: u64,
    namespace: Vec<u8>,
    message: Vec<u8>,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    Ok(u.bytes(len.min(u.len()))?.to_vec())
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let curve = match u.int_in_range(0..=3u8)? {
            0..=1 => Curve::MinPk,
            _ => Curve::MinSig,
        };

        // An exhausted input yields the largest committee.
        let participants =
            MAX_PARTICIPANTS - u.int_in_range(0..=MAX_PARTICIPANTS - MIN_PARTICIPANTS)?;
        let signer = u.int_in_range(0..=participants - 1)?;
        let seed = u.arbitrary()?;
        let namespace = bounded_bytes(u, MAX_NAMESPACE)?;
        let message = bounded_bytes(u, MAX_MESSAGE)?;
        Ok(Self {
            curve,
            participants,
            signer,
            seed,
            namespace,
            message,
        })
    }
}

/// `bytes` with one more byte, so that it always differs from `bytes`.
fn other(bytes: &[u8]) -> Vec<u8> {
    let mut other = bytes.to_vec();
    other.push(0);
    other
}

fn fuzz_curve<V: Variant>(input: &FuzzInput) {
    let FuzzInput {
        participants,
        signer,
        seed,
        namespace,
        message,
        ..
    } = input;
    let total = NonZeroU32::new(*participants).expect("at least two participants");
    let mut rng = TestRng::new(*seed);
    let (sharing, shares) = dkg::deal_anonymous::<V, N3f1>(&mut rng, Mode::NonZeroCounter, total);
    let partial = threshold::sign_message::<V>(&shares[*signer as usize], namespace, message);

    threshold::verify_message::<V>(&sharing, namespace, message, &partial)
        .expect("a partial signature of a share of the sharing must verify");

    // The same signature with one thing wrong. The seed also picks which other participant's
    // index it claims.
    let step = 1 + (seed % u64::from(participants - 1)) as u32;
    let mut claimed = partial.clone();
    claimed.index = shares[((signer + step) % participants) as usize].index;
    let (foreign, _) = dkg::deal_anonymous::<V, N3f1>(&mut rng, Mode::NonZeroCounter, total);
    let rejected = [
        (
            "another message",
            threshold::verify_message::<V>(&sharing, namespace, &other(message), &partial),
        ),
        (
            "another namespace",
            threshold::verify_message::<V>(&sharing, &other(namespace), message, &partial),
        ),
        (
            "the index of another participant",
            threshold::verify_message::<V>(&sharing, namespace, message, &claimed),
        ),
        (
            "the sharing of another dealing",
            threshold::verify_message::<V>(&foreign, namespace, message, &partial),
        ),
    ];
    for (wrong, result) in rejected {
        assert!(
            matches!(result, Err(Error::InvalidSignature)),
            "a partial signature verified with {wrong}: {result:?}"
        );
    }

    // An index the sharing does not have names no key to verify against.
    let mut unknown = partial;
    unknown.index = Participant::new(participants + (seed % u64::from(MAX_UNKNOWN)) as u32);
    let result = threshold::verify_message::<V>(&sharing, namespace, message, &unknown);
    assert!(
        matches!(result, Err(Error::InvalidIndex)),
        "an index outside the sharing: {result:?}"
    );
}

fn fuzz(input: FuzzInput) {
    match input.curve {
        Curve::MinPk => fuzz_curve::<MinPk>(&input),
        Curve::MinSig => fuzz_curve::<MinSig>(&input),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

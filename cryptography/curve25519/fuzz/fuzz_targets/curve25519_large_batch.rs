#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography::{BatchEntry, BatchVerifier};
use commonware_cryptography_curve25519::signing::{Signature, SigningKey, VerifyingKey};
use commonware_math::algebra::Random as _;
use commonware_parallel::{
    Rayon, Sequential, Strategy,
    mocks::{self, Explorer},
};
use commonware_utils::{FuzzRng, NZUsize};
use libfuzzer_sys::fuzz_target;
use rand_core::{CryptoRng, Rng as _};
use std::sync::LazyLock;

const MIN_SIGNATURES: usize = 1;
/// A batch of `n` signatures by distinct signers is one multi-scalar multiplication of about
/// `2 * n + 1` terms. This bound puts the largest batches above the term count where every
/// backend's serial multiplication leaves Straus's method for the bucket method.
const MAX_SIGNATURES: usize = 256;
/// Namespaces and messages are at most this long.
const MAX_PAYLOAD: usize = 64;
const SEED_BYTES: usize = 8;
const PLANNED_TASKS: usize = 4;

/// A one-worker pool that plans for several tasks, built once. The explorer on it takes the
/// parallel shape of batch verification as a multi-core verifier does, and runs its tasks one
/// after another.
static POOL: LazyLock<Rayon> = LazyLock::new(|| mocks::inline(NZUsize!(PLANNED_TASKS)));

/// What replaces one honest entry of the batch.
#[derive(Debug)]
enum Fault {
    None,
    /// The signature at the index is replaced by one sampled through its `Arbitrary`
    /// implementation.
    Signature(usize, Signature),
    /// The key at the index is replaced by one sampled through its `Arbitrary` implementation: a
    /// curve point of any order, in a canonical or a non-canonical encoding.
    Key(usize, VerifyingKey),
    /// The entry at the index carries the signature of the entry after it.
    Shifted(usize),
}

#[derive(Debug)]
struct FuzzInput {
    seed: [u8; SEED_BYTES],
    signatures: usize,
    /// Entry `i` is signed by signer `i % signers`, so fewer signers than signatures repeat keys.
    signers: usize,
    fault: Fault,
    namespace: Vec<u8>,
    message: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // An exhausted input samples the start of every range. Both counts are sampled as a
        // distance below their maximum, so the shortest inputs verify the largest batch of
        // distinct signers.
        let signatures = MAX_SIGNATURES - u.int_in_range(0..=MAX_SIGNATURES - MIN_SIGNATURES)?;
        let signers = signatures - u.int_in_range(0..=signatures - 1)?;

        // libFuzzer starts from inputs of a few bytes and lengthens them slowly, so the shape of
        // the batch and of its fault is sampled from the first four bytes, before the seed.
        let kind = u.int_in_range(0u8..=3)?;
        let index = u.choose_index(signatures)?;
        let seed = u.arbitrary()?;
        let fault = match kind {
            0 => Fault::None,
            1 => Fault::Signature(index, u.arbitrary()?),
            2 => Fault::Key(index, u.arbitrary()?),
            _ => Fault::Shifted(index),
        };
        Ok(Self {
            seed,
            signatures,
            signers,
            fault,
            namespace: payload(u)?,
            message: payload(u)?,
        })
    }
}

fn payload(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=MAX_PAYLOAD)?;
    Ok(u.bytes(len)?.to_vec())
}

type Entry = (VerifyingKey, Vec<u8>, Signature);

fn verify_with(
    rng: &mut impl CryptoRng,
    batch: &[Entry],
    namespace: &[u8],
    strategy: &impl Strategy,
) -> bool {
    VerifyingKey::verify_batch(
        rng,
        batch,
        |_, (public_key, message, signature)| BatchEntry {
            namespace,
            message,
            public_key,
            signature,
        },
        strategy,
    )
}

fn fuzz(input: FuzzInput) {
    let FuzzInput {
        seed,
        signatures,
        signers,
        fault,
        namespace,
        message,
    } = input;
    let mut rng = FuzzRng::new(seed.to_vec());
    let keys: Vec<_> = (0..signers).map(|_| SigningKey::random(&mut rng)).collect();

    // Every entry signs its own message, so repeated signers contribute distinct signatures.
    let mut batch: Vec<Entry> = (0..signatures)
        .map(|index| {
            let key = &keys[index % signers];
            let mut message = message.clone();
            message.extend_from_slice(&index.to_le_bytes());
            let signature = key.sign(&namespace, &message);
            (key.verifying_key(), message, signature)
        })
        .collect();
    let verifies_alone = |batch: &[Entry]| {
        batch
            .iter()
            .all(|(key, message, signature)| key.verify(&namespace, message, signature))
    };
    assert!(verifies_alone(&batch), "an honest signature is rejected");

    match fault {
        Fault::None => {}
        Fault::Signature(index, signature) => batch[index].2 = signature,
        Fault::Key(index, key) => batch[index].0 = key,
        Fault::Shifted(index) => batch[index].2 = batch[(index + 1) % signatures].2.clone(),
    }

    // The batch is verified serially and in the shape the seed picks for each call. Both
    // verdicts must be the verdict of verifying every entry alone.
    let expected = verifies_alone(&batch);
    let shapes = Explorer::seeded(&POOL, rng.next_u64());
    assert_eq!(
        verify_with(&mut rng, &batch, &namespace, &Sequential),
        expected,
        "serial batch verdict differs from verifying every entry alone"
    );
    assert_eq!(
        verify_with(&mut rng, &batch, &namespace, &shapes),
        expected,
        "shaped batch verdict differs from verifying every entry alone"
    );
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

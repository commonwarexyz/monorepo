//! Differential fuzz driver for `commonware-cryptography` Reed-Solomon engines.
//!
//! A single [`fuzz`] driver encodes and decodes through the engine under test, selected by the
//! type parameter, with every [`Engine`] operation checked against the [`Naive`] reference on a
//! copy of its input. Peers on different architectures exchange shards, so every engine must
//! agree with the reference exactly, not merely roundtrip with itself.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography::reed_solomon::{
    Decoder, Error, Plan,
    engine::{DefaultEngine, Engine, GF_ORDER, GfElement, Naive, SHARD_CHUNK_BYTES, ShardsRefMut},
    rate::{DefaultRateDecoder, DefaultRateEncoder, RateDecoder, RateEncoder},
};
use commonware_utils::TestRng;
use rand::{RngExt as _, seq::SliceRandom};

const MAX_SHARDS: usize = 256;
const MAX_SHARD_BYTES: usize = 3 * SHARD_CHUNK_BYTES;

/// The departures from the received indices a scenario's [`Plan`] may take, one per scenario,
/// picked by the seed.
const DEPARTURES: [Departure; 6] = [
    Departure::None,
    Departure::InvalidOriginal,
    Departure::InvalidRecovery,
    Departure::RepeatedOriginal,
    Departure::RepeatedRecovery,
    Departure::TooFew,
];

#[derive(Debug)]
pub struct FuzzInput {
    original_count: usize,
    recovery_count: usize,
    shard_bytes: usize,
    compute_recovery: bool,
    seed: u64,
    original_received: Vec<bool>,
    recovery_received: Vec<bool>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let original_count = u.int_in_range(1..=MAX_SHARDS)?;
        let recovery_count = u.int_in_range(1..=MAX_SHARDS)?;
        let shard_bytes = 2 * u.int_in_range(1..=MAX_SHARD_BYTES / 2)?;
        let compute_recovery = u.arbitrary()?;
        // The fuzzer picks how many originals are missing and how many spare recovery shards
        // are supplied (the decode is always solvable); a seeded RNG picks which ones, so
        // erasure positions stay uniform at any shard count without consuming input bytes.
        let missing = u.int_in_range(0..=original_count.min(recovery_count))?;
        let supplied = missing + u.int_in_range(0..=recovery_count - missing)?;
        let seed = u.arbitrary()?;

        let mut rng = TestRng::new(seed);
        let original_received = received_mask(&mut rng, original_count, original_count - missing);
        let recovery_received = received_mask(&mut rng, recovery_count, supplied);

        Ok(FuzzInput {
            original_count,
            recovery_count,
            shard_bytes,
            compute_recovery,
            seed,
            original_received,
            recovery_received,
        })
    }
}

fn received_mask(rng: &mut TestRng, count: usize, received: usize) -> Vec<bool> {
    let mut indices = (0..count).collect::<Vec<_>>();
    indices.shuffle(rng);
    let mut mask = vec![false; count];
    for index in &indices[..received] {
        mask[*index] = true;
    }
    mask
}

/// [`Engine`] that runs every operation through `E` and [`Naive`], keeps the output of `E`, and
/// asserts the two agree wherever the [`Engine`] contract defines the result.
struct Checked<E> {
    engine: E,
    naive: Naive,
}

impl<E: Default> Default for Checked<E> {
    fn default() -> Self {
        Self {
            engine: E::default(),
            naive: Naive::default(),
        }
    }
}

/// Owned copy of a [`ShardsRefMut`] for running the reference operation on.
struct Shards {
    shard_count: usize,
    chunk_count: usize,
    data: Vec<[u8; SHARD_CHUNK_BYTES]>,
}

impl Shards {
    fn copy_of(shards: &ShardsRefMut<'_>) -> Self {
        let shard_count = shards.len();
        let chunk_count = if shard_count == 0 { 0 } else { shards[0].len() };
        let data = (0..shard_count)
            .flat_map(|index| shards[index].iter().copied())
            .collect();
        Self {
            shard_count,
            chunk_count,
            data,
        }
    }

    fn as_ref_mut(&mut self) -> ShardsRefMut<'_> {
        ShardsRefMut::new(self.shard_count, self.chunk_count, &mut self.data)
    }

    fn shard(&self, index: usize) -> &[[u8; SHARD_CHUNK_BYTES]] {
        &self.data[index * self.chunk_count..(index + 1) * self.chunk_count]
    }
}

impl<E: Engine> Checked<E> {
    /// Runs a transform of `data[pos..pos + size]` on both engines and compares every shard
    /// whose result is defined: the first `truncated_size`, plus the rest for an IFFT whose tail
    /// was zero on input (the rate code relies on that; it equals the untruncated IFFT).
    /// [`Engine::fft`] documents the same zero-tail clause, but a truncated FFT does not honor it
    /// even in [`Naive`] (its tail differs from the untruncated FFT of the same input), engines
    /// skip different butterflies there, and no caller reads it. Shards outside the range must be
    /// untouched.
    fn transform(
        &self,
        data: &mut ShardsRefMut<'_>,
        pos: usize,
        size: usize,
        truncated_size: usize,
        inverse: bool,
        run: impl Fn(&dyn Engine, &mut ShardsRefMut<'_>),
    ) {
        let op = if inverse { "ifft" } else { "fft" };
        let tail = pos + truncated_size..pos + size;
        let tail_defined = inverse
            && tail.clone().all(|index| {
                data[index]
                    .iter()
                    .all(|chunk| *chunk == [0; SHARD_CHUNK_BYTES])
            });
        let mut reference = Shards::copy_of(data);
        run(&self.naive, &mut reference.as_ref_mut());
        run(&self.engine, data);
        for index in 0..data.len() {
            if !tail_defined && tail.contains(&index) {
                continue;
            }
            assert!(
                data[index] == *reference.shard(index),
                "{op} shard {index} differs from Naive (pos={pos} size={size} truncated_size={truncated_size})"
            );
        }
    }
}

impl<E: Engine> Engine for Checked<E> {
    fn fft(
        &self,
        data: &mut ShardsRefMut<'_>,
        pos: usize,
        size: usize,
        truncated_size: usize,
        skew_delta: usize,
    ) {
        self.transform(data, pos, size, truncated_size, false, |engine, data| {
            engine.fft(data, pos, size, truncated_size, skew_delta)
        });
    }

    fn ifft(
        &self,
        data: &mut ShardsRefMut<'_>,
        pos: usize,
        size: usize,
        truncated_size: usize,
        skew_delta: usize,
    ) {
        self.transform(data, pos, size, truncated_size, true, |engine, data| {
            engine.ifft(data, pos, size, truncated_size, skew_delta)
        });
    }

    fn mul(&self, x: &mut [[u8; SHARD_CHUNK_BYTES]], log_m: GfElement) {
        let mut reference = x.to_vec();
        self.naive.mul(&mut reference, log_m);
        self.engine.mul(x, log_m);
        assert!(*x == *reference, "mul by log_m={log_m} differs from Naive");
    }

    fn eval_poly(erasures: &mut [GfElement; GF_ORDER], truncated_size: usize) {
        let mut reference = *erasures;
        Naive::eval_poly(&mut reference, truncated_size);
        E::eval_poly(erasures, truncated_size);
        assert!(
            erasures[..] == reference[..],
            "eval_poly with truncated_size={truncated_size} differs from Naive"
        );
    }
}

fn original_shards(input: &FuzzInput) -> Vec<Vec<u8>> {
    let mut rng = TestRng::new(input.seed);
    (0..input.original_count)
        .map(|_| {
            let mut shard = vec![0u8; input.shard_bytes];
            rng.fill(&mut shard[..]);
            shard
        })
        .collect()
}

fn missing_indices(received: &[bool]) -> Vec<usize> {
    received
        .iter()
        .enumerate()
        .filter(|(_, received)| !**received)
        .map(|(index, _)| index)
        .collect()
}

/// Checks the default engine's `eval_poly` against [`Naive`] on the erasure indicator of
/// `input`, laid out over the whole field. Decoders evaluate the whole field only when the
/// shard positions span more than half of it, far past [`MAX_SHARDS`], so the driver calls it
/// directly.
fn check_default_eval_poly(input: &FuzzInput) {
    let mut erasures = Box::new([0; GF_ORDER]);
    let received = input
        .original_received
        .iter()
        .chain(&input.recovery_received);
    for (erasure, received) in erasures.iter_mut().zip(received) {
        *erasure = GfElement::from(!received);
    }
    let truncated_size = input.original_count + input.recovery_count;
    <Checked<DefaultEngine> as Engine>::eval_poly(&mut erasures, truncated_size);
}

fn encode<E: Engine>(engine: E, input: &FuzzInput, original: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut encoder = DefaultRateEncoder::new(
        input.original_count,
        input.recovery_count,
        input.shard_bytes,
        engine,
        None,
    )
    .unwrap();
    for shard in original {
        encoder.add_original_shard(shard).unwrap();
    }
    encoder
        .encode()
        .unwrap()
        .recovery_iter()
        .map(<[u8]>::to_vec)
        .collect()
}

type Restored = Vec<(usize, Vec<u8>)>;

fn received<'a>(
    mask: &'a [bool],
    shards: &'a [Vec<u8>],
) -> impl Iterator<Item = (usize, &'a [u8])> {
    shards
        .iter()
        .enumerate()
        .filter(move |(index, _)| mask[*index])
        .map(|(index, shard)| (index, shard.as_slice()))
}

fn owned((index, shard): (usize, &[u8])) -> (usize, Vec<u8>) {
    (index, shard.to_vec())
}

/// Restored originals from `E`. The rate API exposes nothing else; reconstructed recovery
/// shards are checked per operation by [`Checked`] and end to end by [`decode_default`].
fn decode<E: Engine>(
    engine: E,
    input: &FuzzInput,
    original: &[Vec<u8>],
    recovery: &[Vec<u8>],
) -> Option<Restored> {
    let mut decoder = DefaultRateDecoder::new(
        input.original_count,
        input.recovery_count,
        input.shard_bytes,
        engine,
        None,
    )
    .unwrap();
    for (index, shard) in received(&input.original_received, original) {
        decoder.add_original_shard(index, shard).unwrap();
    }
    for (index, shard) in received(&input.recovery_received, recovery) {
        decoder.add_recovery_shard(index, shard).unwrap();
    }
    decoder
        .decode(input.compute_recovery)
        .unwrap()
        .map(|result| result.original_iter().map(owned).collect())
}

/// Restored originals and recovery shards from the [`Decoder`] wrapper, the only public path to
/// reconstructed recovery shards (it decodes with the host's default engine).
fn decode_default(
    input: &FuzzInput,
    original: &[Vec<u8>],
    recovery: &[Vec<u8>],
) -> Option<(Restored, Restored)> {
    let mut decoder = Decoder::new(
        input.original_count,
        input.recovery_count,
        input.shard_bytes,
    )
    .unwrap();
    for (index, shard) in received(&input.original_received, original) {
        decoder.add_original_shard(index, shard).unwrap();
    }
    for (index, shard) in received(&input.recovery_received, recovery) {
        decoder.add_recovery_shard(index, shard).unwrap();
    }
    decoder.decode_with_recovery().unwrap().map(|result| {
        (
            result.original_iter().map(owned).collect(),
            result.recovery_iter().map(owned).collect(),
        )
    })
}

/// A departure of a [`Plan`]'s indices from the received shards.
#[derive(Clone, Copy)]
enum Departure {
    None,
    InvalidOriginal,
    InvalidRecovery,
    RepeatedOriginal,
    RepeatedRecovery,
    TooFew,
}

impl Departure {
    /// Picks one of [`DEPARTURES`] from the seed. The seed also places the erasures, but a
    /// scenario takes a single departure, and every departure applies to every placement.
    fn from_seed(seed: u64) -> Self {
        DEPARTURES[(seed % DEPARTURES.len() as u64) as usize]
    }
}

/// Builds a [`Plan`] from the received indices after the departure the seed picks. A plan of the
/// received indices must restore what ordinary decoding restored. Otherwise [`Plan::new`] must
/// return the documented error: an index at or past its count is invalid, an index given twice
/// is a duplicate, and fewer indices than originals are not enough shards. The departure is
/// appended after the received indices, which hold no error, so it is the first error found.
fn check_plan(
    input: &FuzzInput,
    original: &[Vec<u8>],
    recovery: &[Vec<u8>],
    restored: &Option<Restored>,
) {
    let (original_count, recovery_count) = (input.original_count, input.recovery_count);
    let mut originals = received_indices(&input.original_received);
    let mut recoveries = received_indices(&input.recovery_received);
    // How far past its count an invalid index lands.
    let past = usize::from(input.seed.to_be_bytes()[0]);
    let departure = Departure::from_seed(input.seed);
    let expected = match departure {
        Departure::None => None,
        Departure::InvalidOriginal => {
            let index = original_count + past;
            originals.push(index);
            Some(Error::InvalidOriginalShardIndex {
                original_count,
                index,
            })
        }
        Departure::InvalidRecovery => {
            let index = recovery_count + past;
            recoveries.push(index);
            Some(Error::InvalidRecoveryShardIndex {
                recovery_count,
                index,
            })
        }
        // A scenario receives at least one shard, so when one kind is absent the other repeats.
        Departure::RepeatedOriginal | Departure::RepeatedRecovery => {
            let prefer_original = matches!(departure, Departure::RepeatedOriginal);
            if !originals.is_empty() && (prefer_original || recoveries.is_empty()) {
                let index = originals[0];
                originals.push(index);
                Some(Error::DuplicateOriginalShardIndex { index })
            } else {
                let index = recoveries[0];
                recoveries.push(index);
                Some(Error::DuplicateRecoveryShardIndex { index })
            }
        }
        Departure::TooFew => {
            if originals.len() == original_count {
                originals.pop();
                recoveries.clear();
            } else {
                recoveries.truncate(original_count - originals.len() - 1);
            }
            Some(Error::NotEnoughShards {
                original_count,
                original_received_count: originals.len(),
                recovery_received_count: recoveries.len(),
            })
        }
    };

    let plan = Plan::new(
        original_count,
        recovery_count,
        originals.iter().copied(),
        recoveries.iter().copied(),
    );
    match (expected, plan) {
        (None, Ok(plan)) => {
            let mut decoder =
                Decoder::new(original_count, recovery_count, input.shard_bytes).unwrap();
            for (index, shard) in received(&input.original_received, original) {
                decoder.add_original_shard(index, shard).unwrap();
            }
            for (index, shard) in received(&input.recovery_received, recovery) {
                decoder.add_recovery_shard(index, shard).unwrap();
            }
            let planned = decoder
                .decode_with_plan(&plan)
                .unwrap()
                .map(|result| result.original_iter().map(owned).collect::<Restored>());
            assert_eq!(
                &planned, restored,
                "decoding with a plan restored other shards"
            );
        }
        (Some(expected), Err(err)) => assert_eq!(err, expected),
        (expected, plan) => panic!(
            "a plan of originals {originals:?} and recoveries {recoveries:?} returned {:?}, expected {expected:?}",
            plan.err()
        ),
    }
}

fn received_indices(mask: &[bool]) -> Vec<usize> {
    mask.iter()
        .enumerate()
        .filter(|(_, received)| **received)
        .map(|(index, _)| index)
        .collect()
}

fn assert_restored(restored: &Restored, missing: &[usize], truth: &[Vec<u8>], kind: &str) {
    let indices = restored.iter().map(|(index, _)| *index).collect::<Vec<_>>();
    assert_eq!(indices, missing, "restored {kind} indices are wrong");
    for (index, shard) in restored {
        assert_eq!(
            shard, &truth[*index],
            "restored {kind} shard {index} is wrong"
        );
    }
}

/// Encodes and decodes `input` through `E` with every engine operation checked against
/// [`Naive`], then asserts the restored shards match the data that was encoded.
/// With `compute_recovery`, the default engine must also encode the same recovery shards,
/// restore the same shards and agree with [`Naive`] on `eval_poly`.
pub fn fuzz<E: Engine + Default>(input: FuzzInput) {
    let original = original_shards(&input);

    let recovery = encode(Checked::<E>::default(), &input, &original);
    let restored = decode(Checked::<E>::default(), &input, &original, &recovery);

    let missing_original = missing_indices(&input.original_received);
    match &restored {
        Some(restored) => assert_restored(restored, &missing_original, &original, "original"),
        None => assert!(missing_original.is_empty()),
    }
    check_plan(&input, &original, &recovery, &restored);

    if input.compute_recovery {
        assert_eq!(
            encode(Checked::<DefaultEngine>::default(), &input, &original),
            recovery,
            "default engine recovery shards differ"
        );
        check_default_eval_poly(&input);
        let (restored_original, restored_recovery) =
            decode_default(&input, &original, &recovery).unzip();
        assert_eq!(
            restored_original, restored,
            "default engine restored shards differ"
        );
        if let Some(restored_recovery) = restored_recovery {
            let missing_recovery = missing_indices(&input.recovery_received);
            assert_restored(&restored_recovery, &missing_recovery, &recovery, "recovery");
        }
    }
}

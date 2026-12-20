#![no_main]

//! Runs a sequence of transcript operations. Besides running them, it checks that:
//! - noise drawn twice under one label is the same stream;
//! - a sample is below its bound and is the same when drawn again;
//! - a shuffle permutes its items, and the permutation depends only on the transcript and the
//!   label, not on the items;
//! - a summary taken with a non-empty message pending is the summary after that message is
//!   committed;
//! - summaries decode from their encoding, order as their bytes, and format as their hex.

use arbitrary::Arbitrary;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::transcript::{Summary, Transcript, Version};
use commonware_utils::NZU64;
use core::num::NonZeroU64;
use libfuzzer_sys::fuzz_target;
use rand::{Rng as _, RngExt as _};
use std::fmt::Write as _;

const LABELS: &[&[u8]] = &[
    b"test", b"fork", b"label", b"A", b"B", b"C", b"data", b"noise",
];

const MAX_OPERATIONS: usize = 100;

#[derive(Debug, Clone, Copy, Arbitrary)]
enum FuzzVersion {
    V0,
    V1,
}

impl From<FuzzVersion> for Version {
    fn from(version: FuzzVersion) -> Self {
        match version {
            FuzzVersion::V0 => Version::V0,
            FuzzVersion::V1 => Version::V1,
        }
    }
}

#[derive(Debug, Arbitrary)]
enum TranscriptOperation {
    Commit { data: Vec<u8> },
    Append { data: Vec<u8> },
    Fork { label_index: u8, data: Vec<u8> },
    Noise { label_index: u8, output_size: u8 },
    Resume,
    Summarize,
}

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    operations: Vec<TranscriptOperation>,
    namespace: Vec<u8>,
    version: FuzzVersion,
}

/// Draws from the transcript's noise, samples and shuffles under `label`, and checks each draw
/// against a second one.
fn check_noise(transcript: &Transcript, label: &'static [u8], output_size: u8) {
    let mut rng = transcript.noise(label);
    let mut output = vec![0u8; output_size as usize];
    rng.fill(&mut output[..]);
    let word = rng.next_u32();

    let mut again = transcript.noise(label);
    let mut repeated = vec![0u8; output.len()];
    again.fill(&mut repeated[..]);
    assert_eq!(output, repeated, "one label gave two noise streams");
    assert_eq!(word, again.next_u32());

    // A bound just above half the range rejects about half the draws.
    for bound in [
        NonZeroU64::new(output_size as u64 + 1).unwrap(),
        NZU64!((1 << 63) + 1),
        NonZeroU64::new(u64::MAX - output_size as u64).unwrap(),
    ] {
        let value = transcript.sample(label, bound);
        assert!(value < bound.get(), "a sample is not below its bound");
        assert_eq!(value, transcript.sample(label, bound));
    }

    let mut indices: Vec<usize> = (0..output.len()).collect();
    let mut items = output.clone();
    transcript.shuffle(label, &mut indices);
    transcript.shuffle(label, &mut items);
    let permuted: Vec<u8> = indices.iter().map(|&i| output[i]).collect();
    assert_eq!(items, permuted, "the permutation depends on the items");
    indices.sort_unstable();
    assert!(
        indices.iter().copied().eq(0..output.len()),
        "a shuffle is not a permutation"
    );
}

fn check_summary(summary: &Summary, previous: Option<&Summary>) {
    let encoded = summary.encode();
    assert_eq!(
        Summary::decode(encoded.clone()).expect("an encoded summary decodes"),
        *summary
    );
    let mut hex = String::new();
    for byte in encoded.iter() {
        write!(hex, "{byte:02x}").unwrap();
    }
    assert_eq!(summary.to_string(), hex);
    if let Some(previous) = previous {
        assert_eq!(
            summary.cmp(previous),
            summary.as_ref().cmp(previous.as_ref())
        );
        assert_eq!(summary.partial_cmp(previous), Some(summary.cmp(previous)));
        assert_eq!(summary == previous, summary.as_ref() == previous.as_ref());
    }
}

fn fuzz(input: FuzzInput) {
    let version = Version::from(input.version);
    let mut transcript = Transcript::new(input.namespace.as_slice(), version);
    let mut previous: Option<Summary> = None;

    for operation in input.operations.into_iter().take(MAX_OPERATIONS) {
        match operation {
            TranscriptOperation::Commit { data } => {
                let _ = transcript.commit(data.as_slice());
            }

            TranscriptOperation::Append { data } => {
                transcript.append(data.as_slice());
                // A summary counts a pending message as committed. An empty append leaves no
                // message pending, and committing then adds an empty message.
                let pending = (!data.is_empty()).then(|| transcript.summarize());
                let _ = transcript.commit(&[] as &[u8]);
                if let Some(pending) = pending {
                    assert_eq!(pending, transcript.summarize());
                }
            }

            TranscriptOperation::Fork { label_index, data } => {
                let label = LABELS[label_index as usize % LABELS.len()];
                let _ = transcript.commit(data.as_slice());
                let _ = transcript.fork(label);
            }

            TranscriptOperation::Noise {
                label_index,
                output_size,
            } => {
                let _ = transcript.commit(&[] as &[u8]);
                let label = LABELS[label_index as usize % LABELS.len()];
                check_noise(&transcript, label, output_size);
            }

            TranscriptOperation::Resume => {
                let _ = transcript.commit(&[] as &[u8]);
                let summary = transcript.summarize();
                transcript = Transcript::resume(summary, version);
            }

            TranscriptOperation::Summarize => {
                let _ = transcript.commit(&[] as &[u8]);
                let summary = transcript.summarize();
                check_summary(&summary, previous.as_ref());
                previous = Some(summary);
            }
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

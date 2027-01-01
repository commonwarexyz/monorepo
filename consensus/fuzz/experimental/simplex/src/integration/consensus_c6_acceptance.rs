use crate::flood::{
    self, FIXED_BURSTS, FIXED_CONTAINERS, FLOOR, FuzzInput, MAX_BURSTS, MAX_REQUIRED_CONTAINERS,
    MIN_REQUIRED_CONTAINERS, Plant,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::types::{TermLength, View, ViewDelta};
use commonware_consensus_fuzz_core::{MAX_RAW_BYTES, MAX_TERM_LENGTH, state_bounds::Measurement};
use commonware_utils::NZUsize;
use std::{
    panic::{self, AssertUnwindSafe},
    time::Duration,
};

fn decode_input(bytes: &[u8]) -> FuzzInput {
    FuzzInput::arbitrary(&mut Unstructured::new(bytes)).expect("every short input decodes")
}

fn empty_input() -> FuzzInput {
    decode_input(&[])
}

fn panic_text(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("the control must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&'static str>()
                .map(|s| (*s).to_owned())
        })
        .unwrap_or_else(|| "<non-string panic>".to_owned())
}

/// Checks, without a run, the decoder against a reference decoder and its ranges
/// over the short input space, and the shape of `flood::fixed_corpus`: 100 inputs,
/// each with `FIXED_CONTAINERS` required containers and `FIXED_BURSTS` bursts.
#[test]
fn flood_acceptance_decode_order_ranges_and_short_space() {
    fn reference(bytes: &[u8]) -> (Vec<u8>, u64, u64, u64, usize, u8) {
        let mut u = Unstructured::new(bytes);
        let raw = bytes[..bytes.len().min(MAX_RAW_BYTES)].to_vec();
        let containers = u
            .int_in_range(MIN_REQUIRED_CONTAINERS..=MAX_REQUIRED_CONTAINERS)
            .unwrap();
        let term = u.int_in_range(1..=MAX_TERM_LENGTH).unwrap();
        let max_lookahead = u64::from(term) + 2;
        let draw = u.int_in_range(0..=2 * max_lookahead - 1).unwrap();
        let lookahead = if draw < max_lookahead {
            0
        } else {
            draw - max_lookahead + 1
        };
        let mailbox = match u.int_in_range(0..=99).unwrap() {
            0..=49 => 1024,
            50..=59 => 1,
            60..=69 => 2,
            70..=79 => 4,
            80..=89 => 512,
            _ => 2048,
        };
        let bursts = u.int_in_range(1..=MAX_BURSTS).unwrap();
        (raw, containers, u64::from(term), lookahead, mailbox, bursts)
    }

    let baseline = empty_input();
    assert_eq!(baseline.raw_bytes, Vec::<u8>::new());
    assert_eq!(baseline.required_containers, 30);
    assert_eq!(baseline.term_length, TermLength::ONE);
    assert_eq!(baseline.optimistic_views, ViewDelta::zero());
    assert_eq!(baseline.mailbox_size, NZUsize!(1024));
    assert_eq!(baseline.bursts, 1);

    let mut samples = Vec::new();
    samples.push(Vec::new());
    samples.extend((0u8..=u8::MAX).map(|byte| vec![byte]));
    samples.extend([
        vec![0, 0],
        vec![0xff, 0xff],
        vec![0, 1, 2, 3, 4, 5],
        vec![0xff, 0, 0xff, 0, 0xff, 0],
    ]);
    // One input for each mailbox size other than the default: byte 3 is the draw.
    samples.extend([50, 60, 70, 80, 95].map(|draw| vec![0, 0, 0, draw]));
    for bytes in &samples {
        let input = decode_input(bytes);
        let expected = reference(bytes);
        assert_eq!(input.raw_bytes, expected.0, "bytes={bytes:02x?}");
        assert_eq!(input.required_containers, expected.1, "bytes={bytes:02x?}");
        assert_eq!(input.term_length.get(), expected.2, "bytes={bytes:02x?}");
        assert_eq!(
            input.optimistic_views.get(),
            expected.3,
            "bytes={bytes:02x?}"
        );
        assert_eq!(input.mailbox_size.get(), expected.4, "bytes={bytes:02x?}");
        assert_eq!(input.bursts, expected.5, "bytes={bytes:02x?}");
    }

    for value in 0u16..=u16::MAX {
        let bytes = value.to_be_bytes();
        let input = decode_input(&bytes);
        assert!((30..=60).contains(&input.required_containers));
        assert!((1..=5).contains(&input.term_length.get()));
        assert!(input.optimistic_views.get() <= input.term_length.get() + 2);
        assert!([1, 2, 4, 512, 1024, 2048].contains(&input.mailbox_size.get()));
        assert!((1..=6).contains(&input.bursts));
    }
    for pattern in [vec![0; 16], vec![0xff; 16], (0u8..16).collect::<Vec<_>>()] {
        for length in 3..=pattern.len() {
            decode_input(&pattern[..length]);
        }
    }

    let patterned: Vec<u8> = (0..MAX_RAW_BYTES).map(|i| i as u8).collect();
    let capped = decode_input(&patterned);
    let mut with_suffix = patterned.clone();
    with_suffix.push(0xa5);
    let suffixed = decode_input(&with_suffix);
    assert_eq!(capped.raw_bytes, patterned);
    assert_eq!(suffixed.raw_bytes, patterned);

    let corpus = flood::fixed_corpus();
    assert_eq!(corpus.len(), 100);
    for input in &corpus {
        assert_eq!(input.required_containers, FIXED_CONTAINERS);
        assert_eq!(input.bursts, FIXED_BURSTS);
    }
}

#[test]
fn flood_acceptance_empty_short_and_deterministic_runs() {
    let empty = empty_input();
    assert_eq!(flood::run(&empty), flood::run(&empty));

    let fixed = flood::fixed_corpus().into_iter().next().unwrap();
    assert_eq!(flood::run(&fixed), flood::run(&fixed));

    let short = [
        vec![0],
        vec![0xff],
        vec![0, 0],
        vec![0xff, 0xff],
        vec![0, 1, 2],
        vec![0, 1, 2, 3],
        vec![0, 1, 2, 3, 4],
        vec![0, 1, 2, 3, 4, 5],
    ];
    for bytes in short {
        let input = decode_input(&bytes);
        assert_eq!(flood::run(&input), flood::run(&input), "bytes={bytes:02x?}");
    }
}

#[test]
fn flood_acceptance_run_level_negative_controls() {
    let input = flood::fixed_corpus().into_iter().next().unwrap();
    let i1 = panic_text(|| {
        flood::run_planted(&input, Some(Plant::FarVote { node: 1 }));
    });
    assert!(i1.starts_with("C6-I1: a "), "{i1}");

    let i2 = panic_text(|| {
        flood::run_planted(&input, Some(Plant::DuplicateVotes { node: 1 }));
    });
    assert!(i2.starts_with("C6-I2: participant "), "{i2}");

    let i4 = panic_text(|| {
        flood::run_planted(&empty_input(), Some(Plant::Isolate { node: 1 }));
    });
    assert!(
        i4.starts_with(&format!("{} within ", flood::NO_PROGRESS)),
        "{i4}"
    );
}

/// A report in which honest participants 1 to 3 each took [`FLOOR`] votes of every
/// class and recorded one Sweep vote.
fn floor_report() -> flood::Report {
    let counts = flood::ClassCounts {
        far: FLOOR,
        repeat: FLOOR,
        sweep: FLOOR,
    };
    let nodes = (1..=3)
        .map(|index| flood::Node {
            index,
            taken: counts,
            received: Vec::new(),
            recorded: flood::ClassCounts {
                far: 0,
                repeat: 0,
                sweep: 1,
            },
            finalized: 0,
            measured: Measurement {
                current: View::zero(),
                tracked: 0,
                admission: View::zero(),
                second_finalization: View::zero(),
                retained: None,
                peer_votes: Vec::new(),
            },
        })
        .collect();
    flood::Report {
        heard: Vec::new(),
        bursts: Vec::new(),
        finalized_at: Duration::ZERO,
        measured_at: Duration::ZERO,
        nodes,
    }
}

#[test]
fn flood_acceptance_uncounted_sweep_negative_control() {
    let mut reports = vec![floor_report()];
    flood::check_floors(&reports).unwrap();

    // What `Plant::UncountedSweep` changes: the taps count no Sweep vote, and what
    // the nodes recorded stays.
    for node in &mut reports[0].nodes {
        node.taken.sweep = 0;
    }
    let error = flood::check_floors(&reports).unwrap_err();
    assert!(error.starts_with("C6-I5 vacuous"), "{error}");
}

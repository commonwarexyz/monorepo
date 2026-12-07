use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV, MAX_RAW_BYTES, SimplexCertificateMock,
    SimplexCertificateMockByzantineFirstLeader,
    byzantine::{self, TWIN_SECONDARY},
    reach,
    strategy::StrategyChoice,
    utils::{Partition, SetPartition},
    workloads::{
        ByzantineEntry, ByzantineKind, ByzantineOp, Delivered, FloorCopy, Ledger, MAX_KEYS,
        MIN_KEYS, Operation, Outcome, RING_FORGED_INVALID, RING_SPLIT_VALIDITY, Ring, RingStream,
        Rule, WORKLOAD_APPLIED, WORKLOAD_FLOOR_APPLIED, WORKLOAD_REFUSED,
        WORKLOAD_REFUSED_AT_CERTIFY, decode_word, draw_word, encode_word, failure_text,
        report::compared_word, ring::mark, start_key, start_line,
    },
};
use commonware_consensus_fuzz_marshal::marshal::{
    FloorStart, MarshalDisrupterInput, MarshalMode, MarshalTwinsInput, RingDisrupterInput,
    RingTwinsInput,
    end_to_end::{HeightOffset, app::ApplicationChoice},
    fuzz_marshal_coding_twins, fuzz_marshal_coding_twins_ring,
    fuzz_marshal_standard_block_dissemination, fuzz_marshal_standard_block_dissemination_ring,
    fuzz_marshal_standard_disrupter, fuzz_marshal_standard_disrupter_ring,
    fuzz_marshal_standard_inline_disrupter, fuzz_marshal_standard_inline_disrupter_ring,
    fuzz_marshal_standard_twins, fuzz_marshal_standard_twins_ring,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_utils::{FuzzRng, NZU32};
use rand_core::Rng as _;
use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    panic::{self, AssertUnwindSafe},
    path::Path,
    process::{Command, Output},
};

const CHILD_MODE_ENV: &str = "WORKLOADS_ACCEPTANCE_CHILD_MODE";

/// Decoded by `RingDisrupterInput::arbitrary`: connected, non-degraded,
/// `SmallScope`, `HeightOffset::Zero`, `ApplicationChoice::AlwaysAccept`, where
/// the Byzantine leader sends two blocks of view 1 that differ in validity and
/// honest nodes refuse the forged block at certify.
const R24_BLOCK_DISSEMINATION_BYTES: [u8; 31] = [
    1, 1, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 110, 180, 13, 19, 43, 123, 25, 159, 216, 165, 60,
    246, 247, 212, 127, 217,
];

/// Decoded by `RingTwinsInput::arbitrary`: `StandardDeferred`, 3 Twins rounds,
/// always-accept app, where the two Byzantine engines propose two blocks of one
/// round that differ in validity and honest nodes refuse the forged block at
/// certify.
const R24_STANDARD_TWINS_DEFERRED_BYTES: [u8; 29] = [
    0, 2, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 158, 167, 238, 251, 248, 231, 104, 140, 33, 229, 64,
    112, 138, 163, 78, 78,
];

/// Same scenario as `R24_STANDARD_TWINS_DEFERRED_BYTES` with byte 0 selecting
/// `StandardInline`, where honest nodes refuse the forged block at verify.
const R24_STANDARD_TWINS_INLINE_BYTES: [u8; 29] = [
    1, 2, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 158, 167, 238, 251, 248, 231, 104, 140, 33, 229, 64,
    112, 138, 163, 78, 78,
];

/// Decoded by `RingTwinsInput::arbitrary` for coding Twins: 3 Twins rounds,
/// always-accept app, where the two Byzantine coding engines propose two blocks
/// of one round that differ in validity and honest nodes refuse the forged
/// block at certify.
const R24_CODING_TWINS_BYTES: [u8; 29] = [
    0, 2, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 96, 68, 198, 123, 205, 114, 10, 12, 134, 109, 171,
    60, 200, 47, 46,
];

/// Decoded by `RingTwinsInput::arbitrary` with `FloorStart { slot: 1, height: 3 }`.
const FLOOR_START_DEFERRED_BYTES: [u8; 23] = [
    0, 0, 0, 0, 0, 2, 1, 0, 3, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30,
];

/// Same floor-start scenario with byte 0 selecting `StandardInline`.
const FLOOR_START_INLINE_BYTES: [u8; 23] = [
    1, 0, 0, 0, 0, 2, 1, 0, 3, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30,
];

/// Fast connected disrupter input with `SmallScope` and `required_containers = 2`.
const FAST_DISRUPTER_BYTES: [u8; 24] = [
    2, 1, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];

const WORKLOAD_REACH_LABELS: [&str; 4] = [
    WORKLOAD_APPLIED,
    WORKLOAD_REFUSED,
    WORKLOAD_REFUSED_AT_CERTIFY,
    WORKLOAD_FLOOR_APPLIED,
];

const WORKLOAD_BYZANTINE_LABELS: [&str; 2] = [RING_FORGED_INVALID, RING_SPLIT_VALIDITY];

const EXPECTED_WORKLOAD_TARGETS: [&str; 5] = [
    "exp_marshal_e2e_coding_app_cert_mock_twins_ring",
    "exp_marshal_e2e_standard_app_cert_mock_twins_ring",
    "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring",
    "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring",
];

const EXPECTED_BASIC_TARGETS: [&str; 5] = [
    "exp_marshal_e2e_coding_app_cert_mock_twins",
    "exp_marshal_e2e_standard_app_cert_mock_twins",
    "exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
    "exp_marshal_e2e_standard_inline_cert_mock_disrupter",
];

fn decode<T: for<'a> Arbitrary<'a>>(bytes: &[u8]) -> T {
    T::arbitrary(&mut Unstructured::new(bytes)).expect("the acceptance input must decode")
}

fn digest(seed: u8) -> Sha256Digest {
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = seed
            .wrapping_mul(31)
            .wrapping_add((index as u8).wrapping_mul(17))
            .wrapping_add(1);
    }
    Sha256Digest(bytes)
}

fn panic_text(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "<non-string panic>".to_owned())
}

fn expect_panic(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("expected a panic");
    panic_text(payload)
}

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut word = seed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(0x243f_6a88_85a3_08d3);
    (0..len)
        .map(|_| {
            word ^= word << 13;
            word ^= word >> 7;
            word ^= word << 17;
            (word >> 24) as u8
        })
        .collect()
}

/// Independent reference ring model derived directly from the spec:
/// `s -> a -> b -> c` rewires to `s -> b -> a -> c`.
fn reference_first_ring(size: usize) -> Vec<u8> {
    (0..size).map(|key| ((key + 1) % size) as u8).collect()
}

fn reference_apply_honest(state: &mut [u8], start: usize) -> [usize; 4] {
    let s = start;
    let a = usize::from(state[s]);
    let b = usize::from(state[a]);
    let c = usize::from(state[b]);
    state[s] = b as u8;
    state[b] = a as u8;
    state[a] = c as u8;
    [s, a, b, c]
}

fn reference_is_one_cycle(state: &[u8]) -> bool {
    let n = state.len();
    if !(MIN_KEYS..=MAX_KEYS).contains(&n) {
        return false;
    }
    let mut visited = vec![false; n];
    let mut current = 0usize;
    for _ in 0..n {
        if current >= n || visited[current] {
            return false;
        }
        visited[current] = true;
        current = usize::from(state[current]);
    }
    current == 0 && visited.into_iter().all(|seen| seen)
}

fn run_observed(f: impl FnOnce()) -> (BTreeMap<&'static str, u64>, BTreeMap<&'static str, u64>) {
    byzantine::reset();
    reach::reset();
    f();
    (byzantine::snapshot(), reach::snapshot())
}

fn assert_no_workload_labels(
    byz: &BTreeMap<&'static str, u64>,
    reached: &BTreeMap<&'static str, u64>,
    context: &str,
) {
    for label in WORKLOAD_REACH_LABELS {
        assert_eq!(
            reached.get(label).copied().unwrap_or(0),
            0,
            "{context}: unexpected reach label {label}: {reached:?}"
        );
    }
    for label in WORKLOAD_BYZANTINE_LABELS {
        assert_eq!(
            byz.get(label).copied().unwrap_or(0),
            0,
            "{context}: unexpected byzantine label {label}: {byz:?}"
        );
    }
}

fn run_child(test_name: &str, mode: &str, log_env: Option<&str>) -> Output {
    let exe = std::env::current_exe().expect("test binary path exists");
    let mut command = Command::new(exe);
    command
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(CHILD_MODE_ENV, mode);
    match log_env {
        Some(value) => {
            command.env(FUZZ_LOG_ENV, value);
        }
        None => {
            command.env_remove(FUZZ_LOG_ENV);
        }
    }
    command.output().expect("child test process runs")
}

fn assert_child_ok(output: &Output, label: &str) {
    assert!(
        output.status.success(),
        "child {label} failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn start_lines(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .filter(|line| line.starts_with("workload start:"))
        .collect()
}

fn parse_bin_names(manifest: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_bin = false;
    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            continue;
        }
        if in_bin && let Some(rest) = line.strip_prefix("name") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let value = rest.trim().trim_matches('"');
                names.insert(value.to_owned());
            }
        }
    }
    names
}

fn assert_failure_text_contract(
    node: usize,
    violation: &commonware_consensus_fuzz_core::workloads::Violation,
    expected_rule: &str,
    byzantine: &[ByzantineEntry],
) -> String {
    let text = failure_text(node, violation, byzantine);
    assert!(
        !text.contains('\n'),
        "failure text must be one line: {text:?}"
    );

    let rule_part = format!("workload: {expected_rule}");
    let node_part = format!("node={node}");
    let height_part = format!("height={}", violation.height);
    let n_part = format!("n={}", violation.ring.size());
    let ring_part = format!("ring={}", violation.ring);

    assert!(
        text.starts_with(&rule_part),
        "failure text must start with {rule_part:?}: {text}"
    );
    let pos_node = text
        .find(&node_part)
        .unwrap_or_else(|| panic!("missing {node_part:?} in {text}"));
    let pos_height = text[pos_node..]
        .find(&height_part)
        .map(|offset| pos_node + offset)
        .unwrap_or_else(|| panic!("missing {height_part:?} after node in {text}"));
    let pos_round = text[pos_height..]
        .find("round=")
        .map(|offset| pos_height + offset)
        .unwrap_or_else(|| panic!("missing round= after height in {text}"));
    let pos_compared = text[pos_round..]
        .find(&violation.compared)
        .map(|offset| pos_round + offset)
        .unwrap_or_else(|| {
            panic!(
                "missing compared {:?} after round in {text}",
                violation.compared
            )
        });
    let after_compared = pos_compared + violation.compared.len();
    let pos_n = text[after_compared..]
        .find(&n_part)
        .map(|offset| after_compared + offset)
        .unwrap_or_else(|| panic!("missing {n_part:?} after compared in {text}"));
    let pos_ring = text[pos_n..]
        .find(&ring_part)
        .map(|offset| pos_n + offset)
        .unwrap_or_else(|| panic!("missing {ring_part:?} after n= in {text}"));
    let pos_byz = text[pos_ring..]
        .find("byzantine=")
        .map(|offset| pos_ring + offset)
        .unwrap_or_else(|| panic!("missing byzantine= after ring= in {text}"));

    let round_slice = &text[pos_round..pos_compared];
    assert!(
        round_slice.contains(&violation.round.0.to_string())
            && round_slice.contains(&violation.round.1.to_string()),
        "round field missing epoch/view {:?}: {round_slice}",
        violation.round
    );

    let byz_slice = &text[pos_byz..];
    for entry in byzantine {
        let rendered = entry.to_string();
        assert!(
            byz_slice.contains(&rendered),
            "missing byzantine entry {rendered:?} in {byz_slice}"
        );
    }

    text
}

// ---------------------------------------------------------------------------
// R1: Ring size 4..=32 and RingStream coverage
// ---------------------------------------------------------------------------

#[test]
fn r1_ring_sizes_boundaries_and_stream_coverage() {
    assert_eq!(MIN_KEYS, 4);
    assert_eq!(MAX_KEYS, 32);

    // Every legal size builds a valid first ring.
    for size in MIN_KEYS..=MAX_KEYS {
        let ring = Ring::first(size);
        assert_eq!(ring.size(), size);
        assert_eq!(ring.keys().len(), size);
        assert!(ring.is_one_cycle());
    }

    // Out-of-range sizes panic in Ring::first and return None in Ring::for_test.
    for invalid in [0, 1, 2, 3, 33, 64, 255] {
        let _ = expect_panic(|| {
            let _ = Ring::first(invalid);
        });
        let keys = vec![0u8; invalid];
        assert_eq!(Ring::for_test(&keys), None);
    }

    // Ring::for_test rejects any value that is not a key of the ring.
    assert_eq!(Ring::for_test(&[1, 2, 3, 4]), None);
    assert_eq!(Ring::for_test(&[1, 2, 255, 0]), None);

    // RingStream::open always yields a size in MIN_KEYS..=MAX_KEYS and reaches every size.
    let mut seen_sizes = BTreeSet::new();
    let (empty_size, mut empty_stream) = RingStream::open(Vec::new());
    assert!((MIN_KEYS..=MAX_KEYS).contains(&empty_size));
    seen_sizes.insert(empty_size);
    let empty_words: Vec<u64> = (0..8).map(|_| empty_stream.next_word()).collect();
    assert!(
        empty_words.windows(2).any(|pair| pair[0] != pair[1]),
        "empty RingStream must not be constant"
    );

    for seed in 0..1_024u64 {
        let bytes = deterministic_bytes(seed, ((seed % 48) + 1) as usize);
        let (size, mut stream) = RingStream::open(bytes.clone());
        assert!(
            (MIN_KEYS..=MAX_KEYS).contains(&size),
            "size out of bounds: {size}"
        );
        seen_sizes.insert(size);

        // Domain separation from a plain FuzzRng over the same bytes.
        let mut raw_rng = FuzzRng::new(bytes);
        let raw_w0 = raw_rng.next_u64();
        let raw_w1 = raw_rng.next_u64();
        let stream_w1 = stream.next_word();
        assert_ne!(
            stream_w1, raw_w1,
            "RingStream word should be domain-separated from plain FuzzRng (seed={seed}, raw_w0={raw_w0})"
        );
    }
    let all_sizes: BTreeSet<usize> = (MIN_KEYS..=MAX_KEYS).collect();
    assert_eq!(
        seen_sizes, all_sizes,
        "RingStream::open did not reach every ring size in 4..=32"
    );

    // Changing only the first byte of the input changes the ring size.
    let mut first_byte_sizes = BTreeSet::new();
    for first in 0..=u8::MAX {
        let mut bytes = vec![0x5a; 16];
        bytes[0] = first;
        let (size, _) = RingStream::open(bytes);
        first_byte_sizes.insert(size);
    }
    assert!(
        first_byte_sizes.len() >= 25,
        "ring size should respond strongly to byte 0, saw only {} sizes",
        first_byte_sizes.len()
    );
}

// ---------------------------------------------------------------------------
// R2: Every block carries one operation; word encoding/decoding
// ---------------------------------------------------------------------------

#[test]
fn r2_word_encodes_one_operation_and_rejects_malformed() {
    for size in MIN_KEYS..=MAX_KEYS {
        let ring = Ring::first(size);
        for start in 0..size {
            let op = Operation::honest(&ring, start);
            for test_mark in [0u32, 1, 2, 0x1234_5678, u32::MAX] {
                let word = encode_word(&op, test_mark);
                assert_eq!(mark(word), test_mark);
                let decoded = decode_word(word, size)
                    .expect("valid encoded operation must decode for its ring size");
                assert_eq!(decoded, op);
            }
        }

        // Reject out-of-range key in each of the four key byte positions.
        for bad_slot in 0..4usize {
            for bad_value in [size as u8, u8::MAX] {
                let mut bytes = [0u8, 1, 2, 3, 0, 0, 0, 0];
                bytes[bad_slot] = bad_value;
                let word = u64::from_le_bytes(bytes);
                assert_eq!(
                    decode_word(word, size),
                    None,
                    "out-of-range key {bad_value} at slot {bad_slot} for size {size} must fail decode"
                );
            }
        }

        // Reject duplicate keys in every pair of the four key positions.
        for i in 0..4usize {
            for j in (i + 1)..4usize {
                let mut bytes = [0u8, 1, 2, 3, 0xaa, 0xbb, 0xcc, 0xdd];
                bytes[j] = bytes[i];
                let word = u64::from_le_bytes(bytes);
                assert_eq!(
                    decode_word(word, size),
                    None,
                    "duplicate key at slots ({i}, {j}) for size {size} must fail decode"
                );
            }
        }
    }

    // In a real workload run, blocks carry decodable operations applied by honest ledgers.
    let (_, reached) = run_observed(|| {
        fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(decode(
            &FAST_DISRUPTER_BYTES,
        ));
    });
    assert!(
        reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0,
        "honest ledgers must decode and apply operations from built blocks: {reached:?}"
    );
}

// ---------------------------------------------------------------------------
// R4: Honest operation matches parent, keeps one cycle, even start-key draw
// ---------------------------------------------------------------------------

#[test]
fn r4_honest_operation_preserves_cycle_and_start_key_is_even() {
    // Every size 4..=32 and chained operations covering every start key.
    for size in MIN_KEYS..=MAX_KEYS {
        let mut ring = Ring::first(size);
        let mut reference = reference_first_ring(size);

        // Out-of-range start key panics.
        let _ = expect_panic(|| {
            let _ = Operation::honest(&ring, size);
        });

        for step in 0..(size * 2) {
            let start = (step * 7 + 3) % size;
            let op = Operation::honest(&ring, start);
            assert_eq!(op.start(), start);
            assert!(ring.matches(&op));

            let [s, a, b, c] = reference_apply_honest(&mut reference, start);
            assert_eq!(op.keys(), [s, a, b, c]);
            assert_eq!(op.read_set(), [(s, a), (a, b), (b, c)]);
            let writes_set: BTreeSet<(usize, usize)> = op.writes().into_iter().collect();
            let expected_writes: BTreeSet<(usize, usize)> =
                [(s, b), (b, a), (a, c)].into_iter().collect();
            assert_eq!(writes_set, expected_writes);

            let next_ring = ring.apply(&op);
            assert_eq!(next_ring.keys(), reference.as_slice());
            assert!(next_ring.is_one_cycle());
            assert!(reference_is_one_cycle(&reference));
            ring = next_ring;
        }
    }

    // start_key exact modulo contract and zero panic.
    let _ = expect_panic(|| {
        let _ = start_key(0, 0);
    });
    for size in MIN_KEYS..=MAX_KEYS {
        let mut boundary_draws: Vec<u64> = (0..64).collect();
        boundary_draws.extend((u64::MAX - 64)..=u64::MAX);
        boundary_draws.push(1u64 << 32);
        boundary_draws.push(1u64 << 63);
        for draw in boundary_draws {
            assert_eq!(
                start_key(draw, size),
                (draw % (size as u64)) as usize,
                "start_key({draw}, {size}) must equal draw % size"
            );
        }
    }

    // draw_word: determinism, node/round sensitivity, 64-bit single-bit sensitivity,
    // zero collisions across 16,384 distinct 8-byte windows, and empirical evenness.
    let base_window = 0x0123_4567_89ab_cdefu64;
    let base_bytes = base_window.to_be_bytes();
    let w_base = draw_word(&base_bytes, 1, 7);
    assert_eq!(w_base, draw_word(&base_bytes, 1, 7));
    assert_ne!(w_base, draw_word(&base_bytes, 2, 7));
    assert_ne!(w_base, draw_word(&base_bytes, 1, 8));

    // Empty and short inputs still produce valid deterministic draw words.
    assert_eq!(draw_word(&[], 1, 1), draw_word(&[], 1, 1));
    assert_ne!(draw_word(&[], 1, 1), draw_word(&[], 2, 1));
    assert_ne!(draw_word(&[], 1, 1), draw_word(&[], 1, 2));

    // Every single bit of the 8-byte window participates.
    let mut bit_flip_outputs = HashSet::with_capacity(65);
    bit_flip_outputs.insert(w_base);
    for bit in 0..64u32 {
        let flipped = (base_window ^ (1u64 << bit)).to_be_bytes();
        let out = draw_word(&flipped, 1, 7);
        assert!(
            bit_flip_outputs.insert(out),
            "bit {bit} produced a colliding draw_word"
        );
    }

    // Zero collisions and uniform frequency band across 16,384 distinct 8-byte windows.
    const SAMPLES: usize = 16_384;
    let mut seen_words = HashSet::with_capacity(SAMPLES);
    let checked_sizes = [4usize, 5, 7, 16, 29, 32];
    let mut counts: Vec<Vec<usize>> = checked_sizes.iter().map(|&n| vec![0; n]).collect();
    for i in 0..SAMPLES as u64 {
        let bytes = i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes();
        let word = draw_word(&bytes, 3, 5);
        assert!(
            seen_words.insert(word),
            "collision in draw_word for fixed (node, round) at sample {i}"
        );
        for (slot, &size) in checked_sizes.iter().enumerate() {
            counts[slot][start_key(word, size)] += 1;
        }
    }
    for (slot, &size) in checked_sizes.iter().enumerate() {
        let expected = SAMPLES as f64 / size as f64;
        // 5-sigma band around uniform expectation.
        let std_dev = (expected * (1.0 - 1.0 / size as f64)).sqrt();
        let margin = 5.0 * std_dev;
        for (key, &count) in counts[slot].iter().enumerate() {
            assert!(
                (count as f64 - expected).abs() <= margin,
                "start_key distribution out of band for size={size} key={key}: count={count} expected={expected:.1} +/- {margin:.1}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// R5: Block validity comparison and honest refusal
// ---------------------------------------------------------------------------

#[test]
fn r5_validity_comparison_and_honest_refusal() {
    // Pure comparison: honest matches, WrongReadSet never matches, and changing
    // any single read-set link invalidates the operation.
    for size in MIN_KEYS..=MAX_KEYS {
        let parent = Ring::first(size);
        for start in 0..size {
            let honest = Operation::honest(&parent, start);
            assert!(parent.matches(&honest));

            let forged = ByzantineOp::WrongReadSet.build(&parent, start);
            assert!(
                !parent.matches(&forged),
                "WrongReadSet must fail comparison for size={size} start={start}"
            );

            // Mutate each of the 3 links of honest's read set individually.
            for link_idx in 0..3 {
                let (key, expected_val) = honest.read_set()[link_idx];
                let mut mutated = parent.keys().to_vec();
                mutated[key] = ((expected_val + 1) % size) as u8;
                let mutated_ring = Ring::for_test(&mutated).expect("valid test ring");
                assert!(
                    !mutated_ring.matches(&honest),
                    "mutating read-set link {link_idx} must fail comparison (size={size} start={start})"
                );
            }
        }
    }

    // End-to-end honest refusal in Deferred, Inline, and Coding modes.
    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            decode(&R24_BLOCK_DISSEMINATION_BYTES),
        );
    });
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0)
            > 0,
        "Deferred block dissemination must refuse forged block at certify: {reached:?}"
    );

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
    });
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0)
            > 0,
        "Deferred Twins must refuse forged block at certify: {reached:?}"
    );

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_INLINE_BYTES));
    });
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached.get(WORKLOAD_REFUSED).copied().unwrap_or(0) > 0,
        "Inline Twins must refuse forged block at verify: {reached:?}"
    );

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(&R24_CODING_TWINS_BYTES));
    });
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0)
            > 0,
        "Coding Twins must refuse forged block at certify: {reached:?}"
    );
}

// ---------------------------------------------------------------------------
// R6: First delivery comparison, apply, and ring check (model + planted faults)
// ---------------------------------------------------------------------------

#[test]
fn r6_delivery_comparison_apply_and_ring_check() {
    // 1. State-model property over drawn delivery streams for multiple ring sizes.
    for size in [4usize, 7, 16, 32] {
        let genesis = digest(0);
        let mut ledger = Ledger::new(size, genesis);
        let mut reference = reference_first_ring(size);

        for height in 1..=32u64 {
            let start = ((height as usize) * 11 + size) % size;
            let current = ledger.ring();
            let op = Operation::honest(&current, start);
            let _ = reference_apply_honest(&mut reference, start);
            let outcome = ledger
                .deliver(Delivered {
                    height,
                    round: (0, height),
                    digest: digest(height as u8),
                    word: encode_word(&op, 0),
                })
                .expect("valid honest delivery must succeed");
            assert_eq!(outcome, Outcome::Applied);
            assert_eq!(ledger.height(), height);
            assert_eq!(ledger.ring().keys(), reference.as_slice());
            assert!(ledger.ring().is_one_cycle());
        }
        assert_eq!(ledger.check_end(), Ok(()));
    }

    // 2. Planted comparison failures: wrong read set, malformed word, stale read set.
    let genesis = digest(0);
    let mut ledger = Ledger::new(6, genesis);
    let before_h1 = ledger.ring();
    let bad_op = ByzantineOp::WrongReadSet.build(&before_h1, 2);
    let err = ledger
        .deliver(Delivered {
            height: 1,
            round: (0, 1),
            digest: digest(10),
            word: encode_word(&bad_op, 1),
        })
        .expect_err("wrong read set must fail comparison");
    assert_eq!(err.rule, Rule::Comparison);
    assert_eq!(err.height, 1);
    assert_eq!(err.round, (0, 1));
    assert_eq!(err.ring, before_h1);
    // Failed delivery must change nothing.
    assert_eq!(ledger.height(), 0);
    assert_eq!(ledger.ring(), before_h1);

    // Malformed word (duplicate keys 0,0,0,0 and out-of-range key).
    for malformed in [0u64, u64::from_le_bytes([0, 1, 2, 6, 0, 0, 0, 0])] {
        let err = ledger
            .deliver(Delivered {
                height: 1,
                round: (0, 2),
                digest: digest(11),
                word: malformed,
            })
            .expect_err("malformed word must fail comparison");
        assert_eq!(err.rule, Rule::Comparison);
        assert_eq!(err.height, 1);
        assert_eq!(err.round, (0, 2));
        assert_eq!(err.ring, before_h1);
        assert!(
            err.compared.contains("malformed"),
            "malformed comparison must say 'malformed': {}",
            err.compared
        );
        assert_eq!(ledger.height(), 0);
        assert_eq!(ledger.ring(), before_h1);
    }

    // Stale read set: deliver a valid block 1, then deliver block 2 with block 1's genesis op.
    let op1 = Operation::honest(&before_h1, 0);
    assert_eq!(
        ledger.deliver(Delivered {
            height: 1,
            round: (0, 1),
            digest: digest(1),
            word: encode_word(&op1, 0),
        }),
        Ok(Outcome::Applied)
    );
    let after_h1 = ledger.ring();
    let err = ledger
        .deliver(Delivered {
            height: 2,
            round: (0, 2),
            digest: digest(2),
            word: encode_word(&op1, 0),
        })
        .expect_err("stale operation must fail comparison against the ledger's own state");
    assert_eq!(err.rule, Rule::Comparison);
    assert_eq!(err.height, 2);
    assert_eq!(err.ring, after_h1);
    assert_eq!(ledger.height(), 1);
    assert_eq!(ledger.ring(), after_h1);

    // 3. Planted RingCheckAtDelivery failures: non-cycle states where read set DOES match.
    for broken_keys in [vec![1u8, 2, 3, 0, 5, 4], vec![1u8, 2, 3, 1]] {
        let broken = Ring::for_test(&broken_keys).expect("test ring builds");
        assert!(!broken.is_one_cycle());
        let op = Operation::honest(&broken, 0);
        assert!(
            broken.matches(&op),
            "comparison must pass so ring check runs"
        );
        let after_apply = broken.apply(&op);
        assert!(!after_apply.is_one_cycle());

        let mut broken_ledger = Ledger::starting_from(FloorCopy {
            height: 0,
            round: (0, 0),
            digest: genesis,
            ring: broken,
        });
        let err = broken_ledger
            .deliver(Delivered {
                height: 1,
                round: (0, 3),
                digest: digest(3),
                word: encode_word(&op, 0),
            })
            .expect_err("non-cycle after apply must fail RingCheckAtDelivery");
        assert_eq!(err.rule, Rule::RingCheckAtDelivery);
        assert_eq!(err.height, 1);
        assert_eq!(err.round, (0, 3));
        assert_eq!(err.ring, broken);
        assert!(
            err.compared.contains(&after_apply.to_string()),
            "RingCheckAtDelivery compared must hold post-apply ring {after_apply}: {}",
            err.compared
        );
        // Failed delivery must leave the ledger unchanged.
        assert_eq!(broken_ledger.height(), 0);
        assert_eq!(broken_ledger.ring(), broken);
    }

    // 4. Ring::is_one_cycle negative controls across broken cycle topologies.
    for broken_keys in [
        vec![0u8, 1, 2, 3],       // all self-loops
        vec![1u8, 0, 3, 2],       // two 2-cycles
        vec![1u8, 2, 0, 3],       // 3-cycle + self-loop (early return to 0)
        vec![1u8, 2, 3, 1],       // rho/lollipop with key 0 outside cycle
        vec![1u8, 2, 0, 0],       // key 0 in 3-cycle, key 3 feeds into 0
        vec![1u8, 2, 3, 0, 5, 4], // 4-cycle + 2-cycle
    ] {
        let ring = Ring::for_test(&broken_keys).expect("valid keys");
        assert!(
            !ring.is_one_cycle(),
            "broken ring {broken_keys:?} must fail is_one_cycle"
        );
    }
}

// ---------------------------------------------------------------------------
// R7: Redelivery held without re-applying; conflicts and gaps fail
// ---------------------------------------------------------------------------

#[test]
fn r7_redelivery_is_idempotent_and_conflicts_or_gaps_fail() {
    let genesis = digest(0);
    let mut ledger = Ledger::new(5, genesis);
    let initial_ring = ledger.ring();

    // Redelivery of genesis at height 0 is Held and changes nothing.
    assert_eq!(
        ledger.deliver(Delivered {
            height: 0,
            round: (0, 0),
            digest: genesis,
            word: 0,
        }),
        Ok(Outcome::Held)
    );
    assert_eq!(ledger.height(), 0);
    assert_eq!(ledger.ring(), initial_ring);

    // Wrong block at height 0 breaks DeliveryOrder (not genesis).
    let err = ledger
        .deliver(Delivered {
            height: 0,
            round: (0, 0),
            digest: digest(99),
            word: 0,
        })
        .expect_err("wrong genesis digest must fail");
    assert_eq!(err.rule, Rule::DeliveryOrder);
    assert_eq!(err.height, 0);
    assert_eq!(err.ring, initial_ring);
    assert!(err.compared.contains(&genesis.to_string()));
    assert!(err.compared.contains(&digest(99).to_string()));
    assert_eq!(ledger.height(), 0);

    // Skipped height from genesis (height 2 before height 1) fails DeliveryOrder.
    let op_skip = Operation::honest(&initial_ring, 0);
    let err = ledger
        .deliver(Delivered {
            height: 2,
            round: (0, 2),
            digest: digest(2),
            word: encode_word(&op_skip, 0),
        })
        .expect_err("skipped height from genesis must fail DeliveryOrder");
    assert_eq!(err.rule, Rule::DeliveryOrder);
    assert_eq!(err.height, 2);
    assert_eq!(err.ring, initial_ring);
    assert_eq!(ledger.height(), 0);

    // Deliver three contiguous blocks.
    let mut blocks = Vec::new();
    for height in 1..=3u64 {
        let op = Operation::honest(&ledger.ring(), (height as usize) % 5);
        let block = Delivered {
            height,
            round: (0, height),
            digest: digest(height as u8),
            word: encode_word(&op, 0),
        };
        assert_eq!(ledger.deliver(block), Ok(Outcome::Applied));
        blocks.push(block);
    }
    let tip_ring = ledger.ring();
    assert_ne!(tip_ring, initial_ring);

    // Exact redelivery of every held height (0, 1, 2, 3) returns Held and leaves ring unchanged.
    assert_eq!(
        ledger.deliver(Delivered {
            height: 0,
            round: (0, 0),
            digest: genesis,
            word: 0,
        }),
        Ok(Outcome::Held)
    );
    for &block in &blocks {
        assert_eq!(ledger.deliver(block), Ok(Outcome::Held));
        assert_eq!(ledger.ring(), tip_ring, "redelivery must not apply again");
        assert_eq!(ledger.height(), 3);
    }

    // Conflicting digest at any held height (even with the identical word) breaks Redelivery.
    for &block in &blocks {
        let conflict = digest(block.height as u8 + 50);
        let err = ledger
            .deliver(Delivered {
                digest: conflict,
                ..block
            })
            .expect_err("conflicting digest at held height must fail Redelivery");
        assert_eq!(err.rule, Rule::Redelivery);
        assert_eq!(err.height, block.height);
        assert_eq!(err.round, block.round);
        assert_eq!(err.ring, tip_ring);
        assert!(err.compared.contains(&block.digest.to_string()));
        assert!(err.compared.contains(&conflict.to_string()));
        assert_eq!(ledger.ring(), tip_ring);
        assert_eq!(ledger.height(), 3);
    }

    // Skipped height mid-chain (height 5 after height 3, and u64::MAX) breaks DeliveryOrder.
    for skipped in [5u64, u64::MAX] {
        let op = Operation::honest(&tip_ring, 0);
        let err = ledger
            .deliver(Delivered {
                height: skipped,
                round: (0, 10),
                digest: digest(88),
                word: encode_word(&op, 0),
            })
            .expect_err("skipped height mid-chain must fail DeliveryOrder");
        assert_eq!(err.rule, Rule::DeliveryOrder);
        assert_eq!(err.height, skipped);
        assert_eq!(err.ring, tip_ring);
        assert_eq!(ledger.height(), 3);
        assert_eq!(ledger.ring(), tip_ring);
    }
}

// ---------------------------------------------------------------------------
// R8: End ring check runs independently and does not replace delivery checks
// ---------------------------------------------------------------------------

#[test]
fn r8_end_ring_check_runs_and_does_not_replace_delivery_checks() {
    // 1. Valid ledgers pass check_end.
    let genesis = digest(0);
    let mut valid_ledger = Ledger::new(6, genesis);
    assert_eq!(valid_ledger.check_end(), Ok(()));
    let op = Operation::honest(&valid_ledger.ring(), 1);
    assert_eq!(
        valid_ledger.deliver(Delivered {
            height: 1,
            round: (0, 1),
            digest: digest(1),
            word: encode_word(&op, 0),
        }),
        Ok(Outcome::Applied)
    );
    assert_eq!(valid_ledger.check_end(), Ok(()));

    // 2. Planted corrupted end states fail check_end with Rule::RingCheckAtEnd.
    for (height, round, keys) in [
        (0u64, (0, 0), vec![1u8, 0, 3, 2]),
        (5u64, (0, 9), vec![1u8, 2, 3, 0, 5, 4]),
        (2u64, (1, 4), vec![1u8, 2, 3, 1]),
    ] {
        let broken = Ring::for_test(&keys).expect("test ring builds");
        let ledger = Ledger::starting_from(FloorCopy {
            height,
            round,
            digest: digest(height as u8),
            ring: broken,
        });
        let err = ledger
            .check_end()
            .expect_err("corrupted end state must fail check_end");
        assert_eq!(err.rule, Rule::RingCheckAtEnd);
        assert_eq!(err.height, height);
        assert_eq!(err.round, round);
        assert_eq!(err.ring, broken);
        assert!(err.compared.contains(&broken.to_string()));
    }

    // 3. Delivery check catches a stale/forged op whose writes would leave ONE cycle
    // (an end-only ring check would miss this!).
    let first = Ring::first(4); // 0 -> 1 -> 2 -> 3 -> 0
    let swapped = first.apply(&Operation::honest(&first, 0)); // 0 -> 2 -> 1 -> 3 -> 0
    let op_restoring_first = Operation::honest(&swapped, 0); // reads 0->2->1->3, writes 0->1->2->3
    assert!(
        first.apply(&op_restoring_first).is_one_cycle(),
        "blindly applying op_restoring_first to first still yields one cycle"
    );
    let mut ledger = Ledger::new(4, genesis);
    let err = ledger
        .deliver(Delivered {
            height: 1,
            round: (0, 1),
            digest: digest(1),
            word: encode_word(&op_restoring_first, 1),
        })
        .expect_err("delivery comparison must catch forged op even when result is one cycle");
    assert_eq!(err.rule, Rule::Comparison);
}

// ---------------------------------------------------------------------------
// R9: First ring setup and all targets execute setup + ops + checks
// ---------------------------------------------------------------------------

#[test]
fn r9_first_ring_setup_and_all_targets_run_operations() {
    let genesis = digest(0);
    for size in MIN_KEYS..=MAX_KEYS {
        let first = Ring::first(size);
        let expected = reference_first_ring(size);
        assert_eq!(first.keys(), expected.as_slice());
        for key in 0..size {
            assert_eq!(first.next(key), (key + 1) % size);
        }

        let ledger = Ledger::new(size, genesis);
        assert_eq!(ledger.ring(), first);
        assert_eq!(ledger.height(), 0);
        assert_eq!(ledger.floor(), None);
        assert_eq!(ledger.check_end(), Ok(()));
    }

    // Every workload target applies operations starting from setup (none skips setup or ops).
    let target_runs: [(&str, fn()); 6] = [
        ("block_dissemination_ring", || {
            fuzz_marshal_standard_block_dissemination_ring::<
                SimplexCertificateMockByzantineFirstLeader,
            >(decode(&[]));
        }),
        ("standard_disrupter_ring", || {
            fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(decode(
                &FAST_DISRUPTER_BYTES,
            ));
        }),
        ("standard_inline_disrupter_ring", || {
            fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>(decode(
                &FAST_DISRUPTER_BYTES,
            ));
        }),
        ("standard_twins_ring (deferred)", || {
            fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
        }),
        ("standard_twins_ring (inline)", || {
            fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_INLINE_BYTES));
        }),
        ("coding_twins_ring", || {
            fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(
                &R24_CODING_TWINS_BYTES,
            ));
        }),
    ];
    for (name, run) in target_runs {
        let (_, reached) = run_observed(run);
        assert!(
            reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0,
            "{name} applied zero operations: {reached:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// R10: Byzantine operations, honest verification, Byzantine nodes unchecked
// ---------------------------------------------------------------------------

#[test]
fn r10_byzantine_operations_verified_by_honest_and_byzantine_not_checked() {
    // 1. Every ByzantineOp recipe and ByzantineKind.
    let base = Ring::first(6); // 0->1->2->3->4->5->0
    let op_on_base = Operation::honest(&base, 0); // swaps 1 and 2
    let parent = base.apply(&op_on_base); // 0->2->1->3->4->5->0
    let sibling = base.apply(&Operation::honest(&base, 1)); // 0->1->3->2->4->5->0

    assert_eq!(ByzantineOp::Valid.kind(), ByzantineKind::Valid);
    assert_eq!(
        ByzantineOp::WrongReadSet.kind(),
        ByzantineKind::WrongReadSet
    );
    assert_eq!(ByzantineOp::Stale(base).kind(), ByzantineKind::Stale);
    assert_eq!(
        ByzantineOp::SiblingValid(sibling).kind(),
        ByzantineKind::SiblingValid
    );
    assert_eq!(
        ByzantineOp::Replay(op_on_base).kind(),
        ByzantineKind::Replay
    );

    // Valid equals honest op on parent.
    for start in 0..parent.size() {
        assert_eq!(
            ByzantineOp::Valid.build(&parent, start),
            Operation::honest(&parent, start)
        );
    }

    // WrongReadSet swaps middle keys a and b in the operation keys [s, b, a, c], never matches.
    for size in MIN_KEYS..=MAX_KEYS {
        let ring = Ring::first(size);
        for start in 0..size {
            let [s, a, b, c] = Operation::honest(&ring, start).keys();
            let wrong = ByzantineOp::WrongReadSet.build(&ring, start);
            assert_eq!(wrong.keys(), [s, b, a, c]);
            assert!(!ring.matches(&wrong));
        }
    }

    // Stale reads from older ring; fails parent where links changed, matches where unchanged.
    let stale_changed = ByzantineOp::Stale(base).build(&parent, 0);
    assert!(base.matches(&stale_changed));
    assert!(!parent.matches(&stale_changed));
    let stale_unchanged = ByzantineOp::Stale(base).build(&parent, 3);
    assert!(base.matches(&stale_unchanged));
    assert!(parent.matches(&stale_unchanged));

    // SiblingValid reads from sibling; fails parent on differing links.
    let sib_op = ByzantineOp::SiblingValid(sibling).build(&parent, 0);
    assert!(sibling.matches(&sib_op));
    assert!(!parent.matches(&sib_op));

    // Replay returns the ancestor operation regardless of start.
    assert_eq!(
        ByzantineOp::Replay(op_on_base).build(&parent, 4),
        op_on_base
    );
    assert!(!parent.matches(&op_on_base));

    // Mismatched ring size or out-of-range start panics in ByzantineOp::build.
    let other_size = Ring::first(8);
    let _ = expect_panic(|| {
        let _ = ByzantineOp::Stale(other_size).build(&parent, 0);
    });
    let _ = expect_panic(|| {
        let _ = ByzantineOp::SiblingValid(other_size).build(&parent, 0);
    });
    let _ = expect_panic(|| {
        let _ = ByzantineOp::WrongReadSet.build(&parent, parent.size());
    });

    // 2. First target produces both valid-only and forged Byzantine blocks across inputs,
    // and forged Byzantine blocks across all three Byzantine-block targets are refused by
    // honest nodes without checking the Byzantine nodes.
    let mut saw_valid_only = false;
    let mut saw_forged = false;
    for seed in 0..32u8 {
        let mut bytes = R24_BLOCK_DISSEMINATION_BYTES;
        bytes[0] = seed % 39; // Connected, not forged_run
        bytes[1] = 1 + (seed % 9); // !degraded; mutates bytes[1..10] read by RingStream
        bytes[4] = 2 + (seed % 8); // SmallScope (not AnyScope)
        bytes[5] = seed % 3; // Forwarding
        bytes[15] = bytes[15].wrapping_add(seed.wrapping_mul(19));
        let input = decode::<RingDisrupterInput>(&bytes);
        if matches!(input.base.strategy, StrategyChoice::AnyScope)
            || input.base.degraded_network
            || input.base.application != ApplicationChoice::AlwaysAccept
            || input.base.height_offset != HeightOffset::Zero
        {
            continue;
        }
        let (byz, _) = run_observed(|| {
            fuzz_marshal_standard_block_dissemination_ring::<
                SimplexCertificateMockByzantineFirstLeader,
            >(input);
        });
        if byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0 {
            saw_forged = true;
        } else {
            saw_valid_only = true;
        }
        if saw_valid_only && saw_forged {
            break;
        }
    }
    assert!(
        saw_valid_only && saw_forged,
        "first target non-late-delivery runs must produce both valid and forged Byzantine ops (valid={saw_valid_only}, forged={saw_forged})"
    );

    for (name, run) in [
        (
            "block_dissemination_ring",
            (|| {
                fuzz_marshal_standard_block_dissemination_ring::<
                    SimplexCertificateMockByzantineFirstLeader,
                >(decode(&R24_BLOCK_DISSEMINATION_BYTES));
            }) as fn(),
        ),
        ("standard_twins_ring (deferred)", || {
            fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
        }),
        ("standard_twins_ring (inline)", || {
            fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_INLINE_BYTES));
        }),
        ("coding_twins_ring", || {
            fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(
                &R24_CODING_TWINS_BYTES,
            ));
        }),
    ] {
        let (byz, reached) = run_observed(run);
        assert!(
            byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0,
            "{name} must build a forged Byzantine block: {byz:?}"
        );
        let refused = reached.get(WORKLOAD_REFUSED).copied().unwrap_or(0)
            + reached
                .get(WORKLOAD_REFUSED_AT_CERTIFY)
                .copied()
                .unwrap_or(0);
        assert!(
            refused > 0,
            "{name} honest nodes must verify and refuse the forged Byzantine block: {reached:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// R11: Same ring behaviour across targets; basic input & faults preserved
// ---------------------------------------------------------------------------

#[test]
fn r11_input_decoding_preserves_basic_input_and_targets_keep_faults() {
    let assert_same_disrupter = |slice: &[u8]| {
        let ring = decode::<RingDisrupterInput>(slice);
        let basic = decode::<MarshalDisrupterInput>(slice);
        assert_eq!(ring.bytes, slice[..slice.len().min(MAX_RAW_BYTES)]);
        assert_eq!(format!("{:?}", ring.base), format!("{basic:?}"));
    };
    let assert_same_twins = |slice: &[u8]| {
        let ring = decode::<RingTwinsInput>(slice);
        let basic = decode::<MarshalTwinsInput>(slice);
        assert_eq!(ring.bytes, slice[..slice.len().min(MAX_RAW_BYTES)]);
        assert_eq!(format!("{:?}", ring.base), format!("{basic:?}"));
    };

    assert_same_disrupter(&[]);
    assert_same_twins(&[]);
    for byte in 0..=u8::MAX {
        assert_same_disrupter(&[byte]);
        assert_same_twins(&[byte]);
    }
    for len in [15, 16, 17, 64, 256, MAX_RAW_BYTES, MAX_RAW_BYTES + 1] {
        let bytes = deterministic_bytes(len as u64, len);
        assert_same_disrupter(&bytes);
        assert_same_twins(&bytes);
    }
    for seed in 0..256u64 {
        let bytes = deterministic_bytes(seed, ((seed * 37) % 193) as usize);
        assert_same_disrupter(&bytes);
        assert_same_twins(&bytes);
    }

    // Every workload target keeps its basic target's faults active while applying ring ops.
    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            decode(&R24_BLOCK_DISSEMINATION_BYTES),
        );
    });
    assert!(byz.get("block_announce").copied().unwrap_or(0) > 0);
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(decode(
            &FAST_DISRUPTER_BYTES,
        ));
    });
    assert!(
        byz.values().sum::<u64>() > 0,
        "Deferred disrupter ring must run disrupter faults: {byz:?}"
    );
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>(decode(
            &FAST_DISRUPTER_BYTES,
        ));
    });
    assert!(
        byz.values().sum::<u64>() > 0,
        "Inline disrupter ring must run disrupter faults: {byz:?}"
    );
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
    });
    assert!(byz.get(TWIN_SECONDARY).copied().unwrap_or(0) > 0);
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(&R24_CODING_TWINS_BYTES));
    });
    assert!(byz.get(TWIN_SECONDARY).copied().unwrap_or(0) > 0);
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);
}

// ---------------------------------------------------------------------------
// R12: Late-delivery runs force valid ops and turn degraded network off
// ---------------------------------------------------------------------------

#[test]
fn r12_late_delivery_runs_force_valid_operations_and_disable_degraded_network() {
    // 1. Same bytes that forge an invalid Byzantine block under SmallScope MUST produce
    // only valid Byzantine blocks once strategy is AnyScope (LateEvict).
    let non_late: RingDisrupterInput = decode(&R24_BLOCK_DISSEMINATION_BYTES);
    let (byz_non_late, _) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            non_late.clone(),
        );
    });
    assert!(
        byz_non_late.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0,
        "control input must forge an invalid Byzantine block"
    );

    let mut late_from_forged = non_late;
    late_from_forged.base.strategy = StrategyChoice::AnyScope;
    late_from_forged.base.degraded_network = true;
    let (byz_late, reached_late) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            late_from_forged.clone(),
        );
    });
    assert_eq!(
        byz_late.get(RING_FORGED_INVALID).copied().unwrap_or(0),
        0,
        "late-delivery run must force every Byzantine block to be valid: {byz_late:?}"
    );
    assert_eq!(reached_late.get(WORKLOAD_REFUSED).copied().unwrap_or(0), 0);
    assert_eq!(
        reached_late
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0),
        0
    );
    assert!(reached_late.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    // 2. Degraded network flag is ignored (forced off) in late-delivery runs:
    // degraded_network=true and degraded_network=false give identical observations.
    let mut late_clean = late_from_forged;
    late_clean.base.degraded_network = false;
    let (byz_clean, reached_clean) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            late_clean,
        );
    });
    assert_eq!(byz_late, byz_clean);
    assert_eq!(reached_late, reached_clean);

    // 3. Across 16 distinct ring byte streams, every late-delivery run with degraded=true
    // has zero forged ops and stays live.
    for seed in 0..16u64 {
        let mut input: RingDisrupterInput = decode(&[]);
        input.bytes = deterministic_bytes(seed + 100, 32);
        input.base.strategy = StrategyChoice::AnyScope;
        input.base.degraded_network = true;
        input.base.partition = Partition::Connected;
        input.base.required_containers = 2;
        let (byz_deg, reached_deg) = run_observed(|| {
            fuzz_marshal_standard_block_dissemination_ring::<
                SimplexCertificateMockByzantineFirstLeader,
            >(input.clone());
        });
        assert_eq!(
            byz_deg.get(RING_FORGED_INVALID).copied().unwrap_or(0),
            0,
            "late-delivery seed {seed} forged an invalid block: {byz_deg:?}"
        );
        assert!(reached_deg.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

        input.base.degraded_network = false;
        let (byz_no_deg, reached_no_deg) = run_observed(|| {
            fuzz_marshal_standard_block_dissemination_ring::<
                SimplexCertificateMockByzantineFirstLeader,
            >(input);
        });
        assert_eq!(
            (byz_deg, reached_deg),
            (byz_no_deg, reached_no_deg),
            "late-delivery seed {seed} behaved differently with degraded_network toggled"
        );
    }
}

// ---------------------------------------------------------------------------
// R13: Empty input of the first target keeps the baseline (valid and live)
// ---------------------------------------------------------------------------

#[test]
fn r13_empty_input_keeps_baseline_valid_and_live() {
    let empty = decode::<RingDisrupterInput>(&[]);
    let basic_empty = decode::<MarshalDisrupterInput>(&[]);
    assert!(empty.bytes.is_empty());
    assert_eq!(format!("{:?}", empty.base), format!("{basic_empty:?}"));
    assert_eq!(empty.base.partition, Partition::Connected);
    assert!(empty.base.degraded_network);
    assert_eq!(empty.base.required_containers, 1);
    assert_eq!(empty.base.term_length, TermLength::ONE);
    assert!(empty.base.handoff.is_wait());
    assert!(matches!(empty.base.strategy, StrategyChoice::AnyScope));

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            empty.clone(),
        );
    });
    assert!(
        reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0,
        "empty-input baseline must apply operations: {reached:?}"
    );
    assert_eq!(
        byz.get(RING_FORGED_INVALID).copied().unwrap_or(0),
        0,
        "empty-input baseline must build valid Byzantine ops only: {byz:?}"
    );
    assert_eq!(reached.get(WORKLOAD_REFUSED).copied().unwrap_or(0), 0);
    assert_eq!(
        reached
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0),
        0
    );

    // Prove the liveness check actually runs on the empty-input baseline:
    // demanding 20 blocks (past epoch 0's highest finalized height 19) must fail liveness.
    let mut impossible_target = empty;
    impossible_target.base.required_containers = 20;
    let message = expect_panic(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            impossible_target,
        );
    });
    assert!(
        message.contains("no post-GST progress"),
        "expected liveness failure on empty-input baseline, got: {message}"
    );
}

// ---------------------------------------------------------------------------
// R14: Workload checks safety only (no progress check)
// ---------------------------------------------------------------------------

#[test]
fn r14_workload_checks_safety_only_not_progress() {
    // Zero operations applied on a genesis ledger and on a floor ledger both pass check_end.
    let genesis = digest(0);
    let genesis_ledger = Ledger::new(8, genesis);
    assert_eq!(genesis_ledger.height(), 0);
    assert_eq!(genesis_ledger.check_end(), Ok(()));

    let floor_ledger = Ledger::from_floor(FloorCopy {
        height: 4,
        round: (0, 6),
        digest: digest(4),
        ring: Ring::first(8),
    });
    assert_eq!(floor_ledger.height(), 4);
    assert_eq!(floor_ledger.check_end(), Ok(()));

    // A safety-only run (non-pinned term_length and isolated pre-GST partition) passes even
    // with an unreachable container target, proving the workload adds no progress check.
    let mut safety_only = decode::<RingDisrupterInput>(&FAST_DISRUPTER_BYTES);
    safety_only.base.term_length = TermLength::new(NZU32!(2));
    safety_only.base.partition = Partition::Static(SetPartition::n4(14));
    safety_only.base.required_containers = 20;
    fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(safety_only);
}

// ---------------------------------------------------------------------------
// R15: Liveness kept when valid, switched to safety-only when forged
// ---------------------------------------------------------------------------

#[test]
fn r15_liveness_kept_on_disrupter_and_valid_block_dissemination() {
    // Disrupter targets (no Byzantine blocks -> always valid) keep the liveness check.
    let mut disrupter_20 = decode::<RingDisrupterInput>(&FAST_DISRUPTER_BYTES);
    disrupter_20.base.required_containers = 20;

    let msg_def = expect_panic(|| {
        fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(disrupter_20.clone());
    });
    assert!(
        msg_def.contains("no post-GST progress"),
        "Deferred disrupter ring must keep liveness check: {msg_def}"
    );

    let msg_inl = expect_panic(|| {
        fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>(disrupter_20);
    });
    assert!(
        msg_inl.contains("no post-GST progress"),
        "Inline disrupter ring must keep liveness check: {msg_inl}"
    );

    // Valid-only late-delivery run on the first target keeps the liveness check.
    let mut block_valid_20 = decode::<RingDisrupterInput>(&R24_BLOCK_DISSEMINATION_BYTES);
    block_valid_20.base.strategy = StrategyChoice::AnyScope;
    block_valid_20.base.required_containers = 20;
    let msg_block = expect_panic(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            block_valid_20,
        );
    });
    assert!(
        msg_block.contains("no post-GST progress"),
        "valid-only first-target run must keep liveness check: {msg_block}"
    );
}

#[test]
fn r15_liveness_safety_only_when_forged_on_first_and_standard_twins() {
    // First target: forged Byzantine block with pinned extensions switches to safety-only
    // (does NOT fail liveness even at required_containers = 20).
    let mut block_forged_20 = decode::<RingDisrupterInput>(&R24_BLOCK_DISSEMINATION_BYTES);
    assert_eq!(block_forged_20.base.term_length, TermLength::ONE);
    assert!(block_forged_20.base.optimistic_views.is_zero());
    assert!(block_forged_20.base.handoff.is_wait());
    assert_eq!(block_forged_20.base.height_offset, HeightOffset::Zero);
    assert_eq!(
        block_forged_20.base.application,
        ApplicationChoice::AlwaysAccept
    );
    block_forged_20.base.required_containers = 20;
    let (byz, _) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            block_forged_20,
        );
    });
    assert!(
        byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0,
        "first-target safety-only test must actually build a forged Byzantine block"
    );

    // Standard Twins (Deferred and Inline): forged Byzantine block switches to safety-only
    // even with pinned extensions and trailing_blocks = 20.
    for bytes in [
        R24_STANDARD_TWINS_DEFERRED_BYTES,
        R24_STANDARD_TWINS_INLINE_BYTES,
    ] {
        let mut twins_20 = decode::<RingTwinsInput>(&bytes);
        twins_20.base.trailing_blocks = 20;
        let (byz, _) = run_observed(|| {
            fuzz_marshal_standard_twins_ring(twins_20);
        });
        assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    }
}

#[test]
fn r15_liveness_safety_only_when_forged_on_coding_twins() {
    let mut coding_20 = decode::<RingTwinsInput>(&R24_CODING_TWINS_BYTES);
    coding_20.base.trailing_blocks = 20;
    let (byz, _) = run_observed(|| {
        fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(coding_20);
    });
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
}

// ---------------------------------------------------------------------------
// R16: Basic targets unchanged and emit no workload activity or start line
// ---------------------------------------------------------------------------

#[test]
fn r16_basic_targets_unchanged_and_emit_no_workload_activity() {
    if std::env::var(CHILD_MODE_ENV).as_deref() == Ok("r16-basic-log") {
        fuzz_marshal_standard_block_dissemination::<SimplexCertificateMockByzantineFirstLeader>(
            decode(&[]),
        );
        fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(decode(&FAST_DISRUPTER_BYTES));
        fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>(decode(
            &FAST_DISRUPTER_BYTES,
        ));
        fuzz_marshal_standard_twins(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(decode(&R24_CODING_TWINS_BYTES));
        return;
    }

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination::<SimplexCertificateMockByzantineFirstLeader>(
            decode(&R24_BLOCK_DISSEMINATION_BYTES),
        );
    });
    assert_no_workload_labels(&byz, &reached, "basic block dissemination");

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(decode(&FAST_DISRUPTER_BYTES));
    });
    assert_no_workload_labels(&byz, &reached, "basic deferred disrupter");

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>(decode(
            &FAST_DISRUPTER_BYTES,
        ));
    });
    assert_no_workload_labels(&byz, &reached, "basic inline disrupter");

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_twins(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
    });
    assert_no_workload_labels(&byz, &reached, "basic standard twins");

    let (byz, reached) = run_observed(|| {
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(decode(&R24_CODING_TWINS_BYTES));
    });
    assert_no_workload_labels(&byz, &reached, "basic coding twins");

    // Even with CONSENSUS_FUZZ_LOG set, basic targets print no workload start line.
    let output = run_child(
        "r16_basic_targets_unchanged_and_emit_no_workload_activity",
        "r16-basic-log",
        Some("1"),
    );
    assert_child_ok(&output, "r16-basic-log");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        start_lines(&stderr).is_empty(),
        "basic targets must not print workload start lines:\n{stderr}"
    );
}

// ---------------------------------------------------------------------------
// R17: Exact five workload targets and the new inline disrupter basic target
// ---------------------------------------------------------------------------

#[test]
fn r17_exact_five_workload_targets_and_inline_disrupter_basic_target() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest =
        fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("marshal Cargo.toml must exist");
    let bins = parse_bin_names(&manifest);

    let ring_bins: BTreeSet<String> = bins
        .iter()
        .filter(|name| name.ends_with("_ring") || name.contains("_ring_"))
        .cloned()
        .collect();
    let expected_ring: BTreeSet<String> = EXPECTED_WORKLOAD_TARGETS
        .iter()
        .map(|&name| name.to_owned())
        .collect();
    assert_eq!(
        ring_bins, expected_ring,
        "Cargo.toml must declare exactly the five R17 workload targets"
    );

    // Every basic target (including the new inline disrupter) exists in Cargo.toml and fuzz_targets.
    for basic in EXPECTED_BASIC_TARGETS {
        assert!(
            bins.contains(basic),
            "Cargo.toml missing basic target {basic}"
        );
        assert!(
            manifest_dir
                .join(format!("fuzz_targets/{basic}.rs"))
                .is_file(),
            "missing basic target file for {basic}"
        );
    }

    // fuzz_targets/ holds exactly the five _ring target files and no others.
    let mut ring_files = BTreeSet::new();
    for entry in fs::read_dir(manifest_dir.join("fuzz_targets")).expect("fuzz_targets dir exists") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
            && (stem.ends_with("_ring") || stem.contains("_ring_"))
        {
            ring_files.insert(stem.to_owned());
        }
    }
    assert_eq!(
        ring_files, expected_ring,
        "fuzz_targets/ must contain exactly the five R17 workload target files"
    );

    // Each workload target file and the new inline basic target use a typed fuzz_target! entry.
    for target in EXPECTED_WORKLOAD_TARGETS
        .into_iter()
        .chain(["exp_marshal_e2e_standard_inline_cert_mock_disrupter"])
    {
        let source = fs::read_to_string(manifest_dir.join(format!("fuzz_targets/{target}.rs")))
            .expect("target source exists");
        assert!(
            source.contains("fuzz_target!(|input:"),
            "{target}.rs must use a typed fuzz_target! entry"
        );
    }

    // No sibling experimental fuzz crate defines any *_ring target.
    let exp_dir = manifest_dir
        .parent()
        .expect("experimental parent dir exists");
    for sibling in ["simplex", "aggregation", "structures"] {
        let targets_dir = exp_dir.join(sibling).join("fuzz_targets");
        if targets_dir.is_dir() {
            for entry in fs::read_dir(targets_dir).expect("sibling fuzz_targets readable") {
                let name = entry.expect("entry").file_name();
                let name = name.to_string_lossy();
                assert!(
                    !name.contains("_ring"),
                    "unexpected workload target {name} in sibling crate {sibling}"
                );
            }
        }
    }

    // The new basic inline disrupter target accepts MarshalDisrupterInput, runs faults,
    // and emits no workload labels.
    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>(decode(
            &FAST_DISRUPTER_BYTES,
        ));
    });
    assert!(
        byz.values().sum::<u64>() > 0,
        "new inline disrupter basic target must run faults: {byz:?}"
    );
    assert_no_workload_labels(&byz, &reached, "inline disrupter basic target");
}

// ---------------------------------------------------------------------------
// R18: Deterministic runtime and repeatable runs on the same input
// ---------------------------------------------------------------------------

#[test]
fn r18_deterministic_replay_across_all_workload_targets() {
    // Pure stream determinism and sensitivity to input bytes.
    let bytes_a = deterministic_bytes(42, 48);
    let bytes_b = deterministic_bytes(43, 48);
    let (size_a1, mut s_a1) = RingStream::open(bytes_a.clone());
    let (size_a2, mut s_a2) = RingStream::open(bytes_a.clone());
    let (_, mut s_b) = RingStream::open(bytes_b);
    assert_eq!(size_a1, size_a2);
    let seq_a1: Vec<u64> = (0..32).map(|_| s_a1.next_word()).collect();
    let seq_a2: Vec<u64> = (0..32).map(|_| s_a2.next_word()).collect();
    let seq_b: Vec<u64> = (0..32).map(|_| s_b.next_word()).collect();
    assert_eq!(seq_a1, seq_a2);
    assert_ne!(seq_a1, seq_b);

    // Every workload target (and both standard Twins modes) repeats identically.
    let cases: [(&str, fn()); 6] = [
        ("block_dissemination_ring", || {
            fuzz_marshal_standard_block_dissemination_ring::<
                SimplexCertificateMockByzantineFirstLeader,
            >(decode(&R24_BLOCK_DISSEMINATION_BYTES));
        }),
        ("standard_disrupter_ring", || {
            fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(decode(
                &FAST_DISRUPTER_BYTES,
            ));
        }),
        ("standard_inline_disrupter_ring", || {
            fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>(decode(
                &FAST_DISRUPTER_BYTES,
            ));
        }),
        ("standard_twins_ring (deferred)", || {
            fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
        }),
        ("standard_twins_ring (inline)", || {
            fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_INLINE_BYTES));
        }),
        ("coding_twins_ring", || {
            fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(
                &R24_CODING_TWINS_BYTES,
            ));
        }),
    ];
    for (name, run) in cases {
        let first = run_observed(run);
        let second = run_observed(run);
        assert_eq!(first, second, "{name} was not deterministic across replays");
        assert!(
            first.1.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0,
            "{name} replay was vacuous (0 applied)"
        );
    }
}

// ---------------------------------------------------------------------------
// R19: Floor start copies trusted state by floor block digest, not height
// ---------------------------------------------------------------------------

#[test]
fn r19_floor_copy_lookup_by_block_digest_and_twins_floor_start() {
    // 1. Source ledger past the floor height serves the floor copy by exact digest.
    let genesis = digest(0);
    let mut source = Ledger::new(7, genesis);
    let mut rings = vec![source.ring()];
    for height in 1..=4u64 {
        let op = Operation::honest(&source.ring(), (height as usize) % 7);
        assert_eq!(
            source.deliver(Delivered {
                height,
                round: (0, height + 10),
                digest: digest(height as u8),
                word: encode_word(&op, 0),
            }),
            Ok(Outcome::Applied)
        );
        rings.push(source.ring());
    }
    assert_eq!(source.height(), 4);

    // Lookup by block 2's digest returns block 2's ring (not tip height 4's ring).
    let copy2 = source
        .floor_copy(&digest(2))
        .expect("source holds block 2 and must return its floor copy");
    assert_eq!(copy2.height, 2);
    assert_eq!(copy2.round, (0, 12));
    assert_eq!(copy2.digest, digest(2));
    assert_eq!(copy2.ring, rings[2]);
    assert_ne!(copy2.ring, rings[4]);

    // Lookup is by block digest, not height: an unknown digest returns None.
    assert_eq!(source.floor_copy(&digest(99)), None);

    let floor_ledger = Ledger::from_floor(copy2);
    assert_eq!(floor_ledger.floor(), Some(2));
    assert_eq!(floor_ledger.height(), 2);
    assert_eq!(floor_ledger.ring(), rings[2]);
    assert_eq!(floor_ledger.floor_copy(&digest(2)), Some(copy2));
    assert_eq!(floor_ledger.floor_copy(&digest(1)), None);
    assert_eq!(floor_ledger.floor_copy(&genesis), None);

    // 2. End-to-end standard Twins floor start (Deferred and Inline).
    for (mode, bytes) in [
        (MarshalMode::StandardDeferred, FLOOR_START_DEFERRED_BYTES),
        (MarshalMode::StandardInline, FLOOR_START_INLINE_BYTES),
    ] {
        let input = decode::<RingTwinsInput>(&bytes);
        assert_eq!(input.base.marshal, mode);
        assert!(matches!(
            input.base.floor,
            Some(FloorStart { slot: 1, height: 3 })
        ));
        let (_, reached) = run_observed(|| {
            fuzz_marshal_standard_twins_ring(input);
        });
        assert!(
            reached.get(WORKLOAD_FLOOR_APPLIED).copied().unwrap_or(0) > 0,
            "standard Twins ({mode}) floor node must start from floor and apply above it: {reached:?}"
        );
        assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);
    }
}

// ---------------------------------------------------------------------------
// R20: Floor-started ledger holds floor block and checks every op above floor
// ---------------------------------------------------------------------------

#[test]
fn r20_floor_ledger_holds_floor_block_and_checks_deliveries_above_floor() {
    let genesis = digest(0);
    let mut source = Ledger::new(6, genesis);
    let mut ops = Vec::new();
    for height in 1..=4u64 {
        let op = Operation::honest(&source.ring(), (height as usize) % 6);
        ops.push(op);
        assert_eq!(
            source.deliver(Delivered {
                height,
                round: (0, height),
                digest: digest(height as u8),
                word: encode_word(&op, 0),
            }),
            Ok(Outcome::Applied)
        );
    }
    let copy2 = source
        .floor_copy(&digest(2))
        .expect("floor copy at height 2");
    let mut floor = Ledger::from_floor(copy2);

    // 1. Delivering the floor block itself returns Held and does NOT apply its operation.
    assert_eq!(
        floor.deliver(Delivered {
            height: 2,
            round: (0, 2),
            digest: digest(2),
            word: encode_word(&ops[1], 0),
        }),
        Ok(Outcome::Held)
    );
    assert_eq!(floor.ring(), copy2.ring);
    assert_eq!(floor.height(), 2);

    // 2. Delivering a DIFFERENT block at the floor height fails Redelivery.
    let wrong_floor = digest(77);
    let err = floor
        .deliver(Delivered {
            height: 2,
            round: (0, 2),
            digest: wrong_floor,
            word: encode_word(&ops[1], 0),
        })
        .expect_err("wrong digest at floor height must fail Redelivery");
    assert_eq!(err.rule, Rule::Redelivery);
    assert_eq!(err.height, 2);
    assert_eq!(err.ring, copy2.ring);
    assert!(err.compared.contains(&digest(2).to_string()));
    assert!(err.compared.contains(&wrong_floor.to_string()));
    assert_eq!(floor.ring(), copy2.ring);

    // 3. Delivering below the floor (height 0 or 1) or skipping above floor (height 4)
    // fails DeliveryOrder.
    for bad_height in [0u64, 1, 4] {
        let err = floor
            .deliver(Delivered {
                height: bad_height,
                round: (0, bad_height),
                digest: digest(bad_height as u8),
                word: encode_word(&ops[2], 0),
            })
            .expect_err("below-floor or skipped height must fail DeliveryOrder");
        assert_eq!(err.rule, Rule::DeliveryOrder);
        assert_eq!(err.height, bad_height);
        assert_eq!(err.ring, copy2.ring);
        assert_eq!(floor.height(), 2);
    }

    // 4. Above floor: valid block 3 applies; wrong read set at height 4 fails Comparison;
    // valid block 4 applies and matches source; floor block redelivery stays Held.
    assert_eq!(
        floor.deliver(Delivered {
            height: 3,
            round: (0, 3),
            digest: digest(3),
            word: encode_word(&ops[2], 0),
        }),
        Ok(Outcome::Applied)
    );
    let ring_after_3 = floor.ring();

    let forged4 = ByzantineOp::WrongReadSet.build(&ring_after_3, 0);
    let err = floor
        .deliver(Delivered {
            height: 4,
            round: (0, 4),
            digest: digest(44),
            word: encode_word(&forged4, 1),
        })
        .expect_err("forged op above floor must fail Comparison");
    assert_eq!(err.rule, Rule::Comparison);
    assert_eq!(err.height, 4);
    assert_eq!(err.ring, ring_after_3);
    assert_eq!(floor.height(), 3);
    assert_eq!(floor.ring(), ring_after_3);

    assert_eq!(
        floor.deliver(Delivered {
            height: 4,
            round: (0, 4),
            digest: digest(4),
            word: encode_word(&ops[3], 0),
        }),
        Ok(Outcome::Applied)
    );
    assert_eq!(floor.ring(), source.ring());
    assert_eq!(floor.check_end(), Ok(()));

    // Redelivering the floor block after advancing still returns Held without mutating ring.
    assert_eq!(
        floor.deliver(Delivered {
            height: 2,
            round: (0, 2),
            digest: digest(2),
            word: encode_word(&ops[1], 0),
        }),
        Ok(Outcome::Held)
    );
    assert_eq!(floor.ring(), source.ring());

    // 5. RingCheckAtDelivery also runs above a floor.
    let broken = Ring::for_test(&[1, 2, 3, 0, 5, 4]).expect("valid broken ring");
    let matching_op = Operation::honest(&broken, 0);
    let mut broken_floor = Ledger::starting_from(FloorCopy {
        height: 2,
        round: (0, 2),
        digest: digest(2),
        ring: broken,
    });
    let err = broken_floor
        .deliver(Delivered {
            height: 3,
            round: (0, 3),
            digest: digest(3),
            word: encode_word(&matching_op, 0),
        })
        .expect_err("broken cycle above floor must fail RingCheckAtDelivery");
    assert_eq!(err.rule, Rule::RingCheckAtDelivery);
    assert_eq!(err.height, 3);
    assert_eq!(err.ring, broken);
}

// ---------------------------------------------------------------------------
// R21: Failure text format, rules, full states, and Byzantine entries
// ---------------------------------------------------------------------------

#[test]
fn r21_failure_text_format_rules_states_and_byzantine_entries() {
    // Exact rule names from the interface contract.
    assert_eq!(Rule::Comparison.to_string(), "comparison");
    assert_eq!(
        Rule::RingCheckAtDelivery.to_string(),
        "ring check at delivery"
    );
    assert_eq!(Rule::Redelivery.to_string(), "redelivery");
    assert_eq!(Rule::DeliveryOrder.to_string(), "delivery order");
    assert_eq!(Rule::RingCheckAtEnd.to_string(), "ring check at end");

    // Every ByzantineKind and valid/forged distinction (including a Stale op that is valid!).
    let entries = vec![
        ByzantineEntry {
            round: (0, 1),
            kind: ByzantineKind::Valid,
            valid: true,
        },
        ByzantineEntry {
            round: (0, 2),
            kind: ByzantineKind::WrongReadSet,
            valid: false,
        },
        ByzantineEntry {
            round: (0, 3),
            kind: ByzantineKind::Stale,
            valid: true,
        },
        ByzantineEntry {
            round: (0, 4),
            kind: ByzantineKind::SiblingValid,
            valid: false,
        },
        ByzantineEntry {
            round: (0, 5),
            kind: ByzantineKind::Replay,
            valid: false,
        },
    ];
    for entry in &entries {
        let s = entry.to_string();
        assert!(s.contains(&entry.kind.to_string()));
        assert!(s.contains(&entry.round.0.to_string()));
        assert!(s.contains(&entry.round.1.to_string()));
        if entry.valid {
            assert!(s.contains("valid"), "valid entry must say valid: {s}");
            assert!(
                !s.contains("forged"),
                "valid entry must not say forged: {s}"
            );
        } else {
            assert!(s.contains("forged"), "invalid entry must say forged: {s}");
        }
    }

    // Full ring display at MAX_KEYS = 32 is not truncated and distinguishes any single-key change.
    let full_ring = Ring::first(MAX_KEYS);
    let full_rendered = full_ring.to_string();
    assert!(!full_rendered.contains("..."));
    for key in 0..MAX_KEYS {
        assert!(
            full_rendered.contains(&key.to_string()),
            "32-key ring rendering missing key {key}: {full_rendered}"
        );
    }
    let mutated_ring = full_ring.apply(&Operation::honest(&full_ring, 0));
    assert_ne!(full_rendered, mutated_ring.to_string());

    // compared_word on decodable vs malformed word.
    let op = Operation::honest(&full_ring, 5);
    let word = encode_word(&op, 7);
    let cmp_valid = compared_word(word, &full_ring);
    assert!(cmp_valid.contains(&full_rendered));
    assert!(!cmp_valid.contains("malformed"));
    for key in op.keys() {
        assert!(cmp_valid.contains(&key.to_string()));
    }
    let cmp_malformed = compared_word(0, &full_ring);
    assert!(cmp_malformed.contains("malformed"));
    assert!(cmp_malformed.contains(&full_rendered));

    // 1. Comparison (decodable wrong read set).
    let genesis = digest(0);
    let mut ledger = Ledger::new(6, genesis);
    let wrong = ByzantineOp::WrongReadSet.build(&ledger.ring(), 1);
    let v_cmp = ledger
        .deliver(Delivered {
            height: 1,
            round: (0, 1),
            digest: digest(1),
            word: encode_word(&wrong, 1),
        })
        .unwrap_err();
    let _ = assert_failure_text_contract(2, &v_cmp, "comparison", &entries);

    // 2. Comparison (malformed word) with empty Byzantine list.
    let v_mal = ledger
        .deliver(Delivered {
            height: 1,
            round: (0, 2),
            digest: digest(2),
            word: 0,
        })
        .unwrap_err();
    assert!(v_mal.compared.contains("malformed"));
    let _ = assert_failure_text_contract(1, &v_mal, "comparison", &[]);

    // 3. RingCheckAtDelivery: part 3 has post-apply ring, part 4 has pre-delivery ring.
    let broken_before = Ring::for_test(&[1, 2, 3, 0, 5, 4]).unwrap();
    let op_broken = Operation::honest(&broken_before, 0);
    let broken_after = broken_before.apply(&op_broken);
    let mut broken_ledger = Ledger::starting_from(FloorCopy {
        height: 0,
        round: (0, 0),
        digest: genesis,
        ring: broken_before,
    });
    let v_ring_del = broken_ledger
        .deliver(Delivered {
            height: 1,
            round: (0, 3),
            digest: digest(3),
            word: encode_word(&op_broken, 0),
        })
        .unwrap_err();
    assert_eq!(v_ring_del.ring, broken_before);
    assert!(v_ring_del.compared.contains(&broken_after.to_string()));
    let _ = assert_failure_text_contract(3, &v_ring_del, "ring check at delivery", &entries);

    // 4. Redelivery: both full 64-hex-char digests present.
    let valid_op = Operation::honest(&ledger.ring(), 0);
    ledger
        .deliver(Delivered {
            height: 1,
            round: (0, 1),
            digest: digest(10),
            word: encode_word(&valid_op, 0),
        })
        .unwrap();
    let v_redel = ledger
        .deliver(Delivered {
            height: 1,
            round: (0, 4),
            digest: digest(20),
            word: encode_word(&valid_op, 0),
        })
        .unwrap_err();
    assert_eq!(digest(10).to_string().len(), 64);
    assert!(v_redel.compared.contains(&digest(10).to_string()));
    assert!(v_redel.compared.contains(&digest(20).to_string()));
    let _ = assert_failure_text_contract(2, &v_redel, "redelivery", &entries);

    // 5. DeliveryOrder (skipped height) and DeliveryOrder (wrong genesis digest).
    let v_skip = ledger
        .deliver(Delivered {
            height: 7,
            round: (0, 7),
            digest: digest(7),
            word: encode_word(&Operation::honest(&ledger.ring(), 0), 0),
        })
        .unwrap_err();
    assert!(v_skip.compared.contains('7'));
    assert!(v_skip.compared.contains('1'));
    let _ = assert_failure_text_contract(1, &v_skip, "delivery order", &entries);

    let v_bad_gen = ledger
        .deliver(Delivered {
            height: 0,
            round: (0, 0),
            digest: digest(99),
            word: 0,
        })
        .unwrap_err();
    assert!(v_bad_gen.compared.contains(&genesis.to_string()));
    assert!(v_bad_gen.compared.contains(&digest(99).to_string()));
    let _ = assert_failure_text_contract(1, &v_bad_gen, "delivery order", &entries);

    // 6. RingCheckAtEnd at MAX_KEYS = 32: full 32-key ring, last height and round.
    let mut broken_32: Vec<u8> = (0..MAX_KEYS as u8)
        .map(|k| (k + 1) % MAX_KEYS as u8)
        .collect();
    broken_32[0] = 0; // breaks cycle into a self-loop at 0
    let ring_32 = Ring::for_test(&broken_32).unwrap();
    let end_ledger = Ledger::starting_from(FloorCopy {
        height: 12,
        round: (2, 19),
        digest: digest(12),
        ring: ring_32,
    });
    let v_end = end_ledger.check_end().unwrap_err();
    let end_text = assert_failure_text_contract(3, &v_end, "ring check at end", &entries);
    assert!(end_text.contains("n=32"));
    assert!(end_text.contains(&ring_32.to_string()));
}

// ---------------------------------------------------------------------------
// R22: Start line switch (CONSENSUS_FUZZ_LOG) for fixed vs runtime Byzantine ops
// ---------------------------------------------------------------------------

#[test]
fn r22_log_switch_prints_start_line_with_fixed_byzantine_blocks_only() {
    if let Ok(mode) = std::env::var(CHILD_MODE_ENV) {
        match mode.as_str() {
            "r22-block-split" => {
                fuzz_marshal_standard_block_dissemination_ring::<
                    SimplexCertificateMockByzantineFirstLeader,
                >(decode(&R24_BLOCK_DISSEMINATION_BYTES));
            }
            "r22-block-empty" => {
                fuzz_marshal_standard_block_dissemination_ring::<
                    SimplexCertificateMockByzantineFirstLeader,
                >(decode(&[]));
            }
            "r22-disrupter-deferred" => {
                fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(decode(
                    &FAST_DISRUPTER_BYTES,
                ));
            }
            "r22-disrupter-inline" => {
                fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>(decode(
                    &FAST_DISRUPTER_BYTES,
                ));
            }
            "r22-twins-standard" => {
                fuzz_marshal_standard_twins_ring(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
            }
            "r22-twins-coding" => {
                fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(
                    &R24_CODING_TWINS_BYTES,
                ));
            }
            other => panic!("unknown child mode: {other}"),
        }
        return;
    }

    // 1. Pure start_line format.
    let first = Ring::first(7);
    let fixed_entries = [
        ByzantineEntry {
            round: (0, 1),
            kind: ByzantineKind::Valid,
            valid: true,
        },
        ByzantineEntry {
            round: (0, 1),
            kind: ByzantineKind::WrongReadSet,
            valid: false,
        },
    ];
    let line = start_line(&first, &fixed_entries);
    assert!(!line.contains('\n'));
    assert!(line.starts_with("workload start:"));
    assert!(line.contains("n=7"));
    assert!(line.contains(&format!("ring={first}")));
    assert!(line.contains("byzantine="));
    for entry in fixed_entries {
        assert!(line.contains(&entry.to_string()));
    }

    let test_name = "r22_log_switch_prints_start_line_with_fixed_byzantine_blocks_only";

    // 2. With CONSENSUS_FUZZ_LOG unset, no workload target prints a start line.
    for mode in [
        "r22-block-split",
        "r22-disrupter-deferred",
        "r22-disrupter-inline",
        "r22-twins-standard",
        "r22-twins-coding",
    ] {
        let out = run_child(test_name, mode, None);
        assert_child_ok(&out, &format!("{mode} (unset)"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            start_lines(&stderr).is_empty(),
            "{mode} with switch unset must print no workload start line:\n{stderr}"
        );
    }

    // 3. First target with switch set to "1" AND to "" (any value): prints start line
    // with the run's ring size, first ring, and fixed Byzantine blocks (valid + forged).
    let (block_n, _) = RingStream::open(R24_BLOCK_DISSEMINATION_BYTES.to_vec());
    let block_first = Ring::first(block_n);
    for env_val in ["1", ""] {
        let out = run_child(test_name, "r22-block-split", Some(env_val));
        assert_child_ok(&out, &format!("r22-block-split ({env_val:?})"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lines = start_lines(&stderr);
        assert_eq!(lines.len(), 1, "expected 1 start line in:\n{stderr}");
        let s = lines[0];
        assert!(s.contains(&format!("n={block_n}")), "missing n=: {s}");
        assert!(
            s.contains(&format!("ring={block_first}")),
            "missing first ring: {s}"
        );
        let byz_part = s.split("byzantine=").nth(1).expect("missing byzantine=");
        assert!(
            byz_part.contains("valid") && byz_part.contains("forged"),
            "split-validity first-target start line must show fixed valid and forged blocks: {s}"
        );
    }

    // 4. First target empty/late-delivery input with switch set: fixed Byzantine blocks are valid only.
    let (empty_n, _) = RingStream::open(Vec::new());
    let empty_first = Ring::first(empty_n);
    let out = run_child(test_name, "r22-block-empty", Some("1"));
    assert_child_ok(&out, "r22-block-empty");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines = start_lines(&stderr);
    assert_eq!(lines.len(), 1, "expected 1 start line in:\n{stderr}");
    let s = lines[0];
    assert!(s.contains(&format!("n={empty_n}")));
    assert!(s.contains(&format!("ring={empty_first}")));
    let byz_part = s.split("byzantine=").nth(1).expect("missing byzantine=");
    assert!(
        byz_part.contains("valid") && !byz_part.contains("forged"),
        "late-delivery start line must show only valid Byzantine entries: {s}"
    );

    // 5. Disrupter targets and Twins targets (where Byzantine blocks are built only during the run):
    // start line MUST match start_line(&first, &[]) — empty byzantine= list!
    let empty_byz_cases: [(&str, &[u8]); 4] = [
        ("r22-disrupter-deferred", &FAST_DISRUPTER_BYTES),
        ("r22-disrupter-inline", &FAST_DISRUPTER_BYTES),
        ("r22-twins-standard", &R24_STANDARD_TWINS_DEFERRED_BYTES),
        ("r22-twins-coding", &R24_CODING_TWINS_BYTES),
    ];
    for (mode, bytes) in empty_byz_cases {
        let (size, _) = RingStream::open(bytes.to_vec());
        let expected = start_line(&Ring::first(size), &[]);
        let out = run_child(test_name, mode, Some("1"));
        assert_child_ok(&out, mode);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lines = start_lines(&stderr);
        assert_eq!(
            lines.len(),
            1,
            "{mode}: expected 1 start line in:\n{stderr}"
        );
        assert_eq!(
            lines[0], expected,
            "{mode}: runtime-only or absent Byzantine blocks must leave start line's byzantine list empty"
        );
    }
}

// ---------------------------------------------------------------------------
// R23: No false alarms across drawn inputs covering diverse protocol axes
// ---------------------------------------------------------------------------

#[test]
fn r23_no_false_alarms_across_drawn_inputs() {
    // Drawn inputs exercising partitions, degraded links, faulty apps, handoffs,
    // multi-view terms, optimistic lookaheads, height offsets, and all marshal modes.
    for seed in 0..8u64 {
        let bytes = deterministic_bytes(seed + 500, 48);
        let mut disrupter = decode::<RingDisrupterInput>(&bytes);
        disrupter.base.required_containers = disrupter.base.required_containers.min(3);

        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            disrupter.clone(),
        );
        fuzz_marshal_standard_disrupter_ring::<SimplexCertificateMock>(disrupter.clone());
        fuzz_marshal_standard_inline_disrupter_ring::<SimplexCertificateMock>(disrupter);
    }

    // Explicit axis combinations on the first target: multi-view term, optimistic lookahead,
    // Stage/Vote handoff, nonzero height offset, Faulty app, and static partition.
    for (term, lookahead, handoff, offset, app, partition) in [
        (
            2,
            1,
            Handoff::Stage(()),
            HeightOffset::One,
            ApplicationChoice::Faulty,
            Partition::Connected,
        ),
        (
            3,
            0,
            Handoff::Vote(()),
            HeightOffset::Two,
            ApplicationChoice::AlwaysAccept,
            Partition::Static(SetPartition::n4(5)),
        ),
        (
            1,
            0,
            Handoff::Wait,
            HeightOffset::Zero,
            ApplicationChoice::Faulty,
            Partition::Connected,
        ),
    ] {
        let mut input = decode::<RingDisrupterInput>(&R24_BLOCK_DISSEMINATION_BYTES);
        input.base.term_length = TermLength::new(NZU32!(term));
        input.base.optimistic_views = ViewDelta::new(lookahead);
        input.base.handoff = handoff;
        input.base.height_offset = offset;
        input.base.application = app;
        input.base.partition = partition;
        input.base.forwarding = ForwardPolicy::SilentVoters;
        input.base.required_containers = 2;
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            input,
        );
    }

    // Drawn inputs on both Twins workload targets (covering Deferred, Inline, Coding, Faulty app).
    for seed in 0..6u64 {
        let bytes = deterministic_bytes(seed + 700, 40);
        let mut twins = decode::<RingTwinsInput>(&bytes);
        twins.base.rounds = twins.base.rounds.min(3);
        twins.base.trailing_blocks = 1;
        fuzz_marshal_standard_twins_ring(twins.clone());
        fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(twins);
    }
}

// ---------------------------------------------------------------------------
// R24: Split-validity reach in every target whose Byzantine identity builds blocks
// ---------------------------------------------------------------------------

#[test]
fn r24_split_validity_reached_in_all_three_byzantine_block_targets() {
    // 1. First target (block dissemination, Deferred): decoded as libFuzzer decodes it.
    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
            decode(&R24_BLOCK_DISSEMINATION_BYTES),
        );
    });
    assert!(
        byz.get(RING_SPLIT_VALIDITY).copied().unwrap_or(0) > 0,
        "first target must reach split validity: {byz:?}"
    );
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0)
            > 0,
        "first target must refuse the forged block: {reached:?}"
    );
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    // 2a. Standard Twins target (Deferred): decoded as libFuzzer decodes it.
    let deferred_input = decode::<RingTwinsInput>(&R24_STANDARD_TWINS_DEFERRED_BYTES);
    assert_eq!(deferred_input.base.marshal, MarshalMode::StandardDeferred);
    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_twins_ring(deferred_input);
    });
    assert!(
        byz.get(RING_SPLIT_VALIDITY).copied().unwrap_or(0) > 0,
        "standard Twins (Deferred) must reach split validity: {byz:?}"
    );
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0)
            > 0,
        "standard Twins (Deferred) must refuse the forged block at certify: {reached:?}"
    );
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    // 2b. Standard Twins target (Inline): decoded as libFuzzer decodes it.
    let inline_input = decode::<RingTwinsInput>(&R24_STANDARD_TWINS_INLINE_BYTES);
    assert_eq!(inline_input.base.marshal, MarshalMode::StandardInline);
    let (byz, reached) = run_observed(|| {
        fuzz_marshal_standard_twins_ring(inline_input);
    });
    assert!(
        byz.get(RING_SPLIT_VALIDITY).copied().unwrap_or(0) > 0,
        "standard Twins (Inline) must reach split validity: {byz:?}"
    );
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached.get(WORKLOAD_REFUSED).copied().unwrap_or(0) > 0,
        "standard Twins (Inline) must refuse the forged block at verify: {reached:?}"
    );
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);

    // 3. Coding Twins target: decoded as libFuzzer decodes it.
    let (byz, reached) = run_observed(|| {
        fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(&R24_CODING_TWINS_BYTES));
    });
    assert!(
        byz.get(RING_SPLIT_VALIDITY).copied().unwrap_or(0) > 0,
        "coding Twins must reach split validity: {byz:?}"
    );
    assert!(byz.get(RING_FORGED_INVALID).copied().unwrap_or(0) > 0);
    assert!(
        reached
            .get(WORKLOAD_REFUSED_AT_CERTIFY)
            .copied()
            .unwrap_or(0)
            > 0,
        "coding Twins must refuse the forged block at certify: {reached:?}"
    );
    assert!(reached.get(WORKLOAD_APPLIED).copied().unwrap_or(0) > 0);
}

// ---------------------------------------------------------------------------
// R25: Twins workload targets run two proposing engines; basic targets keep theirs
// ---------------------------------------------------------------------------

#[test]
fn r25_twins_workload_targets_run_two_proposing_engines_while_basic_keep_theirs() {
    // Standard Twins workload (Deferred and Inline): secondary acts across the split,
    // two blocks of one round differ in validity, and the basic Disrupter is replaced.
    for (mode, bytes) in [
        ("Deferred", R24_STANDARD_TWINS_DEFERRED_BYTES),
        ("Inline", R24_STANDARD_TWINS_INLINE_BYTES),
    ] {
        let (byz, _) = run_observed(|| {
            fuzz_marshal_standard_twins_ring(decode(&bytes));
        });
        assert!(
            byz.get(TWIN_SECONDARY).copied().unwrap_or(0) > 0,
            "standard Twins ring ({mode}) secondary engine must reach honest nodes: {byz:?}"
        );
        assert!(
            byz.get(RING_SPLIT_VALIDITY).copied().unwrap_or(0) > 0,
            "standard Twins ring ({mode}) both instances must propose distinct blocks in one round: {byz:?}"
        );
        assert_eq!(
            byz.get("disrupter").copied().unwrap_or(0),
            0,
            "standard Twins ring ({mode}) must replace the basic Disrupter secondary: {byz:?}"
        );
    }

    // Coding Twins workload: secondary engine reaches honest nodes, both instances
    // propose in one round, and the basic coding double-voter is replaced.
    let (byz, _) = run_observed(|| {
        fuzz_marshal_coding_twins_ring::<SimplexCertificateMock>(decode(&R24_CODING_TWINS_BYTES));
    });
    assert!(
        byz.get(TWIN_SECONDARY).copied().unwrap_or(0) > 0,
        "coding Twins ring secondary engine must reach honest nodes: {byz:?}"
    );
    assert!(
        byz.get(RING_SPLIT_VALIDITY).copied().unwrap_or(0) > 0,
        "coding Twins ring both instances must propose distinct blocks in one round: {byz:?}"
    );
    assert_eq!(
        byz.get("coding_disrupter").copied().unwrap_or(0),
        0,
        "coding Twins ring must replace the basic coding double-voter secondary: {byz:?}"
    );

    // Basic Twins targets keep their own second instances (Disrupter / coding double-voter).
    let (byz_std, reached_std) = run_observed(|| {
        fuzz_marshal_standard_twins(decode(&R24_STANDARD_TWINS_DEFERRED_BYTES));
    });
    assert!(
        byz_std.get("disrupter").copied().unwrap_or(0) > 0,
        "basic standard Twins must keep its Disrupter second instance: {byz_std:?}"
    );
    assert!(byz_std.get(TWIN_SECONDARY).copied().unwrap_or(0) > 0);
    assert_no_workload_labels(&byz_std, &reached_std, "basic standard twins");

    let (byz_cod, reached_cod) = run_observed(|| {
        fuzz_marshal_coding_twins::<SimplexCertificateMock>(decode(&R24_CODING_TWINS_BYTES));
    });
    assert!(
        byz_cod.get("coding_disrupter").copied().unwrap_or(0) > 0,
        "basic coding Twins must keep its coding double-voter second instance: {byz_cod:?}"
    );
    assert!(byz_cod.get(TWIN_SECONDARY).copied().unwrap_or(0) > 0);
    assert_no_workload_labels(&byz_cod, &reached_cod, "basic coding twins");
}

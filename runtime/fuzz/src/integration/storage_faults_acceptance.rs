//! Acceptance tests derived from `runtime/fuzz/SPEC.md`.

use crate::{
    SEED_BYTES,
    storage_faults::{
        BlobName, Entry, FuzzInput, Invariant, MAX_EXTRA_CRASHES, Op, Origin, PartitionName,
        Record, ResizeFault, Rule, Verify, WriteFault, fuzz, reachable, run, sample_armed,
        sample_write_fails, submitted_byte,
    },
    storage_model::{Offset, value},
};
use arbitrary::{Arbitrary, Unstructured};
use bytes::Buf as _;
use commonware_macros::test_group;
use commonware_runtime::{
    Blob, BlobVersion, Error, Handle, IoBufs, IoBufsMut, ReadOptions, Storage, WriteOptions,
    deterministic::{self, FaultConfig, PartialWriteMode},
};
use commonware_utils::sync::Mutex;
use futures::{StreamExt as _, stream};
use std::{
    collections::BTreeSet,
    ops::RangeInclusive,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

fn decoded(bytes: &[u8]) -> FuzzInput {
    FuzzInput::arbitrary(&mut Unstructured::new(bytes)).expect("every input length must decode")
}

fn hand(ops: Vec<Op>) -> FuzzInput {
    let mut input = decoded(&[]);
    input.ops = ops;
    input
}

fn resize_op(len: u64, failure_percent: u8, partial_percent: u8) -> Op {
    Op::Resize {
        slot: 0,
        len: Offset::At(len),
        fault: Some(ResizeFault {
            failure_percent,
            partial_percent,
        }),
    }
}

fn write(
    offset: u64,
    len: usize,
    sync: bool,
    write_fault: Option<WriteFault>,
    sync_fault: bool,
) -> Op {
    Op::Write {
        slot: 0,
        offset: Offset::At(offset),
        chunks: vec![len],
        sync,
        dont_cache: false,
        write_fault,
        sync_fault,
    }
}

fn failing_write(retention_percent: u8) -> WriteFault {
    WriteFault {
        fails: true,
        retention_percent,
        mode: PartialWriteMode::Prefix,
    }
}

fn torn_write() -> WriteFault {
    WriteFault {
        fails: false,
        retention_percent: 50,
        mode: PartialWriteMode::Subset,
    }
}

fn collapse_twice(records: &[Record], input: usize) -> Vec<Record> {
    let mut records = records.to_vec();
    for record in &mut records {
        if record.origin == Origin::Verification {
            record.logged = None;
        }
    }
    let mut collapsed = Vec::new();
    let mut index = 0;
    while index < records.len() {
        let record = &records[index];
        if record.origin != Origin::Verification {
            collapsed.push(record.clone());
            index += 1;
            continue;
        }
        let mut end = index + 1;
        while end < records.len() && records[end] == *record {
            end += 1;
        }
        let copies = end - index;
        assert_eq!(
            copies % 2,
            0,
            "fixed input {input}, verification replay differed near {:#?}",
            &records[index..records.len().min(end + 2)]
        );
        collapsed.extend(std::iter::repeat_n(record.clone(), copies / 2));
        index = end;
    }
    collapsed
}

fn without_verification_logs(records: &[Record]) -> Vec<Record> {
    records
        .iter()
        .cloned()
        .map(|mut record| {
            if record.origin == Origin::Verification {
                record.logged = None;
            }
            record
        })
        .collect()
}

#[test]
fn acceptance_at_011_and_012_fixed_replay_and_verification_schedule() {
    let mut inputs = vec![Vec::new()];
    inputs.extend((0u64..=255).map(|seed| seed.to_le_bytes().to_vec()));
    for (index, bytes) in inputs.iter().enumerate() {
        let first_input = decoded(bytes);
        let second_input = decoded(bytes);
        let first = run(&first_input, |context| context, Verify::Once);
        let second = run(&second_input, |context| context, Verify::Once);
        assert_eq!(first, second, "fixed input {index}");

        let twice_input = decoded(bytes);
        let twice = run(&twice_input, |context| context, Verify::Twice);
        assert_eq!(first.violation, twice.violation, "fixed input {index}");
        assert_eq!(first.measured, twice.measured, "fixed input {index}");
        assert_eq!(
            without_verification_logs(&first.trace.records),
            collapse_twice(&twice.trace.records, index),
            "fixed input {index}"
        );
    }
}

#[test]
fn acceptance_at_001_and_076_empty_short_and_fixed_inputs_are_clean() {
    let empty = decoded(&[]);
    assert!(empty.ops.is_empty());
    fuzz(empty);

    for len in 1..SEED_BYTES {
        let input = decoded(&vec![0; len]);
        assert!(!input.ops.is_empty(), "input length {len}");
        fuzz(input);
    }

    for seed in 0u64..=255 {
        let bytes = seed.to_le_bytes();
        let input = decoded(&bytes);
        assert!(!input.ops.is_empty(), "fixed seed {seed}");
        fuzz(input);
    }
}

#[test]
fn acceptance_at_002_crashes_bound_sessions_and_recover_first() {
    // A `Crash` past `MAX_EXTRA_CRASHES` takes no effect, like a drop of the empty slot 3.
    let mut past_bound = vec![Op::Crash; MAX_EXTRA_CRASHES];
    past_bound.push(Op::Crash);
    let mut dropped = vec![Op::Crash; MAX_EXTRA_CRASHES];
    dropped.push(Op::Drop { slot: 3 });
    assert_eq!(
        run(&hand(past_bound), |context| context, Verify::Once),
        run(&hand(dropped), |context| context, Verify::Once)
    );
}

#[test]
fn acceptance_at_005_armed_success_and_half_resize_replay() {
    for partial_percent in [0, 50, 100] {
        let input = hand(vec![resize_op(128, 50, partial_percent)]);
        let first = run(&input, |context| context, Verify::Once);
        let second = run(&input, |context| context, Verify::Once);
        assert_eq!(first, second);
    }
}

#[test]
fn plant() {
    let input = hand(vec![
        write(
            0,
            8,
            false,
            Some(WriteFault {
                fails: false,
                retention_percent: 100,
                mode: PartialWriteMode::Prefix,
            }),
            false,
        ),
        Op::Open {
            slot: 0,
            partition: PartitionName::P0,
            name: BlobName::A,
            versions: (0, 0),
            fault: false,
        },
    ]);
    fuzz(input);
}

#[test]
fn acceptance_at_030_positive_scenarios_pass_and_replay() {
    let scenarios = vec![
        hand(Vec::new()),
        hand(vec![
            Op::ReadAtBuf {
                slot: 0,
                offset: Offset::At(0),
                len: 16,
                chunks: vec![32],
                dont_cache: false,
                fault: false,
            },
            Op::ReadMany {
                slot: 0,
                ranges: vec![(Offset::At(0), 8), (Offset::At(8), 8)],
                dont_cache: false,
                fault: false,
            },
            Op::StartReadMany {
                slot: 0,
                ranges: vec![(Offset::At(0), 8), (Offset::At(8), 8)],
                dont_cache: false,
                wait: true,
                fault: false,
            },
        ]),
        hand(vec![Op::Open {
            slot: 1,
            partition: PartitionName::P0,
            name: BlobName::A,
            versions: (0, 0),
            fault: false,
        }]),
        hand(vec![Op::Open {
            slot: 0,
            partition: PartitionName::P0,
            name: BlobName::A,
            versions: (1, 2),
            fault: false,
        }]),
        hand(vec![Op::Open {
            slot: 1,
            partition: PartitionName::Slash,
            name: BlobName::A,
            versions: (0, 0),
            fault: false,
        }]),
        hand(vec![Op::Remove {
            partition: PartitionName::Slash,
            name: None,
            fault: false,
        }]),
        hand(vec![Op::Scan {
            partition: PartitionName::Slash,
            fault: false,
        }]),
        hand(vec![Op::Open {
            slot: 1,
            partition: PartitionName::P0,
            name: BlobName::B,
            versions: (1, 2),
            fault: false,
        }]),
        hand(vec![Op::Open {
            slot: 0,
            partition: PartitionName::P0,
            name: BlobName::A,
            versions: (0, 2),
            fault: false,
        }]),
        hand(vec![
            Op::Remove {
                partition: PartitionName::P0,
                name: Some(BlobName::A),
                fault: false,
            },
            Op::Open {
                slot: 1,
                partition: PartitionName::P0,
                name: BlobName::A,
                versions: (0, 0),
                fault: false,
            },
        ]),
        hand(vec![write(8, 8, false, Some(failing_write(100)), false)]),
        hand(vec![write(0, 8, true, None, true)]),
        hand(vec![Op::Resize {
            slot: 0,
            len: Offset::At(128),
            fault: Some(ResizeFault {
                failure_percent: 100,
                partial_percent: 100,
            }),
        }]),
        hand(vec![Op::Open {
            slot: 1,
            partition: PartitionName::P0,
            name: BlobName::B,
            versions: (0, 0),
            fault: true,
        }]),
        hand(vec![Op::ReadAt {
            slot: 0,
            offset: Offset::At(0),
            len: 16,
            dont_cache: false,
            fault: true,
        }]),
        hand(vec![Op::Sync {
            slot: 0,
            fault: true,
        }]),
        hand(vec![Op::Remove {
            partition: PartitionName::P0,
            name: Some(BlobName::A),
            fault: true,
        }]),
        hand(vec![Op::Scan {
            partition: PartitionName::P0,
            fault: true,
        }]),
        hand(vec![
            write(0, 8, false, None, false),
            Op::Sync {
                slot: 0,
                fault: false,
            },
        ]),
        hand(vec![write(0, 8, true, None, false)]),
        hand(vec![
            write(0, 8, false, Some(torn_write()), false),
            Op::Open {
                slot: 0,
                partition: PartitionName::P0,
                name: BlobName::A,
                versions: (0, 0),
                fault: false,
            },
        ]),
        hand(vec![write(0, 8, false, Some(torn_write()), false)]),
        hand(vec![Op::Scan {
            partition: PartitionName::P0,
            fault: false,
        }]),
        hand(vec![
            Op::Remove {
                partition: PartitionName::P0,
                name: Some(BlobName::A),
                fault: false,
            },
            Op::ReadAt {
                slot: 0,
                offset: Offset::At(0),
                len: 16,
                dont_cache: false,
                fault: false,
            },
        ]),
        hand(vec![Op::Resize {
            slot: 0,
            len: Offset::At(32),
            fault: None,
        }]),
        hand(vec![Op::StartSync {
            slot: 0,
            wait: true,
            fault: false,
        }]),
        hand(vec![Op::Remove {
            partition: PartitionName::P0,
            name: Some(BlobName::A),
            fault: false,
        }]),
    ];

    for (index, input) in scenarios.iter().enumerate() {
        let outcome = run(input, |context| context, Verify::Once);
        let replay = run(input, |context| context, Verify::Once);
        assert_eq!(outcome, replay, "scenario {index} replay");
        let twice = run(input, |context| context, Verify::Twice);
        assert_eq!(outcome.violation, twice.violation, "scenario {index}");
        assert_eq!(outcome.measured, twice.measured, "scenario {index}");
        assert_eq!(
            without_verification_logs(&outcome.trace.records),
            collapse_twice(&twice.trace.records, index),
            "scenario {index} verification schedule"
        );
        fuzz(input.clone());
    }
}

#[test]
fn acceptance_at_015_failing_write_reveals_one_kept_mask() {
    for byte in 1..=u8::MAX {
        assert_eq!(submitted_byte(byte, None, true), byte);
        assert_eq!(submitted_byte(byte, None, false), byte);
        for old in 0..=u8::MAX {
            let failing = submitted_byte(byte, Some(old), true);
            assert_ne!(failing, old, "byte {byte}, old {old}");
            assert_ne!(failing, 0, "byte {byte}, old {old}");
            assert_eq!(failing == byte, old != byte, "byte {byte}, old {old}");
            assert_eq!(submitted_byte(byte, Some(old), false), byte);
        }
    }
}

#[test]
fn acceptance_at_079_failed_open_empties_occupied_slot() {
    for fault in [false, true] {
        let open = Op::Open {
            slot: 0,
            partition: PartitionName::P0,
            name: BlobName::A,
            versions: if fault { (0, 0) } else { (1, 2) },
            fault,
        };
        // After the failed open, a read of slot 0 makes no storage call, like a drop of the
        // empty slot 3.
        let read = hand(vec![
            open.clone(),
            Op::ReadAt {
                slot: 0,
                offset: Offset::At(0),
                len: 8,
                dont_cache: false,
                fault: false,
            },
        ]);
        let dropped = hand(vec![open, Op::Drop { slot: 3 }]);
        assert_eq!(
            run(&read, |context| context, Verify::Once),
            run(&dropped, |context| context, Verify::Once),
            "fault {fault}"
        );
    }
}

#[test]
fn acceptance_at_006_fault_samplers() {
    for (selector, expected) in [(0, false), (1, false), (2, false), (3, true)] {
        let bytes = [selector, 0xa5];
        let mut input = Unstructured::new(&bytes);
        assert_eq!(sample_armed(&mut input).unwrap(), expected);
        assert_eq!(
            input.len(),
            1,
            "sample_armed consumed more than its selector"
        );
    }
    assert!(!sample_armed(&mut Unstructured::new(&[])).unwrap());

    for (selector, expected) in [(0, false), (1, true)] {
        let bytes = [selector, 0xa5];
        let mut input = Unstructured::new(&bytes);
        assert_eq!(sample_write_fails(&mut input).unwrap(), expected);
        assert_eq!(
            input.len(),
            1,
            "sample_write_fails consumed more than its selector"
        );
    }
    assert!(!sample_write_fails(&mut Unstructured::new(&[])).unwrap());
}

#[derive(Clone, Debug)]
enum SpecEntry {
    Torn {
        offset: u64,
        len: usize,
    },
    Kept {
        offset: u64,
        len: usize,
        mask: Vec<bool>,
    },
    MaybeResize(u64),
    ForcedResize(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SpecRule {
    Crash,
    Reopen,
}

impl SpecRule {
    const fn harness(self) -> Rule {
        match self {
            Self::Crash => Rule::Crash,
            Self::Reopen => Rule::Reopen,
        }
    }
}

impl SpecEntry {
    fn harness_entry(&self, place: usize) -> Entry {
        let byte = u8::try_from(place + 1).unwrap();
        match self {
            Self::Torn { offset, len } => Entry::Torn {
                offset: *offset,
                bytes: vec![byte; *len],
            },
            Self::Kept { offset, len, mask } => Entry::Kept {
                offset: *offset,
                bytes: vec![byte; *len],
                mask: mask.clone(),
            },
            Self::MaybeResize(len) => Entry::MaybeResize(*len),
            Self::ForcedResize(len) => Entry::ForcedResize(*len),
        }
    }
}

fn images(alphabet: &[u8], max_len: usize) -> Vec<Vec<u8>> {
    let mut all = vec![Vec::new()];
    let mut level = vec![Vec::new()];
    for _ in 0..max_len {
        level = level
            .iter()
            .flat_map(|prefix| {
                alphabet.iter().map(move |byte| {
                    let mut image = prefix.clone();
                    image.push(*byte);
                    image
                })
            })
            .collect();
        all.extend(level.iter().cloned());
    }
    all
}

fn write_selected(mut image: Vec<u8>, offset: u64, bytes: &[u8], selected: &[bool]) -> Vec<u8> {
    for (index, (byte, selected)) in bytes.iter().zip(selected).enumerate() {
        if !selected {
            continue;
        }
        let position = usize::try_from(offset).unwrap() + index;
        if image.len() <= position {
            image.resize(position + 1, 0);
        }
        image[position] = *byte;
    }
    image
}

fn resize(mut image: Vec<u8>, len: u64) -> Vec<u8> {
    image.resize(usize::try_from(len).unwrap(), 0);
    image
}

fn enumerate(base: &[u8], log: &[SpecEntry], rule: SpecRule) -> BTreeSet<Vec<u8>> {
    let mut current = BTreeSet::from([base.to_vec()]);
    for (place, entry) in log.iter().enumerate() {
        let byte = u8::try_from(place + 1).unwrap();
        let mut next = BTreeSet::new();
        for image in current {
            match entry {
                SpecEntry::Torn { offset, len } => {
                    for subset in 0..(1usize << len) {
                        let selected = (0..*len)
                            .map(|index| subset & (1 << index) != 0)
                            .collect::<Vec<_>>();
                        next.insert(write_selected(
                            image.clone(),
                            *offset,
                            &vec![byte; *len],
                            &selected,
                        ));
                    }
                }
                SpecEntry::Kept { offset, len, mask } => {
                    next.insert(write_selected(image, *offset, &vec![byte; *len], mask));
                }
                SpecEntry::MaybeResize(len) => {
                    next.insert(image.clone());
                    next.insert(resize(image, *len));
                }
                SpecEntry::ForcedResize(len) => {
                    if rule == SpecRule::Reopen {
                        next.insert(image.clone());
                    }
                    next.insert(resize(image, *len));
                }
            }
        }
        current = next;
    }
    current
}

fn domain_a_entries() -> Vec<SpecEntry> {
    let mut entries = Vec::new();
    for offset in 0..=2 {
        for len in 1..=2 {
            entries.push(SpecEntry::Torn { offset, len });
            for bits in 1..(1usize << len) {
                entries.push(SpecEntry::Kept {
                    offset,
                    len,
                    mask: (0..len).map(|index| bits & (1 << index) != 0).collect(),
                });
            }
        }
    }
    for len in 0..=4 {
        entries.push(SpecEntry::MaybeResize(len));
        entries.push(SpecEntry::ForcedResize(len));
    }
    assert_eq!(entries.len(), 28);
    entries
}

fn domain_b_entries() -> Vec<SpecEntry> {
    let mut entries = Vec::new();
    for offset in [0, 2] {
        let len = 2;
        entries.push(SpecEntry::Torn { offset, len });
        for bits in 1..(1usize << len) {
            entries.push(SpecEntry::Kept {
                offset,
                len,
                mask: (0..len).map(|index| bits & (1 << index) != 0).collect(),
            });
        }
    }
    for len in [0, 1, 3] {
        entries.push(SpecEntry::MaybeResize(len));
        entries.push(SpecEntry::ForcedResize(len));
    }
    assert_eq!(entries.len(), 14);
    entries
}

fn check_case(base: &[u8], log: &[SpecEntry], rule: SpecRule, judged: &[Vec<u8>]) {
    let expected = enumerate(base, log, rule);
    let harness_log = log
        .iter()
        .enumerate()
        .map(|(place, entry)| entry.harness_entry(place))
        .collect::<Vec<_>>();
    for image in judged {
        assert_eq!(
            reachable(base, &harness_log, rule.harness(), image),
            expected.contains(image),
            "base={base:?} log={log:?} rule={rule:?} image={image:?}"
        );
    }
}

#[test_group("slow")]
#[test]
fn acceptance_at_009_reachable_domain_a() {
    let bases = images(&[0, 9], 2);
    let judged = images(&[0, 1, 2, 3, 9], 4);
    assert_eq!(bases.len(), 7);
    assert_eq!(judged.len(), 781);

    let entries = domain_a_entries();
    let mut logs = vec![Vec::new()];
    logs.extend(entries.iter().cloned().map(|entry| vec![entry]));
    logs.extend(entries.iter().flat_map(|first| {
        entries
            .iter()
            .map(move |second| vec![first.clone(), second.clone()])
    }));
    assert_eq!(logs.len(), 813);

    let mut cases = 0;
    for base in &bases {
        for log in &logs {
            for rule in [SpecRule::Crash, SpecRule::Reopen] {
                check_case(base, log, rule, &judged);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 11_382);
}

#[test_group("slow")]
#[test]
fn acceptance_at_009_reachable_domain_b() {
    let bases = images(&[0, 9], 2);
    let judged = images(&[0, 1, 2, 3, 9], 4);
    let entries = domain_b_entries();
    let mut cases = 0;

    for base in &bases {
        for first in &entries {
            for second in &entries {
                for third in &entries {
                    let log = [first.clone(), second.clone(), third.clone()];
                    for rule in [SpecRule::Crash, SpecRule::Reopen] {
                        check_case(base, &log, rule, &judged);
                        cases += 1;
                    }
                }
            }
        }
    }
    assert_eq!(cases, 38_416);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Plant {
    I1a,
    I1b,
    I2a,
    I2b,
    I2bThenError,
    I2c,
    I3a,
    I3b,
    I3c,
    I3d,
    I3e,
    I3f,
    I3g,
    I3h,
    I4a,
    I4b,
    I4c,
    I4d,
    I5a,
    I5b,
    I5c,
    I6a,
    I6b,
    I6c,
    I6d,
    I6e,
    I7,
    I8,
    I9,
    I10,
    I11,
    I12,
    I13,
    I14a,
    I14b,
    I15,
    I16a,
    I16b,
    I16c,
    I16d,
    I16e,
    I16f,
    I16g,
    I17,
    I18a,
    I18b,
    I18bShortProbe,
    DroppedStartSync,
}

struct PlantState {
    plant: Plant,
    next_session: AtomicUsize,
    active_calls: AtomicUsize,
    max_active_calls: AtomicUsize,
    live_blobs: AtomicUsize,
    removed_p0a: AtomicBool,
    opens_p0a: AtomicUsize,
    last_write: Mutex<Option<(u64, Vec<u8>)>>,
}

impl PlantState {
    fn new(plant: Plant) -> Self {
        Self {
            plant,
            next_session: AtomicUsize::new(0),
            active_calls: AtomicUsize::new(0),
            max_active_calls: AtomicUsize::new(0),
            live_blobs: AtomicUsize::new(0),
            removed_p0a: AtomicBool::new(false),
            opens_p0a: AtomicUsize::new(0),
            last_write: Mutex::new(None),
        }
    }

    fn enter(self: &Arc<Self>) -> ActiveCall {
        let active = self.active_calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active_calls.fetch_max(active, Ordering::SeqCst);
        assert_eq!(active, 1, "storage calls must not overlap");
        ActiveCall {
            state: self.clone(),
        }
    }
}

struct ActiveCall {
    state: Arc<PlantState>,
}

impl Drop for ActiveCall {
    fn drop(&mut self) {
        assert_eq!(self.state.active_calls.fetch_sub(1, Ordering::SeqCst), 1);
    }
}

struct PlantStorage<S> {
    inner: S,
    state: Arc<PlantState>,
    session: usize,
    faults: deterministic::storage::Oracle,
}

struct PlantBlob<B> {
    inner: B,
    state: Arc<PlantState>,
    session: usize,
    faults: deterministic::storage::Oracle,
    partition: String,
    name: Vec<u8>,
}

fn injected() -> Error {
    Error::Io(std::io::Error::other("acceptance plant").into())
}

fn is_io(error: &Error) -> bool {
    matches!(error, Error::Io(_))
}

impl<S: Storage> Storage for PlantStorage<S> {
    type Blob = PlantBlob<S::Blob>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let _active = self.state.enter();
        let plant = self.state.plant;
        if plant == Plant::I16a {
            return Err(Error::Closed);
        }
        if plant == Plant::I3c && partition == "a/b" {
            let (inner, size, version) = self.inner.open_versioned("p1", b"a", versions).await?;
            return Ok((self.wrap(inner, "p1", b"a"), size, version));
        }

        let result = self.inner.open_versioned(partition, name, versions).await;
        let (inner, mut size, mut version) = match result {
            Err(Error::BlobAlreadyOpen(_, _)) if plant == Plant::I3a => return Err(Error::Closed),
            Err(Error::BlobVersionMismatch { .. }) if plant == Plant::I3b => {
                return Err(Error::Closed);
            }
            Err(error) if plant == Plant::I6a && is_io(&error) => {
                let saved = self.faults.config();
                self.faults.set_config(FaultConfig::default());
                let extra = self
                    .inner
                    .open_versioned(partition, name, BlobVersion::new(0)..=BlobVersion::new(0))
                    .await;
                self.faults.set_config(saved);
                drop(extra);
                return Err(error);
            }
            Err(error) => return Err(error),
            Ok(opened) => opened,
        };

        let p0a = partition == "p0" && name == b"a";
        let prior_opens = if p0a {
            self.state.opens_p0a.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };
        if plant == Plant::I3f && partition == "p0" && name == b"b" {
            version = BlobVersion::new(0);
        }
        if plant == Plant::I3g && self.session == 0 && p0a && prior_opens > 0 {
            version = BlobVersion::new(1);
        }
        if plant == Plant::I18a && self.session > 0 && p0a {
            size = u64::MAX;
        }
        if plant == Plant::I18b && self.session == 0 && p0a && prior_opens > 0 {
            size = 63;
        }
        if plant == Plant::I3h && p0a && self.state.removed_p0a.load(Ordering::Relaxed) {
            inner
                .write_at(0, vec![1, 2, 3, 4], WriteOptions::default())
                .await?;
            size = 4;
        }
        if plant == Plant::I11 && self.session == 0 && p0a && prior_opens > 0 {
            let last_write = self.state.last_write.lock().clone();
            if let Some((offset, bytes)) = last_write {
                let saved = self.faults.config();
                self.faults.set_config(FaultConfig::default());
                inner
                    .write_at(offset, bytes, WriteOptions::default())
                    .await?;
                self.faults.set_config(saved);
            }
        }
        if plant == Plant::I12 && self.session == 0 && p0a && prior_opens > 0 {
            let saved = self.faults.config();
            self.faults.set_config(FaultConfig::default());
            inner
                .write_at(20, vec![0xff], WriteOptions::default())
                .await?;
            self.faults.set_config(saved);
        }
        Ok((self.wrap(inner, partition, name), size, version))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        let _active = self.state.enter();
        let plant = self.state.plant;
        if plant == Plant::I3d && partition == "a/b" {
            return Ok(());
        }
        if plant == Plant::I16f && self.session == 0 {
            return Err(Error::Closed);
        }
        if plant == Plant::I14b && partition == "p0" && name == Some(b"a".as_slice()) {
            return Ok(());
        }
        let result = self.inner.remove(partition, name).await;
        if plant == Plant::I6d && result.as_ref().is_err_and(is_io) {
            let saved = self.faults.config();
            self.faults.set_config(FaultConfig::default());
            let _ = self.inner.remove(partition, name).await;
            self.faults.set_config(saved);
        }
        if result.is_ok() && partition == "p0" && name == Some(b"a".as_slice()) {
            self.state.removed_p0a.store(true, Ordering::Relaxed);
        }
        result
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        let _active = self.state.enter();
        let plant = self.state.plant;
        if plant == Plant::I3e && partition == "a/b" {
            return Ok(Vec::new());
        }
        if plant == Plant::I16g && self.session == 0 && partition == "p0" {
            return Err(Error::Closed);
        }
        if plant == Plant::I17 && self.session == 0 && partition == "p0" {
            panic!("acceptance SF-I17 plant");
        }
        let mut result = self.inner.scan(partition).await;
        if plant == Plant::I6e && result.as_ref().is_err_and(is_io) {
            let saved = self.faults.config();
            self.faults.set_config(FaultConfig::default());
            let _ = self.inner.remove("p0", Some(b"a")).await;
            self.faults.set_config(saved);
        }
        if plant == Plant::I14a
            && self.session == 0
            && partition == "p0"
            && let Ok(names) = &mut result
        {
            names.push(b"zz".to_vec());
        }
        result
    }
}

impl<S: Storage> PlantStorage<S> {
    fn wrap(&self, inner: S::Blob, partition: &str, name: &[u8]) -> PlantBlob<S::Blob> {
        self.state.live_blobs.fetch_add(1, Ordering::SeqCst);
        PlantBlob {
            inner,
            state: self.state.clone(),
            session: self.session,
            faults: self.faults.clone(),
            partition: partition.to_string(),
            name: name.to_vec(),
        }
    }
}

impl<B> Drop for PlantBlob<B> {
    fn drop(&mut self) {
        assert!(self.state.live_blobs.fetch_sub(1, Ordering::SeqCst) > 0);
    }
}

impl<B: Blob> PlantBlob<B> {
    async fn extra_write(&self, offset: u64, bytes: Vec<u8>) -> Result<(), Error> {
        let saved = self.faults.config();
        self.faults.set_config(FaultConfig::default());
        let result = self
            .inner
            .write_at(offset, bytes, WriteOptions::default())
            .await;
        self.faults.set_config(saved);
        result
    }

    async fn extra_resize(&self, len: u64) -> Result<(), Error> {
        let saved = self.faults.config();
        self.faults.set_config(FaultConfig::default());
        let result = self.inner.resize(len).await;
        self.faults.set_config(saved);
        result
    }

    fn removed_p0a(&self) -> bool {
        self.partition == "p0"
            && self.name == b"a"
            && self.state.removed_p0a.load(Ordering::Relaxed)
    }
}

impl<B: Blob> Blob for PlantBlob<B> {
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let _active = self.state.enter();
        let result = self.inner.read_at_buf(offset, len, bufs, options).await;
        if self.state.plant == Plant::I6b && result.as_ref().is_err_and(is_io) {
            self.extra_write(0, vec![0xff]).await?;
        }
        if self.state.plant == Plant::I2a {
            return result.map(|mut bufs| {
                let len = bufs.remaining();
                bufs.copy_to_bytes(len).to_vec().into()
            });
        }
        result
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let _active = self.state.enter();
        if self.state.plant == Plant::I1b && offset == 0 && len == 64 {
            return Err(Error::Closed);
        }
        if self.state.plant == Plant::I18bShortProbe && offset == 0 && len == 1 {
            return Ok(Vec::<u8>::new().into());
        }
        if self.state.plant == Plant::I15 && self.removed_p0a() {
            return Err(Error::Closed);
        }
        let result = self.inner.read_at(offset, len, options).await;
        if self.state.plant == Plant::I6b && result.as_ref().is_err_and(is_io) {
            self.extra_write(0, vec![0xff]).await?;
        }
        result.map(|mut bufs| {
            let size = bufs.remaining();
            let mut bytes = bufs.copy_to_bytes(size).to_vec();
            if self.state.plant == Plant::I1a && !bytes.is_empty() {
                bytes[0] ^= 1;
            }
            if self.state.plant == Plant::I13 && self.session > 0 && offset == 0 && bytes.len() > 40
            {
                bytes[40] ^= 1;
            }
            bytes.into()
        })
    }

    fn read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> impl futures::Stream<Item = Result<(usize, IoBufsMut), Error>> + Send {
        let _active = self.state.enter();
        let duplicate = self.state.plant == Plant::I2b;
        let duplicate_then_error = self.state.plant == Plant::I2bThenError;
        let corrupt = self.state.plant == Plant::I6b;
        self.inner
            .read_many(ranges, options)
            .then(move |item| async move {
                if corrupt && item.as_ref().is_err_and(is_io) {
                    self.extra_write(0, vec![0xff]).await?;
                }
                item
            })
            .flat_map(move |item| {
                let items = match item {
                    Ok((0, mut bufs)) if duplicate => {
                        let len = bufs.remaining();
                        let bytes = bufs.copy_to_bytes(len).to_vec();
                        vec![Ok((0, bytes.clone().into())), Ok((0, bytes.into()))]
                    }
                    Ok((index, mut bufs)) if duplicate_then_error => {
                        let len = bufs.remaining();
                        let bytes = bufs.copy_to_bytes(len).to_vec();
                        vec![
                            Ok((index, bytes.clone().into())),
                            Ok((index, bytes.into())),
                            Err(Error::Closed),
                        ]
                    }
                    item => vec![item],
                };
                stream::iter(items)
            })
    }

    async fn start_read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Handle<Vec<IoBufsMut>> {
        let _active = self.state.enter();
        if self.state.plant == Plant::I6b {
            self.extra_write(0, vec![0xff])
                .await
                .expect("acceptance plant write");
        }
        let handle = self.inner.start_read_many(ranges, options).await;
        if self.state.plant != Plant::I2c {
            return handle;
        }
        Handle::from_future(async move {
            let mut result = handle.await?;
            result.truncate(1);
            Ok(result)
        })
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        let _active = self.state.enter();
        let bufs = bufs.into();
        let bytes = bufs.clone().coalesce().as_ref().to_vec();
        let input_write = bytes.len() == 8;
        let plant = self.state.plant;
        if plant == Plant::I16b {
            return Err(Error::Closed);
        }
        if plant == Plant::I4d && input_write && options.contains(WriteOptions::SYNC) {
            return Err(injected());
        }
        if plant == Plant::I9 && input_write {
            self.extra_write(offset, bytes).await?;
            return Err(injected());
        }
        let forwarded = if plant == Plant::I8 && input_write {
            options.without(WriteOptions::SYNC)
        } else {
            options
        };
        let result = self.inner.write_at(offset, bufs, forwarded).await;
        if result.is_ok() && input_write {
            *self.state.last_write.lock() = Some((offset, bytes.clone()));
        }
        if result.as_ref().is_err_and(is_io) && input_write {
            match plant {
                Plant::I4a => self.extra_write(32, vec![0xff]).await?,
                Plant::I4b => {
                    let old = value(1, 8);
                    let submitted = bytes[0];
                    let bad = (1..=u8::MAX)
                        .find(|byte| *byte != old && *byte != submitted)
                        .unwrap();
                    self.extra_write(8, vec![bad]).await?;
                }
                Plant::I4c => self.extra_resize(80).await?,
                _ => {}
            }
        }
        result
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        let _active = self.state.enter();
        let plant = self.state.plant;
        if plant == Plant::I16c {
            return Err(Error::Closed);
        }
        if plant == Plant::I10 && len == 128 {
            self.extra_resize(96).await?;
            return Err(injected());
        }
        let result = self.inner.resize(len).await;
        if result.as_ref().is_err_and(is_io) && len == 128 {
            match plant {
                Plant::I5a => self.extra_resize(200).await?,
                Plant::I5b => self.extra_write(0, vec![0xff]).await?,
                Plant::I5c => self.extra_write(64, vec![0xff]).await?,
                _ => {}
            }
        }
        result
    }

    async fn sync(&self) -> Result<(), Error> {
        let _active = self.state.enter();
        let plant = self.state.plant;
        if plant == Plant::I16d {
            return Err(Error::Closed);
        }
        if plant == Plant::I7 {
            return Ok(());
        }
        let result = self.inner.sync().await;
        if plant == Plant::I6c && result.as_ref().is_err_and(is_io) {
            self.extra_resize(10).await?;
        }
        result
    }

    async fn start_sync(&self) -> Handle<()> {
        let _active = self.state.enter();
        if self.state.plant == Plant::I16e {
            return Handle::ready(Err(Error::Closed));
        }
        if self.state.plant == Plant::DroppedStartSync {
            return Handle::ready(Ok(()));
        }
        if self.state.plant == Plant::I6c {
            self.extra_resize(10)
                .await
                .expect("acceptance plant resize");
        }
        self.inner.start_sync().await
    }
}

fn planted(input: &FuzzInput, plant: Plant) -> crate::storage_faults::Outcome {
    let state = Arc::new(PlantState::new(plant));
    run(
        input,
        move |context: deterministic::Context| {
            let session = state.next_session.fetch_add(1, Ordering::Relaxed);
            PlantStorage {
                faults: context.storage(),
                inner: context,
                state: state.clone(),
                session,
            }
        },
        Verify::Once,
    )
}

fn case(invariant: Invariant, plant: Plant, ops: Vec<Op>) -> (Invariant, Plant, FuzzInput) {
    (invariant, plant, hand(ops))
}

#[test]
fn acceptance_at_031_through_075_negative_controls_fire_exactly() {
    let fail_resize = |partial_percent| Op::Resize {
        slot: 0,
        len: Offset::At(128),
        fault: Some(ResizeFault {
            failure_percent: 100,
            partial_percent,
        }),
    };
    let cases = vec![
        case(Invariant::I1a, Plant::I1a, Vec::new()),
        case(Invariant::I1b, Plant::I1b, Vec::new()),
        case(
            Invariant::I2a,
            Plant::I2a,
            vec![Op::ReadAtBuf {
                slot: 0,
                offset: Offset::At(0),
                len: 16,
                chunks: vec![32],
                dont_cache: false,
                fault: false,
            }],
        ),
        case(
            Invariant::I2b,
            Plant::I2b,
            vec![Op::ReadMany {
                slot: 0,
                ranges: vec![(Offset::At(0), 8), (Offset::At(8), 8)],
                dont_cache: false,
                fault: false,
            }],
        ),
        case(
            Invariant::I2c,
            Plant::I2c,
            vec![Op::StartReadMany {
                slot: 0,
                ranges: vec![(Offset::At(0), 8), (Offset::At(8), 8)],
                dont_cache: false,
                wait: true,
                fault: false,
            }],
        ),
        case(
            Invariant::I3a,
            Plant::I3a,
            vec![Op::Open {
                slot: 1,
                partition: PartitionName::P0,
                name: BlobName::A,
                versions: (0, 0),
                fault: false,
            }],
        ),
        case(
            Invariant::I3b,
            Plant::I3b,
            vec![Op::Open {
                slot: 0,
                partition: PartitionName::P0,
                name: BlobName::A,
                versions: (1, 2),
                fault: false,
            }],
        ),
        case(
            Invariant::I3c,
            Plant::I3c,
            vec![Op::Open {
                slot: 1,
                partition: PartitionName::Slash,
                name: BlobName::A,
                versions: (0, 0),
                fault: false,
            }],
        ),
        case(
            Invariant::I3d,
            Plant::I3d,
            vec![Op::Remove {
                partition: PartitionName::Slash,
                name: None,
                fault: false,
            }],
        ),
        case(
            Invariant::I3e,
            Plant::I3e,
            vec![Op::Scan {
                partition: PartitionName::Slash,
                fault: false,
            }],
        ),
        case(
            Invariant::I3f,
            Plant::I3f,
            vec![Op::Open {
                slot: 1,
                partition: PartitionName::P0,
                name: BlobName::B,
                versions: (1, 2),
                fault: false,
            }],
        ),
        case(
            Invariant::I3g,
            Plant::I3g,
            vec![Op::Open {
                slot: 0,
                partition: PartitionName::P0,
                name: BlobName::A,
                versions: (0, 2),
                fault: false,
            }],
        ),
        case(
            Invariant::I3h,
            Plant::I3h,
            vec![
                Op::Remove {
                    partition: PartitionName::P0,
                    name: Some(BlobName::A),
                    fault: false,
                },
                Op::Open {
                    slot: 1,
                    partition: PartitionName::P0,
                    name: BlobName::A,
                    versions: (0, 0),
                    fault: false,
                },
            ],
        ),
        case(
            Invariant::I4a,
            Plant::I4a,
            vec![write(8, 8, false, Some(failing_write(100)), false)],
        ),
        case(
            Invariant::I4b,
            Plant::I4b,
            vec![write(8, 8, false, Some(failing_write(0)), false)],
        ),
        case(
            Invariant::I4c,
            Plant::I4c,
            vec![write(100, 8, false, Some(failing_write(0)), false)],
        ),
        case(
            Invariant::I4d,
            Plant::I4d,
            vec![write(0, 8, true, None, true)],
        ),
        case(Invariant::I5a, Plant::I5a, vec![fail_resize(0)]),
        case(Invariant::I5b, Plant::I5b, vec![fail_resize(0)]),
        case(Invariant::I5c, Plant::I5c, vec![fail_resize(100)]),
        case(
            Invariant::I6a,
            Plant::I6a,
            vec![Op::Open {
                slot: 1,
                partition: PartitionName::P0,
                name: BlobName::B,
                versions: (0, 0),
                fault: true,
            }],
        ),
        case(
            Invariant::I6b,
            Plant::I6b,
            vec![Op::ReadAt {
                slot: 0,
                offset: Offset::At(0),
                len: 16,
                dont_cache: false,
                fault: true,
            }],
        ),
        case(
            Invariant::I6c,
            Plant::I6c,
            vec![Op::Sync {
                slot: 0,
                fault: true,
            }],
        ),
        case(
            Invariant::I6d,
            Plant::I6d,
            vec![Op::Remove {
                partition: PartitionName::P0,
                name: Some(BlobName::A),
                fault: true,
            }],
        ),
        case(
            Invariant::I6e,
            Plant::I6e,
            vec![Op::Scan {
                partition: PartitionName::P0,
                fault: true,
            }],
        ),
        case(
            Invariant::I7,
            Plant::I7,
            vec![
                write(
                    0,
                    8,
                    false,
                    Some(WriteFault {
                        fails: false,
                        retention_percent: 0,
                        mode: PartialWriteMode::Prefix,
                    }),
                    false,
                ),
                Op::Sync {
                    slot: 0,
                    fault: false,
                },
            ],
        ),
        case(
            Invariant::I8,
            Plant::I8,
            vec![write(
                0,
                8,
                true,
                Some(WriteFault {
                    fails: false,
                    retention_percent: 0,
                    mode: PartialWriteMode::Prefix,
                }),
                false,
            )],
        ),
        case(
            Invariant::I9,
            Plant::I9,
            vec![write(0, 8, false, Some(failing_write(100)), false)],
        ),
        case(Invariant::I10, Plant::I10, vec![fail_resize(100)]),
        case(
            Invariant::I11,
            Plant::I11,
            vec![
                write(0, 8, false, Some(torn_write()), false),
                Op::Open {
                    slot: 0,
                    partition: PartitionName::P0,
                    name: BlobName::A,
                    versions: (0, 0),
                    fault: false,
                },
            ],
        ),
        case(
            Invariant::I12,
            Plant::I12,
            vec![
                write(0, 8, false, None, false),
                Op::Open {
                    slot: 0,
                    partition: PartitionName::P0,
                    name: BlobName::A,
                    versions: (0, 0),
                    fault: false,
                },
            ],
        ),
        case(
            Invariant::I13,
            Plant::I13,
            vec![write(0, 8, false, Some(torn_write()), false)],
        ),
        case(
            Invariant::I14a,
            Plant::I14a,
            vec![Op::Scan {
                partition: PartitionName::P0,
                fault: false,
            }],
        ),
        case(
            Invariant::I14b,
            Plant::I14b,
            vec![Op::Remove {
                partition: PartitionName::P0,
                name: Some(BlobName::A),
                fault: false,
            }],
        ),
        case(
            Invariant::I15,
            Plant::I15,
            vec![
                Op::Remove {
                    partition: PartitionName::P0,
                    name: Some(BlobName::A),
                    fault: false,
                },
                Op::ReadAt {
                    slot: 0,
                    offset: Offset::At(0),
                    len: 16,
                    dont_cache: false,
                    fault: false,
                },
            ],
        ),
        case(Invariant::I16a, Plant::I16a, Vec::new()),
        case(Invariant::I16b, Plant::I16b, Vec::new()),
        case(
            Invariant::I16c,
            Plant::I16c,
            vec![Op::Resize {
                slot: 0,
                len: Offset::At(32),
                fault: None,
            }],
        ),
        case(Invariant::I16d, Plant::I16d, Vec::new()),
        case(
            Invariant::I16e,
            Plant::I16e,
            vec![Op::StartSync {
                slot: 0,
                wait: true,
                fault: false,
            }],
        ),
        case(
            Invariant::I16f,
            Plant::I16f,
            vec![Op::Remove {
                partition: PartitionName::P0,
                name: Some(BlobName::A),
                fault: false,
            }],
        ),
        case(
            Invariant::I16g,
            Plant::I16g,
            vec![Op::Scan {
                partition: PartitionName::P0,
                fault: false,
            }],
        ),
        case(Invariant::I18a, Plant::I18a, Vec::new()),
        case(
            Invariant::I18b,
            Plant::I18b,
            vec![Op::Open {
                slot: 0,
                partition: PartitionName::P0,
                name: BlobName::A,
                versions: (0, 0),
                fault: false,
            }],
        ),
    ];

    assert_eq!(cases.len(), Invariant::ALL.len() - 1);
    for (expected, plant, input) in cases {
        let outcome = planted(&input, plant);
        let violation = outcome
            .violation
            .as_ref()
            .unwrap_or_else(|| panic!("{} ({plant:?}) stayed silent: {outcome:#?}", expected.id()));
        assert_eq!(
            violation.invariant, expected,
            "plant {plant:?}: {violation:#?}"
        );
        assert_eq!(violation.class, expected.class().unwrap());
    }
}

#[test]
fn acceptance_at_034_error_exempts_yield_shape_but_is_measured() {
    let input = hand(vec![Op::ReadMany {
        slot: 0,
        ranges: vec![(Offset::At(0), 8), (Offset::At(8), 8)],
        dont_cache: false,
        fault: false,
    }]);
    let outcome = planted(&input, Plant::I2bThenError);
    let violation = outcome.violation.as_ref().unwrap();
    assert_eq!(
        violation.invariant,
        Invariant::I1b,
        "an error exempts SF-I2b, but is unexpected for two valid ranges"
    );
    assert_eq!(violation.class, Invariant::I1b.class().unwrap());
}

#[test]
fn acceptance_at_075_successful_short_probe_is_sf_i18b() {
    let outcome = planted(&hand(Vec::new()), Plant::I18bShortProbe);
    assert_eq!(
        outcome.violation.as_ref().unwrap().invariant,
        Invariant::I18b
    );
}

#[test]
fn acceptance_at_073_sf_i17_panic_passes_through() {
    let input = hand(vec![Op::Scan {
        partition: PartitionName::P0,
        fault: false,
    }]);
    let panic = std::panic::catch_unwind(|| planted(&input, Plant::I17))
        .expect_err("the SF-I17 plant must panic");
    assert_eq!(
        panic.downcast_ref::<&str>().copied(),
        Some("acceptance SF-I17 plant")
    );
}

#[test]
fn acceptance_at_077_started_handles_follow_await_and_drop_rules() {
    let input = hand(vec![
        write(
            0,
            8,
            false,
            Some(WriteFault {
                fails: false,
                retention_percent: 0,
                mode: PartialWriteMode::Prefix,
            }),
            false,
        ),
        Op::StartSync {
            slot: 0,
            wait: false,
            fault: false,
        },
    ]);
    let negative = planted(&input, Plant::DroppedStartSync);
    let violation = negative.violation.as_ref().unwrap();
    assert_eq!(violation.invariant, Invariant::I7);
    assert_eq!(violation.class, Invariant::I7.class().unwrap());
}

#[test]
fn acceptance_at_078_all_injected_failure_carriers() {
    let ranges = vec![(Offset::At(0), 8), (Offset::At(8), 8)];
    let cases = vec![
        (
            Op::Open {
                slot: 1,
                partition: PartitionName::P0,
                name: BlobName::B,
                versions: (0, 0),
                fault: true,
            },
            Plant::I6a,
            Invariant::I6a,
        ),
        (
            Op::OpenDefault {
                slot: 1,
                partition: PartitionName::P0,
                name: BlobName::B,
                fault: true,
            },
            Plant::I6a,
            Invariant::I6a,
        ),
        (
            Op::ReadAt {
                slot: 0,
                offset: Offset::At(0),
                len: 8,
                dont_cache: false,
                fault: true,
            },
            Plant::I6b,
            Invariant::I6b,
        ),
        (
            Op::ReadAtBuf {
                slot: 0,
                offset: Offset::At(0),
                len: 8,
                chunks: vec![3, 7],
                dont_cache: false,
                fault: true,
            },
            Plant::I6b,
            Invariant::I6b,
        ),
        (
            Op::ReadMany {
                slot: 0,
                ranges: ranges.clone(),
                dont_cache: false,
                fault: true,
            },
            Plant::I6b,
            Invariant::I6b,
        ),
        (
            Op::StartReadMany {
                slot: 0,
                ranges,
                dont_cache: false,
                wait: true,
                fault: true,
            },
            Plant::I6b,
            Invariant::I6b,
        ),
        (
            Op::Sync {
                slot: 0,
                fault: true,
            },
            Plant::I6c,
            Invariant::I6c,
        ),
        (
            Op::StartSync {
                slot: 0,
                wait: true,
                fault: true,
            },
            Plant::I6c,
            Invariant::I6c,
        ),
        (
            Op::Remove {
                partition: PartitionName::P0,
                name: Some(BlobName::A),
                fault: true,
            },
            Plant::I6d,
            Invariant::I6d,
        ),
        (
            Op::Remove {
                partition: PartitionName::P0,
                name: None,
                fault: true,
            },
            Plant::I6d,
            Invariant::I6d,
        ),
        (
            Op::Scan {
                partition: PartitionName::P0,
                fault: true,
            },
            Plant::I6e,
            Invariant::I6e,
        ),
        (
            write(8, 8, false, Some(failing_write(100)), false),
            Plant::I4a,
            Invariant::I4a,
        ),
        (write(0, 8, true, None, true), Plant::I4d, Invariant::I4d),
        (resize_op(128, 100, 0), Plant::I5a, Invariant::I5a),
    ];

    for (op, plant, expected) in cases {
        let input = hand(vec![op.clone()]);
        let negative = planted(&input, plant);
        let violation = negative
            .violation
            .as_ref()
            .unwrap_or_else(|| panic!("negative stayed silent for {op:#?}: {negative:#?}"));
        assert_eq!(violation.invariant, expected, "{op:#?}: {violation:#?}");
        assert_eq!(violation.class, expected.class().unwrap());
    }
}

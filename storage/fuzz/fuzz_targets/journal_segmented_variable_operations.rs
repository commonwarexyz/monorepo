#![no_main]

//! Segmented variable journal operations against a plain model.
//!
//! The model maps every section that has a blob to its items in append order, each with its
//! offset and size, and holds the prune floor of the current execution. Each read (`get`,
//! `get_many`, `try_get_sync`) is compared with the model. A read of a pruned section or of a
//! section without a blob must return the documented error; a read at an offset where no item
//! starts must fail, with a variant the journal leaves undefined. After each operation that
//! removes data (`prune`, `clear`, an open through `init_at_most`) and after each plain reopen,
//! every section is compared with it.
//!
//! The journal is synced before it is reopened, so the model needs no crash semantics.

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_codec::{EncodeSize as _, RangeCfg, varint::UInt};
use commonware_runtime::{
    ReadOptions, Runner, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::journal::{
    Error,
    segmented::variable::{Config, Journal as VariableJournal},
};
use commonware_storage_fuzz::stream;
use commonware_utils::{NZU16, NZUsize};
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeMap, num::NonZeroU16};

type Journal = VariableJournal<deterministic::Context, Vec<u8>>;

const PARTITION: &str = "segmented-variable-operations";

/// Smaller than the largest item, so items straddle pages.
const PAGE_SIZE: NonZeroU16 = NZU16!(32);
const PAGE_CACHE_SIZE: usize = 2;

/// Smaller than two of the largest items, so appends take both the buffered and the flushing
/// path.
const WRITE_BUFFER: usize = 64;
const REPLAY_BUFFER: usize = 64;
const COMPRESSION_LEVEL: u8 = 3;
const MAX_ITEM_LEN: usize = 40;
const SECTIONS: u64 = 4;

/// Item indexes a read names. A section rarely holds more items.
const INDEXES: usize = 12;
const MAX_READ_MANY: usize = 4;
const MAX_READ_STEP: usize = 3;

/// Largest byte bound of an open through `init_at_most`. A section is rarely longer.
const MAX_END: u64 = 192;
const MIN_OPERATIONS: usize = 8;
const MAX_OPERATIONS: usize = 64;

#[derive(Clone, Debug)]
enum Operation {
    Append {
        section: u64,
        item: Vec<u8>,
    },
    Get {
        section: u64,
        index: usize,
    },
    /// Read `count` items `step` apart from `start`, wrapped into a section that holds items.
    /// `get_many` asks for ascending offsets of stored items, so the offsets are taken from the
    /// model when the operation runs.
    GetMany {
        section: u64,
        start: usize,
        step: usize,
        count: usize,
    },
    TryGetSync {
        section: u64,
        index: usize,
    },
    Sync {
        section: u64,
    },
    StartSync {
        section: u64,
    },
    SyncAll,
    Prune {
        min: u64,
    },
    Clear,
    Reopen,
    /// Reopen through `end` bytes of `section`.
    ReopenAtMost {
        section: u64,
        end: u64,
    },
}

fn section(u: &mut Unstructured<'_>) -> Result<u64> {
    u.int_in_range(0..=SECTIONS - 1)
}

fn index(u: &mut Unstructured<'_>) -> Result<usize> {
    u.int_in_range(0..=INDEXES - 1)
}

fn operation(u: &mut Unstructured<'_>) -> Result<Operation> {
    Ok(match u.int_in_range(0..=23u8)? {
        0..=9 => Operation::Append {
            section: section(u)?,
            item: vec![u.arbitrary()?; u.int_in_range(0..=MAX_ITEM_LEN)?],
        },
        10..=12 => Operation::Get {
            section: section(u)?,
            index: index(u)?,
        },
        13..=14 => Operation::GetMany {
            section: section(u)?,
            start: index(u)?,
            step: u.int_in_range(1..=MAX_READ_STEP)?,
            count: u.int_in_range(1..=MAX_READ_MANY)?,
        },
        15..=16 => Operation::TryGetSync {
            section: section(u)?,
            index: index(u)?,
        },
        17 => Operation::Sync {
            section: section(u)?,
        },
        18 => Operation::StartSync {
            section: section(u)?,
        },
        19 => Operation::SyncAll,
        20 => Operation::Prune { min: section(u)? },
        21 => Operation::Clear,
        22 => Operation::Reopen,
        _ => Operation::ReopenAtMost {
            section: section(u)?,
            end: u.int_in_range(0..=MAX_END)?,
        },
    })
}

#[derive(Debug)]
struct FuzzInput {
    compression: Option<u8>,
    operations: Vec<Operation>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let stream = stream(u)?;
        let mut u = Unstructured::new(&stream);
        let compression = (u.int_in_range(0..=3u8)? == 0).then_some(COMPRESSION_LEVEL);
        let count = u.int_in_range(MIN_OPERATIONS..=MAX_OPERATIONS)?;
        let operations = (0..count)
            .map(|_| operation(&mut u))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            compression,
            operations,
        })
    }
}

/// An item with its place in its section, as the journal reports them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    offset: u64,
    size: u32,
    item: Vec<u8>,
}

impl Entry {
    /// The offset after the item's frame: a varint of the size, then the item.
    fn end(&self) -> u64 {
        self.offset + UInt(self.size).encode_size() as u64 + u64::from(self.size)
    }
}

/// The documented error of a read of a section the model cannot serve.
#[derive(Debug, PartialEq, Eq)]
enum ReadError {
    Pruned(u64),
    Section(u64),
}

fn read_error(error: Error) -> ReadError {
    match error {
        Error::AlreadyPrunedToSection(floor) => ReadError::Pruned(floor),
        Error::SectionOutOfRange(section) => ReadError::Section(section),
        error => panic!("unexpected read error: {error:?}"),
    }
}

#[derive(Default)]
struct Model {
    /// Items of every section that has a blob, in append order.
    sections: BTreeMap<u64, Vec<Entry>>,
    /// Sections below it reject every access until the journal is cleared or reopened.
    floor: u64,
}

impl Model {
    fn entry(&self, section: u64, index: usize) -> Option<&Entry> {
        self.sections.get(&section)?.get(index)
    }

    /// The entries of `section`, or the error of any read of it.
    fn entries(&self, section: u64) -> std::result::Result<&Vec<Entry>, ReadError> {
        if section < self.floor {
            return Err(ReadError::Pruned(self.floor));
        }
        self.sections
            .get(&section)
            .ok_or(ReadError::Section(section))
    }

    /// A section that holds items, chosen by `choice` among those that do.
    fn readable(&self, choice: u64) -> Option<(u64, &Vec<Entry>)> {
        let readable: Vec<_> = self
            .sections
            .iter()
            .filter(|(_, entries)| !entries.is_empty())
            .collect();
        if readable.is_empty() {
            return None;
        }
        let (&section, entries) =
            readable[usize::try_from(choice).expect("small section") % readable.len()];
        Some((section, entries))
    }

    /// The byte size of `section`, which is the offset of its next item.
    fn size(&self, section: u64) -> u64 {
        self.sections
            .get(&section)
            .and_then(|entries| entries.last())
            .map_or(0, Entry::end)
    }

    /// The offset of item `index` of `section`, or the section's size when the item is missing:
    /// no item starts there.
    fn offset(&self, section: u64, index: usize) -> u64 {
        self.entry(section, index)
            .map_or_else(|| self.size(section), |entry| entry.offset)
    }
}

fn config(compression: Option<u8>) -> Config<(RangeCfg<usize>, ())> {
    Config {
        partition: PARTITION.into(),
        compression,
        codec_config: ((0..=MAX_ITEM_LEN).into(), ()),
        page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
        write_buffer: NZUsize!(WRITE_BUFFER),
        replay_buffer: NZUsize!(REPLAY_BUFFER),
    }
}

fn next_context(context: &deterministic::Context, opens: &mut usize) -> deterministic::Context {
    *opens += 1;
    context.child("journal").with_attribute("instance", *opens)
}

/// Open the journal. The replay must yield the model's items with their offsets and sizes.
async fn open(
    context: &deterministic::Context,
    opens: &mut usize,
    compression: Option<u8>,
    model: &Model,
) -> Journal {
    let mut recovery = Journal::init(
        next_context(context, opens),
        config(compression),
        ReadOptions::default(),
    )
    .await
    .expect("init failed");
    let mut replayed: BTreeMap<u64, Vec<Entry>> = BTreeMap::new();
    while let Some(result) = recovery.next().await {
        let (section, offset, size, item) = result.expect("replay failed");
        replayed
            .entry(section)
            .or_default()
            .push(Entry { offset, size, item });
    }
    let expected: BTreeMap<u64, Vec<Entry>> = model
        .sections
        .iter()
        .filter(|(_, entries)| !entries.is_empty())
        .map(|(&section, entries)| (section, entries.clone()))
        .collect();
    assert_eq!(replayed, expected, "replay diverges from the model");
    recovery.finish().expect("finish failed")
}

/// Read item `index` of `section` and compare the result with the model. A section the model
/// holds without an item at `index` names an offset where no item starts, and the journal leaves
/// the error variant of that read undefined.
async fn check_get(journal: &Journal, model: &Model, section: u64, index: usize) {
    let result = journal.get(section, model.offset(section, index)).await;
    match model.entries(section) {
        Err(expected) => assert_eq!(
            result.map_err(read_error),
            Err(expected),
            "a read of section {section} did not return the documented error"
        ),
        Ok(entries) => match entries.get(index) {
            Some(entry) => assert_eq!(
                result.expect("get failed"),
                entry.item,
                "wrong item {index} of section {section}"
            ),
            None => assert!(
                result.is_err(),
                "get returned an item the model does not hold"
            ),
        },
    }
}

/// Compare every section of the journal with the model.
async fn check(journal: &Journal, model: &Model) {
    assert_eq!(journal.num_sections(), model.sections.len());
    assert_eq!(journal.is_empty(), model.sections.is_empty());
    assert_eq!(
        journal.oldest_section(),
        model.sections.keys().next().copied()
    );
    assert_eq!(
        journal.newest_section(),
        model.sections.keys().next_back().copied()
    );
    for section in 0..SECTIONS {
        assert_eq!(journal.pruned(section), section < model.floor);
        if section < model.floor {
            assert!(
                matches!(
                    journal.size(section),
                    Err(Error::AlreadyPrunedToSection(floor)) if floor == model.floor
                ),
                "size of pruned section {section} did not report the floor"
            );
            check_get(journal, model, section, 0).await;
            continue;
        }
        let size = model.size(section);
        assert_eq!(
            journal.size(section).expect("size failed"),
            size,
            "wrong size of section {section}"
        );
        let len = model.entries(section).map_or(0, Vec::len);
        for index in 0..=len {
            check_get(journal, model, section, index).await;
        }
    }
}

fn fuzz(input: FuzzInput) {
    let compression = input.compression;
    deterministic::Runner::default().start(|context| async move {
        let mut opens = 0;
        let mut model = Model::default();
        let mut journal = open(&context, &mut opens, compression, &model).await;

        for operation in input.operations {
            match operation {
                Operation::Append { section, item } => {
                    // A pruned section rejects appends and the error destroys the handle.
                    let section = section.max(model.floor);
                    let (offset, size);
                    (journal, offset, size) =
                        journal.append(section, &item).await.expect("append failed");
                    assert_eq!(offset, model.size(section), "append at a wrong offset");
                    if compression.is_none() {
                        assert_eq!(
                            size as usize,
                            item.encode_size(),
                            "append reported a wrong item size"
                        );
                    }
                    model
                        .sections
                        .entry(section)
                        .or_default()
                        .push(Entry { offset, size, item });
                    assert_eq!(
                        journal.size(section).expect("size failed"),
                        model.size(section),
                        "append grew the section by a wrong length"
                    );
                }

                Operation::Get { section, index } => {
                    check_get(&journal, &model, section, index).await;
                }

                Operation::GetMany {
                    section,
                    start,
                    step,
                    count,
                } => {
                    let Some((section, entries)) = model.readable(section) else {
                        continue;
                    };
                    let (offsets, expected): (Vec<u64>, Vec<Vec<u8>>) = (0..count)
                        .map(|index| start % entries.len() + index * step)
                        .map_while(|index| entries.get(index))
                        .map(|entry| (entry.offset, entry.item.clone()))
                        .unzip();
                    assert_eq!(
                        journal
                            .get_many(section, offsets)
                            .await
                            .expect("get_many failed"),
                        expected,
                        "get_many diverges from the model"
                    );
                }

                Operation::TryGetSync { section, index } => {
                    let hit = journal.try_get_sync(section, model.offset(section, index));
                    match model.entry(section, index) {
                        Some(entry) => assert!(
                            hit.is_none_or(|hit| hit == entry.item),
                            "try_get_sync diverges from the model"
                        ),
                        None => assert_eq!(
                            hit, None,
                            "try_get_sync returned an item the model does not hold"
                        ),
                    }
                }

                Operation::Sync { section } => {
                    let section = section.max(model.floor);
                    journal = journal.sync(section).await.expect("sync failed");
                    assert_eq!(
                        journal.size(section).expect("size failed"),
                        model.size(section)
                    );
                }

                Operation::StartSync { section } => {
                    let section = section.max(model.floor);
                    let handle;
                    (journal, handle) = journal
                        .start_sync(section)
                        .await
                        .expect("start_sync failed");
                    handle.await.expect("background sync failed");
                    assert_eq!(
                        journal.size(section).expect("size failed"),
                        model.size(section)
                    );
                }

                Operation::SyncAll => {
                    journal = journal.sync_all().await.expect("sync_all failed");
                }

                Operation::Prune { min } => {
                    let expected = model
                        .sections
                        .keys()
                        .next()
                        .is_some_and(|&oldest| oldest < min);
                    let pruned;
                    (journal, pruned) = journal.prune(min).await.expect("prune failed");
                    assert_eq!(pruned, expected, "prune reported a wrong outcome");
                    // The floor advances even when no section is removed.
                    model.sections.retain(|&section, _| section >= min);
                    model.floor = model.floor.max(min);
                    check(&journal, &model).await;
                }

                Operation::Clear => {
                    journal = journal.clear().await.expect("clear failed");
                    model = Model::default();
                    check(&journal, &model).await;
                }

                Operation::Reopen => {
                    journal = journal.sync_all().await.expect("sync_all failed");
                    drop(journal);
                    model.floor = 0;
                    journal = open(&context, &mut opens, compression, &model).await;
                    check(&journal, &model).await;
                }

                Operation::ReopenAtMost { section, end } => {
                    journal = journal.sync_all().await.expect("sync_all failed");
                    drop(journal);
                    journal = Journal::init_at_most(
                        next_context(&context, &mut opens),
                        config(compression),
                        section,
                        end,
                    )
                    .await
                    .expect("init_at_most failed");

                    // Later sections are removed, and `section` keeps the items that end at or
                    // below `end`.
                    model.floor = 0;
                    model.sections.retain(|&stored, _| stored <= section);
                    if let Some(entries) = model.sections.get_mut(&section) {
                        entries.retain(|entry| entry.end() <= end);
                    }
                    check(&journal, &model).await;
                }
            }
        }

        check(&journal, &model).await;
        journal.destroy().await.expect("destroy failed");
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

#![no_main]

//! Segmented fixed journal operations against a plain model.
//!
//! The model maps every section that has a blob to its items in append order, and holds the
//! prune floor of the current execution. Each read (`get`, `get_many`, `try_get_sync`, `last`)
//! is compared with the model, and a read the model cannot serve must return the documented
//! error. After each operation that removes data (`prune`, `clear`, an open through
//! `init_at_most`) and after each plain reopen, every section is compared with it.
//!
//! The journal is synced before it is reopened, so the model needs no crash semantics.

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_runtime::{
    ReadOptions, Runner, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{
    Sections,
    journal::{
        Error,
        segmented::fixed::{Config, Journal as FixedJournal},
    },
};
use commonware_storage_fuzz::stream;
use commonware_utils::{NZU16, NZUsize};
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeMap, num::NonZeroU16};

type Journal = FixedJournal<deterministic::Context, u64>;

const PARTITION: &str = "segmented-fixed-operations";

/// Smaller than three items, so items straddle pages.
const PAGE_SIZE: NonZeroU16 = NZU16!(20);
const PAGE_CACHE_SIZE: usize = 2;

/// Three items, so appends take both the buffered and the flushing path.
const WRITE_BUFFER: usize = 24;
const REPLAY_BUFFER: usize = 64;
const ITEM_SIZE: u64 = Journal::CHUNK_SIZE as u64;
const SECTIONS: u64 = 4;

/// Positions a read names. A section rarely holds more items.
const POSITIONS: u64 = 12;
const MAX_READ_MANY: u64 = 4;
const MAX_READ_STEP: u64 = 3;
const MAX_SPARE_BUFFER: usize = 16;

/// Forms of a section selection that `sync` takes: an array, a borrowed array, a slice and a
/// vector.
const SELECTION_FORMS: u64 = 4;
const MIN_OPERATIONS: usize = 8;
const MAX_OPERATIONS: usize = 64;

#[derive(Clone, Debug)]
enum Operation {
    Append {
        section: u64,
        value: u64,
    },
    Get {
        section: u64,
        position: u64,
    },
    /// Read `count` items `step` apart from `start`, wrapped into a section that holds items.
    /// `get_many` requires strictly increasing positions inside the section, so the positions
    /// are taken from the model when the operation runs.
    GetMany {
        section: u64,
        start: u64,
        step: u64,
        count: u64,
        spare: usize,
    },
    TryGetSync {
        section: u64,
        position: u64,
    },
    Last {
        section: u64,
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

/// A position near the stored items, or one whose byte offset overflows.
fn position(u: &mut Unstructured<'_>) -> Result<u64> {
    Ok(if u.int_in_range(0..=15u8)? == 0 {
        u64::MAX
    } else {
        u.int_in_range(0..=POSITIONS - 1)?
    })
}

fn operation(u: &mut Unstructured<'_>) -> Result<Operation> {
    Ok(match u.int_in_range(0..=23u8)? {
        0..=9 => Operation::Append {
            section: section(u)?,
            value: u.arbitrary()?,
        },
        10..=11 => Operation::Get {
            section: section(u)?,
            position: position(u)?,
        },
        12..=13 => Operation::GetMany {
            section: section(u)?,
            start: u.int_in_range(0..=POSITIONS - 1)?,
            step: u.int_in_range(1..=MAX_READ_STEP)?,
            count: u.int_in_range(1..=MAX_READ_MANY)?,
            spare: u.int_in_range(0..=MAX_SPARE_BUFFER)?,
        },
        14..=15 => Operation::TryGetSync {
            section: section(u)?,
            position: position(u)?,
        },
        16 => Operation::Last {
            section: section(u)?,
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
            end: u.int_in_range(0..=POSITIONS * ITEM_SIZE)?,
        },
    })
}

#[derive(Debug)]
struct FuzzInput {
    operations: Vec<Operation>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let stream = stream(u)?;
        let mut u = Unstructured::new(&stream);
        let count = u.int_in_range(MIN_OPERATIONS..=MAX_OPERATIONS)?;
        let operations = (0..count)
            .map(|_| operation(&mut u))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { operations })
    }
}

/// The documented error of a read the model cannot serve.
#[derive(Debug, PartialEq, Eq)]
enum ReadError {
    Pruned(u64),
    Section(u64),
    Item(u64),
}

fn read_error(error: Error) -> ReadError {
    match error {
        Error::AlreadyPrunedToSection(floor) => ReadError::Pruned(floor),
        Error::SectionOutOfRange(section) => ReadError::Section(section),
        Error::ItemOutOfRange(position) => ReadError::Item(position),
        error => panic!("unexpected read error: {error:?}"),
    }
}

#[derive(Default)]
struct Model {
    /// Items of every section that has a blob, in append order.
    sections: BTreeMap<u64, Vec<u64>>,
    /// Sections below it reject every access until the journal is cleared or reopened.
    floor: u64,
}

impl Model {
    /// The items of `section`, or the error of any read of it.
    fn items(&self, section: u64) -> std::result::Result<&Vec<u64>, ReadError> {
        if section < self.floor {
            return Err(ReadError::Pruned(self.floor));
        }
        self.sections
            .get(&section)
            .ok_or(ReadError::Section(section))
    }

    /// The result of `get(section, position)`.
    fn get(&self, section: u64, position: u64) -> std::result::Result<u64, ReadError> {
        let items = self.items(section)?;
        usize::try_from(position)
            .ok()
            .and_then(|index| items.get(index).copied())
            .ok_or(ReadError::Item(position))
    }

    /// The result of `last(section)`.
    fn last(&self, section: u64) -> std::result::Result<Option<u64>, ReadError> {
        Ok(self.items(section)?.last().copied())
    }

    /// A section that holds items, chosen by `choice` among those that do.
    fn readable(&self, choice: u64) -> Option<(u64, &Vec<u64>)> {
        let readable: Vec<_> = self
            .sections
            .iter()
            .filter(|(_, items)| !items.is_empty())
            .collect();
        if readable.is_empty() {
            return None;
        }
        let (&section, items) =
            readable[usize::try_from(choice).expect("small section") % readable.len()];
        Some((section, items))
    }

    fn len(&self, section: u64) -> u64 {
        self.sections
            .get(&section)
            .map_or(0, |items| items.len() as u64)
    }
}

/// A selection must yield `expected`, in order.
fn check_selection(selection: impl Sections, expected: &[u64]) {
    assert!(
        selection.sections().eq(expected.iter().copied()),
        "a selection yields other sections than {expected:?}"
    );
}

fn config() -> Config {
    Config {
        partition: PARTITION.into(),
        page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
        write_buffer: NZUsize!(WRITE_BUFFER),
        replay_buffer: NZUsize!(REPLAY_BUFFER),
    }
}

fn next_context(context: &deterministic::Context, opens: &mut usize) -> deterministic::Context {
    *opens += 1;
    context.child("journal").with_attribute("instance", *opens)
}

/// Open the journal with the model's lengths as validation floors. The replay must yield the
/// model's items.
async fn open(context: &deterministic::Context, opens: &mut usize, model: &Model) -> Journal {
    let floors: BTreeMap<u64, u64> = model
        .sections
        .iter()
        .map(|(&section, items)| (section, items.len() as u64))
        .collect();
    let mut recovery = Journal::preflight_floors(
        next_context(context, opens),
        config(),
        &floors,
        ReadOptions::default(),
    )
    .await
    .expect("preflight failed");
    let mut replayed: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    while let Some(result) = recovery.next().await {
        let (section, position, item) = result.expect("replay failed");
        let items = replayed.entry(section).or_default();
        assert_eq!(
            position,
            items.len() as u64,
            "replay skipped a position in section {section}"
        );
        items.push(item);
    }
    let expected: BTreeMap<u64, Vec<u64>> = model
        .sections
        .iter()
        .filter(|(_, items)| !items.is_empty())
        .map(|(&section, items)| (section, items.clone()))
        .collect();
    assert_eq!(replayed, expected, "replay diverges from the model");
    recovery.finish().await.expect("finish failed")
}

/// Compare every section of the journal with the model.
async fn check(journal: &Journal, model: &Model) {
    assert_eq!(
        journal.sections().collect::<Vec<_>>(),
        model.sections.keys().copied().collect::<Vec<_>>(),
        "sections diverge from the model"
    );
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
            assert_eq!(
                journal.get(section, 0).await.map_err(read_error),
                model.get(section, 0),
                "read of pruned section {section} was not refused"
            );
            check_last(journal, model, section).await;
            continue;
        }
        let len = model.len(section);
        assert_eq!(
            journal.section_len(section).expect("section_len failed"),
            len,
            "wrong length of section {section}"
        );
        assert_eq!(
            journal.size(section).expect("size failed"),
            len * ITEM_SIZE,
            "wrong size of section {section}"
        );
        for position in 0..len {
            assert_eq!(
                journal.get(section, position).await.expect("get failed"),
                model.get(section, position).unwrap(),
                "wrong item at {position} of section {section}"
            );
        }
        assert_eq!(
            journal.get(section, len).await.map_err(read_error),
            model.get(section, len),
            "a read past the end of section {section} did not return the documented error"
        );
        check_last(journal, model, section).await;
    }
}

async fn check_last(journal: &Journal, model: &Model, section: u64) {
    assert_eq!(
        journal.last(section).await.map_err(read_error),
        model.last(section),
        "last diverges from the model in section {section}"
    );
}

fn fuzz(input: FuzzInput) {
    deterministic::Runner::default().start(|context| async move {
        let mut opens = 0;
        let mut model = Model::default();
        let mut journal = open(&context, &mut opens, &model).await;

        for operation in input.operations {
            match operation {
                Operation::Append { section, value } => {
                    // A pruned section rejects appends and the error destroys the handle.
                    let section = section.max(model.floor);
                    let position;
                    (journal, position) = journal
                        .append(section, &value)
                        .await
                        .expect("append failed");
                    assert_eq!(position, model.len(section), "append at a wrong position");
                    model.sections.entry(section).or_default().push(value);
                    assert_eq!(
                        journal.section_len(section).expect("section_len failed"),
                        model.len(section)
                    );
                }

                Operation::Get { section, position } => {
                    assert_eq!(
                        journal.get(section, position).await.map_err(read_error),
                        model.get(section, position),
                        "get diverges from the model"
                    );
                }

                Operation::GetMany {
                    section,
                    start,
                    step,
                    count,
                    spare,
                } => {
                    let Some((section, items)) = model.readable(section) else {
                        continue;
                    };
                    let len = items.len() as u64;
                    let positions: Vec<u64> = (0..count)
                        .map(|index| start % len + index * step)
                        .take_while(|&position| position < len)
                        .collect();
                    let expected: Vec<u64> = positions
                        .iter()
                        .map(|&position| items[position as usize])
                        .collect();
                    let mut buf = vec![0; positions.len() * Journal::CHUNK_SIZE + spare];
                    let (read, hits) = journal
                        .get_many(section, &positions, &mut buf)
                        .await
                        .expect("get_many failed");
                    assert_eq!(read, expected, "get_many diverges from the model");
                    assert!(hits <= positions.len(), "more cache hits than reads");
                }

                Operation::TryGetSync { section, position } => {
                    let hit = journal.try_get_sync(section, position);
                    match model.get(section, position).ok() {
                        Some(item) => assert!(
                            hit.is_none_or(|hit| hit == item),
                            "try_get_sync diverges from the model"
                        ),
                        None => assert_eq!(
                            hit, None,
                            "try_get_sync returned an item the model does not hold"
                        ),
                    }
                }

                Operation::Last { section } => {
                    check_last(&journal, &model, section).await;
                }

                Operation::Sync { section } => {
                    let section = section.max(model.floor);
                    // Select the section and the newest one. The section's length picks the
                    // form of the selection, and every form must select the same sections.
                    let newest = model
                        .sections
                        .keys()
                        .next_back()
                        .copied()
                        .unwrap_or(section);
                    let expected = vec![section, newest];
                    let array = [section, newest];
                    journal = match model.len(section) % SELECTION_FORMS {
                        0 => {
                            check_selection(array, &expected);
                            journal.sync(array).await
                        }
                        1 => {
                            let borrowed = &array;
                            check_selection(borrowed, &expected);
                            journal.sync(borrowed).await
                        }
                        2 => {
                            let slice = array.as_slice();
                            check_selection(slice, &expected);
                            journal.sync(slice).await
                        }
                        _ => {
                            check_selection(array.to_vec(), &expected);
                            journal.sync(array.to_vec()).await
                        }
                    }
                    .expect("sync failed");
                    for section in expected {
                        assert_eq!(
                            journal.section_len(section).expect("section_len failed"),
                            model.len(section)
                        );
                    }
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
                        journal.section_len(section).expect("section_len failed"),
                        model.len(section)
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
                    journal = open(&context, &mut opens, &model).await;
                    check(&journal, &model).await;
                }

                Operation::ReopenAtMost { section, end } => {
                    journal = journal.sync_all().await.expect("sync_all failed");
                    drop(journal);
                    journal = Journal::init_at_most(
                        next_context(&context, &mut opens),
                        config(),
                        section,
                        end,
                    )
                    .await
                    .expect("init_at_most failed");

                    // Later sections are removed, and `section` keeps the whole items below `end`.
                    model.floor = 0;
                    model.sections.retain(|&stored, _| stored <= section);
                    if let Some(items) = model.sections.get_mut(&section) {
                        items.truncate(usize::try_from(end / ITEM_SIZE).expect("small bound"));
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

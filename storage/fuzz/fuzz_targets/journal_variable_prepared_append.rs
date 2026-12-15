#![no_main]

//! Prepared appends of the contiguous variable journal against a plain model.
//!
//! The model holds every appended item by position, the first readable position, and the first
//! position the journal still stores. Items
//! reach the journal through `append`, `append_many`, and `prepare_append` followed by
//! `append_prepared`, and each append is checked against the model: the returned position, the
//! size, and the items read back. An empty prepared append must be refused and must leave the
//! stored journal unchanged. A read the model cannot serve must return the documented error for
//! that position. A prune must leave the readable start exactly at the requested position,
//! clamped to the bounds, and the retained start the model derives from whole sections.
//!
//! The journal is synced before it is reopened, so the model needs no crash semantics. A reopened
//! journal starts at the retained start, so it exposes again the retained items below the last
//! prune position, and those items must be the ones appended there.

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_codec::RangeCfg;
use commonware_runtime::{Runner, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::journal::{
    Error,
    contiguous::{
        Contiguous, Many, Mutable,
        variable::{Config, Journal as VariableJournal},
    },
};
use commonware_storage_fuzz::stream;
use commonware_utils::{NZU16, NZU64, NZUsize};
use libfuzzer_sys::fuzz_target;
use std::num::{NonZeroU16, NonZeroU64};

type Journal = VariableJournal<deterministic::Context, Vec<u8>>;

const PARTITION: &str = "variable-prepared-append";

/// Smaller than a batch, so batches span sections.
const ITEMS_PER_SECTION: NonZeroU64 = NZU64!(3);

/// Smaller than the largest item, so items straddle pages.
const PAGE_SIZE: NonZeroU16 = NZU16!(32);
const PAGE_CACHE_SIZE: usize = 2;
const WRITE_BUFFER: usize = 64;
const REPLAY_BUFFER: usize = 64;
const COMPRESSION_LEVEL: u8 = 3;
const MAX_ITEM_LEN: usize = 40;
const MAX_BATCH: usize = 5;

/// Positions a read names. The journal rarely holds more items.
const POSITIONS: u64 = 48;
const MIN_OPERATIONS: usize = 8;
const MAX_OPERATIONS: usize = 48;

#[derive(Clone, Debug)]
enum Operation {
    Append {
        item: Vec<u8>,
    },
    AppendMany {
        items: Vec<Vec<u8>>,
    },
    /// Prepare `items`, split into two slices at `split`, then append the prepared buffer.
    /// An empty batch must be refused.
    AppendPrepared {
        items: Vec<Vec<u8>>,
        split: usize,
    },
    Read {
        position: u64,
    },
    TryReadSync {
        position: u64,
    },
    Sync,
    StartSync,
    Prune {
        min: u64,
    },
    Reopen,
}

fn item(u: &mut Unstructured<'_>) -> Result<Vec<u8>> {
    Ok(vec![u.arbitrary()?; u.int_in_range(0..=MAX_ITEM_LEN)?])
}

fn items(u: &mut Unstructured<'_>, min: usize) -> Result<Vec<Vec<u8>>> {
    (0..u.int_in_range(min..=MAX_BATCH)?)
        .map(|_| item(u))
        .collect()
}

fn operation(u: &mut Unstructured<'_>) -> Result<Operation> {
    Ok(match u.int_in_range(0..=15u8)? {
        0..=1 => Operation::Append { item: item(u)? },
        2..=3 => Operation::AppendMany {
            items: items(u, 1)?,
        },
        4..=8 => Operation::AppendPrepared {
            items: items(u, 0)?,
            split: u.int_in_range(0..=MAX_BATCH)?,
        },
        9..=10 => Operation::Read {
            position: u.int_in_range(0..=POSITIONS)?,
        },
        11..=12 => Operation::TryReadSync {
            position: u.int_in_range(0..=POSITIONS)?,
        },
        13 => Operation::Sync,
        14 => Operation::StartSync,
        _ => {
            if u.int_in_range(0..=1u8)? == 0 {
                Operation::Prune {
                    min: u.int_in_range(0..=POSITIONS)?,
                }
            } else {
                Operation::Reopen
            }
        }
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

/// The documented error of a read outside the retained items.
#[derive(Debug, PartialEq, Eq)]
enum ReadError {
    OutOfRange(u64),
    Pruned(u64),
}

fn read_error(error: Error) -> ReadError {
    match error {
        Error::ItemOutOfRange(position) => ReadError::OutOfRange(position),
        Error::ItemPruned(position) => ReadError::Pruned(position),
        error => panic!("unexpected read error: {error:?}"),
    }
}

#[derive(Default)]
struct Model {
    /// Every appended item, by position.
    items: Vec<Vec<u8>>,
    /// The first readable position.
    start: u64,
    /// The first position the journal still stores, at most `start`.
    retained: u64,
}

impl Model {
    fn size(&self) -> u64 {
        self.items.len() as u64
    }

    /// The result of reading `position`.
    fn read(&self, position: u64) -> std::result::Result<&Vec<u8>, ReadError> {
        if position >= self.size() {
            return Err(ReadError::OutOfRange(position));
        }
        if position < self.start {
            return Err(ReadError::Pruned(position));
        }
        Ok(&self.items[usize::try_from(position).expect("position below the size")])
    }

    /// The retained start that `prune(min)` leaves. Pruning removes whole sections and never the
    /// section that holds the next position.
    fn prune_target(&self, min: u64) -> u64 {
        let section = (min / ITEMS_PER_SECTION).min(self.size() / ITEMS_PER_SECTION);
        (section * ITEMS_PER_SECTION.get()).max(self.retained)
    }
}

fn config(compression: Option<u8>) -> Config<(RangeCfg<usize>, ())> {
    Config {
        partition: PARTITION.into(),
        items_per_section: ITEMS_PER_SECTION,
        compression,
        codec_config: ((0..=MAX_ITEM_LEN).into(), ()),
        page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
        write_buffer: NZUsize!(WRITE_BUFFER),
        replay_buffer: NZUsize!(REPLAY_BUFFER),
    }
}

async fn open(
    context: &deterministic::Context,
    opens: &mut usize,
    compression: Option<u8>,
) -> Journal {
    *opens += 1;
    Journal::init(
        context.child("journal").with_attribute("instance", *opens),
        config(compression),
    )
    .await
    .expect("init failed")
}

/// A synced journal reopens at its retained start, so it exposes again the retained items below
/// the last prune position.
fn reopened(journal: &Journal, model: &mut Model) {
    assert_eq!(
        journal.bounds().start,
        model.retained,
        "a reopened journal did not start at the retained start"
    );
    model.start = model.retained;
}

/// Compare the bounds and every retained item of the journal with the model.
async fn check(journal: &Journal, model: &Model) {
    assert_eq!(journal.size(), model.size(), "wrong size");
    assert_eq!(
        journal.bounds(),
        model.start..model.size(),
        "bounds diverge from the model"
    );
    for position in model.start..model.size() {
        assert_eq!(
            &journal.read(position).await.expect("read failed"),
            model.read(position).unwrap(),
            "wrong item at {position}"
        );
    }
    assert_eq!(
        journal.read(model.size()).await.map_err(read_error),
        Err(ReadError::OutOfRange(model.size())),
        "a read past the end did not return the documented error"
    );
    if let Some(position) = model.start.checked_sub(1) {
        assert_eq!(
            journal.read(position).await.map_err(read_error),
            Err(ReadError::Pruned(position)),
            "a read below the start did not return the documented error"
        );
    }
}

/// Check an append of `items` that returned `last` as the position of its last item.
async fn check_append(journal: &Journal, model: &mut Model, items: Vec<Vec<u8>>, last: u64) {
    let first = model.size();
    model.items.extend(items);
    assert_eq!(last + 1, model.size(), "append returned a wrong position");
    assert_eq!(journal.size(), model.size(), "append left a wrong size");
    for position in first..model.size() {
        assert_eq!(
            &journal.read(position).await.expect("read failed"),
            model.read(position).unwrap(),
            "appended item reads back wrong at {position}"
        );
    }
}

fn fuzz(input: FuzzInput) {
    let compression = input.compression;
    deterministic::Runner::default().start(|context| async move {
        let mut opens = 0;
        let mut model = Model::default();
        let mut journal = open(&context, &mut opens, compression).await;

        for operation in input.operations {
            match operation {
                Operation::Append { item } => {
                    let position;
                    (journal, position) = journal.append(&item).await.expect("append failed");
                    check_append(&journal, &mut model, vec![item], position).await;
                }

                Operation::AppendMany { items } => {
                    let last;
                    (journal, last) = journal
                        .append_many(Many::Flat(&items))
                        .await
                        .expect("append_many failed");
                    check_append(&journal, &mut model, items, last).await;
                }

                Operation::AppendPrepared { items, split } => {
                    let (head, tail) = items.split_at(split.min(items.len()));
                    let prepared = journal
                        .prepare_append(Many::Nested(&[head, tail]))
                        .expect("prepare_append failed");
                    if items.is_empty() {
                        // The refusal consumes the handle, so sync first and reopen after it:
                        // the stored journal must be unchanged.
                        journal = journal.sync().await.expect("sync failed");
                        let result = journal.append_prepared(prepared).await;
                        assert!(
                            matches!(result, Err(Error::EmptyAppend)),
                            "an empty prepared append was not refused"
                        );
                        journal = open(&context, &mut opens, compression).await;
                        reopened(&journal, &mut model);
                        check(&journal, &model).await;
                        continue;
                    }
                    let last;
                    (journal, last) = journal
                        .append_prepared(prepared)
                        .await
                        .expect("append_prepared failed");
                    check_append(&journal, &mut model, items, last).await;
                }

                Operation::Read { position } => {
                    assert_eq!(
                        journal.read(position).await.map_err(read_error),
                        model.read(position).cloned(),
                        "read diverges from the model"
                    );
                }

                Operation::TryReadSync { position } => {
                    let hit = journal.try_read_sync(position);
                    match model.read(position).ok() {
                        Some(item) => assert!(
                            hit.is_none_or(|hit| &hit == item),
                            "try_read_sync diverges from the model"
                        ),
                        None => assert_eq!(
                            hit, None,
                            "try_read_sync returned an item the model does not hold"
                        ),
                    }
                }

                Operation::Sync => {
                    journal = journal.sync().await.expect("sync failed");
                    assert_eq!(journal.size(), model.size());
                }

                Operation::StartSync => {
                    let handle;
                    (journal, handle) = Mutable::start_sync(journal)
                        .await
                        .expect("start_sync failed");
                    handle.await.expect("background sync failed");
                    assert_eq!(journal.size(), model.size());
                }

                Operation::Prune { min } => {
                    let retained = model.prune_target(min);
                    assert_eq!(
                        journal.prune_target(min),
                        retained,
                        "prune_target diverges from the model"
                    );
                    let start = min.clamp(model.start, model.size());
                    let pruned;
                    (journal, pruned) = journal.prune(min).await.expect("prune failed");
                    assert_eq!(
                        journal.bounds(),
                        start..model.size(),
                        "prune left wrong bounds"
                    );
                    assert_eq!(
                        pruned,
                        retained > model.retained,
                        "prune reported a wrong outcome"
                    );
                    model.start = start;
                    model.retained = retained;
                    check(&journal, &model).await;
                }

                Operation::Reopen => {
                    journal = journal.sync().await.expect("sync failed");
                    drop(journal);
                    journal = open(&context, &mut opens, compression).await;
                    reopened(&journal, &mut model);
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

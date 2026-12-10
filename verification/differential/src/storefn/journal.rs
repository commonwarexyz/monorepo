//! The fixed journal of the storage crate (`storage/src/journal/contiguous/fixed.rs`) on the
//! deterministic runtime, through its public API, with `u64` items.
//!
//! Run 0, in Rust only, builds a journal with appends, syncs, commits and prunes, then may cut
//! its newest blob short, change a byte of it, remove it, add a blob past it, or remove the
//! checkpoint. Run 1 calls `Journal::init`, which recovers the journal (open, repair, publish),
//! then takes steps: sync, commit, start_sync and the await of its handle. A case may crash or
//! fail a request as the other cases do (`record.rs`). Run 2, after a crash, calls
//! `Journal::init` again.
//!
//! ```text
//!  step jinit <items per blob> <page size> <write buffer> <replay buffer>
//!                                       Journal::init: result ok <pruning boundary> <size>
//!  step jsync | jcommit | jstart_sync   Journal::sync, Journal::commit, Journal::start_sync
//!  step jinit_at_size <...> <size>      Journal::init_at_size in place of Journal::init
//!  step jappend <x> | jappend_many <x>..
//!                                       Journal::append, Journal::append_many: position
//!  step jprune <min>                    Journal::prune: whether it pruned
//!  step jsnapshot                       Journal::snapshot: the bounds of the reader, dropped
//! ```
//!
//! An append that would complete a page of the tip or fill a blob is not drawn: the page cache it
//! reaches is not generated (README, "Async storage functions").

use super::{awaited, errors, record::Log};
use commonware_runtime::{
    Blob as _, Handle, Storage as _, Supervisor as _, WriteOptions, buffer::paged::CacheRef,
    deterministic,
};
use commonware_storage::journal::{
    Error,
    contiguous::{
        Contiguous as _, Many,
        fixed::{Config, Journal},
    },
};
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};

/// The partition prefix of the journal, and the partitions it uses: legacy blobs, blobs and the
/// checkpoint.
pub(super) const PREFIX: &str = "j";
pub(super) const PARTITIONS: [&str; 3] = ["j", "j-blobs", "j-metadata"];

/// Pages of the page cache that each run opens its journal with (`Async.cachePages` of the Lean
/// side).
const CACHE_PAGES: usize = 4;

/// One journal case: its configuration, how run 0 builds it, and the seed of the steps.
pub(crate) struct JournalCase {
    page_size: u16,
    items_per_blob: u64,
    write_buffer: usize,
    replay_buffer: usize,
    session: Vec<Op>,
    tamper: Tamper,
    seed: u64,
    /// The open and the steps of a chain of the crash search: an `init_at_size` target or none
    /// for `init`. None draws them.
    script: Option<(Option<u64>, Vec<JStep>)>,
    /// Whether a drawn append may complete the page of the tip or fill the blob. Its flush then
    /// puts full pages in the page cache, and a full blob is sealed. No step reads an item.
    fill: bool,
}

impl JournalCase {
    /// The case of a chain of the crash search: its configuration and session, from a disk that
    /// run 0 writes whole.
    pub(crate) fn scripted(
        config: (u64, u16, usize, usize),
        open_at: Option<u64>,
        steps: Vec<JStep>,
    ) -> Self {
        Self {
            page_size: config.1,
            items_per_blob: config.0,
            write_buffer: config.2,
            replay_buffer: config.3,
            session: Vec::new(),
            tamper: Tamper::None,
            seed: 0,
            script: Some((open_at, steps)),
            fill: false,
        }
    }
}

/// An operation of the session of run 0.
#[derive(Clone, Copy)]
enum Op {
    Append(u64),
    Sync,
    Commit,
    Prune(u64),
}

/// A change of the disk after the session of run 0.
#[derive(Clone, Copy)]
enum Tamper {
    None,
    /// Cut this many bytes off the newest blob.
    Cut(usize),
    /// Flip the bits of the byte at this position from the end of the newest blob.
    Flip(usize, u8),
    /// Remove the newest blob.
    Drop,
    /// Add a blob of this many bytes past the newest one.
    Past(usize),
    /// Remove the checkpoint.
    Checkpoint,
}

/// A random case.
pub(super) fn journal_case(rng: &mut TestRng) -> JournalCase {
    let page_size = rng.random_range(8..40u16);
    let session = (0..rng.random_range(0..24usize))
        .map(|_| match rng.random_range(0..10u32) {
            0..6 => Op::Append(rng.random()),
            6 | 7 => Op::Sync,
            8 => Op::Commit,
            _ => Op::Prune(rng.random_range(0..12)),
        })
        .collect();
    let tamper = match rng.random_range(0..10u32) {
        0 => Tamper::Cut(rng.random_range(1..60)),
        1 => Tamper::Flip(rng.random_range(0..60), rng.random_range(1..=255u8)),
        2 => Tamper::Drop,
        3 => Tamper::Past(rng.random_range(0..60)),
        4 => Tamper::Checkpoint,
        _ => Tamper::None,
    };
    JournalCase {
        page_size,
        items_per_blob: rng.random_range(1..5),
        write_buffer: rng.random_range(1..200),
        replay_buffer: rng.random_range(1..200),
        session,
        tamper,
        seed: rng.random(),
        script: None,
        fill: false,
    }
}

/// The configuration of a case.
fn config(case: &JournalCase) -> Config {
    let page_size = NonZeroU16::new(case.page_size).expect("page size");
    Config {
        partition: PREFIX.into(),
        items_per_blob: NonZeroU64::new(case.items_per_blob).expect("items per blob"),
        page_cache: CacheRef::new(page_size, NonZeroUsize::new(CACHE_PAGES).expect("pages")),
        write_buffer: NonZeroUsize::new(case.write_buffer).expect("write buffer"),
        replay_buffer: NonZeroUsize::new(case.replay_buffer).expect("replay buffer"),
    }
}

/// Run 0: the session, then the change of the disk.
pub(super) async fn setup(ctx: deterministic::Context, case: &JournalCase) {
    let mut j = Journal::<_, u64>::init(ctx.child("journal"), config(case))
        .await
        .expect("init in setup");
    for op in &case.session {
        j = match *op {
            Op::Append(x) => j.append(&x).await.expect("append in setup").0,
            Op::Sync => j.sync().await.expect("sync in setup"),
            Op::Commit => j.commit().await.expect("commit in setup"),
            Op::Prune(n) => {
                let min = j.size().saturating_sub(n);
                j.prune(min).await.expect("prune in setup").0
            }
        };
    }
    drop(j);
    let blobs = PARTITIONS[1];
    let newest = ctx.scan(blobs).await.ok().and_then(|n| n.into_iter().max());
    match (case.tamper, newest) {
        (Tamper::None, _) => {}
        (Tamper::Checkpoint, _) => {
            let _ = ctx.remove(PARTITIONS[2], None).await;
        }
        (Tamper::Drop, Some(name)) => {
            ctx.remove(blobs, Some(&name))
                .await
                .expect("remove in setup");
        }
        (Tamper::Past(n), Some(name)) => {
            let index = u64::from_be_bytes(name.as_slice().try_into().expect("blob index"));
            let past = (index + 1).to_be_bytes();
            let (blob, _) = ctx.open(blobs, &past).await.expect("open in setup");
            if n > 0 {
                let bytes: Vec<u8> = (0..n).map(|i| (i * 29 + 7) as u8).collect();
                blob.write_at(0, bytes, WriteOptions::SYNC)
                    .await
                    .expect("write in setup");
            }
        }
        (Tamper::Cut(n), Some(name)) | (Tamper::Flip(n, _), Some(name)) => {
            let Some(mut bytes) = ctx.logical_blob(blobs, &name) else {
                return;
            };
            if bytes.is_empty() {
                return;
            }
            match case.tamper {
                Tamper::Cut(_) => bytes.truncate(bytes.len().saturating_sub(n)),
                Tamper::Flip(_, mask) => {
                    let i = bytes.len() - 1 - n % bytes.len();
                    bytes[i] ^= mask;
                }
                _ => {}
            }
            let (blob, _) = ctx.open(blobs, &name).await.expect("reopen in setup");
            blob.resize(bytes.len() as u64)
                .await
                .expect("resize in setup");
            if !bytes.is_empty() {
                blob.write_at(0, bytes, WriteOptions::SYNC)
                    .await
                    .expect("write in setup");
            }
            blob.sync().await.expect("sync in setup");
        }
        _ => {}
    }
}

/// The result line of a call that returns the journal: its pruning boundary and its size.
fn result<E: commonware_storage::Context>(r: &Result<Journal<E, u64>, Error>) -> String {
    match r {
        Ok(j) => format!("result ok {} {}", j.pruning_boundary(), j.size()),
        Err(e) => format!("result err {}", errors::journal(e)),
    }
}

/// Open the journal in a pruned state at `size`: the step `jinit_at_size`.
async fn init_at_size<E: commonware_storage::Context>(
    ctx: E,
    log: &Log,
    case: &JournalCase,
    size: u64,
) -> Option<Journal<E, u64>> {
    log.push(format!(
        "step jinit_at_size {} {} {} {} {size}",
        case.items_per_blob, case.page_size, case.write_buffer, case.replay_buffer
    ));
    let r = Journal::<E, u64>::init_at_size(ctx, config(case), size).await;
    log.push(result(&r));
    r.ok()
}

/// A random case whose drawn appends may complete pages and fill blobs (`JournalCase::fill`).
pub(super) fn filling_case(rng: &mut TestRng) -> JournalCase {
    JournalCase {
        fill: true,
        ..journal_case(rng)
    }
}

/// How many items can be appended without completing the page of the tip or filling the blob, or
/// for a page-filling case any number.
fn room<E: commonware_storage::Context>(j: &Journal<E, u64>, case: &JournalCase) -> u64 {
    if case.fill {
        return u64::MAX;
    }
    let in_blob = j.size() % case.items_per_blob;
    let ps = u64::from(case.page_size);
    let page_end = (in_blob * 8 / ps + 1) * ps;
    let by_page = (page_end - in_blob * 8).saturating_sub(1) / 8;
    let by_blob = case.items_per_blob - in_blob - 1;
    by_page.min(by_blob)
}

/// Open the journal: the step `jinit`.
async fn init<E: commonware_storage::Context>(
    ctx: E,
    log: &Log,
    case: &JournalCase,
) -> Option<Journal<E, u64>> {
    log.push(format!(
        "step jinit {} {} {} {}",
        case.items_per_blob, case.page_size, case.write_buffer, case.replay_buffer
    ));
    let r = Journal::<E, u64>::init(ctx, config(case)).await;
    log.push(result(&r));
    r.ok()
}

/// One step of run 1 after the open.
#[derive(Clone, Debug)]
pub(crate) enum JStep {
    Append(u64),
    AppendMany(Vec<u64>),
    Sync,
    Commit,
    /// `prune` to the size less this many items.
    Prune(u64),
    StartSync,
    /// The await of the handle of the last started sync.
    Await,
    Snapshot,
}

/// A step drawn from the state of the journal: an append only while `room` allows it. No
/// `append_many` is drawn, so the random cases keep the stream that every mutant catch rests on:
/// cases at the end of the async cases call it (`write_async_cases`).
fn draw<E: commonware_storage::Context>(
    rng: &mut TestRng,
    j: &Journal<E, u64>,
    case: &JournalCase,
    started: bool,
) -> JStep {
    let room = room(j, case);
    match rng.random_range(0..9u32) {
        0 => JStep::Sync,
        1 => JStep::Commit,
        2 if !started => JStep::StartSync,
        4 | 5 if room > 0 => JStep::Append(rng.random()),
        6 => JStep::Prune(rng.random_range(0..6)),
        7 => JStep::Snapshot,
        _ => JStep::Await,
    }
}

/// The result line of a step that returns the journal and a value.
fn with<E: commonware_storage::Context, T: std::fmt::Display>(
    r: &Result<(Journal<E, u64>, T), Error>,
) -> String {
    match r {
        Ok((j, x)) => format!("result ok {} {} {x}", j.pruning_boundary(), j.size()),
        Err(e) => format!("result err {}", errors::journal(e)),
    }
}

/// Take one step.
async fn step<E: commonware_storage::Context>(
    s: JStep,
    cur: Journal<E, u64>,
    log: &Log,
    handle: &mut Option<Handle<()>>,
) -> Option<Journal<E, u64>> {
    match s {
        JStep::Sync => {
            log.push("step jsync".into());
            let r = cur.sync().await;
            log.push(result(&r));
            r.ok()
        }
        JStep::Commit => {
            log.push("step jcommit".into());
            let r = cur.commit().await;
            log.push(result(&r));
            r.ok()
        }
        JStep::StartSync => {
            log.push("step jstart_sync".into());
            match cur.start_sync().await {
                Ok((cur, h)) => {
                    log.push(format!(
                        "result ok {} {}",
                        cur.pruning_boundary(),
                        cur.size()
                    ));
                    *handle = Some(h);
                    Some(cur)
                }
                Err(e) => {
                    log.push(format!("result err {}", errors::journal(&e)));
                    None
                }
            }
        }
        JStep::Append(x) => {
            log.push(format!("step jappend {x}"));
            let r = cur.append(&x).await;
            log.push(with(&r));
            r.ok().map(|(j, _)| j)
        }
        JStep::AppendMany(xs) => {
            let shown = xs.iter().fold(String::new(), |s, x| format!("{s} {x}"));
            log.push(format!("step jappend_many{shown}"));
            let r = cur.append_many(Many::Flat(&xs)).await;
            log.push(with(&r));
            r.ok().map(|(j, _)| j)
        }
        JStep::Prune(back) => {
            let min = cur.size().saturating_sub(back);
            log.push(format!("step jprune {min}"));
            let r = cur.prune(min).await;
            log.push(with(&r));
            r.ok().map(|(j, _)| j)
        }
        JStep::Snapshot => {
            log.push("step jsnapshot".into());
            match cur.snapshot().await {
                Ok((j, reader)) => {
                    let b = reader.bounds();
                    drop(reader);
                    log.push(format!(
                        "result ok {} {} {} {}",
                        j.pruning_boundary(),
                        j.size(),
                        b.start,
                        b.end
                    ));
                    Some(j)
                }
                Err(e) => {
                    log.push(format!("result err {}", errors::journal(&e)));
                    None
                }
            }
        }
        JStep::Await => {
            if let Some(h) = handle.take() {
                log.push("step await".into());
                log.push(awaited(h.await));
            }
            Some(cur)
        }
    }
}

/// Run 1: the open (`Journal::init`, or `init_at_size`) and the steps after it, those of the
/// script of a chain of the crash search or drawn from the state. A started sync is awaited at
/// its `await` step, or at the end.
pub(super) async fn run<E: commonware_storage::Context>(
    ctx: E,
    log: &Log,
    case: &JournalCase,
) -> Option<Journal<E, u64>> {
    let mut rng = TestRng::new(case.seed);
    let mut j = match &case.script {
        Some((Some(size), _)) => init_at_size(ctx, log, case, *size).await,
        Some((None, _)) => init(ctx, log, case).await,
        None if rng.random_range(0..4u32) == 0 => {
            let size = rng.random_range(0..3u64) * case.items_per_blob + rng.random_range(0..2u64);
            init_at_size(ctx, log, case, size).await
        }
        None => init(ctx, log, case).await,
    };
    let mut handle: Option<Handle<()>> = None;
    let n = match &case.script {
        Some((_, steps)) => steps.len(),
        None => rng.random_range(0..8usize),
    };
    for i in 0..n {
        let Some(cur) = j.take() else { break };
        log.step(i);
        let s = match &case.script {
            Some((_, steps)) => steps[i].clone(),
            None => draw(&mut rng, &cur, case, handle.is_some()),
        };
        j = step(s, cur, log, &mut handle).await;
    }
    if let Some(h) = handle.take() {
        log.push("step await".into());
        log.push(awaited(h.await));
    }
    j
}

/// Run 2, after the crash: the recovery alone.
pub(super) async fn recover<E: commonware_storage::Context>(
    ctx: E,
    log: &Log,
    case: &JournalCase,
) -> Option<Journal<E, u64>> {
    init(ctx, log, case).await
}

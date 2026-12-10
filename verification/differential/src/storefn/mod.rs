//! Async storage functions of the production crates on the deterministic runtime.
//!
//! The functions are `Metadata::init` (`metadata_init`), `Metadata::init` followed by rounds of
//! `Metadata::put` and `Metadata::sync` (`metadata_sync`), `Metadata::init` followed by the
//! store's other operations (`metadata_api`: get, get_mut, remove, clear, keys, put_sync, sync,
//! upsert, upsert_sync, start_sync and the await of its handle, destroy), and `Checkpoint::open`
//! of the journal
//! (`checkpoint_open`), and `Checkpoint::open` followed by the checkpoint's other operations
//! (`checkpoint_api`: the three entries, persist, stage_clear, finish_clear, sync,
//! lower_watermark, start_watermark_sync and the await of its handle, destroy), and
//! `Supervisor::child` of a root or a child context followed by `Checkpoint::open` through the
//! child (`checkpoint_child`), all with `u64` keys and `VecU64` values. The paged writer has
//! cases of its own (`paged`, `paged.rs`).
//!
//! One case is two or three runs of one runtime. Run 0 writes the two copies of a metadata store
//! with SYNC writes and drops every handle, then the runtime crashes. Run 1 records the disk it
//! starts from, then calls the function under test through [record::Rec], which records every
//! storage request with its reply, and records each result. Then it records the visible bytes
//! of the handles the result holds, drops the result and records the durable bytes of both
//! copies. Storage faults are off. A random case may name a crash point or a failure
//! (`record.rs`): at a crash point run 1 ends, the storage crashes, and run 2 opens the store,
//! the checkpoint or the blob again. A cut case names a crash point for run 2 as well, and run 3
//! opens the store once more ([CUT_SCRIPT]).
//!
//! ```text
//!  case <n> <function>
//!  disk <partition> <name> <bytes|none>    durable bytes at the start of run 1
//!  part <partition> present|missing
//!  step init | put <key> <value> | sync | open | drop | <api step>
//!  step child root|metadata <label>         the label as a hex token
//!  <request> = <reply>                     each request the step issued, in order
//!  result ok <key> <value>... | err <tokens> | none | some <value> | keys <key>... | panic
//!  vis <name> <bytes>                      after step drop: the handles the result held
//!  dur <partition> <name> <bytes|none>     durable bytes after the drop
//!  crash                                   the run ended at its crash point, the next follows
//!  end
//! ```
//!
//! A panic ends the case at its `result panic` line: the drops that unwinding runs are not
//! recorded, as the Lean model stops at a panic.

pub(crate) mod journal;
mod paged;
mod record;

use crate::{
    driver::{payload, visible},
    hex,
    pure::errors,
};
use commonware_codec::Encode as _;
use commonware_cryptography::Crc32;
use commonware_runtime::{Blob as _, Storage as _, Supervisor as _, WriteOptions, deterministic};
use commonware_storage::metadata::{Config, Error, Metadata};
use commonware_utils::{TestRng, sequence::VecU64};
use futures::future::select;
use rand::RngExt as _;
pub(crate) use record::{CrashPoint, Target};
use record::{Log, Rec};
use std::{
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

/// The partition of the metadata store of `metadata_init` and `metadata_sync`.
const PARTITION: &str = "meta";

/// The partition prefix of `checkpoint_open`, and the partition its store uses.
const PREFIX: &str = "cp";
const CHECKPOINT_PARTITION: &str = "cp-metadata";

/// `Checkpoint` of the journal and its methods, cut from
/// `storage/src/journal/contiguous/checkpoint.rs` by `build.rs`.
mod checkpoint {
    use commonware_runtime::Handle;
    use commonware_storage::{
        Context,
        journal::Error,
        metadata::{Config as MetadataConfig, Metadata},
    };
    use commonware_utils::sequence::VecU64;

    include!(concat!(env!("OUT_DIR"), "/checkpoint.rs"));
    include!(concat!(env!("OUT_DIR"), "/checkpoint_open.rs"));

    impl<E: Context> Checkpoint<E> {
        /// The store the checkpoint keeps.
        pub(super) const fn store(&self) -> &Metadata<E, u64, VecU64> {
            &self.metadata
        }
    }
}

/// The names of the two copies, as `storage/src/metadata/storage.rs` names them.
const NAMES: [&[u8]; 2] = [b"left", b"right"];

/// Set by the panic hook: the log takes no more lines once code under test panicked.
pub(crate) static PANICKED: AtomicBool = AtomicBool::new(false);

/// The function a case calls.
#[derive(Clone, Copy)]
enum Func {
    /// `Metadata::init`.
    Init,
    /// `Metadata::init`, then rounds of `Metadata::put` and `Metadata::sync`.
    Sync,
    /// `Checkpoint::open` of the journal: `Metadata::init` of the partition it names.
    Open,
    /// `Metadata::init`, then a sequence of the store's other operations.
    Api,
    /// `Checkpoint::open`, then a sequence of the checkpoint's other operations.
    CheckpointApi,
    /// `Supervisor::child` of the root context or of a child context, then `Checkpoint::open`
    /// through the child.
    Child,
    /// `Recovery::open` of the paged writer, then its steps (`paged.rs`).
    Paged,
    /// `Journal::init` of the fixed journal, then its steps (`journal.rs`).
    Journal,
}

impl Func {
    /// The name of the case, and the partition of its store.
    const fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Init => ("metadata_init", PARTITION),
            Self::Sync => ("metadata_sync", PARTITION),
            Self::Open => ("checkpoint_open", CHECKPOINT_PARTITION),
            Self::Api => ("metadata_api", PARTITION),
            Self::CheckpointApi => ("checkpoint_api", CHECKPOINT_PARTITION),
            Self::Child => ("checkpoint_child", CHECKPOINT_PARTITION),
            Self::Paged => ("paged", paged::PARTITION),
            Self::Journal => ("journal", journal::PREFIX),
        }
    }

    /// The partitions of the case.
    fn partitions(self) -> Vec<&'static str> {
        match self {
            Self::Journal => journal::PARTITIONS.to_vec(),
            _ => vec![self.names().1],
        }
    }
}

/// The blobs whose bytes a case records: the names its partition holds, or for a journal every
/// blob that a scan of its partitions finds. A scan with faults off draws no randomness.
async fn blobs(ctx: &deterministic::Context, func: Func) -> Vec<(&'static str, Vec<u8>)> {
    let names: &[&[u8]] = match func {
        Func::Paged => &[paged::NAME],
        Func::Journal => {
            let mut out = Vec::new();
            for p in journal::PARTITIONS {
                for n in ctx.scan(p).await.unwrap_or_default() {
                    out.push((p, n));
                }
            }
            out.sort();
            return out;
        }
        _ => &NAMES,
    };
    names.iter().map(|n| (func.names().1, n.to_vec())).collect()
}

/// One case: the bytes of each copy at the start of run 1, the puts before each sync, and the
/// steps of a `metadata_api` case.
struct Case {
    func: Func,
    copies: [Option<Vec<u8>>; 2],
    rounds: Vec<Vec<(u64, u64)>>,
    ops: Vec<ApiOp>,
    cp_ops: Vec<CpOp>,
    /// The label of a `checkpoint_child` case, and whether its parent is the root context.
    label: String,
    root: bool,
    /// A `paged` case.
    paged: Option<paged::PagedCase>,
    /// A `journal` case.
    journal: Option<journal::JournalCase>,
    /// The crash point of each run, from run 1. After a run dies at its crash point, the next
    /// run opens the store, the checkpoint or the blob again.
    crashes: Vec<CrashPoint>,
    /// The read, write or sync of run 1 that fails with an injected error, from 1, if any.
    fail: Option<usize>,
    /// The disk run 0 writes in place of the copies or sessions above: a case of the crash
    /// search (`src/search`).
    disk0: Option<Target>,
    /// The step of run 1, from 0, from whose start the crash point and the failure count. None
    /// counts them from the start of the run.
    arm: Option<usize>,
}

/// A crash point or a failure for a random case, or neither, each a third of the time.
fn schedule(rng: &mut TestRng) -> (Option<usize>, Option<usize>) {
    match rng.random_range(0..3u32) {
        0 => (Some(rng.random_range(1..8usize)), None),
        1 => (None, Some(rng.random_range(1..8usize))),
        _ => (None, None),
    }
}

/// The step of run 1 from which a random case counts its crash point or failure: half the time a
/// step from the first six of a case function with steps, so the crash and the failure also reach
/// the calls after the open.
fn armed(
    rng: &mut TestRng,
    steps: bool,
    crash: Option<usize>,
    fail: Option<usize>,
) -> Option<usize> {
    (steps && (crash.is_some() || fail.is_some()) && rng.random_bool(0.5))
        .then(|| rng.random_range(0..6))
}

/// Labels of the `checkpoint_child` cases: labels the runtime accepts, each way
/// `validate_label` refuses one, and the reserved prefix, which only a root context refuses.
const LABELS: [&str; 18] = [
    "meta",
    "blobs",
    "a",
    "Z9_",
    "x_y",
    "",
    "9a",
    "_a",
    "a-b",
    "a b",
    "a\u{e9}",
    "\u{e9}",
    "runtime",
    "runtime_x",
    "runtimes",
    "runtim",
    "Runtime",
    "rUntime",
];

/// A random label over characters that the checks of `child_label` treat apart.
fn label(rng: &mut TestRng) -> String {
    const CHARS: [char; 12] = [
        'a', 'Z', 'r', 'u', '0', '9', '_', '-', ' ', '\u{e9}', '.', 'm',
    ];
    let mut s = String::new();
    if rng.random_range(0..4) == 0 {
        s.push_str("runtime");
    }
    for _ in 0..rng.random_range(0..6) {
        s.push(CHARS[rng.random_range(0..CHARS.len())]);
    }
    s
}

/// How a copy is made. Every kind meets every other in the fixed cases.
const KINDS: usize = 8;

/// The seed of the random page-filling cases is the seed of the run with these bits flipped: their
/// stream is apart from the stream of the cases before them.
const FILL_STREAM: u64 = 0x6669_6c6c_7061_6765;

/// A version near the edges that matter: zero, small, random and the top of the range.
fn version(rng: &mut TestRng) -> u64 {
    match rng.random_range(0..6u32) {
        0 => 0,
        1 => rng.random_range(1..4u64),
        2 => rng.random::<u64>(),
        3 => u64::MAX - 1,
        4 => u64::MAX,
        _ => rng.random_range(0..16u64),
    }
}

/// A key or value: mostly from a small set, so that puts collide with stored keys.
fn small(rng: &mut TestRng) -> u64 {
    match rng.random_range(0..8u32) {
        0 => u64::MAX,
        1 => rng.random::<u64>(),
        _ => rng.random_range(0..4u64),
    }
}

/// The encoding of a copy with the given version and the given entries, in the given order.
fn encode(version: u64, entries: &[(u64, u64)], tail: &[u8]) -> Vec<u8> {
    let mut b = version.to_be_bytes().to_vec();
    for (k, v) in entries {
        b.extend_from_slice(&k.encode());
        b.extend_from_slice(&VecU64::from(*v).encode());
    }
    b.extend_from_slice(tail);
    let crc = Crc32::checksum(&b);
    b.extend_from_slice(&crc.to_be_bytes());
    b
}

/// Entries for a copy, mostly in key order as the store writes them.
fn entries(rng: &mut TestRng) -> Vec<(u64, u64)> {
    let mut e: Vec<(u64, u64)> = (0..rng.random_range(0..4usize))
        .map(|_| (small(rng), small(rng)))
        .collect();
    if rng.random_bool(0.8) {
        e.sort();
        e.dedup_by_key(|x| x.0);
    }
    e
}

/// One copy of the given kind.
fn copy(rng: &mut TestRng, kind: usize) -> Option<Vec<u8>> {
    let valid = |rng: &mut TestRng| {
        let v = version(rng);
        let e = entries(rng);
        encode(v, &e, &[])
    };
    Some(match kind {
        // No blob.
        0 => return None,
        // An empty blob: a valid empty copy.
        1 => Vec::new(),
        // A valid copy.
        2 | 3 => valid(rng),
        // A valid copy with one byte changed: the checksum fails.
        4 => {
            let mut b = valid(rng);
            let i = rng.random_range(0..b.len());
            b[i] ^= rng.random_range(1..=255u8);
            b
        }
        // Shorter than a version and a checksum.
        5 => {
            let n = rng.random_range(1..12usize);
            payload(rng, n)
        }
        // A valid checksum over bytes that do not decode as entries.
        6 => {
            let v = version(rng);
            let e = entries(rng);
            let n = rng.random_range(1..18usize);
            let tail = payload(rng, n);
            encode(v, &e, &tail)
        }
        // A valid copy cut short.
        _ => {
            let b = valid(rng);
            b[..rng.random_range(12..b.len().max(13))].to_vec()
        }
    })
}

/// The puts before each sync of a sync case.
fn rounds(rng: &mut TestRng) -> Vec<Vec<(u64, u64)>> {
    (0..rng.random_range(1..4usize))
        .map(|_| {
            (0..rng.random_range(0..4usize))
                .map(|_| (small(rng), small(rng)))
                .collect()
        })
        .collect()
}

/// The result line of a store: its entries in key order.
fn stored<E: commonware_storage::Context>(m: &Metadata<E, u64, VecU64>) -> String {
    m.keys().fold("result ok".to_string(), |s, k| {
        let v = u64::from(*m.get(k).expect("listed key"));
        format!("{s} {k} {v}")
    })
}

/// The result line of a call that returns the store.
fn result<E: commonware_storage::Context>(r: &Result<Metadata<E, u64, VecU64>, Error>) -> String {
    match r {
        Ok(m) => stored(m),
        Err(e) => format!("result err {}", errors::metadata(e)),
    }
}

/// One step of a `metadata_api` case after `Metadata::init`.
#[derive(Clone, Copy)]
pub(crate) enum ApiOp {
    Put(u64, u64),
    Get(u64),
    GetMut(u64, u64),
    Remove(u64),
    Clear,
    Keys,
    PutSync(u64, u64),
    /// `upsert` and `upsert_sync` of a key with a closure that adds to the value it finds, the
    /// default value for a new key.
    Upsert(u64, u64),
    UpsertSync(u64, u64),
    /// `retain` of the entries whose key and value differ in parity (true) or agree (false).
    Retain(bool),
    Sync,
    StartSync,
    Await,
    Destroy,
}

/// The steps of a `metadata_api` case. A destroy ends the store, so it comes last when drawn.
fn api_ops(rng: &mut TestRng) -> Vec<ApiOp> {
    let mut ops = Vec::new();
    for _ in 0..rng.random_range(1..10usize) {
        let (k, v) = (small(rng), small(rng));
        ops.push(match rng.random_range(0..29u32) {
            0..4 => ApiOp::Put(k, v),
            4..6 => ApiOp::Get(k),
            6..8 => ApiOp::GetMut(k, v),
            8..10 => ApiOp::Remove(k),
            10 => ApiOp::Clear,
            11 => ApiOp::Keys,
            12..15 => ApiOp::PutSync(k, v),
            15..19 => ApiOp::Sync,
            19 | 20 => ApiOp::StartSync,
            21 | 22 => ApiOp::Await,
            23 | 24 => ApiOp::Upsert(k, v),
            25 => ApiOp::UpsertSync(k, v),
            26 | 27 => ApiOp::Retain(rng.random_bool(0.5)),
            _ => {
                ops.push(ApiOp::Destroy);
                break;
            }
        });
    }
    ops
}

/// The steps of the fixed `metadata_api` cases: each operation, a change through `get_mut` and a
/// removal each followed by two syncs (the second writes the other copy), a sync started under
/// a put and awaited later, an upsert of a stored and of a new key, a retain, and a destroy.
const SCRIPT: [ApiOp; 20] = [
    ApiOp::Put(1, 7),
    ApiOp::Put(2, 9),
    ApiOp::Sync,
    ApiOp::GetMut(1, 8),
    ApiOp::Sync,
    ApiOp::Sync,
    ApiOp::Remove(2),
    ApiOp::Sync,
    ApiOp::Sync,
    ApiOp::Get(1),
    ApiOp::Keys,
    ApiOp::StartSync,
    ApiOp::Put(3, 3),
    ApiOp::Await,
    ApiOp::Clear,
    ApiOp::PutSync(4, 4),
    ApiOp::Upsert(4, 3),
    ApiOp::Retain(false),
    ApiOp::UpsertSync(6, u64::MAX),
    ApiOp::Destroy,
];

/// A key whose first four bytes are the CRC-32C of the 25 bytes before them in the copy that
/// [CUT_SCRIPT] commits last: the version 3, the key 1 and the value 5.
const CUT_KEY: u64 = 0x4ADE_24D3_0000_0000;

/// The steps of the cut cases: three entries committed to the right copy (63 bytes), the third
/// removed and committed to the left copy, then a commit of {1: 5, [CUT_KEY]: 7} to the right
/// copy, which shrinks it to 46 bytes: its write, its resize, its sync. Run 1 dies at that
/// resize (the fourth awaited request) and keeps the write: the right copy fails its checksum.
/// Run 2 opens the store, and `init` resets the right copy: two reads, then the resize to zero
/// (the third awaited request), at which run 2 dies.
const CUT_SCRIPT: [ApiOp; 10] = [
    ApiOp::Put(1, 1),
    ApiOp::Put(2, 2),
    ApiOp::Put(3, 3),
    ApiOp::Sync,
    ApiOp::Remove(3),
    ApiOp::Sync,
    ApiOp::Put(1, 5),
    ApiOp::Remove(2),
    ApiOp::Put(CUT_KEY, 7),
    ApiOp::Sync,
];

/// The lengths at which the crash of run 2 stops the reset of the right copy. At 29 the copy is
/// the version, the entry of key 1 and the first four bytes of [CUT_KEY]: its checksum verifies,
/// and run 3 opens the store with {1: 5}, neither the last commit that completed nor the one
/// that crashed: a checksum coincidence, the scope of the Metadata clauses, out of scope by the
/// owner's rule. At 46 it is the whole new copy. At 30 the checksum fails.
const CUT_REACH: [u64; 3] = [29, 46, 30];

/// The result line of an optional value.
fn optional(v: Option<u64>) -> String {
    v.map_or("result none".into(), |v| format!("result some {v}"))
}

/// The result line of the await of a started sync's handle.
fn awaited(r: Result<(), commonware_runtime::Error>) -> String {
    match r {
        Ok(()) => "result ok".into(),
        Err(e) => format!("result err {}", errors::runtime(&e)),
    }
}

/// The result line of a call that returns nothing.
fn done(r: &Result<(), Error>) -> String {
    match r {
        Ok(()) => "result ok".into(),
        Err(e) => format!("result err {}", errors::metadata(e)),
    }
}

/// The steps of a `metadata_api` case on the store `init` returned. A started sync is awaited
/// at its `await` step, or at the end.
async fn api<E: commonware_storage::Context>(
    log: &Log,
    mut store: Option<Metadata<E, u64, VecU64>>,
    ops: &[ApiOp],
) -> Option<Metadata<E, u64, VecU64>> {
    let mut handle = None;
    for (i, op) in ops.iter().enumerate() {
        let Some(mut m) = store.take() else { break };
        log.step(i);
        store = match *op {
            ApiOp::Put(k, v) => {
                log.push(format!("step put {k} {v}"));
                log.push(optional(m.put(k, VecU64::from(v)).map(u64::from)));
                Some(m)
            }
            ApiOp::Get(k) => {
                log.push(format!("step get {k}"));
                log.push(optional(m.get(&k).map(|v| u64::from(*v))));
                Some(m)
            }
            ApiOp::GetMut(k, x) => {
                log.push(format!("step get_mut {k} {x}"));
                let old = m.get_mut(&k).map(|v| {
                    let old = u64::from(*v);
                    *v = VecU64::from(x);
                    old
                });
                log.push(optional(old));
                Some(m)
            }
            ApiOp::Remove(k) => {
                log.push(format!("step remove {k}"));
                log.push(optional(m.remove(&k).map(u64::from)));
                Some(m)
            }
            ApiOp::Clear => {
                log.push("step clear".into());
                m.clear();
                log.push("result ok".into());
                Some(m)
            }
            ApiOp::Keys => {
                log.push("step keys".into());
                let keys = m.keys().fold(String::new(), |s, k| format!("{s} {k}"));
                log.push(format!("result keys{keys}"));
                Some(m)
            }
            ApiOp::PutSync(k, v) => {
                log.push(format!("step put_sync {k} {v}"));
                let r = m.put_sync(k, VecU64::from(v)).await;
                log.push(result(&r));
                r.ok()
            }
            ApiOp::Upsert(k, x) => {
                log.push(format!("step upsert {k} {x}"));
                m.upsert(k, |v| *v = VecU64::from(u64::from(*v).wrapping_add(x)));
                log.push("result ok".into());
                Some(m)
            }
            ApiOp::UpsertSync(k, x) => {
                log.push(format!("step upsert_sync {k} {x}"));
                let r = m
                    .upsert_sync(k, |v| *v = VecU64::from(u64::from(*v).wrapping_add(x)))
                    .await;
                log.push(result(&r));
                r.ok()
            }
            ApiOp::Retain(parity) => {
                log.push(format!("step retain {}", u8::from(parity)));
                m.retain(|k, v| ((k ^ u64::from(*v)) & 1 == 1) == parity);
                log.push("result ok".into());
                Some(m)
            }
            ApiOp::Sync => {
                log.push("step sync".into());
                let r = m.sync().await;
                log.push(result(&r));
                r.ok()
            }
            ApiOp::StartSync => {
                log.push("step start_sync".into());
                match m.start_sync().await {
                    Ok((m, h)) => {
                        log.push(stored(&m));
                        handle = Some(h);
                        Some(m)
                    }
                    Err(e) => {
                        log.push(format!("result err {}", errors::metadata(&e)));
                        None
                    }
                }
            }
            ApiOp::Await => {
                if let Some(h) = handle.take() {
                    log.push("step await".into());
                    log.push(awaited(h.await));
                }
                Some(m)
            }
            ApiOp::Destroy => {
                log.push("step destroy".into());
                log.push(done(&m.destroy().await));
                None
            }
        };
    }
    if let Some(h) = handle.take() {
        log.push("step await".into());
        log.push(awaited(h.await));
    }
    store
}

/// One step of a `checkpoint_api` case after `Checkpoint::open`.
#[derive(Clone, Copy)]
enum CpOp {
    Get,
    Persist(u64, u64, u64),
    StageClear(u64),
    FinishClear(u64, u64),
    Sync,
    Lower(u64),
    StartWatermark(u64),
    Await,
    Destroy,
}

/// The steps of the fixed `checkpoint_api` cases: a persist mid-blob and blob-aligned, a lower
/// watermark synced to both copies and then a lower to the same value, watermark syncs that write
/// and ones that have nothing to do (below and at the watermark), a clear staged and finished,
/// and a destroy, with the three entries read in between.
const CP_SCRIPT: [CpOp; 23] = [
    CpOp::Get,
    CpOp::Persist(3, 4, 6),
    CpOp::Get,
    CpOp::Persist(3, 6, 6),
    CpOp::Get,
    CpOp::Lower(5),
    CpOp::Get,
    CpOp::Sync,
    CpOp::Sync,
    CpOp::Lower(5),
    CpOp::Sync,
    CpOp::StartWatermark(9),
    CpOp::Await,
    CpOp::StartWatermark(2),
    CpOp::Await,
    CpOp::StartWatermark(9),
    CpOp::Await,
    CpOp::StageClear(4),
    CpOp::Get,
    CpOp::FinishClear(3, 4),
    CpOp::Get,
    CpOp::Sync,
    CpOp::Destroy,
];

/// The steps of a random `checkpoint_api` case. A destroy ends the checkpoint.
fn cp_ops(rng: &mut TestRng) -> Vec<CpOp> {
    let mut ops = Vec::new();
    let small = |rng: &mut TestRng| match rng.random_range(0..6u32) {
        0 => u64::MAX,
        1 => rng.random::<u64>(),
        _ => rng.random_range(0..10u64),
    };
    for _ in 0..rng.random_range(1..10usize) {
        let ipb = rng.random_range(0..5u64);
        ops.push(match rng.random_range(0..20u32) {
            0..3 => CpOp::Get,
            3..7 => CpOp::Persist(ipb, small(rng), small(rng)),
            7 | 8 => CpOp::StageClear(small(rng)),
            9 | 10 => CpOp::FinishClear(ipb, small(rng)),
            11 | 12 => CpOp::Sync,
            13 | 14 => CpOp::Lower(small(rng)),
            15 | 16 => CpOp::StartWatermark(small(rng)),
            17 | 18 => CpOp::Await,
            _ => {
                ops.push(CpOp::Destroy);
                break;
            }
        });
    }
    ops
}

/// The result line of a call that returns the checkpoint.
fn cp_result<E: commonware_storage::Context>(
    r: &Result<checkpoint::Checkpoint<E>, commonware_storage::journal::Error>,
) -> String {
    match r {
        Ok(cp) => stored(cp.store()),
        Err(e) => format!("result err {}", errors::journal(e)),
    }
}

/// An optional value as one token.
fn token(v: Option<u64>) -> String {
    v.map_or("-".into(), |v| v.to_string())
}

/// The steps of a `checkpoint_api` case on the checkpoint `open` returned. A started watermark
/// sync is awaited at its `await` step, or at the end.
async fn cp_api<E: commonware_storage::Context>(
    log: &Log,
    mut cp: Option<checkpoint::Checkpoint<E>>,
    ops: &[CpOp],
) -> Option<checkpoint::Checkpoint<E>> {
    let mut handle = None;
    for op in ops {
        let Some(mut c) = cp.take() else { break };
        cp = match *op {
            CpOp::Get => {
                log.push("step cp_get".into());
                log.push(format!(
                    "result get {} {} {}",
                    token(c.watermark()),
                    token(c.boundary_hint()),
                    token(c.clear_target())
                ));
                Some(c)
            }
            CpOp::Persist(ipb, b, w) => {
                log.push(format!("step cp_persist {ipb} {b} {w}"));
                let r = c.persist(ipb, b, w).await;
                log.push(cp_result(&r));
                r.ok()
            }
            CpOp::StageClear(t) => {
                log.push(format!("step cp_stage_clear {t}"));
                let r = c.stage_clear(t).await;
                log.push(cp_result(&r));
                r.ok()
            }
            CpOp::FinishClear(ipb, t) => {
                log.push(format!("step cp_finish_clear {ipb} {t}"));
                let r = c.finish_clear(ipb, t).await;
                log.push(cp_result(&r));
                r.ok()
            }
            CpOp::Sync => {
                log.push("step cp_sync".into());
                let r = c.sync().await;
                log.push(cp_result(&r));
                r.ok()
            }
            CpOp::Lower(l) => {
                log.push(format!("step cp_lower {l}"));
                c.lower_watermark(l);
                log.push("result ok".into());
                Some(c)
            }
            CpOp::StartWatermark(w) => {
                log.push(format!("step cp_start_watermark_sync {w}"));
                match c.start_watermark_sync(w).await {
                    Ok((c, h)) => {
                        log.push(stored(c.store()));
                        handle = Some(h);
                        Some(c)
                    }
                    Err(e) => {
                        log.push(format!("result err {}", errors::journal(&e)));
                        None
                    }
                }
            }
            CpOp::Await => {
                if let Some(h) = handle.take() {
                    log.push("step await".into());
                    log.push(awaited(h.await));
                }
                Some(c)
            }
            CpOp::Destroy => {
                log.push("step cp_destroy".into());
                log.push(match c.destroy().await {
                    Ok(()) => "result ok".into(),
                    Err(e) => format!("result err {}", errors::journal(&e)),
                });
                None
            }
        };
    }
    if let Some(h) = handle.take() {
        log.push("step await".into());
        log.push(awaited(h.await));
    }
    cp
}

/// Run 0: write each copy with a SYNC write and drop its handle.
async fn setup(ctx: deterministic::Context, case: &Case) {
    if let Some(disk) = &case.disk0 {
        for ((partition, name), bytes) in disk {
            let Some(bytes) = bytes else { continue };
            let (blob, _) = ctx.open(partition, name).await.expect("open in setup");
            if !bytes.is_empty() {
                blob.write_at(0, bytes.clone(), WriteOptions::SYNC)
                    .await
                    .expect("write in setup");
            }
        }
        return;
    }
    if let Some(p) = &case.paged {
        paged::setup(ctx, p).await;
        return;
    }
    if let Some(j) = &case.journal {
        journal::setup(ctx, j).await;
        return;
    }
    let partition = case.func.names().1;
    for (name, bytes) in NAMES.iter().zip(&case.copies) {
        let Some(bytes) = bytes else { continue };
        let (blob, _) = ctx.open(partition, name).await.expect("open in setup");
        if !bytes.is_empty() {
            blob.write_at(0, bytes.clone(), WriteOptions::SYNC)
                .await
                .expect("write in setup");
        }
    }
}

/// The durable bytes of the case's blobs, with the given tag.
async fn observe(ctx: &deterministic::Context, log: &Log, tag: &str, func: Func) {
    for (partition, name) in blobs(ctx, func).await {
        let name = name.as_slice();
        let d = ctx
            .logical_blob(partition, name)
            .map_or("none".into(), |d| hex(&d));
        log.push(format!("{tag} {partition} {} {d}", hex(name)));
    }
}

/// The start of a run: the durable bytes of the case's blobs and whether its partitions exist,
/// and the context that records the requests.
async fn start(ctx: &deterministic::Context, log: &Log, case: &Case) -> Rec {
    observe(ctx, log, "disk", case.func).await;
    for partition in case.func.partitions() {
        let present = ctx.scan(partition).await.is_ok();
        let state = if present { "present" } else { "missing" };
        log.push(format!("part {partition} {state}"));
    }
    Rec {
        inner: ctx.child("metadata"),
        log: log.clone(),
    }
}

/// Run 1: the calls of the case, recorded in `log`.
async fn call(ctx: deterministic::Context, log: Log, case: &Case) {
    let rec = start(&ctx, &log, case).await;
    match case.arm {
        Some(i) => log.arm_at(i, case.crashes.first().cloned(), case.fail.unwrap_or(0)),
        None => {
            log.crash_at(case.crashes.first().cloned());
            log.fail_at(case.fail.unwrap_or(0));
        }
    }
    if let Some(p) = &case.paged {
        let w = paged::run(&rec, &log, p).await;
        finish(&ctx, &log, w, case.func).await;
        return;
    }
    if let Some(jc) = &case.journal {
        let j = journal::run(rec, &log, jc).await;
        finish(&ctx, &log, j, case.func).await;
        return;
    }
    if let Func::Child = case.func {
        // `Supervisor::child` takes a `&'static str`.
        let label: &'static str = Box::leak(case.label.clone().into_boxed_str());
        let kind = if case.root { "root" } else { "metadata" };
        log.push(format!("step child {kind} {}", hex(label.as_bytes())));
        let child = if case.root {
            Rec {
                inner: ctx.child(label),
                log: log.clone(),
            }
        } else {
            rec.child(label)
        };
        log.push("result ok".into());
        log.push("step open".into());
        let r = checkpoint::Checkpoint::open(child, PREFIX).await;
        log.push(cp_result(&r));
        finish(&ctx, &log, r.ok(), case.func).await;
        return;
    }
    if let Func::Open | Func::CheckpointApi = case.func {
        log.push("step open".into());
        let r = checkpoint::Checkpoint::open(rec, PREFIX).await;
        log.push(cp_result(&r));
        let mut cp = r.ok();
        if let Func::CheckpointApi = case.func {
            cp = cp_api(&log, cp, &case.cp_ops).await;
        }
        finish(&ctx, &log, cp, case.func).await;
        return;
    }
    let cfg = Config {
        partition: PARTITION.into(),
        codec_config: (),
    };
    log.push("step init".into());
    let r = Metadata::<_, u64, VecU64>::init(rec, cfg).await;
    log.push(result(&r));
    let mut store = r.ok();
    if let Func::Api = case.func {
        store = api(&log, store, &case.ops).await;
    }
    if let Func::Sync = case.func {
        for round in &case.rounds {
            let Some(mut m) = store.take() else { break };
            for (k, v) in round {
                log.push(format!("step put {k} {v}"));
                let prev = m.put(*k, VecU64::from(*v));
                log.push(match prev {
                    Some(p) => format!("result some {}", u64::from(p)),
                    None => "result none".into(),
                });
            }
            log.push("step sync".into());
            let r = m.sync().await;
            log.push(result(&r));
            store = r.ok();
        }
    }
    finish(&ctx, &log, store, case.func).await;
}

/// Run 2, after the process died in run 1: the store, the checkpoint or the paged writer
/// opens again.
async fn recover(ctx: deterministic::Context, log: Log, case: &Case) {
    let rec = start(&ctx, &log, case).await;
    match case.func {
        Func::Paged => {
            let p = case.paged.as_ref().expect("paged case");
            let w = paged::recover(&rec, &log, p).await;
            finish(&ctx, &log, w, case.func).await;
        }
        Func::Journal => {
            let jc = case.journal.as_ref().expect("journal case");
            let j = journal::recover(rec, &log, jc).await;
            finish(&ctx, &log, j, case.func).await;
        }
        Func::Open | Func::CheckpointApi | Func::Child => {
            log.push("step open".into());
            let r = checkpoint::Checkpoint::open(rec, PREFIX).await;
            log.push(cp_result(&r));
            finish(&ctx, &log, r.ok(), case.func).await;
        }
        Func::Init | Func::Sync | Func::Api => {
            let cfg = Config {
                partition: PARTITION.into(),
                codec_config: (),
            };
            log.push("step init".into());
            let r = Metadata::<_, u64, VecU64>::init(rec, cfg).await;
            log.push(result(&r));
            finish(&ctx, &log, r.ok(), case.func).await;
        }
    }
}

/// The end of a case: the visible bytes of the handles `held` holds, its drop, and the
/// durable bytes after it.
async fn finish<T>(ctx: &deterministic::Context, log: &Log, held: T, func: Func) {
    log.push("step drop".into());
    for (name, blob) in log.live() {
        let v = visible(ctx, &blob).await;
        log.push(format!("vis {} {}", hex(&name), hex(&v)));
    }
    drop(held);
    observe(ctx, log, "dur", func).await;
}

/// After the process died at a crash point that names a disk: write that disk over the storage,
/// every byte durable, before the run ends. The handles of the run are dropped by then, so every
/// blob opens again.
async fn write_target(ctx: &deterministic::Context, log: &Log) {
    let Some(target) = log.target().filter(|_| log.died()) else {
        return;
    };
    for ((partition, name), bytes) in target.iter() {
        let Some(bytes) = bytes else {
            let _ = ctx.remove(partition, Some(name)).await;
            continue;
        };
        let (blob, _) = ctx
            .open(partition, name)
            .await
            .expect("open at the crash point");
        blob.resize(bytes.len() as u64)
            .await
            .expect("resize at the crash point");
        if !bytes.is_empty() {
            blob.write_at(0, bytes.clone(), WriteOptions::SYNC)
                .await
                .expect("write at the crash point");
        }
        blob.sync().await.expect("sync at the crash point");
    }
}

/// The lines of a case with `words` after the case function on its first line, which the checker
/// reads as a tag of the case and does not compare.
fn tagged(text: String, words: &str) -> String {
    match text.split_once('\n') {
        Some((head, rest)) => format!("{head} {words}\n{rest}"),
        None => text,
    }
}

/// The lines of a case whose disks pass a checksum by coincidence: `why`, as the crash search
/// names such a class, follows the tag `scope`. Both sides still run the case and must agree, and
/// the checker lists it apart (`Async.main`).
fn scoped(text: String, why: &str) -> String {
    tagged(text, &format!("scope {why}"))
}

/// The lines of one case.
fn run_case(n: usize, seed: u64, case: &Case) -> String {
    let name = case.func.names().0;
    let runner = deterministic::Runner::new(deterministic::Config::new().with_seed(seed));
    let (_, checkpoint) = runner.start_and_recover(|ctx| async move { setup(ctx, case).await });
    let runner = deterministic::Runner::from(checkpoint);
    let log = Log::default();
    PANICKED.store(false, Ordering::SeqCst);
    // A run ends when its calls end or when the process dies at the crash point of the run.
    // After a death the next run opens again, until a run ends without dying.
    let mut ran = catch_unwind(AssertUnwindSafe(|| {
        runner.start_and_recover(|ctx| {
            let log = log.clone();
            async move {
                let death = log.death();
                let keep = ctx.child("crash");
                select(Box::pin(call(ctx, log.clone(), case)), death).await;
                write_target(&keep, &log).await;
            }
        })
    }));
    let mut run = 1;
    loop {
        match ran {
            Err(_) => {
                PANICKED.store(false, Ordering::SeqCst);
                log.push("result panic".into());
                break;
            }
            Ok((_, checkpoint)) if log.died() => {
                log.disarm();
                log.crash_at(None);
                log.push("crash".into());
                log.crash_at(case.crashes.get(run).cloned());
                run += 1;
                let runner = deterministic::Runner::from(checkpoint);
                ran = catch_unwind(AssertUnwindSafe(|| {
                    runner.start_and_recover(|ctx| {
                        let log = log.clone();
                        async move {
                            let death = log.death();
                            let keep = ctx.child("crash");
                            select(Box::pin(recover(ctx, log.clone(), case)), death).await;
                            write_target(&keep, &log).await;
                        }
                    })
                }));
            }
            Ok(_) => break,
        }
    }
    let mut out = format!("case {n} {name}\n");
    for l in log.lines() {
        out.push_str(&l);
        out.push('\n');
    }
    out.push_str("end\n");
    out
}

/// The session of a chain of the crash search: the calls of run 1.
pub(crate) enum Session {
    /// `Metadata::init`, then these steps.
    Meta(Vec<ApiOp>),
    /// The fixed journal of this case (configuration, an `init_at_size` target or none for
    /// `init`, the steps).
    Journal(journal::JournalCase),
}

/// A chain of the crash search (`src/search`): the disk at the start of a session, the session,
/// and the crash points of run 1 and of the opens after it, each with the disk it leaves.
pub(crate) struct Chain {
    pub(crate) disk0: Target,
    pub(crate) session: Session,
    pub(crate) crashes: Vec<CrashPoint>,
}

/// The disk of a resurrected commit (`Metadata.Real.no_resurrect_real`). Run 0 leaves the left copy
/// at version 2 with {1: 1, 2: 2, 3: 3} and the right copy as a crash left it during the commit X
/// of {1: 1, 2: 2, 3: 3, 4: 4} at version 3: every byte of X but its first eight, which still hold
/// version 1. Run 1 opens the store, which resets the right copy, then commits {5: 5} to the right
/// copy and dies at that write, which lands only its first eight bytes: version 3, the version X
/// carried. Had the open kept the right copy, those eight bytes would make X whole and the open of
/// run 2 would return it, a commit that no open returned before. It returns {1: 1, 2: 2, 3: 3}.
fn resurrect_chain() -> Chain {
    let last = encode(2, &[(1, 1), (2, 2), (3, 3)], &[]);
    let x = encode(3, &[(1, 1), (2, 2), (3, 3), (4, 4)], &[]);
    let mut torn = 1u64.to_be_bytes().to_vec();
    torn.extend_from_slice(&x[8..]);
    let copies = |right: Vec<u8>| -> Target {
        vec![
            ((PARTITION.into(), NAMES[0].to_vec()), Some(last.clone())),
            ((PARTITION.into(), NAMES[1].to_vec()), Some(right)),
        ]
    };
    Chain {
        disk0: copies(torn),
        session: Session::Meta(vec![ApiOp::Put(5, 5), ApiOp::Sync]),
        crashes: vec![CrashPoint {
            at: RESURRECT_WRITE,
            keep: false,
            reach: None,
            target: Some(std::sync::Arc::new(copies(3u64.to_be_bytes().to_vec()))),
        }],
    }
}

/// The awaited request of run 1 of [resurrect_chain] that writes the right copy: after the reads
/// of both copies and the reset of the right copy (its resize and its sync).
const RESURRECT_WRITE: usize = 5;

/// The awaited requests of the truncate of the second blob of [paged::trim_blobs]: the sync of
/// the recovery, the resize, the read of page 0, the three writes of its record, and the sync.
/// The crash points and the failures of the truncate cases run up to it, past the three
/// requests of the truncate of the first blob into the steps after it.
const TRIM_POINTS: usize = 7;

/// The awaited request of the truncate of a truncate case that resizes the blob: after the sync
/// of the recovery.
const TRIM_RESIZE: usize = 2;

/// The crash points of the cases of [prefix_scripts], counted from the start of the last call:
/// more than its awaited requests. A point past them leaves no crash, and its case is left out.
const PREFIX_POINTS: usize = 16;

/// The scripts of the cases of `Journal.Spec.prefix_then_open`: the items per blob, the calls
/// from a new journal, then, of the view at the end of all calls but the last, the items synced
/// and the size, and whether the last call appends. Each last call awaits a request: a sync or a
/// commit writes the tip, and the fourth append fills a blob of four items, whose tip it writes
/// as it rolls over. The sync of the fourth script spans that rollover.
fn prefix_scripts() -> Vec<(u64, Vec<journal::JStep>, u64, u64, bool)> {
    use journal::JStep::{Append, Commit, Sync};
    vec![
        (
            4,
            vec![Append(1), Append(2), Commit, Append(3), Sync],
            2,
            3,
            false,
        ),
        (4, vec![Append(1), Sync, Append(2), Commit], 1, 2, false),
        (
            4,
            vec![Append(1), Append(2), Sync, Append(3), Append(4)],
            2,
            3,
            true,
        ),
        (2, vec![Append(1), Append(2), Append(3), Sync], 0, 3, false),
        (
            4,
            vec![Append(1), Append(2), Append(3), Commit],
            0,
            3,
            false,
        ),
    ]
}

/// What the open of the run after the crash of a journal case returns: none when the case did
/// not crash, else the pruning boundary and the size of the journal, or none for an error.
fn reopened(text: &str) -> Option<Option<(u64, u64)>> {
    let after = text.split_once("\ncrash\n")?.1;
    let line = after
        .lines()
        .skip_while(|l| !l.starts_with("step jinit"))
        .find(|l| l.starts_with("result "))?;
    let toks: Vec<&str> = line.split(' ').collect();
    Some(match toks.as_slice() {
        ["result", "ok", p, s] => p.parse().ok().zip(s.parse().ok()),
        _ => None,
    })
}

/// The lines of a chain of the crash search as case `n`.
pub(crate) fn chain_case(n: usize, chain: Chain) -> String {
    let (func, ops, journal) = match chain.session {
        Session::Meta(ops) => (Func::Api, ops, None),
        Session::Journal(j) => (Func::Journal, Vec::new(), Some(j)),
    };
    let case = Case {
        func,
        copies: [None, None],
        rounds: Vec::new(),
        ops,
        cp_ops: Vec::new(),
        label: String::new(),
        root: false,
        paged: None,
        journal,
        crashes: chain.crashes,
        fail: None,
        disk0: Some(chain.disk0),
        arm: None,
    };
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| PANICKED.store(true, Ordering::SeqCst)));
    let out = run_case(n, 0, &case);
    std::panic::set_hook(hook);
    out
}

/// Write `<dir>/async.txt`: every pair of copy kinds for each function, then `count`
/// random cases. The fixed `metadata_api` cases run [SCRIPT], the random ones random steps.
pub fn write_async_cases(dir: &Path, seed: u64, count: usize) {
    fs::create_dir_all(dir).expect("create output directory");
    let mut rng = TestRng::new(seed);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| PANICKED.store(true, Ordering::SeqCst)));
    let mut cases = Vec::new();
    let funcs = [
        Func::Init,
        Func::Sync,
        Func::Open,
        Func::Api,
        Func::CheckpointApi,
    ];
    for func in funcs {
        for a in 0..KINDS {
            for b in 0..KINDS {
                cases.push((func, a, b, true));
            }
        }
    }
    for _ in 0..count {
        let func = funcs[rng.random_range(0..funcs.len())];
        cases.push((
            func,
            rng.random_range(0..KINDS),
            rng.random_range(0..KINDS),
            false,
        ));
    }
    let mut out = String::new();
    for (n, (func, a, b, fixed)) in cases.into_iter().enumerate() {
        let (crash, fail) = if fixed {
            (None, None)
        } else {
            schedule(&mut rng)
        };
        let case = Case {
            func,
            copies: [copy(&mut rng, a), copy(&mut rng, b)],
            rounds: rounds(&mut rng),
            ops: if fixed {
                SCRIPT.to_vec()
            } else {
                api_ops(&mut rng)
            },
            cp_ops: if fixed {
                CP_SCRIPT.to_vec()
            } else {
                cp_ops(&mut rng)
            },
            label: String::new(),
            root: false,
            paged: None,
            journal: None,
            crashes: crash.map(CrashPoint::plain).into_iter().collect(),
            fail,
            disk0: None,
            arm: armed(&mut rng, matches!(func, Func::Api), crash, fail),
        };
        out.push_str(&run_case(n, rng.random::<u64>(), &case));
    }
    // `checkpoint_child`: every fixed label under both parents, then random labels.
    let mut labels: Vec<(String, bool)> = Vec::new();
    for l in LABELS {
        labels.push((l.to_string(), true));
        labels.push((l.to_string(), false));
    }
    for _ in 0..count.div_ceil(4) {
        labels.push((label(&mut rng), rng.random_range(0..2) == 0));
    }
    let first = out.matches("\nend\n").count();
    for (i, (l, root)) in labels.into_iter().enumerate() {
        let a = rng.random_range(0..KINDS);
        let b = rng.random_range(0..KINDS);
        let case = Case {
            func: Func::Child,
            copies: [copy(&mut rng, a), copy(&mut rng, b)],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: l,
            root,
            paged: None,
            journal: None,
            crashes: Vec::new(),
            fail: None,
            disk0: None,
            arm: None,
        };
        out.push_str(&run_case(first + i, rng.random::<u64>(), &case));
    }
    // `paged`: twice as many random cases, each with its own writer session and steps.
    let first = out.matches("\nend\n").count();
    for i in 0..2 * count {
        let (crash, fail) = schedule(&mut rng);
        let case = Case {
            func: Func::Paged,
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: Some(paged::paged_case(&mut rng)),
            journal: None,
            crashes: crash.map(CrashPoint::plain).into_iter().collect(),
            fail,
            disk0: None,
            arm: armed(&mut rng, true, crash, fail),
        };
        out.push_str(&run_case(first + i, rng.random::<u64>(), &case));
    }
    // `journal`: as many random cases, each with its own session and steps.
    let first = out.matches("\nend\n").count();
    for i in 0..count {
        let (crash, fail) = schedule(&mut rng);
        let case = Case {
            func: Func::Journal,
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: None,
            journal: Some(journal::journal_case(&mut rng)),
            crashes: crash.map(CrashPoint::plain).into_iter().collect(),
            fail,
            disk0: None,
            arm: armed(&mut rng, true, crash, fail),
        };
        out.push_str(&run_case(first + i, rng.random::<u64>(), &case));
    }
    // The cut cases: [CUT_SCRIPT], a crash after the write of its last commit that keeps the
    // write, then an open whose reset of the copy that commit left a crash stops at each length
    // of [CUT_REACH], then another open.
    let first = out.matches("\nend\n").count();
    for (i, reach) in CUT_REACH.into_iter().enumerate() {
        let case = Case {
            func: Func::Api,
            copies: [None, None],
            rounds: Vec::new(),
            ops: CUT_SCRIPT.to_vec(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: None,
            journal: None,
            crashes: vec![
                CrashPoint {
                    at: 4,
                    keep: true,
                    reach: None,
                    target: None,
                },
                CrashPoint {
                    at: 3,
                    keep: false,
                    reach: Some(reach),
                    target: None,
                },
            ],
            fail: None,
            disk0: None,
            arm: None,
        };
        let text = run_case(first + i, rng.random::<u64>(), &case);
        out.push_str(&if reach == CUT_REACH[0] {
            scoped(
                text,
                "outside scope: checksum coincidence (a reset stopped part way)",
            )
        } else {
            text
        });
    }
    // A crash and a failure at the first request of each commit of the store and of the
    // journal, and of an append that fills a blob of the journal, counted from that step, so each
    // outcome of their clauses has a case.
    let first = out.matches("\nend\n").count();
    let mut armed_cases = Vec::new();
    for s in [
        ApiOp::Sync,
        ApiOp::PutSync(2, 2),
        ApiOp::UpsertSync(2, 2),
        ApiOp::StartSync,
    ] {
        for crash in [true, false] {
            let ops = vec![ApiOp::Put(1, 1), s, ApiOp::Await];
            armed_cases.push((Func::Api, ops, None, crash, 1));
        }
    }
    use journal::JStep;
    let journal_steps = [
        (vec![JStep::Append(5), JStep::Sync, JStep::Await], 1),
        (vec![JStep::Append(5), JStep::Commit, JStep::Await], 1),
        (vec![JStep::Append(5), JStep::StartSync, JStep::Await], 1),
        (vec![JStep::Append(5), JStep::Append(6)], 1),
    ];
    for (steps, arm) in journal_steps {
        for crash in [true, false] {
            let j = journal::JournalCase::scripted((2, 40, 64, 64), None, steps.clone());
            armed_cases.push((Func::Journal, Vec::new(), Some(j), crash, arm));
        }
    }
    for (i, (func, ops, journal, crash, arm)) in armed_cases.into_iter().enumerate() {
        let case = Case {
            func,
            copies: [None, None],
            rounds: Vec::new(),
            ops,
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: None,
            disk0: journal.as_ref().map(|_| Vec::new()),
            journal,
            crashes: if crash {
                vec![CrashPoint::plain(1)]
            } else {
                Vec::new()
            },
            fail: (!crash).then_some(1),
            arm: Some(arm),
        };
        out.push_str(&run_case(first + i, rng.random::<u64>(), &case));
    }
    // `paged`, scripted ([paged::scripted_case]): sealed handles next to the writer, then after
    // its seal, and a wait for a started sync. Seeds 1 to 3 run the first script of
    // [paged::SCRIPTS], 4 and 5 the second, 6 and 7 the third. Then a crash and a failure at the
    // write of the tip by the seal and by the start_sync (seed 8 appends bytes to the tip).
    let first = out.matches("\nend\n").count();
    let mut scripted: Vec<(u64, usize, Option<(usize, usize, bool)>)> = [(1, 0), (2, 0), (3, 0)]
        .into_iter()
        .chain([(4, 1), (5, 1), (6, 2), (7, 2)])
        .map(|(seed, script)| (seed, script, None))
        .collect();
    for (script, step, k) in [(1, 2, 1), (2, 2, 1)] {
        for crash in [true, false] {
            scripted.push((8, script, Some((step, k, crash))));
        }
    }
    for (i, (seed, script, armed)) in scripted.into_iter().enumerate() {
        let case = Case {
            func: Func::Paged,
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: Some(paged::scripted_case(seed, paged::SCRIPTS[script])),
            journal: None,
            crashes: match armed {
                Some((_, k, true)) => vec![CrashPoint::plain(k)],
                _ => Vec::new(),
            },
            fail: armed.and_then(|(_, k, crash)| (!crash).then_some(k)),
            disk0: None,
            arm: armed.map(|(step, _, _)| step),
        };
        out.push_str(&run_case(first + i, rng.random::<u64>(), &case));
    }
    std::panic::set_hook(hook);
    // The crash search as a differential (`src/search`): the chain of the broken promise the
    // search finds first for the metadata store and for the journal, then random chains of its
    // crash menus. Each crash point writes the disk the search chose.
    let first = out.matches("\nend\n").count();
    for (i, (name, chain)) in crate::search::chains(seed, count.div_ceil(10))
        .into_iter()
        .enumerate()
    {
        let text = chain_case(first + i, chain);
        out.push_str(&if name.starts_with("outside scope") {
            scoped(text, &name)
        } else {
            text
        });
    }
    // `append_many`, last and with fixed run seeds, so every case above keeps its random stream.
    // With 2 items per blob, 3 items open the next blob: a crash or a failure at the first request
    // of the step reaches its error and crash outcomes.
    let first = out.matches("\nend\n").count();
    let many = [
        (vec![JStep::AppendMany(vec![5]), JStep::Sync], None),
        (vec![JStep::AppendMany(vec![5, 6]), JStep::Commit], None),
        (
            vec![JStep::AppendMany(vec![5, 6, 7]), JStep::Sync, JStep::Await],
            None,
        ),
        (
            vec![JStep::AppendMany(vec![5, 6, 7]), JStep::Sync],
            Some(true),
        ),
        (
            vec![JStep::AppendMany(vec![5, 6, 7]), JStep::Sync],
            Some(false),
        ),
    ];
    for (i, (steps, crash)) in many.into_iter().enumerate() {
        let case = Case {
            func: Func::Journal,
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: None,
            disk0: Some(Vec::new()),
            journal: Some(journal::JournalCase::scripted((2, 40, 64, 64), None, steps)),
            crashes: if crash == Some(true) {
                vec![CrashPoint::plain(1)]
            } else {
                Vec::new()
            },
            fail: (crash == Some(false)).then_some(1),
            arm: crash.map(|_| 0),
        };
        out.push_str(&run_case(first + i, 0, &case));
    }
    // Page-filling cases, last, with fixed run seeds and a random stream of their own, so every
    // case above keeps its stream. `paged` ([paged::fill_case]): each script of
    // [paged::FILL_SCRIPTS] with a write buffer of two pages and of none (an append that holds a
    // full page past the tip then goes to the blob directly), a crash and a failure at the first
    // request of the first append of the first script, which flushes two full pages, then random
    // cases. `journal`: two items per page, three pages per blob: appends that complete pages and
    // fill a blob, with a crash and a failure at the flush of the first full page, then random
    // cases ([journal::filling_case]).
    let mut fill_rng = TestRng::new(seed ^ FILL_STREAM);
    let mut fills: Vec<Case> = Vec::new();
    let mut push = |paged: Option<paged::PagedCase>,
                    journal: Option<journal::JournalCase>,
                    crash: Option<usize>,
                    fail: Option<usize>,
                    arm: Option<usize>| {
        fills.push(Case {
            func: if paged.is_some() {
                Func::Paged
            } else {
                Func::Journal
            },
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            disk0: journal.as_ref().map(|_| Vec::new()),
            paged,
            journal,
            crashes: crash.map(CrashPoint::plain).into_iter().collect(),
            fail,
            arm,
        })
    };
    for (script, seed) in [(0, 11), (0, 12), (1, 13), (2, 14)] {
        for capacity in [16, 0] {
            let p = paged::fill_case(seed, paged::FILL_SCRIPTS[script], capacity);
            push(Some(p), None, None, None, None);
        }
    }
    for (crash, fail) in [(Some(1), None), (None, Some(1))] {
        let p = paged::fill_case(11, paged::FILL_SCRIPTS[0], 16);
        push(Some(p), None, crash, fail, Some(1));
    }
    let full = vec![
        JStep::Append(1),
        JStep::Append(2),
        JStep::Append(3),
        JStep::Sync,
        JStep::Append(4),
        JStep::Append(5),
        JStep::Append(6),
        JStep::Append(7),
        JStep::Commit,
        JStep::Prune(1),
        JStep::StartSync,
        JStep::Append(8),
        JStep::Sync,
        JStep::Await,
    ];
    let jcase = || journal::JournalCase::scripted((6, 16, 16, 64), None, full.clone());
    push(None, Some(jcase()), None, None, None);
    for (crash, fail) in [(Some(1), None), (None, Some(1))] {
        push(None, Some(jcase()), crash, fail, Some(2));
    }
    for _ in 0..count.div_ceil(10) {
        let (crash, fail) = schedule(&mut fill_rng);
        let p = paged::paged_case(&mut fill_rng);
        let arm = armed(&mut fill_rng, true, crash, fail);
        push(
            Some(paged::PagedCase { fill: true, ..p }),
            None,
            crash,
            fail,
            arm,
        );
    }
    for _ in 0..count.div_ceil(10) {
        let (crash, fail) = schedule(&mut fill_rng);
        let j = journal::filling_case(&mut fill_rng);
        let arm = armed(&mut fill_rng, true, crash, fail);
        push(None, Some(j), crash, fail, arm);
    }
    let first = out.matches("\nend\n").count();
    for (i, case) in fills.into_iter().enumerate() {
        out.push_str(&tagged(run_case(first + i, 0, &case), "fill"));
    }
    // Cases of interface statements, last with fixed run seeds: the disk of a resurrected commit
    // ([resurrect_chain]), whose last open must return the last commit that completed, a seal of a
    // writer whose blob six sealed handles share (`paged::SCRIPTS` 3), the example of
    // `Paged.Witnessed` ([paged::witness_case]), and a journal sync while the checkpoint store
    // holds the sync a start_sync started (outside `RepI.cp_quiet`) and after its await.
    let first = out.matches("\nend\n").count();
    let text = chain_case(first, resurrect_chain());
    let end = text.lines().filter(|l| l.starts_with("result ")).last();
    assert_eq!(
        end,
        Some("result ok 1 1 2 2 3 3"),
        "the disk of a resurrected commit: the open returns the last commit that completed\n{text}"
    );
    out.push_str(&text);
    let case = Case {
        func: Func::Paged,
        copies: [None, None],
        rounds: Vec::new(),
        ops: Vec::new(),
        cp_ops: Vec::new(),
        label: String::new(),
        root: false,
        paged: Some(paged::scripted_case(15, paged::SCRIPTS[3])),
        journal: None,
        crashes: Vec::new(),
        fail: None,
        disk0: None,
        arm: None,
    };
    out.push_str(&run_case(first + 1, 0, &case));
    let case = Case {
        paged: Some(paged::witness_case()),
        ..case
    };
    out.push_str(&run_case(first + 2, 0, &case));
    for (i, steps) in [
        vec![
            JStep::Append(1),
            JStep::StartSync,
            JStep::Sync,
            JStep::Await,
        ],
        vec![
            JStep::Append(1),
            JStep::StartSync,
            JStep::Await,
            JStep::Sync,
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let case = Case {
            func: Func::Journal,
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: None,
            journal: Some(journal::JournalCase::scripted((2, 40, 64, 64), None, steps)),
            crashes: Vec::new(),
            fail: None,
            disk0: Some(Vec::new()),
            arm: None,
        };
        out.push_str(&run_case(first + 3 + i, 0, &case));
    }
    // The truncates of `Paged.Spec.truncate_healthy` that shrink, on each blob of
    // [paged::trim_blobs] as run 0 writes it: the case alone, then counted from the start of the
    // truncate a crash before each of its awaited requests that keeps only what a sync covered or
    // every write that completed, a crash at its resize with the blob stopped part way, and a
    // failure of each read, write and sync. Last, with fixed run seeds.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| PANICKED.store(true, Ordering::SeqCst)));
    let first = out.matches("\nend\n").count();
    let mut trims: Vec<(Vec<u8>, Option<CrashPoint>, Option<usize>)> = Vec::new();
    for (blob, reaches) in paged::trim_blobs().into_iter().zip([[20, 37], [30, 21]]) {
        trims.push((blob.clone(), None, None));
        for at in 1..=TRIM_POINTS {
            for keep in [false, true] {
                let point = CrashPoint {
                    at,
                    keep,
                    reach: None,
                    target: None,
                };
                trims.push((blob.clone(), Some(point), None));
            }
            trims.push((blob.clone(), None, Some(at)));
        }
        for reach in reaches {
            let point = CrashPoint {
                at: TRIM_RESIZE,
                keep: false,
                reach: Some(reach),
                target: None,
            };
            trims.push((blob.clone(), Some(point), None));
        }
    }
    for (i, (blob, crash, fail)) in trims.into_iter().enumerate() {
        let case = Case {
            func: Func::Paged,
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: Some(paged::trim_case()),
            journal: None,
            arm: (crash.is_some() || fail.is_some()).then_some(paged::TRIM_STEP),
            crashes: crash.into_iter().collect(),
            fail,
            disk0: Some(vec![(
                (paged::PARTITION.into(), paged::NAME.to_vec()),
                Some(blob),
            )]),
        };
        out.push_str(&run_case(first + i, 0, &case));
    }
    // The shape of `Journal.Spec.prefix_then_open` ([prefix_scripts]): from a new journal, the
    // calls of a script, a crash before an awaited request of its last call that keeps only what
    // a sync covered or every write that completed, then an open in a new run. The driver asserts
    // the conclusion on the production code: the open returns Ok with a pruning boundary of 0,
    // every item a commit or sync before the last call made durable, and no item that was never
    // appended. Last, with fixed run seeds.
    let first = out.matches("\nend\n").count();
    let mut n = 0;
    for (per_blob, steps, synced, size, appends) in prefix_scripts() {
        let last = steps.len() - 1;
        for at in 1..=PREFIX_POINTS {
            for keep in [false, true] {
                let case = Case {
                    func: Func::Journal,
                    copies: [None, None],
                    rounds: Vec::new(),
                    ops: Vec::new(),
                    cp_ops: Vec::new(),
                    label: String::new(),
                    root: false,
                    paged: None,
                    journal: Some(journal::JournalCase::scripted(
                        (per_blob, 40, 64, 64),
                        None,
                        steps.clone(),
                    )),
                    crashes: vec![CrashPoint {
                        at,
                        keep,
                        reach: None,
                        target: None,
                    }],
                    fail: None,
                    disk0: Some(Vec::new()),
                    arm: Some(last),
                };
                let text = run_case(first + n, 0, &case);
                let Some(open) = reopened(&text) else {
                    continue;
                };
                let max = size + u64::from(appends);
                assert!(
                    matches!(open, Some((0, s)) if synced <= s && s <= max),
                    "prefix_then_open: after a crash before request {at} of the last call the \
                     open returns {open:?}, not a boundary of 0 and a size in {synced}..={max}\n\
                     {text}"
                );
                out.push_str(&text);
                n += 1;
            }
        }
    }
    // The open of a new journal (`Journal.Fresh.init_empty`) on an empty storage, whose one
    // awaited request is the SYNC write of a copy of the checkpoint: a crash before it that keeps
    // only what a sync covered or every write that completed, and a failure of it.
    let first = out.matches("\nend\n").count();
    let empty: [(Option<CrashPoint>, Option<usize>); 3] = [
        (Some(CrashPoint::plain(1)), None),
        (
            Some(CrashPoint {
                at: 1,
                keep: true,
                reach: None,
                target: None,
            }),
            None,
        ),
        (None, Some(1)),
    ];
    for (i, (crash, fail)) in empty.into_iter().enumerate() {
        let case = Case {
            func: Func::Journal,
            copies: [None, None],
            rounds: Vec::new(),
            ops: Vec::new(),
            cp_ops: Vec::new(),
            label: String::new(),
            root: false,
            paged: None,
            journal: Some(journal::JournalCase::scripted(
                (2, 40, 64, 64),
                None,
                vec![journal::JStep::Append(1), journal::JStep::Sync],
            )),
            crashes: crash.into_iter().collect(),
            fail,
            disk0: Some(Vec::new()),
            arm: None,
        };
        out.push_str(&run_case(first + i, 0, &case));
    }
    std::panic::set_hook(hook);
    fs::write(dir.join("async.txt"), out).expect("write async cases");
}

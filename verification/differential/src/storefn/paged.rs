//! The paged writer of the runtime (`runtime/src/utils/buffer/paged/writer.rs`) on the
//! deterministic runtime, through its public API.
//!
//! Run 0 writes the blob with a real writer session: appends and syncs, full pages included.
//! Then it may tamper with the durable bytes: flip a byte, cut the blob short, add bytes. Run 1
//! opens the blob through [Rec] and calls `Recovery::open`, then drives the recovery and the
//! writer it turns into with steps drawn from the writer's state. A case may crash before its
//! k-th awaited request: that request is recorded, never issued, and the run ends. Run 2 opens
//! the blob again after the crash.
//!
//! The steps of most cases keep the tip a partial page and read only the tip of the writer and the
//! last page of a sealed handle. The steps of a page-filling case ([PagedCase::fill]) complete
//! pages, which the writer flushes and puts in its page cache, and read them back through the
//! cache. Sealed handles come from try_snapshot, snapshot and seal, in random steps and in the
//! fixed order of the scripted cases ([scripted_case], [witness_case], [fill_case]). The truncate
//! cases ([trim_case]) open blobs whose scan stops below the size of the recovery and truncate to
//! the length the scan returned, which shrinks the blob.
//!
//! ```text
//!  step popen <page size> <capacity>   Storage::open, then Recovery::open
//!  step truncate <size>                Recovery::truncate
//!  step append <bytes>                 Writer::append, in either phase
//!  step sync | start_sync | await      Writer::sync, Writer::start_sync, the await of its handle
//!  step into                           Writer::from of the recovery
//!  step size | needs_sync              Writer::size, Writer::needs_sync
//!  step read <offset> <len>            Writer::try_read_sync_into
//!  step try_append <bytes>             Writer::try_append, in either phase
//!  step wait_for_sync                  Writer::wait_for_sync
//!  step wait_started                   Writer::wait_for_sync of a writer in its append phase
//!                                      whose last step was a start_sync that returned Ok
//!  step read_into <offset> <len>       Writer::read_into, of a range in the tip
//!  step scan <buffer>                  Writer::recoverable_prefix_len from 0, of a recovery
//!  step read_at <offset> <len>         Writer::read_at, of a range in the tip
//!  step try_snapshot | snapshot        Writer::try_snapshot, Writer::snapshot: a sealed handle
//!  step seal                           Writer::seal: a sealed handle and a sync to await
//!  step append_sealed <bytes>          Writer::append while the steps hold a sealed handle
//!  step sealed_size <k>                Sealed::size of the k-th handle
//!  step sealed_read <k> <offset> <len> Sealed::read_into, of a range in the handle's last page
//!  step sealed_try_read <k> <off> <n>  Sealed::try_read_sync_into, the same
//!  step sealed_read_at <k> <off> <n>   Sealed::read_at, the same
//!  crash                               the run ended before the request above returned
//! ```

use super::{
    awaited, errors,
    record::{Log, Rec, RecBlob},
};
use crate::{driver::payload, hex};
use commonware_cryptography::Crc32;
use commonware_runtime::{
    Blob as _, Handle, IoBufs, ReadOptions, Storage as _, WriteOptions,
    buffer::paged::{CacheRef, Recovery, Sealed, Writer},
    deterministic,
};
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::num::{NonZeroU16, NonZeroUsize};

/// The partition and the name of the blob.
pub(super) const PARTITION: &str = "paged";
pub(super) const NAME: &[u8] = b"blob";

/// Pages of the page cache that each run opens its writer with (`Async.cachePages` of the Lean
/// side).
const CACHE_PAGES: usize = 4;

/// One paged writer case: how run 0 writes the blob, the capacities of the two recoveries and
/// the seed of the steps.
pub(super) struct PagedCase {
    pub(super) page_size: u16,
    /// The buffer capacity of the recovery of run 1 and of run 2.
    pub(super) capacity: [usize; 2],
    /// The seed of the steps of run 1.
    pub(super) seed: u64,
    /// The appends of run 0, each followed by a sync when its flag is set.
    pub(super) session: Vec<(Vec<u8>, bool)>,
    /// How run 0 changes the durable bytes afterwards.
    pub(super) tamper: Tamper,
    /// The selectors of the steps of run 1, or empty for steps drawn from the writer's state.
    pub(super) script: Vec<u32>,
    /// Whether the steps of run 1 may complete pages and read below the tip. They read from the
    /// first byte of the page that held the recovered size and keep the size under
    /// `CACHE_PAGES` full pages past it, so every page they read below the tip is one that their
    /// own flushes put in the page cache and that the cache still holds. A read that missed the
    /// cache would call `CacheRef::read_after_page_fault`, which is not generated.
    pub(super) fill: bool,
    /// The bytes of every append step, in place of drawn bytes.
    pub(super) fixed: Option<Vec<u8>>,
}

/// A change of the durable bytes after the writer session of run 0.
#[derive(Clone, Copy)]
pub(super) enum Tamper {
    None,
    /// Flip the bits of the byte at this position from the end (wrapped into the blob).
    Flip(usize, u8),
    /// Cut this many bytes off the end.
    Cut(usize),
    /// Add bytes at the end.
    Grow(usize),
}

/// A page size of a case: small, so that a few appends span pages, and the top of the range.
fn page_size(rng: &mut TestRng) -> u16 {
    match rng.random_range(0..8u32) {
        0 => 1,
        1 => u16::MAX,
        2 => rng.random_range(2..8),
        _ => rng.random_range(8..48),
    }
}

/// A buffer capacity, around the floor of two pages and at the edges of the range.
fn capacity(rng: &mut TestRng, page_size: u16) -> usize {
    let ps = usize::from(page_size);
    match rng.random_range(0..8u32) {
        0 => 0,
        1 => usize::MAX,
        2 => ps,
        3 => 2 * ps + 1,
        _ => rng.random_range(0..6 * ps + 2),
    }
}

/// A random case.
pub(super) fn paged_case(rng: &mut TestRng) -> PagedCase {
    let page_size = page_size(rng);
    let ps = usize::from(page_size).min(64);
    let session = (0..rng.random_range(0..5usize))
        .map(|_| {
            let n = rng.random_range(0..3 * ps + 2);
            (payload(rng, n), rng.random_bool(0.6))
        })
        .collect();
    let tamper = match rng.random_range(0..8u32) {
        0 => Tamper::Flip(
            rng.random_range(0..2 * ps + 24),
            rng.random_range(1..=255u8),
        ),
        1 => Tamper::Cut(rng.random_range(1..ps + 13)),
        2 => Tamper::Grow(rng.random_range(1..2 * ps + 24)),
        _ => Tamper::None,
    };
    PagedCase {
        page_size,
        capacity: [capacity(rng, page_size), capacity(rng, page_size)],
        seed: rng.random::<u64>(),
        session,
        tamper,
        script: Vec::new(),
        fill: false,
        fixed: None,
    }
}

/// Run 0: a writer session on a fresh blob, then the change of its durable bytes.
pub(super) async fn setup(ctx: deterministic::Context, case: &PagedCase) {
    let page_size = NonZeroU16::new(case.page_size.max(1)).expect("page size");
    let cache = CacheRef::new(page_size, NonZeroUsize::new(CACHE_PAGES).expect("pages"));
    let (blob, size) = ctx.open(PARTITION, NAME).await.expect("open in setup");
    let mut w = Writer::new(blob, size, 0, cache)
        .await
        .expect("writer in setup");
    for (bytes, sync) in &case.session {
        w = w.append(bytes).await.expect("append in setup").0;
        if *sync {
            w = w.sync().await.expect("sync in setup");
        }
    }
    drop(w);
    let Some(mut bytes) = ctx.logical_blob(PARTITION, NAME) else {
        return;
    };
    match case.tamper {
        Tamper::None => return,
        Tamper::Flip(back, mask) => {
            if bytes.is_empty() {
                return;
            }
            let i = bytes.len() - 1 - back % bytes.len();
            bytes[i] ^= mask;
        }
        Tamper::Cut(n) => bytes.truncate(bytes.len().saturating_sub(n)),
        Tamper::Grow(n) => bytes.extend((0..n).map(|i| (i * 37 + 11) as u8)),
    }
    let (blob, _) = ctx.open(PARTITION, NAME).await.expect("reopen in setup");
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

/// The writer between steps: the recovery, or the writer it turned into.
pub(super) enum W<B: commonware_runtime::Blob> {
    Rec(Recovery<B>),
    App(Writer<B>),
}

/// Call the same method on either phase.
macro_rules! both {
    ($w:expr, $x:ident => $body:expr) => {
        match $w {
            W::Rec($x) => $body,
            W::App($x) => $body,
        }
    };
}

impl<B: commonware_runtime::Blob> From<Recovery<B>> for W<B> {
    fn from(r: Recovery<B>) -> Self {
        Self::Rec(r)
    }
}

impl<B: commonware_runtime::Blob> From<Writer<B>> for W<B> {
    fn from(w: Writer<B>) -> Self {
        Self::App(w)
    }
}

/// The result line of a call that returns the writer, or its error.
fn done<T>(r: &Result<T, commonware_runtime::Error>) -> String {
    match r {
        Ok(_) => "result ok".into(),
        Err(e) => format!("result err {}", errors::runtime(e)),
    }
}

/// Open the blob and recover it: the step `popen`.
async fn popen(rec: &Rec, log: &Log, page_size: u16, capacity: usize) -> Option<W<RecBlob>> {
    log.push(format!("step popen {page_size} {capacity}"));
    let (blob, size) = match rec.open(PARTITION, NAME).await {
        Ok(b) => b,
        Err(e) => {
            log.push(format!("result err {}", errors::runtime(&e)));
            return None;
        }
    };
    let page_size = NonZeroU16::new(page_size).expect("page size");
    let cache = CacheRef::new(page_size, NonZeroUsize::new(CACHE_PAGES).expect("pages"));
    match Recovery::open(blob, size, capacity, cache).await {
        Ok(r) => {
            log.push(format!("result ok {}", r.size()));
            Some(W::Rec(r))
        }
        Err(e) => {
            log.push(format!("result err {}", errors::runtime(&e)));
            None
        }
    }
}

/// What run 1 holds to its end: the writer, if a step left one, and the sealed handles the steps
/// took, in order. A tuple drops its fields in order: the writer first, then each handle.
pub(super) type Held = (Option<W<RecBlob>>, Vec<Sealed<RecBlob>>);

/// Run 1: the recovery and the steps after it. What the steps leave is held to the end.
pub(super) async fn run(rec: &Rec, log: &Log, case: &PagedCase) -> Held {
    let w = popen(rec, log, case.page_size, case.capacity[0]).await;
    let mut rng = TestRng::new(case.seed);
    steps(&mut rng, log, case, w).await
}

/// Run 2, after the crash: the recovery alone.
pub(super) async fn recover(rec: &Rec, log: &Log, case: &PagedCase) -> Option<W<RecBlob>> {
    popen(rec, log, case.page_size, case.capacity[1]).await
}

/// The selectors of the scripted cases (`steps`). The first takes handles next to the writer:
/// into, snapshot, an append next to the handle, try_snapshot, an append, sync, read_into,
/// try_read_sync_into and read_at of a handle, read_at of the writer, seal, read_into and read_at
/// of a handle after it, the await of the seal's sync. The second seals a tip that holds bytes no
/// sync wrote: into, an append, seal, read_into and read_at of the handle, the await. The third
/// waits for a sync it started over bytes no sync wrote: into, an append, start_sync,
/// wait_for_sync (logged as wait_started), size. The fourth seals a writer whose blob six sealed
/// handles share (`Paged.Spec.seal_healthy`: each holds a reference of the blob's `Arc`, which
/// `seal` clones): into, an append, three snapshots and three try_snapshots between appends, seal,
/// a read of a handle, the await.
pub(super) const SCRIPTS: [&[u32]; 4] = [
    &[14, 27, 3, 26, 3, 8, 30, 31, 32, 33, 28, 30, 32, 13],
    &[14, 3, 28, 30, 32, 13],
    &[14, 3, 11, 22, 16],
    &[14, 3, 27, 26, 3, 27, 26, 3, 27, 26, 28, 30, 13],
];

/// A scripted case: a synced session of one partial page, then the steps of `script` with
/// arguments drawn from `seed`.
pub(super) fn scripted_case(seed: u64, script: &[u32]) -> PagedCase {
    let mut rng = TestRng::new(seed);
    PagedCase {
        page_size: 16,
        capacity: [64, 64],
        seed,
        session: vec![(payload(&mut rng, 5), true)],
        tamper: Tamper::None,
        script: script.to_vec(),
        fill: false,
        fixed: None,
    }
}

/// The selectors of the case of the example of `Paged.Witnessed` (`Interface/PagedWitness.lean`):
/// on an empty blob with pages of 8 bytes and no write buffer, start_sync and its await, the
/// append of [1, 2, 3], sync, needs_sync, into, try_snapshot, size.
const WITNESS_SCRIPT: [u32; 8] = [11, 13, 3, 8, 17, 14, 26, 16];

/// The case of the example of `Paged.Witnessed`: its blob, page size, buffer and bytes.
pub(super) fn witness_case() -> PagedCase {
    PagedCase {
        page_size: 8,
        capacity: [0, 0],
        seed: 16,
        session: Vec::new(),
        tamper: Tamper::None,
        script: WITNESS_SCRIPT.to_vec(),
        fill: false,
        fixed: Some(vec![1, 2, 3]),
    }
}

/// The selectors of the scripted page-filling cases ([fill_case]). The first fills pages through
/// the write buffer: into, two appends, read_into, read_at and try_read_sync_into below the tip,
/// sync, read_into, snapshot, an append next to the handle, read_into, try_read_sync_into and
/// read_at of the handle, seal, read_into of the handle, the await of the seal's sync. The second
/// appends in the recovery phase, reads, truncates inside the cached pages, appends, syncs and
/// reads. The third waits for a sync started over full pages: into, an append, start_sync,
/// wait_for_sync, read_at, size.
pub(super) const FILL_SCRIPTS: [&[u32]; 3] = [
    &[14, 3, 3, 23, 33, 18, 8, 23, 27, 3, 30, 31, 32, 28, 30, 13],
    &[3, 23, 3, 33, 0, 3, 8, 23, 33],
    &[14, 3, 11, 22, 33, 16],
];

/// A scripted page-filling case: pages of 8 bytes, a write buffer of `capacity` bytes, a synced
/// session of one partial page, then the steps of `script` with arguments drawn from `seed`. A
/// buffer of 0 bytes writes every append that holds a full page past the tip directly.
pub(super) fn fill_case(seed: u64, script: &[u32], capacity: usize) -> PagedCase {
    let mut rng = TestRng::new(seed);
    PagedCase {
        page_size: 8,
        capacity: [capacity, capacity],
        seed,
        session: vec![(payload(&mut rng, 5), true)],
        tamper: Tamper::None,
        script: script.to_vec(),
        fill: true,
        fixed: None,
    }
}

/// The selector of a truncate to the length the last scan returned: the truncate of
/// `Paged.Spec.truncate_healthy`. Scripts name it, and the random steps draw below it.
const TRIM: u32 = 34;

/// The selectors of the truncate cases ([trim_case]): a scan, the truncate to its length, size,
/// into, an append, sync and size.
const TRIM_SCRIPT: [u32; 7] = [25, TRIM, 16, 14, 3, 8, 16];

/// The step of [TRIM_SCRIPT], from 0, that truncates.
pub(super) const TRIM_STEP: usize = 1;

/// The blobs of the truncate cases, pages of 8 bytes each followed by a record of two checksum
/// slots. Recovery keeps both pages of each: it validates only the last page, which is full. The
/// scan stops below them, so the truncate to its length shrinks:
///
/// ```text
///  blob   page 0                     page 1            scan   truncate
///  exC2   20 zero bytes, no slot     8 bytes, valid    0      to a page boundary: resize
///         covers its bytes
///  part   5 bytes, valid, partial    8 bytes, valid    5      into page 0: resize, read page
///                                                             0, rewrite its record
/// ```
///
/// The first is `exC2` of `Proofs/PagedWitnessShrink.lean`.
pub(super) fn trim_blobs() -> [Vec<u8>; 2] {
    // A page of 8 bytes holding `data`, a slot with its length and CRC-32C, an empty slot.
    let page = |data: &[u8]| {
        let mut p = data.to_vec();
        p.resize(8, 0);
        p.extend_from_slice(&(data.len() as u16).to_be_bytes());
        p.extend_from_slice(&Crc32::checksum(data).to_be_bytes());
        p.extend_from_slice(&[0; 6]);
        p
    };
    let mut exc2 = vec![0u8; 20];
    exc2.extend(page(&[0; 8]));
    let mut part = page(&[1, 2, 3, 4, 5]);
    part.extend(page(&[6, 7, 8, 9, 10, 11, 12, 13]));
    [exc2, part]
}

/// A truncate case: [TRIM_SCRIPT] with pages of 8 bytes and the floor buffer, on the blob the
/// case's disk names. Its append adds one byte, which completes no page.
pub(super) fn trim_case() -> PagedCase {
    PagedCase {
        page_size: 8,
        capacity: [0, 0],
        seed: 0,
        session: Vec::new(),
        tamper: Tamper::None,
        script: TRIM_SCRIPT.to_vec(),
        fill: false,
        fixed: Some(vec![9]),
    }
}

/// The result line of a `read_into`: the bytes read, or the error.
fn read_into_line(r: Result<(), commonware_runtime::Error>, buf: &[u8]) -> String {
    match r {
        Ok(()) => format!("result read_into ok {}", hex(buf)),
        Err(e) => format!("result err {}", errors::runtime(&e)),
    }
}

/// The result line of a `read_at`: the bytes of the buffer list, coalesced, or the error.
fn read_at_line(r: Result<IoBufs, commonware_runtime::Error>) -> String {
    match r {
        Ok(bufs) => format!("result read_at ok {}", hex(bufs.coalesce().as_ref())),
        Err(e) => format!("result err {}", errors::runtime(&e)),
    }
}

/// A step on one of the sealed handles, chosen by `sel` (29 to 32): `Sealed::size`,
/// `Sealed::read_into`, `Sealed::try_read_sync_into` or `Sealed::read_at` of a range that starts
/// in the page that holds the handle's last byte, or at `base` in a page-filling case, and ends up
/// to one byte past it.
async fn sealed_step(
    rng: &mut TestRng,
    log: &Log,
    sealed: &[Sealed<RecBlob>],
    ps: u64,
    base: Option<u64>,
    sel: u32,
) {
    let k = rng.random_range(0..sealed.len());
    let x = &sealed[k];
    let size = x.size();
    let lo = base.map_or(size - size % ps, |b| b.min(size));
    let off = rng.random_range(lo..=size);
    let len = rng.random_range(0..=(size - off) + 1) as usize;
    match sel {
        29 => {
            log.push(format!("step sealed_size {k}"));
            log.push(format!("result size {size}"));
        }
        30 => {
            log.push(format!("step sealed_read {k} {off} {len}"));
            let mut buf = vec![0u8; len];
            let r = x.read_into(&mut buf, off).await;
            log.push(read_into_line(r, &buf));
        }
        31 => {
            log.push(format!("step sealed_try_read {k} {off} {len}"));
            let mut buf = vec![0u8; len];
            let hit = x.try_read_sync_into(&mut buf, off);
            log.push(format!("result read {hit} {}", hex(&buf)));
        }
        _ => {
            log.push(format!("step sealed_read_at {k} {off} {len}"));
            log.push(read_at_line(x.read_at(off, len).await));
        }
    }
}

/// The steps of run 1 on the recovered writer: each drawn from the writer's state, or for a
/// scripted case its selector from the script with the arguments drawn. A started sync is
/// awaited at its `await` step, or at the end. Once the writer is gone (sealed, or failed), the
/// steps read the sealed handles.
async fn steps(rng: &mut TestRng, log: &Log, case: &PagedCase, mut w: Option<W<RecBlob>>) -> Held {
    let ps = u64::from(case.page_size);
    // A page-filling case reads from `base`, the first byte of the page that held the recovered
    // size, and keeps its size up to `end`, so at most `CACHE_PAGES` full pages lie between.
    let base = case.fill.then(|| {
        let size = w.as_ref().map_or(0, |w| both!(w, x => x.size()));
        size - size % ps
    });
    let end = base.map(|b| b + CACHE_PAGES as u64 * ps + ps - 1);
    // The first byte a read of the writer may start at, for its size.
    let lo = |size: u64| base.unwrap_or(size - size % ps);
    let mut handle: Option<Handle<()>> = None;
    let mut sealed: Vec<Sealed<RecBlob>> = Vec::new();
    // Whether the writer is in its append phase and its last step was a start_sync that returned
    // Ok: its started sync covers every byte (`Paged.Spec.waitStarted_spec`). Size and needs_sync
    // change neither the writer nor the storage and keep it.
    let mut started = false;
    // The length the last scan returned: the target of a truncate of [TRIM].
    let mut scanned: Option<u64> = None;
    let count = if case.script.is_empty() {
        rng.random_range(1..10usize)
    } else {
        case.script.len()
    };
    for i in 0..count {
        let sel = match case.script.get(i) {
            Some(&sel) => sel,
            None => rng.random_range(0..34u32),
        };
        let Some(cur) = w.take() else {
            if sealed.is_empty() {
                break;
            }
            log.step(i);
            if sel == 13 && handle.is_some() {
                log.push("step await".into());
                log.push(awaited(handle.take().expect("handle").await));
            } else {
                sealed_step(rng, log, &sealed, ps, base, 29 + sel % 4).await;
            }
            continue;
        };
        log.step(i);
        let size = both!(&cur, x => x.size());
        // The bytes an append may add: up to the end of the tip's page, or up to `end`.
        let room = end.map_or(ps - 1 - size % ps, |e| e - size);
        let after_start = std::mem::take(&mut started);
        w = match sel {
            0..3 if matches!(cur, W::Rec(_)) => {
                let target = match rng.random_range(0..4u32) {
                    0 => size + rng.random_range(0..3),
                    1 => size - size % ps,
                    _ => rng.random_range(0..=size),
                };
                // A page-filling case keeps the pages it may read.
                let target = base.map_or(target, |b| target.max(b));
                log.push(format!("step truncate {target}"));
                let W::Rec(r) = cur else { unreachable!() };
                let r = r.truncate(target).await;
                log.push(done(&r));
                r.ok().map(W::Rec)
            }
            3..8 if room > 0 => {
                let bytes = match &case.fixed {
                    Some(b) => b.clone(),
                    None => {
                        let n = rng.random_range(0..=room.min(40)) as usize;
                        payload(rng, n)
                    }
                };
                // An append next to a sealed handle: the handle keeps its view.
                let step = if sealed.is_empty() {
                    "append"
                } else {
                    "append_sealed"
                };
                log.push(format!("step {step} {}", hex(&bytes)));
                let r = both!(cur, x => x.append(&bytes).await.map(|(x, o)| (W::from(x), o)));
                log.push(match &r {
                    Ok((_, o)) => format!("result ok {o}"),
                    Err(e) => format!("result err {}", errors::runtime(e)),
                });
                r.ok().map(|(x, _)| x)
            }
            8..11 => {
                log.push("step sync".into());
                let r = both!(cur, x => x.sync().await.map(W::from));
                log.push(done(&r));
                r.ok()
            }
            11 | 12 if handle.is_none() => {
                log.push("step start_sync".into());
                let r = both!(cur, x => x.start_sync().await.map(|(x, h)| (W::from(x), h)));
                log.push(done(&r));
                r.ok().map(|(x, h)| {
                    handle = Some(h);
                    started = matches!(x, W::App(_));
                    x
                })
            }
            13 if handle.is_some() => {
                log.push("step await".into());
                log.push(awaited(handle.take().expect("handle").await));
                Some(cur)
            }
            14 | 15 => match cur {
                W::Rec(r) => {
                    log.push("step into".into());
                    log.push("result ok".into());
                    Some(W::App(Writer::from(r)))
                }
                app => Some(app),
            },
            16 => {
                log.push("step size".into());
                log.push(format!("result size {size}"));
                started = after_start;
                Some(cur)
            }
            17 => {
                log.push("step needs_sync".into());
                let n = both!(&cur, x => x.needs_sync());
                log.push(format!("result needs_sync {n}"));
                started = after_start;
                Some(cur)
            }
            20 | 21 if room > 0 => {
                let n = rng.random_range(0..=room.min(40)) as usize;
                let bytes = payload(rng, n);
                log.push(format!("step try_append {}", hex(&bytes)));
                let mut cur = cur;
                let r = both!(&mut cur, x => x.try_append(&bytes));
                log.push(format!(
                    "result try_append {}",
                    r.map_or("none".into(), |o| o.to_string())
                ));
                Some(cur)
            }
            22 => {
                let step = if after_start {
                    "wait_started"
                } else {
                    "wait_for_sync"
                };
                log.push(format!("step {step}"));
                let r = both!(cur, x => x.wait_for_sync().await.map(W::from));
                log.push(done(&r));
                r.ok()
            }
            23 | 24 => {
                let off = rng.random_range(lo(size)..=size);
                let len = rng.random_range(0..=(size - off)) as usize;
                log.push(format!("step read_into {off} {len}"));
                let mut buf = vec![0u8; len];
                let r = both!(&cur, x => x.read_into(&mut buf, off).await);
                log.push(read_into_line(r, &buf));
                Some(cur)
            }
            25 if matches!(cur, W::Rec(_)) => {
                let n = rng.random_range(1..80usize);
                log.push(format!("step scan {n}"));
                let W::Rec(r) = &cur else { unreachable!() };
                let res = r
                    .recoverable_prefix_len(
                        0,
                        NonZeroUsize::new(n).expect("buffer"),
                        ReadOptions::default(),
                    )
                    .await;
                log.push(match res {
                    Ok(k) => {
                        scanned = Some(k);
                        format!("result scan {k}")
                    }
                    Err(e) => format!("result err {}", errors::runtime(&e)),
                });
                Some(cur)
            }
            26 if matches!(cur, W::App(_)) => {
                log.push("step try_snapshot".into());
                let W::App(x) = &cur else { unreachable!() };
                match x.try_snapshot() {
                    Some(s) => {
                        log.push("result try_snapshot some".into());
                        sealed.push(s);
                    }
                    None => {
                        log.push("result try_snapshot none".into());
                    }
                }
                Some(cur)
            }
            27 if matches!(cur, W::App(_)) => {
                log.push("step snapshot".into());
                let W::App(x) = cur else { unreachable!() };
                let r = x.snapshot().await;
                log.push(done(&r));
                r.ok().map(|(x, s)| {
                    sealed.push(s);
                    W::App(x)
                })
            }
            28 if matches!(cur, W::App(_)) && handle.is_none() => {
                log.push("step seal".into());
                let W::App(x) = cur else { unreachable!() };
                let r = x.seal().await;
                log.push(done(&r));
                if let Ok((s, h)) = r {
                    sealed.push(s);
                    handle = Some(h);
                }
                None
            }
            29..33 if !sealed.is_empty() => {
                sealed_step(rng, log, &sealed, ps, base, sel).await;
                Some(cur)
            }
            33 => {
                let off = rng.random_range(lo(size)..=size);
                let len = rng.random_range(0..=(size - off) + 1) as usize;
                log.push(format!("step read_at {off} {len}"));
                let r = both!(&cur, x => x.read_at(off, len).await);
                log.push(read_at_line(r));
                Some(cur)
            }
            TRIM if matches!(cur, W::Rec(_)) && scanned.is_some() => {
                let target = scanned.expect("a scan returned");
                log.push(format!("step truncate {target}"));
                let W::Rec(r) = cur else { unreachable!() };
                let r = r.truncate(target).await;
                log.push(done(&r));
                r.ok().map(W::Rec)
            }
            _ => {
                let off = rng.random_range(lo(size)..=size);
                let len = rng.random_range(0..=(size - off) + 1) as usize;
                log.push(format!("step read {off} {len}"));
                let mut buf = vec![0u8; len];
                let hit = both!(&cur, x => x.try_read_sync_into(&mut buf, off));
                log.push(format!("result read {hit} {}", hex(&buf)));
                Some(cur)
            }
        };
    }
    if let Some(h) = handle.take() {
        log.push("step await".into());
        log.push(awaited(h.await));
    }
    (w, sealed)
}

//! The operation loop of one trace.

use crate::{Mode, NAMES, PARTITIONS, SLOTS, fault_config, hex, kind, unit};
use commonware_runtime::{
    Blob as _, Handle, ReadOptions, Storage as _, WriteOptions,
    deterministic::{self, Blob, Context, FaultConfig, ResizeConfig},
};
use commonware_utils::{Probability, TestRng};
use futures::FutureExt as _;
use rand::RngExt as _;
use std::{fmt::Write as _, future::Future};

/// The physical offset where blob data starts in layout V1, which every blob of the
/// deterministic runtime has (`dataOffset` in `Runtime/FileOps.lean`).
const DATA_OFFSET: u64 = 4096;

/// The largest offset a blob can have: its physical offset is `i64::MAX`.
const LAST_OFFSET: u64 = i64::MAX as u64 - DATA_OFFSET;

/// State that outlives one run.
struct Trace {
    rng: TestRng,
    out: String,
    mode: Mode,
    max_ops: usize,
}

/// Append one line to the trace.
macro_rules! line {
    ($t:expr, $($arg:tt)*) => {{
        let _ = writeln!($t.out, $($arg)*);
    }};
}

pub(crate) fn trace(seed: u64, mode: Mode, max_ops: usize) -> String {
    let mut rng = TestRng::new(seed);
    let faults = fault_config(&mut rng);
    let runs = rng.random_range(1..=5usize);
    let mut t = Trace {
        rng,
        out: String::new(),
        mode,
        max_ops,
    };
    line!(t, "# seed {seed} mode {mode:?}");
    line!(t, "# faults {faults:?}");
    let cfg = deterministic::Config::new()
        .with_seed(seed)
        .with_storage_fault_config(faults);
    let mut runner = deterministic::Runner::new(cfg);

    // Every run ends in the unclean shutdown of the runner. The last run only observes the disk
    // that the previous shutdown left.
    for k in 0..=runs {
        let last = k == runs;
        let (_, checkpoint) = runner.start_and_recover(|ctx| run(ctx, &mut t, k, last));
        runner = deterministic::Runner::from(checkpoint);
    }
    line!(t, "end");
    t.out
}

/// The durable logical contents of every blob name, as the runtime stores them.
fn observe_disk(ctx: &Context, t: &mut Trace, tag: &str) {
    for p in PARTITIONS {
        for n in NAMES {
            let d = ctx.logical_blob(p, n).map_or("none".into(), |d| hex(&d));
            line!(t, "{tag} {p} {} {d}", hex(n));
        }
    }
}

/// Which partitions exist, from a scan with scan faults switched off. A zero rate draws no
/// randomness.
async fn observe_partitions(ctx: &Context, t: &mut Trace) {
    let cfg = ctx.storage_fault_config();
    let saved = cfg.read().scan_rate;
    cfg.write().scan_rate = None;
    for p in PARTITIONS {
        let state = if ctx.scan(p).await.is_ok() {
            "present"
        } else {
            "missing"
        };
        line!(t, "part {p} {state}");
    }
    cfg.write().scan_rate = saved;
}

/// Whether a read of `n` bytes at offset 0 succeeds.
async fn fits(blob: &Blob, n: usize) -> bool {
    blob.read_at(0, n, ReadOptions::default()).await.is_ok()
}

/// What a read observes on the handle: its whole visible contents. Read faults are switched
/// off for the probe so that it never fails. A zero rate draws no randomness.
pub(crate) async fn visible(ctx: &Context, blob: &Blob) -> Vec<u8> {
    let cfg = ctx.storage_fault_config();
    let saved = cfg.read().read_rate;
    cfg.write().read_rate = None;
    let mut hi = 64usize;
    while fits(blob, hi).await {
        hi *= 2;
    }
    let mut lo = 0usize;
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if fits(blob, mid).await {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let bytes = blob
        .read_at(0, lo, ReadOptions::default())
        .await
        .expect("probe read within the visible length")
        .coalesce()
        .as_ref()
        .to_vec();
    cfg.write().read_rate = saved;
    bytes
}

/// Record the visible contents of a slot.
async fn observe_slot(ctx: &Context, t: &mut Trace, slots: &[Option<Blob>], s: usize) {
    if let Some(blob) = &slots[s] {
        let v = visible(ctx, blob).await;
        line!(t, "vis {s} {}", hex(&v));
    }
}

/// A random slot that holds a handle, if any.
fn occupied(rng: &mut TestRng, slots: &[Option<Blob>]) -> Option<usize> {
    let live: Vec<usize> = (0..SLOTS).filter(|&s| slots[s].is_some()).collect();
    (!live.is_empty()).then(|| live[rng.random_range(0..live.len())])
}

/// A random empty slot, if any.
fn empty(rng: &mut TestRng, slots: &[Option<Blob>]) -> Option<usize> {
    let free: Vec<usize> = (0..SLOTS).filter(|&s| slots[s].is_none()).collect();
    (!free.is_empty()).then(|| free[rng.random_range(0..free.len())])
}

/// A random partition name. In `Edges` mode it is rarely one the runtime must reject.
fn partition(t: &mut Trace) -> &'static str {
    let rng = &mut t.rng;
    if t.mode == Mode::Edges && rng.random_bool(0.03) {
        ["p.x", "a/b"][rng.random_range(0..2)]
    } else {
        PARTITIONS[rng.random_range(0..PARTITIONS.len())]
    }
}

/// Random payload bytes.
pub(crate) fn payload(rng: &mut TestRng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.random_range(0..=255u8)).collect()
}

/// An offset and length for a write. In `Main` mode an offset near the limit always overflows
/// together with the length, which the fault layer rejects before any other effect.
fn write_range(t: &mut Trace) -> (u64, usize) {
    let rng = &mut t.rng;
    let len = if rng.random_bool(0.1) {
        0
    } else {
        rng.random_range(1..=24usize)
    };
    let roll = rng.random_range(0..100u32);
    let off = if roll < 80 {
        rng.random_range(0..64u64)
    } else if roll < 95 || (len == 0 && t.mode == Mode::Main) {
        rng.random_range(64..200u64)
    } else if len == 0 {
        // An empty write at the largest offsets a blob can have, just past them, or at a start
        // whose physical offset passes u64::MAX.
        match rng.random_range(0..3u32) {
            0 => LAST_OFFSET - rng.random_range(0..4u64),
            1 => LAST_OFFSET + 1 + rng.random_range(0..4u64),
            _ => u64::MAX - rng.random_range(0..4u64),
        }
    } else if t.mode == Mode::Edges && roll < 98 {
        // Fits below the largest u64 or the largest file length (i64::MAX), but not once the
        // runtime adds its header of at least 8 bytes. The runtime rejects either write, so
        // none allocates.
        let top = if rng.random_bool(0.5) {
            u64::MAX
        } else {
            i64::MAX as u64
        };
        top - len as u64 - rng.random_range(0..4u64)
    } else {
        u64::MAX - rng.random_range(0..len as u64)
    };
    (off, len)
}

/// An offset and length for a read.
fn read_range(t: &mut Trace) -> (u64, usize) {
    let rng = &mut t.rng;
    let len = rng.random_range(0..=40usize);
    let roll = rng.random_range(0..100u32);
    let off = if roll < 85 || (len == 0 && t.mode == Mode::Main) {
        rng.random_range(0..160u64)
    } else if len == 0 {
        // An empty read at or just past the largest offset a blob can have, or at a start whose
        // physical offset passes u64::MAX.
        match rng.random_range(0..3u32) {
            0 => LAST_OFFSET - rng.random_range(0..4u64),
            1 => LAST_OFFSET + 1 + rng.random_range(0..4u64),
            _ => u64::MAX - rng.random_range(0..4u64),
        }
    } else if roll < 92 {
        1u64 << rng.random_range(20..60u32)
    } else if t.mode == Mode::Edges && roll < 96 {
        u64::MAX - len as u64 - rng.random_range(0..16u64)
    } else {
        u64::MAX - rng.random_range(0..len as u64)
    };
    (off, len)
}

/// A length for a resize, and whether it is next to the limits. Only `Edges` mode goes there,
/// and only to lengths the runtime rejects once it adds its header. A large length that the
/// runtime accepts would allocate it, so none is issued.
fn resize_len(t: &mut Trace) -> (u64, bool) {
    if t.mode == Mode::Edges && t.rng.random_bool(0.05) {
        let len = if t.rng.random_bool(0.5) {
            i64::MAX as u64 - t.rng.random_range(0..4u64)
        } else {
            u64::MAX - t.rng.random_range(0..4u64)
        };
        return (len, true);
    }
    (t.rng.random_range(0..160u64), false)
}

/// One run: observe the disk the last shutdown left, then issue random operations.
async fn run(ctx: Context, t: &mut Trace, k: usize, last: bool) {
    line!(t, "run {k}");
    observe_disk(&ctx, t, "disk");
    observe_partitions(&ctx, t).await;
    if last {
        return;
    }
    let mut slots: [Option<Blob>; SLOTS] = Default::default();
    let mut syncs: Vec<(usize, Handle<()>)> = Vec::new();
    let mut next_hid = 0usize;
    let n_ops = t.rng.random_range(0..=t.max_ops);
    for _ in 0..n_ops {
        if t.rng.random_bool(0.03) {
            break;
        }
        let roll = t.rng.random_range(0..100u32);
        let slot = occupied(&mut t.rng, &slots);
        let mutated = match (roll, slot) {
            (0..12, _) | (12..62, None) => {
                // Open into an empty slot, or drop a handle when every slot is taken.
                match empty(&mut t.rng, &slots) {
                    Some(s) => {
                        let p = partition(t);
                        let n = NAMES[t.rng.random_range(0..NAMES.len())];
                        match ctx.open(p, n).await {
                            Ok((blob, size)) => {
                                line!(t, "open {s} {p} {} ok {size}", hex(n));
                                slots[s] = Some(blob);
                                observe_slot(&ctx, t, &slots, s).await;
                            }
                            Err(e) => line!(t, "open {s} {p} {} err {}", hex(n), kind(&e)),
                        }
                    }
                    None => {
                        let s = t.rng.random_range(0..SLOTS);
                        slots[s] = None;
                        line!(t, "drop {s}");
                    }
                }
                true
            }
            (12..37, Some(s)) => {
                let (off, len) = write_range(t);
                let bytes = payload(&mut t.rng, len);
                let sync = t.rng.random_bool(0.3);
                let dont_cache = t.rng.random_bool(0.1);
                let mut opts = WriteOptions::default();
                if sync {
                    opts |= WriteOptions::SYNC;
                }
                if dont_cache {
                    opts |= WriteOptions::DONT_CACHE;
                }
                let blob = slots[s].as_ref().expect("occupied");
                let r = blob.write_at(off, bytes.clone(), opts).await;
                // The options field: bit 0 is SYNC, bit 1 is DONT_CACHE.
                line!(
                    t,
                    "write {s} {off} {} {} {}",
                    hex(&bytes),
                    u8::from(sync) | (u8::from(dont_cache) << 1),
                    unit(&r)
                );
                observe_slot(&ctx, t, &slots, s).await;
                true
            }
            (37..45, Some(s)) => {
                let (len, edge) = resize_len(t);
                // A failed resize may stop at a random length below the requested one, which
                // the runtime would allocate. Resize faults are off for a length at the limit.
                let cfg = ctx.storage_fault_config();
                let saved = cfg.read().resize_rate;
                if edge {
                    cfg.write().resize_rate = None;
                }
                let r = slots[s].as_ref().expect("occupied").resize(len).await;
                cfg.write().resize_rate = saved;
                line!(t, "resize {s} {len} {}", unit(&r));
                observe_slot(&ctx, t, &slots, s).await;
                true
            }
            (45..53, Some(s)) => {
                let r = slots[s].as_ref().expect("occupied").sync().await;
                line!(t, "sync {s} {}", unit(&r));
                true
            }
            (53..57, Some(s)) => {
                let h = slots[s].as_ref().expect("occupied").start_sync().await;
                line!(t, "ssync {s} {next_hid}");
                syncs.push((next_hid, h));
                next_hid += 1;
                false
            }
            (57..62, Some(_)) | (62..66, _) if !syncs.is_empty() => {
                // Await a pending sync handle, or drop one without awaiting it.
                let i = t.rng.random_range(0..syncs.len());
                let (hid, h) = syncs.remove(i);
                if t.rng.random_bool(0.85) {
                    let r = h.await;
                    line!(t, "await {hid} {}", unit(&r));
                } else {
                    drop(h);
                    line!(t, "dsync {hid}");
                }
                true
            }
            (66..78, Some(s)) => {
                let (off, len) = read_range(t);
                let (op, opts) = if t.rng.random_bool(0.1) {
                    ("readdc", ReadOptions::DONT_CACHE)
                } else {
                    ("read", ReadOptions::default())
                };
                let r = slots[s]
                    .as_ref()
                    .expect("occupied")
                    .read_at(off, len, opts)
                    .await;
                match r {
                    Ok(b) => line!(t, "{op} {s} {off} {len} ok {}", hex(b.coalesce().as_ref())),
                    Err(e) => line!(t, "{op} {s} {off} {len} err {}", kind(&e)),
                }
                false
            }
            (78..84, Some(s)) => {
                slots[s] = None;
                line!(t, "drop {s}");
                false
            }
            (92..96, Some(s)) => {
                pending_window(&ctx, t, &slots, s).await;
                true
            }
            (84..92, _) => {
                let p = partition(t);
                let n =
                    (!t.rng.random_bool(0.15)).then(|| NAMES[t.rng.random_range(0..NAMES.len())]);
                let r = ctx.remove(p, n).await;
                line!(t, "remove {p} {} {}", n.map_or("*".into(), hex), unit(&r));
                true
            }
            _ => {
                let p = partition(t);
                match ctx.scan(p).await {
                    Ok(names) => {
                        let names: Vec<String> = names.iter().map(|n| hex(n)).collect();
                        line!(t, "scan {p} ok {}", names.join(" "));
                    }
                    Err(e) => line!(t, "scan {p} err {}", kind(&e)),
                }
                false
            }
        };
        if mutated {
            observe_disk(&ctx, t, "dur");
        }
    }
    shutdown(&ctx, t, &mut slots).await;
}

/// A window of mutations of the blob in slot `s` whose futures are polled once and dropped,
/// with reads of the blob between them, ended by a settle.
///
/// A dropped mutation stays accepted. It takes effect at a later storage call, the pending
/// ones in an order the runtime draws, and a read sees each one not at all, partway or whole
/// (`FaultConfig::reorder_rate`). The settle drives every pending mutation with the reorder rate
/// at zero, so the `vis` line after it reads the blob with nothing pending.
///
/// ```text
///  pwrite s off bytes opts pending|<result>   the result if the first poll returned one
///  presize s len pending|<result>
///  read s off len ok <bytes>|err <kind>       sees the pending mutations in stages
///  settle s                                   every pending mutation has taken effect
///  vis s <bytes>
/// ```
///
/// Write, resize and sync faults are off in the window (the sync of a SYNC write can fail): the
/// result of a dropped future is not seen, so a failure could only be read off the bytes. Read
/// faults stay on.
async fn pending_window(ctx: &Context, t: &mut Trace, slots: &[Option<Blob>], s: usize) {
    let cfg = ctx.storage_fault_config();
    let (write_rate, resize_rate, sync_rate, reorder_rate) = {
        let c = cfg.read();
        (c.write_rate, c.resize_rate, c.sync_rate, c.reorder_rate)
    };
    // Half the windows pass over pending mutations at 3/4, so that more of them are still
    // pending when a read stages them.
    let passes = t.rng.random_bool(0.5);
    {
        let mut c = cfg.write();
        c.write_rate = None;
        c.resize_rate = None;
        c.sync_rate = None;
        if passes {
            c.reorder_rate = Probability::new(3, 4).expect("valid probability");
        }
    }
    // Offsets and lengths are small so that the mutations and the reads overlap: an order of
    // the pending mutations shows only where they meet.
    let blob = slots[s].as_ref().expect("occupied");
    for _ in 0..t.rng.random_range(1..=3usize) {
        if t.rng.random_bool(0.75) {
            let off = t.rng.random_range(0..12u64);
            let len = t.rng.random_range(1..=12usize);
            let bytes = payload(&mut t.rng, len);
            let sync = t.rng.random_bool(0.2);
            let opts = if sync {
                WriteOptions::SYNC
            } else {
                WriteOptions::default()
            };
            let r = blob.write_at(off, bytes.clone(), opts).now_or_never();
            let r = r.as_ref().map_or_else(|| "pending".into(), unit);
            line!(t, "pwrite {s} {off} {} {} {r}", hex(&bytes), u8::from(sync));
        } else {
            let len = t.rng.random_range(0..24u64);
            let r = blob.resize(len).now_or_never();
            let r = r.as_ref().map_or_else(|| "pending".into(), unit);
            line!(t, "presize {s} {len} {r}");
        }
        for _ in 0..t.rng.random_range(0..=2usize) {
            let off = t.rng.random_range(0..12u64);
            let len = t.rng.random_range(1..=24usize);
            match blob.read_at(off, len, ReadOptions::default()).await {
                Ok(b) => line!(t, "read {s} {off} {len} ok {}", hex(b.coalesce().as_ref())),
                Err(e) => line!(t, "read {s} {off} {len} err {}", kind(&e)),
            }
        }
    }

    // Settle: an empty read drives every pending mutation once the reorder rate is zero. It
    // draws no fault.
    cfg.write().reorder_rate = Probability::new(0, 1).expect("valid probability");
    let settled = blob.read_at(0, 0, ReadOptions::default()).await;
    assert!(settled.is_ok(), "an empty read at offset 0 succeeds");
    {
        let mut c = cfg.write();
        c.write_rate = write_rate;
        c.resize_rate = resize_rate;
        c.sync_rate = sync_rate;
        c.reorder_rate = reorder_rate;
    }
    line!(t, "settle {s}");
    observe_slot(ctx, t, slots, s).await;
}

/// End the run. A clean shutdown syncs and drops every handle first. Either way the runner then
/// crashes the storage, which resolves whatever is still unsynced.
async fn shutdown(ctx: &Context, t: &mut Trace, slots: &mut [Option<Blob>; SLOTS]) {
    if t.rng.random_bool(0.4) {
        for (s, slot) in slots.iter_mut().enumerate() {
            if let Some(blob) = slot.take() {
                let r = blob.sync().await;
                line!(t, "sync {s} {}", unit(&r));
                observe_disk(ctx, t, "dur");
                line!(t, "drop {s}");
            }
        }
    }
    line!(t, "crash");
}

/// A fixed trace: a failed resize of a removed blob after a SYNC write to it returned
/// `BlobMissing`. The resize stops between the length the write left and the target.
///
/// ```text
///  open p0/a          live = []         fault layer size = 0
///  remove p0/a
///  write 0..16 SYNC   live = 16 bytes   Err(BlobMissing), fault layer size 16
///  resize 4           fails, stops at a random length in 5..=15
/// ```
pub(crate) fn removed_resize(seed: u64) -> String {
    let faults = FaultConfig {
        resize_rate: Some(ResizeConfig {
            failure_rate: Probability::new(1, 1).expect("valid"),
            partial_rate: Probability::new(1, 1).expect("valid"),
        }),
        ..FaultConfig::default()
    };
    let mut t = Trace {
        rng: TestRng::new(seed),
        out: String::new(),
        mode: Mode::Edges,
        max_ops: 0,
    };
    line!(t, "# scenario removed_resize seed {seed}");
    line!(t, "# faults {faults:?}");
    let cfg = deterministic::Config::new()
        .with_seed(seed)
        .with_storage_fault_config(faults);
    let runner = deterministic::Runner::new(cfg);
    runner
        .start_and_recover(|ctx| async move {
            line!(t, "run 0");
            observe_disk(&ctx, &mut t, "disk");
            let (blob, size) = ctx.open("p0", b"a").await.expect("open");
            line!(t, "open 0 p0 {} ok {size}", hex(b"a"));
            let slots = [Some(blob), None, None];
            observe_slot(&ctx, &mut t, &slots, 0).await;
            let r = ctx.remove("p0", Some(b"a")).await;
            line!(t, "remove p0 {} {}", hex(b"a"), unit(&r));
            let blob = slots[0].as_ref().expect("open");
            let bytes = vec![0xab; 16];
            let r = blob.write_at(0, bytes.clone(), WriteOptions::SYNC).await;
            line!(t, "write 0 0 {} 1 {}", hex(&bytes), unit(&r));
            observe_slot(&ctx, &mut t, &slots, 0).await;
            let r = blob.resize(4).await;
            line!(t, "resize 0 4 {}", unit(&r));
            observe_slot(&ctx, &mut t, &slots, 0).await;
            line!(t, "crash");
            line!(t, "end");
            t.out
        })
        .0
}
/// One run of a fixed script on a fresh runtime without faults, ended by a crash.
fn scripted<Fut>(seed: u64, name: &str, body: impl FnOnce(Context, Trace) -> Fut) -> String
where
    Fut: Future<Output = Trace>,
{
    let faults = FaultConfig::default();
    let mut t = Trace {
        rng: TestRng::new(seed),
        out: String::new(),
        mode: Mode::Edges,
        max_ops: 0,
    };
    line!(t, "# scenario {name} seed {seed}");
    line!(t, "# faults {faults:?}");
    let cfg = deterministic::Config::new()
        .with_seed(seed)
        .with_storage_fault_config(faults);
    let runner = deterministic::Runner::new(cfg);
    runner
        .start_and_recover(|ctx| async move {
            line!(t, "run 0");
            observe_disk(&ctx, &mut t, "disk");
            let mut t = body(ctx, t).await;
            line!(t, "crash");
            line!(t, "end");
            t.out
        })
        .0
}

/// Open `p0/a` into slot 0 and return the slots.
async fn open_a(ctx: &Context, t: &mut Trace) -> [Option<Blob>; SLOTS] {
    let (blob, size) = ctx.open("p0", b"a").await.expect("open");
    line!(t, "open 0 p0 {} ok {size}", hex(b"a"));
    let slots = [Some(blob), None, None];
    observe_slot(ctx, t, &slots, 0).await;
    slots
}

/// Remove `p0/a`, the blob that slot 0 holds.
async fn remove_a(ctx: &Context, t: &mut Trace) {
    let r = ctx.remove("p0", Some(b"a")).await;
    line!(t, "remove p0 {} {}", hex(b"a"), unit(&r));
    observe_disk(ctx, t, "dur");
}

/// An empty write through slot 0.
async fn empty_write(ctx: &Context, t: &mut Trace, slots: &[Option<Blob>], off: u64, sync: bool) {
    let opts = if sync {
        WriteOptions::SYNC
    } else {
        WriteOptions::default()
    };
    let blob = slots[0].as_ref().expect("open");
    let r = blob.write_at(off, Vec::<u8>::new(), opts).await;
    line!(t, "write 0 {off} x {} {}", u8::from(sync), unit(&r));
    observe_slot(ctx, t, slots, 0).await;
}

/// An empty read through slot 0.
async fn empty_read(t: &mut Trace, slots: &[Option<Blob>], off: u64) {
    let blob = slots[0].as_ref().expect("open");
    match blob.read_at(off, 0, ReadOptions::default()).await {
        Ok(b) => line!(t, "read 0 {off} 0 ok {}", hex(b.coalesce().as_ref())),
        Err(e) => line!(t, "read 0 {off} 0 err {}", kind(&e)),
    }
}

/// A fixed trace: empty reads and writes at the limits of the offsets a blob can have.
///
/// ```text
///  physical start   read     write, live or removed, both options
///  i64::MAX         Ok       Ok
///  i64::MAX + 1     Ok       OffsetOverflow
///  past u64::MAX    Ok       OffsetOverflow
/// ```
pub(crate) fn empty_limits(seed: u64) -> String {
    scripted(seed, "empty_limits", |ctx, mut t| async move {
        let slots = open_a(&ctx, &mut t).await;
        for off in [LAST_OFFSET, LAST_OFFSET + 1, u64::MAX] {
            empty_read(&mut t, &slots, off).await;
        }
        for sync in [false, true] {
            for off in [LAST_OFFSET, LAST_OFFSET + 1, u64::MAX] {
                empty_write(&ctx, &mut t, &slots, off, sync).await;
            }
        }
        remove_a(&ctx, &mut t).await;
        for sync in [false, true] {
            for off in [LAST_OFFSET, LAST_OFFSET + 1, u64::MAX] {
                empty_write(&ctx, &mut t, &slots, off, sync).await;
            }
        }
        t
    })
}

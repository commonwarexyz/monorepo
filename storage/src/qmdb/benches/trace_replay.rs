//! Replays a recorded state-transition trace (a `statedump` `trace.bin`) into a
//! `current::ordered::variable` QMDB with a partitioned index (P=3), timing the
//! per-block read and write path. Durability is pipelined: each commit boundary
//! starts an in-flight `start_sync` whose fsync overlaps the next blocks' processing.
//!
//! The trace format is account-model state access: per-block groups of account and
//! storage reads, writes, balance/nonce/code updates. Any producer of the format
//! works; the reference producer is an instrumented Ethereum client, and the record
//! encodings carry that lineage (20-byte addresses, 32-byte slots and words).
//!
//! # Trace format
//!
//! A trace is a stream of record groups. Each group starts with a 16-byte header:
//!
//! ```text
//! block[8]  u64 LE  block number
//! tx[4]     u32 LE  transaction index (0xFFFFFFFF for a block-finalization group)
//! nrec[4]   u32 LE  number of records that follow
//! ```
//!
//! followed by `nrec` records, each a tag byte and fixed-width fields:
//!
//! ```text
//! 0x01 SREAD   addr[20] slot[32]           storage read
//! 0x02 SWRITE  addr[20] slot[32] word[32]  storage write (all-zero word = delete)
//! 0x03 AREAD   addr[20]                    account read
//! 0x04 BAL     addr[20] balance[32]        balance update
//! 0x05 NONCE   addr[20] nonce[8]           nonce update (u64 BE)
//! 0x06 CODE    addr[20] codehash[32]       code hash update
//! ```
//!
//! A block's groups must be contiguous and block numbers must not decrease. The
//! replayer folds all of a block's groups into one batch and ignores the tx index.
//! A trace ends between groups: one that stops inside a header or a record is malformed.
//!
//! Keys are `Sha256(addr)` (accounts) and `Sha256(addr || slot)` (storage): a
//! uniform, collision-free 32-byte mapping. Account values are the 72-byte record
//! `nonce[8] || balance[32] || codeHash[32]`; storage values are the 32-byte word.
//! A zero storage write is a delete.
//!
//! Usage:
//!   cargo bench -p commonware-storage --bench trace_replay -- \
//!     <trace.bin> [mode] [commit_every] [max_blocks] [page_cache_pages] [threads] [storage_dir] [prune_every]
//!
//! `mode` is `builder` (reads discovered serially during execution) or `follower`
//! (full access lists known up front). `<trace.bin>` may be `-` to stream from stdin.
//!
//! Environment:
//!   REPLAY_KEEP            keep (and reopen) an existing database instead of starting fresh
//!   REPLAY_INIT_CONC       init concurrency (default: threads)
//!   REPLAY_METRICS_ADDR    serve the metrics registry over HTTP (e.g. 127.0.0.1:9464)
//!   REPLAY_METRICS_OUT     write the full metrics dump to this path at exit
//!   REPLAY_TRACE           export OTLP spans; REPLAY_TRACE_ENDPOINT / _NAME / _RATE tune it
//!   REPLAY_ALIGNED         size logical pages so each physical page fills 4096 bytes
//!   REPLAY_N               bitmap chunk bytes, read at build time (default 32)
//!   REPLAY_PREFETCH_FLOOR  after each block, warm the operations the next block's floor raise
//!                          reads, sized as the most this block's raise could read
//!
//! Without `REPLAY_KEEP`, the replay starts from an empty `storage_dir`. It opens the trace
//! first, then deletes what `storage_dir` holds only if an earlier replay created the
//! directory, which a `.trace_replay` file in it records. It exits instead if the directory
//! holds anything else, or a `.protected` file.

use commonware_allocator::mimalloc::{Config, MiMalloc};
use commonware_codec::RangeCfg;
use commonware_cryptography::{DigestOf, Hasher as _, Sha256};
use commonware_parallel::Rayon;
use commonware_runtime::{
    Clock as _, Handle, Runner as _, Spawner as _, Strategizer as _, Supervisor as _,
    buffer::paged::CacheRef,
    tokio::{
        Config as RConfig, Context, Runner,
        telemetry::{self, Logs},
        tracing::Config as OtlpConfig,
    },
};
use commonware_storage::{
    journal::{authenticated, contiguous::variable::Config as VConfig},
    merkle::mmb,
    qmdb::{
        any::batch::Slot,
        current::Config as CurrentConfig,
        floor::{Policy, Proportional},
    },
    translator::FourCap,
};
use commonware_utils::{NZU16, NZU64, NZUsize};
use std::{
    collections::{HashMap, HashSet},
    io::{BufReader, Read},
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    time::{Duration, Instant},
};
use tracing::Level;

type Digest = DigestOf<Sha256>;
type Key = Digest;
type Value = Vec<u8>;
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc::new(Config::DEFAULT);

const P: usize = 3;
/// Bitmap chunk bytes, set at build time with `REPLAY_N` (default 32).
const N: usize = match option_env!("REPLAY_N") {
    Some(n) => parse_usize(n),
    None => 32,
};

const fn parse_usize(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut n = 0;
    while i < bytes.len() {
        assert!(
            bytes[i].is_ascii_digit(),
            "REPLAY_N must be a decimal integer"
        );
        n = n * 10 + (bytes[i] - b'0') as usize;
        i += 1;
    }
    n
}

type Db = commonware_storage::qmdb::current::ordered::variable::partitioned::Db<
    mmb::Family,
    Context,
    Key,
    Value,
    Sha256,
    FourCap,
    P,
    N,
    Rayon,
>;

type ReplayConfig = CurrentConfig<FourCap, VConfig<((), (RangeCfg<usize>, ()))>, Rayon>;

const PAGE_SIZE: NonZeroU16 = NZU16!(4096);
const PAGE_CACHE_PAGES: NonZeroUsize = NZUsize!(131_072); // 512 MiB
const ITEMS_PER_BLOB: NonZeroU64 = NZU64!(10_000_000);
const WRITE_BUFFER: NonZeroUsize = NZUsize!(2 * 1024 * 1024);
const REPLAY_BUFFER: NonZeroUsize = NZUsize!(2 * 1024 * 1024);

// Record tags in trace.bin.
const SREAD: u8 = 0x01;
const SWRITE: u8 = 0x02;
const AREAD: u8 = 0x03;
const BAL: u8 = 0x04;
const NONCE: u8 = 0x05;
const CODE: u8 = 0x06;

const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

fn account_key(addr: &[u8]) -> Key {
    Sha256::hash(&[addr])
}
fn storage_key(addr: &[u8], slot: &[u8]) -> Key {
    Sha256::hash(&[addr, slot])
}

/// A fresh account record: nonce 0, balance 0, empty-code hash. Overlaid with a block's field
/// changes for accounts that have no on-disk record yet.
fn default_account_record() -> Vec<u8> {
    let mut v = Vec::with_capacity(72);
    v.extend_from_slice(&[0u8; 8]);
    v.extend_from_slice(&[0u8; 32]);
    v.extend_from_slice(&EMPTY_CODE_HASH);
    v
}

/// The fields of one account changed within a block. Untouched fields are read from the
/// account's current on-disk record at flush, so no cross-block account state is kept in memory.
#[derive(Default)]
struct AccountDelta {
    nonce: Option<[u8; 8]>,
    balance: Option<[u8; 32]>,
    code_hash: Option<[u8; 32]>,
}

/// Overlay a block's field changes onto a 72-byte account record
/// (nonce[8] || balance[32] || codeHash[32]).
fn apply_account_delta(mut rec: Vec<u8>, d: &AccountDelta) -> Vec<u8> {
    if let Some(n) = &d.nonce {
        rec[0..8].copy_from_slice(n);
    }
    if let Some(b) = &d.balance {
        rec[8..40].copy_from_slice(b);
    }
    if let Some(c) = &d.code_hash {
        rec[40..72].copy_from_slice(c);
    }
    rec
}

/// One block's staged mutations. Storage writes carry a full value; account writes carry only
/// the changed fields, reconstructed into a full record from current state at flush.
struct BlockMuts {
    storage: HashMap<Key, Option<Value>>,
    accounts: HashMap<[u8; 20], AccountDelta>,
    reads: Vec<Key>,
}

/// Records, in a storage directory, that this benchmark created it.
const OWNED_MARKER: &str = ".trace_replay";

/// Leave `storage_dir` empty and marked as this benchmark's, ready for a fresh database.
///
/// A directory that already holds something is deleted only if an earlier replay marked it.
/// Otherwise the replay exits, as it does for a directory holding a `.protected` file.
fn fresh_storage_dir(storage_dir: &str) {
    let dir = std::path::Path::new(storage_dir);
    let occupied = match std::fs::read_dir(dir) {
        Ok(mut entries) => entries.next().is_some(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => panic!("inspect storage_dir {storage_dir}: {e}"),
    };
    if occupied {
        if dir.join(".protected").exists() {
            eprintln!("refusing to wipe protected storage_dir {storage_dir}");
            std::process::exit(2);
        }
        if !dir.join(OWNED_MARKER).exists() {
            eprintln!(
                "refusing to wipe storage_dir {storage_dir}: no {OWNED_MARKER} file says an \
                 earlier replay created it. Remove it by hand, or set REPLAY_KEEP to reopen it."
            );
            std::process::exit(2);
        }
        std::fs::remove_dir_all(dir).expect("remove the previous replay's database");
    }
    std::fs::create_dir_all(dir).expect("create storage_dir");
    std::fs::write(dir.join(OWNED_MARKER), b"").expect("mark storage_dir");
}

/// Read the next record-group header, or `None` when the trace ends cleanly before one.
///
/// # Panics
///
/// Panics if the trace ends partway through a header.
fn read_header(r: &mut impl Read) -> Option<[u8; 16]> {
    let mut hdr = [0u8; 16];
    let mut filled = 0;
    while filled < hdr.len() {
        match r.read(&mut hdr[filled..]) {
            Ok(0) if filled == 0 => return None,
            Ok(0) => panic!("trace ends {filled} bytes into a group header"),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => panic!("read trace header: {e}"),
        }
    }
    Some(hdr)
}

// The per-block sync counter resets inside flush_block!; its reset is dead at the final
// (post-loop) flush since the drain + full sync below cover durability regardless.
#[allow(unused_assignments)]
fn main() {
    let raw: Vec<String> = std::env::args().filter(|a| a != "--bench").collect();
    let Some(trace_path) = raw.get(1).cloned() else {
        // Blanket `cargo bench --benches` invocation: no-op without an explicit trace path.
        return;
    };
    if trace_path.starts_with("--") {
        return;
    }
    let mode = raw.get(2).cloned().unwrap_or_else(|| "builder".into());
    let is_builder = match mode.as_str() {
        "builder" => true,
        "follower" => false,
        _ => panic!("mode must be 'builder' (no access lists) or 'follower' (full access lists)"),
    };
    let commit_every: u64 = raw.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
    let max_blocks: u64 = raw.get(4).and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
    let page_cache: NonZeroUsize = raw
        .get(5)
        .and_then(|s| s.parse().ok())
        .unwrap_or(PAGE_CACHE_PAGES);
    let threads: NonZeroUsize = raw
        .get(6)
        .and_then(|s| s.parse().ok())
        .unwrap_or(NZUsize!(8));
    let storage_dir = raw.get(7).cloned().unwrap_or_else(|| {
        std::env::temp_dir()
            .join("trace_replay_db")
            .to_string_lossy()
            .into_owned()
    });
    // Prune to the inactivity floor every N blocks (0 = never; unpruned = log-structured
    // worst case). A production node prunes, so the default replays realistically.
    let prune_every: u64 = raw.get(8).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
    let prefetch_floor = std::env::var("REPLAY_PREFETCH_FLOOR").is_ok();
    // Open the trace before touching storage, so a bad path deletes nothing. The trace streams
    // from a file, or from stdin when the path is "-" (e.g. `zstd -dc trace.zst | trace_replay -`),
    // so the whole file never has to fit in RAM.
    let reader: Box<dyn Read> = if trace_path == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(&trace_path).expect("open trace file"))
    };

    // Fresh DB each run so size + throughput reflect this corpus alone.
    if std::env::var("REPLAY_KEEP").is_err() {
        fresh_storage_dir(&storage_dir);
    }

    eprintln!(
        "trace_replay trace={trace_path} mode={mode} commit_every={commit_every} max_blocks={max_blocks} page_cache={page_cache} threads={threads} prune_every={prune_every} prefetch_floor={prefetch_floor} storage_dir={storage_dir}"
    );

    let sd_for_result = storage_dir.clone();
    let rcfg = RConfig::default().with_storage_directory(storage_dir);
    Runner::new(rcfg).start(|ctx| async move {
        // Optional OTLP trace export. Enable with REPLAY_TRACE=1 to ship the QMDB
        // #[tracing::instrument] spans (merkleize/apply_batch/commit/...) to a local
        // collector (Jaeger on :4318). Whole traces are sampled at REPLAY_TRACE_RATE
        // (default 1%); endpoint/service-name are overridable via env for A/B runs.
        let trace_on = std::env::var("REPLAY_TRACE").is_ok();
        // Optional live metrics endpoint. Set REPLAY_METRICS_ADDR=127.0.0.1:9464 to serve
        // the full registry (page-cache hits/misses, pool, journal counters) over HTTP
        // for mid-run scraping.
        let metrics_addr: Option<std::net::SocketAddr> = std::env::var("REPLAY_METRICS_ADDR")
            .ok()
            .and_then(|s| s.parse().ok());
        if trace_on || metrics_addr.is_some() {
            telemetry::init(
                ctx.child("telemetry"),
                Logs {
                    level: Level::INFO,
                    json: false,
                },
                metrics_addr,
                trace_on.then(|| OtlpConfig {
                    endpoint: std::env::var("REPLAY_TRACE_ENDPOINT")
                        .unwrap_or_else(|_| "http://localhost:4318/v1/traces".to_string()),
                    name: std::env::var("REPLAY_TRACE_NAME")
                        .unwrap_or_else(|_| "trace_replay".to_string()),
                    rate: std::env::var("REPLAY_TRACE_RATE")
                        .ok()
                        .and_then(|s| s.parse::<f64>().ok())
                        .and_then(commonware_utils::Probability::from_f64)
                        .unwrap_or_else(|| {
                            commonware_utils::Probability::from_f64(0.01).unwrap()
                        }),
                }),
            );
        }

        // With REPLAY_ALIGNED, logical pages are sized so each physical page (payload plus CRC)
        // fills exactly 4096 bytes. Otherwise PAGE_SIZE is the logical size.
        let page_size = if std::env::var("REPLAY_ALIGNED").is_ok() {
            commonware_runtime::buffer::paged::page_size(4096)
        } else {
            PAGE_SIZE
        };
        eprintln!("GEOMETRY N={N} logical_page_size={page_size}");
        let pc = CacheRef::new(page_size, page_cache);
        let merkle_config = authenticated::Config {
            partition: "eth-frontier".into(),
            resident_height: Default::default(),
            replay_buffer: REPLAY_BUFFER,
            strategy: ctx.strategy(threads),
        };
        let init_conc = std::env::var("REPLAY_INIT_CONC")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .and_then(NonZeroUsize::new)
            .unwrap_or(threads);
        let cfg: ReplayConfig = CurrentConfig {
                merkle: merkle_config,
                log: VConfig {
                    partition: "eth-var-log".into(),
                    items_per_section: ITEMS_PER_BLOB,
                    compression: None,
                    codec_config: ((), (RangeCfg::new(0..=256), ())),
                    page_cache: pc,
                    write_buffer: WRITE_BUFFER,
                    replay_buffer: REPLAY_BUFFER,
                },
                grafted_metadata_partition: "eth-grafted-metadata".into(),
                translator: FourCap,
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: init_conc,
            };
        let init_start = Instant::now();
        let mut db = Db::init(ctx.child("db"), cfg, None).await.unwrap();
        eprintln!(
            "INIT init_concurrency={} elapsed={:.2}s",
            init_conc,
            init_start.elapsed().as_secs_f64()
        );

        let mut r = BufReader::with_capacity(1 << 20, reader);
        let mut cur_block: Option<u64> = None;
        let mut muts = BlockMuts {
            storage: HashMap::new(),
            accounts: HashMap::new(),
            reads: Vec::new(),
        };
        let mut blocks_done = 0u64;
        let mut total_writes = 0u64;
        let mut total_reads = 0u64;
        let mut pending_commit = 0u64;
        let start = Instant::now();
        let mut read_ns = 0u128;
        let mut write_ns = 0u128;
        let mut prune_ns = 0u128;
        // Write-path phase breakdown (subset of write_ns): merkleize + apply_batch + sync.
        let mut merkleize_ns = 0u128;
        let mut apply_ns = 0u128;
        let mut sync_ns = 0u128;
        // Pipelined durability: hold the in-flight sync started at the previous boundary so its
        // fsync overlaps the next batch of block processing (bounded to one in-flight sync).
        let mut pending_sync: Option<Handle<()>> = None;
        // The floor warm started after the previous block, and the time spent waiting for it.
        let mut floor_warm: Option<Handle<()>> = None;
        let mut warm_wait_ns = 0u128;

        // Helper: flush the accumulated block into QMDB (merkleize + apply, commit every K).
        macro_rules! flush_block {
            () => {{
                // Ordered write set: account writes (reconstructed from current state) first,
                // then storage writes (full value). Parallel key/spec lists let one stage pass
                // cover both, rebuilding each account record from the value staging returns.
                let mut write_keys: Vec<Key> =
                    Vec::with_capacity(muts.accounts.len() + muts.storage.len());
                let mut account_specs: Vec<([u8; 20], AccountDelta)> =
                    Vec::with_capacity(muts.accounts.len());
                for (addr, delta) in muts.accounts.drain() {
                    write_keys.push(account_key(&addr));
                    account_specs.push((addr, delta));
                }
                let n_accounts = account_specs.len();
                let mut storage_vals: Vec<Option<Value>> = Vec::with_capacity(muts.storage.len());
                for (k, v) in muts.storage.drain() {
                    write_keys.push(k);
                    storage_vals.push(v);
                }
                let n_writes = write_keys.len();
                let n_deletes = storage_vals.iter().filter(|v| v.is_none()).count();

                // Distinct touched keys (reads plus writes).
                let mut touched: Vec<Key> = Vec::with_capacity(muts.reads.len() + write_keys.len());
                let mut seen: HashSet<Key> = HashSet::new();
                for k in muts.reads.iter().chain(write_keys.iter()) {
                    if seen.insert(k.clone()) {
                        touched.push(k.clone());
                    }
                }
                total_reads += touched.len() as u64;

                let rt = Instant::now();
                if is_builder {
                    // Builder (no access list): reads discovered serially during execution. Those
                    // reads of account keys double as the current records to overlay this block.
                    let acct_key_set: HashSet<Key> =
                        write_keys[..n_accounts].iter().cloned().collect();
                    let mut acct_cur: HashMap<Key, Option<Value>> = HashMap::new();
                    let rb = db.new_batch();
                    for k in &touched {
                        let v = rb.get(k, &db).await.unwrap();
                        if acct_key_set.contains(k) {
                            acct_cur.insert(k.clone(), v);
                        }
                    }
                    read_ns += rt.elapsed().as_nanos();
                    let wt = Instant::now();
                    let mut wb = db.new_batch();
                    for (i, (_addr, delta)) in account_specs.iter().enumerate() {
                        let rec = acct_cur
                            .get(&write_keys[i])
                            .and_then(|v| v.clone())
                            .unwrap_or_else(default_account_record);
                        wb = wb.write(write_keys[i].clone(), Some(apply_account_delta(rec, delta)));
                        total_writes += 1;
                    }
                    for (j, v) in storage_vals.into_iter().enumerate() {
                        wb = wb.write(write_keys[n_accounts + j].clone(), v);
                        total_writes += 1;
                    }
                    let mt = Instant::now();
                    let m = wb.merkleize(&db).await.unwrap();
                    merkleize_ns += mt.elapsed().as_nanos();
                    let at = Instant::now();
                    db = db.apply_batch(m).await.unwrap();
                    apply_ns += at.elapsed().as_nanos();
                    write_ns += wt.elapsed().as_nanos();
                } else {
                    // Follower (full access list): prefetch read-only keys, then stage the write
                    // keys. Staging returns their current values, which the account writes are
                    // rebuilt from, so no cross-block account state is held in memory.
                    let write_set: HashSet<Key> = write_keys.iter().cloned().collect();
                    let read_only: Vec<&Key> =
                        touched.iter().filter(|k| !write_set.contains(*k)).collect();
                    if !read_only.is_empty() {
                        let _ = db.new_batch().get_many(&read_only, &db).await.unwrap();
                    }
                    let key_refs: Vec<&Key> = write_keys.iter().collect();
                    let (staged, vals) = db.new_batch().stage(&key_refs, &db).await.unwrap();
                    read_ns += rt.elapsed().as_nanos();
                    let wt = Instant::now();
                    let mut slots: Vec<Slot<Value>> = Vec::with_capacity(write_keys.len());
                    for (i, (_addr, delta)) in account_specs.iter().enumerate() {
                        let rec = vals[i].clone().unwrap_or_else(default_account_record);
                        slots.push(Slot::Put(apply_account_delta(rec, delta)));
                        total_writes += 1;
                    }
                    for v in storage_vals {
                        slots.push(v.map_or(Slot::Delete, Slot::Put));
                        total_writes += 1;
                    }
                    let mt = Instant::now();
                    let m = staged.merkleize(slots, Vec::new(), &db).await.unwrap();
                    merkleize_ns += mt.elapsed().as_nanos();
                    let at = Instant::now();
                    db = db.apply_batch(m).await.unwrap();
                    apply_ns += at.elapsed().as_nanos();
                    write_ns += wt.elapsed().as_nanos();
                }

                // Warm the next block's floor raise while that block executes. Its writes are
                // unknown until then, so assume this block's bound. Under `Proportional`, a raise
                // reads at most the entries `limits` grants plus one operation per key its block
                // writes, and a block makes inactive at most one operation per write plus one more
                // per delete.
                if prefetch_floor {
                    let wt = Instant::now();
                    if let Some(prev) = floor_warm.take() {
                        prev.await.unwrap();
                    }
                    warm_wait_ns += wt.elapsed().as_nanos();
                    let limits = Policy::<mmb::Family, Key, Value>::limits(
                        &Proportional,
                        n_writes + n_deletes,
                    );
                    let warm = db.prefetch_floor(db.inactivity_floor(), limits.entries + n_writes);
                    floor_warm = Some(
                        ctx.child("floor_warm")
                            .spawn(move |_| async move { warm.await.unwrap() }),
                    );
                }

                let ct = Instant::now();
                pending_commit += 1;
                if pending_commit >= commit_every {
                    // Await the prior boundary's sync (it ran while these blocks processed),
                    // then start this one in-flight instead of blocking on commit().
                    if let Some(prev) = pending_sync.take() {
                        prev.await.unwrap();
                    }
                    let (ndb, h) = db.start_sync().await.unwrap();
                    db = ndb;
                    pending_sync = Some(h);
                    pending_commit = 0;
                }
                let cd = ct.elapsed().as_nanos();
                write_ns += cd;
                sync_ns += cd;
                muts.reads.clear();
                blocks_done += 1;

                // Periodic prune to the inactivity floor: drop superseded history so the DB
                // stays near active-state size. Prune operates on committed state, so flush
                // any pending commit first (matches the qmdb bench idiom).
                if prune_every > 0 && blocks_done % prune_every == 0 {
                    let pt = Instant::now();
                    if let Some(prev) = floor_warm.take() {
                        prev.await.unwrap();
                    }
                    if pending_commit > 0 {
                        db = db.commit().await.unwrap();
                        pending_commit = 0;
                    }
                    let boundary = db.sync_boundary();
                    db = db.prune(boundary).await.unwrap();
                    prune_ns += pt.elapsed().as_nanos();
                }
            }};
        }

        // The trace ends cleanly only between record groups.
        while let Some(hdr) = read_header(&mut r) {
            let block = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
            let nrec = u32::from_le_bytes(hdr[12..16].try_into().unwrap());

            if cur_block != Some(block) {
                if cur_block.is_some() {
                    flush_block!();
                    if blocks_done >= max_blocks {
                        // The block just flushed is the last one replayed.
                        cur_block = None;
                        break;
                    }
                }
                cur_block = Some(block);
            }

            for _ in 0..nrec {
                let mut tag = [0u8; 1];
                r.read_exact(&mut tag).expect("read record tag");
                match tag[0] {
                    SREAD => {
                        let mut b = [0u8; 52];
                        r.read_exact(&mut b).unwrap();
                        muts.reads.push(storage_key(&b[0..20], &b[20..52]));
                    }
                    AREAD => {
                        let mut b = [0u8; 20];
                        r.read_exact(&mut b).unwrap();
                        muts.reads.push(account_key(&b));
                    }
                    SWRITE => {
                        let mut b = [0u8; 84];
                        r.read_exact(&mut b).unwrap();
                        let key = storage_key(&b[0..20], &b[20..52]);
                        let val: [u8; 32] = b[52..84].try_into().unwrap();
                        if val == [0u8; 32] {
                            muts.storage.insert(key, None);
                        } else {
                            muts.storage.insert(key, Some(val.to_vec()));
                        }
                    }
                    BAL => {
                        let mut b = [0u8; 52];
                        r.read_exact(&mut b).unwrap();
                        let addr: [u8; 20] = b[0..20].try_into().unwrap();
                        muts.accounts.entry(addr).or_default().balance =
                            Some(b[20..52].try_into().unwrap());
                    }
                    NONCE => {
                        let mut b = [0u8; 28];
                        r.read_exact(&mut b).unwrap();
                        let addr: [u8; 20] = b[0..20].try_into().unwrap();
                        muts.accounts.entry(addr).or_default().nonce =
                            Some(b[20..28].try_into().unwrap());
                    }
                    CODE => {
                        let mut b = [0u8; 52];
                        r.read_exact(&mut b).unwrap();
                        let addr: [u8; 20] = b[0..20].try_into().unwrap();
                        muts.accounts.entry(addr).or_default().code_hash =
                            Some(b[20..52].try_into().unwrap());
                    }
                    t => panic!("bad record tag {t}"),
                }
            }
        }
        // Flush the block the trace ended in, whether it wrote anything or only read.
        if cur_block.is_some() {
            flush_block!();
        }
        if let Some(prev) = floor_warm.take() {
            prev.await.unwrap();
        }
        // Drain the last in-flight pipelined sync, then a full sync: it persists metadata, makes
        // the reported on-disk size reflect committed state, and covers any applied-but-unsynced
        // tail blocks (fewer than commit_every since the last sync).
        if let Some(prev) = pending_sync.take() {
            prev.await.unwrap();
        }
        let _db = db.sync().await.unwrap();
        eprintln!("FINAL_ROOT {}", _db.root());

        let elapsed = start.elapsed();
        let db_bytes = std::process::Command::new("du")
            .args(["-sb", &sd_for_result])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.split_whitespace().next().map(str::to_string))
            .unwrap_or_else(|| "?".into());
        eprintln!(
            "RESULT mode={mode} prune_every={prune_every} prefetch_floor={prefetch_floor} blocks={blocks_done} writes={total_writes} reads={total_reads} wall={:.2}s read={:.2}s write={:.2}s merkleize={:.2}s apply={:.2}s sync={:.2}s prune={:.2}s warm_wait={:.2}s reads/s={:.0} writes/s={:.0} db_bytes={db_bytes} db_path={sd_for_result}",
            elapsed.as_secs_f64(),
            read_ns as f64 / 1e9,
            write_ns as f64 / 1e9,
            merkleize_ns as f64 / 1e9,
            apply_ns as f64 / 1e9,
            sync_ns as f64 / 1e9,
            prune_ns as f64 / 1e9,
            warm_wait_ns as f64 / 1e9,
            total_reads as f64 / (read_ns as f64 / 1e9).max(1e-9),
            total_writes as f64 / (write_ns as f64 / 1e9).max(1e-9),
        );

        // Post-run metrics: full dump to REPLAY_METRICS_OUT if set.
        if let Ok(path) = std::env::var("REPLAY_METRICS_OUT") {
            std::fs::write(path, commonware_runtime::Metrics::encode(&ctx)).unwrap();
        }

        // Flush the OTLP batch span processor before the runtime (and its export task)
        // shut down; otherwise the final in-flight batch of spans is dropped. Kept after
        // the RESULT line so the reported wall time excludes this drain.
        if trace_on {
            ctx.sleep(Duration::from_secs(12)).await;
        }
    });
}

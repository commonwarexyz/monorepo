//! Replay identical statedump or deterministic synthetic blocks at either chunk width.
//! See README.md in this directory for the data model and measurement boundaries.

mod durable;
mod input;

use bytes::Bytes;
use commonware_allocator::mimalloc;
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
use commonware_runtime::{Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_storage::{
    journal::contiguous::variable::{Config, Journal},
    qmdb::current::ordered::expiry::{
        Action, Archive, Batch, Db, Operation, Policy, Store, Transaction, Witness,
    },
};
use commonware_utils::{NZU16, NZU64, NZUsize, TestRng};
use input::Trace;
use rand::Rng;
use std::{
    collections::{BTreeMap, HashMap},
    env, fs,
    io::{self, BufReader, BufWriter},
    path::PathBuf,
    time::{Duration, Instant},
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Default)]
struct Totals {
    blocks: u64,
    txs: usize,
    cold_txs: usize,
    indirect: usize,
    creates: usize,
    deletes: usize,
    cold_predecessors: usize,
    expired: usize,
    witnesses: usize,
    bytes: usize,
    max_bytes: usize,
    build: Duration,
    validate: Duration,
    merkleize: Duration,
    apply: Duration,
    sweep: Duration,
    failed: Duration,
    failures: usize,
    diffs: Vec<Bytes>,
}

#[derive(Default)]
struct Control {
    // Last direct write or renewal, excluding link repairs.
    direct: HashMap<Digest, u64>,
    // Sizes of the latest records, for a compact single-copy comparison.
    sizes: HashMap<Digest, usize>,
    retained: BTreeMap<Digest, u64>,
}

impl Control {
    fn observe<const N: usize>(
        &mut self,
        db: &Db<N>,
        archive: &Archive<N>,
        txs: &[Transaction],
        batch: &Batch<N>,
        totals: &mut Totals,
    ) {
        let header = batch.header();
        for (tx, receipt) in txs.iter().zip(batch.receipts()) {
            if !receipt.cold.is_empty() {
                totals.cold_txs += 1;
                if receipt
                    .cold
                    .iter()
                    .any(|k| !tx.actions.iter().any(|a| a.key() == *k))
                {
                    totals.indirect += 1;
                }
                // A builder trying this transaction alone, with no witnesses or archive.
                let before = Instant::now();
                let rejected = db.execute(std::slice::from_ref(tx), &[]).is_err();
                let elapsed = before.elapsed();
                if rejected {
                    totals.failures += 1;
                    totals.failed += elapsed;
                }
            }
        }
        // Before applying the batch, sizes reflects parent membership and
        // direct includes pending writes. Only a miss in both needs a span.
        for tx in txs.iter().filter(|tx| !tx.revert) {
            for action in &tx.actions {
                match action {
                    Action::Put(k, _) => {
                        self.direct.insert(*k, header.height);
                    }
                    Action::Delete(k) => {
                        self.direct.remove(k);
                    }
                    Action::Read(k) => {
                        let owner = if self.sizes.contains_key(k) || self.direct.contains_key(k) {
                            Some(*k)
                        } else {
                            archive.predecessor(k)
                        };
                        if let Some(h) = owner.and_then(|owner| self.direct.get_mut(&owner))
                            && header.height - *h >= header.policy.renewal
                        {
                            *h = header.height;
                        }
                    }
                }
            }
        }
        for (loc, op) in (db.header().size..).zip(batch.operations()) {
            let changed = match op {
                Operation::Update(r) => {
                    self.retained.insert(r.key, loc);
                    if self.sizes.insert(r.key, op.encode_size()).is_some() {
                        continue;
                    }
                    totals.creates += 1;
                    r.key
                }
                Operation::Delete(k) => {
                    self.retained.remove(k);
                    self.sizes.remove(k).expect("parent key");
                    totals.deletes += 1;
                    *k
                }
                Operation::Commit(..) => continue,
            };
            if archive
                .predecessor(&changed)
                .is_some_and(|prev| db.live(&prev).is_none())
            {
                totals.cold_predecessors += 1;
            }
        }
        // Mirror whole-chunk removals. Never evict a replacement at the tip.
        let before = Instant::now();
        let count = (batch.prunable_end() - db.log_start()) as usize;
        for (loc, op) in db.operations().take(count) {
            if let Operation::Update(record) = op
                && self.retained.get(&record.key) == Some(&loc)
            {
                self.retained.remove(&record.key);
                totals.expired += 1;
            }
        }
        totals.sweep += before.elapsed();
    }
}

fn synthetic(keys: u64, height: u64, rng: &mut TestRng) -> Vec<Transaction> {
    let key = |n: u64| Sha256::hash(&[&n.to_be_bytes()]);
    let put = |k| Action::Put(k, Bytes::copy_from_slice(&height.to_be_bytes().repeat(4)));
    if height == 0 {
        return vec![Transaction {
            actions: (0..keys).map(|n| put(key(n))).collect(),
            revert: false,
        }];
    }
    (0..64)
        .map(|_| {
            let actions = (0..5)
                .map(|_| {
                    let n = rng.next_u64();
                    let range = if n % 10 < 8 {
                        (keys / 100).max(1)
                    } else {
                        keys + keys / 4
                    };
                    let k = key(rng.next_u64() % range);
                    match rng.next_u32() % 10 {
                        0 => Action::Delete(k),
                        1..=4 => put(k),
                        _ => Action::Read(k),
                    }
                })
                .collect();
            Transaction {
                actions,
                revert: false,
            }
        })
        .collect()
}

fn blocks(
    source: &str,
) -> Result<impl Iterator<Item = io::Result<Vec<Transaction>>> + Send + 'static> {
    let mut rng = TestRng::new(523);
    let mut trace = None;
    let count = if let Some(keys) = source.strip_prefix("synthetic:") {
        let keys = keys.parse::<u64>()?;
        if keys == 0 || keys > 10_000_000 {
            return Err("synthetic key count outside 1..=10000000".into());
        }
        keys
    } else {
        trace = Some(Trace::new(BufReader::new(fs::File::open(source)?))?);
        0
    };
    Ok((0..).map_while(move |height| {
        trace.as_mut().map_or_else(
            || (height <= 1000).then(|| Ok(synthetic(count, height, &mut rng))),
            |trace| trace.block().transpose(),
        )
    }))
}

fn replay<const N: usize>(source: &str, policy: Policy, args: &[String]) -> Result<()> {
    let blocks = blocks(source)?;
    let (directory, record) = match args {
        [flag, file, dir] if flag == "--durable" => {
            return durable::replay::<N>(blocks, policy, file, dir);
        }
        [dir, flag, file] if flag == "--record" => (Some(PathBuf::from(dir)), Some(file)),
        [flag, file] if flag == "--record" => (None, Some(file)),
        [dir] if !dir.starts_with("--") => (Some(PathBuf::from(dir)), None),
        [] => (None, None),
        _ => return Err(USAGE.into()),
    };
    let mut db = Db::<N>::new(policy)?;
    let lifetime = policy.lifetime;
    let mut archive = Archive::new(&db)?;
    let mut control = Control::default();
    let mut totals = Totals::default();
    let mut output = record
        .map(fs::File::create_new)
        .transpose()?
        .map(BufWriter::new);
    println!(
        "height,transactions,creates,deletes,cold_predecessors,live_keys,witnesses,witness_bytes,clear_bytes,merkleize_us"
    );
    for (height, txs) in (0..).zip(blocks) {
        let txs = txs?;
        if height == lifetime {
            totals = Totals::default();
        }
        let before = Instant::now();
        let witnesses = db.build(&txs, &archive)?;
        totals.build += before.elapsed();
        let before = Instant::now();
        let executed = db.execute(&txs, &witnesses)?;
        totals.validate += before.elapsed();
        let before = Instant::now();
        let batch = executed.merkleize()?;
        let merkleize = before.elapsed();
        totals.merkleize += merkleize;
        if let Some(output) = &mut output {
            durable::record(output, batch.header().root, &witnesses)?;
        }
        let diff = batch.diff();
        let bytes: usize = witnesses.iter().map(Witness::size).sum();
        totals.blocks += 1;
        totals.txs += txs.len();
        totals.witnesses += witnesses.len();
        totals.bytes += bytes;
        totals.max_bytes = totals.max_bytes.max(bytes);
        let (c, d, p) = (totals.creates, totals.deletes, totals.cold_predecessors);
        control.observe(&db, &archive, &txs, &batch, &mut totals);
        archive.apply(&batch)?;
        let before = Instant::now();
        db.apply(batch)?;
        totals.apply += before.elapsed();
        assert_eq!(control.retained.len(), db.indexed_keys());
        assert_eq!(control.direct.len() as u64, db.active_keys());
        println!(
            "{},{},{},{},{},{},{},{},{},{}",
            db.header().height,
            txs.len(),
            totals.creates - c,
            totals.deletes - d,
            totals.cold_predecessors - p,
            db.live_keys(),
            witnesses.len(),
            bytes,
            diff.len(),
            merkleize.as_micros()
        );
        totals.diffs.push(diff);
    }
    if db.header().height <= lifetime {
        return Err("trace must exceed one lifetime".into());
    }
    if let Some(output) = output {
        output.into_inner()?.sync_all()?;
    }
    report(&db, &control, &totals)?;
    if let Some(path) = directory {
        fs::create_dir(&path)?;
        time_diffs(path.join("diffs"), totals.diffs)?;
        install(path.join("expiry"), db)?;
        let mut compact = Db::<N>::new(policy)?;
        let actions = archive
            .records()
            .map(|r| Action::Put(r.key, r.value.clone()))
            .collect();
        let initial = compact.prepare(
            &[Transaction {
                actions,
                revert: false,
            }],
            &[],
        )?;
        compact.apply(initial)?;
        install(path.join("compact"), compact)?;
    }
    Ok(())
}

fn report<const N: usize>(db: &Db<N>, control: &Control, t: &Totals) -> Result<()> {
    let header = db.header();
    let live_direct = control
        .direct
        .values()
        .filter(|&&h| header.height + 1 - h < header.policy.lifetime)
        .count();
    let mut state = db.snapshot();
    let packed = state.summary_bytes();
    let before = Instant::now();
    let restored = Db::<N>::sync_packed(header, &packed, state.log.clone())?;
    let restored_time = before.elapsed();
    assert_eq!(restored.live_keys(), db.live_keys());
    assert_eq!(restored.active_keys(), db.active_keys());
    let width = N * 8;
    let old = (db.log_start() / width as u64) as usize;
    let mut empty = 0;
    let mut current = 0;
    for i in 0..old {
        let count = state
            .bits
            .get_chunk(i)
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum::<usize>();
        current += count;
        empty += usize::from(count == 0);
    }
    let bytes: usize = db.operations().map(|(_, op)| op.encode_size()).sum();
    let full: usize = control.sizes.values().sum();
    eprintln!(
        "width={width} lifetime={} root={} measured_blocks={} txs={}",
        header.policy.lifetime, header.root, t.blocks, t.txs
    );
    eprintln!(
        "keys={} live={} indexed={} direct_only={live_direct} creates={} deletes={} cold_predecessors={}",
        db.active_keys(),
        db.live_keys(),
        db.indexed_keys(),
        t.creates,
        t.deletes,
        t.cold_predecessors
    );
    eprintln!(
        "cold_txs={} indirect_txs={} witnesses={} bytes={} max_block_bytes={} failed_alone={} failure_us={}",
        t.cold_txs,
        t.indirect,
        t.witnesses,
        t.bytes,
        t.max_bytes,
        t.failures,
        t.failed.as_micros()
    );
    eprintln!(
        "build_us={} validate_us={} merkleize_us={} apply_us={} sweep_us={} expired={} sync_us={}",
        t.build.as_micros(),
        t.validate.as_micros(),
        t.merkleize.as_micros(),
        t.apply.as_micros(),
        t.sweep.as_micros(),
        t.expired,
        restored_time.as_micros()
    );
    eprintln!(
        "ops={} log_start={} live_boundary={} log_bytes={bytes} compact_state_bytes={full} packed_sync_summary_bytes={} diff_bytes={}",
        header.size,
        db.log_start(),
        header.live_boundary,
        packed.len(),
        t.diffs.iter().map(Bytes::len).sum::<usize>()
    );
    // Rebuild both indexes on the same suffix. Count exact staging bytes
    // separately from the final BTreeMap. Its nodes are allocator-dependent.
    for bitmap in [false, true] {
        let records = || {
            db.operations().filter_map(|(loc, op)| {
                if bitmap && !state.bits.get_bit(loc) {
                    return None;
                }
                let key = match op {
                    Operation::Update(r) => r.key,
                    Operation::Delete(k) => *k,
                    Operation::Commit(..) => return None,
                };
                Some((key, loc))
            })
        };
        // The control materializes one full (key, location) pair per candidate.
        // The prototype streams directly into the map and skips this allocation.
        let mut staged = Vec::with_capacity(records().count());
        staged.extend(records());
        let staging = std::mem::size_of_val(staged.as_slice());
        let count = staged.len();
        drop(staged);
        let begin = Instant::now();
        let mut index = BTreeMap::new();
        for (key, loc) in records() {
            if matches!(
                state.log[(loc - db.log_start()) as usize],
                Operation::Delete(_)
            ) {
                index.remove(&key);
            } else {
                index.insert(key, loc);
            }
        }
        let elapsed = begin.elapsed();
        assert_eq!(index, control.retained);
        eprintln!(
            "bitmap={bitmap} keyed_records={count} control_staging_bytes={staging} rebuild_us={}",
            elapsed.as_micros()
        );
    }
    state.bits.truncate(db.log_start());
    eprintln!(
        "old_chunks={old} empty={empty} old_ops={} current={current} packed_old_bytes={}",
        old * width,
        state.summary_bytes().len()
    );
    Ok(())
}

// Install both images with the same journal and checkpoint layout. Measure
// file lengths after a verified reopen, excluding file-system allocation slack.
fn install<const N: usize>(path: PathBuf, db: Db<N>) -> Result<()> {
    let expected = db.header();
    tokio::Runner::new(tokio::Config::new().with_storage_directory(&path)).start(
        move |context| async move {
            drop(Store::create(context.child("install"), "state".into(), db).await?);
            let restored =
                Store::<_, N>::open(context.child("reopen"), "state".into(), None).await?;
            assert_eq!(restored.db().header(), expected);
            Ok::<_, commonware_storage::qmdb::current::ordered::expiry::Error>(())
        },
    )?;
    let mut bytes = 0;
    for entry in fs::read_dir(&path)? {
        let partition = entry?;
        if partition.file_type()?.is_dir() {
            for file in fs::read_dir(partition.path())? {
                bytes += file?.metadata()?.len();
            }
        }
    }
    eprintln!(
        "{}_store_bytes={bytes}",
        path.file_name().unwrap().to_string_lossy()
    );
    Ok(())
}

// Separate local-disk measurement so journal fsync never overlaps validator timings.
fn time_diffs(path: PathBuf, diffs: Vec<Bytes>) -> Result<()> {
    tokio::Runner::new(tokio::Config::new().with_storage_directory(path)).start(
        move |context| async move {
            let mut journal = Journal::init(
                context.child("diffs"),
                Config {
                    partition: "clears".into(),
                    items_per_section: NZU64!(256),
                    compression: None,
                    codec_config: (0..).into(),
                    page_cache: CacheRef::new(NZU16!(4096), NZUsize!(64)),
                    write_buffer: NZUsize!(65536),
                    replay_buffer: NZUsize!(65536),
                },
            )
            .await?;
            let mut samples = Vec::new();
            for diff in diffs {
                let before = Instant::now();
                journal = journal.append(&diff).await?.0.commit().await?;
                samples.push(before.elapsed().as_micros());
            }
            samples.sort_unstable();
            eprintln!(
                "diff_commit_median_us={} p95_us={}",
                samples[samples.len() / 2],
                samples[samples.len() * 95 / 100]
            );
            Ok::<_, commonware_storage::journal::Error>(())
        },
    )?;
    Ok(())
}

const USAGE: &str = "usage: expiry <256|4096|4096/256> <lifetime> <trace.bin|synthetic:keys> \
    [[new-storage-directory] [--record new-proof-file] | --durable proof-file new-storage-directory]";

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [mode, lifetime, source, options @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let lifetime = lifetime.parse()?;
    let policy = Policy {
        renewal: lifetime / 2,
        lifetime,
        short_witnesses_from: (mode == "4096/256").then_some(0),
        ..Policy::default()
    };
    match mode.as_str() {
        "256" => replay::<32>(source, policy, options),
        "4096" | "4096/256" => replay::<512>(source, policy, options),
        _ => Err(USAGE.into()),
    }
}

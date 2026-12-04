//! Criterion benchmarks for the parallel EVM execution pipeline:
//! 1. `wave_scheduler`: O(T + A) watermark wave scheduling across contention profiles.
//! 2. `parallel_evm`: Rayon vs Sequential scatter/gather EVM execution over pre-warmed snapshots.
//! 3. `qmdb_prewarm`: Pre-warmed staged QMDB (`get_many` + `stage` + `CurrentStaged::merkleize`)
//!    vs unstaged point reads + writes across all 3 QMDBs on the `/scratch` NVMe drive.

use ahash::AHashMap;
use alloy_primitives::{Address, B256, Bytes, U256};
use commonware_allocator::mimalloc;
use commonware_cryptography::{Sha256, Signer as _, ed25519::PrivateKey};
use commonware_evm::{
    evm::BlockContext,
    parallel::{execute_block_propose, scheduler::WaveSchedule},
    state::{
        EvmDatabases, PrewarmSnapshot, PrewarmedBatches, StateDiff, db_configs, plan_block_access,
    },
    types::{
        AccessListEntry, AccessMode, AccountRecord, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_CHAIN_ID, UnsignedTx, VerifiedTx, account_key, derive_address, storage_db_key,
    },
};
use commonware_glue::stateful::db::{DatabaseSet as _, Unmerkleized as _};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_runtime::{Runner as _, buffer::paged::CacheRef, tokio as cw_tokio};
use commonware_utils::{NZU16, NZUsize};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::{hint::black_box, path::PathBuf};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

fn make_disjoint_txs(
    count: usize,
) -> (
    PrewarmSnapshot,
    Vec<VerifiedTx<Sha256, commonware_cryptography::ed25519::PublicKey>>,
) {
    let mut snap = PrewarmSnapshot::default();
    let mut txs = Vec::with_capacity(count);
    let one_eth = U256::from(1_000_000_000_000_000_000u128);
    for i in 0..count {
        let signer = PrivateKey::from_seed(i as u64 + 1);
        let sender = derive_address::<Sha256, _>(&signer.public_key());
        let mut recipient_bytes = [0u8; 20];
        recipient_bytes[0..8].copy_from_slice(&(i as u64 + 100_000).to_be_bytes());
        let recipient = Address::from(recipient_bytes);
        snap.insert_account(sender, Some(AccountRecord::new_eoa(0, one_eth)));
        snap.insert_account(recipient, None);
        let unsigned = UnsignedTx {
            chain_id: DEFAULT_CHAIN_ID,
            nonce: 0,
            gas_limit: 35_000,
            max_fee_per_gas: DEFAULT_BASE_FEE,
            to: Some(recipient),
            value: U256::from(1_000u64),
            data: Bytes::new(),
            access_list: vec![
                AccessListEntry::write(sender, Vec::new()),
                AccessListEntry::write(recipient, Vec::new()),
            ],
        };
        let signed = unsigned.sign::<Sha256, _>(&signer);
        txs.push(VerifiedTx::new_unchecked(signed));
    }
    (snap, txs)
}

fn scratch_tempdir() -> tempfile::TempDir {
    let scratch = PathBuf::from("/scratch");
    if scratch.is_dir() {
        tempfile::Builder::new()
            .prefix("commonware-evm-bench-")
            .tempdir_in(&scratch)
            .expect("tempdir in /scratch")
    } else {
        tempfile::tempdir().expect("tempdir")
    }
}

fn bench_wave_scheduler(c: &mut Criterion) {
    let mut group = c.benchmark_group(format!("{}::wave_scheduler", module_path!()));
    for &count in &[100usize, 1_000, 5_000] {
        let (_snap, disjoint) = make_disjoint_txs(count);
        let mut mixed = disjoint.clone();
        let hot_contract = Address::repeat_byte(0xEE);
        for (idx, vtx) in mixed.iter_mut().enumerate() {
            let mode = if idx % 10 == 0 {
                AccessMode::Write
            } else {
                AccessMode::Read
            };
            let mut tx = vtx.signed.tx.clone();
            tx.access_list.push(AccessListEntry {
                address: hot_contract,
                account_mode: AccessMode::Read,
                storage_keys: vec![(U256::from((idx % 4) as u64), mode)],
            });
            vtx.signed.tx = tx;
        }

        let disjoint_refs: Vec<(Address, &UnsignedTx)> =
            disjoint.iter().map(|t| (t.sender, t.tx())).collect();
        let mixed_refs: Vec<(Address, &UnsignedTx)> =
            mixed.iter().map(|t| (t.sender, t.tx())).collect();

        group.throughput(Throughput::Elements(count as u64));
        group.bench_function(format!("mode=disjoint txs={count}"), |b| {
            b.iter(|| black_box(WaveSchedule::build(&disjoint_refs)));
        });
        group.bench_function(format!("mode=mixed_contention txs={count}"), |b| {
            b.iter(|| black_box(WaveSchedule::build(&mixed_refs)));
        });
    }
    group.finish();
}

fn bench_parallel_evm(c: &mut Criterion) {
    let mut group = c.benchmark_group(format!("{}::parallel_evm", module_path!()));
    let block_ctx = BlockContext {
        chain_id: DEFAULT_CHAIN_ID,
        epoch: 0,
        number: 1,
        timestamp: 1_700_000_000,
        gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
        base_fee: DEFAULT_BASE_FEE,
        beneficiary: Address::ZERO,
        max_participants: commonware_evm::types::MAX_PARTICIPANTS.get() as usize,
    };
    let block_hashes = AHashMap::<u64, B256>::new();
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).expect("rayon strategy");

    for &count in &[64usize, 256] {
        let (snap, txs) = make_disjoint_txs(count);
        group.throughput(Throughput::Elements(count as u64));
        group.bench_function(format!("mode=sequential txs={count}"), |b| {
            b.iter(|| {
                let out = execute_block_propose::<Sha256, _, _>(
                    &Sequential,
                    &block_ctx,
                    &snap,
                    StateDiff::default(),
                    &block_hashes,
                    &txs,
                );
                black_box(out)
            });
        });
        group.bench_function(format!("mode=rayon_4 txs={count}"), |b| {
            b.iter(|| {
                let out = execute_block_propose::<Sha256, _, _>(
                    &rayon,
                    &block_ctx,
                    &snap,
                    StateDiff::default(),
                    &block_hashes,
                    &txs,
                );
                black_box(out)
            });
        });
    }
    group.finish();
}

#[commonware_macros::boxed]
async fn apply_and_finalize<E, H, S>(
    dbs: &EvmDatabases<E, H, S>,
    batches: <EvmDatabases<E, H, S> as commonware_glue::stateful::db::DatabaseSet<E>>::Merkleized,
) where
    E: commonware_runtime::Storage
        + commonware_runtime::Clock
        + commonware_runtime::Metrics
        + commonware_runtime::Spawner,
    H: commonware_cryptography::Hasher,
    S: commonware_parallel::Strategy,
{
    dbs.apply(batches).await;
    dbs.finalize().await.durable().await;
}

#[commonware_macros::boxed]
async fn merkleize_prewarmed<E, H, S>(
    prewarmed: PrewarmedBatches<E, H, S>,
    diff: &StateDiff,
) -> Result<
    <EvmDatabases<E, H, S> as commonware_glue::stateful::db::DatabaseSet<E>>::Merkleized,
    commonware_storage::qmdb::Error<commonware_storage::mmr::Family>,
>
where
    E: commonware_runtime::Storage
        + commonware_runtime::Clock
        + commonware_runtime::Metrics
        + commonware_runtime::Spawner,
    H: commonware_cryptography::Hasher,
    S: commonware_parallel::Strategy,
{
    prewarmed.merkleize(diff).await
}

fn bench_qmdb_prewarm(c: &mut Criterion) {
    let mut group = c.benchmark_group(format!("{}::qmdb_prewarm_nvme", module_path!()));
    group.sample_size(20);
    let (_snap, txs) = make_disjoint_txs(128);
    let plan = plan_block_access::<commonware_cryptography::ed25519::PublicKey>(
        txs.iter().map(|t| (t.sender, t.tx())),
        Vec::new(),
        Vec::new(),
    );
    let mut diff = StateDiff::default();
    for tx in &txs {
        diff.accounts.insert(
            tx.sender,
            Some(AccountRecord::new_eoa(1, U256::from(500_000u64))),
        );
    }

    // Seed a persistent 3-QMDB database on /scratch NVMe once before timing iterations.
    let dir = scratch_tempdir();
    let runner_cfg = cw_tokio::Config::new().with_storage_directory(dir.path().to_path_buf());
    let seed_runner = cw_tokio::Runner::new(runner_cfg.clone());
    let seed_txs = txs.clone();
    seed_runner.start(|context| async move {
        let cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
        let cfgs = db_configs("nvme-qmdb", cache, Sequential);
        let dbs =
            <EvmDatabases<_, Sha256, Sequential> as commonware_glue::stateful::db::DatabaseSet<
                _,
            >>::init(context, cfgs, None)
            .await;
        let (mut acc_b, sto_b, code_b) = dbs.new_batches().await;
        let one_eth = U256::from(1_000_000_000_000_000_000u128);
        for tx in &seed_txs {
            acc_b = acc_b.write(
                account_key(tx.sender),
                Some(AccountRecord::new_eoa(0, one_eth)),
            );
        }
        let m_acc = acc_b.merkleize().await.expect("seed acc");
        let m_sto = sto_b.merkleize().await.expect("seed sto");
        let m_code = code_b.merkleize().await.expect("seed code");
        apply_and_finalize(&dbs, (m_acc, m_sto, m_code)).await;
    });

    // Keep the 3 QMDBs open on /scratch NVMe on a dedicated runtime thread so Criterion
    // measures pure prewarm + merkleize latency without database-reopen noise.
    enum BenchOp {
        PrewarmedStaged,
        UnstagedDirect,
        Stop,
    }
    let (req_tx, req_rx) =
        std::sync::mpsc::channel::<(BenchOp, u64, std::sync::mpsc::Sender<std::time::Duration>)>();
    let plan_clone = plan;
    let diff_clone = diff;
    let worker = std::thread::spawn(move || {
        let runner = cw_tokio::Runner::new(runner_cfg);
        runner.start(move |context| async move {
            let cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
            let cfgs = db_configs("nvme-qmdb", cache, Sequential);
            let dbs = <EvmDatabases<_, Sha256, Sequential> as commonware_glue::stateful::db::DatabaseSet<_>>::init(
                context,
                cfgs,
                None,
            )
            .await;
            while let Ok((op, iters, reply)) = req_rx.recv() {
                match op {
                    BenchOp::Stop => break,
                    BenchOp::PrewarmedStaged => {
                        let start = std::time::Instant::now();
                        for _ in 0..iters {
                            let batches = dbs.new_batches().await;
                            let prewarmed = PrewarmedBatches::prewarm(batches, &plan_clone)
                                .await
                                .expect("prewarm");
                            let merkleized = merkleize_prewarmed(prewarmed, &diff_clone)
                                .await
                                .expect("merkleize");
                            black_box(merkleized);
                        }
                        let _ = reply.send(start.elapsed());
                    }
                    BenchOp::UnstagedDirect => {
                        let start = std::time::Instant::now();
                        for _ in 0..iters {
                            let (mut acc_b, sto_b, code_b) = dbs.new_batches().await;
                            for addr in &plan_clone.writable_accounts {
                                let key = account_key(*addr);
                                let _ = acc_b.get(&key).await;
                            }
                            for (addr, slot) in &plan_clone.writable_storage {
                                let key = storage_db_key::<Sha256>(*addr, *slot);
                                let _ = sto_b.get(&key).await;
                            }
                            for (&addr, rec) in &diff_clone.accounts {
                                acc_b = acc_b.write(account_key(addr), *rec);
                            }
                            let m_acc = acc_b.merkleize().await.expect("m_acc");
                            let m_sto = sto_b.merkleize().await.expect("m_sto");
                            let m_code = code_b.merkleize().await.expect("m_code");
                            black_box((m_acc, m_sto, m_code));
                        }
                        let _ = reply.send(start.elapsed());
                    }
                }
            }
        });
    });

    group.throughput(Throughput::Elements(txs.len() as u64));
    group.bench_function("prewarmed_staged_merkleize", |b| {
        b.iter_custom(|iters| {
            let (tx, rx) = std::sync::mpsc::channel();
            req_tx
                .send((BenchOp::PrewarmedStaged, iters, tx))
                .expect("send");
            rx.recv().expect("recv")
        });
    });
    group.bench_function("unstaged_direct_write_merkleize", |b| {
        b.iter_custom(|iters| {
            let (tx, rx) = std::sync::mpsc::channel();
            req_tx
                .send((BenchOp::UnstagedDirect, iters, tx))
                .expect("send");
            rx.recv().expect("recv")
        });
    });
    let (stop_tx, _stop_rx) = std::sync::mpsc::channel();
    let _ = req_tx.send((BenchOp::Stop, 0, stop_tx));
    let _ = worker.join();
    group.finish();
}

criterion_group!(
    benches,
    bench_wave_scheduler,
    bench_parallel_evm,
    bench_qmdb_prewarm
);
criterion_main!(benches);

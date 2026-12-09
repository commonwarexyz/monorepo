//! High-throughput batched load generator and JSON-RPC latency benchmark for commonware-evm.

use alloy_primitives::{Address, Bytes, U256};
use commonware_allocator::mimalloc::{Config as MiMallocConfig, MiMalloc};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc::new(MiMallocConfig::DEFAULT);
use clap::Parser;
use commonware_codec::Encode as _;
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_evm::{
    evm::clob::{
        clob_ask_slot, clob_bid_slot, clob_contract_initcode, clob_seq_slot, clob_trader_slot,
        encode_clob_calldata,
    },
    types::{
        AccessListEntry, AccessMode, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, HashChainAccount,
        SignedTx, UnsignedTx,
    },
};
use commonware_parallel::{Rayon, Strategy as _, rayon::ThreadPoolBuilder};
use futures::stream::{self, StreamExt as _};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufReader, BufWriter, Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn hc_account_from_seed(seed: u64) -> HashChainAccount {
    HashChainAccount::from_seed(seed)
}

fn sign_hc_tx(unsigned: UnsignedTx, acct: &HashChainAccount, next_key_hash: [u8; 16]) -> SignedTx {
    unsigned.sign_hash_chain_auto::<commonware_evm::node::NodeHasher>(acct, next_key_hash)
}

fn deterministic_address(seed: u64) -> Address {
    let digest = Sha256::hash(&[seed.to_le_bytes().as_slice()]);
    Address::from_slice(&digest.as_ref()[12..32])
}

#[derive(Parser)]
struct Args {
    /// Active stable leader mempool base URL (e.g. http://3.145.157.45:8080).
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    leader_url: String,
    /// Optional comma-separated validator mempool base URLs for rotating-leader mode
    /// (workers shard disjoint senders across these URLs).
    #[arg(long, value_delimiter = ',')]
    leader_urls: Vec<String>,
    /// Standalone JSON-RPC URL (e.g. http://127.0.0.1:8545).
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc_url: String,
    /// Hex-encoded admin Falcon-512 private key seed (from admin-key.txt).
    #[arg(long)]
    admin_key_hex: String,
    /// Number of independent funded sender accounts per parallel phase.
    #[arg(long, default_value_t = 32_768)]
    senders: usize,
    /// Duration (seconds) of each sustained workload phase.
    #[arg(long, default_value_t = 30)]
    phase_secs: u64,
    /// Concurrent HTTP batch submission workers.
    #[arg(long, default_value_t = 64)]
    concurrency: usize,
    /// Maximum transactions per binary POST /txs batch (capped by senders per worker).
    #[arg(long, default_value_t = 256)]
    batch_size: usize,
    /// Chain ID.
    #[arg(long, default_value_t = DEFAULT_CHAIN_ID)]
    chain_id: u64,
    /// Skip deploy + funding setup and reuse an already-deployed contract address.
    #[arg(long)]
    existing_contract: Option<Address>,
    /// Starting nonce for the funded sender accounts (default 0).
    #[arg(long, default_value_t = 0)]
    start_nonce: u64,
    /// Seed offset for deriving sender accounts.
    #[arg(long, default_value_t = 100_000)]
    sender_seed_offset: u64,
    /// Skip the RPC phase.
    #[arg(long, default_value_t = false)]
    skip_rpc: bool,
    /// Run the realistic on-chain CLOB exchange benchmark instead of synthetic EOA/JIT.
    #[arg(long, default_value_t = false)]
    clob: bool,
    /// Number of independent order-book markets for the parallel CLOB phase.
    #[arg(long, default_value_t = 4_096)]
    clob_markets: u64,
    /// Directory storing pre-signed binary batch shards (eliminates client signing bottleneck).
    #[arg(long)]
    presign_dir: Option<PathBuf>,
    /// Pre-sign batches into --presign-dir and exit (supports multi-host sharding).
    #[arg(long, default_value_t = false)]
    presign_only: bool,
    /// Shard index in [0, num_shards) for --presign-only.
    #[arg(long, default_value_t = 0)]
    shard_id: usize,
    /// Total shards for --presign-only.
    #[arg(long, default_value_t = 1)]
    num_shards: usize,
    /// Number of nonce rounds per sender to pre-sign for Phase 1.
    #[arg(long, default_value_t = 80)]
    presign_rounds_p1: usize,
    /// Number of nonce rounds per sender to pre-sign for Phase 2.
    #[arg(long, default_value_t = 64)]
    presign_rounds_p2: usize,
    /// Number of nonce rounds per sender to pre-sign for Phase 3 (contended / hot).
    #[arg(long, default_value_t = 1_024)]
    presign_rounds_p3: usize,
    /// Use compact `0x7f` registered-sender encoding for round >= 1 (round 0 registers the 897B Falcon-512 public key on-chain).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    registered_txs: bool,
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// 44-byte Osaka EVM runtime bytecode:
/// calldata[0..32] = slot, calldata[32..64] = iters.
/// Loops keccak256 + add `iters` times, SSTOREs result at `slot`, emits LOG1, returns 32B.
fn jit_bench_initcode() -> Bytes {
    use evm2::interpreter::op;
    let runtime: Vec<u8> = vec![
        op::PUSH0,        // 00
        op::CALLDATALOAD, // 01: [slot]
        op::DUP1,         // 02: [slot, acc=slot]
        op::PUSH1,
        32,               // 03
        op::CALLDATALOAD, // 05: [slot, acc, iters]
        op::JUMPDEST,     // 06: loop_start
        op::DUP1,         // 07
        op::ISZERO,       // 08
        op::PUSH1,
        29,         // 09: loop_end
        op::JUMPI,  // 11
        op::SWAP1,  // 12: [slot, i, acc]
        op::PUSH0,  // 13
        op::MSTORE, // 14
        op::PUSH1,
        32,            // 15
        op::PUSH0,     // 17
        op::KECCAK256, // 18
        op::DUP2,      // 19
        op::ADD,       // 20
        op::SWAP1,     // 21
        op::PUSH1,
        1,         // 22
        op::SWAP1, // 24
        op::SUB,   // 25
        op::PUSH1,
        6,            // 26: loop_start
        op::JUMP,     // 28
        op::JUMPDEST, // 29: loop_end
        op::POP,      // 30: [slot, acc]
        op::DUP1,     // 31
        op::PUSH0,    // 32
        op::MSTORE,   // 33
        op::DUP2,     // 34: [slot, acc, slot]
        op::SSTORE,   // 35: [slot]
        op::PUSH1,
        32,        // 36
        op::PUSH0, // 38
        op::LOG1,  // 39: []
        op::PUSH1,
        32,         // 40
        op::PUSH0,  // 42
        op::RETURN, // 43
    ];
    assert_eq!(runtime.len(), 44);
    let mut init = vec![
        op::PUSH1,
        runtime.len() as u8,
        op::PUSH1,
        10,
        op::PUSH0,
        op::CODECOPY,
        op::PUSH1,
        runtime.len() as u8,
        op::PUSH0,
        op::RETURN,
    ];
    init.extend_from_slice(&runtime);
    Bytes::from(init)
}

fn encode_calldata(slot: U256, iters: u64) -> Bytes {
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(&slot.to_be_bytes::<32>());
    buf[32..64].copy_from_slice(&U256::from(iters).to_be_bytes::<32>());
    Bytes::copy_from_slice(&buf)
}

#[allow(clippy::too_many_arguments)]
fn build_unsigned_tx(
    mode: &str,
    local_idx: usize,
    nonce: u64,
    chain_id: u64,
    contract_addr: Address,
    recipient: Address,
    clob_markets: u64,
) -> UnsignedTx {
    match mode {
        "disjoint_transfer" => UnsignedTx {
            chain_id,
            nonce,
            gas_limit: 24_000,
            max_fee_per_gas: DEFAULT_BASE_FEE,
            to: Some(recipient),
            value: U256::from(1_000_000_000u64),
            data: Bytes::new(),
            access_list: vec![AccessListEntry::write(recipient, Vec::new())],
        },
        "jit_disjoint_contract" => {
            let slot = U256::from(local_idx as u64 + 1);
            UnsignedTx {
                chain_id,
                nonce,
                gas_limit: 52_000,
                max_fee_per_gas: DEFAULT_BASE_FEE,
                to: Some(contract_addr),
                value: U256::ZERO,
                data: encode_calldata(slot, 32),
                access_list: vec![AccessListEntry::read(
                    contract_addr,
                    vec![(slot, AccessMode::Write)],
                )],
            }
        }
        "jit_contended_contract" => {
            let slot = U256::ZERO;
            UnsignedTx {
                chain_id,
                nonce,
                gas_limit: 52_000,
                max_fee_per_gas: DEFAULT_BASE_FEE,
                to: Some(contract_addr),
                value: U256::ZERO,
                data: encode_calldata(slot, 32),
                access_list: vec![AccessListEntry::read(
                    contract_addr,
                    vec![(slot, AccessMode::Write)],
                )],
            }
        }
        "clob_parallel_markets" | "clob_hot_markets" => {
            let trader = local_idx as u64 + 1;
            let market = if mode == "clob_parallel_markets" {
                (local_idx as u64 % clob_markets.max(1)) + 1
            } else if !local_idx.is_multiple_of(5) {
                (local_idx as u64 % 8) + 1
            } else {
                9 + ((local_idx as u64 / 5) % 512)
            };
            let is_buy = (local_idx as u64 + nonce) & 1 == 0;
            let price = if is_buy { 5_050 } else { 4_950 };
            let qty = if (nonce & 1) == 0 { 100 } else { 60 };
            UnsignedTx {
                chain_id,
                nonce,
                gas_limit: if nonce == 0 { 105_000 } else { 85_000 },
                max_fee_per_gas: DEFAULT_BASE_FEE,
                to: Some(contract_addr),
                value: U256::ZERO,
                data: encode_clob_calldata(market, trader, is_buy, price, qty),
                access_list: vec![AccessListEntry::read(
                    contract_addr,
                    vec![
                        (clob_bid_slot(market), AccessMode::Write),
                        (clob_ask_slot(market), AccessMode::Write),
                        (clob_seq_slot(market), AccessMode::Write),
                        (clob_trader_slot(market, trader), AccessMode::Write),
                    ],
                )],
            }
        }
        _ => unreachable!(),
    }
}

struct PresignPhaseSpec {
    name: &'static str,
    mode: &'static str,
    sender_offset: usize,
    active_senders: usize,
    workers: usize,
    batch_size: usize,
    rounds: usize,
}

fn presign_phase_specs(args: &Args) -> Vec<PresignPhaseSpec> {
    if args.clob {
        let n1 = args.senders;
        let n2 = args.senders.min(2_048);
        vec![
            PresignPhaseSpec {
                name: "clob_parallel_markets",
                mode: "clob_parallel_markets",
                sender_offset: 0,
                active_senders: n1,
                workers: args.concurrency,
                batch_size: args.batch_size,
                rounds: args.presign_rounds_p1,
            },
            PresignPhaseSpec {
                name: "clob_hot_markets",
                mode: "clob_hot_markets",
                sender_offset: n1,
                active_senders: n2,
                workers: args.concurrency.min(32),
                batch_size: 64,
                rounds: args.presign_rounds_p2,
            },
        ]
    } else {
        let n1 = args.senders;
        let n2 = args.senders;
        let n3 = args.senders.min(256);
        vec![
            PresignPhaseSpec {
                name: "disjoint_transfers",
                mode: "disjoint_transfer",
                sender_offset: 0,
                active_senders: n1,
                workers: args.concurrency,
                batch_size: args.batch_size,
                rounds: args.presign_rounds_p1,
            },
            PresignPhaseSpec {
                name: "jit_disjoint_contract",
                mode: "jit_disjoint_contract",
                sender_offset: n1,
                active_senders: n2,
                workers: args.concurrency,
                batch_size: args.batch_size,
                rounds: args.presign_rounds_p2,
            },
            PresignPhaseSpec {
                name: "jit_contended_contract",
                mode: "jit_contended_contract",
                sender_offset: n1 + n2,
                active_senders: n3,
                workers: args.concurrency.min(8),
                batch_size: 32,
                rounds: args.presign_rounds_p3,
            },
        ]
    }
}

fn run_presign_only(args: &Args, admin_addr: Address) -> anyhow::Result<()> {
    let dir = args
        .presign_dir
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("--presign-only requires --presign-dir"))?;
    fs::create_dir_all(dir)?;
    anyhow::ensure!(
        args.num_shards >= 1 && args.shard_id < args.num_shards,
        "invalid shard_id {} / num_shards {}",
        args.shard_id,
        args.num_shards
    );

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);
    let pool = Rayon::new(ThreadPoolBuilder::new(
        std::num::NonZeroUsize::new(threads).expect("non-zero threads"),
    ))?;

    let contract_addr = args
        .existing_contract
        .unwrap_or_else(|| admin_addr.create(0));
    let specs = presign_phase_specs(args);
    let total_senders: usize = specs.iter().map(|s| s.active_senders).sum();

    // Determine max rounds required per global sender index so we precompute K_0..=K_R once via AVX-512.
    let mut rounds_for_sender: BTreeMap<usize, usize> = BTreeMap::new();
    for spec in &specs {
        for local_idx in 0..spec.active_senders {
            let w = local_idx % spec.workers;
            if w % args.num_shards == args.shard_id {
                let g_idx = spec.sender_offset + local_idx;
                rounds_for_sender
                    .entry(g_idx)
                    .and_modify(|r| *r = (*r).max(spec.rounds))
                    .or_insert(spec.rounds);
            }
        }
    }
    let sender_jobs: Vec<(usize, usize)> = rounds_for_sender.into_iter().collect();

    let t0 = Instant::now();
    let owned_keys: Vec<(usize, HashChainAccount, Vec<[u8; 16]>)> =
        pool.map_collect_vec(&sender_jobs, |&(g_idx, n_rounds)| {
            let acct = hc_account_from_seed(args.sender_seed_offset + g_idx as u64);
            let next_keys = acct.key_hashes_range(args.start_nonce + 1, n_rounds);
            (g_idx, acct, next_keys)
        });
    eprintln!(
        "[presign shard {}/{}] WOTS+C keygen {} of {} senders (with chained K_1..K_R) in {:.2}s ({threads} threads)",
        args.shard_id,
        args.num_shards,
        owned_keys.len(),
        total_senders,
        t0.elapsed().as_secs_f64()
    );

    // Save owned sender addresses for instant startup funding without keygen.
    let addr_path = dir.join(format!("addrs_shard_{}.bin", args.shard_id));
    let mut addr_w = BufWriter::new(File::create(&addr_path)?);
    addr_w.write_all(&(owned_keys.len() as u32).to_le_bytes())?;
    let mut key_map: BTreeMap<usize, (HashChainAccount, Vec<[u8; 16]>)> = BTreeMap::new();
    for (g_idx, acct, next_keys) in owned_keys {
        let addr = acct.address();
        addr_w.write_all(&(g_idx as u32).to_le_bytes())?;
        addr_w.write_all(addr.as_slice())?;
        key_map.insert(g_idx, (acct, next_keys));
    }
    addr_w.flush()?;

    // Pre-sign each phase's owned workers in strict round/nonce order.
    for spec in &specs {
        let p_t0 = Instant::now();
        let phase_path = dir.join(format!("{}_shard_{}.bin", spec.name, args.shard_id));
        let mut out = BufWriter::with_capacity(8 * 1024 * 1024, File::create(&phase_path)?);

        let my_workers: Vec<(usize, Vec<usize>)> = (0..spec.workers)
            .filter(|w| w % args.num_shards == args.shard_id)
            .map(|w| {
                let s_list: Vec<usize> = (0..spec.active_senders)
                    .filter(|s| s % spec.workers == w)
                    .collect();
                (w, s_list)
            })
            .filter(|(_, s_list)| !s_list.is_empty())
            .collect();

        let mut total_txs = 0usize;
        let round_stride = if spec.active_senders <= 2_048 { 64 } else { 4 };
        for round_start in (0..spec.rounds).step_by(round_stride) {
            let round_end = (round_start + round_stride).min(spec.rounds);
            let mut jobs: Vec<(usize, usize, Vec<usize>)> = Vec::new();
            for round in round_start..round_end {
                for (w, s_list) in &my_workers {
                    let eff_batch = spec.batch_size.clamp(1, s_list.len());
                    for chunk in s_list.chunks(eff_batch) {
                        jobs.push((round, *w, chunk.to_vec()));
                    }
                }
            }
            let signed_batches: Vec<(usize, usize, Vec<u8>)> =
                pool.map_collect_vec(&jobs, |(round, w, local_chunk)| {
                    let nonce = args.start_nonce + *round as u64;
                    let mut batch: Vec<SignedTx> = Vec::with_capacity(local_chunk.len());
                    for &local_idx in local_chunk {
                        let g_idx = spec.sender_offset + local_idx;
                        let (ref acct, ref next_keys) = key_map[&g_idx];
                        let next_key_hash = next_keys[*round];
                        let recipient =
                            deterministic_address(args.sender_seed_offset + 500_000 + g_idx as u64);
                        let unsigned = build_unsigned_tx(
                            spec.mode,
                            local_idx,
                            nonce,
                            args.chain_id,
                            contract_addr,
                            recipient,
                            args.clob_markets,
                        );
                        batch.push(sign_hc_tx(unsigned, acct, next_key_hash));
                    }
                    let encoded = batch.encode().to_vec();
                    (*w, batch.len(), encoded)
                });
            for (w, tx_cnt, encoded) in signed_batches {
                total_txs += tx_cnt;
                out.write_all(&(w as u16).to_le_bytes())?;
                out.write_all(&(tx_cnt as u32).to_le_bytes())?;
                out.write_all(&(encoded.len() as u32).to_le_bytes())?;
                out.write_all(&encoded)?;
            }
        }
        out.flush()?;
        let dt = p_t0.elapsed().as_secs_f64();
        eprintln!(
            "[presign shard {}/{}] phase={} txs={} rounds={} in {:.2}s ({:.0} sign/s)",
            args.shard_id,
            args.num_shards,
            spec.name,
            total_txs,
            spec.rounds,
            dt,
            total_txs as f64 / dt.max(1e-6)
        );
    }
    Ok(())
}

fn load_presigned_addresses(dir: &Path) -> anyhow::Result<Vec<Address>> {
    let mut by_idx: BTreeMap<usize, Address> = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("addrs_shard_") || !name.ends_with(".bin") {
            continue;
        }
        let mut r = BufReader::new(File::open(&path)?);
        let mut hdr = [0u8; 4];
        r.read_exact(&mut hdr)?;
        let count = u32::from_le_bytes(hdr) as usize;
        for _ in 0..count {
            let mut idx_b = [0u8; 4];
            let mut addr_b = [0u8; 20];
            r.read_exact(&mut idx_b)?;
            r.read_exact(&mut addr_b)?;
            by_idx.insert(u32::from_le_bytes(idx_b) as usize, Address::from(addr_b));
        }
    }
    let max_idx = by_idx.keys().copied().max().unwrap_or(0);
    let mut out = vec![Address::ZERO; max_idx + 1];
    for (i, a) in by_idx {
        out[i] = a;
    }
    Ok(out)
}

fn load_presigned_phase(
    dir: &Path,
    phase_name: &str,
) -> anyhow::Result<Vec<Vec<(usize, bytes::Bytes)>>> {
    let prefix = format!("{phase_name}_shard_");
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".bin"))
        })
        .collect();
    paths.sort();
    anyhow::ensure!(
        !paths.is_empty(),
        "no presigned shard files matching {prefix}*.bin in {}",
        dir.display()
    );

    let mut per_worker: BTreeMap<usize, Vec<(usize, bytes::Bytes)>> = BTreeMap::new();
    let mut total_txs = 0usize;
    let mut total_bytes = 0usize;
    let t0 = Instant::now();
    for path in paths {
        let mut r = BufReader::with_capacity(8 * 1024 * 1024, File::open(&path)?);
        let mut hdr = [0u8; 10];
        loop {
            match r.read_exact(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            let w = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
            let tx_cnt = u32::from_le_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
            let len = u32::from_le_bytes([hdr[6], hdr[7], hdr[8], hdr[9]]) as usize;
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf)?;
            total_txs += tx_cnt;
            total_bytes += len;
            per_worker
                .entry(w)
                .or_default()
                .push((tx_cnt, bytes::Bytes::from(buf)));
        }
    }
    eprintln!(
        "[presign] loaded phase={phase_name} workers={} txs={} ({:.1} MB) in {:.2}s",
        per_worker.len(),
        total_txs,
        total_bytes as f64 / 1e6,
        t0.elapsed().as_secs_f64()
    );
    Ok(per_worker.into_values().collect())
}

/// Submits a raw binary commonware-codec `Vec<SignedTx>` to `POST /txs`, retrying on 429
/// without re-signing or skipping any sender nonces.
async fn submit_batch_until_accepted(
    client: &reqwest::Client,
    txs_url: &str,
    payload: bytes::Bytes,
    stop_at: Option<Instant>,
) -> Result<(usize, usize, Option<String>), String> {
    use std::sync::OnceLock;
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    static BACKPRESSURE_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
    let epoch = *EPOCH.get_or_init(Instant::now);

    let mut backoff_ms: u64 = 15;
    loop {
        if let Some(deadline) = stop_at
            && Instant::now() >= deadline
        {
            return Ok((0, 0, None));
        }
        let now_ms = epoch.elapsed().as_millis() as u64;
        let pause_until = BACKPRESSURE_UNTIL_MS.load(Ordering::Relaxed);
        if pause_until > now_ms {
            let wait_ms = (pause_until - now_ms).min(50);
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            if let Some(deadline) = stop_at
                && Instant::now() >= deadline
            {
                return Ok((0, 0, None));
            }
        }
        let resp = client
            .post(txs_url)
            .header("content-type", "application/octet-stream")
            .body(payload.clone())
            .send()
            .await
            .map_err(|e| format!("http error: {e}"))?;
        let status = resp.status();
        if status.as_u16() == 429 {
            let now_ms = epoch.elapsed().as_millis() as u64;
            BACKPRESSURE_UNTIL_MS.fetch_max(now_ms + 10, Ordering::Relaxed);
            let jitter = (payload.len() as u64 + backoff_ms + now_ms) % 10;
            tokio::time::sleep(Duration::from_millis(backoff_ms + jitter)).await;
            backoff_ms = (backoff_ms * 2).min(60);
            continue;
        }
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("status {status}: {txt}"));
        }
        let v: Value = resp.json().await.map_err(|e| format!("json error: {e}"))?;
        let acc = v["accepted"].as_u64().unwrap_or(0) as usize;
        let rej = v["rejected"].as_u64().unwrap_or(0) as usize;
        let first = v["first_tx_hash"].as_str().map(String::from);
        return Ok((acc, rej, first));
    }
}

async fn rpc_call(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let resp = client
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .map_err(|e| format!("rpc http: {e}"))?;
    let v: Value = resp.json().await.map_err(|e| format!("rpc json: {e}"))?;
    if let Some(err) = v.get("error") {
        return Err(format!("rpc error: {err}"));
    }
    Ok(v["result"].clone())
}

fn parse_hex_u64(v: &Value) -> u64 {
    let s = v.as_str().unwrap_or("0x0").trim_start_matches("0x");
    u64::from_str_radix(s, 16).unwrap_or(0)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

async fn run_presigned_phase(
    phase_name: &'static str,
    dir: &Path,
    duration_secs: u64,
    client: reqwest::Client,
    txs_urls: Vec<String>,
) -> anyhow::Result<Value> {
    let worker_queues = load_presigned_phase(dir, phase_name)?;
    let t0_unix = unix_now();
    let t0 = Instant::now();
    let stop_at = t0 + Duration::from_secs(duration_secs);
    let accepted = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let batches_ok = Arc::new(AtomicU64::new(0));
    let sample_tx_hash = Arc::new(commonware_utils::sync::Mutex::new(String::new()));

    let mut handles = Vec::with_capacity(worker_queues.len());
    for (w_idx, queue) in worker_queues.into_iter().enumerate() {
        let client = client.clone();
        let txs_url = txs_urls[w_idx % txs_urls.len()].clone();
        let accepted = Arc::clone(&accepted);
        let failed = Arc::clone(&failed);
        let batches_ok = Arc::clone(&batches_ok);
        let sample_tx_hash = Arc::clone(&sample_tx_hash);
        handles.push(tokio::spawn(async move {
            for (tx_cnt, payload) in queue {
                if Instant::now() >= stop_at {
                    break;
                }
                match submit_batch_until_accepted(&client, &txs_url, payload, Some(stop_at)).await {
                    Ok((acc, rej, first_hash)) => {
                        if acc > 0 {
                            accepted.fetch_add(acc as u64, Ordering::Relaxed);
                            batches_ok.fetch_add(1, Ordering::Relaxed);
                            if let Some(h) = first_hash {
                                let mut guard = sample_tx_hash.lock();
                                if guard.is_empty() {
                                    *guard = h;
                                }
                            }
                        }
                        if rej > 0 {
                            failed.fetch_add(rej as u64, Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        failed.fetch_add(tx_cnt as u64, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    if txs_urls.len() > 1 {
        let now = Instant::now();
        if now < stop_at {
            tokio::time::sleep(stop_at - now).await;
        }
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let t1_unix = unix_now();
    let acc = accepted.load(Ordering::Relaxed);
    let fail = failed.load(Ordering::Relaxed);
    let b_ok = batches_ok.load(Ordering::Relaxed);
    let sample = sample_tx_hash.lock().clone();
    eprintln!(
        "[{phase_name}] elapsed={elapsed:.2}s accepted={acc} failed={fail} batches={b_ok} submit_tps={:.1}",
        acc as f64 / elapsed
    );
    Ok(json!({
        "phase": phase_name,
        "start_unix": t0_unix,
        "end_unix": t1_unix,
        "elapsed_secs": elapsed,
        "submitted_ok": acc,
        "submitted_err": fail,
        "batches_ok": b_ok,
        "submit_tps": acc as f64 / elapsed,
        "sample_tx_hash": sample,
    }))
}

fn main() -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let args = Args::parse();
    let admin_bytes = commonware_formatting::from_hex(&args.admin_key_hex)
        .ok_or_else(|| anyhow::anyhow!("invalid admin_key_hex"))?;
    anyhow::ensure!(
        admin_bytes.len() == 32,
        "admin_key_hex must be 32-byte hash-chain master seed (got {} bytes)",
        admin_bytes.len()
    );
    let mut admin_master = [0u8; 32];
    admin_master.copy_from_slice(&admin_bytes);
    let admin_acct = HashChainAccount::from_master_seed(admin_master);
    let admin_addr = admin_acct.address();

    if args.presign_only {
        return run_presign_only(&args, admin_addr);
    }

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(args.concurrency * 2)
        .tcp_nodelay(true)
        .timeout(Duration::from_secs(20))
        .build()?;
    let txs_urls: Vec<String> = if args.leader_urls.is_empty() {
        vec![format!("{}/txs", args.leader_url.trim_end_matches('/'))]
    } else {
        args.leader_urls
            .iter()
            .map(|u| format!("{}/txs", u.trim_end_matches('/')))
            .collect()
    };
    let txs_url = txs_urls[0].clone();

    let mut admin_nonce = parse_hex_u64(
        &rpc_call(
            &client,
            &args.rpc_url,
            "eth_getTransactionCount",
            json!([format!("{admin_addr:#x}"), "latest"]),
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?,
    );
    let start_height = parse_hex_u64(
        &rpc_call(&client, &args.rpc_url, "eth_blockNumber", json!([]))
            .await
            .map_err(|e| anyhow::anyhow!(e))?,
    );
    eprintln!(
        "[setup] admin={admin_addr:#x} nonce={admin_nonce} rpc_head={start_height} leader={txs_url}"
    );

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);
    let keygen_pool = Rayon::new(ThreadPoolBuilder::new(
        std::num::NonZeroUsize::new(threads).expect("non-zero threads"),
    ))?;

    // 1. Load pre-signed sender addresses OR derive WOTS+C hash-chain sender accounts live.
    let (live_senders, fund_addresses): (Option<Arc<Vec<HashChainAccount>>>, Vec<Address>) =
        if let Some(dir) = &args.presign_dir {
            let addrs = load_presigned_addresses(dir)?;
            eprintln!(
                "[setup] loaded {} pre-signed WOTS+C sender addresses from {}",
                addrs.len(),
                dir.display()
            );
            (None, addrs)
        } else {
            let keygen_start = Instant::now();
            let sender_seeds: Vec<u64> = (0..args.senders)
                .map(|i| args.sender_seed_offset + i as u64)
                .collect();
            let senders: Vec<HashChainAccount> =
                keygen_pool.map_collect_vec(&sender_seeds, |&seed| hc_account_from_seed(seed));
            eprintln!(
                "[setup] generated {} WOTS+C sender accounts in {:.2}s across {threads} threads",
                senders.len(),
                keygen_start.elapsed().as_secs_f64()
            );
            let addrs = senders.iter().map(HashChainAccount::address).collect();
            (Some(Arc::new(senders)), addrs)
        };

    // 2. Deploy contract & tree-fund all sender addresses via 128 WOTS+C distributors.
    let (contract_addr, deploy_hash) = if let Some(addr) = args.existing_contract {
        eprintln!(
            "[setup] reusing existing funded senders ({}) and contract {addr:#x} (start_nonce={})",
            fund_addresses.len(),
            args.start_nonce
        );
        (addr, String::new())
    } else {
        let num_distributors = 128usize;
        let dist_seeds: Vec<u64> = (0..num_distributors)
            .map(|i| args.sender_seed_offset + 900_000 + i as u64)
            .collect();
        let distributors: Vec<(HashChainAccount, Address)> =
            keygen_pool.map_collect_vec(&dist_seeds, |&seed| {
                let acct = hc_account_from_seed(seed);
                let addr = acct.address();
                (acct, addr)
            });

        let admin_next_keys = admin_acct.key_hashes_range(admin_nonce + 1, 1 + num_distributors);
        let mut admin_key_cursor = 0usize;
        let contract_addr = admin_addr.create(admin_nonce);
        let mut stage1_batch: Vec<SignedTx> = Vec::with_capacity(1 + num_distributors);
        let deploy_tx = sign_hc_tx(
            UnsignedTx {
                chain_id: args.chain_id,
                nonce: admin_nonce,
                gas_limit: if args.clob { 500_000 } else { 250_000 },
                max_fee_per_gas: DEFAULT_BASE_FEE,
                to: None,
                value: U256::ZERO,
                data: if args.clob {
                    clob_contract_initcode()
                } else {
                    jit_bench_initcode()
                },
                access_list: vec![AccessListEntry::write(contract_addr, Vec::new())],
            },
            &admin_acct,
            admin_next_keys[admin_key_cursor],
        );
        admin_key_cursor += 1;
        let deploy_hash = format!(
            "{:#x}",
            commonware_evm::indexer::digest_to_b256(
                deploy_tx
                    .hash::<commonware_evm::node::NodeHasher>()
                    .as_ref(),
            )
        );
        stage1_batch.push(deploy_tx);
        admin_nonce += 1;

        let eth_unit = U256::from(10u64).pow(U256::from(18u64));
        let dist_fund = U256::from(4_000u64) * eth_unit;
        for (_, daddr) in &distributors {
            let tx = sign_hc_tx(
                UnsignedTx {
                    chain_id: args.chain_id,
                    nonce: admin_nonce,
                    gas_limit: 26_000,
                    max_fee_per_gas: DEFAULT_BASE_FEE,
                    to: Some(*daddr),
                    value: dist_fund,
                    data: Bytes::new(),
                    access_list: vec![AccessListEntry::write(*daddr, Vec::new())],
                },
                &admin_acct,
                admin_next_keys[admin_key_cursor],
            );
            admin_key_cursor += 1;
            stage1_batch.push(tx);
            admin_nonce += 1;
        }
        let payload = stage1_batch.encode();
        let (acc, rej, _) = submit_batch_until_accepted(&client, &txs_url, payload, None)
            .await
            .map_err(|e| anyhow::anyhow!("stage1 setup batch: {e}"))?;
        let kind = if args.clob { "CLOB" } else { "JIT" };
        eprintln!(
            "[setup] deployed {kind} contract {contract_addr:#x} + funded {num_distributors} distributors (accepted={acc}, rejected={rej}, endpoints={}); waiting for finality...",
            txs_urls.len()
        );
        let s1_deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if let Ok(v) = rpc_call(
                &client,
                &args.rpc_url,
                "eth_getTransactionCount",
                json!([format!("{admin_addr:#x}"), "latest"]),
            )
            .await
                && parse_hex_u64(&v) >= admin_nonce
            {
                break;
            }
            if Instant::now() >= s1_deadline {
                anyhow::bail!("timed out waiting for stage1 setup finality");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        // Stage 2: distributors sign & submit funding txs for all senders concurrently.
        let fund_t0 = Instant::now();
        let sender_fund = U256::from(2u64) * eth_unit;
        let per_dist = fund_addresses.len().div_ceil(num_distributors);
        let mut fund_handles = Vec::with_capacity(num_distributors);
        for (d_idx, (d_sk, _d_addr)) in distributors.into_iter().enumerate() {
            let start = d_idx * per_dist;
            let end = (start + per_dist).min(fund_addresses.len());
            if start >= end {
                continue;
            }
            let targets: Vec<Address> = fund_addresses[start..end].to_vec();
            let client = client.clone();
            let txs_url = txs_urls[d_idx % txs_urls.len()].clone();
            let chain_id = args.chain_id;
            fund_handles.push(tokio::spawn(async move {
                let dist_next_keys = d_sk.key_hashes_range(1, targets.len());
                let mut nonce = 0u64;
                for chunk in targets.chunks(256) {
                    let batch: Vec<SignedTx> = chunk
                        .iter()
                        .map(|&to| {
                            let next_k = dist_next_keys[nonce as usize];
                            let tx = sign_hc_tx(
                                UnsignedTx {
                                    chain_id,
                                    nonce,
                                    gas_limit: 26_000,
                                    max_fee_per_gas: DEFAULT_BASE_FEE,
                                    to: Some(to),
                                    value: sender_fund,
                                    data: Bytes::new(),
                                    access_list: vec![AccessListEntry::write(to, Vec::new())],
                                },
                                &d_sk,
                                next_k,
                            );
                            nonce += 1;
                            tx
                        })
                        .collect();
                    let payload = batch.encode();
                    submit_batch_until_accepted(&client, &txs_url, payload, None)
                        .await
                        .map_err(|e| anyhow::anyhow!("distributor {d_idx} fund: {e}"))?;
                }
                Ok::<usize, anyhow::Error>(targets.len())
            }));
        }
        let mut funded = 0usize;
        for h in fund_handles {
            funded += h.await??;
        }
        eprintln!(
            "[setup] tree-funded {funded} senders via {num_distributors} distributors in {:.2}s; waiting for finality...",
            fund_t0.elapsed().as_secs_f64()
        );
        let check_indices: Vec<usize> = if fund_addresses.is_empty() {
            Vec::new()
        } else {
            let n = fund_addresses.len();
            vec![0, n / 4, n / 2, (3 * n) / 4, n - 1]
        };
        let s2_deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let mut all_funded = true;
            for &idx in &check_indices {
                let addr = fund_addresses[idx];
                let ok = rpc_call(
                    &client,
                    &args.rpc_url,
                    "eth_getBalance",
                    json!([format!("{addr:#x}"), "latest"]),
                )
                .await
                .map(|v| v.as_str().unwrap_or("0x0") != "0x0")
                .unwrap_or(false);
                if !ok {
                    all_funded = false;
                    break;
                }
            }
            if all_funded {
                break;
            }
            if Instant::now() >= s2_deadline {
                anyhow::bail!("timed out waiting for stage2 sender funding finality");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        (contract_addr, deploy_hash)
    };

    let mut report = serde_json::Map::new();
    report.insert(
        "contract_address".into(),
        json!(format!("{contract_addr:#x}")),
    );
    report.insert("senders".into(), json!(fund_addresses.len()));
    report.insert("concurrency".into(), json!(args.concurrency));
    report.insert("batch_size".into(), json!(args.batch_size));

    let sample_phase_hash = if let Some(dir) = &args.presign_dir {
        if args.clob {
            let c1 = run_presigned_phase(
                "clob_parallel_markets",
                dir,
                args.phase_secs,
                client.clone(),
                txs_urls.clone(),
            )
            .await?;
            report.insert("phase1_clob_parallel_markets".into(), c1.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;

            let c2 = run_presigned_phase(
                "clob_hot_markets",
                dir,
                20,
                client.clone(),
                txs_urls.clone(),
            )
            .await?;
            report.insert("phase2_clob_hot_markets".into(), c2.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;
            c1["sample_tx_hash"].as_str().unwrap_or("").to_string()
        } else {
            let p1 = run_presigned_phase(
                "disjoint_transfers",
                dir,
                args.phase_secs,
                client.clone(),
                txs_urls.clone(),
            )
            .await?;
            report.insert("phase1_disjoint_transfers".into(), p1.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;

            let p2 = run_presigned_phase(
                "jit_disjoint_contract",
                dir,
                args.phase_secs,
                client.clone(),
                txs_urls.clone(),
            )
            .await?;
            report.insert("phase2_jit_disjoint_contract".into(), p2.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;

            let p3 = run_presigned_phase(
                "jit_contended_contract",
                dir,
                20,
                client.clone(),
                txs_urls.clone(),
            )
            .await?;
            report.insert("phase3_jit_contended_contract".into(), p3.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;
            p2["sample_tx_hash"].as_str().unwrap_or("").to_string()
        }
    } else {
        let senders = live_senders.expect("live senders");
        let recipients: Arc<Vec<Address>> = Arc::new(
            (0..args.senders)
                .map(|i| deterministic_address(args.sender_seed_offset + 500_000 + i as u64))
                .collect(),
        );
        let nonces: Arc<Vec<AtomicU64>> = Arc::new(
            (0..args.senders)
                .map(|_| AtomicU64::new(args.start_nonce))
                .collect(),
        );

        let run_phase = |phase_name: &'static str,
                         mode: &'static str,
                         active_senders: usize,
                         duration_secs: u64,
                         client: reqwest::Client,
                         txs_url: String,
                         senders: Arc<Vec<HashChainAccount>>,
                         recipients: Arc<Vec<Address>>,
                         nonces: Arc<Vec<AtomicU64>>,
                         concurrency: usize,
                         batch_size: usize,
                         chain_id: u64,
                         contract_addr: Address,
                         clob_markets: u64| async move {
            let t0_unix = unix_now();
            let t0 = Instant::now();
            let stop_at = t0 + Duration::from_secs(duration_secs);
            let accepted = Arc::new(AtomicU64::new(0));
            let failed = Arc::new(AtomicU64::new(0));
            let batches_ok = Arc::new(AtomicU64::new(0));
            let sample_tx_hash = Arc::new(commonware_utils::sync::Mutex::new(String::new()));

            let mut handles = Vec::with_capacity(concurrency);
            for w in 0..concurrency {
                let client = client.clone();
                let txs_url = txs_url.clone();
                let senders = Arc::clone(&senders);
                let recipients = Arc::clone(&recipients);
                let nonces = Arc::clone(&nonces);
                let accepted = Arc::clone(&accepted);
                let failed = Arc::clone(&failed);
                let batches_ok = Arc::clone(&batches_ok);
                let sample_tx_hash = Arc::clone(&sample_tx_hash);

                let my_senders: Vec<usize> = (0..active_senders)
                    .filter(|s| s % concurrency == w)
                    .collect();
                handles.push(tokio::spawn(async move {
                    if my_senders.is_empty() {
                        return;
                    }
                    let effective_batch = batch_size.clamp(1, my_senders.len());
                    let mut offset = 0usize;
                    while Instant::now() < stop_at {
                        let mut batch = Vec::with_capacity(effective_batch);
                        let mut batch_senders = Vec::with_capacity(effective_batch);
                        for _ in 0..effective_batch {
                            let s_idx = my_senders[offset % my_senders.len()];
                            offset += 1;
                            let acct = &senders[s_idx];
                            let nonce = nonces[s_idx].load(Ordering::Relaxed);
                            let tx = build_unsigned_tx(
                                mode,
                                s_idx,
                                nonce,
                                chain_id,
                                contract_addr,
                                recipients[s_idx],
                                clob_markets,
                            );
                            let next_k = acct.key_hash(nonce + 1);
                            batch.push(sign_hc_tx(tx, acct, next_k));
                            batch_senders.push((s_idx, nonce));
                        }
                        let payload = batch.encode();
                        match submit_batch_until_accepted(&client, &txs_url, payload, Some(stop_at))
                            .await
                        {
                            Ok((acc, rej, first_hash)) => {
                                if acc > 0 {
                                    for (s_idx, nonce) in &batch_senders {
                                        nonces[*s_idx].store(nonce + 1, Ordering::Relaxed);
                                    }
                                    accepted.fetch_add(acc as u64, Ordering::Relaxed);
                                    batches_ok.fetch_add(1, Ordering::Relaxed);
                                    if let Some(h) = first_hash {
                                        let mut guard = sample_tx_hash.lock();
                                        if guard.is_empty() {
                                            *guard = h;
                                        }
                                    }
                                }
                                if rej > 0 {
                                    failed.fetch_add(rej as u64, Ordering::Relaxed);
                                }
                            }
                            Err(_) => {
                                failed.fetch_add(effective_batch as u64, Ordering::Relaxed);
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }));
            }

            for h in handles {
                let _ = h.await;
            }
            let elapsed = t0.elapsed().as_secs_f64();
            let t1_unix = unix_now();
            let acc = accepted.load(Ordering::Relaxed);
            let fail = failed.load(Ordering::Relaxed);
            let b_ok = batches_ok.load(Ordering::Relaxed);
            let sample = sample_tx_hash.lock().clone();
            eprintln!(
                "[{phase_name}] elapsed={elapsed:.2}s accepted={acc} failed={fail} batches={b_ok} submit_tps={:.1}",
                acc as f64 / elapsed
            );
            json!({
                "phase": phase_name,
                "start_unix": t0_unix,
                "end_unix": t1_unix,
                "elapsed_secs": elapsed,
                "submitted_ok": acc,
                "submitted_err": fail,
                "batches_ok": b_ok,
                "submit_tps": acc as f64 / elapsed,
                "sample_tx_hash": sample,
            })
        };

        if args.clob {
            let c1 = run_phase(
                "clob_parallel_markets",
                "clob_parallel_markets",
                args.senders,
                args.phase_secs,
                client.clone(),
                txs_url.clone(),
                Arc::clone(&senders),
                Arc::clone(&recipients),
                Arc::clone(&nonces),
                args.concurrency,
                args.batch_size,
                args.chain_id,
                contract_addr,
                args.clob_markets,
            )
            .await;
            report.insert("phase1_clob_parallel_markets".into(), c1.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;

            let c2 = run_phase(
                "clob_hot_markets",
                "clob_hot_markets",
                args.senders.min(2_048),
                20,
                client.clone(),
                txs_url.clone(),
                Arc::clone(&senders),
                Arc::clone(&recipients),
                Arc::clone(&nonces),
                args.concurrency.min(32),
                64,
                args.chain_id,
                contract_addr,
                args.clob_markets,
            )
            .await;
            report.insert("phase2_clob_hot_markets".into(), c2.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;
            c1["sample_tx_hash"].as_str().unwrap_or("").to_string()
        } else {
            let p1 = run_phase(
                "disjoint_transfers",
                "disjoint_transfer",
                args.senders,
                args.phase_secs,
                client.clone(),
                txs_url.clone(),
                Arc::clone(&senders),
                Arc::clone(&recipients),
                Arc::clone(&nonces),
                args.concurrency,
                args.batch_size,
                args.chain_id,
                contract_addr,
                args.clob_markets,
            )
            .await;
            report.insert("phase1_disjoint_transfers".into(), p1.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;

            let p2 = run_phase(
                "jit_disjoint_contract",
                "jit_disjoint_contract",
                args.senders,
                args.phase_secs,
                client.clone(),
                txs_url.clone(),
                Arc::clone(&senders),
                Arc::clone(&recipients),
                Arc::clone(&nonces),
                args.concurrency,
                args.batch_size,
                args.chain_id,
                contract_addr,
                args.clob_markets,
            )
            .await;
            report.insert("phase2_jit_disjoint_contract".into(), p2.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;

            let p3 = run_phase(
                "jit_contended_contract",
                "jit_contended_contract",
                args.senders.min(256),
                20,
                client.clone(),
                txs_url.clone(),
                Arc::clone(&senders),
                Arc::clone(&recipients),
                Arc::clone(&nonces),
                args.concurrency.min(8),
                32,
                args.chain_id,
                contract_addr,
                args.clob_markets,
            )
            .await;
            report.insert("phase3_jit_contended_contract".into(), p3.clone());
            tokio::time::sleep(Duration::from_secs(5)).await;
            p2["sample_tx_hash"].as_str().unwrap_or("").to_string()
        }
    };

    if !args.skip_rpc {
        let sample_receipt_hash = if !sample_phase_hash.is_empty() {
            sample_phase_hash
        } else {
            deploy_hash
        };
        let sample_sender = format!("{:#x}", fund_addresses[0]);
        let call_data = if args.clob {
            format!(
                "0x{}",
                commonware_formatting::hex(&encode_clob_calldata(1, 1, true, 5_050, 100))
            )
        } else {
            format!(
                "0x{}",
                commonware_formatting::hex(&encode_calldata(U256::from(1u64), 32))
            )
        };
        let rpc_methods: Vec<(&str, &str, Value)> = vec![
            ("eth_blockNumber", "eth_blockNumber", json!([])),
            (
                "eth_getBalance",
                "eth_getBalance",
                json!([sample_sender, "latest"]),
            ),
            (
                "eth_getTransactionReceipt",
                "eth_getTransactionReceipt",
                json!([sample_receipt_hash]),
            ),
            (
                "eth_call_jit_contract",
                "eth_call",
                json!([{"to": format!("{contract_addr:#x}"), "data": call_data}, "latest"]),
            ),
            (
                "eth_call_validator_precompile",
                "eth_call",
                json!([{"to": "0x0000000000000000000000000000000000000200", "data": "0xb7ab4db5"}, "latest"]),
            ),
        ];

        let mut rpc_results = serde_json::Map::new();
        for (label, method, params) in rpc_methods {
            let t0 = Instant::now();
            let lats: Vec<Option<f64>> = stream::iter(0..300usize)
                .map(|_| {
                    let c = client.clone();
                    let u = args.rpc_url.clone();
                    let m = method.to_string();
                    let p = params.clone();
                    async move {
                        let s = Instant::now();
                        rpc_call(&c, &u, &m, p).await.ok()?;
                        Some(s.elapsed().as_secs_f64() * 1000.0)
                    }
                })
                .buffer_unordered(32)
                .collect()
                .await;
            let total_s = t0.elapsed().as_secs_f64();
            let mut ok_lats: Vec<f64> = lats.into_iter().flatten().collect();
            ok_lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let ok_n = ok_lats.len();
            eprintln!(
                "[rpc {label}] ok={ok_n}/300 qps={:.1} p50={:.2}ms p95={:.2}ms p99={:.2}ms",
                ok_n as f64 / total_s,
                percentile(&ok_lats, 0.50),
                percentile(&ok_lats, 0.95),
                percentile(&ok_lats, 0.99),
            );
            rpc_results.insert(
                label.into(),
                json!({
                    "ok": ok_n,
                    "total": 300,
                    "qps": ok_n as f64 / total_s,
                    "p50_ms": percentile(&ok_lats, 0.50),
                    "p95_ms": percentile(&ok_lats, 0.95),
                    "p99_ms": percentile(&ok_lats, 0.99),
                }),
            );
        }
        report.insert("phase4_rpc_bench".into(), Value::Object(rpc_results));
    }

    println!("{}", serde_json::to_string_pretty(&Value::Object(report))?);
    Ok(())
}

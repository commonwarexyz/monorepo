//! High-throughput batched load generator and JSON-RPC latency benchmark for commonware-evm.

use alloy_primitives::{Address, Bytes, U256};
use clap::Parser;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_cryptography::{Sha256, Signer as _};
use commonware_cryptography_curve25519::signing as curve25519;

fn signing_key_from_seed(seed: u64) -> curve25519::SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    curve25519::SigningKey::decode(Copying(bytes.as_slice())).expect("32-byte ed25519 seed")
}
use commonware_evm::{
    evm::clob::{
        clob_ask_slot, clob_bid_slot, clob_contract_initcode, clob_seq_slot, clob_trader_slot,
        encode_clob_calldata,
    },
    types::{
        AccessListEntry, AccessMode, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, SignedTx, UnsignedTx,
        derive_address,
    },
};
use futures::stream::{self, StreamExt as _};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
struct Args {
    /// Active stable leader mempool base URL (e.g. http://3.145.157.45:8080).
    #[arg(long)]
    leader_url: String,
    /// Standalone JSON-RPC URL (e.g. http://127.0.0.1:8545).
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc_url: String,
    /// Hex-encoded admin ed25519 private key (from admin-key.txt).
    #[arg(long)]
    admin_key_hex: String,
    /// Number of independent funded sender accounts for parallel load.
    #[arg(long, default_value_t = 16_384)]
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

/// Submits a raw binary commonware-codec `Vec<SignedTx>` to `POST /txs`, retrying on 429
/// without re-signing or skipping any sender nonces.
async fn submit_batch_until_accepted(
    client: &reqwest::Client,
    txs_url: &str,
    payload: bytes::Bytes,
    stop_at: Option<Instant>,
) -> Result<(usize, usize, Option<String>), String> {
    for attempt in 0..200 {
        if let Some(deadline) = stop_at
            && Instant::now() >= deadline
        {
            return Ok((0, 0, None));
        }
        let resp = client
            .post(txs_url)
            .header("content-type", "application/octet-stream")
            .body(payload.clone())
            .send()
            .await
            .map_err(|e| format!("http error: {e}"))?;
        let status = resp.status();
        if status.is_success() {
            let v: Value = resp.json().await.map_err(|e| format!("json: {e}"))?;
            let accepted = v["accepted"].as_u64().unwrap_or(0) as usize;
            let rejected = v["rejected"].as_u64().unwrap_or(0) as usize;
            let first = v["first_tx_hash"].as_str().map(str::to_string);
            return Ok((accepted, rejected, first));
        }
        if status.as_u16() == 429 {
            let sleep_ms = 3 + (attempt.min(8) as u64) * 3;
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
            continue;
        }
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {status}: {txt}"));
    }
    Err("exceeded 429 retries".to_string())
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
    let admin_sk = curve25519::SigningKey::decode(Copying(admin_bytes.as_slice()))?;
    let admin_addr = derive_address::<Sha256, _>(&admin_sk.public_key());

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(args.concurrency * 2)
        .tcp_nodelay(true)
        .timeout(Duration::from_secs(20))
        .build()?;
    let txs_url = format!("{}/txs", args.leader_url.trim_end_matches('/'));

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

    // 1. Derive N sender accounts and N recipient accounts.
    let senders: Vec<(curve25519::SigningKey, Address)> = (0..args.senders)
        .map(|i| {
            let sk = signing_key_from_seed(args.sender_seed_offset + i as u64);
            let addr = derive_address::<Sha256, _>(&sk.public_key());
            (sk, addr)
        })
        .collect();
    let recipients: Vec<Address> = (0..args.senders)
        .map(|i| {
            let sk = signing_key_from_seed(args.sender_seed_offset + 500_000 + i as u64);
            derive_address::<Sha256, _>(&sk.public_key())
        })
        .collect();

    // 2. Deploy JIT bench contract & tree-fund all senders via 32 distributors in <2s.
    let (contract_addr, deploy_hash) = if let Some(addr) = args.existing_contract {
        eprintln!(
            "[setup] reusing existing funded senders ({}) and JIT contract {addr:#x} (start_nonce={})",
            args.senders, args.start_nonce
        );
        (addr, String::new())
    } else {
        let num_distributors = 64usize;
        let distributors: Vec<(curve25519::SigningKey, Address)> = (0..num_distributors)
            .map(|i| {
                let sk = signing_key_from_seed(args.sender_seed_offset + 900_000 + i as u64);
                let addr = derive_address::<Sha256, _>(&sk.public_key());
                (sk, addr)
            })
            .collect();

        let contract_addr = admin_addr.create(admin_nonce);
        let mut stage1_batch: Vec<SignedTx<curve25519::VerifyingKey>> =
            Vec::with_capacity(1 + num_distributors);
        let deploy_tx = UnsignedTx {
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
        }
        .sign::<Sha256, _>(&admin_sk);
        let deploy_hash = format!(
            "{:#x}",
            commonware_evm::indexer::digest_to_b256(deploy_tx.hash::<Sha256>().as_ref())
        );
        stage1_batch.push(deploy_tx);
        admin_nonce += 1;

        let eth_unit = U256::from(10u64).pow(U256::from(18u64));
        let dist_fund = U256::from(10_000u64) * eth_unit;
        for (_, daddr) in &distributors {
            let tx = UnsignedTx {
                chain_id: args.chain_id,
                nonce: admin_nonce,
                gas_limit: 26_000,
                max_fee_per_gas: DEFAULT_BASE_FEE,
                to: Some(*daddr),
                value: dist_fund,
                data: Bytes::new(),
                access_list: vec![AccessListEntry::write(*daddr, Vec::new())],
            }
            .sign::<Sha256, _>(&admin_sk);
            stage1_batch.push(tx);
            admin_nonce += 1;
        }
        let payload = stage1_batch.encode();
        let (acc, rej, _) = submit_batch_until_accepted(&client, &txs_url, payload, None)
            .await
            .map_err(|e| anyhow::anyhow!("stage1 setup batch: {e}"))?;
        let kind = if args.clob { "CLOB" } else { "JIT" };
        eprintln!(
            "[setup] deployed {kind} contract {contract_addr:#x} + funded {num_distributors} distributors (accepted={acc}, rejected={rej}); waiting 1s..."
        );
        tokio::time::sleep(Duration::from_secs(1)).await;

        // Stage 2: 64 distributors fund all N senders concurrently in parallel batches.
        let sender_fund = U256::from(2u64) * eth_unit;
        let per_dist = args.senders.div_ceil(num_distributors);
        let mut fund_handles = Vec::with_capacity(num_distributors);
        for (d_idx, (d_sk, _d_addr)) in distributors.into_iter().enumerate() {
            let start = d_idx * per_dist;
            let end = (start + per_dist).min(args.senders);
            if start >= end {
                continue;
            }
            let targets: Vec<Address> = senders[start..end].iter().map(|(_, a)| *a).collect();
            let client = client.clone();
            let txs_url = txs_url.clone();
            let chain_id = args.chain_id;
            fund_handles.push(tokio::spawn(async move {
                let mut nonce = 0u64;
                for chunk in targets.chunks(256) {
                    let batch: Vec<SignedTx<curve25519::VerifyingKey>> = chunk
                        .iter()
                        .map(|&to| {
                            let tx = UnsignedTx {
                                chain_id,
                                nonce,
                                gas_limit: 26_000,
                                max_fee_per_gas: DEFAULT_BASE_FEE,
                                to: Some(to),
                                value: sender_fund,
                                data: Bytes::new(),
                                access_list: vec![AccessListEntry::write(to, Vec::new())],
                            }
                            .sign::<Sha256, _>(&d_sk);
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
            "[setup] tree-funded {funded} senders via {num_distributors} distributors; waiting 2s for finality..."
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        (contract_addr, deploy_hash)
    };

    let nonces: Arc<Vec<AtomicU64>> = Arc::new(
        (0..args.senders)
            .map(|_| AtomicU64::new(args.start_nonce))
            .collect(),
    );
    let senders = Arc::new(senders);
    let recipients = Arc::new(recipients);

    let mut report = serde_json::Map::new();
    report.insert(
        "contract_address".into(),
        json!(format!("{contract_addr:#x}")),
    );
    report.insert("senders".into(), json!(args.senders));
    report.insert("concurrency".into(), json!(args.concurrency));
    report.insert("batch_size".into(), json!(args.batch_size));

    let run_phase = |phase_name: &'static str,
                     mode: &'static str,
                     active_senders: usize,
                     duration_secs: u64,
                     client: reqwest::Client,
                     txs_url: String,
                     senders: Arc<Vec<(curve25519::SigningKey, Address)>>,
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
                        let (ref sk, _sender_addr) = senders[s_idx];
                        let nonce = nonces[s_idx].load(Ordering::Relaxed);
                        let tx = match mode {
                            "disjoint_transfer" => {
                                let to = recipients[s_idx];
                                UnsignedTx {
                                    chain_id,
                                    nonce,
                                    gas_limit: 24_000,
                                    max_fee_per_gas: DEFAULT_BASE_FEE,
                                    to: Some(to),
                                    value: U256::from(1_000_000_000u64),
                                    data: Bytes::new(),
                                    access_list: vec![AccessListEntry::write(to, Vec::new())],
                                }
                            }
                            "jit_disjoint_contract" => {
                                let slot = U256::from(s_idx as u64 + 1);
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
                                let trader = s_idx as u64 + 1;
                                let market = if mode == "clob_parallel_markets" {
                                    (s_idx as u64 % clob_markets.max(1)) + 1
                                } else if !s_idx.is_multiple_of(5) {
                                    // 80% of order flow hits 8 flagship hot markets.
                                    (s_idx as u64 % 8) + 1
                                } else {
                                    // 20% of order flow spreads across 512 long-tail markets.
                                    9 + ((s_idx as u64 / 5) % 512)
                                };
                                let is_buy = (s_idx as u64 + nonce) & 1 == 0;
                                // Alternating crossing quotes so orders actively match + rest.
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
                        };
                        batch.push(tx.sign::<Sha256, _>(sk));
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

    let sample_phase_hash = if args.clob {
        // CLOB Phase 1: Parallel Multi-Market Order Matching (crossing bids/asks across M markets)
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

        // CLOB Phase 2: Zipf-Skewed Hot-Market CLOB (80% across 8 flagship markets + 20% long-tail)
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
        // Phase 1: Peak Disjoint Parallel EOA Transfers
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

        // Phase 2: Peak Parallel Disjoint-Slot LLVM 23 JIT Contract Calls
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

        // Phase 3: Contended Hot-Slot LLVM 23 JIT Contract Calls (256 senders -> slot 0)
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
    };

    // Phase 4: Standalone JSON-RPC read latency benchmark
    if !args.skip_rpc {
        let sample_receipt_hash = if !sample_phase_hash.is_empty() {
            sample_phase_hash
        } else {
            deploy_hash
        };
        let sample_sender = format!("{:#x}", senders[0].1);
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

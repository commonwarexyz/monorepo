//! Standalone Ethereum JSON-RPC 2.0 server backed by Exoware Store.
//!
//! This service runs completely decoupled from consensus validators and avoids
//! serial Exoware round-trips by using batched (`get_many` / `range`) and
//! concurrent (`tokio::join!` / `futures::future::join_all`) queries:
//! ```text
//!  forge / cast / JSON-RPC client (single or batch requests)
//!       |  HTTP POST / (JSON-RPC 2.0 -> concurrent join_all for batches)
//!       v
//!  +---------------------------------------------------------+
//!  |  Standalone RPC Server (Axum + Alloy)                   |
//!  |  - eth_getBlockBy* (full) -> single get_many(tx_hashes) |
//!  |  - eth_feeHistory         -> single range(oldest..head) |
//!  |  - eth_call / estimateGas -> concurrent prewarm + evm2  |
//!  |  - eth_sendRawTransaction -> validator private /tx      |
//!  +---------------------------------------------------------+
//!       |  Exoware Connect RPC (batched / concurrent StoreClient)
//!       v
//!  +---------------------------------------------------------+
//!  |  Exoware Store (RocksDB sim or production endpoint URL) |
//!  +---------------------------------------------------------+
//! ```
//!
//! Switching from the local RocksDB simulator to production Exoware requires
//! only changing `RpcConfig::exoware_url`.

use crate::{
    evm::{BlockContext, CommonwareEvmTypes, EvmTx, build_evm},
    indexer::{ExowareEvmDb, ExowareReader, IndexedBlock, IndexedLog, IndexedReceipt, IndexedTx},
    metrics::{RpcMethodLabel, RpcMethodStatusLabel, RpcMetrics},
    types::{
        AccessListEntry, AccessMode, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID,
        TX_TYPE_BYTE, UnsignedTx,
    },
};
use alloy_consensus::transaction::Recovered;
use alloy_json_rpc::{ErrorPayload, Id, Response, ResponsePayload};
use alloy_primitives::{Address, B256, Bytes, LogData, TxKind, U64, U128, U256};
use alloy_rpc_types_eth::{
    AccessList, AccessListItem, AccessListResult, BlockNumberOrTag, FeeHistory, Filter,
    Log as RpcLog, TransactionRequest,
};
use axum::{
    Router,
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use commonware_cryptography_curve25519::signing::VerifyingKey as Ed25519PublicKey;
use evm2::{TxResult, evm::DbRef};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{borrow::Cow, net::SocketAddr, sync::Arc};
use tracing::info;

/// Maximum number of logs scanned/returned by a single `eth_getLogs` call.
const MAX_LOGS_RESULT: usize = 10_000;

/// Maximum block span permitted for a single `eth_getLogs` range query.
const MAX_LOGS_BLOCK_SPAN: u64 = 10_000;

/// Maximum number of requests allowed in a single JSON-RPC 2.0 batch.
const MAX_BATCH_SIZE: usize = 100;

/// Osaka (EIP-7825) per-transaction gas cap (`2^24`).
const MAX_TX_GAS_CAP: u64 = 16_777_216;

/// Configuration for the standalone JSON-RPC server.
#[derive(Clone, Debug)]
pub struct RpcConfig {
    /// Exoware Store endpoint URL (RocksDB simulator or production Exoware).
    pub exoware_url: String,
    /// Optional bearer API key for an authenticated production Exoware endpoint.
    pub exoware_api_key: Option<String>,
    /// Fallback chain ID before genesis is indexed.
    pub chain_id: u64,
    /// Block gas limit reported for simulated calls.
    pub block_gas_limit: u64,
    /// Base fee reported by `eth_gasPrice` and `eth_feeHistory`.
    pub base_fee: u128,
    /// Optional private validator HTTP ingress URL (e.g. `http://127.0.0.1:9545/tx`)
    /// for forwarding `eth_sendRawTransaction`.
    pub mempool_ingress_url: Option<String>,
}

impl RpcConfig {
    /// Creates an [`RpcConfig`] with default chain parameters for `exoware_url`.
    pub fn new(exoware_url: impl Into<String>) -> Self {
        Self {
            exoware_url: exoware_url.into(),
            exoware_api_key: None,
            chain_id: DEFAULT_CHAIN_ID,
            block_gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            base_fee: DEFAULT_BASE_FEE,
            mempool_ingress_url: None,
        }
    }
}

/// Shared application state for the Axum JSON-RPC router.
#[derive(Clone)]
pub struct RpcState {
    reader: ExowareReader,
    http: reqwest::Client,
    config: Arc<RpcConfig>,
    metrics: RpcMetrics,
}

impl RpcState {
    /// Builds [`RpcState`] from [`RpcConfig`].
    pub fn new(config: RpcConfig) -> Self {
        Self::with_metrics(config, RpcMetrics::default())
    }

    /// Builds [`RpcState`] wired to shared Prometheus [`RpcMetrics`].
    pub fn with_metrics(config: RpcConfig, metrics: RpcMetrics) -> Self {
        let reader = ExowareReader::with_metrics_and_key(
            &config.exoware_url,
            config.exoware_api_key.as_deref(),
            metrics.clone(),
        );
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("build reqwest HTTP client");
        Self {
            reader,
            http,
            config: Arc::new(config),
            metrics,
        }
    }

    /// Returns the underlying [`ExowareReader`].
    pub const fn reader(&self) -> &ExowareReader {
        &self.reader
    }

    /// Returns the Prometheus [`RpcMetrics`] handle.
    pub const fn metrics(&self) -> &RpcMetrics {
        &self.metrics
    }
}

/// Builds the Axum router serving JSON-RPC 2.0 on `POST /` and health on `GET /health`.
/// Prometheus metrics are exposed separately on `:9090/metrics` via Commonware runtime telemetry.
pub fn rpc_router(state: RpcState) -> Router {
    Router::new()
        .route("/", post(handle_rpc))
        .route("/health", get(handle_health))
        .with_state(state)
}

/// Binds `addr` and serves the JSON-RPC server until shutdown.
pub async fn serve_rpc(addr: SocketAddr, config: RpcConfig) -> std::io::Result<()> {
    let state = RpcState::new(config);
    let app = rpc_router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "standalone Ethereum JSON-RPC server listening");
    axum::serve(listener, app).await
}

async fn handle_health() -> &'static str {
    "ok"
}

const fn default_rpc_id() -> Id {
    Id::None
}

#[derive(Deserialize)]
struct RpcRequestObj {
    method: String,
    #[serde(default)]
    params: Option<Value>,
    #[serde(default = "default_rpc_id")]
    id: Id,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum IncomingPacket {
    Single(RpcRequestObj),
    Batch(Vec<RpcRequestObj>),
}

async fn handle_rpc(State(state): State<RpcState>, body: axum::body::Bytes) -> impl IntoResponse {
    let packet: IncomingPacket = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => {
            let resp = Response::<Box<serde_json::value::RawValue>>::parse_error(Id::None);
            return json_response(&resp);
        }
    };

    match packet {
        IncomingPacket::Single(req) => {
            let resp = dispatch_one(&state, req).await;
            json_response(&resp)
        }
        IncomingPacket::Batch(reqs) => {
            if reqs.is_empty() || reqs.len() > MAX_BATCH_SIZE {
                let resp = err_response(
                    Id::None,
                    -32600,
                    format!("batch size must be in 1..={MAX_BATCH_SIZE}"),
                );
                return json_response(&resp);
            }
            state.metrics.batch_size.observe(reqs.len() as f64);
            // Execute all requests in a JSON-RPC batch concurrently against Exoware.
            let responses = join_all(reqs.into_iter().map(|req| dispatch_one(&state, req))).await;
            json_response(&responses)
        }
    }
}

fn json_response<T: Serialize>(
    value: &T,
) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        bytes,
    )
}

fn ok_response<T: Serialize>(id: Id, value: &T) -> Response {
    match serde_json::value::to_raw_value(value) {
        Ok(raw) => Response {
            id,
            payload: ResponsePayload::Success(raw),
        },
        Err(err) => Response::internal_error_message(id, Cow::Owned(err.to_string())),
    }
}

fn err_response(id: Id, code: i64, msg: impl Into<Cow<'static, str>>) -> Response {
    Response {
        id,
        payload: ResponsePayload::Failure(ErrorPayload {
            code,
            message: msg.into(),
            data: None,
        }),
    }
}

fn parse_params_vec(raw: Option<Value>) -> Result<Vec<Value>, ResponsePayload> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => Ok(arr),
        Some(_) => Err(ResponsePayload::invalid_params()),
    }
}

fn param_as<T: serde::de::DeserializeOwned>(params: &[Value], idx: usize) -> Result<T, String> {
    let val = params
        .get(idx)
        .ok_or_else(|| format!("missing param at index {idx}"))?;
    serde_json::from_value(val.clone()).map_err(|e| format!("invalid param {idx}: {e}"))
}

fn opt_param_as<T: serde::de::DeserializeOwned>(
    params: &[Value],
    idx: usize,
) -> Result<Option<T>, String> {
    match params.get(idx) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => serde_json::from_value(val.clone())
            .map(Some)
            .map_err(|e| format!("invalid param {idx}: {e}")),
    }
}

async fn dispatch_one(state: &RpcState, req: RpcRequestObj) -> Response {
    let start = std::time::Instant::now();
    let method_lbl = RpcMetrics::method_label(req.method.as_str());
    let resp = dispatch_inner(state, req).await;
    let status = match &resp.payload {
        ResponsePayload::Success(_) => "ok",
        ResponsePayload::Failure(_) => "error",
    };
    state
        .metrics
        .requests_total
        .get_or_create(&RpcMethodStatusLabel {
            method: method_lbl,
            status,
        })
        .inc();
    state
        .metrics
        .request_duration
        .get_or_create(&RpcMethodLabel { method: method_lbl })
        .observe(start.elapsed().as_secs_f64());
    resp
}

async fn dispatch_inner(state: &RpcState, req: RpcRequestObj) -> Response {
    let id = req.id;
    let method = req.method.as_str();
    let params = match parse_params_vec(req.params) {
        Ok(p) => p,
        Err(payload) => return Response { id, payload },
    };

    match method {
        "web3_clientVersion" => ok_response(id, &"commonware-evm/0.1.0"),
        "net_listening" => ok_response(id, &true),
        "net_version" => {
            let chain_id = state
                .reader
                .chain_id()
                .await
                .ok()
                .flatten()
                .unwrap_or(state.config.chain_id);
            ok_response(id, &chain_id.to_string())
        }
        "eth_syncing" => ok_response(id, &false),
        "eth_chainId" => {
            let chain_id = state
                .reader
                .chain_id()
                .await
                .ok()
                .flatten()
                .unwrap_or(state.config.chain_id);
            ok_response(id, &U64::from(chain_id))
        }
        "eth_blockNumber" => match state.reader.head_height().await {
            Ok(h) => ok_response(id, &U64::from(h.unwrap_or(0))),
            Err(e) => err_response(id, -32603, e.to_string()),
        },
        "eth_gasPrice" => ok_response(id, &U128::from(state.config.base_fee)),
        "eth_maxPriorityFeePerGas" => ok_response(id, &U128::from(0u128)),
        "eth_feeHistory" => handle_fee_history(state, id, &params).await,
        "eth_getBalance" => handle_get_balance(state, id, &params).await,
        "eth_getTransactionCount" => handle_get_tx_count(state, id, &params).await,
        "eth_getCode" => handle_get_code(state, id, &params).await,
        "eth_getStorageAt" => handle_get_storage_at(state, id, &params).await,
        "eth_getBlockByNumber" => handle_get_block_by_number(state, id, &params).await,
        "eth_getBlockByHash" => handle_get_block_by_hash(state, id, &params).await,
        "eth_getTransactionByHash" => handle_get_tx_by_hash(state, id, &params).await,
        "eth_getTransactionReceipt" => handle_get_receipt(state, id, &params).await,
        "eth_getLogs" => handle_get_logs(state, id, &params).await,
        "eth_call" => handle_eth_call(state, id, &params).await,
        "eth_estimateGas" => handle_estimate_gas(state, id, &params).await,
        "eth_createAccessList" => handle_create_access_list(state, id, &params).await,
        "eth_sendRawTransaction" => handle_send_raw_tx(state, id, &params).await,
        _ => Response::method_not_found(id),
    }
}

async fn resolve_block_tag(state: &RpcState, tag: BlockNumberOrTag) -> Result<u64, String> {
    match tag {
        BlockNumberOrTag::Number(n) => Ok(n),
        BlockNumberOrTag::Earliest => Ok(0),
        BlockNumberOrTag::Latest
        | BlockNumberOrTag::Safe
        | BlockNumberOrTag::Finalized
        | BlockNumberOrTag::Pending => Ok(state
            .reader
            .head_height()
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or(0)),
    }
}

async fn handle_fee_history(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let block_count: U64 = match param_as(params, 0) {
        Ok(v) => v,
        Err(e) => return err_response(id, -32602, e),
    };
    let newest: BlockNumberOrTag = match param_as(params, 1) {
        Ok(v) => v,
        Err(e) => return err_response(id, -32602, e),
    };
    let percentiles: Vec<f64> = opt_param_as(params, 2).ok().flatten().unwrap_or_default();
    let head = match state.reader.head_height().await {
        Ok(h) => h.unwrap_or(0),
        Err(e) => return err_response(id, -32603, e.to_string()),
    };
    let newest_num = match newest {
        BlockNumberOrTag::Latest
        | BlockNumberOrTag::Safe
        | BlockNumberOrTag::Finalized
        | BlockNumberOrTag::Pending => head,
        BlockNumberOrTag::Earliest => 0,
        BlockNumberOrTag::Number(n) => n.min(head),
    };
    let requested = block_count.to::<u64>().min(1024);
    if requested == 0 {
        let fh = FeeHistory {
            base_fee_per_gas: Vec::new(),
            gas_used_ratio: Vec::new(),
            base_fee_per_blob_gas: Vec::new(),
            blob_gas_used_ratio: Vec::new(),
            oldest_block: newest_num,
            reward: (!percentiles.is_empty()).then(Vec::new),
        };
        return ok_response(id, &fh);
    }
    let count = requested.min(newest_num.saturating_add(1));
    let oldest = newest_num.saturating_sub(count.saturating_sub(1));

    // Single range scan over Exoware instead of `count` serial block fetches.
    let blocks = match state
        .reader
        .blocks_in_range(oldest, newest_num, count as usize)
        .await
    {
        Ok(b) => b,
        Err(e) => return err_response(id, -32603, e.to_string()),
    };
    let by_height: ahash::AHashMap<u64, IndexedBlock> =
        blocks.into_iter().map(|b| (b.height, b)).collect();

    let mut base_fee_per_gas = Vec::with_capacity(count as usize + 1);
    let mut gas_used_ratio = Vec::with_capacity(count as usize);
    let mut rewards = Vec::with_capacity(count as usize);
    for h in oldest..=newest_num {
        let (bf, ratio) = by_height.get(&h).map_or((state.config.base_fee, 0.0), |b| {
            (
                b.base_fee,
                if b.gas_limit > 0 {
                    b.gas_used as f64 / b.gas_limit as f64
                } else {
                    0.0
                },
            )
        });
        base_fee_per_gas.push(bf);
        gas_used_ratio.push(ratio);
        if !percentiles.is_empty() {
            rewards.push(vec![0u128; percentiles.len()]);
        }
    }
    base_fee_per_gas.push(state.config.base_fee);
    let fh = FeeHistory {
        base_fee_per_gas,
        gas_used_ratio,
        base_fee_per_blob_gas: Vec::new(),
        blob_gas_used_ratio: Vec::new(),
        oldest_block: oldest,
        reward: if percentiles.is_empty() {
            None
        } else {
            Some(rewards)
        },
    };
    ok_response(id, &fh)
}

async fn ensure_latest_state_block(
    state: &RpcState,
    params: &[Value],
    index: usize,
) -> Result<(), (i64, String)> {
    let Some(tag) = opt_param_as::<BlockNumberOrTag>(params, index).map_err(|e| (-32602, e))?
    else {
        return Ok(());
    };
    match tag {
        BlockNumberOrTag::Latest
        | BlockNumberOrTag::Safe
        | BlockNumberOrTag::Finalized
        | BlockNumberOrTag::Pending => Ok(()),
        BlockNumberOrTag::Earliest => {
            let head = state
                .reader
                .head_height()
                .await
                .map_err(|e| (-32603, e.to_string()))?
                .unwrap_or(0);
            if head == 0 {
                Ok(())
            } else {
                Err((-32000, "historical state not available".to_string()))
            }
        }
        BlockNumberOrTag::Number(n) => {
            let head = state
                .reader
                .head_height()
                .await
                .map_err(|e| (-32603, e.to_string()))?
                .unwrap_or(0);
            if n == head {
                Ok(())
            } else {
                Err((-32000, "historical state not available".to_string()))
            }
        }
    }
}

async fn handle_get_balance(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let addr: Address = match param_as(params, 0) {
        Ok(a) => a,
        Err(e) => return err_response(id, -32602, e),
    };
    if let Err((code, msg)) = ensure_latest_state_block(state, params, 1).await {
        return err_response(id, code, msg);
    }
    match state.reader.account(addr).await {
        Ok(Some(acc)) => ok_response(id, &acc.balance),
        Ok(None) => ok_response(id, &U256::ZERO),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

async fn handle_get_tx_count(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let addr: Address = match param_as(params, 0) {
        Ok(a) => a,
        Err(e) => return err_response(id, -32602, e),
    };
    if let Err((code, msg)) = ensure_latest_state_block(state, params, 1).await {
        return err_response(id, code, msg);
    }
    match state.reader.account(addr).await {
        Ok(Some(acc)) => ok_response(id, &U64::from(acc.nonce)),
        Ok(None) => ok_response(id, &U64::ZERO),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

async fn handle_get_code(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let addr: Address = match param_as(params, 0) {
        Ok(a) => a,
        Err(e) => return err_response(id, -32602, e),
    };
    if let Err((code, msg)) = ensure_latest_state_block(state, params, 1).await {
        return err_response(id, code, msg);
    }
    let acc = match state.reader.account(addr).await {
        Ok(a) => a,
        Err(e) => return err_response(id, -32603, e.to_string()),
    };
    let Some(acc) = acc else {
        return ok_response(id, &Bytes::new());
    };
    match state.reader.code(acc.code_hash).await {
        Ok(Some(code)) => ok_response(id, &code),
        Ok(None) => ok_response(id, &Bytes::new()),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

async fn handle_get_storage_at(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let addr: Address = match param_as(params, 0) {
        Ok(a) => a,
        Err(e) => return err_response(id, -32602, e),
    };
    let slot: U256 = match param_as(params, 1) {
        Ok(s) => s,
        Err(e) => return err_response(id, -32602, e),
    };
    if let Err((code, msg)) = ensure_latest_state_block(state, params, 2).await {
        return err_response(id, code, msg);
    }
    match state.reader.storage(addr, slot).await {
        Ok(val) => ok_response(id, &B256::from(val.to_be_bytes())),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

async fn handle_get_block_by_number(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let tag: BlockNumberOrTag = match param_as(params, 0) {
        Ok(t) => t,
        Err(e) => return err_response(id, -32602, e),
    };
    let full_txs: bool = opt_param_as(params, 1).ok().flatten().unwrap_or(false);
    let height = match resolve_block_tag(state, tag).await {
        Ok(h) => h,
        Err(e) => return err_response(id, -32603, e),
    };
    match state.reader.block_by_height(height).await {
        Ok(Some(block)) => format_block_response(state, id, block, full_txs).await,
        Ok(None) => ok_response(id, &Value::Null),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

async fn handle_get_block_by_hash(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let hash: B256 = match param_as(params, 0) {
        Ok(h) => h,
        Err(e) => return err_response(id, -32602, e),
    };
    let full_txs: bool = opt_param_as(params, 1).ok().flatten().unwrap_or(false);
    match state.reader.block_by_hash(hash).await {
        Ok(Some(block)) => format_block_response(state, id, block, full_txs).await,
        Ok(None) => ok_response(id, &Value::Null),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RpcBlockObject {
    number: U64,
    hash: B256,
    parent_hash: B256,
    epoch: U64,
    timestamp: U64,
    gas_limit: U64,
    gas_used: U64,
    base_fee_per_gas: U128,
    miner: Address,
    state_root: B256,
    accounts_root: B256,
    storage_root: B256,
    transactions_root: B256,
    receipts_root: B256,
    logs_bloom: alloy_primitives::Bloom,
    difficulty: U256,
    nonce: alloy_primitives::B64,
    extra_data: Bytes,
    mix_hash: B256,
    sha3_uncles: B256,
    uncles: Vec<B256>,
    transactions: Vec<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RpcTxObject {
    hash: B256,
    #[serde(rename = "type")]
    tx_type: U64,
    block_hash: B256,
    block_number: U64,
    transaction_index: U64,
    chain_id: U64,
    from: Address,
    to: Option<Address>,
    nonce: U64,
    value: U256,
    gas: U64,
    gas_price: U128,
    max_fee_per_gas: U128,
    max_priority_fee_per_gas: U128,
    input: Bytes,
    access_list: Vec<AccessListItem>,
}

impl From<&IndexedTx> for RpcTxObject {
    fn from(tx: &IndexedTx) -> Self {
        Self {
            hash: tx.hash,
            tx_type: U64::from(TX_TYPE_BYTE as u64),
            block_hash: tx.block_hash,
            block_number: U64::from(tx.block_height),
            transaction_index: U64::from(tx.tx_index),
            chain_id: U64::from(tx.chain_id),
            from: tx.from,
            to: tx.to,
            nonce: U64::from(tx.nonce),
            value: tx.value,
            gas: U64::from(tx.gas_limit),
            gas_price: U128::from(tx.max_fee_per_gas),
            max_fee_per_gas: U128::from(tx.max_fee_per_gas),
            max_priority_fee_per_gas: U128::from(tx.max_priority_fee_per_gas),
            input: tx.input.clone(),
            access_list: tx
                .access_list
                .iter()
                .map(|e| AccessListItem {
                    address: e.address,
                    storage_keys: e.storage_keys.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RpcReceiptObject {
    transaction_hash: B256,
    transaction_index: U64,
    block_hash: B256,
    block_number: U64,
    from: Address,
    to: Option<Address>,
    contract_address: Option<Address>,
    status: U64,
    gas_used: U64,
    cumulative_gas_used: U64,
    effective_gas_price: U128,
    #[serde(rename = "type")]
    tx_type: U64,
    logs_bloom: alloy_primitives::Bloom,
    logs: Vec<RpcLog>,
}

fn indexed_log_to_rpc(log: &IndexedLog) -> RpcLog {
    let data =
        LogData::new(log.topics.clone(), log.data.clone()).expect("indexed log has <= 4 topics");
    RpcLog {
        inner: alloy_primitives::Log {
            address: log.address,
            data,
        },
        block_hash: Some(log.block_hash),
        block_number: Some(log.block_height),
        block_timestamp: None,
        transaction_hash: Some(log.tx_hash),
        transaction_index: Some(log.tx_index),
        log_index: Some(log.log_index),
        removed: false,
    }
}

impl From<&IndexedReceipt> for RpcReceiptObject {
    fn from(r: &IndexedReceipt) -> Self {
        let logs: Vec<RpcLog> = r.logs.iter().map(indexed_log_to_rpc).collect();
        let mut bloom = alloy_primitives::Bloom::ZERO;
        for log in &logs {
            let addr_hash =
                <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[log
                    .inner
                    .address
                    .as_slice()]);
            bloom.accrue(alloy_primitives::BloomInput::Hash(B256::from_slice(
                addr_hash.as_ref(),
            )));
            for topic in log.inner.topics() {
                let topic_hash =
                    <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                        topic.as_slice(),
                    ]);
                bloom.accrue(alloy_primitives::BloomInput::Hash(B256::from_slice(
                    topic_hash.as_ref(),
                )));
            }
        }
        Self {
            transaction_hash: r.tx_hash,
            transaction_index: U64::from(r.tx_index),
            block_hash: r.block_hash,
            block_number: U64::from(r.block_height),
            from: r.from,
            to: r.to,
            contract_address: r.contract_address,
            status: U64::from(u64::from(r.success)),
            gas_used: U64::from(r.gas_used),
            cumulative_gas_used: U64::from(r.cumulative_gas_used),
            effective_gas_price: U128::from(r.effective_gas_price),
            tx_type: U64::from(TX_TYPE_BYTE as u64),
            logs_bloom: bloom,
            logs,
        }
    }
}

async fn format_block_response(
    state: &RpcState,
    id: Id,
    block: IndexedBlock,
    full_txs: bool,
) -> Response {
    let mut transactions = Vec::with_capacity(block.tx_hashes.len());
    if full_txs {
        // Single batched get_many call instead of N serial tx lookups.
        let tx_map = match state.reader.txs_by_hashes(&block.tx_hashes).await {
            Ok(m) => m,
            Err(e) => return err_response(id, -32603, e.to_string()),
        };
        for hash in &block.tx_hashes {
            if let Some(tx) = tx_map.get(hash)
                && let Ok(val) = serde_json::to_value(RpcTxObject::from(tx))
            {
                transactions.push(val);
            }
        }
    } else {
        for hash in &block.tx_hashes {
            if let Ok(val) = serde_json::to_value(hash) {
                transactions.push(val);
            }
        }
    }
    let obj = RpcBlockObject {
        number: U64::from(block.height),
        hash: block.hash,
        parent_hash: block.parent_hash,
        epoch: U64::from(block.epoch),
        timestamp: U64::from(block.timestamp),
        gas_limit: U64::from(block.gas_limit),
        gas_used: U64::from(block.gas_used),
        base_fee_per_gas: U128::from(block.base_fee),
        miner: block.beneficiary,
        state_root: block.accounts_root,
        accounts_root: block.accounts_root,
        storage_root: block.storage_root,
        transactions_root: block.txs_root,
        receipts_root: block.receipts_root,
        logs_bloom: block.logs_bloom,
        difficulty: U256::ZERO,
        nonce: alloy_primitives::B64::ZERO,
        extra_data: Bytes::new(),
        mix_hash: B256::ZERO,
        sha3_uncles: B256::from_slice(
            <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[&[0xc0]])
                .as_ref(),
        ),
        uncles: Vec::new(),
        transactions,
    };
    ok_response(id, &obj)
}

async fn handle_get_tx_by_hash(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let hash: B256 = match param_as(params, 0) {
        Ok(h) => h,
        Err(e) => return err_response(id, -32602, e),
    };
    match state.reader.tx_by_hash(hash).await {
        Ok(Some(tx)) => ok_response(id, &RpcTxObject::from(&tx)),
        Ok(None) => ok_response(id, &Value::Null),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

async fn handle_get_receipt(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let hash: B256 = match param_as(params, 0) {
        Ok(h) => h,
        Err(e) => return err_response(id, -32602, e),
    };
    match state.reader.receipt_by_tx_hash(hash).await {
        Ok(Some(r)) => ok_response(id, &RpcReceiptObject::from(&r)),
        Ok(None) => ok_response(id, &Value::Null),
        Err(e) => err_response(id, -32603, e.to_string()),
    }
}

async fn handle_get_logs(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let filter: Filter = match param_as(params, 0) {
        Ok(f) => f,
        Err(e) => return err_response(id, -32602, e),
    };
    let (from_h, to_h) = if let Some(block_hash) = filter.get_block_hash() {
        match state.reader.block_by_hash(block_hash).await {
            Ok(Some(b)) => (b.height, b.height),
            Ok(None) => return ok_response(id, &Vec::<RpcLog>::new()),
            Err(e) => return err_response(id, -32603, e.to_string()),
        }
    } else {
        let from_tag = filter
            .block_option
            .get_from_block()
            .copied()
            .unwrap_or(BlockNumberOrTag::Latest);
        let to_tag = filter
            .block_option
            .get_to_block()
            .copied()
            .unwrap_or(BlockNumberOrTag::Latest);
        let (from_res, to_res) = tokio::join!(
            resolve_block_tag(state, from_tag),
            resolve_block_tag(state, to_tag),
        );
        let from = match from_res {
            Ok(h) => h,
            Err(e) => return err_response(id, -32603, e),
        };
        let to = match to_res {
            Ok(h) => h,
            Err(e) => return err_response(id, -32603, e),
        };
        if from > to {
            return err_response(id, -32602, "fromBlock cannot exceed toBlock");
        }
        if to - from > MAX_LOGS_BLOCK_SPAN {
            return err_response(
                id,
                -32005,
                format!("block range exceeds maximum span of {MAX_LOGS_BLOCK_SPAN} blocks"),
            );
        }
        (from, to)
    };
    let (raw_logs, truncated) = match state
        .reader
        .logs_in_range(from_h, to_h, MAX_LOGS_RESULT)
        .await
    {
        Ok(res) => res,
        Err(e) => return err_response(id, -32603, e.to_string()),
    };
    if truncated {
        return err_response(
            id,
            -32005,
            format!("query exceeded {MAX_LOGS_RESULT} log scan limit; narrow the block range"),
        );
    }
    let matched: Vec<RpcLog> = raw_logs
        .iter()
        .map(indexed_log_to_rpc)
        .filter(|log| filter.matches(&log.inner))
        .collect();
    ok_response(id, &matched)
}

async fn build_call_block_ctx(state: &RpcState) -> Result<BlockContext, String> {
    // Single batched get_many for both head_height and chain_id.
    let (head_opt, chain_opt) = state
        .reader
        .meta_snapshot()
        .await
        .map_err(|e| format!("state unavailable: {e}"))?;
    let head = head_opt.unwrap_or(0);
    let chain_id = chain_opt.unwrap_or(state.config.chain_id);
    let blk = state
        .reader
        .block_by_height(head)
        .await
        .map_err(|e| format!("state unavailable: {e}"))?;
    let max_participants = crate::types::MAX_PARTICIPANTS.get() as usize;
    Ok(match blk {
        Some(b) => BlockContext {
            chain_id,
            epoch: b.epoch,
            number: b.height,
            timestamp: b.timestamp,
            gas_limit: b.gas_limit,
            base_fee: b.base_fee,
            beneficiary: b.beneficiary,
            max_participants,
        },
        None => BlockContext {
            chain_id,
            epoch: 0,
            number: 0,
            timestamp: 0,
            gas_limit: state.config.block_gas_limit,
            base_fee: state.config.base_fee,
            beneficiary: Address::ZERO,
            max_participants,
        },
    })
}

fn prewarm_targets_for_request(req: &TransactionRequest) -> (Vec<Address>, Vec<(Address, U256)>) {
    let mut addrs = Vec::new();
    let mut slots = Vec::new();
    if let Some(from) = req.from {
        addrs.push(from);
    }
    if let Some(TxKind::Call(to)) = req.to {
        addrs.push(to);
    }
    if let Some(al) = &req.access_list {
        for item in &al.0 {
            addrs.push(item.address);
            for key in &item.storage_keys {
                slots.push((item.address, U256::from_be_bytes(key.0)));
            }
        }
    }
    (addrs, slots)
}

fn tx_request_to_unsigned(
    req: &TransactionRequest,
    block_ctx: &BlockContext,
) -> (Address, UnsignedTx) {
    let caller = req.from.unwrap_or(Address::ZERO);
    let to = match req.to {
        Some(TxKind::Call(addr)) => Some(addr),
        _ => None,
    };
    // Osaka (EIP-7825) caps single-transaction gas limit at 2^24 (16,777,216).
    let gas_limit = req
        .gas
        .unwrap_or_else(|| block_ctx.gas_limit.min(16_777_216));
    let max_fee = req
        .max_fee_per_gas
        .or(req.gas_price)
        .unwrap_or(block_ctx.base_fee);
    let data = req.input.input().cloned().unwrap_or_default();
    let access_list = req
        .access_list
        .as_ref()
        .map(|al| {
            al.0.iter()
                .map(|item| AccessListEntry {
                    address: item.address,
                    account_mode: AccessMode::Write,
                    storage_keys: item
                        .storage_keys
                        .iter()
                        .map(|k| (U256::from_be_bytes(k.0), AccessMode::Write))
                        .collect(),
                })
                .collect()
        })
        .unwrap_or_default();
    (
        caller,
        UnsignedTx {
            chain_id: req.chain_id.unwrap_or(block_ctx.chain_id),
            nonce: req.nonce.unwrap_or(0),
            gas_limit,
            max_fee_per_gas: max_fee,
            to,
            value: req.value.unwrap_or(U256::ZERO),
            data,
            access_list,
        },
    )
}

type SimulatedCallOutcome = (
    BlockContext,
    ExowareEvmDb,
    Address,
    UnsignedTx,
    TxResult<CommonwareEvmTypes>,
    Vec<(Address, Vec<U256>)>,
);

async fn run_simulated_call(
    state: &RpcState,
    req: &TransactionRequest,
) -> Result<SimulatedCallOutcome, String> {
    let sim_start = std::time::Instant::now();
    let res = run_simulated_call_inner(state, req).await;
    state
        .metrics
        .eth_call_duration
        .observe(sim_start.elapsed().as_secs_f64());
    res
}

#[commonware_macros::boxed]
async fn run_simulated_call_inner(
    state: &RpcState,
    req: &TransactionRequest,
) -> Result<SimulatedCallOutcome, String> {
    let handle = tokio::runtime::Handle::current();
    let db = ExowareEvmDb::new(state.reader.clone(), handle);
    let (addrs, slots) = prewarm_targets_for_request(req);

    // Concurrently fetch block context AND batch-prewarm EVM state from Exoware.
    let (block_ctx_res, prewarm_res) =
        tokio::join!(build_call_block_ctx(state), db.prewarm(addrs, slots));
    let block_ctx = block_ctx_res?;
    prewarm_res.map_err(|e| format!("state unavailable: {e}"))?;
    let (caller, unsigned) = tx_request_to_unsigned(req, &block_ctx);

    tokio::task::spawn_blocking(move || {
        let mut evm = build_evm::<Ed25519PublicKey>(&block_ctx, DbRef::new(db.clone()), true);
        let recovered = Recovered::new_unchecked(EvmTx::from_unsigned(&unsigned), caller);
        let executed = evm
            .transact(&recovered)
            .map_err(|e| format!("evm error: {e:?}"))?;
        let result = executed.detach().result;
        drop(evm);
        let accessed = db.recorded_accesses();
        Ok((block_ctx, db, caller, unsigned, result, accessed))
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn handle_eth_call(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let req: TransactionRequest = match param_as(params, 0) {
        Ok(r) => r,
        Err(e) => return err_response(id, -32602, e),
    };
    if let Err((code, msg)) = ensure_latest_state_block(state, params, 1).await {
        return err_response(id, code, msg);
    }
    match run_simulated_call(state, &req).await {
        Ok((_, _, _, _, result, _)) => {
            if result.status {
                ok_response(id, &result.output)
            } else {
                let data = serde_json::value::to_raw_value(&result.output).ok();
                Response {
                    id,
                    payload: ResponsePayload::Failure(ErrorPayload {
                        code: 3,
                        message: Cow::Borrowed("execution reverted"),
                        data,
                    }),
                }
            }
        }
        Err(err) => err_response(id, -32000, err),
    }
}

async fn handle_estimate_gas(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let req: TransactionRequest = match param_as(params, 0) {
        Ok(r) => r,
        Err(e) => return err_response(id, -32602, e),
    };
    if let Err((code, msg)) = ensure_latest_state_block(state, params, 1).await {
        return err_response(id, code, msg);
    }
    match run_simulated_call(state, &req).await {
        Ok((block_ctx, db, caller, mut unsigned, result, accessed)) => {
            if !result.status {
                let data = serde_json::value::to_raw_value(&result.output).ok();
                return Response {
                    id,
                    payload: ResponsePayload::Failure(ErrorPayload {
                        code: 3,
                        message: Cow::Borrowed("execution reverted"),
                        data,
                    }),
                };
            }
            // If the caller omitted an access list, synthesize the mandatory access list
            // discovered during the initial run so intrinsic gas covers on-chain validation.
            if unsigned.access_list.is_empty() {
                unsigned.access_list = accessed
                    .into_iter()
                    .map(|(address, slots)| {
                        AccessListEntry::write(
                            address,
                            slots.into_iter().map(|s| (s, AccessMode::Write)).collect(),
                        )
                    })
                    .collect();
                if let Some(target) = unsigned.to
                    && !unsigned.access_list.iter().any(|e| e.address == target)
                {
                    unsigned
                        .access_list
                        .push(AccessListEntry::write(target, Vec::new()));
                }
            }
            let (intrinsic, floor) = crate::evm::compute_intrinsic_and_floor_gas(caller, &unsigned);
            let mut low = intrinsic.max(floor).max(21_000);
            let mut high = block_ctx.gas_limit.min(MAX_TX_GAS_CAP);
            if low > high {
                return err_response(id, -32000, "gas required exceeds per-tx gas cap");
            }
            // Binary search over the already-warm in-memory ExowareEvmDb cache (0 extra RPCs).
            let estimate = tokio::task::spawn_blocking(move || {
                let mut best = high;
                while low <= high {
                    let mid = low + (high - low) / 2;
                    let mut trial = unsigned.clone();
                    trial.gas_limit = mid;
                    let mut evm =
                        build_evm::<Ed25519PublicKey>(&block_ctx, DbRef::new(db.clone()), true);
                    let recovered = Recovered::new_unchecked(EvmTx::from_unsigned(&trial), caller);
                    match evm
                        .transact(&recovered)
                        .map(|exec| exec.detach().result.status)
                    {
                        Ok(true) => {
                            best = mid;
                            if mid == 0 {
                                break;
                            }
                            high = mid - 1;
                        }
                        _ => {
                            low = mid.saturating_add(1);
                        }
                    }
                }
                best
            })
            .await;
            match estimate {
                Ok(gas) => ok_response(id, &U64::from(gas)),
                Err(e) => err_response(id, -32603, e.to_string()),
            }
        }
        Err(err) => err_response(id, -32000, err),
    }
}

async fn handle_create_access_list(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let req: TransactionRequest = match param_as(params, 0) {
        Ok(r) => r,
        Err(e) => return err_response(id, -32602, e),
    };
    if let Err((code, msg)) = ensure_latest_state_block(state, params, 1).await {
        return err_response(id, code, msg);
    }
    match run_simulated_call(state, &req).await {
        Ok((_, _, _, _, result, accessed)) => {
            let items: Vec<AccessListItem> = accessed
                .into_iter()
                .map(|(address, slots)| AccessListItem {
                    address,
                    storage_keys: slots
                        .into_iter()
                        .map(|s| B256::from(s.to_be_bytes()))
                        .collect(),
                })
                .collect();
            let gas_used = result.tx_gas_used();
            let error = if result.status {
                None
            } else {
                Some(format!("execution failed: {:?}", result.stop))
            };
            let res = AccessListResult {
                access_list: AccessList(items),
                gas_used: U256::from(gas_used),
                error,
            };
            ok_response(id, &res)
        }
        Err(err) => err_response(id, -32000, err),
    }
}

#[derive(Serialize)]
struct MempoolSubmitBody {
    raw_tx: Bytes,
}

#[derive(Deserialize)]
struct MempoolSubmitResponse {
    tx_hash: B256,
}

async fn handle_send_raw_tx(state: &RpcState, id: Id, params: &[Value]) -> Response {
    let raw_tx: Bytes = match param_as(params, 0) {
        Ok(b) => b,
        Err(e) => return err_response(id, -32602, e),
    };
    let Some(ingress_url) = &state.config.mempool_ingress_url else {
        return err_response(
            id,
            -32000,
            "read-only RPC: no validator mempool ingress configured",
        );
    };
    let resp = match state
        .http
        .post(ingress_url)
        .json(&MempoolSubmitBody { raw_tx })
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return err_response(id, -32603, format!("mempool ingress error: {e}")),
    };
    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        return err_response(id, -32000, format!("mempool rejected tx: {text}"));
    }
    match resp.json::<MempoolSubmitResponse>().await {
        Ok(parsed) => ok_response(id, &parsed.tx_hash),
        Err(e) => err_response(id, -32603, format!("invalid mempool response: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evm::{IValidatorManager, VALIDATOR_PRECOMPILE_ADDRESS, genesis_storage_entries},
        indexer::ExowarePublisher,
        state::StateDiff,
        types::AccountRecord,
    };
    use alloy_primitives::keccak256;
    use alloy_sol_types::SolCall as _;
    use commonware_codec::{Copying, DecodeExt as _};
    use commonware_cryptography::{
        Signer as _,
        ed25519::PrivateKey,
        falcon::{self, Falcon512},
    };
    use commonware_utils::ordered::BiMap;
    use serde_json::json;

    async fn rpc_call(client: &reqwest::Client, url: &str, method: &str, params: Value) -> Value {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        client
            .post(url)
            .json(&body)
            .send()
            .await
            .expect("http request")
            .json::<Value>()
            .await
            .expect("json response")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn standalone_rpc_serves_exoware_indexed_state_and_precompile_calls() {
        let (_sim_handle, sim_url) = exoware_simulator::server::open_temp()
            .await
            .expect("start exoware simulator");

        let admin = Address::repeat_byte(0xAA);
        let v1 = PrivateKey::from_seed(1).public_key();
        let v2 = PrivateKey::from_seed(2).public_key();
        let f1 = falcon::PrivateKey::<Falcon512>::decode(Copying([1u8; 32].as_slice()))
            .expect("falcon key 1")
            .public_key();
        let f2 = falcon::PrivateKey::<Falcon512>::decode(Copying([2u8; 32].as_slice()))
            .expect("falcon key 2")
            .public_key();
        let validators = BiMap::try_from(vec![(v1, f1), (v2, f2)]).expect("validator committee");

        // Runtime bytecode: PUSH1 0x00, SLOAD, PUSH1 0x00, MSTORE, PUSH1 0x20, PUSH1 0x00, RETURN
        let contract_code = Bytes::from_static(&[
            0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]);
        let code_hash = keccak256(&contract_code);
        let contract_addr = Address::repeat_byte(0xCC);
        let user_addr = Address::repeat_byte(0x11);

        let mut diff = StateDiff::default();
        diff.accounts.insert(
            VALIDATOR_PRECOMPILE_ADDRESS,
            Some(AccountRecord::new_eoa(1, U256::ZERO)),
        );
        for (slot, val) in genesis_storage_entries(admin, &validators) {
            diff.storage
                .insert((VALIDATOR_PRECOMPILE_ADDRESS, slot), val);
        }
        diff.accounts.insert(
            user_addr,
            Some(AccountRecord::new_eoa(3, U256::from(123_456u64))),
        );
        diff.accounts.insert(
            contract_addr,
            Some(AccountRecord::new_contract(1, U256::ZERO, code_hash)),
        );
        diff.storage
            .insert((contract_addr, U256::ZERO), U256::from(0xDEAD_BEEFu64));
        diff.bytecodes.insert(code_hash, contract_code.clone());

        let tx_hash = B256::repeat_byte(0x42);
        let block_hash = B256::repeat_byte(0x99);
        let topic0 = B256::repeat_byte(0x77);
        let block = IndexedBlock {
            height: 1,
            epoch: 0,
            hash: block_hash,
            parent_hash: B256::ZERO,
            timestamp: 1_700_000_010,
            gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            gas_used: 45_000,
            base_fee: DEFAULT_BASE_FEE,
            beneficiary: admin,
            accounts_root: B256::repeat_byte(0x01),
            storage_root: B256::repeat_byte(0x02),
            txs_root: B256::repeat_byte(0x03),
            receipts_root: B256::repeat_byte(0x04),
            logs_bloom: alloy_primitives::Bloom::ZERO,
            tx_hashes: vec![tx_hash],
        };
        let tx = IndexedTx {
            hash: tx_hash,
            block_height: 1,
            block_hash,
            tx_index: 0,
            chain_id: DEFAULT_CHAIN_ID,
            from: user_addr,
            to: Some(contract_addr),
            nonce: 2,
            value: U256::ZERO,
            gas_limit: 100_000,
            max_fee_per_gas: DEFAULT_BASE_FEE,
            max_priority_fee_per_gas: 0,
            input: Bytes::new(),
            access_list: Vec::new(),
        };
        let log = IndexedLog {
            block_height: 1,
            block_hash,
            tx_hash,
            tx_index: 0,
            log_index: 0,
            address: contract_addr,
            topics: vec![topic0],
            data: Bytes::from_static(&[0x01, 0x02]),
        };
        let receipt = IndexedReceipt {
            tx_hash,
            block_height: 1,
            block_hash,
            tx_index: 0,
            from: user_addr,
            to: Some(contract_addr),
            contract_address: None,
            success: true,
            gas_used: 45_000,
            cumulative_gas_used: 45_000,
            effective_gas_price: DEFAULT_BASE_FEE,
            logs: vec![log],
        };

        let publisher = ExowarePublisher::new(&sim_url, DEFAULT_CHAIN_ID);
        publisher
            .publish_indexed(&block, &[tx], &[receipt], &diff)
            .await
            .expect("publish indexed block");

        let state = RpcState::new(RpcConfig::new(sim_url));
        let app = rpc_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind rpc");
        let rpc_addr = listener.local_addr().expect("local addr");
        let rpc_url = format!("http://{rpc_addr}");
        let _rpc_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();

        // 1. Concurrent JSON-RPC batch request
        let batch_body = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
            {"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []},
            {"jsonrpc": "2.0", "id": 3, "method": "eth_getBalance", "params": [user_addr, "latest"]},
            {"jsonrpc": "2.0", "id": 4, "method": "eth_getTransactionCount", "params": [user_addr, "latest"]},
            {"jsonrpc": "2.0", "id": 5, "method": "eth_getCode", "params": [contract_addr, "latest"]},
            {"jsonrpc": "2.0", "id": 6, "method": "eth_getStorageAt", "params": [contract_addr, "0x0", "latest"]}
        ]);
        let batch_resp: Vec<Value> = client
            .post(&rpc_url)
            .json(&batch_body)
            .send()
            .await
            .expect("batch request")
            .json()
            .await
            .expect("batch json");
        assert_eq!(batch_resp[0]["result"], format!("0x{:x}", DEFAULT_CHAIN_ID));
        assert_eq!(batch_resp[1]["result"], "0x1");
        assert_eq!(batch_resp[2]["result"], format!("0x{:x}", 123_456u64));
        assert_eq!(batch_resp[3]["result"], "0x3");
        assert_eq!(batch_resp[4]["result"], format!("{contract_code}"));
        assert_eq!(
            batch_resp[5]["result"],
            format!("{}", B256::from(U256::from(0xDEAD_BEEFu64).to_be_bytes()))
        );

        // 2. Block (batched full txs), receipt, feeHistory (range scan), and logs
        let blk = rpc_call(
            &client,
            &rpc_url,
            "eth_getBlockByNumber",
            json!(["0x1", true]),
        )
        .await;
        assert_eq!(blk["result"]["hash"], format!("{block_hash}"));
        assert_eq!(blk["result"]["transactions"].as_array().unwrap().len(), 1);

        let fh = rpc_call(
            &client,
            &rpc_url,
            "eth_feeHistory",
            json!(["0x2", "latest", [50.0]]),
        )
        .await;
        assert!(fh["result"]["baseFeePerGas"].as_array().unwrap().len() >= 2);

        let rcpt = rpc_call(
            &client,
            &rpc_url,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
        )
        .await;
        assert_eq!(rcpt["result"]["status"], "0x1");

        let logs = rpc_call(
            &client,
            &rpc_url,
            "eth_getLogs",
            json!([{"fromBlock": "0x1", "toBlock": "0x1", "address": contract_addr, "topics": [topic0]}]),
        )
        .await;
        assert_eq!(logs["result"].as_array().unwrap().len(), 1);

        // 3. eth_call against deployed contract
        let call_res = rpc_call(
            &client,
            &rpc_url,
            "eth_call",
            json!([{"to": contract_addr}, "latest"]),
        )
        .await;
        assert_eq!(
            call_res["result"],
            format!("{}", B256::from(U256::from(0xDEAD_BEEFu64).to_be_bytes()))
        );

        // 4. eth_call against on-chain Validator Set Precompile (getAdmin() -> admin)
        let calldata = Bytes::from(IValidatorManager::getAdminCall {}.abi_encode());
        let admin_res = rpc_call(
            &client,
            &rpc_url,
            "eth_call",
            json!([{"to": VALIDATOR_PRECOMPILE_ADDRESS, "data": calldata}, "latest"]),
        )
        .await;
        let returned: Bytes = serde_json::from_value(admin_res["result"].clone()).expect("bytes");
        let decoded_admin =
            IValidatorManager::getAdminCall::abi_decode_returns(&returned).expect("decode admin");
        assert_eq!(decoded_admin, admin);

        // 5. eth_createAccessList synthesizes accessed address + slot 0
        let al_res = rpc_call(
            &client,
            &rpc_url,
            "eth_createAccessList",
            json!([{"to": contract_addr}, "latest"]),
        )
        .await;
        let al_entries = al_res["result"]["accessList"]
            .as_array()
            .expect("access list");
        assert!(
            al_entries
                .iter()
                .any(|e| e["address"] == format!("{contract_addr}").to_lowercase())
        );
    }
}

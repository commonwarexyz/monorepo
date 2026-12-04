//! Typed Exoware Store reader and batch-prewarmed [`evm2::evm::DatabaseRef`] adapter for JSON-RPC.
//!
//! Exoware Store achieves highest throughput and lowest tail latency when reads
//! are issued in batches (`get_many` / `range`) or concurrently (`tokio::try_join!`).
//! Every multi-key query in [`ExowareReader`] uses batched or concurrent requests,
//! and [`ExowareEvmDb::prewarm`] batch-fetches accounts, storage slots, and bytecodes
//! concurrently prior to `evm2` execution.

use crate::{
    evm::{VALIDATOR_PRECOMPILE_ADDRESS, all_precompile_slots_for_words},
    indexer::schema::{
        ExowareNamespaces, IndexedBlock, IndexedLog, IndexedReceipt, IndexedTx, META_CHAIN_ID_KEY,
        META_HEAD_KEY, account_key, decode_account_value, decode_indexed, hash_key, height_key,
        log_key, storage_key,
    },
    metrics::{ExowareOpLabel, RpcMetrics},
    types::{AccountRecord, MAX_PARTICIPANTS},
};
use ahash::{AHashMap, AHashSet};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, KECCAK256_EMPTY, U256};
use bytes::Bytes;
use commonware_utils::sync::Mutex;
use evm2::{AccountInfo, bytecode::Bytecode, evm::DatabaseRef, interpreter::Word};
use exoware_sdk::{ClientError, Key, StoreClient};
use std::sync::Arc;
use thiserror::Error;

/// Default per-RPC `get_many` chunk size sent to Exoware.
const GET_MANY_BATCH_SIZE: usize = 256;

/// Errors produced while reading indexed state from Exoware.
#[derive(Debug, Error)]
pub enum ReaderError {
    #[error("exoware client error: {0}")]
    Client(#[from] ClientError),
    #[error("codec error: {0}")]
    Codec(#[from] commonware_codec::Error),
    #[error("corrupt fixed-width value for {0}")]
    Corrupt(&'static str),
}

/// Read-only typed client for querying indexed chain data from Exoware.
///
/// Swapping between the local RocksDB simulator and production Exoware requires
/// only changing the endpoint URL passed to [`Self::new`].
#[derive(Clone)]
pub struct ExowareReader {
    client: StoreClient,
    ns: ExowareNamespaces,
    metrics: RpcMetrics,
}

impl ExowareReader {
    /// Connects to an Exoware Store endpoint.
    pub fn new(url: &str) -> Self {
        Self::from_client(crate::indexer::publisher::build_store_client(url, None))
    }

    /// Connects to an Exoware Store endpoint with shared Prometheus [`RpcMetrics`].
    pub fn with_metrics(url: &str, metrics: RpcMetrics) -> Self {
        Self::with_metrics_and_key(url, None, metrics)
    }

    /// Connects to an Exoware Store endpoint with optional API key and shared Prometheus [`RpcMetrics`].
    pub fn with_metrics_and_key(url: &str, api_key: Option<&str>, metrics: RpcMetrics) -> Self {
        let client = crate::indexer::publisher::build_store_client(url, api_key);
        let ns = ExowareNamespaces::new(&client);
        Self {
            client,
            ns,
            metrics,
        }
    }

    /// Wraps an already-configured [`StoreClient`].
    pub fn from_client(client: StoreClient) -> Self {
        let ns = ExowareNamespaces::new(&client);
        Self {
            client,
            ns,
            metrics: RpcMetrics::default(),
        }
    }

    #[inline]
    fn record_op(&self, op: &'static str, start: std::time::Instant) {
        let label = ExowareOpLabel { op };
        self.metrics
            .exoware_queries_total
            .get_or_create(&label)
            .inc();
        self.metrics
            .exoware_query_duration
            .get_or_create(&label)
            .observe(start.elapsed().as_secs_f64());
    }

    /// Returns the underlying [`StoreClient`].
    pub const fn client(&self) -> &StoreClient {
        &self.client
    }

    /// Fetches `(head_height, chain_id)` in a single batched `get_many` call.
    pub async fn meta_snapshot(&self) -> Result<(Option<u64>, Option<u64>), ReaderError> {
        let head_k = Bytes::from_static(META_HEAD_KEY);
        let chain_k = Bytes::from_static(META_CHAIN_ID_KEY);
        let start = std::time::Instant::now();
        let map = self
            .ns
            .meta
            .query()
            .get_many(&[&head_k, &chain_k], 16)
            .await?
            .collect()
            .await?;
        self.record_op("get_many", start);
        let head = match map.get(&head_k) {
            None => None,
            Some(raw) => {
                let arr: [u8; 8] = raw
                    .as_ref()
                    .try_into()
                    .map_err(|_| ReaderError::Corrupt("head_height"))?;
                Some(u64::from_be_bytes(arr))
            }
        };
        let chain_id = match map.get(&chain_k) {
            None => None,
            Some(raw) => {
                let arr: [u8; 8] = raw
                    .as_ref()
                    .try_into()
                    .map_err(|_| ReaderError::Corrupt("chain_id"))?;
                Some(u64::from_be_bytes(arr))
            }
        };
        Ok((head, chain_id))
    }

    /// Returns the latest indexed block height, if any block has been indexed.
    pub async fn head_height(&self) -> Result<Option<u64>, ReaderError> {
        let key = Bytes::from_static(META_HEAD_KEY);
        let start = std::time::Instant::now();
        let res = self.ns.meta.query().get(&key).await?;
        self.record_op("get", start);
        match res {
            None => Ok(None),
            Some(raw) => {
                let arr: [u8; 8] = raw
                    .as_ref()
                    .try_into()
                    .map_err(|_| ReaderError::Corrupt("head_height"))?;
                Ok(Some(u64::from_be_bytes(arr)))
            }
        }
    }

    /// Returns the indexed chain ID, if present.
    pub async fn chain_id(&self) -> Result<Option<u64>, ReaderError> {
        let key = Bytes::from_static(META_CHAIN_ID_KEY);
        let start = std::time::Instant::now();
        let res = self.ns.meta.query().get(&key).await?;
        self.record_op("get", start);
        match res {
            None => Ok(None),
            Some(raw) => {
                let arr: [u8; 8] = raw
                    .as_ref()
                    .try_into()
                    .map_err(|_| ReaderError::Corrupt("chain_id"))?;
                Ok(Some(u64::from_be_bytes(arr)))
            }
        }
    }

    /// Fetches an indexed block by height.
    pub async fn block_by_height(&self, height: u64) -> Result<Option<IndexedBlock>, ReaderError> {
        let key = height_key(height);
        match self.ns.blocks.query().get(&key).await? {
            None => Ok(None),
            Some(raw) => Ok(Some(decode_indexed(&raw)?)),
        }
    }

    /// Range-scans indexed blocks across `[from_height, to_height]` inclusive in one RPC.
    pub async fn blocks_in_range(
        &self,
        from_height: u64,
        to_height: u64,
        limit: usize,
    ) -> Result<Vec<IndexedBlock>, ReaderError> {
        if from_height > to_height || limit == 0 {
            return Ok(Vec::new());
        }
        let start = height_key(from_height);
        let end = height_key(to_height);
        let t0 = std::time::Instant::now();
        let rows = self.ns.blocks.query().range(&start, &end, limit).await?;
        self.record_op("range", t0);
        let mut blocks = Vec::with_capacity(rows.len());
        for (_k, val) in rows {
            blocks.push(decode_indexed(&val)?);
        }
        Ok(blocks)
    }

    /// Fetches an indexed block by its 32-byte block hash in a single Exoware RTT.
    pub async fn block_by_hash(&self, hash: B256) -> Result<Option<IndexedBlock>, ReaderError> {
        let key = hash_key(hash);
        let t0 = std::time::Instant::now();
        let raw = self.ns.blocks_by_hash.query().get(&key).await?;
        self.record_op("get", t0);
        match raw {
            None => Ok(None),
            Some(bytes) => Ok(Some(decode_indexed(&bytes)?)),
        }
    }

    /// Fetches an indexed transaction by hash.
    pub async fn tx_by_hash(&self, hash: B256) -> Result<Option<IndexedTx>, ReaderError> {
        let key = hash_key(hash);
        match self.ns.txs.query().get(&key).await? {
            None => Ok(None),
            Some(raw) => Ok(Some(decode_indexed(&raw)?)),
        }
    }

    /// Batch-fetches transactions by hash in a single `get_many` call.
    pub async fn txs_by_hashes(
        &self,
        hashes: &[B256],
    ) -> Result<AHashMap<B256, IndexedTx>, ReaderError> {
        if hashes.is_empty() {
            return Ok(AHashMap::new());
        }
        let keys: Vec<Key> = hashes.iter().copied().map(hash_key).collect();
        let key_refs: Vec<&Key> = keys.iter().collect();
        let t0 = std::time::Instant::now();
        let raw_map = self
            .ns
            .txs
            .query()
            .get_many(&key_refs, GET_MANY_BATCH_SIZE)
            .await?
            .collect()
            .await?;
        self.record_op("get_many", t0);
        let mut out = AHashMap::with_capacity(raw_map.len());
        for (hash, key) in hashes.iter().zip(keys.iter()) {
            if let Some(raw) = raw_map.get(key) {
                out.insert(*hash, decode_indexed(raw)?);
            }
        }
        Ok(out)
    }

    /// Fetches an indexed receipt by transaction hash.
    pub async fn receipt_by_tx_hash(
        &self,
        hash: B256,
    ) -> Result<Option<IndexedReceipt>, ReaderError> {
        let key = hash_key(hash);
        match self.ns.receipts.query().get(&key).await? {
            None => Ok(None),
            Some(raw) => Ok(Some(decode_indexed(&raw)?)),
        }
    }

    /// Fetches the latest [`AccountRecord`] for `address`.
    pub async fn account(&self, address: Address) -> Result<Option<AccountRecord>, ReaderError> {
        let key = account_key(address);
        Ok(self
            .ns
            .accounts
            .query()
            .get(&key)
            .await?
            .and_then(|raw| decode_account_value(&raw)))
    }

    /// Batch-fetches latest [`AccountRecord`]s for `addresses` in one `get_many` call.
    pub async fn accounts_many(
        &self,
        addresses: &[Address],
    ) -> Result<AHashMap<Address, Option<AccountRecord>>, ReaderError> {
        if addresses.is_empty() {
            return Ok(AHashMap::new());
        }
        let keys: Vec<Key> = addresses.iter().copied().map(account_key).collect();
        let key_refs: Vec<&Key> = keys.iter().collect();
        let t0 = std::time::Instant::now();
        let raw_map = self
            .ns
            .accounts
            .query()
            .get_many(&key_refs, GET_MANY_BATCH_SIZE)
            .await?
            .collect()
            .await?;
        self.record_op("get_many", t0);
        let mut out = AHashMap::with_capacity(addresses.len());
        for (&addr, key) in addresses.iter().zip(keys.iter()) {
            let val = raw_map.get(key).and_then(|raw| decode_account_value(raw));
            out.insert(addr, val);
        }
        Ok(out)
    }

    /// Fetches the latest storage word for `(address, slot)`.
    pub async fn storage(&self, address: Address, slot: U256) -> Result<U256, ReaderError> {
        let key = storage_key(address, slot);
        match self.ns.storage.query().get(&key).await? {
            None => Ok(U256::ZERO),
            Some(raw) => {
                let arr: [u8; 32] = raw
                    .as_ref()
                    .try_into()
                    .map_err(|_| ReaderError::Corrupt("storage_slot"))?;
                Ok(U256::from_be_bytes(arr))
            }
        }
    }

    /// Batch-fetches latest storage words for `(address, slot)` pairs in one `get_many` call.
    pub async fn storage_many(
        &self,
        pairs: &[(Address, U256)],
    ) -> Result<AHashMap<(Address, U256), U256>, ReaderError> {
        if pairs.is_empty() {
            return Ok(AHashMap::new());
        }
        let keys: Vec<Key> = pairs.iter().map(|&(a, s)| storage_key(a, s)).collect();
        let key_refs: Vec<&Key> = keys.iter().collect();
        let t0 = std::time::Instant::now();
        let raw_map = self
            .ns
            .storage
            .query()
            .get_many(&key_refs, GET_MANY_BATCH_SIZE)
            .await?
            .collect()
            .await?;
        self.record_op("get_many", t0);
        let mut out = AHashMap::with_capacity(pairs.len());
        for (&pair, key) in pairs.iter().zip(keys.iter()) {
            let val = match raw_map.get(key) {
                None => U256::ZERO,
                Some(raw) => {
                    let arr: [u8; 32] = raw
                        .as_ref()
                        .try_into()
                        .map_err(|_| ReaderError::Corrupt("storage_slot"))?;
                    U256::from_be_bytes(arr)
                }
            };
            out.insert(pair, val);
        }
        Ok(out)
    }

    /// Fetches immutable contract bytecode by its keccak256 hash.
    pub async fn code(&self, code_hash: B256) -> Result<Option<AlloyBytes>, ReaderError> {
        if code_hash == KECCAK256_EMPTY {
            return Ok(Some(AlloyBytes::new()));
        }
        let key = hash_key(code_hash);
        Ok(self.ns.code.query().get(&key).await?.map(AlloyBytes::from))
    }

    /// Batch-fetches immutable contract bytecodes in a single `get_many` call.
    pub async fn codes_many(
        &self,
        hashes: &[B256],
    ) -> Result<AHashMap<B256, AlloyBytes>, ReaderError> {
        let non_empty: Vec<B256> = hashes
            .iter()
            .copied()
            .filter(|h| *h != KECCAK256_EMPTY)
            .collect();
        if non_empty.is_empty() {
            return Ok(AHashMap::new());
        }
        let keys: Vec<Key> = non_empty.iter().copied().map(hash_key).collect();
        let key_refs: Vec<&Key> = keys.iter().collect();
        let raw_map = self
            .ns
            .code
            .query()
            .get_many(&key_refs, GET_MANY_BATCH_SIZE)
            .await?
            .collect()
            .await?;
        let mut out = AHashMap::with_capacity(raw_map.len());
        for (&hash, key) in non_empty.iter().zip(keys.iter()) {
            if let Some(raw) = raw_map.get(key) {
                out.insert(hash, AlloyBytes::from(raw.clone()));
            }
        }
        Ok(out)
    }

    /// Range-scans up to `scan_limit` indexed event logs across `[from_height, to_height]` inclusive,
    /// returning `(logs, truncated)` where `truncated == true` if more rows exist in the range.
    pub async fn logs_in_range(
        &self,
        from_height: u64,
        to_height: u64,
        scan_limit: usize,
    ) -> Result<(Vec<IndexedLog>, bool), ReaderError> {
        if from_height > to_height || scan_limit == 0 {
            return Ok((Vec::new(), false));
        }
        let start = log_key(from_height, 0, 0);
        let end = log_key(to_height, u32::MAX, u32::MAX);
        let t0 = std::time::Instant::now();
        let rows = self
            .ns
            .logs
            .query()
            .range(&start, &end, scan_limit.saturating_add(1))
            .await?;
        self.record_op("range", t0);
        let truncated = rows.len() > scan_limit;
        let mut logs = Vec::with_capacity(rows.len().min(scan_limit));
        for (_k, val) in rows.into_iter().take(scan_limit) {
            logs.push(decode_indexed(&val)?);
        }
        Ok((logs, truncated))
    }
}

/// Fatal database error returned by [`ExowareEvmDb`] when Exoware queries fail.
#[derive(Debug, thiserror::Error)]
#[error("exoware state read failed: {0}")]
pub struct ExowareDbError(#[from] pub ReaderError);

#[derive(Default)]
struct CachedReads {
    accounts: AHashMap<Address, Option<AccountInfo>>,
    storage: AHashMap<(Address, U256), U256>,
    code: AHashMap<B256, Bytecode>,
    touched_accounts: AHashSet<Address>,
    touched_storage: AHashMap<Address, AHashSet<U256>>,
}

/// [`evm2::evm::DatabaseRef`] implementation backed by [`ExowareReader`].
///
/// Supports upfront batch pre-warming ([`Self::prewarm`]) using concurrent
/// `get_many` RPCs so `eth_call`, `eth_estimateGas`, and `eth_createAccessList`
/// avoid serial per-opcode Exoware round-trips, propagates Exoware failures as
/// fatal errors instead of fabricating empty state, and caches every read in
/// memory so `eth_estimateGas` binary search makes zero additional RPCs.
#[derive(Clone)]
pub struct ExowareEvmDb {
    reader: ExowareReader,
    handle: tokio::runtime::Handle,
    cache: Arc<Mutex<CachedReads>>,
}

impl ExowareEvmDb {
    /// Creates a new [`ExowareEvmDb`] bound to the given Tokio runtime handle.
    pub fn new(reader: ExowareReader, handle: tokio::runtime::Handle) -> Self {
        Self {
            reader,
            handle,
            cache: Arc::new(Mutex::new(CachedReads::default())),
        }
    }

    /// Batch-prewarms accounts, storage slots, and their referenced bytecodes
    /// concurrently before invoking `evm2`, returning any Exoware error.
    pub async fn prewarm(
        &self,
        mut addresses: Vec<Address>,
        mut storage_pairs: Vec<(Address, U256)>,
    ) -> Result<(), ReaderError> {
        if addresses.contains(&VALIDATOR_PRECOMPILE_ADDRESS) {
            for slot in all_precompile_slots_for_words(
                MAX_PARTICIPANTS.get() as usize,
                crate::evm::precompile::VALIDATOR_KEY_STRIDE as usize,
            ) {
                storage_pairs.push((VALIDATOR_PRECOMPILE_ADDRESS, slot));
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        storage_pairs.sort_unstable();
        storage_pairs.dedup();

        let (acc_res, sto_res) = tokio::join!(
            self.reader.accounts_many(&addresses),
            self.reader.storage_many(&storage_pairs),
        );
        let acc_map = acc_res?;
        let sto_map = sto_res?;

        let mut code_hashes: Vec<B256> = acc_map
            .values()
            .filter_map(|opt| opt.as_ref().map(|a| a.code_hash))
            .filter(|h| *h != KECCAK256_EMPTY)
            .collect();
        code_hashes.sort_unstable();
        code_hashes.dedup();

        let code_map = self.reader.codes_many(&code_hashes).await?;

        let mut guard = self.cache.lock();
        for (hash, bytes) in &code_map {
            guard
                .code
                .insert(*hash, Bytecode::new_legacy(bytes.clone()));
        }
        for (addr, acc_opt) in acc_map {
            let info = acc_opt.map(|acc| acc.to_evm_account_info());
            guard.accounts.insert(addr, info);
        }
        for (pair, val) in sto_map {
            guard.storage.insert(pair, val);
        }
        Ok(())
    }

    /// Returns all `(address, sorted_slots)` touched during execution so far.
    pub fn recorded_accesses(&self) -> Vec<(Address, Vec<U256>)> {
        let guard = self.cache.lock();
        let mut addrs: Vec<Address> = guard.touched_accounts.iter().copied().collect();
        addrs.sort_unstable();
        addrs
            .into_iter()
            .map(|addr| {
                let mut slots: Vec<U256> = guard
                    .touched_storage
                    .get(&addr)
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();
                slots.sort_unstable();
                (addr, slots)
            })
            .collect()
    }
}

impl DatabaseRef for ExowareEvmDb {
    type Error = ExowareDbError;

    fn is_fatal(_error: &Self::Error) -> bool {
        true
    }

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        {
            let mut guard = self.cache.lock();
            guard.touched_accounts.insert(*address);
            if let Some(cached) = guard.accounts.get(address) {
                return Ok(cached.clone());
            }
        }
        let info = self
            .handle
            .block_on(self.reader.account(*address))?
            .map(|acc| acc.to_evm_account_info());
        self.cache.lock().accounts.insert(*address, info.clone());
        Ok(info)
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY {
            return Ok(Bytecode::default());
        }
        if let Some(cached) = self.cache.lock().code.get(code_hash) {
            return Ok(cached.clone());
        }
        let bc = self
            .handle
            .block_on(self.reader.code(*code_hash))?
            .map(Bytecode::new_legacy)
            .unwrap_or_default();
        self.cache.lock().code.insert(*code_hash, bc.clone());
        Ok(bc)
    }

    fn get_storage(&self, address: &Address, index: &Word) -> Result<Word, Self::Error> {
        let slot = *index;
        {
            let mut guard = self.cache.lock();
            guard.touched_accounts.insert(*address);
            guard
                .touched_storage
                .entry(*address)
                .or_default()
                .insert(slot);
            if let Some(&val) = guard.storage.get(&(*address, slot)) {
                return Ok(val);
            }
        }
        let val = self.handle.block_on(self.reader.storage(*address, slot))?;
        self.cache.lock().storage.insert((*address, slot), val);
        Ok(val)
    }

    fn get_block_hash(&self, _number: &Word) -> Result<B256, Self::Error> {
        // Matches on-chain execution (which currently returns B256::ZERO) and avoids serial RTTs.
        Ok(B256::ZERO)
    }
}

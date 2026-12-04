//! Atomic block-to-Exoware batch publisher for the Secondary Indexer node.
//!
//! Following the Constantinople secondary indexer pattern, a non-voting observer
//! node runs consensus verification + local QMDB execution and forwards every
//! finalized block's header, transactions, receipts, logs, and coalesced state
//! diff to Exoware in a single [`StoreWriteBatch`] (automatically split only if
//! a block ever exceeds Exoware's per-request protobuf limits).

use crate::{
    consensus::FinalizedBlockEvent,
    indexer::schema::{
        ExowareNamespaces, IndexedAccessEntry, IndexedBlock, IndexedReceipt, IndexedTx,
        META_CHAIN_ID_KEY, META_HEAD_KEY, account_key, digest_to_b256, encode_account_value,
        encode_indexed, hash_key, height_key, log_key, storage_key,
    },
    metrics::IndexerMetrics,
    state::StateDiff,
    types::derive_address,
};
use bytes::Bytes;
use commonware_coding::Scheme as CodingScheme;
use commonware_consensus::Heightable as _;
use commonware_cryptography::{Hasher, PublicKey, bls12381::primitives::variant::Variant};
use commonware_glue::dkg::network::Directory;
use commonware_parallel::{Rayon, Strategy as _};
use commonware_utils::channel::mpsc;
use exoware_sdk::{
    ClientError, StoreClient, StoreWriteBatch,
    limits::{MAX_PUT_ENTRIES, MAX_REQUEST_MESSAGE_BYTES},
};
use std::time::Duration;
use thiserror::Error;
use tracing::{Instrument as _, debug, info, info_span, warn};

/// Errors produced while staging or committing indexed block data to Exoware.
#[derive(Debug, Error)]
pub enum PublisherError {
    #[error("exoware client error: {0}")]
    Client(#[from] ClientError),
    #[error("batch split error: {0}")]
    Split(#[from] exoware_sdk::SplitError),
    #[error("receipt count mismatch at height {height}: {txs} txs vs {receipts} receipts")]
    ReceiptCountMismatch {
        height: u64,
        txs: usize,
        receipts: usize,
    },
}

/// Builds a configured Exoware [`StoreClient`] with a 30s request timeout and
/// optional bearer API key (falling back to `EXOWARE_API_KEY` when `None`).
pub fn build_store_client(url: &str, api_key: Option<&str>) -> StoreClient {
    let mut builder = StoreClient::builder()
        .url(url)
        .request_timeout(Duration::from_secs(30));
    if let Some(key) = api_key {
        builder = builder.api_key(key);
    }
    builder
        .build()
        .unwrap_or_else(|err| panic!("invalid Exoware client configuration for '{url}': {err}"))
}

/// Publishes finalized blocks and state diffs into an Exoware Store.
#[derive(Clone)]
pub struct ExowarePublisher {
    client: StoreClient,
    ns: ExowareNamespaces,
    chain_id: u64,
    metrics: IndexerMetrics,
    strategy: Option<Rayon>,
}

impl ExowarePublisher {
    /// Connects to an Exoware Store endpoint (RocksDB simulator or production).
    pub fn new(url: &str, chain_id: u64) -> Self {
        Self::from_client(build_store_client(url, None), chain_id)
    }

    /// Connects to an Exoware Store endpoint with registered Prometheus [`IndexerMetrics`].
    pub fn with_metrics(url: &str, chain_id: u64, metrics: IndexerMetrics) -> Self {
        Self::with_metrics_and_key(url, None, chain_id, metrics)
    }

    /// Connects to an Exoware Store endpoint with optional API key and registered [`IndexerMetrics`].
    pub fn with_metrics_and_key(
        url: &str,
        api_key: Option<&str>,
        chain_id: u64,
        metrics: IndexerMetrics,
    ) -> Self {
        let client = build_store_client(url, api_key);
        let ns = ExowareNamespaces::new(&client);
        Self {
            client,
            ns,
            chain_id,
            metrics,
            strategy: None,
        }
    }

    /// Wraps an already-configured [`StoreClient`].
    pub fn from_client(client: StoreClient, chain_id: u64) -> Self {
        let ns = ExowareNamespaces::new(&client);
        Self {
            client,
            ns,
            chain_id,
            metrics: IndexerMetrics::default(),
            strategy: None,
        }
    }

    /// Attaches a Rayon pool so large-block JSON serialization runs in parallel.
    pub fn with_strategy(mut self, strategy: Rayon) -> Self {
        self.strategy = Some(strategy);
        self
    }

    /// Returns the underlying [`StoreClient`].
    pub const fn client(&self) -> &StoreClient {
        &self.client
    }

    /// Converts a [`FinalizedBlockEvent`] into indexed records and commits them
    /// to Exoware, returning the final committed Store sequence number.
    pub async fn publish_event<H, P, C, V, Dir>(
        &self,
        event: &FinalizedBlockEvent<H, P, C, V, Dir>,
    ) -> Result<u64, PublisherError>
    where
        H: Hasher,
        P: PublicKey,
        C: CodingScheme,
        V: Variant,
        Dir: Directory<P>,
    {
        let header = &event.block.header;
        let height = event.block.height().get();
        let block_hash = digest_to_b256(event.block_hash.as_ref());
        let parent_hash = digest_to_b256(header.parent.as_ref());
        let beneficiary = derive_address::<H, P>(&header.context.leader);

        if event.receipts.len() != event.block.transactions.len() {
            return Err(PublisherError::ReceiptCountMismatch {
                height,
                txs: event.block.transactions.len(),
                receipts: event.receipts.len(),
            });
        }

        let mut tx_hashes = Vec::with_capacity(event.block.transactions.len());
        let mut indexed_txs = Vec::with_capacity(event.block.transactions.len());
        let mut indexed_receipts = Vec::with_capacity(event.receipts.len());
        let mut block_bloom = alloy_primitives::Bloom::ZERO;
        let mut block_log_index = 0u64;

        for (idx, (signed, receipt)) in event
            .block
            .transactions
            .iter()
            .zip(event.receipts.iter())
            .enumerate()
        {
            let tx_hash = digest_to_b256(receipt.tx_hash.as_ref());
            let sender = receipt.from;
            tx_hashes.push(tx_hash);

            let indexed_tx = IndexedTx {
                hash: tx_hash,
                block_height: height,
                block_hash,
                tx_index: idx as u64,
                chain_id: signed.tx.chain_id,
                from: sender,
                to: signed.tx.to,
                nonce: signed.tx.nonce,
                value: signed.tx.value,
                gas_limit: signed.tx.gas_limit,
                max_fee_per_gas: signed.tx.max_fee_per_gas,
                max_priority_fee_per_gas: 0,
                input: signed.tx.data.clone(),
                access_list: signed
                    .tx
                    .access_list
                    .iter()
                    .map(IndexedAccessEntry::from)
                    .collect(),
            };
            indexed_txs.push(indexed_tx);

            let indexed_receipt = IndexedReceipt::from_receipt(
                receipt,
                height,
                block_hash,
                idx as u64,
                sender,
                signed.tx.to,
                receipt.effective_gas_price,
                block_log_index,
            );
            for log in &indexed_receipt.logs {
                let addr_hash =
                    <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                        log.address.as_slice(),
                    ]);
                block_bloom.accrue(alloy_primitives::BloomInput::Hash(
                    alloy_primitives::B256::from_slice(addr_hash.as_ref()),
                ));
                for topic in &log.topics {
                    let topic_hash =
                        <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(
                            &[topic.as_slice()],
                        );
                    block_bloom.accrue(alloy_primitives::BloomInput::Hash(
                        alloy_primitives::B256::from_slice(topic_hash.as_ref()),
                    ));
                }
            }
            block_log_index += indexed_receipt.logs.len() as u64;
            indexed_receipts.push(indexed_receipt);
        }

        let indexed_block = IndexedBlock {
            height,
            epoch: header.context.round.epoch().get(),
            hash: block_hash,
            parent_hash,
            timestamp: header.timestamp,
            gas_limit: header.gas_limit,
            gas_used: header.gas_used,
            base_fee: header.base_fee,
            beneficiary,
            accounts_root: digest_to_b256(header.accounts_root.as_ref()),
            storage_root: digest_to_b256(header.storage_root.as_ref()),
            txs_root: digest_to_b256(header.txs_root.as_ref()),
            receipts_root: digest_to_b256(header.receipts_root.as_ref()),
            logs_bloom: block_bloom,
            tx_hashes,
        };

        self.publish_indexed(
            &indexed_block,
            &indexed_txs,
            &indexed_receipts,
            &event.state_diff,
        )
        .await
    }

    /// Stages and commits pre-built indexed records plus a [`StateDiff`] to Exoware.
    pub async fn publish_indexed(
        &self,
        block: &IndexedBlock,
        txs: &[IndexedTx],
        receipts: &[IndexedReceipt],
        state_diff: &StateDiff,
    ) -> Result<u64, PublisherError> {
        let mut batch = StoreWriteBatch::new();
        let height_bytes = block.height.to_be_bytes();

        // 1. Block header by height and directly by hash (single-RTT eth_getBlockByHash).
        let block_bytes = encode_indexed(block);
        batch.push(
            &self.ns.blocks,
            &height_key(block.height),
            block_bytes.clone(),
        )?;
        batch.push(&self.ns.blocks_by_hash, &hash_key(block.hash), block_bytes)?;

        // 2. Transactions, receipts, and range-scannable logs in compact binary codec.
        if let Some(strategy) = &self.strategy
            && txs.len() >= 128
        {
            let tx_chunk_size = txs.len().div_ceil(16).max(64);
            let tx_chunks: Vec<&[IndexedTx]> = txs.chunks(tx_chunk_size).collect();
            let encoded_tx_groups = strategy.map_collect_vec(&tx_chunks, |chunk| {
                let mut out = Vec::with_capacity(chunk.len());
                for tx in *chunk {
                    out.push((hash_key(tx.hash), encode_indexed(tx)));
                }
                out
            });
            for group in encoded_tx_groups {
                for (key, val) in group {
                    batch.push(&self.ns.txs, &key, val)?;
                }
            }

            let rcpt_chunk_size = receipts.len().div_ceil(16).max(64);
            let rcpt_chunks: Vec<&[IndexedReceipt]> = receipts.chunks(rcpt_chunk_size).collect();
            let encoded_rcpt_groups = strategy.map_collect_vec(&rcpt_chunks, |chunk| {
                let mut r_out = Vec::with_capacity(chunk.len());
                let mut l_out = Vec::new();
                for receipt in *chunk {
                    r_out.push((hash_key(receipt.tx_hash), encode_indexed(receipt)));
                    for log in &receipt.logs {
                        l_out.push((
                            log_key(log.block_height, log.tx_index as u32, log.log_index as u32),
                            encode_indexed(log),
                        ));
                    }
                }
                (r_out, l_out)
            });
            for (r_group, l_group) in encoded_rcpt_groups {
                for (key, val) in r_group {
                    batch.push(&self.ns.receipts, &key, val)?;
                }
                for (key, val) in l_group {
                    batch.push(&self.ns.logs, &key, val)?;
                }
            }
        } else {
            for tx in txs {
                batch.push(&self.ns.txs, &hash_key(tx.hash), encode_indexed(tx))?;
            }
            for receipt in receipts {
                batch.push(
                    &self.ns.receipts,
                    &hash_key(receipt.tx_hash),
                    encode_indexed(receipt),
                )?;
                for log in &receipt.logs {
                    batch.push(
                        &self.ns.logs,
                        &log_key(log.block_height, log.tx_index as u32, log.log_index as u32),
                        encode_indexed(log),
                    )?;
                }
            }
        }

        // 3. State diff: accounts, storage slots, and immutable contract bytecodes.
        for (&addr, record) in &state_diff.accounts {
            batch.push(
                &self.ns.accounts,
                &account_key(addr),
                encode_account_value(record.as_ref()),
            )?;
        }
        for (&(addr, slot), &value) in &state_diff.storage {
            let val_bytes = value.to_be_bytes::<32>();
            batch.push(&self.ns.storage, &storage_key(addr, slot), &val_bytes)?;
        }
        for (&code_hash, code) in &state_diff.bytecodes {
            batch.push(&self.ns.code, &hash_key(code_hash), code.as_ref())?;
        }

        // 4. Chain metadata (head height written in the same atomic batch).
        batch.push(
            &self.ns.meta,
            &Bytes::from_static(META_CHAIN_ID_KEY),
            &self.chain_id.to_be_bytes(),
        )?;
        batch.push(
            &self.ns.meta,
            &Bytes::from_static(META_HEAD_KEY),
            &height_bytes,
        )?;

        let start = std::time::Instant::now();
        let op_count = 4
            + txs.len()
            + receipts.len()
            + receipts.iter().map(|r| r.logs.len()).sum::<usize>()
            + state_diff.accounts.len()
            + state_diff.storage.len()
            + state_diff.bytecodes.len();
        let est_bytes = state_diff
            .bytecodes
            .values()
            .map(|b| b.len())
            .sum::<usize>()
            + op_count * 96;
        let chunks = batch.split(MAX_PUT_ENTRIES, MAX_REQUEST_MESSAGE_BYTES)?;
        let chunk_count = chunks.len();
        let mut last_seq = 0u64;
        for chunk in chunks {
            last_seq = chunk
                .commit(&self.client)
                .instrument(info_span!(
                    "evm.indexer.publish",
                    height = block.height,
                    tx_count = txs.len(),
                    ops = op_count,
                    chunks = chunk_count
                ))
                .await?;
        }
        self.metrics
            .publish_duration
            .observe(start.elapsed().as_secs_f64());
        self.metrics.batch_ops.observe(op_count as f64);
        self.metrics.batch_bytes.observe(est_bytes as f64);
        self.metrics.blocks_published_total.inc();
        self.metrics.indexed_height.set(block.height as i64);
        debug!(
            height = block.height,
            txs = txs.len(),
            seq = last_seq,
            "published finalized block to Exoware"
        );
        Ok(last_seq)
    }

    /// Reads the current `META_HEAD_KEY` persisted in Exoware (if any).
    async fn current_head(&self) -> Result<Option<u64>, exoware_sdk::ClientError> {
        let key = Bytes::from_static(META_HEAD_KEY);
        let Some(raw) = self.ns.meta.query().get(&key).await? else {
            return Ok(None);
        };
        Ok(raw.as_ref().try_into().ok().map(u64::from_be_bytes))
    }

    /// Runs the background indexing loop on the Secondary Indexer node, verifying
    /// height contiguity against Exoware, retrying only transient transport/store
    /// failures with bounded exponential backoff on `clock`, and acknowledging each
    /// block only after Exoware commits so Marshal never advances past an unpublished block.
    pub async fn run_loop<E, H, P, C, V, Dir>(
        self,
        clock: E,
        mut rx: mpsc::Receiver<crate::consensus::application::IndexerDelivery<H, P, C, V, Dir>>,
    ) where
        E: commonware_runtime::Clock,
        H: Hasher,
        P: PublicKey,
        C: CodingScheme,
        V: Variant,
        Dir: Directory<P>,
    {
        info!("Exoware secondary indexer publisher started");
        let mut last_published: Option<u64> = match self.current_head().await {
            Ok(head) => head,
            Err(err) => {
                warn!(
                    ?err,
                    "failed to query initial Exoware head; starting without cached head"
                );
                None
            }
        };
        while let Some((event, ack)) = rx.recv().await {
            let height = event.block.height().get();
            if let Some(prev) = last_published {
                if height <= prev {
                    debug!(height, prev, "skipping already-published block height");
                    let _ = ack.send(());
                    continue;
                }
                assert_eq!(
                    height,
                    prev + 1,
                    "non-contiguous Exoware indexer gap: Exoware head is {prev}, received height {height}"
                );
            }
            let mut backoff = Duration::from_millis(100);
            loop {
                match self.publish_event(&event).await {
                    Ok(seq) => {
                        last_published = Some(height);
                        info!(height, seq, "indexed block into Exoware");
                        let _ = ack.send(());
                        break;
                    }
                    Err(PublisherError::Client(err)) => {
                        self.metrics.publish_retries_total.inc();
                        warn!(
                            height,
                            ?err,
                            ?backoff,
                            "transient Exoware publish error; retrying"
                        );
                        clock.sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                    }
                    Err(err) => {
                        panic!(
                            "fatal non-transient Exoware publish failure at height {height}: {err}"
                        );
                    }
                }
            }
        }
        info!("Exoware secondary indexer publisher stopped");
    }
}

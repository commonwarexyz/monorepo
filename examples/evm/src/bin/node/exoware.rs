//! Publish finalized blocks to Exoware. Only submission and indexed reads use RPC.
//! Transaction execution and signature checks belong to the Commonware validator.

use super::{BOB, Local};
use alloy_consensus::{Eip658Value, Header};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use anyhow::{Context as _, Result, ensure};
use commonware_evm::{
    FinalizedBlock, GenesisAccount,
    rules::{TxAaNative, eip1559_effective_gas_price, tx::TX_AA_NATIVE_TYPE},
};
use exoware_evm::{
    AccountDiff, ChainCodec, ChainIdentity, CodeDiff, CustomBlockInput, CustomReceiptInput,
    DecodedTxMeta, ExecutionRules, ExtensionError, ForkSchedule, Malformed, PreparedBlock, Reader,
    RpcConfig, RpcExtensions, RpcServer, StandardEvmRules, StateDiff, StorageDiff, StoreConfig,
    Writer,
};
use exoware_sdk::{
    StoreClient, StoreKeyPrefix, StoreWriteBatch,
    limits::{MAX_PUT_ENTRIES, MAX_REQUEST_MESSAGE_BYTES},
};
use futures::future::BoxFuture;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

// There is one validator in this process. Every RPC request submits to its pool once.
impl RpcExtensions for Local {
    fn supports_submit(&self) -> bool {
        true
    }

    fn submit_raw_transaction(&self, raw: Bytes) -> BoxFuture<'_, Result<B256, ExtensionError>> {
        Box::pin(async move {
            self.0
                .submit_raw_tx(raw)
                .await
                .map_err(|e| ExtensionError::Rejected(e.to_string()))
        })
    }
}

struct Codec;

impl ChainCodec for Codec {
    fn decode_tx_meta<R: ExecutionRules>(
        &self,
        raw: &[u8],
        header: &Header,
        rules: &R,
    ) -> Result<DecodedTxMeta, Malformed> {
        // Preserve the signed envelope and its type when computing the transaction index.
        let tx = TxAaNative::decode_2718(raw).map_err(Malformed)?;
        tx.validate_stateless(rules.chain_id()).map_err(Malformed)?;
        Ok(DecodedTxMeta {
            tx_type: TX_AA_NATIVE_TYPE,
            tx_hash: keccak256(raw),
            kind: tx.to,
            nonce: tx.nonce,
            effective_gas_price: eip1559_effective_gas_price(
                tx.max_fee_per_gas,
                tx.max_priority_fee_per_gas,
                header.base_fee_per_gas.unwrap_or_default(),
            ),
            max_fee_per_gas: tx.max_fee_per_gas,
            blob_gas: None,
        })
    }
}

pub(super) struct Publication {
    pub elapsed: Duration,
    pub committed_at: SystemTime,
}

pub(super) struct History {
    client: StoreClient,
    writer: Writer,
    rules: StandardEvmRules,
    rpc: RpcServer<StandardEvmRules, Local>,
}

impl History {
    pub(super) async fn open(
        url: &str,
        chain_id: u64,
        header: &Header,
        alloc: &BTreeMap<Address, GenesisAccount>,
        local: Local,
    ) -> Result<Self> {
        // Each fresh wallet changes the genesis hash and selects a separate Store namespace.
        let chain = ChainIdentity::new(chain_id, header.hash_slow());
        let prefix = format!("evm/{:x}/", chain.genesis);
        Reader::check_transport(
            &StoreConfig {
                url: url.to_owned(),
                prefix: None,
            },
            false,
        )
        .await?;
        let client = StoreClient::builder().url(url).build()?;
        let space = client.prefixed(StoreKeyPrefix::new(prefix.clone())?);
        let reader = Reader::from_store(space.clone(), chain);
        ensure!(
            reader.chain_marker().await?.is_none(),
            "Store prefix already in use"
        );

        // Publish the actual pre-state at height zero, before the first payment.
        let mut batch = StoreWriteBatch::new();
        let writer = Writer::create(space, chain, &mut batch).await?;
        let alloc = alloc
            .iter()
            .map(|(&address, a)| {
                (
                    address,
                    exoware_evm::GenesisAccount {
                        balance: a.balance,
                        nonce: a.nonce,
                        code: a.code.clone(),
                        storage: a.storage.clone(),
                    },
                )
            })
            .collect();
        writer.stage_genesis(&alloc, &mut batch)?;
        let rules = StandardEvmRules::new(chain_id, ForkSchedule::osaka());
        let rpc = RpcServer::with_extensions(reader, rules.clone(), local, RpcConfig::default());
        let history = Self {
            client,
            writer,
            rules,
            rpc,
        };
        let genesis = PreparedBlock::with_codec(
            &CustomBlockInput {
                header,
                hash: chain.genesis,
                transactions: &[],
                senders: &[],
                receipts: &[],
                withdrawals: &[],
            },
            &StateDiff::default(),
            &history.rules,
            &Codec,
        )?;
        history.commit(batch, &[genesis]).await?;
        println!("Exoware prefix {prefix}  genesis {}", chain.genesis);
        Ok(history)
    }

    async fn commit(
        &self,
        mut data: StoreWriteBatch,
        blocks: &[PreparedBlock],
    ) -> Result<Publication> {
        // Every height needs its own marker, including intermediate empty blocks.
        let mut heads = Vec::with_capacity(blocks.len());
        for block in blocks {
            self.writer.stage_block(block, &mut data)?;
            heads.push((block.number(), block.hash()));
        }

        // The SDK counts the encoded physical keys as well as the values.
        // Keep all markers together if the data alone takes several requests.
        //
        //   normal      [ data | heads ] --> notify
        //   oversized   [ data ] ... [ data ] --> [ heads ] --> notify
        let mut markers = StoreWriteBatch::new();
        self.writer.stage_head_range(&heads, &mut markers)?;
        let fits = data.len() + markers.len() <= MAX_PUT_ENTRIES
            && data.encoded_len() + markers.encoded_len() <= MAX_REQUEST_MESSAGE_BYTES;
        let started = Instant::now();
        let sequence = if fits {
            self.writer.stage_head_range(&heads, &mut data)?;
            data.commit(&self.client).await?
        } else {
            for chunk in data.split(
                NonZeroUsize::new(MAX_PUT_ENTRIES).unwrap(),
                NonZeroUsize::new(MAX_REQUEST_MESSAGE_BYTES).unwrap(),
            )? {
                chunk.commit(&self.client).await?;
            }
            markers.commit(&self.client).await?
        };
        let publication = Publication {
            committed_at: SystemTime::now(),
            elapsed: started.elapsed(),
        };

        // An in-process reader can serve each committed block immediately.
        for block in blocks {
            self.rpc.notify_block(block, sequence);
        }
        Ok(publication)
    }

    pub(super) async fn publish(&self, blocks: &[Arc<FinalizedBlock>]) -> Result<Publication> {
        let prepared = blocks
            .iter()
            .map(|b| self.prepare(b))
            .collect::<Result<Vec<_>>>()?;
        self.commit(StoreWriteBatch::new(), &prepared).await
    }

    fn prepare(&self, block: &FinalizedBlock) -> Result<PreparedBlock> {
        // Native receipts retain their EIP-2718 type byte, including on a reverted call.
        let receipts: Vec<_> = block
            .receipts
            .iter()
            .map(|r| CustomReceiptInput {
                tx_type: r.tx_type,
                status: Eip658Value::Eip658(r.status),
                cumulative_gas_used: r.cumulative_gas_used,
                logs: r.logs.clone(),
                logs_bloom: r.logs_bloom,
            })
            .collect();
        let input = CustomBlockInput {
            header: &block.header,
            hash: block.hash,
            transactions: &block.transactions,
            senders: &block.senders,
            receipts: &receipts,
            withdrawals: &[],
        };

        // Include system writes and account deletions from the finalized state transition.
        let diff = &block.diff;
        let changes = StateDiff {
            accounts: diff
                .accounts
                .iter()
                .map(|a| AccountDiff {
                    address: a.address,
                    exists: a.exists,
                    balance: a.balance,
                    nonce: a.nonce,
                    code_hash: a.code_hash,
                })
                .collect(),
            storage: diff
                .storage
                .iter()
                .map(|s| StorageDiff {
                    address: s.address,
                    slot: s.slot,
                    value: s.value,
                })
                .collect(),
            code: diff
                .code
                .iter()
                .map(|c| CodeDiff {
                    hash: c.hash,
                    code: c.code.clone(),
                })
                .collect(),
            cleared_storage: diff.cleared_storage.clone(),
        };
        Ok(PreparedBlock::with_codec(
            &input,
            &changes,
            &self.rules,
            &Codec,
        )?)
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let raw = self
            .rpc
            .handle(&serde_json::to_vec(&request)?)
            .await
            .context("no RPC reply")?;
        let mut reply: Value = serde_json::from_str(&raw)?;
        ensure!(
            reply.get("error").is_none(),
            "{method} failed: {}",
            reply["error"]
        );
        Ok(reply["result"].take())
    }

    pub(super) async fn submit(&self, raw: &Bytes) -> Result<B256> {
        let hash = self.request("eth_sendRawTransaction", json!([raw])).await?;
        Ok(serde_json::from_value(hash)?)
    }

    pub(super) async fn check(
        &self,
        block: &FinalizedBlock,
        index: usize,
        hash: B256,
        balance: U256,
    ) -> Result<SystemTime> {
        // Check the wallet's view and then read the persisted rows without the RPC cache.
        let receipt = self
            .request("eth_getTransactionReceipt", json!([hash]))
            .await?;
        let visible = SystemTime::now();
        ensure!(
            receipt["transactionHash"] == json!(hash)
                && receipt["blockHash"] == json!(block.hash)
                && receipt["transactionIndex"] == json!(format!("{index:#x}"))
                && receipt["from"] == json!(block.senders[index])
                && receipt["type"] == "0x7a"
                && receipt["status"] == "0x1",
            "unexpected receipt for {hash}"
        );
        let reader = Reader::from_store(self.writer.store().clone(), self.writer.chain());
        let stored = reader
            .block_by_number(block.number())
            .await?
            .context("missing published block")?;
        ensure!(
            stored.hash == block.hash
                && stored.transactions == block.transactions
                && stored.senders == block.senders
                && stored.receipt_encoded_2718(index) == Some(block.receipts[index].encoded_2718()),
            "published block differs from finalized block"
        );
        ensure!(
            reader.balance_at(BOB, block.number()).await? == balance,
            "incorrect stored balance"
        );
        Ok(visible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payment;
    use alloy_primitives::TxKind;
    use commonware_cryptography::Secret;
    use commonware_evm::rules::{DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, aa::wots::wallet::Wallet};

    #[test]
    fn native_transaction_metadata_preserves_the_signed_envelope() {
        // The first payment includes the wallet opening. The second omits it.
        let rules = StandardEvmRules::new(DEFAULT_CHAIN_ID, ForkSchedule::osaka());
        let header = Header {
            base_fee_per_gas: Some(DEFAULT_BASE_FEE),
            ..Default::default()
        };
        let wallet = Wallet::native(&Secret::new([5; 32]), DEFAULT_CHAIN_ID);
        for nonce in 0..2 {
            let tx = wallet
                .payment(payment(DEFAULT_CHAIN_ID, nonce), 1, nonce, |_| true)
                .unwrap();
            let mut raw = tx.encode_2718().to_vec();

            // The index uses the signed bytes for the hash and the block's base fee for the price.
            assert_eq!(
                Codec.decode_tx_meta(&raw, &header, &rules).unwrap(),
                DecodedTxMeta {
                    tx_type: 0x7a,
                    tx_hash: keccak256(&raw),
                    kind: TxKind::Call(BOB),
                    nonce,
                    effective_gas_price: u128::from(DEFAULT_BASE_FEE) + 1,
                    max_fee_per_gas: tx.max_fee_per_gas,
                    blob_gas: None,
                }
            );

            // Reject the same native envelope under another chain's index.
            let other = StandardEvmRules::new(DEFAULT_CHAIN_ID + 1, ForkSchedule::osaka());
            assert!(Codec.decode_tx_meta(&raw, &header, &other).is_err());

            // Reject trailing bytes before they can change the indexed hash.
            raw.push(0);
            assert!(Codec.decode_tx_meta(&raw, &header, &rules).is_err());
        }
    }
}

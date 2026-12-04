//! Exoware Store keyspace layout and indexed record schemas.
//!
//! ```text
//! Exoware Store physical keyspace (9 single-byte namespace prefixes)
//! +------+----------------------------------+--------------------------------+
//! | Byte | Namespace                        | Key -> Value                   |
//! +------+----------------------------------+--------------------------------+
//! | 0x00 | META                             | "head" -> u64 BE               |
//! |      |                                  | "chain_id" -> u64 BE           |
//! | 0x01 | BLOCKS_BY_HEIGHT                 | height(8B BE) -> IndexedBlock  |
//! | 0x02 | HEIGHT_BY_HASH                   | hash(32B) -> height(8B BE)     |
//! | 0x03 | TXS_BY_HASH                      | tx_hash(32B) -> IndexedTx      |
//! | 0x04 | RECEIPTS_BY_TX_HASH              | tx_hash(32B) -> IndexedReceipt |
//! | 0x05 | ACCOUNTS                         | addr(20B) -> AccountRecord(72B)|
//! | 0x06 | STORAGE                          | addr(20B)||slot(32B) -> val32B |
//! | 0x07 | CODE                             | code_hash(32B) -> bytecode     |
//! | 0x08 | LOGS                             | h(8)||tx(4)||log(4) -> Log     |
//! +------+----------------------------------+--------------------------------+
//! ```

use crate::types::{
    AccessListEntry, AccessMode, AccountRecord, MAX_ACCESS_LIST_ACCOUNTS,
    MAX_ACCESS_LIST_STORAGE_KEYS, MAX_BLOCK_TXS, MAX_LOG_DATA_SIZE, MAX_LOG_TOPICS,
    MAX_RECEIPT_LOGS, MAX_TX_CALLDATA_SIZE, Receipt, ReceiptStatus,
};
use alloy_primitives::{Address, B256, Bloom, Bytes as AlloyBytes, U256};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _,
    Write, varint::UInt,
};
use exoware_sdk::{Key, PrefixedStoreClient, StoreClient, StoreKeyPrefix};
use serde::{Deserialize, Serialize};

/// Namespace tag for chain metadata (`head`, `chain_id`).
pub const PREFIX_META: u8 = 0x00;
/// Namespace tag for indexed blocks keyed by 8-byte big-endian height.
pub const PREFIX_BLOCKS_BY_HEIGHT: u8 = 0x01;
/// Namespace tag mapping 32-byte block hash directly to serialized [`IndexedBlock`] (1-RTT lookup).
pub const PREFIX_BLOCKS_BY_HASH: u8 = 0x02;
/// Namespace tag for indexed transactions keyed by 32-byte tx hash.
pub const PREFIX_TXS_BY_HASH: u8 = 0x03;
/// Namespace tag for indexed receipts keyed by 32-byte tx hash.
pub const PREFIX_RECEIPTS_BY_TX_HASH: u8 = 0x04;
/// Namespace tag for latest account records keyed by 20-byte address.
pub const PREFIX_ACCOUNTS: u8 = 0x05;
/// Namespace tag for latest storage slots keyed by `addr(20B) || slot(32B BE)`.
pub const PREFIX_STORAGE: u8 = 0x06;
/// Namespace tag for immutable contract bytecode keyed by 32-byte keccak hash.
pub const PREFIX_CODE: u8 = 0x07;
/// Namespace tag for event logs keyed by `height(8B) || tx_idx(4B) || log_idx(4B)`.
pub const PREFIX_LOGS: u8 = 0x08;

/// Logical key for the latest indexed block height under [`PREFIX_META`].
pub const META_HEAD_KEY: &[u8] = b"head";
/// Logical key for the chain ID under [`PREFIX_META`].
pub const META_CHAIN_ID_KEY: &[u8] = b"chain_id";

/// Pre-constructed [`PrefixedStoreClient`] views for all 9 Exoware namespaces.
#[derive(Clone)]
pub struct ExowareNamespaces {
    pub meta: PrefixedStoreClient,
    pub blocks: PrefixedStoreClient,
    pub blocks_by_hash: PrefixedStoreClient,
    pub txs: PrefixedStoreClient,
    pub receipts: PrefixedStoreClient,
    pub accounts: PrefixedStoreClient,
    pub storage: PrefixedStoreClient,
    pub code: PrefixedStoreClient,
    pub logs: PrefixedStoreClient,
}

impl ExowareNamespaces {
    /// Constructs all prefixed namespace views from a single [`StoreClient`].
    pub fn new(client: &StoreClient) -> Self {
        let prefix = |tag: u8| {
            client.prefixed(
                StoreKeyPrefix::new(Bytes::copy_from_slice(&[tag]))
                    .expect("1-byte prefix is valid"),
            )
        };
        Self {
            meta: prefix(PREFIX_META),
            blocks: prefix(PREFIX_BLOCKS_BY_HEIGHT),
            blocks_by_hash: prefix(PREFIX_BLOCKS_BY_HASH),
            txs: prefix(PREFIX_TXS_BY_HASH),
            receipts: prefix(PREFIX_RECEIPTS_BY_TX_HASH),
            accounts: prefix(PREFIX_ACCOUNTS),
            storage: prefix(PREFIX_STORAGE),
            code: prefix(PREFIX_CODE),
            logs: prefix(PREFIX_LOGS),
        }
    }
}

/// Converts an arbitrary digest slice (32 bytes for SHA-256 / BLAKE3) into a [`B256`].
pub fn digest_to_b256(bytes: &[u8]) -> B256 {
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[..len].copy_from_slice(&bytes[..len]);
    B256::from(out)
}

/// Encodes a block height as an 8-byte big-endian Exoware key.
pub fn height_key(height: u64) -> Key {
    Bytes::copy_from_slice(&height.to_be_bytes())
}

/// Encodes a 32-byte hash as an Exoware key.
pub fn hash_key(hash: B256) -> Key {
    Bytes::copy_from_slice(hash.as_slice())
}

/// Encodes a 20-byte account address as an Exoware key.
pub fn account_key(address: Address) -> Key {
    Bytes::copy_from_slice(address.as_slice())
}

/// Encodes `(address, slot)` as a 52-byte big-endian Exoware key.
pub fn storage_key(address: Address, slot: U256) -> Key {
    let mut buf = BytesMut::with_capacity(52);
    buf.extend_from_slice(address.as_slice());
    buf.extend_from_slice(&slot.to_be_bytes::<32>());
    buf.freeze()
}

/// Encodes `(height, tx_index, log_index)` as a 16-byte sortable Exoware key.
pub fn log_key(height: u64, tx_index: u32, log_index: u32) -> Key {
    let mut buf = BytesMut::with_capacity(16);
    buf.extend_from_slice(&height.to_be_bytes());
    buf.extend_from_slice(&tx_index.to_be_bytes());
    buf.extend_from_slice(&log_index.to_be_bytes());
    buf.freeze()
}

/// Encodes an [`AccountRecord`] for Exoware storage (empty bytes for deletion).
pub fn encode_account_value(record: Option<&AccountRecord>) -> Bytes {
    use commonware_codec::Encode as _;
    record.map_or_else(Bytes::new, |acc| acc.encode())
}

/// Decodes an [`AccountRecord`] from Exoware bytes (empty bytes mean deleted/absent).
pub fn decode_account_value(bytes: &[u8]) -> Option<AccountRecord> {
    use commonware_codec::DecodeExt as _;
    if bytes.is_empty() {
        return None;
    }
    AccountRecord::decode(commonware_codec::Copying(bytes)).ok()
}

/// Denormalized block record persisted in Exoware and served by the standalone JSON-RPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedBlock {
    pub height: u64,
    pub epoch: u64,
    pub hash: B256,
    pub parent_hash: B256,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub base_fee: u128,
    pub beneficiary: Address,
    pub accounts_root: B256,
    pub storage_root: B256,
    pub txs_root: B256,
    pub receipts_root: B256,
    #[serde(default)]
    pub logs_bloom: alloy_primitives::Bloom,
    pub tx_hashes: Vec<B256>,
}

/// Serializable access-list entry stored on [`IndexedTx`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAccessEntry {
    pub address: Address,
    pub storage_keys: Vec<B256>,
    pub writable: bool,
}

impl From<&AccessListEntry> for IndexedAccessEntry {
    fn from(entry: &AccessListEntry) -> Self {
        Self {
            address: entry.address,
            storage_keys: entry
                .storage_keys
                .iter()
                .map(|(s, _mode)| B256::from(s.to_be_bytes()))
                .collect(),
            writable: entry.account_mode == AccessMode::Write,
        }
    }
}

/// Denormalized transaction record stored in Exoware.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedTx {
    pub hash: B256,
    pub block_height: u64,
    pub block_hash: B256,
    pub tx_index: u64,
    pub chain_id: u64,
    pub from: Address,
    pub to: Option<Address>,
    pub nonce: u64,
    pub value: U256,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub input: AlloyBytes,
    pub access_list: Vec<IndexedAccessEntry>,
}

/// Denormalized event log stored both inside [`IndexedReceipt`] and under [`PREFIX_LOGS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedLog {
    pub block_height: u64,
    pub block_hash: B256,
    pub tx_hash: B256,
    pub tx_index: u64,
    pub log_index: u64,
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: AlloyBytes,
}

/// Denormalized execution receipt stored in Exoware.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedReceipt {
    pub tx_hash: B256,
    pub block_height: u64,
    pub block_hash: B256,
    pub tx_index: u64,
    pub from: Address,
    pub to: Option<Address>,
    pub contract_address: Option<Address>,
    pub success: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub effective_gas_price: u128,
    pub logs: Vec<IndexedLog>,
}

impl IndexedReceipt {
    /// Converts an execution [`Receipt`] and its block context into an [`IndexedReceipt`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_receipt<D: commonware_cryptography::Digest>(
        receipt: &Receipt<D>,
        block_height: u64,
        block_hash: B256,
        tx_index: u64,
        from: Address,
        to: Option<Address>,
        effective_gas_price: u128,
        starting_log_index: u64,
    ) -> Self {
        let tx_hash = digest_to_b256(receipt.tx_hash.as_ref());
        let logs = receipt
            .logs
            .iter()
            .enumerate()
            .map(|(idx, log)| IndexedLog {
                block_height,
                block_hash,
                tx_hash,
                tx_index,
                log_index: starting_log_index + idx as u64,
                address: log.address,
                topics: log.topics.clone(),
                data: AlloyBytes::copy_from_slice(&log.data),
            })
            .collect();
        Self {
            tx_hash,
            block_height,
            block_hash,
            tx_index,
            from,
            to,
            contract_address: receipt.contract_address,
            success: receipt.status == ReceiptStatus::Success,
            gas_used: receipt.gas_used,
            cumulative_gas_used: receipt.cumulative_gas_used,
            effective_gas_price,
            logs,
        }
    }
}

#[inline]
fn read_fixed<const N: usize>(buf: &mut impl Buf) -> Result<[u8; N], CodecError> {
    if buf.remaining() < N {
        return Err(CodecError::EndOfBuffer);
    }
    let mut arr = [0u8; N];
    buf.copy_to_slice(&mut arr);
    Ok(arr)
}

#[inline]
fn read_len_bounded(buf: &mut impl Buf, max: usize) -> Result<usize, CodecError> {
    let raw: u32 = UInt::<u32>::read(buf)?.into();
    let len = raw as usize;
    if len > max {
        return Err(CodecError::InvalidLength(len));
    }
    Ok(len)
}

#[inline]
fn write_opt_addr(addr: Option<Address>, buf: &mut impl BufMut) {
    match addr {
        Some(a) => {
            buf.put_u8(1);
            buf.put_slice(a.as_slice());
        }
        None => buf.put_u8(0),
    }
}

#[inline]
const fn opt_addr_size(addr: Option<Address>) -> usize {
    if addr.is_some() { 21 } else { 1 }
}

#[inline]
fn read_opt_addr(buf: &mut impl Buf) -> Result<Option<Address>, CodecError> {
    let tag = u8::read(buf)?;
    match tag {
        0 => Ok(None),
        1 => Ok(Some(Address::from(read_fixed::<20>(buf)?))),
        _ => Err(CodecError::InvalidEnum(tag)),
    }
}

impl Write for IndexedAccessEntry {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.address.as_slice());
        buf.put_u8(u8::from(self.writable));
        UInt(self.storage_keys.len() as u32).write(buf);
        for key in &self.storage_keys {
            buf.put_slice(key.as_slice());
        }
    }
}

impl EncodeSize for IndexedAccessEntry {
    fn encode_size(&self) -> usize {
        20 + 1 + UInt(self.storage_keys.len() as u32).encode_size() + self.storage_keys.len() * 32
    }
}

impl Read for IndexedAccessEntry {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let address = Address::from(read_fixed::<20>(buf)?);
        let writable = match u8::read(buf)? {
            0 => false,
            1 => true,
            tag => return Err(CodecError::InvalidEnum(tag)),
        };
        let len = read_len_bounded(buf, MAX_ACCESS_LIST_STORAGE_KEYS)?;
        let mut storage_keys = Vec::with_capacity(len);
        for _ in 0..len {
            storage_keys.push(B256::from(read_fixed::<32>(buf)?));
        }
        Ok(Self {
            address,
            storage_keys,
            writable,
        })
    }
}

impl Write for IndexedBlock {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_u64(self.height);
        buf.put_u64(self.epoch);
        buf.put_slice(self.hash.as_slice());
        buf.put_slice(self.parent_hash.as_slice());
        buf.put_u64(self.timestamp);
        buf.put_u64(self.gas_limit);
        buf.put_u64(self.gas_used);
        buf.put_u128(self.base_fee);
        buf.put_slice(self.beneficiary.as_slice());
        buf.put_slice(self.accounts_root.as_slice());
        buf.put_slice(self.storage_root.as_slice());
        buf.put_slice(self.txs_root.as_slice());
        buf.put_slice(self.receipts_root.as_slice());
        buf.put_slice(self.logs_bloom.as_slice());
        UInt(self.tx_hashes.len() as u32).write(buf);
        for h in &self.tx_hashes {
            buf.put_slice(h.as_slice());
        }
    }
}

impl EncodeSize for IndexedBlock {
    fn encode_size(&self) -> usize {
        8 + 8
            + 32
            + 32
            + 8
            + 8
            + 8
            + 16
            + 20
            + 32 * 4
            + 256
            + UInt(self.tx_hashes.len() as u32).encode_size()
            + self.tx_hashes.len() * 32
    }
}

impl Read for IndexedBlock {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let height = u64::read(buf)?;
        let epoch = u64::read(buf)?;
        let hash = B256::from(read_fixed::<32>(buf)?);
        let parent_hash = B256::from(read_fixed::<32>(buf)?);
        let timestamp = u64::read(buf)?;
        let gas_limit = u64::read(buf)?;
        let gas_used = u64::read(buf)?;
        let base_fee = u128::read(buf)?;
        let beneficiary = Address::from(read_fixed::<20>(buf)?);
        let accounts_root = B256::from(read_fixed::<32>(buf)?);
        let storage_root = B256::from(read_fixed::<32>(buf)?);
        let txs_root = B256::from(read_fixed::<32>(buf)?);
        let receipts_root = B256::from(read_fixed::<32>(buf)?);
        let logs_bloom = Bloom::from(read_fixed::<256>(buf)?);
        let tx_len = read_len_bounded(buf, MAX_BLOCK_TXS.saturating_mul(2))?;
        let mut tx_hashes = Vec::with_capacity(tx_len);
        for _ in 0..tx_len {
            tx_hashes.push(B256::from(read_fixed::<32>(buf)?));
        }
        Ok(Self {
            height,
            epoch,
            hash,
            parent_hash,
            timestamp,
            gas_limit,
            gas_used,
            base_fee,
            beneficiary,
            accounts_root,
            storage_root,
            txs_root,
            receipts_root,
            logs_bloom,
            tx_hashes,
        })
    }
}

impl Write for IndexedTx {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.hash.as_slice());
        buf.put_u64(self.block_height);
        buf.put_slice(self.block_hash.as_slice());
        buf.put_u64(self.tx_index);
        buf.put_u64(self.chain_id);
        buf.put_slice(self.from.as_slice());
        write_opt_addr(self.to, buf);
        buf.put_u64(self.nonce);
        buf.put_slice(&self.value.to_be_bytes::<32>());
        buf.put_u64(self.gas_limit);
        buf.put_u128(self.max_fee_per_gas);
        buf.put_u128(self.max_priority_fee_per_gas);
        UInt(self.input.len() as u32).write(buf);
        buf.put_slice(self.input.as_ref());
        UInt(self.access_list.len() as u32).write(buf);
        for entry in &self.access_list {
            entry.write(buf);
        }
    }
}

impl EncodeSize for IndexedTx {
    fn encode_size(&self) -> usize {
        32 + 8
            + 32
            + 8
            + 8
            + 20
            + opt_addr_size(self.to)
            + 8
            + 32
            + 8
            + 16
            + 16
            + UInt(self.input.len() as u32).encode_size()
            + self.input.len()
            + UInt(self.access_list.len() as u32).encode_size()
            + self
                .access_list
                .iter()
                .map(EncodeSize::encode_size)
                .sum::<usize>()
    }
}

impl Read for IndexedTx {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let hash = B256::from(read_fixed::<32>(buf)?);
        let block_height = u64::read(buf)?;
        let block_hash = B256::from(read_fixed::<32>(buf)?);
        let tx_index = u64::read(buf)?;
        let chain_id = u64::read(buf)?;
        let from = Address::from(read_fixed::<20>(buf)?);
        let to = read_opt_addr(buf)?;
        let nonce = u64::read(buf)?;
        let value = U256::from_be_bytes(read_fixed::<32>(buf)?);
        let gas_limit = u64::read(buf)?;
        let max_fee_per_gas = u128::read(buf)?;
        let max_priority_fee_per_gas = u128::read(buf)?;
        let input_len = read_len_bounded(buf, MAX_TX_CALLDATA_SIZE)?;
        if buf.remaining() < input_len {
            return Err(CodecError::EndOfBuffer);
        }
        let mut input_vec = vec![0u8; input_len];
        buf.copy_to_slice(&mut input_vec);
        let al_len = read_len_bounded(buf, MAX_ACCESS_LIST_ACCOUNTS)?;
        let mut access_list = Vec::with_capacity(al_len);
        for _ in 0..al_len {
            access_list.push(IndexedAccessEntry::read(buf)?);
        }
        Ok(Self {
            hash,
            block_height,
            block_hash,
            tx_index,
            chain_id,
            from,
            to,
            nonce,
            value,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            input: AlloyBytes::from(input_vec),
            access_list,
        })
    }
}

impl Write for IndexedLog {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_u64(self.block_height);
        buf.put_slice(self.block_hash.as_slice());
        buf.put_slice(self.tx_hash.as_slice());
        buf.put_u64(self.tx_index);
        buf.put_u64(self.log_index);
        buf.put_slice(self.address.as_slice());
        UInt(self.topics.len() as u32).write(buf);
        for topic in &self.topics {
            buf.put_slice(topic.as_slice());
        }
        UInt(self.data.len() as u32).write(buf);
        buf.put_slice(self.data.as_ref());
    }
}

impl EncodeSize for IndexedLog {
    fn encode_size(&self) -> usize {
        8 + 32
            + 32
            + 8
            + 8
            + 20
            + UInt(self.topics.len() as u32).encode_size()
            + self.topics.len() * 32
            + UInt(self.data.len() as u32).encode_size()
            + self.data.len()
    }
}

impl Read for IndexedLog {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let block_height = u64::read(buf)?;
        let block_hash = B256::from(read_fixed::<32>(buf)?);
        let tx_hash = B256::from(read_fixed::<32>(buf)?);
        let tx_index = u64::read(buf)?;
        let log_index = u64::read(buf)?;
        let address = Address::from(read_fixed::<20>(buf)?);
        let topics_len = read_len_bounded(buf, MAX_LOG_TOPICS)?;
        let mut topics = Vec::with_capacity(topics_len);
        for _ in 0..topics_len {
            topics.push(B256::from(read_fixed::<32>(buf)?));
        }
        let data_len = read_len_bounded(buf, MAX_LOG_DATA_SIZE)?;
        if buf.remaining() < data_len {
            return Err(CodecError::EndOfBuffer);
        }
        let mut data_vec = vec![0u8; data_len];
        buf.copy_to_slice(&mut data_vec);
        Ok(Self {
            block_height,
            block_hash,
            tx_hash,
            tx_index,
            log_index,
            address,
            topics,
            data: AlloyBytes::from(data_vec),
        })
    }
}

impl Write for IndexedReceipt {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.tx_hash.as_slice());
        buf.put_u64(self.block_height);
        buf.put_slice(self.block_hash.as_slice());
        buf.put_u64(self.tx_index);
        buf.put_slice(self.from.as_slice());
        write_opt_addr(self.to, buf);
        write_opt_addr(self.contract_address, buf);
        buf.put_u8(u8::from(self.success));
        buf.put_u64(self.gas_used);
        buf.put_u64(self.cumulative_gas_used);
        buf.put_u128(self.effective_gas_price);
        UInt(self.logs.len() as u32).write(buf);
        for log in &self.logs {
            log.write(buf);
        }
    }
}

impl EncodeSize for IndexedReceipt {
    fn encode_size(&self) -> usize {
        32 + 8
            + 32
            + 8
            + 20
            + opt_addr_size(self.to)
            + opt_addr_size(self.contract_address)
            + 1
            + 8
            + 8
            + 16
            + UInt(self.logs.len() as u32).encode_size()
            + self.logs.iter().map(EncodeSize::encode_size).sum::<usize>()
    }
}

impl Read for IndexedReceipt {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let tx_hash = B256::from(read_fixed::<32>(buf)?);
        let block_height = u64::read(buf)?;
        let block_hash = B256::from(read_fixed::<32>(buf)?);
        let tx_index = u64::read(buf)?;
        let from = Address::from(read_fixed::<20>(buf)?);
        let to = read_opt_addr(buf)?;
        let contract_address = read_opt_addr(buf)?;
        let success = match u8::read(buf)? {
            0 => false,
            1 => true,
            tag => return Err(CodecError::InvalidEnum(tag)),
        };
        let gas_used = u64::read(buf)?;
        let cumulative_gas_used = u64::read(buf)?;
        let effective_gas_price = u128::read(buf)?;
        let logs_len = read_len_bounded(buf, MAX_RECEIPT_LOGS)?;
        let mut logs = Vec::with_capacity(logs_len);
        for _ in 0..logs_len {
            logs.push(IndexedLog::read(buf)?);
        }
        Ok(Self {
            tx_hash,
            block_height,
            block_hash,
            tx_index,
            from,
            to,
            contract_address,
            success,
            gas_used,
            cumulative_gas_used,
            effective_gas_price,
            logs,
        })
    }
}

/// Encodes any indexed record to compact binary bytes for Exoware storage.
#[inline]
pub fn encode_indexed<T: Write + EncodeSize>(value: &T) -> Bytes {
    value.encode()
}

/// Decodes a compact binary indexed record stored in Exoware.
#[inline]
pub fn decode_indexed<T: Read<Cfg = ()>>(bytes: &[u8]) -> Result<T, CodecError> {
    T::decode(Copying(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_keys_sort_by_height_tx_and_log_index() {
        let k1 = log_key(1, 0, 0);
        let k2 = log_key(1, 0, 1);
        let k3 = log_key(1, 1, 0);
        let k4 = log_key(2, 0, 0);
        assert!(k1 < k2);
        assert!(k2 < k3);
        assert!(k3 < k4);
    }

    #[test]
    fn account_value_round_trips_some_and_none() {
        let acc = AccountRecord::new_eoa(7, U256::from(999u64));
        let encoded = encode_account_value(Some(&acc));
        assert_eq!(decode_account_value(&encoded), Some(acc));
        assert_eq!(decode_account_value(&encode_account_value(None)), None);
    }

    #[test]
    fn indexed_records_binary_codec_round_trip() {
        let block = IndexedBlock {
            height: 42,
            epoch: 1,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            timestamp: 1_700_000_042,
            gas_limit: 300_000_000,
            gas_used: 26_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0xaa),
            accounts_root: B256::repeat_byte(0x21),
            storage_root: B256::repeat_byte(0x22),
            txs_root: B256::repeat_byte(0x23),
            receipts_root: B256::repeat_byte(0x24),
            logs_bloom: Bloom::repeat_byte(0x55),
            tx_hashes: vec![B256::repeat_byte(0x31), B256::repeat_byte(0x32)],
        };
        assert_eq!(
            decode_indexed::<IndexedBlock>(&encode_indexed(&block)).unwrap(),
            block
        );

        let tx = IndexedTx {
            hash: B256::repeat_byte(0x31),
            block_height: 42,
            block_hash: block.hash,
            tx_index: 0,
            chain_id: 13370,
            from: Address::repeat_byte(0xbb),
            to: Some(Address::repeat_byte(0xcc)),
            nonce: 9,
            value: U256::from(123_456u64),
            gas_limit: 55_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 0,
            input: AlloyBytes::from_static(b"abcd"),
            access_list: vec![IndexedAccessEntry {
                address: Address::repeat_byte(0xcc),
                storage_keys: vec![B256::repeat_byte(0x01)],
                writable: true,
            }],
        };
        assert_eq!(
            decode_indexed::<IndexedTx>(&encode_indexed(&tx)).unwrap(),
            tx
        );

        let log = IndexedLog {
            block_height: 42,
            block_hash: block.hash,
            tx_hash: tx.hash,
            tx_index: 0,
            log_index: 3,
            address: Address::repeat_byte(0xcc),
            topics: vec![B256::repeat_byte(0xee)],
            data: AlloyBytes::from_static(&[1, 2, 3, 4]),
        };
        assert_eq!(
            decode_indexed::<IndexedLog>(&encode_indexed(&log)).unwrap(),
            log
        );

        let receipt = IndexedReceipt {
            tx_hash: tx.hash,
            block_height: 42,
            block_hash: block.hash,
            tx_index: 0,
            from: tx.from,
            to: tx.to,
            contract_address: None,
            success: true,
            gas_used: 55_000,
            cumulative_gas_used: 55_000,
            effective_gas_price: 2_000_000_000,
            logs: vec![log],
        };
        assert_eq!(
            decode_indexed::<IndexedReceipt>(&encode_indexed(&receipt)).unwrap(),
            receipt
        );
    }
}

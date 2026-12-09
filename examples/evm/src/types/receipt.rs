//! Transaction execution receipts and event log records.

use crate::types::{MAX_LOG_DATA_SIZE, MAX_LOG_TOPICS, MAX_RECEIPT_LOGS};
use alloy_primitives::{Address, B256, Bytes, Log};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::Hasher;

/// Outcome status of an executed transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptStatus {
    /// Execution reverted or halted inside the EVM.
    Failure = 0,
    /// Execution succeeded.
    Success = 1,
}

impl ReceiptStatus {
    /// Returns whether execution succeeded.
    #[inline]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

impl FixedSize for ReceiptStatus {
    const SIZE: usize = u8::SIZE;
}

impl Write for ReceiptStatus {
    fn write(&self, buf: &mut impl BufMut) {
        (*self as u8).write(buf);
    }
}

impl Read for ReceiptStatus {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Failure),
            1 => Ok(Self::Success),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

/// Deterministic, codec-serializable EVM event log emitted by a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// Emitting contract address.
    pub address: Address,
    /// Up to 4 indexed 32-byte topics.
    pub topics: Vec<B256>,
    /// Unindexed ABI-encoded event payload.
    pub data: Bytes,
}

impl From<&Log> for LogRecord {
    fn from(log: &Log) -> Self {
        Self {
            address: log.address,
            topics: log.data.topics().to_vec(),
            data: log.data.data.clone(),
        }
    }
}

impl Write for LogRecord {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.address.as_slice());
        commonware_codec::varint::UInt(self.topics.len() as u64).write(buf);
        for topic in &self.topics {
            buf.put_slice(topic.as_slice());
        }
        commonware_codec::varint::UInt(self.data.len() as u64).write(buf);
        buf.put_slice(self.data.as_ref());
    }
}

impl EncodeSize for LogRecord {
    fn encode_size(&self) -> usize {
        let topics_len = commonware_codec::varint::UInt(self.topics.len() as u64).encode_size()
            + self.topics.len() * 32;
        let data_len =
            commonware_codec::varint::UInt(self.data.len() as u64).encode_size() + self.data.len();
        20 + topics_len + data_len
    }
}

impl Read for LogRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let addr_bytes = <[u8; 20]>::read(buf)?;
        let raw_topics = Vec::<[u8; 32]>::read_cfg(buf, &(RangeCfg::from(0..=MAX_LOG_TOPICS), ()))?;
        let data = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(0..=MAX_LOG_DATA_SIZE), ()))?;
        Ok(Self {
            address: Address::from(addr_bytes),
            topics: raw_topics.into_iter().map(B256::from).collect(),
            data: Bytes::from(data),
        })
    }
}

/// Execution receipt for a single transaction inside a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt<D: commonware_cryptography::Digest> {
    /// Hash of the executed transaction.
    pub tx_hash: D,
    /// Transaction index within the block.
    pub tx_index: u32,
    /// Execution status (success vs revert/halt).
    pub status: ReceiptStatus,
    /// Gas used by this transaction alone.
    pub gas_used: u64,
    /// Cumulative gas used in the block up to and including this transaction.
    pub cumulative_gas_used: u64,
    /// Effective gas price paid (in wei).
    pub effective_gas_price: u128,
    /// Sender address.
    pub from: Address,
    /// Call target address, if any.
    pub to: Option<Address>,
    /// Newly deployed contract address for successful `CREATE` transactions.
    pub contract_address: Option<Address>,
    /// Event logs emitted during execution.
    pub logs: Vec<LogRecord>,
}

impl<D: commonware_cryptography::Digest> Write for Receipt<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.tx_hash.write(buf);
        self.tx_index.write(buf);
        self.status.write(buf);
        self.gas_used.write(buf);
        self.cumulative_gas_used.write(buf);
        self.effective_gas_price.write(buf);
        buf.put_slice(self.from.as_slice());
        self.to.map(Address::into_array).write(buf);
        self.contract_address.map(Address::into_array).write(buf);
        self.logs.write(buf);
    }
}

impl<D: commonware_cryptography::Digest> EncodeSize for Receipt<D> {
    fn encode_size(&self) -> usize {
        self.tx_hash.encode_size()
            + u32::SIZE
            + ReceiptStatus::SIZE
            + u64::SIZE
            + u64::SIZE
            + u128::SIZE
            + 20
            + self.to.map(Address::into_array).encode_size()
            + self.contract_address.map(Address::into_array).encode_size()
            + self.logs.encode_size()
    }
}

impl<D: commonware_cryptography::Digest> Read for Receipt<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let tx_hash = D::read(buf)?;
        let tx_index = u32::read(buf)?;
        let status = ReceiptStatus::read(buf)?;
        let gas_used = u64::read(buf)?;
        let cumulative_gas_used = u64::read(buf)?;
        let effective_gas_price = u128::read(buf)?;
        let from_bytes = <[u8; 20]>::read(buf)?;
        let to = Option::<[u8; 20]>::read(buf)?.map(Address::from);
        let contract_address = Option::<[u8; 20]>::read(buf)?.map(Address::from);
        let logs = Vec::<LogRecord>::read_cfg(buf, &(RangeCfg::from(0..=MAX_RECEIPT_LOGS), ()))?;
        Ok(Self {
            tx_hash,
            tx_index,
            status,
            gas_used,
            cumulative_gas_used,
            effective_gas_price,
            from: Address::from(from_bytes),
            to,
            contract_address,
            logs,
        })
    }
}

/// Computes a deterministic commitment over an ordered slice of receipts.
pub fn receipts_root<H: Hasher>(receipts: &[Receipt<H::Digest>]) -> H::Digest {
    let mut hasher = H::default();
    hasher.update(&(receipts.len() as u64).to_be_bytes());
    let mut scratch = Vec::with_capacity(256);
    for receipt in receipts {
        scratch.clear();
        receipt.write(&mut scratch);
        let digest = H::hash(&[scratch.as_slice()]);
        hasher.update(digest.as_ref());
    }
    hasher.finalize().1
}

/// Computes the exact same [`receipts_root`] commitment using `strategy` to
/// encode and hash receipt chunks in parallel with a single reusable buffer per chunk.
#[inline]
fn fold_receipt_digests<H: Hasher, S: commonware_parallel::Strategy>(
    strategy: &S,
    total_len: usize,
    chunk_digests: Vec<Vec<H::Digest>>,
) -> H::Digest {
    let digest_len = <H::Digest as commonware_codec::FixedSize>::SIZE;
    let mut flat = Vec::with_capacity(8 + total_len.saturating_mul(digest_len));
    flat.extend_from_slice(&(total_len as u64).to_be_bytes());
    for group in chunk_digests {
        for digest in group {
            flat.extend_from_slice(digest.as_ref());
        }
    }
    H::hash_across(&[flat.as_slice()], strategy)
}

pub fn receipts_root_parallel<H: Hasher, S: commonware_parallel::Strategy>(
    strategy: &S,
    receipts: &[Receipt<H::Digest>],
) -> H::Digest {
    if receipts.len() <= 64 {
        return receipts_root::<H>(receipts);
    }
    let chunk_size = receipts.len().div_ceil(24).max(32);
    let chunks: Vec<&[Receipt<H::Digest>]> = receipts.chunks(chunk_size).collect();
    let chunk_digests: Vec<Vec<H::Digest>> = strategy.map_collect_vec(&chunks, |chunk| {
        let mut scratch = Vec::with_capacity(256 * 16);
        let mut out = Vec::with_capacity(chunk.len());
        let mut ranges = [(0usize, 0usize); 16];
        let mut off = 0usize;
        while off < chunk.len() {
            let take = (chunk.len() - off).min(16);
            scratch.clear();
            for j in 0..take {
                let start = scratch.len();
                chunk[off + j].write(&mut scratch);
                ranges[j] = (start, scratch.len());
            }
            let mut slices: [&[u8]; 16] = [&[]; 16];
            for j in 0..take {
                let (s, e) = ranges[j];
                slices[j] = &scratch[s..e];
            }
            out.extend(H::hash_many(&slices[..take], &commonware_parallel::Sequential));
            off += take;
        }
        out
    });
    fold_receipt_digests::<H, S>(strategy, receipts.len(), chunk_digests)
}

/// Compact zero-drop receipt metadata for pure-EOA transfers on primary
/// validators (where full receipts with empty log vectors are not retained).
#[derive(Clone, Copy, Debug)]
pub struct CompactEoaReceipt<D: commonware_cryptography::Digest> {
    pub tx_hash: D,
    pub tx_index: u32,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub effective_gas_price: u128,
    pub from: Address,
    pub to: Address,
}

impl<D: commonware_cryptography::Digest> CompactEoaReceipt<D> {
    #[inline]
    fn write_as_receipt(&self, buf: &mut Vec<u8>) {
        self.tx_hash.write(buf);
        self.tx_index.write(buf);
        ReceiptStatus::Success.write(buf);
        self.gas_used.write(buf);
        self.cumulative_gas_used.write(buf);
        self.effective_gas_price.write(buf);
        buf.put_slice(self.from.as_slice());
        Some(self.to.into_array()).write(buf);
        Option::<[u8; 20]>::None.write(buf);
        0u8.write(buf); // empty Vec<LogRecord> varint length = 0
    }
}

/// Computes the exact same [`receipts_root`] commitment directly from
/// [`CompactEoaReceipt`] slices in parallel without allocating full receipts.
pub fn receipts_root_compact_eoa_parallel<H: Hasher, S: commonware_parallel::Strategy>(
    strategy: &S,
    receipts: &[CompactEoaReceipt<H::Digest>],
) -> H::Digest {
    if receipts.len() <= 64 {
        let mut hasher = H::default();
        hasher.update(&(receipts.len() as u64).to_be_bytes());
        let mut scratch = Vec::with_capacity(128);
        for r in receipts {
            scratch.clear();
            r.write_as_receipt(&mut scratch);
            let digest = H::hash(&[scratch.as_slice()]);
            hasher.update(digest.as_ref());
        }
        return hasher.finalize().1;
    }
    let chunk_size = receipts.len().div_ceil(24).max(64);
    let chunks: Vec<&[CompactEoaReceipt<H::Digest>]> = receipts.chunks(chunk_size).collect();
    let chunk_digests: Vec<Vec<H::Digest>> = strategy.map_collect_vec(&chunks, |chunk| {
        let mut scratch = Vec::with_capacity(128 * 16);
        let mut out = Vec::with_capacity(chunk.len());
        let mut ranges = [(0usize, 0usize); 16];
        let mut off = 0usize;
        while off < chunk.len() {
            let take = (chunk.len() - off).min(16);
            scratch.clear();
            for j in 0..take {
                let start = scratch.len();
                chunk[off + j].write_as_receipt(&mut scratch);
                ranges[j] = (start, scratch.len());
            }
            let mut slices: [&[u8]; 16] = [&[]; 16];
            for j in 0..take {
                let (s, e) = ranges[j];
                slices[j] = &scratch[s..e];
            }
            out.extend(H::hash_many(&slices[..take], &commonware_parallel::Sequential));
            off += take;
        }
        out
    });
    fold_receipt_digests::<H, S>(strategy, receipts.len(), chunk_digests)
}

/// Computes the exact same [`receipts_root`] commitment directly from chunked
/// [`CompactEoaReceipt`] slices paired with each chunk's `(base_tx_index, base_cum_gas)`,
/// avoiding flat vector concatenation and serial fixup on fast-EOA blocks.
/// Chunk of compact EOA receipts paired with its `(base_tx_index, base_cum_gas)` offsets.
pub type CompactEoaReceiptChunk<D> = (u32, u64, Vec<CompactEoaReceipt<D>>);

pub fn receipts_root_compact_eoa_chunks_parallel<H: Hasher, S: commonware_parallel::Strategy>(
    strategy: &S,
    chunks: &[CompactEoaReceiptChunk<H::Digest>],
    total_len: usize,
) -> H::Digest {
    if total_len <= 64 {
        let mut hasher = H::default();
        hasher.update(&(total_len as u64).to_be_bytes());
        let mut scratch = Vec::with_capacity(128);
        for (base_tx_idx, base_cum_gas, chunk) in chunks {
            for (local_i, r) in chunk.iter().enumerate() {
                let mut adj = *r;
                adj.tx_index = base_tx_idx + local_i as u32;
                adj.cumulative_gas_used += base_cum_gas;
                scratch.clear();
                adj.write_as_receipt(&mut scratch);
                let digest = H::hash(&[scratch.as_slice()]);
                hasher.update(digest.as_ref());
            }
        }
        return hasher.finalize().1;
    }
    let chunk_digests: Vec<Vec<H::Digest>> =
        strategy.map_collect_vec(chunks, |(base_tx_idx, base_cum_gas, chunk)| {
            let mut scratch = Vec::with_capacity(128 * 16);
            let mut out = Vec::with_capacity(chunk.len());
            let mut ranges = [(0usize, 0usize); 16];
            let mut off = 0usize;
            while off < chunk.len() {
                let take = (chunk.len() - off).min(16);
                scratch.clear();
                for j in 0..take {
                    let mut adj = chunk[off + j];
                    adj.tx_index = base_tx_idx + (off + j) as u32;
                    adj.cumulative_gas_used += base_cum_gas;
                    let start = scratch.len();
                    adj.write_as_receipt(&mut scratch);
                    ranges[j] = (start, scratch.len());
                }
                let mut slices: [&[u8]; 16] = [&[]; 16];
                for j in 0..take {
                    let (s, e) = ranges[j];
                    slices[j] = &scratch[s..e];
                }
                out.extend(H::hash_many(&slices[..take], &commonware_parallel::Sequential));
                off += take;
            }
            out
        });
    fold_receipt_digests::<H, S>(strategy, total_len, chunk_digests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::{Sha256, sha256};

    #[test]
    fn receipt_codec_roundtrip() {
        let receipt = Receipt {
            tx_hash: Sha256::hash(&[b"tx-1"]),
            tx_index: 0,
            status: ReceiptStatus::Success,
            gas_used: 21_000,
            cumulative_gas_used: 21_000,
            effective_gas_price: 1_000_000_000,
            from: Address::repeat_byte(0x11),
            to: Some(Address::repeat_byte(0x22)),
            contract_address: None,
            logs: vec![LogRecord {
                address: Address::repeat_byte(0x22),
                topics: vec![B256::repeat_byte(0xaa)],
                data: Bytes::from_static(&[1, 2, 3, 4]),
            }],
        };
        let encoded = receipt.encode();
        let decoded = Receipt::<sha256::Digest>::decode(encoded).expect("decode receipt");
        assert_eq!(decoded, receipt);
        assert_ne!(
            receipts_root::<Sha256>(&[decoded]),
            receipts_root::<Sha256>(&[])
        );
    }

    #[test]
    fn compact_eoa_receipts_root_matches_full_receipts_root_bit_for_bit() {
        let mut full = Vec::with_capacity(128);
        let mut compact = Vec::with_capacity(128);
        let mut cum = 0u64;
        for i in 0..128u32 {
            let gas = 23_400 + (i as u64 % 3) * 2_400;
            cum += gas;
            let tx_hash = Sha256::hash(&[&i.to_be_bytes()]);
            let from = Address::repeat_byte((i % 200) as u8 + 1);
            let to = Address::repeat_byte(((i + 50) % 200) as u8 + 1);
            full.push(Receipt {
                tx_hash,
                tx_index: i,
                status: ReceiptStatus::Success,
                gas_used: gas,
                cumulative_gas_used: cum,
                effective_gas_price: 1_000_000_000,
                from,
                to: Some(to),
                contract_address: None,
                logs: Vec::new(),
            });
            compact.push(CompactEoaReceipt {
                tx_hash,
                tx_index: i,
                gas_used: gas,
                cumulative_gas_used: cum,
                effective_gas_price: 1_000_000_000,
                from,
                to,
            });
        }
        let expected_root =
            receipts_root_parallel::<Sha256, _>(&commonware_parallel::Sequential, &full);
        assert_eq!(
            expected_root,
            receipts_root_compact_eoa_parallel::<Sha256, _>(
                &commonware_parallel::Sequential,
                &compact
            ),
        );
        // Also verify chunked parallel root matches with per-chunk relative offsets.
        let mut chunks = Vec::new();
        let mut base_idx = 0u32;
        let mut base_cum = 0u64;
        for slice in compact.chunks(32) {
            let mut local_cum = 0u64;
            let rel: Vec<_> = slice
                .iter()
                .map(|r| {
                    local_cum += r.gas_used;
                    CompactEoaReceipt {
                        tx_index: 0,
                        cumulative_gas_used: local_cum,
                        ..*r
                    }
                })
                .collect();
            chunks.push((base_idx, base_cum, rel));
            base_idx += slice.len() as u32;
            base_cum += local_cum;
        }
        assert_eq!(
            expected_root,
            receipts_root_compact_eoa_chunks_parallel::<Sha256, _>(
                &commonware_parallel::Sequential,
                &chunks,
                compact.len(),
            ),
        );
    }
}

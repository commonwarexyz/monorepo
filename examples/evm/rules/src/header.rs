//! Consensus-committed Osaka `alloy_consensus::Header` projection and Merkle root helpers.
//!
//! All fields follow strict Ethereum Osaka RLP ordering so `header.hash_slow()` survives RLP
//! round-trip validation in `exoware-evm` (`PreparedBlock::ethereum` and `HeaderRecord::read_cfg`).

use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, Header};
use alloy_primitives::{Address, B64, B256, Bloom, Bytes, U256, b256, keccak256};

/// Canonical EIP-4895 empty withdrawals trie root (`keccak256(rlp([]))`).
pub const EMPTY_WITHDRAWALS_ROOT: B256 = alloy_consensus::constants::EMPTY_WITHDRAWALS;

/// Canonical EIP-7685 empty execution requests hash (`sha256("")`).
pub const EMPTY_REQUESTS_HASH: B256 =
    b256!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

/// Domain separator for combining the 3-QMDB roots into `header.state_root`.
const STATE_ROOT_DOMAIN: &[u8] = b"_COMMONWARE_EVM_STATE_ROOT_V1";

/// Current `extra_data` format version.
pub const EXTRA_DATA_VERSION: u8 = 0x01;

/// Encoded byte length of [`ExtraData`]: `version (1) || epoch (8) || view (8)`.
pub const EXTRA_DATA_LEN: usize = 17;

/// Error decoding [`ExtraData`] from `header.extra_data`.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ExtraDataError {
    /// Unexpected byte length.
    #[error("invalid extra_data length: expected {EXTRA_DATA_LEN}, got {0}")]
    InvalidLength(usize),
    /// Unknown version byte.
    #[error("unsupported extra_data version: {0}")]
    UnsupportedVersion(u8),
}

/// Consensus epoch and view embedded deterministically inside `header.extra_data`.
///
/// Embedding `epoch` and `view` in `header.extra_data` guarantees that `exoware-evm`'s
/// `ExecutionRules::block_env(&header)` reconstructs the exact epoch for `IValidatorManager`
/// during historical replay and tracing without any side channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtraData {
    /// Consensus epoch number.
    pub epoch: u64,
    /// Simplex consensus view number.
    pub view: u64,
}

impl ExtraData {
    /// Creates a new [`ExtraData`] payload.
    pub const fn new(epoch: u64, view: u64) -> Self {
        Self { epoch, view }
    }

    /// Encodes `version (1B) || epoch (8B BE) || view (8B BE)`.
    pub fn encode(&self) -> Bytes {
        let mut buf = [0u8; EXTRA_DATA_LEN];
        buf[0] = EXTRA_DATA_VERSION;
        buf[1..9].copy_from_slice(&self.epoch.to_be_bytes());
        buf[9..17].copy_from_slice(&self.view.to_be_bytes());
        Bytes::copy_from_slice(&buf)
    }

    /// Decodes [`ExtraData`] from `header.extra_data`.
    pub fn decode(raw: &[u8]) -> Result<Self, ExtraDataError> {
        if raw.len() != EXTRA_DATA_LEN {
            return Err(ExtraDataError::InvalidLength(raw.len()));
        }
        if raw[0] != EXTRA_DATA_VERSION {
            return Err(ExtraDataError::UnsupportedVersion(raw[0]));
        }
        let mut epoch_bytes = [0u8; 8];
        let mut view_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&raw[1..9]);
        view_bytes.copy_from_slice(&raw[9..17]);
        Ok(Self {
            epoch: u64::from_be_bytes(epoch_bytes),
            view: u64::from_be_bytes(view_bytes),
        })
    }
}

/// Computes `header.state_root` as a domain-separated Keccak-256 commitment over the 3-QMDB roots.
///
/// Documented as an authenticated 3-QMDB commitment (not an Ethereum MPT root).
pub fn compute_state_root(accounts_root: B256, storage_root: B256, code_ops_root: B256) -> B256 {
    let mut buf = Vec::with_capacity(STATE_ROOT_DOMAIN.len() + 96);
    buf.extend_from_slice(STATE_ROOT_DOMAIN);
    buf.extend_from_slice(accounts_root.as_slice());
    buf.extend_from_slice(storage_root.as_slice());
    buf.extend_from_slice(code_ops_root.as_slice());
    keccak256(&buf)
}

/// Computes a deterministic Keccak-256 binary Merkle root over `leaves`.
///
/// Returns `EMPTY_ROOT_HASH` when `leaves` is empty.
pub fn compute_merkle_root(leaves: &[B256]) -> B256 {
    if leaves.is_empty() {
        return alloy_consensus::EMPTY_ROOT_HASH;
    }
    let mut level: Vec<B256> = leaves.to_vec();
    let mut pair = [0u8; 64];
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            pair[..32].copy_from_slice(chunk[0].as_slice());
            let right = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
            pair[32..].copy_from_slice(right.as_slice());
            next.push(keccak256(pair));
        }
        level = next;
    }
    level[0]
}

/// Inputs for constructing a canonical Osaka `alloy_consensus::Header`.
#[derive(Clone, Debug)]
pub struct OsakaHeaderInput {
    /// Parent block's `header.hash_slow()` (`B256::ZERO` for genesis).
    pub parent_hash: B256,
    /// Fee recipient / beneficiary address.
    pub beneficiary: Address,
    /// Combined 3-QMDB state commitment (`compute_state_root`).
    pub state_root: B256,
    /// Binary Merkle root of canonical transaction hashes.
    pub transactions_root: B256,
    /// Binary Merkle root of canonical receipts.
    pub receipts_root: B256,
    /// Exact Keccak-256 logs bloom (or `Bloom::ZERO` if no logs).
    pub logs_bloom: Bloom,
    /// Block height.
    pub number: u64,
    /// Block gas limit.
    pub gas_limit: u64,
    /// Cumulative block gas used.
    pub gas_used: u64,
    /// Block timestamp (Unix seconds).
    pub timestamp: u64,
    /// Block base fee per gas.
    pub base_fee_per_gas: u64,
    /// Consensus epoch and view embedded in `extra_data`.
    pub extra_data: ExtraData,
    /// Optional EIP-7928 Block Access List Keccak-256 hash (`keccak256(rlp(bal))`).
    pub block_access_list_hash: Option<B256>,
}

/// Builds a canonical Osaka `alloy_consensus::Header` whose optional fields appear in valid
/// fork order so it survives strict RLP round-trip checks in `exoware-evm`.
pub fn build_osaka_header(input: OsakaHeaderInput) -> Header {
    Header {
        parent_hash: input.parent_hash,
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        beneficiary: input.beneficiary,
        state_root: input.state_root,
        transactions_root: input.transactions_root,
        receipts_root: input.receipts_root,
        logs_bloom: input.logs_bloom,
        difficulty: U256::ZERO,
        number: input.number,
        gas_limit: input.gas_limit,
        gas_used: input.gas_used,
        timestamp: input.timestamp,
        extra_data: input.extra_data.encode(),
        // Never derive mix_hash from Simplex certificates (signer subsets differ per node).
        mix_hash: B256::ZERO,
        nonce: B64::ZERO,
        base_fee_per_gas: Some(input.base_fee_per_gas),
        withdrawals_root: Some(EMPTY_WITHDRAWALS_ROOT),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::ZERO),
        requests_hash: Some(EMPTY_REQUESTS_HASH),
        block_access_list_hash: input.block_access_list_hash,
        slot_number: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rlp::{Decodable as _, Encodable as _};

    #[test]
    fn extra_data_roundtrip() {
        let ed = ExtraData::new(42, 9_001);
        let bytes = ed.encode();
        assert_eq!(bytes.len(), EXTRA_DATA_LEN);
        assert_eq!(ExtraData::decode(&bytes).unwrap(), ed);
    }

    #[test]
    fn osaka_header_survives_rlp_roundtrip() {
        let header = build_osaka_header(OsakaHeaderInput {
            parent_hash: B256::ZERO,
            beneficiary: Address::ZERO,
            state_root: compute_state_root(B256::ZERO, B256::ZERO, B256::ZERO),
            transactions_root: compute_merkle_root(&[]),
            receipts_root: compute_merkle_root(&[]),
            logs_bloom: Bloom::ZERO,
            number: 0,
            gas_limit: 300_000_000,
            gas_used: 0,
            timestamp: 1_700_000_000,
            base_fee_per_gas: 1_000_000_000,
            extra_data: ExtraData::new(0, 0),
            block_access_list_hash: Some(B256::repeat_byte(0x77)),
        });
        let hash = header.hash_slow();
        let mut rlp = Vec::new();
        header.encode(&mut rlp);
        let mut slice = rlp.as_slice();
        let decoded = Header::decode(&mut slice).unwrap();
        assert!(slice.is_empty());
        assert_eq!(decoded, header);
        assert_eq!(decoded.hash_slow(), hash);
    }
}

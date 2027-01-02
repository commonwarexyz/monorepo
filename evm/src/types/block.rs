//! Consensus-committed `EvmBlock` implementing Commonware's `CertifiableBlock` and `BoundedBlock`.

use super::{EvmError, VotingCommitment};
use crate::types::shard::ShardHash;
use alloy_consensus::Header;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{B256, Bytes};
use alloy_rlp::{Decodable as _, Encodable as _};
use bytes::BufMut;
use commonware_codec::{
    EncodeSize, Error as CodecError, MaxEncodeSize as _, RangeCfg, Read, ReadExt as _, Write,
    varint::UInt,
};
use commonware_coding::Scheme as _;
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_consensus::{
    Block, BoundedBlock, CertifiableBlock, Heightable,
    simplex::{
        marshal::coding::types::{
            coding_config_for_participants, try_coding_config_for_participants,
        },
        types::Context,
    },
    types::{Height, coding::Commitment},
};
use commonware_cryptography::{Digest, Digestible, Hasher, keccak256};
use commonware_cryptography_keccak::Keccak256;
pub use commonware_evm_rules::evm::MAX_TX_BYTES;
use commonware_evm_rules::evm::{BASE_GAS, DATA_FLOOR_PER_BYTE};
use commonware_parallel::{Sequential, Strategy};
use commonware_storage::{merkle::mmr, qmdb::sync};
use commonware_utils::Array;

/// Maximum encoded Ethereum RLP header length.
pub const MAX_HEADER_RLP_BYTES: usize = 8_192;

/// Bounds for one gas budget. The wire decoder accepts up to the largest
/// installed budget. Execution checks the exact budget selected by the parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockLimits {
    gas: u64,
    transactions: usize,
    body: usize,
}

impl BlockLimits {
    /// Reject budgets whose variable payload cannot fit the network's length prefix.
    pub fn new(gas: u64) -> Result<Self, EvmError> {
        // The base gas covers more than the widest fixed envelope. All variable
        // data, including AA witnesses and lists, pays the byte floor.
        let transactions = gas / BASE_GAS;
        let body = gas / DATA_FLOOR_PER_BYTE;

        let framing = transactions * UInt::<u32>::MAX_ENCODE_SIZE as u64;
        if body + framing > u64::from(u32::MAX) {
            return Err(EvmError::Config(
                "block gas budget exceeds wire length".into(),
            ));
        }
        Ok(Self {
            gas,
            transactions: transactions as usize,
            body: body as usize,
        })
    }

    /// Count the RLP list and its codec length prefix against the same
    /// budget as the signed bytes.
    fn supplemental_size(keys: &AccessList) -> usize {
        let len = keys.length();
        UInt(len as u32).encode_size() + len
    }

    /// Reserve bytes before an ordered proposer commits a call. Charging each
    /// nonempty list separately covers the merged list even before deduplication.
    pub(crate) fn reserve(
        remaining: usize,
        raw: &Bytes,
        prior: &AccessList,
        added: &AccessList,
    ) -> Option<usize> {
        let left = remaining.checked_sub(raw.len())?;
        if !added.is_empty() {
            return left.checked_sub(Self::supplemental_size(added));
        }
        // Even a block with no additional reads carries a framed empty list.
        (!prior.is_empty() || left >= Self::supplemental_size(prior)).then_some(left)
    }

    /// Check in-memory blocks that bypass the wire decoder.
    pub(crate) fn fits<'a>(
        &self,
        txs: impl ExactSizeIterator<Item = &'a Bytes>,
        keys: &AccessList,
    ) -> bool {
        if txs.len() > self.transactions {
            return false;
        }
        let mut remaining = self.body;
        for tx in txs {
            if tx.is_empty() || tx.len() > remaining.min(MAX_TX_BYTES) {
                return false;
            }
            remaining -= tx.len();
        }
        Self::supplemental_size(keys) <= remaining && canonical(keys)
    }

    /// Gas available to user transactions.
    pub const fn gas(&self) -> u64 {
        self.gas
    }

    /// Maximum number of minimum-cost transactions.
    pub const fn transactions(&self) -> usize {
        self.transactions
    }

    /// Maximum bytes of signed envelopes and the framed supplemental list.
    pub const fn body(&self) -> usize {
        self.body
    }
}

// Signed lists keep their original order and duplicates. The proposer has
// exactly one encoding for the additional reads of a block.
fn canonical(keys: &AccessList) -> bool {
    keys.windows(2).all(|w| w[0].address < w[1].address)
        && keys
            .iter()
            .all(|item| item.storage_keys.windows(2).all(|w| w[0] < w[1]))
}

impl Default for BlockLimits {
    fn default() -> Self {
        Self::new(commonware_evm_rules::DEFAULT_BLOCK_GAS_LIMIT).expect("default gas budget fits")
    }
}

/// Determines what the parent field of a Simplex proposal commits to.
pub trait BlockFormat<P: Array>: Clone + std::fmt::Debug + Eq + Send + Sync + 'static {
    /// Smallest committee that can deliver a block in this format.
    const MIN_VALIDATORS: usize;

    /// Whether this many validators can distribute a proposal.
    fn supports(count: usize) -> bool {
        (Self::MIN_VALIDATORS..=u16::MAX as usize).contains(&count)
    }

    /// Payload signed by Simplex.
    type Commitment: Digest;

    /// Parent of height zero for this committee.
    fn genesis_parent(participants: usize) -> Self::Commitment;
}

/// Whole blocks commit directly to the digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Whole;

impl<P: Array> BlockFormat<P> for Whole {
    const MIN_VALIDATORS: usize = 1;
    type Commitment = keccak256::Digest;

    fn genesis_parent(_: usize) -> Self::Commitment {
        keccak256::Digest::EMPTY
    }
}

/// Coded blocks bind the digest, shard root, consensus context and shard counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coded;

/// Payload of a vote for an erasure-coded block.
pub type CodingCommitment<P> = Commitment<EvmBlock<P, Coded>, ReedSolomon<ShardHash>, Keccak256>;

impl<P: Array> BlockFormat<P> for Coded {
    const MIN_VALIDATORS: usize = commonware_evm_rules::staking::MIN_CODED_VALIDATORS;
    type Commitment = CodingCommitment<P>;

    fn supports(count: usize) -> bool {
        u16::try_from(count)
            .ok()
            .and_then(try_coding_config_for_participants)
            .is_some_and(|config| ReedSolomon::<ShardHash>::supports(&config))
    }

    fn genesis_parent(participants: usize) -> Self::Commitment {
        let zero = keccak256::Digest::EMPTY;
        let config =
            coding_config_for_participants(participants.try_into().expect("validated committee"));
        Commitment::from((zero, zero, zero, config))
    }
}

/// Simplex proposal for whole-block or coded delivery.
///
/// Validators recover senders from the signed envelopes and check the
/// transaction, receipt and state roots against their own execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmBlock<P: Array, C: BlockFormat<P>> {
    /// Simplex consensus context (round, leader, parent commitment).
    pub context: Context<C::Commitment, P>,
    /// Parent consensus digest (for `Block::parent`).
    pub parent: keccak256::Digest,
    /// Rules for the child, selected from this block's final state.
    pub next_fork: B256,
    /// WOTS+C committee certified for the next epoch, or epoch zero at genesis.
    pub voting_commitment: Option<VotingCommitment>,
    /// Canonical Osaka Ethereum header (`header.hash_slow()` is the Ethereum block hash).
    pub header: Header,
    /// Raw EIP-2718 encoded transactions.
    pub transactions: Vec<Bytes>,
    /// Additional accounts and storage keys for validators to load from the parent.
    /// These hints never enter the EVM's transaction warm set.
    pub supplemental: AccessList,
    /// Canonical root of `AccountsQmdb` after executing this block.
    pub accounts_root: keccak256::Digest,
    /// Canonical root of `StorageQmdb` after executing this block.
    pub storage_root: keccak256::Digest,
    /// Sync target for `AccountsQmdb`.
    pub accounts_target: sync::Target<mmr::Family, keccak256::Digest>,
    /// Sync target for `StorageQmdb`.
    pub storage_target: sync::Target<mmr::Family, keccak256::Digest>,
    /// Sync target for `CodeQmdb`.
    pub code_target: sync::Target<mmr::Family, keccak256::Digest>,
}

impl<P: Array, C: BlockFormat<P>> EvmBlock<P, C> {
    /// Returns the Ethereum block hash (`header.hash_slow()`).
    pub fn eth_hash(&self) -> B256 {
        self.header.hash_slow()
    }

    /// Returns the block height as `u64`.
    pub const fn number(&self) -> u64 {
        self.header.number
    }

    /// Encodes the Ethereum header via canonical RLP.
    fn header_rlp(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.header.encode(&mut out);
        out
    }

    // Only the transaction list differs between the wire and the digest preimage.
    fn write_body(&self, txs: &[impl AsRef<[u8]>], buf: &mut impl BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
        self.next_fork.0.write(buf);
        self.voting_commitment.write(buf);
        let header_rlp = self.header_rlp();
        header_rlp.as_slice().write(buf);

        UInt(txs.len() as u32).write(buf);
        for raw in txs {
            raw.as_ref().write(buf);
        }

        UInt(self.supplemental.length() as u32).write(buf);
        self.supplemental.encode(buf);
        self.accounts_root.write(buf);
        self.storage_root.write(buf);
        self.accounts_target.write(buf);
        self.storage_target.write(buf);
        self.code_target.write(buf);
    }
}

impl<P: Array, C: BlockFormat<P>> Heightable for EvmBlock<P, C> {
    fn height(&self) -> Height {
        Height::new(self.header.number)
    }
}

impl<P: Array, C: BlockFormat<P>> Digestible for EvmBlock<P, C> {
    type Digest = keccak256::Digest;

    fn digest(&self) -> Self::Digest {
        self.digest_across(&Sequential)
    }

    fn digest_across(&self, strategy: &impl Strategy) -> Self::Digest {
        // A header can arrive with the wrong body. Derive every ID from the
        // supplied signed bytes before using the digest for a cache lookup.
        //
        //   envelope 0 --- Keccak-256 ---> id 0 --+
        //   envelope 1 --- Keccak-256 ---> id 1 --+--> block with ordered IDs --> Keccak-256
        let ids = Keccak256::hash_many(&self.transactions, strategy);
        let mut encoded = Vec::with_capacity(1024 + 33 * ids.len());
        self.write_body(&ids, &mut encoded);
        Keccak256::hash(&[b"_COMMONWARE_EVM_BLOCK_TX_IDS_V3", &encoded])
    }
}

impl<P: Array, C: BlockFormat<P>> Block for EvmBlock<P, C> {
    fn parent(&self) -> Self::Digest {
        self.parent
    }
}

impl<P: Array, C: BlockFormat<P>> CertifiableBlock for EvmBlock<P, C> {
    type Context = Context<C::Commitment, P>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

impl<P: Array, C: BlockFormat<P>> Write for EvmBlock<P, C> {
    fn write(&self, buf: &mut impl BufMut) {
        self.write_body(&self.transactions, buf);
    }
}

impl<P: Array, C: BlockFormat<P>> EncodeSize for EvmBlock<P, C> {
    fn encode_size(&self) -> usize {
        let header_rlp = self.header_rlp();
        let mut size = self.context.encode_size()
            + self.parent.encode_size()
            + self.next_fork.0.encode_size()
            + self.voting_commitment.encode_size()
            + header_rlp.as_slice().encode_size()
            + UInt(self.transactions.len() as u32).encode_size();
        for raw in &self.transactions {
            size += raw.as_ref().encode_size();
        }
        size += BlockLimits::supplemental_size(&self.supplemental)
            + self.accounts_root.encode_size()
            + self.storage_root.encode_size()
            + self.accounts_target.encode_size()
            + self.storage_target.encode_size()
            + self.code_target.encode_size();
        size
    }
}

impl<P: Array, C: BlockFormat<P>> Read for EvmBlock<P, C> {
    type Cfg = BlockLimits;

    fn read_cfg(
        buf: &mut impl commonware_codec::Buf,
        limits: &BlockLimits,
    ) -> Result<Self, CodecError> {
        // Match the trusted budget before allocating any transaction buffers.
        let context = Context::<C::Commitment, P>::read(buf)?;
        let parent = keccak256::Digest::read(buf)?;
        let next_fork = B256::from(<[u8; 32]>::read(buf)?);
        let voting_commitment = Option::<VotingCommitment>::read_cfg(buf, &((), ()))?;
        let header_bytes =
            Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=MAX_HEADER_RLP_BYTES), ()))?;
        let mut slice = header_bytes.as_slice();
        let header = Header::decode(&mut slice)
            .map_err(|_| CodecError::Invalid("EvmBlock", "invalid RLP header"))?;
        if !slice.is_empty() {
            return Err(CodecError::Invalid("EvmBlock", "trailing RLP header bytes"));
        }

        if header.gas_limit > limits.gas || header.gas_limit < BASE_GAS {
            return Err(CodecError::Invalid(
                "EvmBlock",
                "gas limit outside installed range",
            ));
        }
        let limits = BlockLimits::new(header.gas_limit)
            .map_err(|_| CodecError::Invalid("EvmBlock", "invalid gas budget"))?;

        // Every entry needs a length prefix and at least one byte.
        let tx_count = u32::from(UInt::<u32>::read(buf)?) as usize;
        if tx_count > limits.transactions || tx_count > buf.remaining() / 2 {
            return Err(CodecError::InvalidLength(tx_count));
        }
        let mut transactions = Vec::with_capacity(tx_count);
        let mut remaining = limits.body;
        for _ in 0..tx_count {
            let limit = remaining.min(MAX_TX_BYTES);
            if limit == 0 {
                return Err(CodecError::InvalidLength(0));
            }
            let raw = bytes::Bytes::read_cfg(buf, &RangeCfg::from(1..=limit))?;
            remaining -= raw.len();
            transactions.push(Bytes::from(raw));
        }

        // Bound the entire RLP value before decoding any nested lists.
        let before = buf.remaining();
        let encoded = bytes::Bytes::read_cfg(buf, &RangeCfg::from(..=remaining))?;
        if before - buf.remaining() > remaining {
            return Err(CodecError::Invalid(
                "EvmBlock",
                "supplemental list exceeds body budget",
            ));
        }
        let supplemental = alloy_rlp::decode_exact::<AccessList>(encoded)
            .map_err(|_| CodecError::Invalid("EvmBlock", "invalid supplemental list"))?;
        if !canonical(&supplemental) {
            return Err(CodecError::Invalid(
                "EvmBlock",
                "unordered supplemental keys",
            ));
        }

        // Read the authenticated state commitments.
        let accounts_root = keccak256::Digest::read(buf)?;
        let storage_root = keccak256::Digest::read(buf)?;
        let accounts_target = sync::Target::<mmr::Family, keccak256::Digest>::read(buf)?;
        let storage_target = sync::Target::<mmr::Family, keccak256::Digest>::read(buf)?;
        let code_target = sync::Target::<mmr::Family, keccak256::Digest>::read(buf)?;

        Ok(Self {
            context,
            parent,
            next_fork,
            voting_commitment,
            header,
            transactions,
            supplemental,
            accounts_root,
            storage_root,
            accounts_target,
            storage_target,
            code_target,
        })
    }
}

impl<P: Array, C: BlockFormat<P>> BoundedBlock for EvmBlock<P, C> {
    fn max_encode_size(limits: &Self::Cfg) -> usize {
        // A host may use a name larger than the voting key. Size the context
        // from its codec independently of the body. The supplemental list
        // shares the body budget, including its own length prefix.
        Context::<C::Commitment, P>::MAX_ENCODE_SIZE
            + <[u8; 32]>::MAX_ENCODE_SIZE
            + Option::<VotingCommitment>::MAX_ENCODE_SIZE
            + MAX_HEADER_RLP_BYTES
            + limits.body
            + limits.transactions * UInt::<u32>::MAX_ENCODE_SIZE
            + 2 * UInt::<u32>::MAX_ENCODE_SIZE
            + 3 * keccak256::Digest::MAX_ENCODE_SIZE
            + 3 * sync::Target::<mmr::Family, keccak256::Digest>::MAX_ENCODE_SIZE
    }
}

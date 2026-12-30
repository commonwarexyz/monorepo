//! Consensus-committed `EvmBlock` implementing Commonware's `CertifiableBlock` and `BoundedBlock`.

use super::EvmError;
use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes};
use alloy_rlp::{Decodable as _, Encodable as _};
use bytes::BufMut;
use commonware_codec::{
    Encode as _, EncodeSize, Error as CodecError, MaxEncodeSize as _, RangeCfg, Read, ReadExt as _,
    Write, varint::UInt,
};
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_consensus::{
    Block, BoundedBlock, CertifiableBlock, Heightable,
    simplex::{marshal::coding::types::coding_config_for_participants, types::Context},
    types::{Height, coding::Commitment},
};
use commonware_cryptography::{Digest, Digestible, Hasher, blake3};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_wots_c::consensus::EpochCommitment;
use commonware_evm_rules::evm::{BASE_GAS, DATA_FLOOR_PER_BYTE, TX_GAS_CAP};
use commonware_storage::{merkle::mmr, qmdb::sync};
use commonware_utils::Array;

/// Maximum encoded Ethereum RLP header length.
pub const MAX_HEADER_RLP_BYTES: usize = 8_192;

/// The per-transaction Osaka gas cap also bounds a single raw envelope.
pub const MAX_TX_BYTES: usize = (TX_GAS_CAP / DATA_FLOOR_PER_BYTE) as usize;

/// Wire limits derived from the chain's gas budget. The header is untrusted
/// until its gas limit agrees with this local configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockLimits {
    gas: u64,
    transactions: usize,
    body: usize,
    bal: usize,
}

impl BlockLimits {
    /// Reject budgets whose variable payload cannot fit the network's length prefix.
    pub fn new(gas: u64) -> Result<Self, EvmError> {
        // The base gas covers more than the widest fixed envelope. All variable
        // data, including AA witnesses and lists, pays the byte floor.
        let transactions = gas / BASE_GAS;
        let body = gas / DATA_FLOOR_PER_BYTE;

        // The access list also carries post-state values and deployed code.
        // Budget four words per EIP-7928 item of gas and one extra record
        // for the history write in an otherwise empty block.
        let bal = (gas / alloy_eip7928::ITEM_COST as u64 + 1) * 128;
        let framing = transactions * (UInt::<u32>::MAX_ENCODE_SIZE as u64 + 20);
        if body + bal + framing > u64::from(u32::MAX) {
            return Err(EvmError::Config(
                "block gas budget exceeds wire length".into(),
            ));
        }
        Ok(Self {
            gas,
            transactions: transactions as usize,
            body: body as usize,
            bal: bal as usize,
        })
    }

    /// Check in-memory blocks that bypass the wire decoder.
    pub(crate) fn fits(&self, txs: &[Bytes], bal: &[u8]) -> bool {
        if txs.len() > self.transactions || bal.len() > self.bal {
            return false;
        }
        let mut remaining = self.body;
        for tx in txs {
            if tx.is_empty() || tx.len() > remaining.min(MAX_TX_BYTES) {
                return false;
            }
            remaining -= tx.len();
        }
        true
    }

    /// Gas available to user transactions.
    pub const fn gas(&self) -> u64 {
        self.gas
    }

    /// Maximum number of minimum-cost transactions.
    pub const fn transactions(&self) -> usize {
        self.transactions
    }

    /// Maximum aggregate bytes of signed transactions.
    pub const fn body(&self) -> usize {
        self.body
    }

    /// Maximum encoded block access list length.
    pub const fn bal(&self) -> usize {
        self.bal
    }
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
    type Commitment = blake3::Digest;

    fn genesis_parent(_: usize) -> Self::Commitment {
        blake3::Digest::EMPTY
    }
}

/// Coded blocks bind the digest, shard root, consensus context and shard counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coded;

/// Payload of a vote for an erasure-coded block.
pub type CodingCommitment<P> = Commitment<EvmBlock<P, Coded>, ReedSolomon<Blake3>, Blake3>;

impl<P: Array> BlockFormat<P> for Coded {
    const MIN_VALIDATORS: usize = commonware_evm_rules::staking::MIN_CODED_VALIDATORS;
    type Commitment = CodingCommitment<P>;

    fn genesis_parent(participants: usize) -> Self::Commitment {
        let zero = blake3::Digest::EMPTY;
        let config =
            coding_config_for_participants(participants.try_into().expect("validated committee"));
        Commitment::from((zero, zero, zero, config))
    }
}

/// Simplex proposal for whole-block or coded delivery.
///
/// Embeds the canonical Osaka [`alloy_consensus::Header`], pre-recovered senders, optional
/// EIP-7928 Block Access List bytes, and the 3-QMDB roots & sync targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmBlock<P: Array, C: BlockFormat<P>> {
    /// Simplex consensus context (round, leader, parent commitment).
    pub context: Context<C::Commitment, P>,
    /// Parent consensus digest (for `Block::parent`).
    pub parent: blake3::Digest,
    /// WOTS+C committee certified for the next epoch, or epoch zero at genesis.
    pub voting_commitment: Option<EpochCommitment<blake3::Digest>>,
    /// Canonical Osaka Ethereum header (`header.hash_slow()` is the Ethereum block hash).
    pub header: Header,
    /// Raw EIP-2718 encoded transactions.
    pub transactions: Vec<Bytes>,
    /// Pre-recovered transaction senders (parallel to `transactions`).
    pub senders: Vec<Address>,
    /// EIP-7928 block access list, empty at genesis.
    pub bal_bytes: Bytes,
    /// Canonical root of `AccountsQmdb` after executing this block.
    pub accounts_root: blake3::Digest,
    /// Canonical root of `StorageQmdb` after executing this block.
    pub storage_root: blake3::Digest,
    /// Sync target for `AccountsQmdb`.
    pub accounts_target: sync::Target<mmr::Family, blake3::Digest>,
    /// Sync target for `StorageQmdb`.
    pub storage_target: sync::Target<mmr::Family, blake3::Digest>,
    /// Sync target for `CodeQmdb`.
    pub code_target: sync::Target<mmr::Family, blake3::Digest>,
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
}

impl<P: Array, C: BlockFormat<P>> Heightable for EvmBlock<P, C> {
    fn height(&self) -> Height {
        Height::new(self.header.number)
    }
}

impl<P: Array, C: BlockFormat<P>> Digestible for EvmBlock<P, C> {
    type Digest = blake3::Digest;

    fn digest(&self) -> Self::Digest {
        // Commit deterministically to every serialized field of the block (context, parent,
        // canonical Osaka header, transactions, senders, BAL, and all 3 QMDB roots/targets).
        let mut hasher = Blake3::default();
        hasher.update(b"_COMMONWARE_EVM_BLOCK_V2");
        hasher.update(&self.encode());
        hasher.finalize().1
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
        self.context.write(buf);
        self.parent.write(buf);
        self.voting_commitment.write(buf);
        let header_rlp = self.header_rlp();
        header_rlp.as_slice().write(buf);

        UInt(self.transactions.len() as u32).write(buf);
        for (raw, sender) in self.transactions.iter().zip(&self.senders) {
            raw.as_ref().write(buf);
            buf.put_slice(sender.as_slice());
        }

        self.bal_bytes.as_ref().write(buf);
        self.accounts_root.write(buf);
        self.storage_root.write(buf);
        self.accounts_target.write(buf);
        self.storage_target.write(buf);
        self.code_target.write(buf);
    }
}

impl<P: Array, C: BlockFormat<P>> EncodeSize for EvmBlock<P, C> {
    fn encode_size(&self) -> usize {
        let header_rlp = self.header_rlp();
        let mut size = self.context.encode_size()
            + self.parent.encode_size()
            + self.voting_commitment.encode_size()
            + header_rlp.as_slice().encode_size()
            + UInt(self.transactions.len() as u32).encode_size();
        for raw in &self.transactions {
            size += raw.as_ref().encode_size() + 20;
        }
        size += self.bal_bytes.as_ref().encode_size()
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
        let parent = blake3::Digest::read(buf)?;
        let voting_commitment = Option::<EpochCommitment<blake3::Digest>>::read(buf)?;
        let header_bytes =
            Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=MAX_HEADER_RLP_BYTES), ()))?;
        let mut slice = header_bytes.as_slice();
        let header = Header::decode(&mut slice)
            .map_err(|_| CodecError::Invalid("EvmBlock", "invalid RLP header"))?;
        if !slice.is_empty() {
            return Err(CodecError::Invalid("EvmBlock", "trailing RLP header bytes"));
        }

        if header.gas_limit != limits.gas {
            return Err(CodecError::Invalid("EvmBlock", "gas limit mismatch"));
        }

        // Each entry has at least a length prefix and the claimed sender.
        let tx_count = u32::from(UInt::<u32>::read(buf)?) as usize;
        if tx_count > limits.transactions || tx_count > buf.remaining() / 21 {
            return Err(CodecError::InvalidLength(tx_count));
        }
        let mut transactions = Vec::with_capacity(tx_count);
        let mut senders = Vec::with_capacity(tx_count);
        let mut remaining = limits.body;
        for _ in 0..tx_count {
            let limit = remaining.min(MAX_TX_BYTES);
            if limit == 0 {
                return Err(CodecError::InvalidLength(0));
            }
            let raw = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(1..=limit), ()))?;
            remaining -= raw.len();
            if buf.remaining() < 20 {
                return Err(CodecError::EndOfBuffer);
            }
            let mut addr = [0u8; 20];
            buf.copy_to_slice(&mut addr);
            transactions.push(Bytes::from(raw));
            senders.push(Address::from(addr));
        }

        // The access list has its own gas-derived budget.
        let bal_vec = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=limits.bal), ()))?;
        let accounts_root = blake3::Digest::read(buf)?;
        let storage_root = blake3::Digest::read(buf)?;
        let accounts_target = sync::Target::<mmr::Family, blake3::Digest>::read(buf)?;
        let storage_target = sync::Target::<mmr::Family, blake3::Digest>::read(buf)?;
        let code_target = sync::Target::<mmr::Family, blake3::Digest>::read(buf)?;

        Ok(Self {
            context,
            parent,
            voting_commitment,
            header,
            transactions,
            senders,
            bal_bytes: Bytes::from(bal_vec),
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
        // from its codec independently of the transaction payload budget.
        Context::<C::Commitment, P>::MAX_ENCODE_SIZE
            + Option::<EpochCommitment<blake3::Digest>>::MAX_ENCODE_SIZE
            + MAX_HEADER_RLP_BYTES
            + limits.body
            + limits.bal
            + limits.transactions * (UInt::<u32>::MAX_ENCODE_SIZE + 20)
            + 3 * UInt::<u32>::MAX_ENCODE_SIZE
            + 3 * blake3::Digest::MAX_ENCODE_SIZE
            + 3 * sync::Target::<mmr::Family, blake3::Digest>::MAX_ENCODE_SIZE
    }
}

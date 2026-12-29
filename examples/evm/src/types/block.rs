//! Consensus-committed `EvmBlock` implementing Commonware's `CertifiableBlock` and `BoundedBlock`.

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes};
use alloy_rlp::{Decodable as _, Encodable as _};
use bytes::BufMut;
use commonware_codec::{
    Encode as _, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt as _, Write, varint::UInt,
};
use commonware_consensus::{
    Block, BoundedBlock, CertifiableBlock, Heightable, simplex::types::Context, types::Height,
};
use commonware_cryptography::{Digest, Digestible, Hasher, PublicKey, blake3};
use commonware_storage::{merkle::mmr, qmdb::sync};

/// Maximum encoded transaction payload size per block (16 MiB).
pub const MAX_BLOCK_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Maximum transactions allowed in a single block.
pub const MAX_BLOCK_TXS: usize = 65_536;

/// Maximum encoded Ethereum RLP header length (8 KiB).
pub const MAX_HEADER_RLP_BYTES: usize = 8_192;

/// Maximum encoded EIP-7928 Block Access List payload length (8 MiB).
pub const MAX_BAL_BYTES: usize = 8 * 1024 * 1024;

/// Maximum raw length of a single transaction (1 MiB).
pub const MAX_TX_BYTES: usize = 1024 * 1024;

/// Consensus block committed by Simplex + `marshal::coding` and executed by `glue::stateful`.
///
/// Embeds the canonical Osaka [`alloy_consensus::Header`], pre-recovered senders, optional
/// EIP-7928 Block Access List bytes, and the 3-QMDB roots & sync targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmBlock<P: PublicKey, C: Digest> {
    /// Simplex consensus context (round, leader, parent commitment).
    pub context: Context<C, P>,
    /// Parent consensus digest (for `Block::parent`).
    pub parent: blake3::Digest,
    /// Canonical Osaka Ethereum header (`header.hash_slow()` is the Ethereum block hash).
    pub header: Header,
    /// Raw EIP-2718 encoded transactions.
    pub transactions: Vec<Bytes>,
    /// Pre-recovered transaction senders (parallel to `transactions`).
    pub senders: Vec<Address>,
    /// Optional EIP-7928 Block Access List RLP bytes (empty when not used).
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

impl<P: PublicKey, C: Digest> EvmBlock<P, C> {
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

impl<P: PublicKey, C: Digest> Heightable for EvmBlock<P, C> {
    fn height(&self) -> Height {
        Height::new(self.header.number)
    }
}

impl<P: PublicKey, C: Digest> Digestible for EvmBlock<P, C> {
    type Digest = blake3::Digest;

    fn digest(&self) -> Self::Digest {
        // Commit deterministically to every serialized field of the block (context, parent,
        // canonical Osaka header, transactions, senders, BAL, and all 3 QMDB roots/targets).
        let mut hasher = blake3::Blake3::default();
        hasher.update(b"_COMMONWARE_EVM_BLOCK_V1");
        hasher.update(&self.encode());
        hasher.finalize().1
    }
}

impl<P: PublicKey, C: Digest> Block for EvmBlock<P, C> {
    fn parent(&self) -> Self::Digest {
        self.parent
    }
}

impl<P: PublicKey, C: Digest> CertifiableBlock for EvmBlock<P, C> {
    type Context = Context<C, P>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

impl<P: PublicKey, C: Digest> Write for EvmBlock<P, C> {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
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

impl<P: PublicKey, C: Digest> EncodeSize for EvmBlock<P, C> {
    fn encode_size(&self) -> usize {
        let header_rlp = self.header_rlp();
        let mut size = self.context.encode_size()
            + self.parent.encode_size()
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

impl<P: PublicKey, C: Digest> Read for EvmBlock<P, C> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _cfg: &()) -> Result<Self, CodecError> {
        let context = Context::<C, P>::read(buf)?;
        let parent = blake3::Digest::read(buf)?;
        let header_bytes =
            Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=MAX_HEADER_RLP_BYTES), ()))?;
        let mut slice = header_bytes.as_slice();
        let header = Header::decode(&mut slice)
            .map_err(|_| CodecError::Invalid("EvmBlock", "invalid RLP header"))?;
        if !slice.is_empty() {
            return Err(CodecError::Invalid("EvmBlock", "trailing RLP header bytes"));
        }

        let tx_count = u32::from(UInt::<u32>::read(buf)?) as usize;
        if tx_count > MAX_BLOCK_TXS {
            return Err(CodecError::InvalidLength(tx_count));
        }
        let mut transactions = Vec::with_capacity(tx_count);
        let mut senders = Vec::with_capacity(tx_count);
        let mut body_bytes = 0usize;
        for _ in 0..tx_count {
            let raw = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=MAX_TX_BYTES), ()))?;
            body_bytes = body_bytes
                .checked_add(raw.len())
                .ok_or(CodecError::InvalidLength(MAX_BLOCK_BODY_BYTES + 1))?;
            if body_bytes > MAX_BLOCK_BODY_BYTES {
                return Err(CodecError::InvalidLength(body_bytes));
            }
            if buf.remaining() < 20 {
                return Err(CodecError::EndOfBuffer);
            }
            let mut addr = [0u8; 20];
            buf.copy_to_slice(&mut addr);
            transactions.push(Bytes::from(raw));
            senders.push(Address::from(addr));
        }

        let bal_vec = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=MAX_BAL_BYTES), ()))?;
        let accounts_root = blake3::Digest::read(buf)?;
        let storage_root = blake3::Digest::read(buf)?;
        let accounts_target = sync::Target::<mmr::Family, blake3::Digest>::read(buf)?;
        let storage_target = sync::Target::<mmr::Family, blake3::Digest>::read(buf)?;
        let code_target = sync::Target::<mmr::Family, blake3::Digest>::read(buf)?;

        Ok(Self {
            context,
            parent,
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

impl<P: PublicKey, C: Digest> BoundedBlock for EvmBlock<P, C> {
    fn max_encode_size(_cfg: &Self::Cfg) -> usize {
        MAX_HEADER_RLP_BYTES + MAX_BLOCK_BODY_BYTES + MAX_BAL_BYTES + MAX_BLOCK_TXS * 28 + 4096
    }
}

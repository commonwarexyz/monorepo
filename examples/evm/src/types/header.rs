//! Custom header and block types for erasure-coded Falcon-512 Simplex + 3-QMDB state.
//!
//! Each block commits to:
//! - Consensus context (epoch, view, leader, parent coding commitment)
//! - Canonical roots of both `qmdb::current` databases (accounts and storage)
//! - State-sync [`Target`]s (ops root + operation range) for all 3 QMDBs
//! - Transaction and receipt commitments

use crate::types::{
    DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, MAX_BLOCK_TXS, MAX_TX_ENCODED_SIZE, SignedTx,
    receipts_root, txs_root,
};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{
    BufsMut,
    Buf, Encode as _, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg, Read,
    ReadExt as _, Write,
};
use commonware_coding::Scheme as CodingScheme;
use commonware_consensus::{
    Block as ConsensusBlock, BoundedBlock, CertifiableBlock, Heightable,
    simplex::types::Context,
    types::{Epoch, Height, Round, View, coding::Commitment},
};
use commonware_cryptography::{Digest, Digestible, Hasher, PublicKey};
use commonware_parallel::Strategy;
use commonware_storage::{mmr, qmdb::sync::Target};

/// Bounded maximum encoded block transaction body size (16 MiB).
pub const MAX_BLOCK_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Block header committing to all three QMDB instances and execution metadata.
pub struct Header<H: Hasher, P: PublicKey, K: Digest> {
    /// Simplex consensus context (round, leader, parent commitment).
    pub context: Context<K, P>,
    /// Digest of the parent block.
    pub parent: H::Digest,
    /// Monotonically increasing block height (0 for genesis).
    pub height: Height,
    /// Block timestamp in seconds since Unix epoch.
    pub timestamp: u64,
    /// Block gas limit.
    pub gas_limit: u64,
    /// Total gas consumed by transactions in this block.
    pub gas_used: u64,
    /// Base fee per gas unit (in wei).
    pub base_fee: u128,
    /// Canonical root of the accounts `qmdb::current` database.
    pub accounts_root: H::Digest,
    /// State-sync target (ops root + range) of the accounts database.
    pub accounts_target: Target<mmr::Family, H::Digest>,
    /// Canonical root of the storage `qmdb::current` database.
    pub storage_root: H::Digest,
    /// State-sync target (ops root + range) of the storage database.
    pub storage_target: Target<mmr::Family, H::Digest>,
    /// State-sync target (root + range) of the immutable bytecode database.
    pub code_target: Target<mmr::Family, H::Digest>,
    /// Commitment over the block's ordered transactions.
    pub txs_root: H::Digest,
    /// Commitment over the block's ordered receipts.
    pub receipts_root: H::Digest,
}

impl<H: Hasher, P: PublicKey, K: Digest> Clone for Header<H, P, K> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
            parent: self.parent,
            height: self.height,
            timestamp: self.timestamp,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            base_fee: self.base_fee,
            accounts_root: self.accounts_root,
            accounts_target: self.accounts_target.clone(),
            storage_root: self.storage_root,
            storage_target: self.storage_target.clone(),
            code_target: self.code_target.clone(),
            txs_root: self.txs_root,
            receipts_root: self.receipts_root,
        }
    }
}

impl<H: Hasher, P: PublicKey, K: Digest> PartialEq for Header<H, P, K> {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context
            && self.parent == other.parent
            && self.height == other.height
            && self.timestamp == other.timestamp
            && self.gas_limit == other.gas_limit
            && self.gas_used == other.gas_used
            && self.base_fee == other.base_fee
            && self.accounts_root == other.accounts_root
            && self.accounts_target == other.accounts_target
            && self.storage_root == other.storage_root
            && self.storage_target == other.storage_target
            && self.code_target == other.code_target
            && self.txs_root == other.txs_root
            && self.receipts_root == other.receipts_root
    }
}

impl<H: Hasher, P: PublicKey, K: Digest> Eq for Header<H, P, K> {}

impl<H: Hasher, P: PublicKey, K: Digest> std::fmt::Debug for Header<H, P, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Header")
            .field("height", &self.height)
            .field("parent", &self.parent)
            .field("gas_used", &self.gas_used)
            .field("accounts_root", &self.accounts_root)
            .field("storage_root", &self.storage_root)
            .finish()
    }
}

impl<H: Hasher, P: PublicKey, K: Digest> Write for Header<H, P, K> {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
        self.height.write(buf);
        self.timestamp.write(buf);
        self.gas_limit.write(buf);
        self.gas_used.write(buf);
        self.base_fee.write(buf);
        self.accounts_root.write(buf);
        self.accounts_target.write(buf);
        self.storage_root.write(buf);
        self.storage_target.write(buf);
        self.code_target.write(buf);
        self.txs_root.write(buf);
        self.receipts_root.write(buf);
    }
}

impl<H: Hasher, P: PublicKey, K: Digest> EncodeSize for Header<H, P, K> {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + u64::SIZE
            + u64::SIZE
            + u64::SIZE
            + u128::SIZE
            + self.accounts_root.encode_size()
            + self.accounts_target.encode_size()
            + self.storage_root.encode_size()
            + self.storage_target.encode_size()
            + self.code_target.encode_size()
            + self.txs_root.encode_size()
            + self.receipts_root.encode_size()
    }
}

impl<H: Hasher, P: PublicKey, K: Digest> Read for Header<H, P, K> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            context: Context::read(buf)?,
            parent: H::Digest::read(buf)?,
            height: Height::read(buf)?,
            timestamp: u64::read(buf)?,
            gas_limit: u64::read(buf)?,
            gas_used: u64::read(buf)?,
            base_fee: u128::read(buf)?,
            accounts_root: H::Digest::read(buf)?,
            accounts_target: Target::read(buf)?,
            storage_root: H::Digest::read(buf)?,
            storage_target: Target::read(buf)?,
            code_target: Target::read(buf)?,
            txs_root: H::Digest::read(buf)?,
            receipts_root: H::Digest::read(buf)?,
        })
    }
}

impl<H: Hasher, P: PublicKey, K: Digest> Header<H, P, K> {
    /// Upper bound on encoded header size in bytes.
    pub const fn max_encode_size() -> usize {
        Context::<K, P>::MAX_ENCODE_SIZE
            + H::Digest::SIZE
            + Height::MAX_ENCODE_SIZE
            + u64::SIZE * 3
            + u128::SIZE
            + H::Digest::SIZE * 4
            + (H::Digest::SIZE
                + commonware_utils::range::NonEmptyRange::<mmr::Location>::MAX_ENCODE_SIZE)
                * 3
    }
}

/// Complete block carrying a header (with consensus identity `P`) and ordered
/// WOTS+C hash-chain transactions.
pub struct Block<H: Hasher, P: PublicKey, C: CodingScheme> {
    /// Block header with consensus context and 3-QMDB commitments.
    pub header: Header<H, P, Commitment<Self, C, H>>,
    /// Ordered list of signed WOTS+C transactions.
    pub transactions: Vec<SignedTx>,
    /// Optional pre-encoded bytes for transactions computed in parallel during
    /// proposal so Reed-Solomon coding avoids a serial re-encode pass.
    pub(crate) preencoded_txs: Option<Bytes>,
    /// Cached encoded byte length of `transactions` so `encode_size()` stays O(1)
    /// on decoded follower blocks without walking all transactions.
    pub(crate) encoded_txs_len: Option<(usize, usize)>,
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> Clone for Block<H, P, C> {
    fn clone(&self) -> Self {
        Self {
            header: self.header.clone(),
            transactions: self.transactions.clone(),
            preencoded_txs: self.preencoded_txs.clone(),
            encoded_txs_len: self.encoded_txs_len,
        }
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> PartialEq for Block<H, P, C> {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header && self.transactions == other.transactions
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> Eq for Block<H, P, C> {}

impl<H: Hasher, P: PublicKey, C: CodingScheme> std::fmt::Debug for Block<H, P, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Block")
            .field("header", &self.header)
            .field("tx_count", &self.transactions.len())
            .finish()
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> Block<H, P, C> {
    /// Constructs the genesis block (height 0) from initial empty QMDB targets.
    #[allow(clippy::too_many_arguments)]
    pub fn genesis(
        leader: P,
        accounts_root: H::Digest,
        accounts_target: Target<mmr::Family, H::Digest>,
        storage_root: H::Digest,
        storage_target: Target<mmr::Family, H::Digest>,
        code_target: Target<mmr::Family, H::Digest>,
        timestamp: u64,
    ) -> Self {
        Self {
            header: Header {
                context: Context {
                    round: Round::new(Epoch::zero(), View::zero()),
                    leader,
                    parent: (
                        View::zero(),
                        Commitment::from((
                            H::Digest::EMPTY,
                            C::Commitment::EMPTY,
                            H::Digest::EMPTY,
                            commonware_coding::Config {
                                minimum_shards: commonware_utils::NZU16!(1),
                                extra_shards: commonware_utils::NZU16!(1),
                            },
                        )),
                    ),
                },
                parent: H::Digest::EMPTY,
                height: Height::zero(),
                timestamp,
                gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
                gas_used: 0,
                base_fee: DEFAULT_BASE_FEE,
                accounts_root,
                accounts_target,
                storage_root,
                storage_target,
                code_target,
                txs_root: txs_root::<H>(&[]),
                receipts_root: receipts_root::<H>(&[]),
            },
            transactions: Vec::new(),
            preencoded_txs: None,
            encoded_txs_len: Some((0, 0usize.encode_size())),
        }
    }

    /// Encodes a transaction slice into the exact wire format of `Vec<SignedTx>`
    /// using parallel chunk serialization so proposal overlaps serialization with
    /// QMDB merkleization.
    pub fn encode_txs_parallel<S: Strategy>(strategy: &S, txs: &[SignedTx]) -> Bytes {
        if txs.len() <= 128 {
            let mut out = BytesMut::with_capacity(txs.encode_size());
            txs.write(&mut out);
            return out.freeze();
        }
        let per_tx_hint = txs
            .first()
            .map_or(440usize, |tx| tx.encode_size().saturating_add(16));
        let chunk_size = txs.len().div_ceil(24).max(64);
        let chunks: Vec<&[SignedTx]> = txs.chunks(chunk_size).collect();
        let encoded_chunks: Vec<Vec<u8>> = strategy.map_collect_vec(&chunks, |chunk| {
            let mut local = Vec::with_capacity(chunk.len().saturating_mul(per_tx_hint));
            for tx in *chunk {
                tx.write(&mut local);
            }
            local
        });
        let len_size = txs.len().encode_size();
        let body_size: usize = encoded_chunks.iter().map(Vec::len).sum();
        let mut out = BytesMut::with_capacity(len_size + body_size);
        txs.len().write(&mut out);
        for chunk in encoded_chunks {
            out.put_slice(&chunk);
        }
        out.freeze()
    }

    /// Clones and encodes accepted transactions in a single parallel pass so
    /// each transaction is serialized while hot in L1 cache.
    pub fn clone_and_encode_txs_parallel<S: Strategy>(
        strategy: &S,
        candidates: &[std::sync::Arc<crate::types::VerifiedTx<H>>],
        indices: &[usize],
    ) -> (Vec<SignedTx>, Bytes) {
        let n = indices.len();
        let per_tx_hint = indices.first().map_or(440usize, |&i| {
            candidates[i].signed.encode_size().saturating_add(16)
        });
        if n <= 128 {
            let mut txs = Vec::with_capacity(n);
            let mut out = BytesMut::with_capacity(n.saturating_mul(per_tx_hint) + 16);
            n.write(&mut out);
            for &i in indices {
                let signed = &candidates[i].signed;
                signed.write(&mut out);
                txs.push(signed.clone());
            }
            return (txs, out.freeze());
        }
        let chunk_size = n.div_ceil(24).max(64);
        let chunks: Vec<&[usize]> = indices.chunks(chunk_size).collect();
        let groups: Vec<(Vec<SignedTx>, Vec<u8>)> = strategy.map_collect_vec(&chunks, |chunk| {
            let mut local_txs = Vec::with_capacity(chunk.len());
            let mut local_buf = Vec::with_capacity(chunk.len().saturating_mul(per_tx_hint));
            for &i in *chunk {
                let signed = &candidates[i].signed;
                signed.write(&mut local_buf);
                local_txs.push(signed.clone());
            }
            (local_txs, local_buf)
        });
        let len_size = n.encode_size();
        let body_size: usize = groups.iter().map(|(_, b)| b.len()).sum();
        let mut txs = Vec::with_capacity(n);
        let mut out = BytesMut::with_capacity(len_size + body_size);
        n.write(&mut out);
        for (g_txs, g_buf) in groups {
            txs.extend(g_txs);
            out.put_slice(&g_buf);
        }
        (txs, out.freeze())
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> Write for Block<H, P, C> {
    fn write(&self, buf: &mut impl BufMut) {
        self.header.write(buf);
        if let Some(ref preencoded) = self.preencoded_txs {
            buf.put_slice(preencoded.as_ref());
        } else {
            self.transactions.write(buf);
        }
    }

    fn write_bufs(&self, buf: &mut impl BufsMut) {
        self.header.write_bufs(buf);
        if let Some(ref preencoded) = self.preencoded_txs {
            buf.push(preencoded.clone());
        } else {
            self.transactions.write_bufs(buf);
        }
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> EncodeSize for Block<H, P, C> {
    fn encode_size(&self) -> usize {
        let txs_size = self
            .preencoded_txs
            .as_ref()
            .map(Bytes::len)
            .or_else(|| {
                self.encoded_txs_len
                    .and_then(|(count, len)| (count == self.transactions.len()).then_some(len))
            })
            .unwrap_or_else(|| self.transactions.encode_size());
        self.header.encode_size() + txs_size
    }

    fn encode_inline_size(&self) -> usize {
        if self.preencoded_txs.is_some() {
            self.header.encode_inline_size()
        } else {
            self.header.encode_inline_size() + self.transactions.encode_inline_size()
        }
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> Read for Block<H, P, C> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let header = Header::read(buf)?;
        let before = buf.remaining();
        let transactions =
            Vec::<SignedTx>::read_cfg(buf, &(RangeCfg::from(0..=MAX_BLOCK_TXS), ()))?;
        let encoded_txs_len = Some((transactions.len(), before.saturating_sub(buf.remaining())));
        Ok(Self {
            header,
            transactions,
            preencoded_txs: None,
            encoded_txs_len,
        })
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> Digestible for Block<H, P, C> {
    type Digest = H::Digest;

    fn digest(&self) -> H::Digest {
        // Header commits to `txs_root`, `receipts_root`, and all 3 QMDB targets;
        // hashing only the header avoids re-encoding megabytes of transactions on every digest call.
        let header_bytes = self.header.encode();
        H::hash(&[header_bytes.as_ref()])
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> Heightable for Block<H, P, C> {
    fn height(&self) -> Height {
        self.header.height
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> ConsensusBlock for Block<H, P, C> {
    fn parent(&self) -> H::Digest {
        self.header.parent
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> CertifiableBlock for Block<H, P, C> {
    type Context = Context<Commitment<Self, C, H>, P>;

    fn context(&self) -> Self::Context {
        self.header.context.clone()
    }
}

impl<H: Hasher, P: PublicKey, C: CodingScheme> BoundedBlock for Block<H, P, C> {
    fn max_encode_size(_: &Self::Cfg) -> usize {
        let body_bound = MAX_BLOCK_BODY_BYTES.max(MAX_TX_ENCODED_SIZE);
        Header::<H, P, Commitment<Self, C, H>>::max_encode_size() + 5 + body_bound
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::DecodeExt as _;
    use commonware_coding::ReedSolomon;
    use commonware_cryptography::{Sha256, Signer as _, ed25519};
    use commonware_utils::non_empty_range;

    type TestBlock = Block<Sha256, ed25519::PublicKey, ReedSolomon<Sha256>>;

    #[test]
    fn block_genesis_codec_roundtrip() {
        let signers: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
        let target = Target {
            root: Sha256::hash(&[b"root"]),
            range: non_empty_range!(mmr::Location::new(0), mmr::Location::new(1)),
        };
        let block = TestBlock::genesis(
            signers[0].public_key(),
            Sha256::hash(&[b"acc"]),
            target.clone(),
            Sha256::hash(&[b"sto"]),
            target.clone(),
            target,
            1_700_000_000,
        );
        let encoded = block.encode();
        let decoded = TestBlock::decode(encoded).expect("decode genesis block");
        assert_eq!(decoded, block);
        assert_eq!(decoded.digest(), block.digest());
        assert_eq!(decoded.height(), Height::zero());
    }

    #[test]
    fn block_preencoded_txs_matches_standard_encode_bit_for_bit() {
        use crate::types::{AccessListEntry, HashChainAccount, UnsignedTx};
        use alloy_primitives::{Address, Bytes as AlloyBytes, U256};

        let signers: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
        let accounts: Vec<_> = (0..4u64).map(HashChainAccount::from_seed).collect();
        let target = Target {
            root: Sha256::hash(&[b"root"]),
            range: non_empty_range!(mmr::Location::new(0), mmr::Location::new(1)),
        };
        let mut block = TestBlock::genesis(
            signers[0].public_key(),
            Sha256::hash(&[b"acc"]),
            target.clone(),
            Sha256::hash(&[b"sto"]),
            target.clone(),
            target,
            1_700_000_000,
        );
        let to = Address::repeat_byte(0x22);
        block.transactions = (0..300u64)
            .map(|nonce| {
                let acct = &accounts[(nonce as usize) % accounts.len()];
                let next_k = acct.key_hash(nonce + 1);
                UnsignedTx {
                    chain_id: 13370,
                    nonce,
                    gas_limit: 24_000,
                    max_fee_per_gas: 1_000_000_000,
                    to: Some(to),
                    value: U256::from(nonce + 1),
                    data: AlloyBytes::new(),
                    access_list: vec![AccessListEntry::write(to, Vec::new())],
                }
                .sign_hash_chain_auto::<Sha256>(acct, next_k)
            })
            .collect();

        let standard = block.encode();
        let mut pre = block.clone();
        pre.preencoded_txs = Some(TestBlock::encode_txs_parallel(
            &commonware_parallel::Sequential,
            &pre.transactions,
        ));
        assert_eq!(pre.encode_size(), standard.len());
        let pre_encoded = pre.encode();
        assert_eq!(pre_encoded, standard);
        assert_eq!(TestBlock::decode(pre_encoded).unwrap(), block);
    }
}

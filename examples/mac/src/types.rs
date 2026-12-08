//! Core protocol types: accounts, transfers, submissions, blocks, columns, and executed log entries.

use crate::{report::Report, scheme::Scheme, tag::Tags};
use ahash::RandomState;
use bytes::{Buf as _, BufMut, Bytes};
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Encode, EncodeSize, Error, FixedSize, MaxEncodeSize, RangeCfg,
    Read, ReadExt as _, Write,
    varint::{MAX_U32_VARINT_SIZE, MAX_U64_VARINT_SIZE, UInt},
};
use commonware_coding::{Config as CodingConfig, ReedSolomon};
use commonware_consensus::{
    Block as ConsensusBlock, BoundedBlock, CertifiableBlock, Heightable,
    marshal::coding::{Coding, types as coding_types},
    simplex::types::{Context as SimplexContext, Notarization},
    types::{Epoch, Height, Round, View, coding::Commitment},
};
use commonware_cryptography::{
    Digest as _, Digestible, Hasher as _, Sha256,
    ml_dsa::{MlDsa65, PublicKey as MlDsaPublicKey},
    sha256::Digest as Sha256Digest,
};
use commonware_glue::{
    executor::Executed as ExecutorExecuted,
    transfers::{Account as TransferAccount, Change, Transfer},
};
use commonware_parallel::{Sequential, Strategy};
use commonware_storage::{mmr, qmdb::sync::Target};
use commonware_utils::{
    Participant,
    sequence::{Array, Span},
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    ops::Deref,
    sync::OnceLock,
};

/// Validator and user identity public key (ML-DSA-65).
pub type ValidatorKey = MlDsaPublicKey<MlDsa65>;

/// Report-carrying Simplex certificate scheme keyed by ML-DSA-65 identities.
pub type ConsensusScheme = Scheme<ValidatorKey>;

/// Erasure coding scheme used by marshal to disperse and reconstruct blocks.
pub type CodingScheme = ReedSolomon<Sha256>;

/// Consensus payload commitment binding a [`Block`]'s digest, coding root, context digest,
/// and coding configuration.
pub type BlockCommitment = Commitment<Block, CodingScheme, Sha256>;

/// Erasure-coded marshal variant for [`Block`].
pub type MarshalVariant = Coding<Block, CodingScheme, Sha256, ValidatorKey>;

/// Erasure-coded block managed by marshal and the shard engine.
pub type CodedBlock = coding_types::CodedBlock<Block, CodingScheme, Sha256>;

/// Persisted archive representation of a finalized [`CodedBlock`].
pub type StoredCodedBlock = coding_types::StoredCodedBlock<Block, CodingScheme, Sha256>;

/// State target committed to by an executed block for the single QMDB store.
pub type StateTarget = Target<mmr::Family, Sha256Digest>;

/// User account address: the 32-byte SHA-256 digest of an encoded ML-DSA-65 public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Account(Sha256Digest);

impl Account {
    /// Derives an account address from a user's ML-DSA-65 public key.
    pub fn from_public_key(key: &ValidatorKey) -> Self {
        Self(Sha256::hash(&[&key.encode()]))
    }

    /// Wraps 32 raw bytes as an account address.
    pub fn from_bytes(bytes: [u8; Sha256Digest::SIZE]) -> Self {
        Self(Sha256Digest::from(bytes))
    }

    /// Returns the all-zero account address.
    pub const fn zero() -> Self {
        Self(Sha256Digest::EMPTY)
    }
}

impl From<Sha256Digest> for Account {
    fn from(digest: Sha256Digest) -> Self {
        Self(digest)
    }
}

impl AsRef<[u8]> for Account {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Deref for Account {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.deref()
    }
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl Write for Account {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl FixedSize for Account {
    const SIZE: usize = Sha256Digest::SIZE;
}

impl Read for Account {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self(Sha256Digest::read(buf)?))
    }
}

impl Span for Account {}

impl Array for Account {}

/// Fixed-size QMDB account state storing balance, lowest unconsumed nonce, and run-ahead bitmap.
///
/// ```text
///   base   base + 1 ........ base + 64      beyond
///    -      bit 0   ........  bit 63
/// ```
///
/// Nonces below `nonce` (the base) and nonces in `nonce + 1 ..= nonce + 64` with their bitmap bit
/// set have already applied and are dropped as replays. Nonces above `nonce + 64` and `u64::MAX`
/// are dropped without modifying the account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AccountState {
    /// Spendable balance.
    pub balance: u64,
    /// Lowest unconsumed transaction nonce for this account.
    pub nonce: u64,
    /// Run-ahead bitmap of consumed nonces in `nonce + 1 ..= nonce + NONCE_WINDOW`.
    ///
    /// Bit `k` (`0..64`) records whether nonce `nonce + 1 + k` has applied.
    pub bitmap: u64,
}

impl AccountState {
    /// Number of future nonces above `nonce` tracked in `bitmap`.
    pub const NONCE_WINDOW: u64 = u64::BITS as u64;

    /// Returns `true` if `nonce` has been applied (below base, or within the window with its bit
    /// set).
    pub const fn consumed(&self, nonce: u64) -> bool {
        if nonce < self.nonce {
            return true;
        }
        let delta = nonce - self.nonce;
        if delta == 0 || delta > Self::NONCE_WINDOW {
            return false;
        }
        (self.bitmap & (1u64 << (delta - 1))) != 0
    }
}

impl Write for AccountState {
    fn write(&self, buf: &mut impl BufMut) {
        self.balance.write(buf);
        self.nonce.write(buf);
        self.bitmap.write(buf);
    }
}

impl FixedSize for AccountState {
    const SIZE: usize = u64::SIZE + u64::SIZE + u64::SIZE;
}

impl Read for AccountState {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self {
            balance: u64::read(buf)?,
            nonce: u64::read(buf)?,
            bitmap: u64::read(buf)?,
        })
    }
}

impl TransferAccount for AccountState {
    type Amount = u64;
    type Effect = u64;

    fn balance(&self) -> u64 {
        self.balance
    }

    fn set_balance(&mut self, balance: u64) {
        self.balance = balance;
    }

    fn apply(&mut self, nonce: u64) -> bool {
        if nonce.checked_add(1).is_none() || nonce < self.nonce {
            return false;
        }
        let delta = nonce - self.nonce;
        if delta == 0 {
            let advance = u64::from(self.bitmap.trailing_ones()) + 1;
            let Some(next) = self.nonce.checked_add(advance) else {
                return false;
            };
            self.nonce = next;
            self.bitmap = self.bitmap.checked_shr(advance as u32).unwrap_or(0);
            return true;
        }
        if delta > Self::NONCE_WINDOW {
            return false;
        }
        let bit = 1u64 << (delta - 1);
        if self.bitmap & bit != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }
}

/// Transfer transaction scoped to a key epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Transaction {
    /// Sender account.
    pub account: Account,
    /// Key epoch the transaction's MAC tags were computed under.
    pub epoch: Epoch,
    /// Sender sequence number consumed on settlement.
    pub nonce: u64,
    /// Recipient account.
    pub to: Account,
    /// Transfer amount.
    pub amount: u64,
}

impl Write for Transaction {
    fn write(&self, buf: &mut impl BufMut) {
        self.account.write(buf);
        self.epoch.get().write(buf);
        self.nonce.write(buf);
        self.to.write(buf);
        self.amount.write(buf);
    }
}

impl FixedSize for Transaction {
    const SIZE: usize = Account::SIZE + u64::SIZE + u64::SIZE + Account::SIZE + u64::SIZE;
}

impl Read for Transaction {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self {
            account: Account::read(buf)?,
            epoch: Epoch::new(u64::read(buf)?),
            nonce: u64::read(buf)?,
            to: Account::read(buf)?,
            amount: u64::read(buf)?,
        })
    }
}

impl Digestible for Transaction {
    type Digest = Sha256Digest;

    fn digest(&self) -> Sha256Digest {
        let mut buf = [0u8; Self::SIZE];
        let mut dst = buf.as_mut_slice();
        self.write(&mut dst);
        Sha256::hash(&[&buf])
    }
}

impl Transfer for Transaction {
    type Key = Account;
    type Account = AccountState;

    fn changes(&self) -> impl Iterator<Item = (&Self::Key, Change<Self::Account>)> {
        let sender = Change::debit(self.amount).with_effect(self.nonce);
        [
            (&self.account, sender),
            (&self.to, Change::credit(self.amount)),
        ]
        .into_iter()
    }
}

/// User submission sent over a session: one transaction and one MAC tag per validator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    /// Transaction to order.
    pub transaction: Transaction,
    /// Bit-packed validator MAC tags, one per committee member in participant order.
    pub tags: Tags,
}

impl Submission {
    /// Upper bound on the encoded size of a submission for `participants` validators and `tag_bits`-bit tags.
    pub fn max_encode_size(participants: usize, tag_bits: u32) -> usize {
        Transaction::SIZE + Tags::max_encode_size(tag_bits, participants)
    }
}

impl Write for Submission {
    fn write(&self, buf: &mut impl BufMut) {
        self.transaction.write(buf);
        self.tags.write(buf);
    }
}

impl EncodeSize for Submission {
    fn encode_size(&self) -> usize {
        self.transaction.encode_size() + self.tags.encode_size()
    }
}

impl Read for Submission {
    /// `(tag_range, tag_bits)`: bounds decoded tag count to `tag_range` of `tag_bits` bits.
    type Cfg = (RangeCfg<usize>, u32);

    fn read_cfg(buf: &mut impl Buf, &(tag_range, tag_bits): &Self::Cfg) -> Result<Self, Error> {
        let transaction = Transaction::read(buf)?;
        let tags = Tags::read_cfg(buf, &(tag_bits, tag_range))?;
        Ok(Self { transaction, tags })
    }
}

/// Codec configuration for decoding a [`Block`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockCfg {
    /// Number of validators in the committee (bounds the notarization certificate).
    pub participants: usize,
    /// Maximum number of transactions in the block (clamped to [`Report::MAX_ENTRIES`]).
    pub max_transactions: usize,
}

/// Bodies at or below this byte length are copied on decode instead of slicing the input buffer
/// so a small block never pins a larger frame.
const INLINE_BODY_COPY_THRESHOLD: usize = 4096;

/// Consensus block proposed in Simplex and delivered as input to the executor.
///
/// Carries its consensus context, height, the notarization `R` of its parent (absent at height 1
/// and genesis), and the ordered transaction list `Tr`. Fields are immutable after construction
/// so the cached compact transaction encoding and digest stay valid across `encode_size`,
/// `write`, and `digest`.
#[derive(Clone)]
pub struct Block {
    /// Simplex consensus context (round, leader, parent view and commitment).
    context: SimplexContext<BlockCommitment, ValidatorKey>,
    /// Chain height (0 for genesis).
    height: Height,
    /// Parent notarization carrying validator reports (`None` for genesis and height 1).
    notarization: Option<Notarization<ConsensusScheme, BlockCommitment>>,
    /// Transactions ordered in this block (duplicates are legal).
    transactions: Vec<Transaction>,
    /// Cached canonical compact encoding of `transactions` (counts, sender table, and entries).
    encoded_body: OnceLock<Bytes>,
    /// Cached SHA-256 digest of the canonical block encoding.
    cached_digest: OnceLock<Sha256Digest>,
}

impl fmt::Debug for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Block")
            .field("context", &self.context)
            .field("height", &self.height)
            .field("notarization", &self.notarization)
            .field("transactions", &self.transactions)
            .finish()
    }
}

impl PartialEq for Block {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context
            && self.height == other.height
            && self.notarization == other.notarization
            && self.transactions == other.transactions
    }
}

impl Eq for Block {}

impl Block {
    /// Constructs an immutable block from its header fields and transaction list.
    pub const fn new(
        context: SimplexContext<BlockCommitment, ValidatorKey>,
        height: Height,
        notarization: Option<Notarization<ConsensusScheme, BlockCommitment>>,
        transactions: Vec<Transaction>,
    ) -> Self {
        Self {
            context,
            height,
            notarization,
            transactions,
            encoded_body: OnceLock::new(),
            cached_digest: OnceLock::new(),
        }
    }

    /// Constructs an immutable block reusing a precomputed canonical compact transaction body.
    pub(crate) fn with_encoded_body(
        context: SimplexContext<BlockCommitment, ValidatorKey>,
        height: Height,
        notarization: Option<Notarization<ConsensusScheme, BlockCommitment>>,
        transactions: Vec<Transaction>,
        encoded_body: Bytes,
    ) -> Self {
        debug_assert_eq!(
            encoded_body.as_ref(),
            encode_transactions(&transactions).as_ref(),
            "precomputed encoded body must match canonical transaction encoding"
        );
        Self {
            context,
            height,
            notarization,
            transactions,
            encoded_body: OnceLock::from(encoded_body),
            cached_digest: OnceLock::new(),
        }
    }

    /// Constructs the deterministic genesis block at height zero for `coding_config`.
    ///
    /// Uses the all-zero ML-DSA-65 public key encoding as the genesis leader and zero digests
    /// in the parent commitment so every validator derives the same genesis block.
    pub fn genesis(coding_config: CodingConfig) -> Self {
        let leader = ValidatorKey::decode(Copying(&[0u8; ValidatorKey::SIZE]))
            .expect("all-zero bytes decode as ML-DSA-65 public key");
        let parent_commitment = BlockCommitment::from((
            Sha256Digest::EMPTY,
            Sha256Digest::EMPTY,
            Sha256Digest::EMPTY,
            coding_config,
        ));
        Self::new(
            SimplexContext {
                round: Round::new(Epoch::zero(), View::zero()),
                leader,
                parent: (View::zero(), parent_commitment),
            },
            Height::zero(),
            None,
            Vec::new(),
        )
    }

    /// Returns a reference to the Simplex consensus context.
    pub const fn consensus_context(&self) -> &SimplexContext<BlockCommitment, ValidatorKey> {
        &self.context
    }

    /// Returns a reference to the embedded parent notarization, if present.
    pub const fn notarization(&self) -> Option<&Notarization<ConsensusScheme, BlockCommitment>> {
        self.notarization.as_ref()
    }

    /// Returns the ordered transactions carried in this block.
    pub fn transactions(&self) -> &[Transaction] {
        &self.transactions
    }

    /// Returns the lazily computed canonical compact encoding of `transactions`.
    fn encoded_body(&self) -> &Bytes {
        self.encoded_body
            .get_or_init(|| encode_transactions(&self.transactions))
    }

    /// Decodes a block bounded to `max_txs` transactions.
    ///
    /// Every field enforces canonical encoding (minimal varints, zero-padded bitmaps, and
    /// first-appearance sender tables). On a contiguous buffer, the digest is hashed directly
    /// from the consumed slice so `digest` never re-encodes the header, and the canonical body
    /// bytes are cached. Large bodies that make up at least half of the remaining buffer use
    /// `copy_to_bytes` (zero-copy for `Bytes` and `Viewing`, copied for `Copying`). Because
    /// `total` counts remaining bytes from the block start, a shared slice can also pin a
    /// leading certificate in a backfill frame, bounding retained memory to at most twice the
    /// body plus one leading certificate. Empty, small, and sparse bodies use static bytes or
    /// a right-sized copy. Fragmented buffers take the ordinary decode path with a lazily
    /// computed body and digest.
    fn decode_with_max_txs(
        buf: &mut impl Buf,
        participants: usize,
        max_txs: usize,
    ) -> Result<Self, Error> {
        if buf.chunk().len() == buf.remaining() {
            let (
                context,
                height,
                notarization,
                transactions,
                header_len,
                body_len,
                digest,
                copied_body,
            ) = {
                let chunk = buf.chunk();
                let total = chunk.len();
                let mut cur = Copying(chunk);
                let context = SimplexContext::read(&mut cur)?;
                let height = Height::read(&mut cur)?;
                let notarization =
                    Option::<Notarization<ConsensusScheme, BlockCommitment>>::read_cfg(
                        &mut cur,
                        &participants,
                    )?;
                let header_len = total - cur.remaining();
                let transactions = decode_transactions(&mut cur, max_txs)?;
                let consumed = total - cur.remaining();
                let body_len = consumed - header_len;
                let digest = Sha256::hash(&[&chunk[..consumed]]);
                let copied_body = if transactions.is_empty() {
                    Some(Bytes::from_static(&[0, 0]))
                } else if body_len <= INLINE_BODY_COPY_THRESHOLD
                    || body_len.saturating_mul(2) < total
                {
                    Some(Bytes::copy_from_slice(&chunk[header_len..consumed]))
                } else {
                    None
                };
                (
                    context,
                    height,
                    notarization,
                    transactions,
                    header_len,
                    body_len,
                    digest,
                    copied_body,
                )
            };
            let encoded_body = match copied_body {
                Some(body) => {
                    buf.advance(header_len + body_len);
                    body
                }
                None => {
                    buf.advance(header_len);
                    buf.copy_to_bytes(body_len)
                }
            };
            return Ok(Self {
                context,
                height,
                notarization,
                transactions,
                encoded_body: OnceLock::from(encoded_body),
                cached_digest: OnceLock::from(digest),
            });
        }

        let context = SimplexContext::read(buf)?;
        let height = Height::read(buf)?;
        let notarization =
            Option::<Notarization<ConsensusScheme, BlockCommitment>>::read_cfg(buf, &participants)?;
        let transactions = decode_transactions(buf, max_txs)?;
        Ok(Self::new(context, height, notarization, transactions))
    }
}

/// Worst-case encoded bytes per transaction inside a compact [`Block`] (unique sender table
/// entry plus varint sender index, epoch, nonce, 32-byte recipient, and varint amount).
const MAX_COMPACT_BLOCK_TX_SIZE: usize = Account::SIZE
    + MAX_U32_VARINT_SIZE
    + MAX_U64_VARINT_SIZE
    + MAX_U64_VARINT_SIZE
    + Account::SIZE
    + MAX_U64_VARINT_SIZE;

/// Minimum encoded bytes per transaction entry (four 1-byte varints plus 32-byte recipient).
const MIN_COMPACT_BLOCK_ENTRY_SIZE: usize = 4 + Account::SIZE;

/// Chunk size for parallel compact transaction entry encoding.
const COMPACT_ENTRY_CHUNK: usize = 2048;

/// Encoded canonical compact block body (`tx_count || sender_count || senders || entries`) with
/// its sender table and entry offset retained for incremental suffix appends.
///
/// Senders are assigned indices in first-appearance order, so appending suffix transactions
/// leaves earlier entry bytes unchanged and requires one assembly copy on
/// [`Self::append_and_encode`]. When no suffix is appended, [`Self::into_encoded`] hands off
/// the pre-assembled [`Bytes`] without copying.
pub(crate) struct CompactTxBody {
    tx_count: usize,
    senders: Vec<Account>,
    encoded: Bytes,
    entries_offset: usize,
}

impl CompactTxBody {
    /// Creates an empty compact body.
    pub(crate) const fn new() -> Self {
        Self {
            tx_count: 0,
            senders: Vec::new(),
            encoded: Bytes::from_static(&[0, 0]),
            entries_offset: 2,
        }
    }

    /// Builds a compact body using dense per-account pool slot IDs (`acct_slots[i] < max_slot`)
    /// so first-appearance sender indexing avoids 32-byte account hashing, then encodes entry
    /// chunks in parallel with `strategy`.
    pub(crate) fn from_transactions_with_slots<S: Strategy>(
        transactions: &[Transaction],
        acct_slots: &[u32],
        max_slot: usize,
        strategy: &S,
    ) -> Self {
        if transactions.is_empty() {
            return Self::new();
        }
        assert_eq!(
            transactions.len(),
            acct_slots.len(),
            "transactions and account slots length mismatch"
        );
        const UNASSIGNED: u32 = u32::MAX;
        let mut slot_to_sender = vec![UNASSIGNED; max_slot];
        let mut senders = Vec::with_capacity(transactions.len().min(max_slot));
        let mut sender_indices = Vec::with_capacity(transactions.len());
        for (tx, &slot) in transactions.iter().zip(acct_slots) {
            let entry = &mut slot_to_sender[slot as usize];
            let idx = if *entry == UNASSIGNED {
                let next = u32::try_from(senders.len()).expect("sender table fits u32");
                *entry = next;
                senders.push(tx.account);
                next
            } else {
                let existing = *entry;
                assert_eq!(
                    senders[existing as usize], tx.account,
                    "account slot reused for distinct sender"
                );
                existing
            };
            sender_indices.push(idx);
        }
        Self::encode_from_indices(transactions, senders, &sender_indices, strategy)
    }

    /// Builds a compact body from `transactions` in first-appearance sender order, encoding entry
    /// chunks in parallel with `strategy`.
    pub(crate) fn from_transactions_with<S: Strategy>(
        transactions: &[Transaction],
        strategy: &S,
    ) -> Self {
        if transactions.is_empty() {
            return Self::new();
        }
        let sender_cap = transactions.len().min(16_384);
        let mut index_by_sender = HashMap::with_capacity_and_hasher(sender_cap, RandomState::new());
        let mut senders = Vec::with_capacity(sender_cap);
        let mut sender_indices = Vec::with_capacity(transactions.len());
        for tx in transactions {
            let idx = match index_by_sender.entry(tx.account) {
                std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let next = u32::try_from(senders.len()).expect("sender table fits u32");
                    senders.push(tx.account);
                    e.insert(next);
                    next
                }
            };
            sender_indices.push(idx);
        }
        Self::encode_from_indices(transactions, senders, &sender_indices, strategy)
    }

    fn encode_entry_chunks<S: Strategy>(
        transactions: &[Transaction],
        sender_indices: &[u32],
        strategy: &S,
    ) -> Vec<Vec<u8>> {
        if transactions.is_empty() {
            return Vec::new();
        }
        let ranges: Vec<std::ops::Range<usize>> = (0..transactions.len())
            .step_by(COMPACT_ENTRY_CHUNK)
            .map(|start| start..(start + COMPACT_ENTRY_CHUNK).min(transactions.len()))
            .collect();
        // Report average entries per chunk so a ramp of small single-chunk blocks cannot pin
        // large multi-chunk encodes to serial execution.
        let per_chunk_txs = (transactions.len() / ranges.len()).max(1);
        strategy.map_collect_vec_with_multiplier(&ranges, per_chunk_txs, |range| {
            let mut buf = Vec::with_capacity(range.len().saturating_mul(38));
            for (&idx, tx) in sender_indices[range.clone()]
                .iter()
                .zip(&transactions[range.clone()])
            {
                UInt(idx).write(&mut buf);
                UInt(tx.epoch.get()).write(&mut buf);
                UInt(tx.nonce).write(&mut buf);
                tx.to.write(&mut buf);
                UInt(tx.amount).write(&mut buf);
            }
            buf
        })
    }

    fn encode_from_indices<S: Strategy>(
        transactions: &[Transaction],
        senders: Vec<Account>,
        sender_indices: &[u32],
        strategy: &S,
    ) -> Self {
        let chunks = Self::encode_entry_chunks(transactions, sender_indices, strategy);
        let tx_count = u32::try_from(transactions.len()).expect("tx count fits u32");
        let sender_count = u32::try_from(senders.len()).expect("sender count fits u32");
        let entries_len: usize = chunks.iter().map(Vec::len).sum();
        let entries_offset = UInt(tx_count).encode_size()
            + UInt(sender_count).encode_size()
            + senders.len() * Account::SIZE;
        let mut out = Vec::with_capacity(entries_offset + entries_len);
        UInt(tx_count).write(&mut out);
        UInt(sender_count).write(&mut out);
        for sender in &senders {
            sender.write(&mut out);
        }
        debug_assert_eq!(out.len(), entries_offset);
        for chunk in &chunks {
            out.extend_from_slice(chunk);
        }
        Self {
            tx_count: transactions.len(),
            senders,
            encoded: Bytes::from(out),
            entries_offset,
        }
    }

    /// Consumes this builder and returns the already-assembled body bytes without copying.
    pub(crate) fn into_encoded(self) -> Bytes {
        self.encoded
    }

    /// Appends `transactions` to this prefix body without re-encoding prefix entries and returns
    /// the combined canonical body bytes.
    pub(crate) fn append_and_encode<S: Strategy>(
        mut self,
        transactions: &[Transaction],
        strategy: &S,
    ) -> Bytes {
        if transactions.is_empty() {
            return self.encoded;
        }
        let mut index_by_sender = HashMap::with_capacity_and_hasher(
            self.senders
                .len()
                .saturating_add(transactions.len().min(4096)),
            RandomState::new(),
        );
        for (i, &acct) in self.senders.iter().enumerate() {
            index_by_sender.insert(acct, i as u32);
        }
        let mut added_indices = Vec::with_capacity(transactions.len());
        for tx in transactions {
            let idx = match index_by_sender.entry(tx.account) {
                std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let next = u32::try_from(self.senders.len()).expect("sender table fits u32");
                    self.senders.push(tx.account);
                    e.insert(next);
                    next
                }
            };
            added_indices.push(idx);
        }
        let added_chunks = Self::encode_entry_chunks(transactions, &added_indices, strategy);
        let prev_entries = &self.encoded[self.entries_offset..];
        let added_entries_len: usize = added_chunks.iter().map(Vec::len).sum();
        let total_txs = self.tx_count + transactions.len();
        let tx_count = u32::try_from(total_txs).expect("tx count fits u32");
        let sender_count = u32::try_from(self.senders.len()).expect("sender count fits u32");
        let total = UInt(tx_count).encode_size()
            + UInt(sender_count).encode_size()
            + self.senders.len() * Account::SIZE
            + prev_entries.len()
            + added_entries_len;
        let mut out = Vec::with_capacity(total);
        UInt(tx_count).write(&mut out);
        UInt(sender_count).write(&mut out);
        for sender in &self.senders {
            sender.write(&mut out);
        }
        out.extend_from_slice(prev_entries);
        for chunk in &added_chunks {
            out.extend_from_slice(chunk);
        }
        Bytes::from(out)
    }
}

/// Encodes `transactions` into the canonical compact block body:
/// `tx_count || sender_count || senders || entries`.
pub(crate) fn encode_transactions(transactions: &[Transaction]) -> Bytes {
    if transactions.is_empty() {
        return Bytes::from_static(&[0, 0]);
    }
    CompactTxBody::from_transactions_with(transactions, &Sequential).into_encoded()
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.height.write(buf);
        self.notarization.write(buf);
        buf.put_slice(self.encoded_body());
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.height.encode_size()
            + self.notarization.encode_size()
            + self.encoded_body().len()
    }
}

fn decode_transactions(buf: &mut impl Buf, max_txs: usize) -> Result<Vec<Transaction>, Error> {
    let tx_count = UInt::<u32>::read(buf)?.0 as usize;
    if tx_count > max_txs {
        return Err(Error::InvalidLength(tx_count));
    }
    let sender_count = UInt::<u32>::read(buf)?.0 as usize;
    if sender_count > tx_count || (tx_count > 0 && sender_count == 0) {
        return Err(Error::Invalid("Block", "invalid sender table length"));
    }
    let min_bytes = sender_count
        .saturating_mul(Account::SIZE)
        .saturating_add(tx_count.saturating_mul(MIN_COMPACT_BLOCK_ENTRY_SIZE));
    if buf.remaining() < min_bytes {
        return Err(Error::EndOfBuffer);
    }
    let mut senders = Vec::with_capacity(sender_count);
    let mut seen = HashSet::with_capacity_and_hasher(sender_count, RandomState::new());
    for _ in 0..sender_count {
        let acct = Account::read(buf)?;
        if !seen.insert(acct) {
            return Err(Error::Invalid("Block", "duplicate sender in table"));
        }
        senders.push(acct);
    }
    let mut transactions = Vec::with_capacity(tx_count);
    let mut next_new = 0usize;
    for _ in 0..tx_count {
        let sender_idx = UInt::<u32>::read(buf)?.0 as usize;
        if sender_idx > next_new || sender_idx >= sender_count {
            return Err(Error::Invalid("Block", "non-canonical sender index"));
        }
        if sender_idx == next_new {
            next_new += 1;
        }
        let epoch = Epoch::new(UInt::<u64>::read(buf)?.0);
        let nonce = UInt::<u64>::read(buf)?.0;
        let to = Account::read(buf)?;
        let amount = UInt::<u64>::read(buf)?.0;
        transactions.push(Transaction {
            account: senders[sender_idx],
            epoch,
            nonce,
            to,
            amount,
        });
    }
    if next_new != sender_count {
        return Err(Error::Invalid("Block", "unreferenced sender in table"));
    }
    Ok(transactions)
}

impl Read for Block {
    type Cfg = BlockCfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        Self::decode_with_max_txs(
            buf,
            cfg.participants,
            Report::clamp_entries(cfg.max_transactions),
        )
    }
}

impl Heightable for Block {
    fn height(&self) -> Height {
        self.height
    }
}

impl Digestible for Block {
    type Digest = Sha256Digest;

    fn digest(&self) -> Sha256Digest {
        *self.cached_digest.get_or_init(|| {
            let mut hasher = Sha256::default();
            let header_size = self.context.encode_size()
                + self.height.encode_size()
                + self.notarization.encode_size();
            let mut header = Vec::with_capacity(header_size);
            self.context.write(&mut header);
            self.height.write(&mut header);
            self.notarization.write(&mut header);
            hasher.update(&header);
            hasher.update(self.encoded_body());
            hasher.finalize().1
        })
    }
}

impl ConsensusBlock for Block {
    fn parent(&self) -> Sha256Digest {
        self.context.parent.1.block()
    }
}

impl CertifiableBlock for Block {
    type Context = SimplexContext<BlockCommitment, ValidatorKey>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

impl BoundedBlock for Block {
    /// Returns an upper bound on the encoded size of a [`Block`] for `cfg`.
    ///
    /// # Panics
    ///
    /// Panics if `cfg.participants` exceeds `u32::MAX`.
    fn max_encode_size(cfg: &Self::Cfg) -> usize {
        let participants =
            u32::try_from(cfg.participants).expect("participant count exceeds u32::MAX");
        let max_txs = Report::clamp_entries(cfg.max_transactions);
        SimplexContext::<BlockCommitment, ValidatorKey>::MAX_ENCODE_SIZE
            + Height::MAX_ENCODE_SIZE
            + bool::SIZE
            + Notarization::<ConsensusScheme, BlockCommitment>::max_encode_size(participants)
            + MAX_U32_VARINT_SIZE
            + MAX_U32_VARINT_SIZE
            + max_txs * MAX_COMPACT_BLOCK_TX_SIZE
    }
}

/// Execution outcome for one transaction settled from the parent block's pending list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Fewer than `2f + 1` validators reported yes in the notarization.
    Rejected,
    /// At least `2f + 1` validators reported yes, but settlement failed balance or nonce checks.
    Dropped,
    /// Authenticated and settled against account state.
    Applied,
}

impl Write for Outcome {
    fn write(&self, buf: &mut impl BufMut) {
        let tag: u8 = match self {
            Self::Rejected => 0,
            Self::Dropped => 1,
            Self::Applied => 2,
        };
        tag.write(buf);
    }
}

impl FixedSize for Outcome {
    const SIZE: usize = u8::SIZE;
}

impl Read for Outcome {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => Ok(Self::Rejected),
            1 => Ok(Self::Dropped),
            2 => Ok(Self::Applied),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

/// Transfer lists retained inside an [`Executed`] block when a publisher store is configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutedTransfers {
    /// Per-transaction outcomes for the parent block's pending transactions.
    pub settled: Vec<(Account, Sha256Digest, Outcome)>,
    /// Transactions of the current input block, awaiting the next block's notarization.
    pub pending: Vec<Transaction>,
}

impl ExecutedTransfers {
    /// Constructs empty `settled` and `pending` transfer lists.
    pub const fn empty() -> Self {
        Self {
            settled: Vec::new(),
            pending: Vec::new(),
        }
    }
}

impl Write for ExecutedTransfers {
    fn write(&self, buf: &mut impl BufMut) {
        self.settled.write(buf);
        self.pending.write(buf);
    }
}

impl EncodeSize for ExecutedTransfers {
    fn encode_size(&self) -> usize {
        self.settled.encode_size() + self.pending.encode_size()
    }
}

impl Read for ExecutedTransfers {
    /// Maximum number of transactions in `settled` and in `pending` (clamped to
    /// [`Report::MAX_ENTRIES`]).
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, &max_transactions: &Self::Cfg) -> Result<Self, Error> {
        let max_txs = Report::clamp_entries(max_transactions);
        let range = RangeCfg::from(..=max_txs);
        let settled =
            Vec::<(Account, Sha256Digest, Outcome)>::read_cfg(buf, &(range, ((), (), ())))?;
        let pending = Vec::<Transaction>::read_cfg(buf, &(range, ()))?;
        Ok(Self { settled, pending })
    }
}

/// Executed block archived by the executor for each finalized input block.
///
/// Settles the parent block's pending transactions using the current input's notarization `R`
/// and commits to the resulting QMDB state target. Blocks are stored in one of two forms
/// selected by whether the validator configures a publisher store:
///
/// ```text
/// Full form (store configured, and genesis):
///   +--------+--------+-------+--------+-------+------+---------+---------+
///   | height | parent | input | leader | state | 0x01 | settled | pending |
///   +--------+--------+-------+--------+-------+------+---------+---------+
///
/// Compact form (no store configured, height >= 1):
///   +--------+--------+-------+--------+-------+------+
///   | height | parent | input | leader | state | 0x00 |
///   +--------+--------+-------+--------+-------+------+
/// ```
///
/// In the compact form, `transfers` is `None` and the next height reads the parent's pending
/// transfers from memory or, after a restart, from marshal's finalized block archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Executed {
    /// Executed chain height (0 for genesis).
    pub height: Height,
    /// Digest of the parent executed block (`Sha256Digest::EMPTY` at genesis).
    pub parent: Sha256Digest,
    /// Digest of the finalized input [`Block`] (`None` at genesis).
    pub input: Option<Sha256Digest>,
    /// Participant index of the input block's leader (`None` at genesis).
    pub leader: Option<Participant>,
    /// Committed QMDB sync target after applying the parent's settled transfers.
    pub state: StateTarget,
    /// Retained transfer lists when a publisher store is configured, or `None` in compact form.
    pub transfers: Option<ExecutedTransfers>,
}

impl Executed {
    /// Constructs the genesis executed block committing to `state`.
    pub const fn genesis(state: StateTarget) -> Self {
        Self {
            height: Height::zero(),
            parent: Sha256Digest::EMPTY,
            input: None,
            leader: None,
            state,
            transfers: Some(ExecutedTransfers::empty()),
        }
    }

    /// Returns the retained settled outcomes, or `None` for a compact block.
    pub fn settled(&self) -> Option<&[(Account, Sha256Digest, Outcome)]> {
        self.transfers.as_ref().map(|t| t.settled.as_slice())
    }

    /// Returns the retained pending transactions, or `None` for a compact block.
    pub fn pending(&self) -> Option<&[Transaction]> {
        self.transfers.as_ref().map(|t| t.pending.as_slice())
    }
}

impl Write for Executed {
    fn write(&self, buf: &mut impl BufMut) {
        self.height.write(buf);
        self.parent.write(buf);
        self.input.write(buf);
        self.leader.write(buf);
        self.state.write(buf);
        self.transfers.write(buf);
    }
}

impl EncodeSize for Executed {
    fn encode_size(&self) -> usize {
        self.height.encode_size()
            + self.parent.encode_size()
            + self.input.encode_size()
            + self.leader.encode_size()
            + self.state.encode_size()
            + self.transfers.encode_size()
    }
}

impl Read for Executed {
    /// Maximum number of transactions in `settled` and in `pending` (clamped to
    /// [`Report::MAX_ENTRIES`]).
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_transactions: &Self::Cfg) -> Result<Self, Error> {
        let height = Height::read(buf)?;
        let parent = Sha256Digest::read(buf)?;
        let input = Option::<Sha256Digest>::read(buf)?;
        let leader = Option::<Participant>::read(buf)?;
        let state = StateTarget::read(buf)?;
        let transfers = Option::<ExecutedTransfers>::read_cfg(buf, max_transactions)?;
        Ok(Self {
            height,
            parent,
            input,
            leader,
            state,
            transfers,
        })
    }
}

impl Heightable for Executed {
    fn height(&self) -> Height {
        self.height
    }
}

impl Digestible for Executed {
    type Digest = Sha256Digest;

    fn digest(&self) -> Sha256Digest {
        Sha256::hash(&[&self.encode()])
    }
}

impl ConsensusBlock for Executed {
    fn parent(&self) -> Sha256Digest {
        self.parent
    }
}

impl ExecutorExecuted<Sha256Digest> for Executed {
    fn input(&self) -> Option<Sha256Digest> {
        self.input
    }
}

/// Per-validator tag column sent by a leader alongside its block proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    /// Digest of the proposed [`Block`].
    pub block: Sha256Digest,
    /// Bit-packed MAC tags for the recipient validator, one per transaction in the block.
    pub tags: Tags,
}

impl Column {
    /// Upper bound on the encoded size of a column for `tag_bits`-bit tags and up to `max_transactions`.
    pub fn max_encode_size(tag_bits: u32, max_transactions: usize) -> usize {
        let max_txs = Report::clamp_entries(max_transactions);
        Sha256Digest::SIZE + Tags::max_encode_size(tag_bits, max_txs)
    }
}

impl Write for Column {
    fn write(&self, buf: &mut impl BufMut) {
        self.block.write(buf);
        self.tags.write(buf);
    }
}

impl EncodeSize for Column {
    fn encode_size(&self) -> usize {
        self.block.encode_size() + self.tags.encode_size()
    }
}

impl Read for Column {
    /// `(tag_bits, max_transactions)`: bounds `tags` to at most `max_transactions` (clamped to [`Report::MAX_ENTRIES`]).
    type Cfg = (u32, usize);

    fn read_cfg(
        buf: &mut impl Buf,
        &(tag_bits, max_transactions): &Self::Cfg,
    ) -> Result<Self, Error> {
        let max_txs = Report::clamp_entries(max_transactions);
        let block = Sha256Digest::read(buf)?;
        let tags = Tags::read_cfg(buf, &(tag_bits, RangeCfg::from(..=max_txs)))?;
        Ok(Self { block, tags })
    }
}

/// Fresh 128-bit sender-chosen identifier pairing an [`EarlyColumn`] with its [`ColumnFinal`].
///
/// Drawn once from a cryptographic RNG per non-empty prepared prefix build, never derived from
/// round, parent, or block content. Receivers scope IDs per authenticated p2p sender.
pub type EarlyId = [u8; 16];

/// Prefix tag column sent early by the upcoming leader when `Application::prepare` completes.
///
/// Always carries at least one tag (empty prefixes send no early message).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EarlyColumn {
    /// Sender-chosen 128-bit identifier matching the upcoming [`ColumnFinal::early_id`].
    pub id: EarlyId,
    /// Bit-packed MAC tags for the recipient validator covering positions `0..tags.len()`.
    pub tags: Tags,
}

impl EarlyColumn {
    /// Upper bound on the encoded size of an early column for `tag_bits` and `max_transactions`.
    pub fn max_encode_size(tag_bits: u32, max_transactions: usize) -> usize {
        let max_txs = Report::clamp_entries(max_transactions);
        EarlyId::SIZE + Tags::max_encode_size(tag_bits, max_txs)
    }
}

impl Write for EarlyColumn {
    fn write(&self, buf: &mut impl BufMut) {
        self.id.write(buf);
        self.tags.write(buf);
    }
}

impl EncodeSize for EarlyColumn {
    fn encode_size(&self) -> usize {
        self.id.encode_size() + self.tags.encode_size()
    }
}

impl Read for EarlyColumn {
    /// `(tag_bits, max_transactions)`: requires `1..=max_transactions` tags (clamped to
    /// [`Report::MAX_ENTRIES`]).
    type Cfg = (u32, usize);

    fn read_cfg(
        buf: &mut impl Buf,
        &(tag_bits, max_transactions): &Self::Cfg,
    ) -> Result<Self, Error> {
        let max_txs = Report::clamp_entries(max_transactions);
        if max_txs == 0 {
            return Err(Error::Invalid("EarlyColumn", "empty column cap"));
        }
        let id = EarlyId::read(buf)?;
        let tags = Tags::read_cfg(buf, &(tag_bits, RangeCfg::from(1..=max_txs)))?;
        Ok(Self { id, tags })
    }
}

/// Proposal-time message binding a previously sent [`EarlyColumn`] to `block` and carrying any
/// topped-up suffix tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnFinal {
    /// Digest of the proposed [`Block`].
    pub block: Sha256Digest,
    /// Sender-chosen 128-bit identifier of the referenced [`EarlyColumn`].
    pub early_id: EarlyId,
    /// Bit-packed MAC tags for topped-up transfers appended after the early prefix.
    pub tail_tags: Tags,
}

impl ColumnFinal {
    /// Upper bound on the encoded size of a column finalizer for `tag_bits` and
    /// `max_transactions`.
    pub fn max_encode_size(tag_bits: u32, max_transactions: usize) -> usize {
        let max_txs = Report::clamp_entries(max_transactions);
        Sha256Digest::SIZE
            + EarlyId::SIZE
            + Tags::max_encode_size(tag_bits, max_txs.saturating_sub(1))
    }
}

impl Write for ColumnFinal {
    fn write(&self, buf: &mut impl BufMut) {
        self.block.write(buf);
        self.early_id.write(buf);
        self.tail_tags.write(buf);
    }
}

impl EncodeSize for ColumnFinal {
    fn encode_size(&self) -> usize {
        self.block.encode_size() + self.early_id.encode_size() + self.tail_tags.encode_size()
    }
}

impl Read for ColumnFinal {
    /// `(tag_bits, max_transactions)`: requires `max_transactions >= 1` and at most
    /// `max_transactions - 1` tail tags (clamped to [`Report::MAX_ENTRIES`]).
    type Cfg = (u32, usize);

    fn read_cfg(
        buf: &mut impl Buf,
        &(tag_bits, max_transactions): &Self::Cfg,
    ) -> Result<Self, Error> {
        let max_txs = Report::clamp_entries(max_transactions);
        if max_txs == 0 {
            return Err(Error::Invalid("ColumnFinal", "empty column cap"));
        }
        let block = Sha256Digest::read(buf)?;
        let early_id = EarlyId::read(buf)?;
        let tail_tags = Tags::read_cfg(buf, &(tag_bits, RangeCfg::from(..=(max_txs - 1))))?;
        Ok(Self {
            block,
            early_id,
            tail_tags,
        })
    }
}

/// Wire message carried on the per-validator MAC tag column p2p channel.
///
/// ```text
/// 0x00 | Full(Column)        complete column (cold builds and Plan::Forward resends)
/// 0x01 | Early(EarlyColumn)  prefix tags sent when Application::prepare completes
/// 0x02 | Final(ColumnFinal)  binds an EarlyColumn by id to block plus top-up tail tags
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColumnMessage {
    /// Complete column for `block`.
    Full(Column),
    /// Early prefix tags keyed by sender-chosen 128-bit id.
    Early(EarlyColumn),
    /// Finalizer binding an early prefix to `block` with optional topped-up tail tags.
    Final(ColumnFinal),
}

impl ColumnMessage {
    /// Upper bound on the encoded size of any [`ColumnMessage`] variant.
    pub fn max_encode_size(tag_bits: u32, max_transactions: usize) -> usize {
        let body_max = Column::max_encode_size(tag_bits, max_transactions)
            .max(EarlyColumn::max_encode_size(tag_bits, max_transactions))
            .max(ColumnFinal::max_encode_size(tag_bits, max_transactions));
        u8::SIZE + body_max
    }
}

impl Write for ColumnMessage {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Full(col) => {
                0u8.write(buf);
                col.write(buf);
            }
            Self::Early(early) => {
                1u8.write(buf);
                early.write(buf);
            }
            Self::Final(final_msg) => {
                2u8.write(buf);
                final_msg.write(buf);
            }
        }
    }
}

impl EncodeSize for ColumnMessage {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::Full(col) => col.encode_size(),
                Self::Early(early) => early.encode_size(),
                Self::Final(final_msg) => final_msg.encode_size(),
            }
    }
}

impl Read for ColumnMessage {
    /// `(tag_bits, max_transactions)`: bounds every variant to `max_transactions` (clamped to
    /// [`Report::MAX_ENTRIES`]).
    type Cfg = (u32, usize);

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => Ok(Self::Full(Column::read_cfg(buf, cfg)?)),
            1 => Ok(Self::Early(EarlyColumn::read_cfg(buf, cfg)?)),
            2 => Ok(Self::Final(ColumnFinal::read_cfg(buf, cfg)?)),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        scheme::fixture,
        tag::{Binding, TagKey},
    };
    use commonware_codec::Decode;
    use commonware_consensus::simplex::types::{Proposal, Subject};
    use commonware_cryptography::{
        Signer as _, certificate::Scheme as _, ml_dsa::PrivateKey as MlDsaPrivateKey,
    };
    use commonware_glue::transfers::{Plan, Rejection, Selection};
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_storage::{mmr::Location, qmdb::any::batch::Slot};
    use commonware_utils::{non_empty, non_empty_range, test_rng};

    fn sample_tx(seed: u8) -> Transaction {
        Transaction {
            account: Account::from_bytes([seed; 32]),
            epoch: Epoch::new(u64::from(seed) + 1),
            nonce: u64::from(seed) * 3,
            to: Account::from_bytes([seed.wrapping_add(1); 32]),
            amount: u64::from(seed) * 10 + 5,
        }
    }

    fn sample_state_target(byte: u8, start: u64, end: u64) -> StateTarget {
        StateTarget {
            root: Sha256Digest::from([byte; 32]),
            range: non_empty_range!(Location::new(start), Location::new(end)),
        }
    }

    fn test_commitment(block: Sha256Digest, n: u32) -> BlockCommitment {
        let cfg = coding_types::coding_config_for_participants(n as u16);
        BlockCommitment::from((block, Sha256Digest::EMPTY, Sha256Digest::EMPTY, cfg))
    }

    fn build_notarization(
        rng: &mut impl rand_core::CryptoRng,
        n: u32,
        report: &Report,
        proposal: Proposal<BlockCommitment>,
    ) -> (ValidatorKey, Notarization<ConsensusScheme, BlockCommitment>) {
        let fix = fixture(rng, b"_COMMONWARE_MAC_TEST", n);
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let mut attestations = Vec::with_capacity(n as usize);
        for scheme in &fix.schemes {
            scheme
                .reports()
                .insert(proposal.round, proposal.payload.as_ref(), report.clone());
            attestations.push(scheme.sign(subject).unwrap());
        }
        let certificate = fix
            .verifier
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        let leader = fix.participants[0].clone();
        (
            leader,
            Notarization {
                proposal,
                certificate,
            },
        )
    }

    #[test]
    fn account_and_state_and_transaction_codec_and_digests() {
        let mut rng = test_rng();
        let sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let pk = sk.public_key();
        let acct = Account::from_public_key(&pk);
        assert_eq!(acct.as_ref(), Sha256::hash(&[&pk.encode()]).as_ref());
        assert_eq!(acct.encode().len(), Account::SIZE);
        assert_eq!(Account::decode(acct.encode()).unwrap(), acct);
        assert!(Account::decode(Copying(&acct.encode()[..31])).is_err());
        let mut trailing = acct.encode().to_vec();
        trailing.push(0);
        assert!(Account::decode(Copying(&trailing)).is_err());

        // AccountState round trip, truncation, and trailing bytes.
        let state = AccountState {
            balance: 99,
            nonce: 7,
            bitmap: 0,
        };
        let enc = state.encode();
        assert_eq!(enc.len(), AccountState::SIZE);
        assert_eq!(AccountState::decode(enc.clone()).unwrap(), state);
        assert!(AccountState::decode(Copying(&enc[..enc.len() - 1])).is_err());
        let mut trailing = enc.to_vec();
        trailing.push(1);
        assert!(AccountState::decode(Copying(&trailing)).is_err());

        // Transaction round trip, truncation, trailing bytes, and field sensitivity of digest.
        let tx = sample_tx(4);
        let tx_enc = tx.encode();
        assert_eq!(tx_enc.len(), Transaction::SIZE);
        assert_eq!(Transaction::decode(tx_enc.clone()).unwrap(), tx);
        assert!(Transaction::decode(Copying(&tx_enc[..tx_enc.len() - 1])).is_err());
        let mut trailing = tx_enc.to_vec();
        trailing.push(0);
        assert!(Transaction::decode(Copying(&trailing)).is_err());

        let base = tx.digest();
        assert_ne!(
            base,
            Transaction {
                account: Account::zero(),
                ..tx
            }
            .digest()
        );
        assert_ne!(
            base,
            Transaction {
                epoch: Epoch::new(999),
                ..tx
            }
            .digest()
        );
        assert_ne!(
            base,
            Transaction {
                nonce: tx.nonce + 1,
                ..tx
            }
            .digest()
        );
        assert_ne!(
            base,
            Transaction {
                to: Account::zero(),
                ..tx
            }
            .digest()
        );
        assert_ne!(
            base,
            Transaction {
                amount: tx.amount + 1,
                ..tx
            }
            .digest()
        );
    }

    #[test]
    fn transaction_transfer_settlement_and_edge_cases() {
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        let tx = |from, to, nonce, amount| Transaction {
            account: from,
            epoch: Epoch::zero(),
            nonce,
            to,
            amount,
        };

        // Verify direct Transfer::changes output.
        let payment = tx(alice, bob, 0, 40);
        let changes: Vec<_> = payment.changes().collect();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0], (&alice, Change::debit(40).with_effect(0)));
        assert_eq!(changes[1], (&bob, Change::credit(40)));

        // Settle via Selection: valid spend, overdraft dropped, nonce reuse dropped, self-transfer ok.
        let mut sel = Selection::new();
        let candidates = [
            tx(alice, bob, 0, 60),
            tx(alice, bob, 1, 50),
            tx(alice, bob, 0, 10),
            tx(alice, alice, 1, 40),
        ];
        let touched = sel.touch(&candidates);
        let reads: Vec<Option<AccountState>> = sel.keys()[touched]
            .iter()
            .map(|k| {
                (*k == alice).then_some(AccountState {
                    balance: 100,
                    nonce: 0,
                    bitmap: 0,
                })
            })
            .collect();
        sel.register(reads);
        assert_eq!(sel.apply(&candidates), vec![true, false, false, true]);
        let keys = sel.keys().to_vec();
        let slots = sel.settle(&Sequential);
        let settled: Vec<_> = keys.into_iter().zip(slots).collect();
        assert!(settled.contains(&(
            alice,
            Slot::Put(AccountState {
                balance: 40,
                nonce: 2,
                bitmap: 0
            })
        )));
        assert!(settled.contains(&(
            bob,
            Slot::Put(AccountState {
                balance: 60,
                nonce: 0,
                bitmap: 0
            })
        )));

        // Spending to zero keeps the key because nonce > 0 differs from default.
        let spend_all = [tx(alice, bob, 0, 100)];
        let plan = Plan::new(&spend_all, &Sequential).unwrap();
        let reads: Vec<_> = plan
            .keys()
            .iter()
            .map(|k| {
                (*k == alice).then_some(AccountState {
                    balance: 100,
                    nonce: 0,
                    bitmap: 0,
                })
            })
            .collect();
        let slots = plan.settle(&reads, &Sequential).unwrap();
        let pairs: Vec<_> = plan.keys().iter().copied().zip(slots).collect();
        assert!(pairs.contains(&(
            alice,
            Slot::Put(AccountState {
                balance: 0,
                nonce: 1,
                bitmap: 0
            })
        )));
        assert!(pairs.contains(&(
            bob,
            Slot::Put(AccountState {
                balance: 100,
                nonce: 0,
                bitmap: 0
            })
        )));

        // Replaying nonce rejects the batch.
        let replay = [tx(alice, bob, 0, 10), tx(alice, bob, 0, 10)];
        let plan = Plan::new(&replay, &Sequential).unwrap();
        let reads: Vec<_> = plan
            .keys()
            .iter()
            .map(|k| {
                (*k == alice).then_some(AccountState {
                    balance: 100,
                    nonce: 0,
                    bitmap: 0,
                })
            })
            .collect();
        assert_eq!(
            plan.settle(&reads, &Sequential),
            Err(Rejection::Refused(alice))
        );

        // Zero amount consumes sender nonce and leaves absent receiver untouched.
        let mut sel = Selection::new();
        let zero_amt = [tx(alice, bob, 0, 0)];
        let touched = sel.touch(&zero_amt);
        let reads: Vec<Option<AccountState>> = sel.keys()[touched]
            .iter()
            .map(|k| {
                (*k == alice).then_some(AccountState {
                    balance: 50,
                    nonce: 0,
                    bitmap: 0,
                })
            })
            .collect();
        sel.register(reads);
        assert_eq!(sel.apply(&zero_amt), vec![true]);
        let keys = sel.keys().to_vec();
        let slots = sel.settle(&Sequential);
        let settled: Vec<_> = keys.into_iter().zip(slots).collect();
        // Zero credit is a no-op so receiver is not even touched.
        assert_eq!(
            settled,
            vec![(
                alice,
                Slot::Put(AccountState {
                    balance: 50,
                    nonce: 1,
                    bitmap: 0
                })
            )]
        );

        // Credit overflowing receiver drops the candidate without consuming sender nonce.
        let mut sel = Selection::new();
        let overflow_tx = [tx(alice, bob, 0, 1)];
        let touched = sel.touch(&overflow_tx);
        let reads: Vec<Option<AccountState>> = sel.keys()[touched]
            .iter()
            .map(|k| {
                if *k == alice {
                    Some(AccountState {
                        balance: 50,
                        nonce: 0,
                        bitmap: 0,
                    })
                } else {
                    Some(AccountState {
                        balance: u64::MAX,
                        nonce: 0,
                        bitmap: 0,
                    })
                }
            })
            .collect();
        sel.register(reads);
        assert_eq!(sel.apply(&overflow_tx), vec![false]);
        let keys = sel.keys().to_vec();
        let slots = sel.settle(&Sequential);
        let settled: Vec<_> = keys.into_iter().zip(slots).collect();
        assert!(settled.contains(&(alice, Slot::Keep)));
        assert!(settled.contains(&(bob, Slot::Keep)));

        // Nonce u64::MAX cannot increment and is refused.
        let mut max_acct = AccountState {
            balance: 50,
            nonce: u64::MAX,
            bitmap: 0,
        };
        assert!(!max_acct.apply(u64::MAX));
        assert_eq!(max_acct.nonce, u64::MAX);
        let mut sel = Selection::new();
        let max_nonce_tx = [tx(alice, bob, u64::MAX, 1)];
        let touched = sel.touch(&max_nonce_tx);
        let reads: Vec<Option<AccountState>> = sel.keys()[touched]
            .iter()
            .map(|k| {
                (*k == alice).then_some(AccountState {
                    balance: 50,
                    nonce: u64::MAX,
                    bitmap: 0,
                })
            })
            .collect();
        sel.register(reads);
        assert_eq!(sel.apply(&max_nonce_tx), vec![false]);
    }

    #[test]
    fn account_state_windowed_nonce_rules_and_size() {
        assert_eq!(AccountState::SIZE, 24);
        let mut acct = AccountState::default();
        assert!(!acct.consumed(0));
        assert!(!acct.consumed(1));

        // Partial run advance: apply 1, 2, 4 at base 0, then apply base 0 -> base 3, bit 0 set.
        assert!(acct.apply(1));
        assert!(acct.apply(2));
        assert!(acct.apply(4));
        assert_eq!(acct.nonce, 0);
        assert_eq!(acct.bitmap, (1u64 << 0) | (1u64 << 1) | (1u64 << 3));
        assert!(!acct.consumed(0));
        assert!(acct.consumed(1));
        assert!(acct.consumed(2));
        assert!(!acct.consumed(3));
        assert!(acct.consumed(4));
        assert!(!acct.consumed(65));

        // Replay inside window must be rejected and leave state unchanged.
        assert!(!acct.apply(1));
        assert!(!acct.apply(4));
        assert_eq!(acct.bitmap, (1u64 << 0) | (1u64 << 1) | (1u64 << 3));

        // Beyond window (base + 65) must be dropped and leave state unchanged.
        assert!(!acct.apply(65));
        assert!(!acct.apply(u64::MAX - 1));
        assert_eq!(acct.nonce, 0);
        assert_eq!(acct.bitmap, (1u64 << 0) | (1u64 << 1) | (1u64 << 3));

        // Codec round trip with non-zero bitmap.
        let enc = acct.encode();
        assert_eq!(enc.len(), 24);
        assert_eq!(AccountState::decode(enc).unwrap(), acct);

        // Applying base 0 advances over contiguous bits 1 and 2 to base 3, shifting bit 3 to bit 0.
        assert!(acct.apply(0));
        assert_eq!(acct.nonce, 3);
        assert_eq!(acct.bitmap, 1u64 << 0);
        assert!(acct.consumed(0));
        assert!(acct.consumed(2));
        assert!(!acct.consumed(3));
        assert!(acct.consumed(4));
        assert!(!acct.consumed(5));

        // Below base must be rejected.
        assert!(!acct.apply(0));
        assert!(!acct.apply(2));
        // Nonce 4 (now bit 0 at base 3) is still rejected as replay.
        assert!(!acct.apply(4));

        // Full window: fill all 64 bits (nonces 4..=67 at base 3), check consumed(base + 64)
        // before base moves, then apply base 3 -> base 68, bitmap 0.
        for n in 5..=67u64 {
            assert!(acct.apply(n), "in-window nonce {n} must apply at base 3");
        }
        assert_eq!(acct.nonce, 3);
        assert_eq!(acct.bitmap, u64::MAX);
        assert!(acct.consumed(67));
        assert!(!acct.consumed(68));
        assert!(!acct.apply(68));
        assert!(acct.apply(3));
        assert_eq!(acct.nonce, 68);
        assert_eq!(acct.bitmap, 0);
        assert!(acct.consumed(67));
        assert!(!acct.consumed(68));

        // Advance of exactly 64: bits 0..=62 set (bit 63 clear), then base applies -> base + 64,
        // bitmap 0 (exercises checked_shr(64)).
        let mut adv64 = AccountState {
            balance: 100,
            nonce: 10,
            bitmap: 0,
        };
        for n in 11..=73u64 {
            assert!(adv64.apply(n));
        }
        assert_eq!(adv64.bitmap, u64::MAX >> 1);
        assert!(!adv64.consumed(74));
        assert!(adv64.apply(10));
        assert_eq!(adv64.nonce, 74);
        assert_eq!(adv64.bitmap, 0);
        assert!(adv64.consumed(73));
        assert!(!adv64.consumed(74));

        // Shift that moves the top bit: base + 1 and base + 64 set, then base applies -> base + 2,
        // bitmap 1 << 61.
        let mut top_bit = AccountState {
            balance: 100,
            nonce: 20,
            bitmap: 0,
        };
        assert!(top_bit.apply(21));
        assert!(top_bit.apply(84));
        assert_eq!(top_bit.bitmap, (1u64 << 0) | (1u64 << 63));
        assert!(top_bit.consumed(84));
        assert!(!top_bit.consumed(85));
        assert!(top_bit.apply(20));
        assert_eq!(top_bit.nonce, 22);
        assert_eq!(top_bit.bitmap, 1u64 << 61);
        assert!(top_bit.consumed(84));
        assert!(!top_bit.apply(84));
        assert!(top_bit.apply(85));

        // u64::MAX must be rejected even when within 64 of base.
        let mut near_max = AccountState {
            balance: 10,
            nonce: u64::MAX - 1,
            bitmap: 0,
        };
        assert!(!near_max.apply(u64::MAX));
        assert_eq!(near_max.nonce, u64::MAX - 1);
        assert_eq!(near_max.bitmap, 0);
        assert!(near_max.apply(u64::MAX - 1));
        assert_eq!(near_max.nonce, u64::MAX);
        assert!(!near_max.apply(u64::MAX));
    }

    #[test]
    fn submission_and_column_codec_bounds_and_truncation() {
        let mut tags = Tags::new(13);
        for i in 0..6u8 {
            let tag = TagKey::new([i; 32]).tag(
                Binding::None,
                Epoch::zero(),
                Participant::new(0),
                &Sha256Digest::from([i; 32]),
                13,
            );
            tags.push(&tag);
        }
        let sub = Submission {
            transaction: sample_tx(2),
            tags: tags.clone(),
        };
        let enc = sub.encode();
        assert_eq!(enc.len(), sub.encode_size());
        assert!(enc.len() <= Submission::max_encode_size(6, 13));
        let exact6 = RangeCfg::from(6..=6);
        assert_eq!(
            Submission::decode_cfg(enc.clone(), &(exact6, 13)).unwrap(),
            sub
        );
        assert_eq!(
            Submission::decode_cfg(enc.clone(), &(RangeCfg::from(..=6), 13)).unwrap(),
            sub
        );
        // Must respect configured tag count range.
        assert!(Submission::decode_cfg(enc.clone(), &(RangeCfg::from(..=5), 13)).is_err());
        assert!(Submission::decode_cfg(enc.clone(), &(RangeCfg::from(7..=7), 13)).is_err());
        assert!(Submission::decode_cfg(enc.clone(), &(exact6, 0)).is_err());
        assert!(Submission::decode_cfg(Copying(&enc[..enc.len() - 1]), &(exact6, 13)).is_err());
        let mut trailing = enc.to_vec();
        trailing.push(0);
        assert!(Submission::decode_cfg(Copying(&trailing), &(exact6, 13)).is_err());

        // Column round trip, max_transactions bound, truncation, and trailing bytes.
        let col = Column {
            block: Sha256Digest::from([7u8; 32]),
            tags,
        };
        let c_enc = col.encode();
        assert_eq!(c_enc.len(), col.encode_size());
        assert!(c_enc.len() <= Column::max_encode_size(13, 6));
        assert_eq!(Column::decode_cfg(c_enc.clone(), &(13, 6)).unwrap(), col);
        assert!(Column::decode_cfg(c_enc.clone(), &(13, 5)).is_err());
        assert!(Column::decode_cfg(Copying(&c_enc[..c_enc.len() - 1]), &(13, 6)).is_err());
        let mut trailing = c_enc.to_vec();
        trailing.push(0);
        assert!(Column::decode_cfg(Copying(&trailing), &(13, 6)).is_err());
    }

    #[test]
    fn block_codec_bounds_duplicates_digests_and_extreme_sizes() {
        let mut rng = test_rng();
        let max_report = Report::new(&[false; Report::MAX_ENTRIES]);
        assert_eq!(max_report.encode().len(), Report::MAX_ENCODE_SIZE);

        // Extreme-value max_encode_size checks at n = 6 (full MAX_ENTRIES) and n = 11 with max-size reports.
        for (n, max_txs) in [(6u32, Report::MAX_ENTRIES), (11u32, 32usize)] {
            let proposal = Proposal {
                round: Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
                parent: View::new(u64::MAX - 1),
                payload: test_commitment(Sha256Digest::from([0xaa; 32]), n),
            };
            let (leader, notarization) = build_notarization(&mut rng, n, &max_report, proposal);
            let txs: Vec<Transaction> = (0..max_txs).map(|i| sample_tx(i as u8)).collect();
            let block = Block::new(
                SimplexContext {
                    round: Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
                    leader,
                    parent: (
                        View::new(u64::MAX - 1),
                        test_commitment(Sha256Digest::from([0xbb; 32]), n),
                    ),
                },
                Height::new(u64::MAX),
                Some(notarization),
                txs,
            );
            let cfg = BlockCfg {
                participants: n as usize,
                max_transactions: max_txs,
            };
            let encoded = block.encode();
            assert_eq!(encoded.len(), block.encode_size());
            assert!(encoded.len() <= Block::max_encode_size(&cfg));
            let decoded = Block::decode_cfg(encoded.clone(), &cfg).unwrap();
            assert_eq!(decoded, block);
            assert_eq!(decoded.encode(), encoded);
            assert_eq!(block.digest(), Sha256::hash(&[&encoded]));
            assert_eq!(decoded.parent(), block.context.parent.1.block());
            assert_eq!(decoded.context(), block.context);
            assert_eq!(decoded.height(), block.height);

            // One over max_transactions fails.
            let tighter = BlockCfg {
                participants: n as usize,
                max_transactions: max_txs - 1,
            };
            assert!(Block::decode_cfg(encoded.clone(), &tighter).is_err());
            // Participant count below the notarization's signer count fails.
            let fewer_signers = BlockCfg {
                participants: (n - 1) as usize,
                max_transactions: max_txs,
            };
            assert!(Block::decode_cfg(encoded.clone(), &fewer_signers).is_err());
            // Truncation and trailing bytes fail.
            assert!(Block::decode_cfg(Copying(&encoded[..encoded.len() - 1]), &cfg).is_err());
            let mut trailing = encoded.to_vec();
            trailing.push(0);
            assert!(Block::decode_cfg(Copying(&trailing), &cfg).is_err());
        }

        // A block carrying Report::MAX_ENTRIES + 1 transfers must be rejected even when the
        // caller supplies a BlockCfg larger than Report::MAX_ENTRIES.
        let over_cap = Report::MAX_ENTRIES + 1;
        let over_proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(1)),
            parent: View::zero(),
            payload: test_commitment(Sha256Digest::from([0xcc; 32]), 6),
        };
        let (over_leader, _) = build_notarization(&mut rng, 6, &Report::empty(), over_proposal);
        let over_block = Block::new(
            SimplexContext {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader: over_leader,
                parent: (
                    View::zero(),
                    test_commitment(Sha256Digest::from([0xdd; 32]), 6),
                ),
            },
            Height::new(1),
            None,
            vec![sample_tx(1); over_cap],
        );
        let over_encoded = over_block.encode();
        for cfg_max in [Report::MAX_ENTRIES, over_cap + 10, usize::MAX] {
            let err = Block::decode_cfg(
                over_encoded.clone(),
                &BlockCfg {
                    participants: 6,
                    max_transactions: cfg_max,
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, Error::InvalidLength(len) if len == over_cap),
                "expected InvalidLength({over_cap}) for cfg_max={cfg_max}, got {err:?}"
            );
        }

        // Exact check of Block::max_encode_size formula so no term can be dropped silently.
        let exact_cfg = BlockCfg {
            participants: 6,
            max_transactions: 16,
        };
        let expected_bound = SimplexContext::<BlockCommitment, ValidatorKey>::MAX_ENCODE_SIZE
            + Height::MAX_ENCODE_SIZE
            + bool::SIZE
            + Notarization::<ConsensusScheme, BlockCommitment>::max_encode_size(6)
            + MAX_U32_VARINT_SIZE
            + MAX_U32_VARINT_SIZE
            + 16 * MAX_COMPACT_BLOCK_TX_SIZE;
        assert_eq!(Block::max_encode_size(&exact_cfg), expected_bound);

        // Genesis block is deterministic across independent constructions.
        let genesis_cfg = coding_types::coding_config_for_participants(6);
        let genesis = Block::genesis(genesis_cfg);
        let genesis_again = Block::genesis(genesis_cfg);
        assert_eq!(genesis, genesis_again);
        assert_eq!(genesis.digest(), genesis_again.digest());
        assert_eq!(genesis.height(), Height::zero());
        assert_eq!(genesis.parent(), Sha256Digest::EMPTY);
        assert!(genesis.notarization.is_none());
        assert!(genesis.transactions.is_empty());
        let cfg = BlockCfg {
            participants: 6,
            max_transactions: 8,
        };
        assert_eq!(Block::decode_cfg(genesis.encode(), &cfg).unwrap(), genesis);

        // Height-2 block with parent notarization, duplicate transactions, and digest checks.
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_TEST", 6);
        let dup = sample_tx(9);
        let parent_commitment = test_commitment(Sha256::hash(&[b"height-1-block"]), 6);
        let (_, r) = build_notarization(
            &mut rng,
            6,
            &Report::empty(),
            Proposal {
                round: Round::new(Epoch::zero(), View::new(1)),
                parent: View::zero(),
                payload: parent_commitment,
            },
        );
        let block = Block::new(
            SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), parent_commitment),
            },
            Height::new(2),
            Some(r),
            vec![dup, dup],
        );
        assert_eq!(Block::decode_cfg(block.encode(), &cfg).unwrap(), block);

        let base = block.digest();
        let mut ctx_round = block.consensus_context().clone();
        ctx_round.round = Round::new(Epoch::zero(), View::new(3));
        assert_ne!(
            base,
            Block::new(
                ctx_round,
                block.height(),
                block.notarization().cloned(),
                block.transactions().to_vec(),
            )
            .digest()
        );
        let mut ctx_leader = block.consensus_context().clone();
        ctx_leader.leader = fix.participants[1].clone();
        assert_ne!(
            base,
            Block::new(
                ctx_leader,
                block.height(),
                block.notarization().cloned(),
                block.transactions().to_vec(),
            )
            .digest()
        );
        let mut ctx_parent = block.consensus_context().clone();
        ctx_parent.parent = (
            View::new(1),
            test_commitment(Sha256Digest::from([1u8; 32]), 6),
        );
        assert_ne!(
            base,
            Block::new(
                ctx_parent,
                block.height(),
                block.notarization().cloned(),
                block.transactions().to_vec(),
            )
            .digest()
        );
        assert_ne!(
            base,
            Block::new(
                block.consensus_context().clone(),
                Height::new(3),
                block.notarization().cloned(),
                block.transactions().to_vec(),
            )
            .digest()
        );
        assert_ne!(
            base,
            Block::new(
                block.consensus_context().clone(),
                block.height(),
                None,
                block.transactions().to_vec(),
            )
            .digest()
        );
        let mut popped = block.transactions().to_vec();
        popped.pop();
        assert_ne!(
            base,
            Block::new(
                block.consensus_context().clone(),
                block.height(),
                block.notarization().cloned(),
                popped,
            )
            .digest()
        );

        // Compact encoding rejects invalid sender table lengths, duplicate senders, non-canonical
        // first-appearance indices, and unreferenced senders.
        let mut header = Vec::new();
        genesis.context.write(&mut header);
        genesis.height.write(&mut header);
        genesis.notarization.write(&mut header);
        let a1 = Account::from_bytes([1u8; 32]);
        let a2 = Account::from_bytes([2u8; 32]);
        let to = Account::from_bytes([9u8; 32]);
        // Non-empty tx list with empty sender table.
        let mut zero_senders = header.clone();
        UInt(1u32).write(&mut zero_senders);
        UInt(0u32).write(&mut zero_senders);
        assert!(Block::decode_cfg(Copying(&zero_senders), &cfg).is_err());
        // More senders than transactions.
        let mut excess_senders = header.clone();
        UInt(1u32).write(&mut excess_senders);
        UInt(2u32).write(&mut excess_senders);
        a1.write(&mut excess_senders);
        a2.write(&mut excess_senders);
        assert!(Block::decode_cfg(Copying(&excess_senders), &cfg).is_err());
        // Duplicate sender in table (tx_count=2, sender_count=2, senders=[a1, a1]).
        let mut dup_sender = header.clone();
        UInt(2u32).write(&mut dup_sender);
        UInt(2u32).write(&mut dup_sender);
        a1.write(&mut dup_sender);
        a1.write(&mut dup_sender);
        for idx in [0u32, 1u32] {
            UInt(idx).write(&mut dup_sender);
            UInt(0u64).write(&mut dup_sender);
            UInt(0u64).write(&mut dup_sender);
            to.write(&mut dup_sender);
            UInt(1u64).write(&mut dup_sender);
        }
        assert!(Block::decode_cfg(Copying(&dup_sender), &cfg).is_err());
        // Non-canonical first-appearance index (references sender 1 before sender 0).
        let mut bad_order = header.clone();
        UInt(2u32).write(&mut bad_order);
        UInt(2u32).write(&mut bad_order);
        a1.write(&mut bad_order);
        a2.write(&mut bad_order);
        for idx in [1u32, 0u32] {
            UInt(idx).write(&mut bad_order);
            UInt(0u64).write(&mut bad_order);
            UInt(0u64).write(&mut bad_order);
            to.write(&mut bad_order);
            UInt(1u64).write(&mut bad_order);
        }
        assert!(Block::decode_cfg(Copying(&bad_order), &cfg).is_err());
        // Unreferenced sender in table (both txs reference sender 0, sender 1 unused).
        let mut unused_sender = header;
        UInt(2u32).write(&mut unused_sender);
        UInt(2u32).write(&mut unused_sender);
        a1.write(&mut unused_sender);
        a2.write(&mut unused_sender);
        for _ in 0..2 {
            UInt(0u32).write(&mut unused_sender);
            UInt(0u64).write(&mut unused_sender);
            UInt(0u64).write(&mut unused_sender);
            to.write(&mut unused_sender);
            UInt(1u64).write(&mut unused_sender);
        }
        assert!(Block::decode_cfg(Copying(&unused_sender), &cfg).is_err());
    }

    #[test]
    fn block_cached_encoding_matches_reference_over_random_blocks() {
        use rand::RngExt as _;

        // Independent uncached reference encoder for the compact block wire format.
        fn reference_encode(block: &Block) -> Vec<u8> {
            let mut out = Vec::new();
            block.consensus_context().write(&mut out);
            block.height().write(&mut out);
            block.notarization().cloned().write(&mut out);
            let txs = block.transactions();
            let mut by_sender: HashMap<Account, u32> = HashMap::new();
            let mut senders: Vec<Account> = Vec::new();
            let mut indices: Vec<u32> = Vec::with_capacity(txs.len());
            for tx in txs {
                let idx = *by_sender.entry(tx.account).or_insert_with(|| {
                    let next = senders.len() as u32;
                    senders.push(tx.account);
                    next
                });
                indices.push(idx);
            }
            UInt(txs.len() as u32).write(&mut out);
            UInt(senders.len() as u32).write(&mut out);
            for s in &senders {
                s.write(&mut out);
            }
            for (tx, idx) in txs.iter().zip(indices) {
                UInt(idx).write(&mut out);
                UInt(tx.epoch.get()).write(&mut out);
                UInt(tx.nonce).write(&mut out);
                tx.to.write(&mut out);
                UInt(tx.amount).write(&mut out);
            }
            out
        }

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_A3_TEST", 6);
        let parent_commit = test_commitment(Sha256::hash(&[b"a3-parent"]), 6);
        let (_, r) = build_notarization(
            &mut rng,
            6,
            &Report::empty(),
            Proposal {
                round: Round::new(Epoch::zero(), View::new(1)),
                parent: View::zero(),
                payload: parent_commit,
            },
        );
        let cfg = BlockCfg {
            participants: 6,
            max_transactions: 2048,
        };

        for case in 0..32usize {
            let n_txs = match case {
                0 => 0,
                1 => 1,
                2 => 2,
                _ => rng.random_range(1..=512),
            };
            let n_senders = rng.random_range(1..=n_txs.clamp(1, 64));
            let senders: Vec<Account> = (0..n_senders)
                .map(|_| {
                    let mut raw = [0u8; 32];
                    rng.fill(&mut raw);
                    Account::from_bytes(raw)
                })
                .collect();
            let mut txs = Vec::with_capacity(n_txs);
            for _ in 0..n_txs {
                let mut to = [0u8; 32];
                rng.fill(&mut to);
                txs.push(Transaction {
                    account: senders[rng.random_range(0..n_senders)],
                    epoch: Epoch::new(rng.random_range(0..=1_000_000)),
                    nonce: rng.random(),
                    to: Account::from_bytes(to),
                    amount: rng.random(),
                });
            }
            let notarization = (case % 2 == 0).then(|| r.clone());
            let block = Block::new(
                SimplexContext {
                    round: Round::new(Epoch::zero(), View::new(case as u64 + 2)),
                    leader: fix.participants[case % 6].clone(),
                    parent: (View::new(case as u64 + 1), parent_commit),
                },
                Height::new(case as u64 + 2),
                notarization,
                txs,
            );

            let ref_bytes = reference_encode(&block);
            let ref_digest = Sha256::hash(&[&ref_bytes]);

            // Exercise digest -> encode_size -> write -> clone -> decode in varied orders.
            if case % 3 == 0 {
                assert_eq!(block.digest(), ref_digest);
                assert_eq!(block.encode_size(), ref_bytes.len());
                assert_eq!(block.encode().as_ref(), ref_bytes.as_slice());
            } else if case % 3 == 1 {
                assert_eq!(block.encode_size(), ref_bytes.len());
                assert_eq!(block.encode().as_ref(), ref_bytes.as_slice());
                assert_eq!(block.digest(), ref_digest);
            } else {
                assert_eq!(block.encode().as_ref(), ref_bytes.as_slice());
                assert_eq!(block.digest(), ref_digest);
                assert_eq!(block.encode_size(), ref_bytes.len());
            }

            let cloned = block.clone();
            assert_eq!(cloned, block);
            assert_eq!(cloned.encode().as_ref(), ref_bytes.as_slice());
            assert_eq!(cloned.digest(), ref_digest);

            let decoded = Block::decode_cfg(Copying(&ref_bytes), &cfg).unwrap();
            assert_eq!(decoded, block);
            assert_eq!(decoded.encode().as_ref(), ref_bytes.as_slice());
            assert_eq!(decoded.digest(), ref_digest);
        }
    }

    #[test]
    fn block_decode_rejects_non_minimal_varints_and_matches_digest_across_buffer_shapes() {
        use commonware_codec::Viewing;
        use rand::RngExt as _;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_TYPES_A5", 6);
        let parent_commit = test_commitment(Sha256::hash(&[b"a5-parent"]), 6);
        let make_ctx = |view: u64| SimplexContext {
            round: Round::new(Epoch::zero(), View::new(view)),
            leader: fix.participants[(view as usize) % fix.participants.len()].clone(),
            parent: (View::new(view.saturating_sub(1)), parent_commit),
        };
        let cfg = BlockCfg {
            participants: 6,
            max_transactions: 128,
        };

        // Non-minimal varint encodings of 0 (0x80 0x00) and 1 (0x81 0x00) must be rejected at
        // every varint position in the block header and body.
        let ctx = make_ctx(1);
        let sender = Account::from_bytes([7u8; 32]);
        let recipient = Account::from_bytes([8u8; 32]);
        let build_raw = |height_bytes: &[u8],
                         tx_count_bytes: &[u8],
                         sender_count_bytes: &[u8],
                         sender_idx_bytes: &[u8],
                         epoch_bytes: &[u8],
                         nonce_bytes: &[u8],
                         amount_bytes: &[u8]|
         -> Vec<u8> {
            let mut out = Vec::new();
            ctx.write(&mut out);
            out.extend_from_slice(height_bytes);
            out.push(0); // notarization = None
            out.extend_from_slice(tx_count_bytes);
            out.extend_from_slice(sender_count_bytes);
            sender.write(&mut out);
            out.extend_from_slice(sender_idx_bytes);
            out.extend_from_slice(epoch_bytes);
            out.extend_from_slice(nonce_bytes);
            recipient.write(&mut out);
            out.extend_from_slice(amount_bytes);
            out
        };

        // Canonical baseline succeeds.
        let good = build_raw(&[1], &[1], &[1], &[0], &[0], &[1], &[1]);
        assert!(Block::decode_cfg(Copying(&good), &cfg).is_ok());

        // Each varint replaced with a non-minimal 2-byte encoding must fail.
        for bad in [
            build_raw(&[0x81, 0x00], &[1], &[1], &[0], &[0], &[1], &[1]),
            build_raw(&[1], &[0x81, 0x00], &[1], &[0], &[0], &[1], &[1]),
            build_raw(&[1], &[1], &[0x81, 0x00], &[0], &[0], &[1], &[1]),
            build_raw(&[1], &[1], &[1], &[0x80, 0x00], &[0], &[1], &[1]),
            build_raw(&[1], &[1], &[1], &[0], &[0x80, 0x00], &[1], &[1]),
            build_raw(&[1], &[1], &[1], &[0], &[0], &[0x81, 0x00], &[1]),
            build_raw(&[1], &[1], &[1], &[0], &[0], &[1], &[0x81, 0x00]),
        ] {
            assert!(
                Block::decode_cfg(Copying(&bad), &cfg).is_err(),
                "non-minimal varint must be rejected"
            );
        }

        // Decoded blocks from Viewing(&Bytes), owned Bytes, Copying(&[u8]), and fragmented
        // Chain buffers (split across header, sender table, and entries) must all produce the
        // exact same digest and canonical encoding as freshly constructed blocks.
        for case in 0..16u64 {
            let tx_count = rng.random_range(0usize..=64);
            let distinct = if tx_count == 0 {
                0
            } else {
                rng.random_range(1usize..=tx_count.min(12))
            };
            let senders: Vec<Account> = (0..distinct)
                .map(|i| {
                    Account::from_bytes([(i as u8).wrapping_mul(17).wrapping_add(case as u8); 32])
                })
                .collect();
            let txs: Vec<Transaction> = (0..tx_count)
                .map(|j| Transaction {
                    account: senders[rng.random_range(0..distinct)],
                    epoch: Epoch::new(rng.random_range(0..4)),
                    nonce: rng.random_range(0..100_000),
                    to: Account::from_bytes([(j as u8).wrapping_add(3); 32]),
                    amount: rng.random_range(1..10_000),
                })
                .collect();
            let notarization = (case % 2 == 1).then(|| {
                let report = if tx_count == 0 {
                    Report::empty()
                } else {
                    Report::new(&vec![true; tx_count])
                };
                build_notarization(
                    &mut rng,
                    6,
                    &report,
                    Proposal {
                        round: Round::new(Epoch::zero(), View::new(case + 1)),
                        parent: View::new(case),
                        payload: parent_commit,
                    },
                )
                .1
            });
            let block = Block::new(make_ctx(case + 2), Height::new(case + 1), notarization, txs);
            let encoded = block.encode();
            let expected_digest = block.digest();

            // 1. Viewing(&Bytes)
            let mut view = Viewing::new(&encoded);
            let from_view = Block::read_cfg(&mut view, &cfg).unwrap();
            assert_eq!(view.remaining(), 0);
            assert_eq!(from_view.digest(), expected_digest);
            assert_eq!(from_view.encode(), encoded);

            // 2. Owned Bytes
            let from_bytes = Block::decode_cfg(encoded.clone(), &cfg).unwrap();
            assert_eq!(from_bytes.digest(), expected_digest);
            assert_eq!(from_bytes.encode(), encoded);

            // 3. Fragmented Chain buffer (exercises lazy decode path with trailing bytes)
            let split1 = encoded.len() / 3;
            let split2 = (encoded.len() * 2) / 3;
            let mut tail = encoded.slice(split2..).to_vec();
            tail.extend_from_slice(&[0xaa, 0xbb]);
            let mut chained = encoded
                .slice(..split1)
                .chain(encoded.slice(split1..split2))
                .chain(Bytes::from(tail));
            let from_chain = Block::read_cfg(&mut chained, &cfg).unwrap();
            assert_eq!(chained.remaining(), 2);
            let cloned_chain = from_chain.clone();
            assert_eq!(from_chain.digest(), expected_digest);
            assert_eq!(from_chain.encode(), encoded);
            assert_eq!(cloned_chain.digest(), expected_digest);
        }

        // Large standalone block decoded from Viewing shares the body slice zero-copy,
        // while a block whose body is small or a minority of a larger frame copies instead
        // of pinning the outer allocation.
        let large_cfg = BlockCfg {
            participants: 6,
            max_transactions: 512,
        };
        let large_txs: Vec<Transaction> = (0..256u64)
            .map(|j| Transaction {
                account: Account::from_bytes([(j % 32) as u8; 32]),
                epoch: Epoch::zero(),
                nonce: j,
                to: Account::from_bytes([0xee; 32]),
                amount: 10 + j,
            })
            .collect();
        let large_block = Block::new(make_ctx(50), Height::new(50), None, large_txs);
        let large_encoded = large_block.encode();
        let outer_start = large_encoded.as_ptr() as usize;
        let outer_end = outer_start + large_encoded.len();

        let mut large_view = Viewing::new(&large_encoded);
        let decoded_large = Block::read_cfg(&mut large_view, &large_cfg).unwrap();
        let body_ptr = decoded_large.encoded_body().as_ptr() as usize;
        assert!(
            (outer_start..outer_end).contains(&body_ptr),
            "large standalone body should share the Viewing buffer zero-copy"
        );
        assert!(decoded_large.cached_digest.get().is_some());
        assert_eq!(decoded_large.digest(), large_block.digest());

        // Embedding the same large block inside a frame more than 2x its body copies the body
        // instead of pinning the oversized outer buffer.
        let mut oversized = large_encoded.to_vec();
        oversized.resize(large_encoded.len() * 3, 0xaa);
        let oversized = Bytes::from(oversized);
        let frame_start = oversized.as_ptr() as usize;
        let frame_end = frame_start + oversized.len();
        let mut sparse_view = Viewing::new(&oversized);
        let decoded_sparse = Block::read_cfg(&mut sparse_view, &large_cfg).unwrap();
        let sparse_ptr = decoded_sparse.encoded_body().as_ptr() as usize;
        assert!(
            !(frame_start..frame_end).contains(&sparse_ptr),
            "body occupying less than half the outer frame must not pin the outer buffer"
        );
        assert_eq!(decoded_sparse.digest(), large_block.digest());
        assert_eq!(decoded_sparse.encode(), large_encoded);

        // Empty block decoded from a large buffer uses static bytes and does not pin the frame.
        let empty_block = Block::new(make_ctx(51), Height::new(51), None, Vec::new());
        let empty_encoded = empty_block.encode();
        let empty_start = empty_encoded.as_ptr() as usize;
        let empty_end = empty_start + empty_encoded.len();
        let mut empty_view = Viewing::new(&empty_encoded);
        let decoded_empty = Block::read_cfg(&mut empty_view, &large_cfg).unwrap();
        let empty_ptr = decoded_empty.encoded_body().as_ptr() as usize;
        assert!(
            !(empty_start..empty_end).contains(&empty_ptr),
            "empty body must not pin the input buffer"
        );
        assert_eq!(decoded_empty.digest(), empty_block.digest());
    }

    #[test]
    fn executed_and_outcome_codec_bounds_and_digests() {
        // Outcome round trip and invalid enum tag.
        for outcome in [Outcome::Rejected, Outcome::Dropped, Outcome::Applied] {
            let enc = outcome.encode();
            assert_eq!(enc.len(), Outcome::SIZE);
            assert_eq!(Outcome::decode(enc).unwrap(), outcome);
        }
        assert!(Outcome::decode(Copying(&[3u8])).is_err());
        assert!(Outcome::decode(Copying(&[])).is_err());

        // Genesis Executed.
        let target = sample_state_target(1, 0, 1);
        let genesis = Executed::genesis(target);
        assert_eq!(genesis.height(), Height::zero());
        assert_eq!(genesis.parent(), Sha256Digest::EMPTY);
        assert_eq!(genesis.input(), None);
        assert_eq!(genesis.settled(), Some(&[][..]));
        assert_eq!(genesis.pending(), Some(&[][..]));
        assert_eq!(Executed::decode_cfg(genesis.encode(), &4).unwrap(), genesis);

        // Full Executed: round trip, limits, truncation, trailing bytes, field digests.
        let tx1 = sample_tx(1);
        let tx2 = sample_tx(2);
        let exec = Executed {
            height: Height::new(2),
            parent: genesis.digest(),
            input: Some(Sha256Digest::from([9u8; 32])),
            leader: Some(Participant::new(3)),
            state: sample_state_target(5, 0, 4),
            transfers: Some(ExecutedTransfers {
                settled: vec![
                    (tx1.account, tx1.digest(), Outcome::Applied),
                    (tx2.account, tx2.digest(), Outcome::Rejected),
                ],
                pending: vec![tx1, tx2],
            }),
        };
        let enc = exec.encode();
        assert_eq!(enc.len(), exec.encode_size());
        let decoded = Executed::decode_cfg(enc.clone(), &2).unwrap();
        assert_eq!(decoded, exec);
        assert_eq!(decoded.encode(), enc);
        assert_eq!(decoded.input(), exec.input);

        // Compact Executed: omits transfer lists, round trips, rejects invalid option tag.
        let compact = Executed {
            transfers: None,
            ..exec.clone()
        };
        assert_eq!(compact.settled(), None);
        assert_eq!(compact.pending(), None);
        let compact_enc = compact.encode();
        assert_eq!(compact_enc.len(), compact.encode_size());
        assert_eq!(*compact_enc.last().unwrap(), 0u8);
        assert_eq!(
            Executed::decode_cfg(compact_enc.clone(), &0).unwrap(),
            compact
        );
        let mut bad_tag = compact_enc.to_vec();
        *bad_tag.last_mut().unwrap() = 2u8;
        assert!(Executed::decode_cfg(Copying(&bad_tag), &2).is_err());
        assert!(Executed::decode_cfg(Copying(&compact_enc[..compact_enc.len() - 1]), &2).is_err());
        let mut compact_trailing = compact_enc.to_vec();
        compact_trailing.push(0);
        assert!(Executed::decode_cfg(Copying(&compact_trailing), &2).is_err());

        // Compact form is distinct from a full form with empty lists.
        let empty_full = Executed {
            transfers: Some(ExecutedTransfers::empty()),
            ..compact.clone()
        };
        assert_ne!(compact.digest(), empty_full.digest());
        assert_eq!(empty_full.encode_size(), compact.encode_size() + 2);

        // One over max_transactions fails for settled and for pending.
        assert!(Executed::decode_cfg(enc.clone(), &1).is_err());
        let mut over_pending = exec.clone();
        over_pending.transfers.as_mut().unwrap().settled.clear();
        assert!(Executed::decode_cfg(over_pending.encode(), &1).is_err());
        assert!(Executed::decode_cfg(Copying(&enc[..enc.len() - 1]), &2).is_err());
        let mut trailing = enc.to_vec();
        trailing.push(0);
        assert!(Executed::decode_cfg(Copying(&trailing), &2).is_err());

        // Every field changes digest.
        let base = exec.digest();
        let mut e = exec.clone();
        e.height = Height::new(3);
        assert_ne!(base, e.digest());
        let mut e = exec.clone();
        e.parent = Sha256Digest::from([2u8; 32]);
        assert_ne!(base, e.digest());
        let mut e = exec.clone();
        e.input = None;
        assert_ne!(base, e.digest());
        let mut e = exec.clone();
        e.leader = Some(Participant::new(4));
        assert_ne!(base, e.digest());
        let mut e = exec.clone();
        e.state = sample_state_target(6, 0, 4);
        assert_ne!(base, e.digest());
        let mut e = exec.clone();
        e.state = sample_state_target(5, 0, 5);
        assert_ne!(base, e.digest());
        let mut e = exec.clone();
        e.transfers.as_mut().unwrap().settled[0].2 = Outcome::Dropped;
        assert_ne!(base, e.digest());
        let mut e = exec.clone();
        e.transfers.as_mut().unwrap().pending.pop();
        assert_ne!(base, e.digest());
        let mut e = exec;
        e.transfers = None;
        assert_ne!(base, e.digest());
    }

    #[test]
    fn compact_tx_body_append_matches_full_encode() {
        use rand::RngExt as _;

        let sender_account = |id: u16| -> Account {
            let mut bytes = [0u8; 32];
            bytes[..2].copy_from_slice(&id.to_le_bytes());
            Account::from_bytes(bytes)
        };

        // Deterministic boundary case: 127 distinct senders in prefix (1-byte UInt count and
        // indices) plus 25 new distinct senders and repeats in suffix (crossing 127 -> 152,
        // 1-byte to 2-byte UInt varints during append).
        let prefix_127: Vec<Transaction> = (0..127u16)
            .map(|i| Transaction {
                account: sender_account(i),
                epoch: Epoch::new(1),
                nonce: u64::from(i),
                to: sender_account(500 + i),
                amount: u64::from(i) + 1,
            })
            .collect();
        let suffix_cross: Vec<Transaction> = (127..152u16)
            .chain([0u16, 63, 126, 127, 128, 151])
            .enumerate()
            .map(|(n, id)| Transaction {
                account: sender_account(id),
                epoch: Epoch::new(2),
                nonce: 1000 + n as u64,
                to: sender_account(700 + id),
                amount: 10 + n as u64,
            })
            .collect();
        let mut combined_cross = prefix_127.clone();
        combined_cross.extend_from_slice(&suffix_cross);
        let parallel = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(commonware_utils::NZUsize!(2)),
        )
        .unwrap();
        let slots_127: Vec<u32> = (0..127u32).map(|i| i * 2 + 1).collect();
        let builder_cross =
            CompactTxBody::from_transactions_with_slots(&prefix_127, &slots_127, 300, &parallel);
        assert_eq!(builder_cross.senders.len(), 127);
        assert_eq!(builder_cross.encoded, encode_transactions(&prefix_127));
        let encoded_cross = builder_cross.append_and_encode(&suffix_cross, &parallel);
        assert_eq!(encoded_cross, encode_transactions(&combined_cross));
        let decoded_cross = decode_transactions(&mut Copying(encoded_cross.as_ref()), 256).unwrap();
        assert_eq!(decoded_cross, combined_cross);

        let mut rng = test_rng();
        for (prefix_len, suffix_len) in [
            (0usize, 0usize),
            (0, 1),
            (1, 0),
            (5, 5),
            (64, 64),
            (127, 20),
            (127, 64),
            (256, 256),
            (4500, 2500),
        ] {
            let mut make_tx = || {
                let id = rng.random_range(0..200u16);
                let tx = Transaction {
                    account: sender_account(id),
                    epoch: Epoch::new(rng.random_range(0..=3)),
                    nonce: rng.random_range(0..10_000),
                    to: Account::from_bytes([rng.random_range(1..=200u8); 32]),
                    amount: rng.random_range(1..1_000_000),
                };
                (tx, u32::from(id) * 3)
            };
            let prefix_pairs: Vec<(Transaction, u32)> =
                (0..prefix_len).map(|_| make_tx()).collect();
            let prefix: Vec<Transaction> = prefix_pairs.iter().map(|(tx, _)| *tx).collect();
            let prefix_slots: Vec<u32> = prefix_pairs.iter().map(|(_, s)| *s).collect();
            let suffix: Vec<Transaction> = (0..suffix_len).map(|_| make_tx().0).collect();
            let mut combined = prefix.clone();
            combined.extend_from_slice(&suffix);

            let builder =
                CompactTxBody::from_transactions_with_slots(&prefix, &prefix_slots, 600, &parallel);
            assert_eq!(builder.encoded, encode_transactions(&prefix));
            assert_eq!(
                builder.append_and_encode(&suffix, &parallel),
                encode_transactions(&combined)
            );
            let builder_seq = CompactTxBody::from_transactions_with(&prefix, &Sequential);
            assert_eq!(builder_seq.into_encoded(), encode_transactions(&prefix));
        }
    }

    #[test]
    fn column_message_codec_bounds_and_early_id_roundtrip() {
        let key = TagKey::new([0x55; 32]);
        let make_tags = |bits: u32, count: usize, salt: u8| {
            let mut tags = Tags::new(bits);
            for i in 0..count {
                let d = Sha256Digest::from([salt.wrapping_add(i as u8); 32]);
                tags.push(&key.tag(Binding::None, Epoch::zero(), Participant::new(0), &d, bits));
            }
            tags
        };

        let block = Sha256Digest::from([0xab; 32]);
        let id: EarlyId = [0x42; 16];
        let id_other: EarlyId = [0x43; 16];
        let prefix = make_tags(25, 4, 1);
        let tail = make_tags(25, 2, 100);

        let full = ColumnMessage::Full(Column {
            block,
            tags: prefix.clone(),
        });
        let early = ColumnMessage::Early(EarlyColumn {
            id,
            tags: prefix.clone(),
        });
        let early_other = ColumnMessage::Early(EarlyColumn {
            id: id_other,
            tags: prefix,
        });
        assert_ne!(early.encode(), early_other.encode());

        let final_empty = ColumnMessage::Final(ColumnFinal {
            block,
            early_id: id,
            tail_tags: Tags::new(25),
        });
        // Empty-tail ColumnFinal wire size: 1 B tag + 32 B block + 16 B id + 1 B varint len(0).
        assert_eq!(final_empty.encode().len(), 50);

        let final_tail = ColumnMessage::Final(ColumnFinal {
            block,
            early_id: id,
            tail_tags: tail,
        });

        let cfg = (25u32, 6usize);
        for msg in [&full, &early, &final_empty, &final_tail] {
            let enc = msg.encode();
            assert_eq!(enc.len(), msg.encode_size());
            assert!(enc.len() <= ColumnMessage::max_encode_size(25, 6));
            assert_eq!(ColumnMessage::decode_cfg(enc.clone(), &cfg).unwrap(), *msg);
            assert!(ColumnMessage::decode_cfg(Copying(&enc[..enc.len() - 1]), &cfg).is_err());
            let mut extra = enc.to_vec();
            extra.push(0);
            assert!(ColumnMessage::decode_cfg(Copying(&extra), &cfg).is_err());
        }

        // Truncated id in EarlyColumn or ColumnFinal is rejected before tag decoding.
        assert!(ColumnMessage::decode_cfg(Copying(&early.encode()[..10]), &cfg).is_err());
        assert!(ColumnMessage::decode_cfg(Copying(&final_empty.encode()[..40]), &cfg).is_err());

        // Empty EarlyColumn is rejected, as are Early/Final when cap == 0.
        let empty_early = ColumnMessage::Early(EarlyColumn {
            id,
            tags: Tags::new(25),
        });
        assert!(ColumnMessage::decode_cfg(empty_early.encode(), &cfg).is_err());
        assert!(ColumnMessage::decode_cfg(early.encode(), &(25, 0)).is_err());
        assert!(ColumnMessage::decode_cfg(final_empty.encode(), &(25, 0)).is_err());

        // ColumnFinal tail_tags must be strictly below max_txs (prefix >= 1).
        assert!(ColumnMessage::decode_cfg(final_tail.encode(), &(25, 2)).is_err());
        assert!(ColumnMessage::decode_cfg(final_tail.encode(), &(25, 3)).is_ok());

        // Unknown variant tag is rejected.
        assert!(ColumnMessage::decode_cfg(Copying(&[3u8, 0, 0]), &cfg).is_err());
    }

    #[test]
    fn compact_body_encode_entry_chunks_supplies_tx_work_multiplier() {
        use commonware_utils::sync::Mutex;
        use std::sync::Arc;

        #[derive(Clone, Debug, Default)]
        struct RecordingStrategy {
            calls: Arc<Mutex<Vec<(usize, usize)>>>,
        }

        impl Strategy for RecordingStrategy {
            fn spawn<F, T>(
                &self,
                len: usize,
                f: F,
            ) -> impl core::future::Future<Output = T> + Send + 'static + use<F, T>
            where
                F: FnOnce(Self) -> T + Send + 'static,
                T: Send + 'static,
            {
                let this = self.clone();
                Sequential.spawn(len, move |_| f(this))
            }

            fn run<R, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> R
            where
                R: Send,
                SEQ: FnOnce() -> R + Send,
                PAR: FnOnce() -> R + Send,
            {
                Sequential.run(len, serial, parallel)
            }

            fn try_run<R, E, SEQ, PAR>(
                &self,
                len: usize,
                serial: SEQ,
                parallel: PAR,
            ) -> Result<R, E>
            where
                R: Send,
                E: Send,
                SEQ: FnOnce() -> Result<R, E> + Send,
                PAR: FnOnce() -> Result<R, E> + Send,
            {
                Sequential.try_run(len, serial, parallel)
            }

            fn fold_init<I, INIT, T, R, ID, F, RD>(
                &self,
                iter: I,
                init: INIT,
                identity: ID,
                fold_op: F,
                reduce_op: RD,
            ) -> R
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                INIT: Fn() -> T + Send + Sync,
                T: Send,
                R: Send,
                ID: Fn() -> R + Send + Sync,
                F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
                RD: Fn(R, R) -> R + Send + Sync,
            {
                Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
            }

            fn try_fold<I, R, E, ID, F, RD>(
                &self,
                iter: I,
                identity: ID,
                fold_op: F,
                reduce_op: RD,
            ) -> Result<R, E>
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                R: Send,
                E: Send,
                ID: Fn() -> R + Send + Sync,
                F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
                RD: Fn(R, R) -> R + Send + Sync,
            {
                Sequential.try_fold(iter, identity, fold_op, reduce_op)
            }

            fn map_init_collect_vec_with_multiplier<I, INIT, T, F, R>(
                &self,
                iter: I,
                multiplier: usize,
                init: INIT,
                map_op: F,
            ) -> Vec<R>
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                INIT: Fn() -> T + Send + Sync,
                T: Send,
                F: Fn(&mut T, I::Item) -> R + Send + Sync,
                R: Send,
            {
                let items: Vec<I::Item> = iter.into_iter().collect();
                self.calls.lock().push((items.len(), multiplier));
                Sequential.map_init_collect_vec(items, init, map_op)
            }

            fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
            where
                A: FnOnce() -> RA + Send,
                B: FnOnce() -> RB + Send,
                RA: Send,
                RB: Send,
            {
                Sequential.join(a, b)
            }

            fn sort_by<T, C>(&self, items: &mut [T], compare: C)
            where
                T: Send,
                C: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
            {
                Sequential.sort_by(items, compare)
            }

            fn sort_unstable_by<T, C>(&self, items: &mut [T], compare: C)
            where
                T: Send,
                C: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
            {
                Sequential.sort_unstable_by(items, compare)
            }
        }

        let make_txs = |n: usize| -> Vec<Transaction> {
            (0..n as u64)
                .map(|i| Transaction {
                    account: Account::from_bytes([(i % 7) as u8; 32]),
                    epoch: Epoch::zero(),
                    nonce: i,
                    to: Account::from_bytes([99u8; 32]),
                    amount: 1 + i,
                })
                .collect()
        };

        let strat = RecordingStrategy::default();
        let small = make_txs(64);
        let small_body = CompactTxBody::from_transactions_with(&small, &strat);
        assert_eq!(*strat.calls.lock(), vec![(1, 64)]);
        assert_eq!(small_body.into_encoded(), encode_transactions(&small));
        strat.calls.lock().clear();

        let multi_n = COMPACT_ENTRY_CHUNK * 3 + 100;
        let multi = make_txs(multi_n);
        let multi_body = CompactTxBody::from_transactions_with(&multi, &strat);
        assert_eq!(*strat.calls.lock(), vec![(4, multi_n / 4)]);
        assert_eq!(multi_body.into_encoded(), encode_transactions(&multi));
    }
}

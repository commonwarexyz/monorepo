//! Core protocol types: accounts, transfers, submissions, blocks, columns, and executed log entries.

use crate::{report::Report, scheme::Scheme, tag::Tags};
use ahash::RandomState;
use bytes::BufMut;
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
use commonware_storage::{mmr, qmdb::sync::Target};
use commonware_utils::{
    Participant,
    sequence::{Array, Span},
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    ops::Deref,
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
        Sha256::hash(&[&self.encode()])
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

/// Consensus block proposed in Simplex and delivered as input to the executor.
///
/// Carries its consensus context, height, the notarization `R` of its parent (absent at height 1
/// and genesis), and the ordered transaction list `Tr`. Its digest commits to every field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Simplex consensus context (round, leader, parent view and commitment).
    pub context: SimplexContext<BlockCommitment, ValidatorKey>,
    /// Chain height (0 for genesis).
    pub height: Height,
    /// Parent notarization carrying validator reports (`None` for genesis and height 1).
    pub notarization: Option<Notarization<ConsensusScheme, BlockCommitment>>,
    /// Transactions ordered in this block (duplicates are legal).
    pub transactions: Vec<Transaction>,
}

impl Block {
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
        Self {
            context: SimplexContext {
                round: Round::new(Epoch::zero(), View::zero()),
                leader,
                parent: (View::zero(), parent_commitment),
            },
            height: Height::zero(),
            notarization: None,
            transactions: Vec::new(),
        }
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

/// Builds the canonical first-appearance unique-sender table and per-transaction sender indices.
fn build_sender_table(transactions: &[Transaction]) -> (Vec<Account>, Vec<u32>) {
    let cap = transactions.len().min(16_384);
    let mut index_by_sender =
        HashMap::<Account, u32, RandomState>::with_capacity_and_hasher(cap, RandomState::new());
    let mut senders = Vec::with_capacity(cap);
    let mut indices = Vec::with_capacity(transactions.len());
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
        indices.push(idx);
    }
    (senders, indices)
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.height.write(buf);
        self.notarization.write(buf);
        let tx_count = u32::try_from(self.transactions.len()).expect("tx count fits u32");
        let (senders, indices) = build_sender_table(&self.transactions);
        let sender_count = u32::try_from(senders.len()).expect("sender count fits u32");
        UInt(tx_count).write(buf);
        UInt(sender_count).write(buf);
        for sender in &senders {
            sender.write(buf);
        }
        for (tx, idx) in self.transactions.iter().zip(indices) {
            UInt(idx).write(buf);
            UInt(tx.epoch.get()).write(buf);
            UInt(tx.nonce).write(buf);
            tx.to.write(buf);
            UInt(tx.amount).write(buf);
        }
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        let tx_count = u32::try_from(self.transactions.len()).expect("tx count fits u32");
        let (senders, indices) = build_sender_table(&self.transactions);
        let sender_count = u32::try_from(senders.len()).expect("sender count fits u32");
        let mut tx_bytes = UInt(tx_count).encode_size()
            + UInt(sender_count).encode_size()
            + senders.len() * Account::SIZE;
        for (tx, idx) in self.transactions.iter().zip(indices) {
            tx_bytes += UInt(idx).encode_size()
                + UInt(tx.epoch.get()).encode_size()
                + UInt(tx.nonce).encode_size()
                + Account::SIZE
                + UInt(tx.amount).encode_size();
        }
        self.context.encode_size()
            + self.height.encode_size()
            + self.notarization.encode_size()
            + tx_bytes
    }
}

impl Read for Block {
    type Cfg = BlockCfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        let context = SimplexContext::read(buf)?;
        let height = Height::read(buf)?;
        let notarization = Option::<Notarization<ConsensusScheme, BlockCommitment>>::read_cfg(
            buf,
            &cfg.participants,
        )?;
        let max_txs = Report::clamp_entries(cfg.max_transactions);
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
        Ok(Self {
            context,
            height,
            notarization,
            transactions,
        })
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
        let mut hasher = Sha256::default();
        let tx_count = u32::try_from(self.transactions.len()).expect("tx count fits u32");
        let (senders, indices) = build_sender_table(&self.transactions);
        let sender_count = u32::try_from(senders.len()).expect("sender count fits u32");
        let header_size = self.context.encode_size()
            + self.height.encode_size()
            + self.notarization.encode_size()
            + UInt(tx_count).encode_size()
            + UInt(sender_count).encode_size();
        let mut buf = Vec::with_capacity(header_size.max(64 * MAX_COMPACT_BLOCK_TX_SIZE));
        self.context.write(&mut buf);
        self.height.write(&mut buf);
        self.notarization.write(&mut buf);
        UInt(tx_count).write(&mut buf);
        UInt(sender_count).write(&mut buf);
        hasher.update(&buf);
        for chunk in senders.chunks(64) {
            buf.clear();
            for sender in chunk {
                sender.write(&mut buf);
            }
            hasher.update(&buf);
        }
        for (tx_chunk, idx_chunk) in self.transactions.chunks(64).zip(indices.chunks(64)) {
            buf.clear();
            for (tx, &idx) in tx_chunk.iter().zip(idx_chunk) {
                UInt(idx).write(&mut buf);
                UInt(tx.epoch.get()).write(&mut buf);
                UInt(tx.nonce).write(&mut buf);
                tx.to.write(&mut buf);
                UInt(tx.amount).write(&mut buf);
            }
            hasher.update(&buf);
        }
        hasher.finalize().1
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
    /// Consensus round the block was proposed in.
    pub round: Round,
    /// Digest of the proposed [`Block`].
    pub block: Sha256Digest,
    /// Bit-packed MAC tags for the recipient validator, one per transaction in the block.
    pub tags: Tags,
}

impl Column {
    /// Upper bound on the encoded size of a column for `tag_bits`-bit tags and up to `max_transactions`.
    pub fn max_encode_size(tag_bits: u32, max_transactions: usize) -> usize {
        let max_txs = Report::clamp_entries(max_transactions);
        Round::MAX_ENCODE_SIZE + Sha256Digest::SIZE + Tags::max_encode_size(tag_bits, max_txs)
    }
}

impl Write for Column {
    fn write(&self, buf: &mut impl BufMut) {
        self.round.write(buf);
        self.block.write(buf);
        self.tags.write(buf);
    }
}

impl EncodeSize for Column {
    fn encode_size(&self) -> usize {
        self.round.encode_size() + self.block.encode_size() + self.tags.encode_size()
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
        let round = Round::read(buf)?;
        let block = Sha256Digest::read(buf)?;
        let tags = Tags::read_cfg(buf, &(tag_bits, RangeCfg::from(..=max_txs)))?;
        Ok(Self { round, block, tags })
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
            round: Round::new(Epoch::new(3), View::new(9)),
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
            let block = Block {
                context: SimplexContext {
                    round: Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
                    leader,
                    parent: (
                        View::new(u64::MAX - 1),
                        test_commitment(Sha256Digest::from([0xbb; 32]), n),
                    ),
                },
                height: Height::new(u64::MAX),
                notarization: Some(notarization),
                transactions: txs,
            };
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
        let block = Block {
            context: SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), parent_commitment),
            },
            height: Height::new(2),
            notarization: Some(r),
            transactions: vec![dup, dup],
        };
        assert_eq!(Block::decode_cfg(block.encode(), &cfg).unwrap(), block);

        let base = block.digest();
        let mut b = block.clone();
        b.context.round = Round::new(Epoch::zero(), View::new(3));
        assert_ne!(base, b.digest());
        let mut b = block.clone();
        b.context.leader = fix.participants[1].clone();
        assert_ne!(base, b.digest());
        let mut b = block.clone();
        b.context.parent = (
            View::new(1),
            test_commitment(Sha256Digest::from([1u8; 32]), 6),
        );
        assert_ne!(base, b.digest());
        let mut b = block.clone();
        b.height = Height::new(3);
        assert_ne!(base, b.digest());
        let mut b = block.clone();
        b.notarization = None;
        assert_ne!(base, b.digest());
        let mut b = block;
        b.transactions.pop();
        assert_ne!(base, b.digest());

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
}

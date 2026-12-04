//! Strict access-list-enforced `evm2::DatabaseRef` backed by pre-warmed QMDB
//! state plus prior-wave overlays.
//!
//! Zero QMDB or disk I/O occurs during EVM execution: every lookup resolves in
//! `O(1)` against the in-memory [`PrewarmSnapshot`] and [`StateDiff`] overlay.
//! Any read outside the transaction's effective access set returns a non-fatal
//! [`AccessViolationError`], and post-execution write verification rejects any
//! write to a resource that was only declared `AccessMode::Read`.

use crate::{
    evm::VALIDATOR_PRECOMPILE_ADDRESS,
    state::{PrewarmSnapshot, StateDiff},
    types::{AccessMode, UnsignedTx},
};
use ahash::AHashMap;
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use evm2::{AccountInfo, PendingState, bytecode::Bytecode, evm::DatabaseRef, interpreter::Word};
use std::{cell::RefCell, rc::Rc};
use thiserror::Error;

/// Error returned when EVM execution accesses state omitted from the
/// transaction's mandatory access list.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AccessViolationError {
    #[error("undeclared account read for {0}")]
    UndeclaredAccountRead(Address),
    #[error("undeclared storage read for ({address}, {slot})")]
    UndeclaredStorageRead { address: Address, slot: U256 },
    #[error("undeclared account write for {0}")]
    UndeclaredAccountWrite(Address),
    #[error("undeclared storage write for ({address}, {slot})")]
    UndeclaredStorageWrite { address: Address, slot: U256 },
    #[error("missing pre-warmed bytecode for code hash {0}")]
    MissingBytecode(B256),
}

/// Effective read/write permissions derived from a transaction's mandatory
/// access list plus its implicit sender and top-level CREATE destination.
const INLINE_RIGHTS_CAP: usize = 8;

#[derive(Clone, Debug)]
pub struct TxAccessRights {
    inline_accounts: [(Address, AccessMode); INLINE_RIGHTS_CAP],
    inline_accounts_len: u8,
    inline_storage: [(Address, U256, AccessMode); INLINE_RIGHTS_CAP],
    inline_storage_len: u8,
    use_overflow_accounts: bool,
    use_overflow_storage: bool,
    overflow_accounts: Option<AHashMap<Address, AccessMode>>,
    overflow_storage: Option<AHashMap<(Address, U256), AccessMode>>,
    /// If the transaction declared access to [`VALIDATOR_PRECOMPILE_ADDRESS`],
    /// that mode governs all internal storage slots of the precompile.
    pub validator_precompile_mode: Option<AccessMode>,
    /// Block coinbase address.
    pub block_coinbase: Address,
}

impl TxAccessRights {
    /// Builds effective access rights for `tx` sent by `sender`.
    pub fn from_tx(sender: Address, tx: &UnsignedTx, block_coinbase: Address) -> Self {
        let mut rights = Self::empty(block_coinbase);
        rights.reset_for_tx(sender, tx, block_coinbase);
        rights
    }

    /// Creates an empty reusable rights table for worker-local chunk execution.
    pub const fn empty(block_coinbase: Address) -> Self {
        Self {
            inline_accounts: [(Address::ZERO, AccessMode::Read); INLINE_RIGHTS_CAP],
            inline_accounts_len: 0,
            inline_storage: [(Address::ZERO, U256::ZERO, AccessMode::Read); INLINE_RIGHTS_CAP],
            inline_storage_len: 0,
            use_overflow_accounts: false,
            use_overflow_storage: false,
            overflow_accounts: None,
            overflow_storage: None,
            validator_precompile_mode: None,
            block_coinbase,
        }
    }

    #[inline]
    fn insert_account(&mut self, addr: Address, mode: AccessMode) {
        if self.use_overflow_accounts {
            self.overflow_accounts
                .as_mut()
                .expect("overflow_accounts active")
                .entry(addr)
                .and_modify(|m| {
                    if mode.is_write() {
                        *m = AccessMode::Write;
                    }
                })
                .or_insert(mode);
            return;
        }
        let len = self.inline_accounts_len as usize;
        for (existing, m) in &mut self.inline_accounts[..len] {
            if *existing == addr {
                if mode.is_write() {
                    *m = AccessMode::Write;
                }
                return;
            }
        }
        if len < INLINE_RIGHTS_CAP {
            self.inline_accounts[len] = (addr, mode);
            self.inline_accounts_len = (len + 1) as u8;
        } else {
            let map = self
                .overflow_accounts
                .get_or_insert_with(|| AHashMap::with_capacity(INLINE_RIGHTS_CAP * 2));
            for &(a, m) in &self.inline_accounts[..len] {
                map.insert(a, m);
            }
            map.insert(addr, mode);
            self.use_overflow_accounts = true;
        }
    }

    #[inline]
    fn insert_storage(&mut self, addr: Address, slot: U256, mode: AccessMode) {
        if self.use_overflow_storage {
            self.overflow_storage
                .as_mut()
                .expect("overflow_storage active")
                .entry((addr, slot))
                .and_modify(|m| {
                    if mode.is_write() {
                        *m = AccessMode::Write;
                    }
                })
                .or_insert(mode);
            return;
        }
        let len = self.inline_storage_len as usize;
        for (a, s, m) in &mut self.inline_storage[..len] {
            if s.as_limbs()[0] == slot.as_limbs()[0] && *s == slot && *a == addr {
                if mode.is_write() {
                    *m = AccessMode::Write;
                }
                return;
            }
        }
        if len < INLINE_RIGHTS_CAP {
            self.inline_storage[len] = (addr, slot, mode);
            self.inline_storage_len = (len + 1) as u8;
        } else {
            let map = self
                .overflow_storage
                .get_or_insert_with(|| AHashMap::with_capacity(INLINE_RIGHTS_CAP * 2));
            for &(a, s, m) in &self.inline_storage[..len] {
                map.insert((a, s), m);
            }
            map.insert((addr, slot), mode);
            self.use_overflow_storage = true;
        }
    }

    /// Re-populates this rights table in place for `tx` without hashing or
    /// heap allocation on the common inline path (retaining overflow map capacity).
    pub fn reset_for_tx(&mut self, sender: Address, tx: &UnsignedTx, block_coinbase: Address) {
        self.inline_accounts_len = 0;
        self.inline_storage_len = 0;
        if self.use_overflow_accounts {
            if let Some(map) = self.overflow_accounts.as_mut() {
                map.clear();
            }
            self.use_overflow_accounts = false;
        }
        if self.use_overflow_storage {
            if let Some(map) = self.overflow_storage.as_mut() {
                map.clear();
            }
            self.use_overflow_storage = false;
        }
        self.validator_precompile_mode = None;
        self.block_coinbase = block_coinbase;

        self.insert_account(sender, AccessMode::Write);
        if tx.to.is_none() {
            self.insert_account(sender.create(tx.nonce), AccessMode::Write);
        }

        for entry in &tx.access_list {
            self.insert_account(entry.address, entry.account_mode);
            if entry.address == VALIDATOR_PRECOMPILE_ADDRESS {
                self.validator_precompile_mode = Some(match self.validator_precompile_mode {
                    Some(AccessMode::Write) => AccessMode::Write,
                    _ => entry.account_mode,
                });
            }
            for &(slot, mode) in &entry.storage_keys {
                self.insert_storage(entry.address, slot, mode);
            }
        }
    }

    #[inline]
    pub(crate) fn can_read_account(&self, address: &Address) -> bool {
        if self.use_overflow_accounts {
            return self
                .overflow_accounts
                .as_ref()
                .expect("overflow_accounts active")
                .contains_key(address);
        }
        let len = self.inline_accounts_len as usize;
        self.inline_accounts[..len]
            .iter()
            .any(|(a, _)| a == address)
    }

    #[inline]
    pub(crate) fn can_write_account(&self, address: &Address) -> bool {
        if self.use_overflow_accounts {
            return self
                .overflow_accounts
                .as_ref()
                .expect("overflow_accounts active")
                .get(address)
                .is_some_and(|mode| mode.is_write());
        }
        let len = self.inline_accounts_len as usize;
        self.inline_accounts[..len]
            .iter()
            .any(|(a, m)| a == address && m.is_write())
    }

    #[inline]
    fn can_read_storage(&self, address: &Address, slot: U256) -> bool {
        if *address == VALIDATOR_PRECOMPILE_ADDRESS && self.validator_precompile_mode.is_some() {
            return true;
        }
        if self.use_overflow_storage {
            return self
                .overflow_storage
                .as_ref()
                .expect("overflow_storage active")
                .contains_key(&(*address, slot));
        }
        let len = self.inline_storage_len as usize;
        self.inline_storage[..len]
            .iter()
            .any(|(a, s, _)| s.as_limbs()[0] == slot.as_limbs()[0] && *s == slot && a == address)
    }

    #[inline]
    fn can_write_storage(&self, address: &Address, slot: U256) -> bool {
        if *address == VALIDATOR_PRECOMPILE_ADDRESS {
            return self
                .validator_precompile_mode
                .is_some_and(AccessMode::is_write);
        }
        if self.use_overflow_storage {
            return self
                .overflow_storage
                .as_ref()
                .expect("overflow_storage active")
                .get(&(*address, slot))
                .is_some_and(|mode| mode.is_write());
        }
        let len = self.inline_storage_len as usize;
        self.inline_storage[..len].iter().any(|(a, s, m)| {
            s.as_limbs()[0] == slot.as_limbs()[0] && *s == slot && a == address && m.is_write()
        })
    }

    /// Verifies that every state mutation in `pending` was explicitly declared
    /// with `AccessMode::Write`.
    pub fn verify_writes(&self, pending: &PendingState) -> Result<(), AccessViolationError> {
        for account in pending.account_changes() {
            if account.is_info_changed() && !self.can_write_account(&account.address) {
                return Err(AccessViolationError::UndeclaredAccountWrite(
                    account.address,
                ));
            }
            let storage = account.storage;
            if storage.wiped && !self.can_write_account(&account.address) {
                return Err(AccessViolationError::UndeclaredAccountWrite(
                    account.address,
                ));
            }
            for (&slot, _entry) in storage.changed_slots() {
                if !self.can_write_storage(&account.address, slot) {
                    return Err(AccessViolationError::UndeclaredStorageWrite {
                        address: account.address,
                        slot,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Read-only `evm2` database view combining pre-warmed QMDB state, committed
/// earlier-wave mutations, and strict access-list enforcement.
pub struct AccessListDbView<'a> {
    snapshot: &'a PrewarmSnapshot,
    overlay: &'a StateDiff,
    rights: &'a TxAccessRights,
    block_hashes: &'a AHashMap<u64, B256>,
}

impl<'a> AccessListDbView<'a> {
    /// Constructs a zero-I/O database view for executing a single transaction.
    pub const fn new(
        snapshot: &'a PrewarmSnapshot,
        overlay: &'a StateDiff,
        rights: &'a TxAccessRights,
        block_hashes: &'a AHashMap<u64, B256>,
    ) -> Self {
        Self {
            snapshot,
            overlay,
            rights,
            block_hashes,
        }
    }
}

impl DatabaseRef for AccessListDbView<'_> {
    type Error = AccessViolationError;

    fn is_fatal(_error: &Self::Error) -> bool {
        // Access-list violations invalidate the transaction rather than crashing the host.
        false
    }

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if !self.rights.can_read_account(address) {
            return Err(AccessViolationError::UndeclaredAccountRead(*address));
        }
        if let Some(opt_rec) = self.overlay.accounts.get(address) {
            return Ok(opt_rec.map(|r| r.to_evm_account_info()));
        }
        Ok(self
            .snapshot
            .get_account(address)
            .and_then(|opt| opt.map(|r| r.to_evm_account_info())))
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY {
            return Ok(Bytecode::default());
        }
        if let Some(bytes) = self.overlay.bytecodes.get(code_hash) {
            return Ok(Bytecode::new_legacy(bytes.clone()));
        }
        if let Some(analyzed) = self.snapshot.analyzed_bytecodes.get(code_hash) {
            return Ok(analyzed.clone());
        }
        if let Some(bytes) = self.snapshot.bytecodes.get(code_hash) {
            return Ok(Bytecode::new_legacy(bytes.clone()));
        }
        Err(AccessViolationError::MissingBytecode(*code_hash))
    }

    fn get_storage(&self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        if !self.rights.can_read_storage(address, *key) {
            return Err(AccessViolationError::UndeclaredStorageRead {
                address: *address,
                slot: *key,
            });
        }
        if let Some(&val) = self.overlay.storage.get(&(*address, *key)) {
            return Ok(val);
        }
        Ok(self
            .snapshot
            .get_storage(address, key)
            .unwrap_or(U256::ZERO))
    }

    fn get_block_hash(&self, number: &Word) -> Result<B256, Self::Error> {
        let num = number.to::<u64>();
        Ok(self.block_hashes.get(&num).copied().unwrap_or(B256::ZERO))
    }
}

/// Worker-local `DatabaseRef` sharing a reusable [`TxAccessRights`] via `Rc<RefCell<_>>`
/// so a single `evm2::Evm` instance can safely execute an entire parallel chunk with
/// zero per-transaction EVM/precompile setup or map reallocations.
pub struct ChunkAccessListDbView<'a> {
    snapshot: &'a PrewarmSnapshot,
    overlay: &'a StateDiff,
    rights: Rc<RefCell<TxAccessRights>>,
    block_hashes: &'a AHashMap<u64, B256>,
}

impl<'a> ChunkAccessListDbView<'a> {
    /// Constructs a reusable zero-I/O database view for a single parallel worker chunk.
    pub const fn new(
        snapshot: &'a PrewarmSnapshot,
        overlay: &'a StateDiff,
        rights: Rc<RefCell<TxAccessRights>>,
        block_hashes: &'a AHashMap<u64, B256>,
    ) -> Self {
        Self {
            snapshot,
            overlay,
            rights,
            block_hashes,
        }
    }
}

impl DatabaseRef for ChunkAccessListDbView<'_> {
    type Error = AccessViolationError;

    fn is_fatal(_error: &Self::Error) -> bool {
        false
    }

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if !self.rights.borrow().can_read_account(address) {
            return Err(AccessViolationError::UndeclaredAccountRead(*address));
        }
        if let Some(opt_rec) = self.overlay.accounts.get(address) {
            return Ok(opt_rec.map(|r| r.to_evm_account_info()));
        }
        Ok(self
            .snapshot
            .get_account(address)
            .and_then(|opt| opt.map(|r| r.to_evm_account_info())))
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY {
            return Ok(Bytecode::default());
        }
        if let Some(bytes) = self.overlay.bytecodes.get(code_hash) {
            return Ok(Bytecode::new_legacy(bytes.clone()));
        }
        if let Some(analyzed) = self.snapshot.analyzed_bytecodes.get(code_hash) {
            return Ok(analyzed.clone());
        }
        if let Some(bytes) = self.snapshot.bytecodes.get(code_hash) {
            return Ok(Bytecode::new_legacy(bytes.clone()));
        }
        Err(AccessViolationError::MissingBytecode(*code_hash))
    }

    fn get_storage(&self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        if !self.rights.borrow().can_read_storage(address, *key) {
            return Err(AccessViolationError::UndeclaredStorageRead {
                address: *address,
                slot: *key,
            });
        }
        if let Some(&val) = self.overlay.storage.get(&(*address, *key)) {
            return Ok(val);
        }
        Ok(self
            .snapshot
            .get_storage(address, key)
            .unwrap_or(U256::ZERO))
    }

    fn get_block_hash(&self, number: &Word) -> Result<B256, Self::Error> {
        let num = number.to::<u64>();
        Ok(self.block_hashes.get(&num).copied().unwrap_or(B256::ZERO))
    }
}

/// Single-thread reusable DatabaseRef sharing both a mutable local StateDiff
/// and TxAccessRights via Rc<RefCell<_>> (with an optional immutable base
/// overlay) so one evm2::Evm instance executes sequential waves or an entire
/// connected-component worker bin without per-tx EVM re-instantiation.
pub struct SeqAccessListDbView<'a> {
    snapshot: &'a PrewarmSnapshot,
    base_overlay: Option<&'a StateDiff>,
    overlay: Rc<RefCell<StateDiff>>,
    rights: Rc<RefCell<TxAccessRights>>,
    block_hashes: &'a AHashMap<u64, B256>,
}

impl<'a> SeqAccessListDbView<'a> {
    /// Constructs a reusable zero-I/O database view for small/sequential waves.
    pub const fn new(
        snapshot: &'a PrewarmSnapshot,
        overlay: Rc<RefCell<StateDiff>>,
        rights: Rc<RefCell<TxAccessRights>>,
        block_hashes: &'a AHashMap<u64, B256>,
    ) -> Self {
        Self {
            snapshot,
            base_overlay: None,
            overlay,
            rights,
            block_hashes,
        }
    }

    /// Constructs a reusable zero-I/O database view with an immutable base overlay
    /// beneath the worker-local mutable overlay (used by connected-component workers).
    pub const fn with_base_overlay(
        snapshot: &'a PrewarmSnapshot,
        base_overlay: Option<&'a StateDiff>,
        overlay: Rc<RefCell<StateDiff>>,
        rights: Rc<RefCell<TxAccessRights>>,
        block_hashes: &'a AHashMap<u64, B256>,
    ) -> Self {
        Self {
            snapshot,
            base_overlay,
            overlay,
            rights,
            block_hashes,
        }
    }
}

impl DatabaseRef for SeqAccessListDbView<'_> {
    type Error = AccessViolationError;

    fn is_fatal(_error: &Self::Error) -> bool {
        false
    }

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if !self.rights.borrow().can_read_account(address) {
            return Err(AccessViolationError::UndeclaredAccountRead(*address));
        }
        if let Some(opt_rec) = self.overlay.borrow().accounts.get(address) {
            return Ok(opt_rec.map(|r| r.to_evm_account_info()));
        }
        if let Some(base) = self.base_overlay
            && let Some(opt_rec) = base.accounts.get(address)
        {
            return Ok(opt_rec.map(|r| r.to_evm_account_info()));
        }
        Ok(self
            .snapshot
            .get_account(address)
            .and_then(|opt| opt.map(|r| r.to_evm_account_info())))
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY {
            return Ok(Bytecode::default());
        }
        if let Some(bytes) = self.overlay.borrow().bytecodes.get(code_hash) {
            return Ok(Bytecode::new_legacy(bytes.clone()));
        }
        if let Some(base) = self.base_overlay
            && let Some(bytes) = base.bytecodes.get(code_hash)
        {
            return Ok(Bytecode::new_legacy(bytes.clone()));
        }
        if let Some(analyzed) = self.snapshot.analyzed_bytecodes.get(code_hash) {
            return Ok(analyzed.clone());
        }
        if let Some(bytes) = self.snapshot.bytecodes.get(code_hash) {
            return Ok(Bytecode::new_legacy(bytes.clone()));
        }
        Err(AccessViolationError::MissingBytecode(*code_hash))
    }

    fn get_storage(&self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        if !self.rights.borrow().can_read_storage(address, *key) {
            return Err(AccessViolationError::UndeclaredStorageRead {
                address: *address,
                slot: *key,
            });
        }
        {
            let ov = self.overlay.borrow();
            if !ov.storage.is_empty()
                && let Some(&val) = ov.storage.get(&(*address, *key))
            {
                return Ok(val);
            }
        }
        if let Some(base) = self.base_overlay
            && let Some(&val) = base.storage.get(&(*address, *key))
        {
            return Ok(val);
        }
        Ok(self
            .snapshot
            .get_storage(address, key)
            .unwrap_or(U256::ZERO))
    }

    fn get_block_hash(&self, number: &Word) -> Result<B256, Self::Error> {
        let num = number.to::<u64>();
        Ok(self.block_hashes.get(&num).copied().unwrap_or(B256::ZERO))
    }
}

/// Contiguous slice ranges partitioning a [`BlockAccessPlan`]'s key vectors
/// into the 32 hash shards matching [`PrewarmSnapshot`] so snapshot maps can
/// be populated directly in parallel without a scatter pass.
pub struct ShardBucketRanges {
    pub acc_ro: [std::ops::Range<usize>; crate::state::SNAPSHOT_SHARDS],
    pub acc_rw: [std::ops::Range<usize>; crate::state::SNAPSHOT_SHARDS],
    pub sto_ro: [std::ops::Range<usize>; crate::state::SNAPSHOT_SHARDS],
    pub sto_rw: [std::ops::Range<usize>; crate::state::SNAPSHOT_SHARDS],
}

/// Utility collecting every unique address and storage slot referenced across
/// a slice of access-list-bearing transactions, partitioned into read-only and
/// writable sets for QMDB `get_many` vs `stage` pre-warming.
#[derive(Default)]
pub struct BlockAccessPlan {
    /// Accounts only ever read across the entire block (loaded via `get_many`).
    pub read_only_accounts: Vec<Address>,
    /// Accounts written by at least one tx (loaded via `stage` for zero-reprobe merkleize).
    pub writable_accounts: Vec<Address>,
    /// Storage slots only ever read across the entire block (loaded via `get_many`).
    pub read_only_storage: Vec<(Address, U256)>,
    /// Storage slots written by at least one tx (loaded via `stage`).
    pub writable_storage: Vec<(Address, U256)>,
    /// Dense `(sender_slot, dest_slot)` indices into `writable_accounts` when the
    /// entire block is a single conflict-free wave of pure-EOA transfers with no
    /// storage reads/writes, precompile calls, or extra seed writes.
    pub eoa_fast_slots: Option<Vec<(u32, u32)>>,
    /// Optional 32-shard slice ranges populated by the parallel scheduler.
    pub shard_buckets: Option<Box<ShardBucketRanges>>,
}

impl BlockAccessPlan {
    /// Builds the deduplicated read-only vs writable plan from `txs` plus any
    /// extra writable accounts/slots (such as genesis seeding on block 1),
    /// generic over the validator/P2P public key type `P`.
    pub fn build<'a, P: commonware_cryptography::PublicKey>(
        txs: impl IntoIterator<Item = (Address, &'a UnsignedTx)>,
        extra_writable_accounts: impl IntoIterator<Item = Address>,
        extra_writable_storage: impl IntoIterator<Item = (Address, U256)>,
        max_participants: usize,
    ) -> Self {
        let txs_iter = txs.into_iter();
        let (hint, _) = txs_iter.size_hint();
        let mut account_modes: AHashMap<Address, AccessMode> =
            AHashMap::with_capacity(hint.saturating_mul(2).max(16));
        let mut storage_modes: AHashMap<(Address, U256), AccessMode> = AHashMap::new();
        let mut precompile_mode: Option<AccessMode> = None;

        let mut record_account = |addr: Address, mode: AccessMode| {
            account_modes
                .entry(addr)
                .and_modify(|m| {
                    if mode.is_write() {
                        *m = AccessMode::Write;
                    }
                })
                .or_insert(mode);
        };

        let mut record_storage = |addr: Address, slot: U256, mode: AccessMode| {
            storage_modes
                .entry((addr, slot))
                .and_modify(|m| {
                    if mode.is_write() {
                        *m = AccessMode::Write;
                    }
                })
                .or_insert(mode);
        };

        for addr in extra_writable_accounts {
            record_account(addr, AccessMode::Write);
        }
        for (addr, slot) in extra_writable_storage {
            record_storage(addr, slot, AccessMode::Write);
        }

        for (sender, tx) in txs_iter {
            record_account(sender, AccessMode::Write);
            if tx.to.is_none() {
                record_account(sender.create(tx.nonce), AccessMode::Write);
            }
            for entry in &tx.access_list {
                record_account(entry.address, entry.account_mode);
                if entry.address == VALIDATOR_PRECOMPILE_ADDRESS {
                    precompile_mode = Some(match precompile_mode {
                        Some(AccessMode::Write) => AccessMode::Write,
                        _ => entry.account_mode,
                    });
                }
                for &(slot, mode) in &entry.storage_keys {
                    record_storage(entry.address, slot, mode);
                }
            }
        }

        if let Some(mode) = precompile_mode {
            for slot in crate::evm::all_precompile_slots::<P>(max_participants) {
                record_storage(VALIDATOR_PRECOMPILE_ADDRESS, slot, mode);
            }
        }

        let mut read_only_accounts = Vec::new();
        let mut writable_accounts = Vec::with_capacity(account_modes.len());
        for (addr, mode) in account_modes {
            if mode.is_write() {
                writable_accounts.push(addr);
            } else {
                read_only_accounts.push(addr);
            }
        }

        let mut read_only_storage = Vec::new();
        let mut writable_storage = Vec::with_capacity(storage_modes.len());
        for (key, mode) in storage_modes {
            if mode.is_write() {
                writable_storage.push(key);
            } else {
                read_only_storage.push(key);
            }
        }

        Self {
            read_only_accounts,
            writable_accounts,
            read_only_storage,
            writable_storage,
            eoa_fast_slots: None,
            shard_buckets: None,
        }
    }
}

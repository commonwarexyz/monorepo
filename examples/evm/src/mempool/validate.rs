//! Stateless and DoS-resistant static analysis for WOTS+C hash-chain transactions.
//!
//! Runs before mempool admission and during block candidate verification so
//! malformed, underpriced, oversized, or access-list-deficient transactions
//! never reach the proposer or waste parallel execution cycles.

use crate::{
    evm::{
        VALIDATOR_PRECOMPILE_ADDRESS, compute_intrinsic_and_floor_gas,
        precompile::is_mutating_selector,
    },
    types::{
        AccessMode, HashChainKeyRegistry, HashChainVerifyItem, MAX_ACCESS_LIST_ACCOUNTS,
        MAX_ACCESS_LIST_STORAGE_KEYS, MAX_INITCODE_SIZE, MAX_TX_CALLDATA_SIZE, MAX_TX_ENCODED_SIZE,
        OwnedHashChainVerifyItem, SignedTx, TX_TYPE_BYTE, TxSenderAuth, VerifiedTx, VerifiedTxRef,
        verify_hash_chain_batch_parallel, verify_hash_chain_one,
        verify_hash_chain_owned_all_parallel,
    },
};
use ahash::{AHashMap, AHashSet};
use alloy_primitives::{Address, U256};
use commonware_codec::{EncodeSize as _, Write as _};
use commonware_cryptography::Hasher;
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

const SIG_CACHE_SHARDS: usize = 64;
const SIG_CACHE_MAX_PER_SHARD: usize = 8_192;

struct SigCacheShard<D: Eq + std::hash::Hash> {
    current: AHashSet<D>,
    previous: AHashSet<D>,
}

impl<D: Eq + std::hash::Hash> Default for SigCacheShard<D> {
    fn default() -> Self {
        Self {
            current: AHashSet::new(),
            previous: AHashSet::new(),
        }
    }
}

/// Bounded sharded cache of cryptographically verified WOTS+C transaction digests.
///
/// Keyed by `hc_sig_cache_key(tx_hash, label, expected_key_hash)`, binding
/// each cached proof to the exact transaction bytes and expected key state.
/// Static policy validation still runs unconditionally on every lookup.
pub struct VerifiedSigCache<H: Hasher> {
    shards: Box<[RwLock<SigCacheShard<H::Digest>>; SIG_CACHE_SHARDS]>,
    has_entries: AtomicBool,
}

impl<H: Hasher> Default for VerifiedSigCache<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Hasher> VerifiedSigCache<H> {
    /// Creates an empty sharded signature verification cache.
    pub fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                RwLock::new(SigCacheShard::default())
            })),
            has_entries: AtomicBool::new(false),
        }
    }

    /// Lock-free check indicating whether any verified digest has been cached.
    #[inline]
    pub fn has_entries(&self) -> bool {
        self.has_entries.load(Ordering::Acquire)
    }

    #[inline]
    fn shard_index(hash: &H::Digest) -> usize {
        (hash.as_ref()[0] as usize) & (SIG_CACHE_SHARDS - 1)
    }

    /// Returns true if a transaction with this context-bound key has already
    /// passed cryptographic signature verification.
    #[inline]
    pub fn contains(&self, hash: &H::Digest) -> bool {
        if !self.has_entries() {
            return false;
        }
        let shard = self.shards[Self::shard_index(hash)].read();
        shard.current.contains(hash) || shard.previous.contains(hash)
    }

    /// Records a single verified signature cache key.
    pub fn insert(&self, hash: H::Digest) {
        let mut shard = self.shards[Self::shard_index(&hash)].write();
        if shard.current.contains(&hash) || shard.previous.contains(&hash) {
            return;
        }
        if shard.current.len() >= SIG_CACHE_MAX_PER_SHARD {
            let prev = std::mem::take(&mut shard.current);
            shard.previous = prev;
        }
        shard.current.insert(hash);
        drop(shard);
        if !self.has_entries.load(Ordering::Relaxed) {
            self.has_entries.store(true, Ordering::Release);
        }
    }

    /// Records a batch of verified signature cache keys, grouping by shard
    /// so each touched shard write lock is acquired once.
    pub fn insert_batch(&self, hashes: impl IntoIterator<Item = H::Digest>) {
        let mut by_shard: [Vec<H::Digest>; SIG_CACHE_SHARDS] = std::array::from_fn(|_| Vec::new());
        let mut any = false;
        for hash in hashes {
            any = true;
            by_shard[Self::shard_index(&hash)].push(hash);
        }
        if !any {
            return;
        }
        for (idx, group) in by_shard.into_iter().enumerate() {
            if group.is_empty() {
                continue;
            }
            let mut shard = self.shards[idx].write();
            for hash in group {
                if shard.current.contains(&hash) || shard.previous.contains(&hash) {
                    continue;
                }
                if shard.current.len() >= SIG_CACHE_MAX_PER_SHARD {
                    let prev = std::mem::take(&mut shard.current);
                    shard.previous = prev;
                }
                shard.current.insert(hash);
            }
        }
        if !self.has_entries.load(Ordering::Relaxed) {
            self.has_entries.store(true, Ordering::Release);
        }
    }
}

/// Static validation policy applied to every incoming transaction.
#[derive(Clone, Copy, Debug)]
pub struct StaticValidationConfig {
    /// Expected chain ID.
    pub chain_id: u64,
    /// Minimum accepted `max_fee_per_gas` (must be >= block base fee).
    pub min_base_fee: u128,
    /// Maximum gas limit for a single transaction.
    pub max_tx_gas_limit: u64,
    /// Block gas limit.
    pub block_gas_limit: u64,
}

/// Reasons a transaction can be rejected by static analysis.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum StaticValidationError {
    #[error("encoded transaction size {got} exceeds limit {limit}")]
    OversizedTx { got: usize, limit: usize },
    #[error("invalid chain id: expected {expected}, got {got}")]
    InvalidChainId { expected: u64, got: u64 },
    #[error("nonce overflow (u64::MAX is forbidden)")]
    NonceOverflow,
    #[error("gas limit {got} exceeds maximum {limit}")]
    GasLimitTooHigh { got: u64, limit: u64 },
    #[error("gas limit {got} is below required intrinsic/floor gas {required}")]
    GasLimitTooLow { got: u64, required: u64 },
    #[error("max_fee_per_gas {got} is below minimum base fee {min}")]
    FeeTooLow { got: u128, min: u128 },
    #[error("upfront gas cost + value overflows U256")]
    CostOverflow,
    #[error("calldata size {got} exceeds limit {limit}")]
    CalldataTooLarge { got: usize, limit: usize },
    #[error("initcode size {got} exceeds EIP-3860 limit {limit}")]
    InitcodeTooLarge { got: usize, limit: usize },
    #[error("mandatory access list must not be empty")]
    EmptyAccessList,
    #[error("access list has {got} accounts, exceeding limit {limit}")]
    TooManyAccessListAccounts { got: usize, limit: usize },
    #[error("access list has {got} total storage keys, exceeding limit {limit}")]
    TooManyAccessListStorageKeys { got: usize, limit: usize },
    #[error("duplicate address {0} in access list")]
    DuplicateAccessListAddress(Address),
    #[error("duplicate storage slot {slot} for address {address} in access list")]
    DuplicateAccessListSlot { address: Address, slot: U256 },
    #[error("target address {0} must be declared in the mandatory access list")]
    TargetMissingFromAccessList(Address),
    #[error("value-bearing call to {0} must declare Write mode in access list")]
    ValueTransferRequiresWriteAccess(Address),
    #[error("unknown or malformed validator precompile calldata")]
    InvalidPrecompileCalldata,
    #[error("mutating validator precompile call requires Write access mode")]
    PrecompileMutationRequiresWriteAccess,
    #[error("invalid cryptographic signature")]
    InvalidSignature,
}

/// Runs all cheap stateless checks BEFORE cryptographic signature verification
/// so unauthenticated spam is rejected in nanoseconds.
pub fn validate_unsigned_static(
    signed: &SignedTx,
    config: &StaticValidationConfig,
) -> Result<(), StaticValidationError> {
    validate_unsigned_static_with_sender(signed, config).map(|_| ())
}

/// Runs all cheap stateless checks and returns the derived sender address.
pub fn validate_unsigned_static_with_sender(
    signed: &SignedTx,
    config: &StaticValidationConfig,
) -> Result<Address, StaticValidationError> {
    let encoded_size = signed.encode_size();
    if encoded_size > MAX_TX_ENCODED_SIZE {
        return Err(StaticValidationError::OversizedTx {
            got: encoded_size,
            limit: MAX_TX_ENCODED_SIZE,
        });
    }

    let tx = &signed.tx;
    if tx.chain_id != config.chain_id {
        return Err(StaticValidationError::InvalidChainId {
            expected: config.chain_id,
            got: tx.chain_id,
        });
    }
    if tx.nonce == u64::MAX {
        return Err(StaticValidationError::NonceOverflow);
    }
    let gas_cap = config.max_tx_gas_limit.min(config.block_gas_limit);
    if tx.gas_limit > gas_cap {
        return Err(StaticValidationError::GasLimitTooHigh {
            got: tx.gas_limit,
            limit: gas_cap,
        });
    }
    if tx.max_fee_per_gas < config.min_base_fee {
        return Err(StaticValidationError::FeeTooLow {
            got: tx.max_fee_per_gas,
            min: config.min_base_fee,
        });
    }

    let max_gas_cost = U256::from(tx.gas_limit)
        .checked_mul(U256::from(tx.max_fee_per_gas))
        .ok_or(StaticValidationError::CostOverflow)?;
    max_gas_cost
        .checked_add(tx.value)
        .ok_or(StaticValidationError::CostOverflow)?;

    if tx.data.len() > MAX_TX_CALLDATA_SIZE {
        return Err(StaticValidationError::CalldataTooLarge {
            got: tx.data.len(),
            limit: MAX_TX_CALLDATA_SIZE,
        });
    }
    if tx.to.is_none() && tx.data.len() > MAX_INITCODE_SIZE {
        return Err(StaticValidationError::InitcodeTooLarge {
            got: tx.data.len(),
            limit: MAX_INITCODE_SIZE,
        });
    }

    // Mandatory access-list structural and canonicalization checks.
    if tx.access_list.is_empty() {
        return Err(StaticValidationError::EmptyAccessList);
    }
    if tx.access_list.len() > MAX_ACCESS_LIST_ACCOUNTS {
        return Err(StaticValidationError::TooManyAccessListAccounts {
            got: tx.access_list.len(),
            limit: MAX_ACCESS_LIST_ACCOUNTS,
        });
    }

    let mut total_slots = 0usize;
    let mut target_mode: Option<AccessMode> = None;
    let mut seen_addrs = if tx.access_list.len() > 4 {
        Some(AHashSet::with_capacity(tx.access_list.len()))
    } else {
        None
    };
    for (i, entry) in tx.access_list.iter().enumerate() {
        if let Some(set) = seen_addrs.as_mut() {
            if !set.insert(entry.address) {
                return Err(StaticValidationError::DuplicateAccessListAddress(
                    entry.address,
                ));
            }
        } else if tx.access_list[..i]
            .iter()
            .any(|prev| prev.address == entry.address)
        {
            return Err(StaticValidationError::DuplicateAccessListAddress(
                entry.address,
            ));
        }
        total_slots = total_slots.saturating_add(entry.storage_keys.len());
        if total_slots > MAX_ACCESS_LIST_STORAGE_KEYS {
            return Err(StaticValidationError::TooManyAccessListStorageKeys {
                got: total_slots,
                limit: MAX_ACCESS_LIST_STORAGE_KEYS,
            });
        }
        let slot_len = entry.storage_keys.len();
        if slot_len > 4 {
            let mut seen_slots = AHashSet::with_capacity(slot_len);
            for (slot, _) in &entry.storage_keys {
                if !seen_slots.insert(*slot) {
                    return Err(StaticValidationError::DuplicateAccessListSlot {
                        address: entry.address,
                        slot: *slot,
                    });
                }
            }
        } else if slot_len > 1 {
            for (j, (slot, _)) in entry.storage_keys.iter().enumerate() {
                if entry.storage_keys[..j].iter().any(|(prev, _)| prev == slot) {
                    return Err(StaticValidationError::DuplicateAccessListSlot {
                        address: entry.address,
                        slot: *slot,
                    });
                }
            }
        }
        if tx.to == Some(entry.address) {
            target_mode = Some(entry.account_mode);
        }
    }

    if let Some(target) = tx.to {
        let Some(mode) = target_mode else {
            return Err(StaticValidationError::TargetMissingFromAccessList(target));
        };
        if !tx.value.is_zero() && !mode.is_write() {
            return Err(StaticValidationError::ValueTransferRequiresWriteAccess(
                target,
            ));
        }
        if target == VALIDATOR_PRECOMPILE_ADDRESS {
            let is_mut = is_mutating_selector(&tx.data)
                .ok_or(StaticValidationError::InvalidPrecompileCalldata)?;
            if is_mut && !mode.is_write() {
                return Err(StaticValidationError::PrecompileMutationRequiresWriteAccess);
            }
        }
    }

    let sender = signed.sender();
    let (intrinsic, floor_gas) = compute_intrinsic_and_floor_gas(sender, tx);
    let required_gas = intrinsic.max(floor_gas);
    if tx.gas_limit < required_gas {
        return Err(StaticValidationError::GasLimitTooLow {
            got: tx.gas_limit,
            required: required_gas,
        });
    }

    Ok(sender)
}

/// Computes a context-bound signature cache key for WOTS+C hash-chain transactions,
/// binding the cache entry to the exact `(tx_hash, label, expected_key_hash)` tuple.
#[inline]
pub fn hc_sig_cache_key<H: Hasher>(
    tx_hash: &H::Digest,
    label: &[u8; 16],
    expected_key_hash: &[u8; 16],
) -> H::Digest {
    H::hash(&[
        b"_COMMONWARE_EVM_HC_CACHE_V1",
        tx_hash.as_ref(),
        label,
        expected_key_hash,
    ])
}

/// Runs full static analysis including cryptographic WOTS+C signature verification.
pub fn validate_tx_static<H: Hasher>(
    signed: SignedTx,
    config: &StaticValidationConfig,
) -> Result<VerifiedTx<H>, StaticValidationError> {
    validate_tx_static_cached::<H>(signed, config, None)
}

/// Runs full static analysis with an optional verified-signature cache.
pub fn validate_tx_static_cached<H: Hasher>(
    signed: SignedTx,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
) -> Result<VerifiedTx<H>, StaticValidationError> {
    validate_tx_static_with_registry(signed, config, sig_cache, None)
}

/// Runs full static analysis with optional verified-signature cache and WOTS+C
/// hash-chain key registry.
pub fn validate_tx_static_with_registry<H: Hasher>(
    signed: SignedTx,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
    hc_registry: Option<&HashChainKeyRegistry>,
) -> Result<VerifiedTx<H>, StaticValidationError> {
    let sender = validate_unsigned_static_with_sender(&signed, config)?;
    let mut scratch = Vec::with_capacity(signed.encode_size());
    signed.tx.write(&mut scratch);
    let unsigned_len = scratch.len();
    scratch[0] = signed.auth.tx_type();
    signed.auth.write(&mut scratch);
    signed.signature.write(&mut scratch);
    let hash = H::hash(&[scratch.as_slice()]);
    match signed.auth {
        TxSenderAuth::HashChainInit {
            label,
            initial_key_hash,
            next_key_hash,
        } => {
            if signed.tx.nonce != 0 || label == [0u8; 16] {
                return Err(StaticValidationError::InvalidSignature);
            }
            let cache_key = hc_sig_cache_key::<H>(&hash, &label, &initial_key_hash);
            if !sig_cache.is_some_and(|c| c.contains(&cache_key)) {
                scratch[0] = TX_TYPE_BYTE;
                let digest = H::hash(&[&scratch[..unsigned_len]]);
                if !verify_hash_chain_one(&HashChainVerifyItem {
                    label,
                    counter: 0,
                    next_key_hash,
                    expected_key_hash: initial_key_hash,
                    tx_digest: digest.as_ref(),
                    sig: &signed.signature,
                }) {
                    return Err(StaticValidationError::InvalidSignature);
                }
                if let Some(cache) = sig_cache {
                    cache.insert(cache_key);
                }
            }
            if let Some(reg) = hc_registry {
                reg.record_pending_init(sender, label, next_key_hash);
            }
            Ok(VerifiedTx::from_parts(signed, sender, hash))
        }
        TxSenderAuth::HashChain {
            sender: hc_sender,
            next_key_hash,
        } => {
            if signed.tx.nonce == 0 {
                return Err(StaticValidationError::InvalidSignature);
            }
            let (label, expected_key_hash) = hc_registry
                .and_then(|reg| reg.lookup(&hc_sender, signed.tx.nonce))
                .ok_or(StaticValidationError::InvalidSignature)?;
            let cache_key = hc_sig_cache_key::<H>(&hash, &label, &expected_key_hash);
            if !sig_cache.is_some_and(|c| c.contains(&cache_key)) {
                scratch[0] = TX_TYPE_BYTE;
                let digest = H::hash(&[&scratch[..unsigned_len]]);
                if !verify_hash_chain_one(&HashChainVerifyItem {
                    label,
                    counter: signed.tx.nonce,
                    next_key_hash,
                    expected_key_hash,
                    tx_digest: digest.as_ref(),
                    sig: &signed.signature,
                }) {
                    return Err(StaticValidationError::InvalidSignature);
                }
                if let Some(cache) = sig_cache {
                    cache.insert(cache_key);
                }
            }
            if let Some(reg) = hc_registry {
                reg.record_pending_next(sender, signed.tx.nonce, next_key_hash);
            }
            Ok(VerifiedTx::from_parts(signed, sender, hash))
        }
    }
}

/// Output of batch HTTP transaction validation: admitted (tx, encoded_size) pairs
/// plus the count of statically or cryptographically rejected transactions.
pub type BatchValidationResult<H> = (Vec<(VerifiedTx<H>, usize)>, usize);

/// Validates an HTTP ingress batch using single-pass encoding and parallel WOTS+C verification.
pub fn validate_txs_batch<H, S>(
    strategy: &S,
    txs: Vec<SignedTx>,
    config: &StaticValidationConfig,
) -> BatchValidationResult<H>
where
    H: Hasher,
    S: Strategy,
{
    validate_txs_batch_with_registry(strategy, txs, config, None, None)
}

/// Validates an HTTP ingress batch with an optional verified-signature cache.
pub fn validate_txs_batch_cached<H, S>(
    strategy: &S,
    txs: Vec<SignedTx>,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
) -> BatchValidationResult<H>
where
    H: Hasher,
    S: Strategy,
{
    validate_txs_batch_with_registry(strategy, txs, config, sig_cache, None)
}

/// Validates an HTTP ingress batch with optional verified-signature cache and
/// WOTS+C hash-chain key registry.
pub fn validate_txs_batch_with_registry<H, S>(
    strategy: &S,
    txs: Vec<SignedTx>,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
    hc_registry: Option<&HashChainKeyRegistry>,
) -> BatchValidationResult<H>
where
    H: Hasher,
    S: Strategy,
{
    if txs.is_empty() {
        return (Vec::new(), 0);
    }

    struct StagedHcTx<H: Hasher> {
        signed: SignedTx,
        sender: Address,
        label: [u8; 16],
        expected_key_hash: [u8; 16],
        next_key_hash: [u8; 16],
        is_init: bool,
        signing_digest: H::Digest,
        tx_hash: H::Digest,
        cache_key: H::Digest,
        encoded_size: usize,
    }

    let mut verified: Vec<(VerifiedTx<H>, usize)> = Vec::with_capacity(txs.len());
    let mut hc_candidates: Vec<StagedHcTx<H>> = Vec::with_capacity(txs.len());
    let mut in_batch_hc: AHashMap<(Address, u64), ([u8; 16], [u8; 16])> =
        AHashMap::with_capacity(txs.len());
    let mut rejected = 0usize;

    // Encode and hash transactions in 16-item batches to drive 16-way SIMD BLAKE3
    // while preserving sequential in-batch nonce chaining semantics.
    let mut signed_buf = Vec::with_capacity(512 * 16);
    let mut unsigned_buf = Vec::with_capacity(128 * 16);
    let mut tx_iter = txs.into_iter();
    let mut batch_txs: Vec<(SignedTx, Address, usize, usize, usize)> = Vec::with_capacity(16);
    loop {
        batch_txs.clear();
        signed_buf.clear();
        while batch_txs.len() < 16 {
            let Some(signed) = tx_iter.next() else {
                break;
            };
            let sender = match validate_unsigned_static_with_sender(&signed, config) {
                Ok(sender) => sender,
                Err(_) => {
                    rejected += 1;
                    continue;
                }
            };
            let start = signed_buf.len();
            signed.tx.write(&mut signed_buf);
            let unsigned_len = signed_buf.len() - start;
            signed_buf[start] = signed.auth.tx_type();
            signed.auth.write(&mut signed_buf);
            signed.signature.write(&mut signed_buf);
            let end = signed_buf.len();
            batch_txs.push((signed, sender, start, end, unsigned_len));
        }
        if batch_txs.is_empty() {
            break;
        }
        let n = batch_txs.len();
        let mut slices: [&[u8]; 16] = [&[]; 16];
        for i in 0..n {
            let (_, _, start, end, _) = batch_txs[i];
            slices[i] = &signed_buf[start..end];
        }
        let tx_hashes = H::hash_many(&slices[..n], &Sequential);

        unsigned_buf.clear();
        let mut unsigned_ranges: [(usize, usize, usize); 16] = [(0, 0, 0); 16];
        let mut unsigned_count = 0usize;

        for ((signed, sender, start, end, unsigned_len), tx_hash) in
            batch_txs.drain(..).zip(tx_hashes)
        {
            let encoded_size = end - start;
            match signed.auth {
                TxSenderAuth::HashChainInit {
                    label,
                    initial_key_hash,
                    next_key_hash,
                } => {
                    if signed.tx.nonce != 0 || label == [0u8; 16] {
                        rejected += 1;
                        continue;
                    }
                    let cache_key = hc_sig_cache_key::<H>(&tx_hash, &label, &initial_key_hash);
                    in_batch_hc.insert((sender, 1), (label, next_key_hash));
                    if sig_cache.is_some_and(|c| c.contains(&cache_key)) {
                        if let Some(reg) = hc_registry {
                            reg.record_pending_init(sender, label, next_key_hash);
                        }
                        verified.push((
                            VerifiedTx::from_parts(signed, sender, tx_hash),
                            encoded_size,
                        ));
                    } else {
                        let u_start = unsigned_buf.len();
                        unsigned_buf.push(TX_TYPE_BYTE);
                        unsigned_buf.extend_from_slice(&signed_buf[start + 1..start + unsigned_len]);
                        let u_end = unsigned_buf.len();
                        let cand_idx = hc_candidates.len();
                        unsigned_ranges[unsigned_count] = (cand_idx, u_start, u_end);
                        unsigned_count += 1;
                        hc_candidates.push(StagedHcTx {
                            signed,
                            sender,
                            label,
                            expected_key_hash: initial_key_hash,
                            next_key_hash,
                            is_init: true,
                            signing_digest: tx_hash,
                            tx_hash,
                            cache_key,
                            encoded_size,
                        });
                    }
                }
                TxSenderAuth::HashChain {
                    sender: hc_sender,
                    next_key_hash,
                } => {
                    if signed.tx.nonce == 0 {
                        rejected += 1;
                        continue;
                    }
                    let resolved = hc_registry
                        .and_then(|reg| reg.lookup(&hc_sender, signed.tx.nonce))
                        .or_else(|| in_batch_hc.get(&(hc_sender, signed.tx.nonce)).copied());
                    let Some((label, expected_key_hash)) = resolved else {
                        rejected += 1;
                        continue;
                    };
                    let cache_key = hc_sig_cache_key::<H>(&tx_hash, &label, &expected_key_hash);
                    in_batch_hc.insert(
                        (hc_sender, signed.tx.nonce.saturating_add(1)),
                        (label, next_key_hash),
                    );
                    if sig_cache.is_some_and(|c| c.contains(&cache_key)) {
                        if let Some(reg) = hc_registry {
                            reg.record_pending_next(hc_sender, signed.tx.nonce, next_key_hash);
                        }
                        verified.push((
                            VerifiedTx::from_parts(signed, sender, tx_hash),
                            encoded_size,
                        ));
                    } else {
                        let u_start = unsigned_buf.len();
                        unsigned_buf.push(TX_TYPE_BYTE);
                        unsigned_buf.extend_from_slice(&signed_buf[start + 1..start + unsigned_len]);
                        let u_end = unsigned_buf.len();
                        let cand_idx = hc_candidates.len();
                        unsigned_ranges[unsigned_count] = (cand_idx, u_start, u_end);
                        unsigned_count += 1;
                        hc_candidates.push(StagedHcTx {
                            signed,
                            sender,
                            label,
                            expected_key_hash,
                            next_key_hash,
                            is_init: false,
                            signing_digest: tx_hash,
                            tx_hash,
                            cache_key,
                            encoded_size,
                        });
                    }
                }
            }
        }
        if unsigned_count > 0 {
            let mut u_slices: [&[u8]; 16] = [&[]; 16];
            for i in 0..unsigned_count {
                let (_, s, e) = unsigned_ranges[i];
                u_slices[i] = &unsigned_buf[s..e];
            }
            let digests = H::hash_many(&u_slices[..unsigned_count], &Sequential);
            for i in 0..unsigned_count {
                hc_candidates[unsigned_ranges[i].0].signing_digest = digests[i];
            }
        }
    }

    if !hc_candidates.is_empty() {
        let verify_items: Vec<HashChainVerifyItem<'_>> = hc_candidates
            .iter()
            .map(|c| HashChainVerifyItem {
                label: c.label,
                counter: c.signed.tx.nonce,
                next_key_hash: c.next_key_hash,
                expected_key_hash: c.expected_key_hash,
                tx_digest: c.signing_digest.as_ref(),
                sig: &c.signed.signature,
            })
            .collect();
        let results = verify_hash_chain_batch_parallel(&verify_items, strategy);
        let mut hc_cache_keys = Vec::with_capacity(hc_candidates.len());
        let mut hc_pending_updates: Vec<crate::types::HashChainRotation> = if hc_registry.is_some()
        {
            Vec::with_capacity(hc_candidates.len())
        } else {
            Vec::new()
        };
        for (item, ok) in hc_candidates.into_iter().zip(results) {
            if ok {
                if hc_registry.is_some() {
                    hc_pending_updates.push((
                        item.sender,
                        item.is_init.then_some(item.label),
                        item.signed.tx.nonce,
                        item.next_key_hash,
                    ));
                }
                hc_cache_keys.push(item.cache_key);
                verified.push((
                    VerifiedTx::from_parts(item.signed, item.sender, item.tx_hash),
                    item.encoded_size,
                ));
            } else {
                rejected += 1;
            }
        }
        if let Some(reg) = hc_registry
            && !hc_pending_updates.is_empty()
        {
            reg.record_pending_batch(&hc_pending_updates);
        }
        if let Some(cache) = sig_cache
            && !hc_cache_keys.is_empty()
        {
            cache.insert_batch(hc_cache_keys);
        }
    }

    (verified, rejected)
}

/// Zero-clone block verification returning borrowed VerifiedTxRef views
/// directly referencing the caller's transaction slice.
pub fn validate_block_txs_batch_refs<'a, H, S>(
    strategy: &S,
    txs: &'a [SignedTx],
    config: &StaticValidationConfig,
) -> Result<Vec<VerifiedTxRef<'a, H>>, StaticValidationError>
where
    H: Hasher,
    S: Strategy,
{
    validate_block_txs_batch_refs_with_expected(strategy, txs, config, None, None)
}

/// Zero-clone block verification with an optional shared [VerifiedSigCache].
pub fn validate_block_txs_batch_refs_cached<'a, H, S>(
    strategy: &S,
    txs: &'a [SignedTx],
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
) -> Result<Vec<VerifiedTxRef<'a, H>>, StaticValidationError>
where
    H: Hasher,
    S: Strategy,
{
    validate_block_txs_batch_refs_with_expected(strategy, txs, config, sig_cache, None)
}

/// Runs parallel static validation, tx hashing, and sig-cache probing without
/// executing WOTS+C chain verification yet, returning borrowed transaction refs
/// alongside pre-chunked owned uncached WOTS+C items so callers avoid serial
/// flattening before overlapping parallel WOTS+C verification with execution.
#[allow(clippy::type_complexity)]
pub fn prepare_block_txs_batch_refs_chunked_with_expected<'a, H, S>(
    strategy: &S,
    txs: &'a [SignedTx],
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
    expected_hc: Option<&[([u8; 16], [u8; 16])]>,
) -> Result<(Vec<VerifiedTxRef<'a, H>>, Vec<Vec<OwnedHashChainVerifyItem>>), StaticValidationError>
where
    H: Hasher,
    S: Strategy,
{
    if txs.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let probe_cache = sig_cache.filter(|cache| cache.has_entries());
    let chunk_size = txs.len().div_ceil(24).max(128);
    let ranges: Vec<std::ops::Range<usize>> = (0..txs.len())
        .step_by(chunk_size)
        .map(|s| s..(s + chunk_size).min(txs.len()))
        .collect();
    let scratch_cap = 512usize;

    let process_range = |range: &std::ops::Range<usize>| {
        let base = range.start;
        let chunk = &txs[range.clone()];
        let mut refs: Vec<VerifiedTxRef<'a, H>> = Vec::with_capacity(chunk.len());
        let mut hc_misses: Vec<OwnedHashChainVerifyItem> = Vec::with_capacity(chunk.len());
        let mut signed_buf = Vec::with_capacity(scratch_cap * 16);
        let mut unsigned_buf = Vec::with_capacity(128 * 16);

        let mut off = 0usize;
        while off < chunk.len() {
            let take = (chunk.len() - off).min(16);
            signed_buf.clear();
            let mut meta: [(Address, usize, usize, usize); 16] = [(Address::ZERO, 0, 0, 0); 16];
            for j in 0..take {
                let signed = &chunk[off + j];
                let sender = validate_unsigned_static_with_sender(signed, config)?;
                let start = signed_buf.len();
                signed.tx.write(&mut signed_buf);
                let unsigned_len = signed_buf.len() - start;
                signed_buf[start] = signed.auth.tx_type();
                signed.auth.write(&mut signed_buf);
                signed.signature.write(&mut signed_buf);
                let end = signed_buf.len();
                meta[j] = (sender, start, end, unsigned_len);
            }
            let mut slices: [&[u8]; 16] = [&[]; 16];
            for j in 0..take {
                let (_, start, end, _) = meta[j];
                slices[j] = &signed_buf[start..end];
            }
            let tx_hashes = H::hash_many(&slices[..take], &Sequential);

            unsigned_buf.clear();
            let mut unsigned_ranges: [(usize, usize, usize); 16] = [(0, 0, 0); 16];
            let mut unsigned_count = 0usize;

            for j in 0..take {
                let tx_idx = base + off + j;
                let signed = &chunk[off + j];
                let (sender, start, _, unsigned_len) = meta[j];
                let tx_hash = tx_hashes[j];
                refs.push(VerifiedTxRef::new(signed, sender, tx_hash));
                match signed.auth {
                    TxSenderAuth::HashChainInit {
                        label,
                        initial_key_hash,
                        next_key_hash,
                    } => {
                        if signed.tx.nonce != 0 || label == [0u8; 16] {
                            return Err(StaticValidationError::InvalidSignature);
                        }
                        let (exp_label, exp_key) = match expected_hc {
                            Some(slice) => *slice
                                .get(tx_idx)
                                .ok_or(StaticValidationError::InvalidSignature)?,
                            None => (label, initial_key_hash),
                        };
                        let cached = probe_cache.is_some_and(|cache| {
                            cache.contains(&hc_sig_cache_key::<H>(&tx_hash, &exp_label, &exp_key))
                        });
                        if !cached {
                            let u_start = unsigned_buf.len();
                            unsigned_buf.push(TX_TYPE_BYTE);
                            unsigned_buf
                                .extend_from_slice(&signed_buf[start + 1..start + unsigned_len]);
                            let u_end = unsigned_buf.len();
                            let miss_idx = hc_misses.len();
                            unsigned_ranges[unsigned_count] = (miss_idx, u_start, u_end);
                            unsigned_count += 1;
                            hc_misses.push(OwnedHashChainVerifyItem {
                                label: exp_label,
                                counter: signed.tx.nonce,
                                next_key_hash,
                                expected_key_hash: exp_key,
                                tx_digest: [0u8; 32],
                                sig: signed.signature.clone(),
                            });
                        }
                    }
                    TxSenderAuth::HashChain { next_key_hash, .. } => {
                        if signed.tx.nonce == 0 {
                            return Err(StaticValidationError::InvalidSignature);
                        }
                        let (exp_label, exp_key) = expected_hc
                            .and_then(|slice| slice.get(tx_idx).copied())
                            .ok_or(StaticValidationError::InvalidSignature)?;
                        let cached = probe_cache.is_some_and(|cache| {
                            cache.contains(&hc_sig_cache_key::<H>(&tx_hash, &exp_label, &exp_key))
                        });
                        if !cached {
                            let u_start = unsigned_buf.len();
                            unsigned_buf.push(TX_TYPE_BYTE);
                            unsigned_buf
                                .extend_from_slice(&signed_buf[start + 1..start + unsigned_len]);
                            let u_end = unsigned_buf.len();
                            let miss_idx = hc_misses.len();
                            unsigned_ranges[unsigned_count] = (miss_idx, u_start, u_end);
                            unsigned_count += 1;
                            hc_misses.push(OwnedHashChainVerifyItem {
                                label: exp_label,
                                counter: signed.tx.nonce,
                                next_key_hash,
                                expected_key_hash: exp_key,
                                tx_digest: [0u8; 32],
                                sig: signed.signature.clone(),
                            });
                        }
                    }
                }
            }

            if unsigned_count > 0 {
                let mut u_slices: [&[u8]; 16] = [&[]; 16];
                for i in 0..unsigned_count {
                    let (_, s, e) = unsigned_ranges[i];
                    u_slices[i] = &unsigned_buf[s..e];
                }
                let digests = H::hash_many(&u_slices[..unsigned_count], &Sequential);
                for i in 0..unsigned_count {
                    let d_bytes = digests[i].as_ref();
                    let copy_len = d_bytes.len().min(32);
                    hc_misses[unsigned_ranges[i].0].tx_digest[..copy_len]
                        .copy_from_slice(&d_bytes[..copy_len]);
                }
            }
            off += take;
        }

        Ok::<_, StaticValidationError>((refs, hc_misses))
    };

    let per_chunk = if ranges.len() <= 1 {
        ranges
            .iter()
            .map(process_range)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        strategy.try_map_collect_vec(&ranges, process_range)?
    };

    let mut out: Vec<VerifiedTxRef<'a, H>> = Vec::with_capacity(txs.len());
    let mut hc_chunks: Vec<Vec<OwnedHashChainVerifyItem>> = Vec::with_capacity(per_chunk.len());
    for (refs, hc_m) in per_chunk {
        out.extend(refs);
        if !hc_m.is_empty() {
            hc_chunks.push(hc_m);
        }
    }
    Ok((out, hc_chunks))
}

/// Runs parallel static validation, tx hashing, and sig-cache probing without
/// executing WOTS+C chain verification yet, returning borrowed transaction refs
/// alongside owned uncached WOTS+C items so callers can overlap parallel WOTS+C
/// signature verification with EVM execution and QMDB merkleization.
pub fn prepare_block_txs_batch_refs_with_expected<'a, H, S>(
    strategy: &S,
    txs: &'a [SignedTx],
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
    expected_hc: Option<&[([u8; 16], [u8; 16])]>,
) -> Result<(Vec<VerifiedTxRef<'a, H>>, Vec<OwnedHashChainVerifyItem>), StaticValidationError>
where
    H: Hasher,
    S: Strategy,
{
    let (out, hc_chunks) = prepare_block_txs_batch_refs_chunked_with_expected(
        strategy,
        txs,
        config,
        sig_cache,
        expected_hc,
    )?;
    let total_misses: usize = hc_chunks.iter().map(Vec::len).sum();
    let mut hc_uncached = Vec::with_capacity(total_misses);
    for chunk in hc_chunks {
        hc_uncached.extend(chunk);
    }
    Ok((out, hc_uncached))
}

/// Zero-clone block verification with optional shared [VerifiedSigCache] and
/// authoritative per-tx `(label, expected_K_n)` pairs resolved from QMDB state.
pub fn validate_block_txs_batch_refs_with_expected<'a, H, S>(
    strategy: &S,
    txs: &'a [SignedTx],
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H>>,
    expected_hc: Option<&[([u8; 16], [u8; 16])]>,
) -> Result<Vec<VerifiedTxRef<'a, H>>, StaticValidationError>
where
    H: Hasher,
    S: Strategy,
{
    let (out, hc_uncached) = prepare_block_txs_batch_refs_with_expected(
        strategy,
        txs,
        config,
        sig_cache,
        expected_hc,
    )?;
    if !hc_uncached.is_empty() && !verify_hash_chain_owned_all_parallel(&hc_uncached, strategy) {
        return Err(StaticValidationError::InvalidSignature);
    }
    Ok(out)
}

/// Validates all transactions in a candidate consensus block in parallel using
/// chunked static validation, single-pass hashing, and parallel WOTS+C verification.
pub fn validate_block_txs_batch<H, S>(
    strategy: &S,
    txs: &[SignedTx],
    config: &StaticValidationConfig,
) -> Result<Vec<VerifiedTx<H>>, StaticValidationError>
where
    H: Hasher,
    S: Strategy,
{
    let refs = validate_block_txs_batch_refs::<H, S>(strategy, txs, config)?;
    Ok(refs
        .into_iter()
        .map(|r| VerifiedTx::from_parts(r.signed.clone(), r.sender, r.hash))
        .collect())
}

/// Zero-clone builder for already-finalized blocks returning borrowed views.
pub fn build_unchecked_block_tx_refs<'a, H, S>(
    strategy: &S,
    txs: &'a [SignedTx],
) -> Vec<VerifiedTxRef<'a, H>>
where
    H: Hasher,
    S: Strategy,
{
    if txs.is_empty() {
        return Vec::new();
    }
    let chunk_size = txs.len().div_ceil(24).max(128);
    let chunks: Vec<&'a [SignedTx]> = txs.chunks(chunk_size).collect();
    let scratch_cap = 512usize;
    let run_chunk = |chunk: &&'a [SignedTx]| {
        let mut scratch = Vec::with_capacity(scratch_cap);
        let mut out = Vec::with_capacity(chunk.len());
        for signed in *chunk {
            let sender = signed.sender();
            let (hash, _) = signed.hash_with_scratch::<H>(&mut scratch);
            out.push(VerifiedTxRef::new(signed, sender, hash));
        }
        out
    };
    let per_chunk: Vec<Vec<VerifiedTxRef<'a, H>>> = if chunks.len() <= 1 {
        chunks.iter().map(run_chunk).collect()
    } else {
        strategy.map_collect_vec(&chunks, run_chunk)
    };
    let mut out = Vec::with_capacity(txs.len());
    for group in per_chunk {
        out.extend(group);
    }
    out
}

/// Builds VerifiedTx records for an already-finalized block in parallel chunks
/// without re-verifying signatures or allocating per-transaction encode buffers.
pub fn build_unchecked_block_txs<H, S>(strategy: &S, txs: &[SignedTx]) -> Vec<VerifiedTx<H>>
where
    H: Hasher,
    S: Strategy,
{
    build_unchecked_block_tx_refs::<H, S>(strategy, txs)
        .into_iter()
        .map(|r| VerifiedTx::from_parts(r.signed.clone(), r.sender, r.hash))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evm::IValidatorManager,
        types::{AccessListEntry, HashChainAccount, UnsignedTx},
    };
    use alloy_primitives::Bytes;
    use alloy_sol_types::SolCall;
    use commonware_cryptography::Sha256;

    fn cfg() -> StaticValidationConfig {
        StaticValidationConfig {
            chain_id: 13370,
            min_base_fee: 1_000_000_000,
            max_tx_gas_limit: 10_000_000,
            block_gas_limit: 30_000_000,
        }
    }

    fn base_tx(to: Address, nonce: u64) -> UnsignedTx {
        UnsignedTx {
            chain_id: 13370,
            nonce,
            gas_limit: 100_000,
            max_fee_per_gas: 1_000_000_000,
            to: Some(to),
            value: U256::from(1),
            data: Bytes::new(),
            access_list: vec![AccessListEntry::write(to, vec![])],
        }
    }

    #[test]
    fn rejects_empty_and_malformed_access_lists() {
        let acct = HashChainAccount::from_seed(1);
        let k1 = acct.key_hash(1);
        let to = Address::repeat_byte(0x11);

        // Empty access list rejected.
        let mut tx = base_tx(to, 0);
        tx.access_list.clear();
        assert_eq!(
            validate_tx_static::<Sha256>(tx.sign_hash_chain_init::<Sha256>(&acct, k1), &cfg()),
            Err(StaticValidationError::EmptyAccessList)
        );

        // Value transfer with Read-only access rejected.
        let mut tx = base_tx(to, 0);
        tx.access_list = vec![AccessListEntry::read(to, vec![])];
        assert_eq!(
            validate_tx_static::<Sha256>(tx.sign_hash_chain_init::<Sha256>(&acct, k1), &cfg()),
            Err(StaticValidationError::ValueTransferRequiresWriteAccess(to))
        );

        // Duplicate address rejected.
        let mut tx = base_tx(to, 0);
        tx.access_list.push(AccessListEntry::write(to, vec![]));
        assert_eq!(
            validate_tx_static::<Sha256>(tx.sign_hash_chain_init::<Sha256>(&acct, k1), &cfg()),
            Err(StaticValidationError::DuplicateAccessListAddress(to))
        );

        // Mutating validator precompile with Read mode rejected.
        let mut tx = base_tx(VALIDATOR_PRECOMPILE_ADDRESS, 0);
        tx.value = U256::ZERO;
        tx.data = Bytes::from(
            IValidatorManager::addValidatorCall {
                pubkey: Bytes::from(vec![1u8; 897]),
            }
            .abi_encode(),
        );
        tx.access_list = vec![AccessListEntry::read(VALIDATOR_PRECOMPILE_ADDRESS, vec![])];
        assert_eq!(
            validate_tx_static::<Sha256>(tx.sign_hash_chain_init::<Sha256>(&acct, k1), &cfg()),
            Err(StaticValidationError::PrecompileMutationRequiresWriteAccess)
        );
    }

    #[test]
    fn rejects_low_gas_and_bad_signature() {
        let acct = HashChainAccount::from_seed(2);
        let k1 = acct.key_hash(1);
        let to = Address::repeat_byte(0x22);

        let mut tx = base_tx(to, 0);
        tx.gas_limit = 1_000;
        assert!(matches!(
            validate_tx_static::<Sha256>(tx.sign_hash_chain_init::<Sha256>(&acct, k1), &cfg()),
            Err(StaticValidationError::GasLimitTooLow { .. })
        ));

        let mut signed = base_tx(to, 0).sign_hash_chain_init::<Sha256>(&acct, k1);
        signed.tx.nonce = 99;
        assert_eq!(
            validate_tx_static::<Sha256>(signed, &cfg()),
            Err(StaticValidationError::InvalidSignature)
        );
    }

    #[test]
    fn verified_sig_cache_hits_and_rejects_tampering_or_policy_violation() {
        use commonware_parallel::Sequential;

        let acct = HashChainAccount::from_seed(42);
        let to = Address::repeat_byte(0x33);
        let cache = VerifiedSigCache::<Sha256>::new();
        let reg = HashChainKeyRegistry::new();
        let validation_cfg = cfg();

        let keys = acct.key_hashes_range(0, 9);
        let txs: Vec<SignedTx> = (0..8u64)
            .map(|nonce| {
                base_tx(to, nonce).sign_hash_chain_auto::<Sha256>(&acct, keys[nonce as usize + 1])
            })
            .collect();
        let expected_hc: Vec<([u8; 16], [u8; 16])> =
            (0..8usize).map(|i| (acct.label(), keys[i])).collect();

        // Populate cache through mempool batch validation.
        let (admitted, rejected) = validate_txs_batch_with_registry::<Sha256, _>(
            &Sequential,
            txs.clone(),
            &validation_cfg,
            Some(&cache),
            Some(&reg),
        );
        assert_eq!(rejected, 0);
        assert_eq!(admitted.len(), txs.len());
        for (i, (vtx, _)) in admitted.iter().enumerate() {
            let ck = hc_sig_cache_key::<Sha256>(&vtx.hash, &acct.label(), &keys[i]);
            assert!(cache.contains(&ck));
        }

        // Block verification hits cache for every admitted tx and matches uncached hashes.
        let cached_refs = validate_block_txs_batch_refs_with_expected::<Sha256, _>(
            &Sequential,
            &txs,
            &validation_cfg,
            Some(&cache),
            Some(&expected_hc),
        )
        .expect("cached block verification should succeed");
        assert_eq!(cached_refs.len(), txs.len());
        for ((vtx, _), vref) in admitted.iter().zip(cached_refs.iter()) {
            assert_eq!(vtx.hash, vref.hash);
            assert_eq!(vtx.sender, vref.sender);
        }

        // Tampering with payload misses cache and fails signature verification.
        let mut tampered_payload = txs.clone();
        tampered_payload[3].tx.value = U256::from(999);
        assert_eq!(
            validate_block_txs_batch_refs_with_expected::<Sha256, _>(
                &Sequential,
                &tampered_payload,
                &validation_cfg,
                Some(&cache),
                Some(&expected_hc),
            )
            .err(),
            Some(StaticValidationError::InvalidSignature)
        );

        // Even when cached, stricter static config must still reject the transaction.
        let mut stricter_cfg = validation_cfg;
        stricter_cfg.min_base_fee = validation_cfg.min_base_fee + 1;
        assert!(matches!(
            validate_block_txs_batch_refs_with_expected::<Sha256, _>(
                &Sequential,
                &txs,
                &stricter_cfg,
                Some(&cache),
                Some(&expected_hc),
            ),
            Err(StaticValidationError::FeeTooLow { .. })
        ));
    }
}

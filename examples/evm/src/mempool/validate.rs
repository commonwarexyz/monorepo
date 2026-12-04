//! Stateless and DoS-resistant static analysis for custom transactions.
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
        AccessMode, MAX_ACCESS_LIST_ACCOUNTS, MAX_ACCESS_LIST_STORAGE_KEYS, MAX_INITCODE_SIZE,
        MAX_TX_CALLDATA_SIZE, MAX_TX_ENCODED_SIZE, RawPublicKey, SenderKeyRegistry, SignedTx,
        TX_NAMESPACE, TX_TYPE_BYTE, TX_TYPE_REGISTERED_BYTE, TxSenderAuth, VerifiedTx,
        VerifiedTxRef,
    },
};
use ahash::{AHashMap, AHashSet};
use alloy_primitives::{Address, U256};
use commonware_codec::{EncodeSize as _, FixedSize, Write as _};
use commonware_cryptography::{
    BatchEntry, BatchVerifier, Hasher, PublicKey, bls12381, ed25519, falcon, ml_dsa, secp256r1,
};
use commonware_cryptography_curve25519::signing as curve25519;
use commonware_parallel::Strategy;
use commonware_utils::sync::RwLock;
use rand_core::CryptoRng;
use std::{
    marker::PhantomData,
    sync::atomic::{AtomicBool, Ordering},
};
use thiserror::Error;

/// Execution-layer transaction signature verifier supporting both algebraic
/// randomized batch verifiers (Ed25519, curve25519, BLS12-381) and parallel
/// independent verifiers (Falcon, ML-DSA, Secp256r1).
pub trait TxVerifier: PublicKey {
    /// Verifies all projected transaction signatures, returning `true` iff every
    /// signature is valid (or the slice is empty).
    fn verify_batch_txs<'a, R, T, F, S>(
        rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &S,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
        S: Strategy;
}

fn verify_independent_parallel<'a, P, T, F, S>(items: &'a [T], project: F, strategy: &S) -> bool
where
    P: PublicKey,
    T: Sync,
    F: Fn(usize, &'a T) -> BatchEntry<'a, P> + Sync,
    S: Strategy,
{
    if items.is_empty() {
        return true;
    }
    let chunk_size = items.len().div_ceil(24).max(16);
    let ranges: Vec<std::ops::Range<usize>> = (0..items.len())
        .step_by(chunk_size)
        .map(|s| s..(s + chunk_size).min(items.len()))
        .collect();
    if ranges.len() <= 1 {
        return (0..items.len()).all(|i| {
            let entry = project(i, &items[i]);
            entry
                .public_key
                .verify(entry.namespace, entry.message, entry.signature)
        });
    }
    strategy
        .map_collect_vec(&ranges, |range| {
            range.clone().all(|i| {
                let entry = project(i, &items[i]);
                entry
                    .public_key
                    .verify(entry.namespace, entry.message, entry.signature)
            })
        })
        .into_iter()
        .all(|ok| ok)
}

impl TxVerifier for ed25519::PublicKey {
    fn verify_batch_txs<'a, R, T, F, S>(
        rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &S,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
        S: Strategy,
    {
        Self::verify_batch(rng, items, project, strategy)
    }
}

impl TxVerifier for curve25519::VerifyingKey {
    fn verify_batch_txs<'a, R, T, F, S>(
        rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &S,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
        S: Strategy,
    {
        Self::verify_batch(rng, items, project, strategy)
    }
}

impl TxVerifier for bls12381::PublicKey {
    fn verify_batch_txs<'a, R, T, F, S>(
        rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &S,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
        S: Strategy,
    {
        Self::verify_batch(rng, items, project, strategy)
    }
}

impl<V: falcon::Variant> TxVerifier for falcon::PublicKey<V> {
    fn verify_batch_txs<'a, R, T, F, S>(
        _rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &S,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
        S: Strategy,
    {
        verify_independent_parallel(items, project, strategy)
    }
}

impl<V: ml_dsa::Variant> TxVerifier for ml_dsa::PublicKey<V> {
    fn verify_batch_txs<'a, R, T, F, S>(
        _rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &S,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
        S: Strategy,
    {
        verify_independent_parallel(items, project, strategy)
    }
}

impl TxVerifier for secp256r1::standard::PublicKey {
    fn verify_batch_txs<'a, R, T, F, S>(
        _rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &S,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
        S: Strategy,
    {
        verify_independent_parallel(items, project, strategy)
    }
}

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

/// Bounded sharded cache of cryptographically verified transaction digests.
///
/// Keyed by the full canonical SignedTx hash (H::hash(tx || public_key || signature)),
/// which commits to the exact unsigned payload, public key, and signature bytes.
/// Static validation (StaticValidationConfig) still runs unconditionally on every
/// lookup so policy changes cannot be bypassed by cached signatures.
pub struct VerifiedSigCache<H: Hasher, P: PublicKey> {
    shards: Box<[RwLock<SigCacheShard<H::Digest>>; SIG_CACHE_SHARDS]>,
    has_entries: AtomicBool,
    _marker: PhantomData<P>,
}

impl<H: Hasher, P: PublicKey> Default for VerifiedSigCache<H, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Hasher, P: PublicKey> VerifiedSigCache<H, P> {
    /// Creates an empty sharded signature verification cache.
    pub fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                RwLock::new(SigCacheShard::default())
            })),
            has_entries: AtomicBool::new(false),
            _marker: PhantomData,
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

    /// Returns true if a transaction with this exact canonical SignedTx hash
    /// has already passed cryptographic signature verification.
    #[inline]
    pub fn contains(&self, hash: &H::Digest) -> bool {
        if !self.has_entries() {
            return false;
        }
        let shard = self.shards[Self::shard_index(hash)].read();
        shard.current.contains(hash) || shard.previous.contains(hash)
    }

    /// Records a single verified canonical SignedTx hash.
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

    /// Records a batch of verified canonical SignedTx hashes, grouping by shard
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
pub fn validate_unsigned_static<H: Hasher, P: PublicKey>(
    signed: &SignedTx<P>,
    config: &StaticValidationConfig,
) -> Result<(), StaticValidationError> {
    validate_unsigned_static_with_sender::<H, P>(signed, config).map(|_| ())
}

/// Runs all cheap stateless checks and returns the derived sender address so
/// callers avoid re-hashing the public key.
pub fn validate_unsigned_static_with_sender<H: Hasher, P: PublicKey>(
    signed: &SignedTx<P>,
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

    let sender = signed.sender::<H>();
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

/// Runs full static analysis including cryptographic signature verification.
pub fn validate_tx_static<H: Hasher, P: PublicKey>(
    signed: SignedTx<P>,
    config: &StaticValidationConfig,
) -> Result<VerifiedTx<H, P>, StaticValidationError> {
    validate_tx_static_cached::<H, P>(signed, config, None)
}

/// Runs full static analysis, skipping signature verification when the canonical
/// SignedTx hash is already present in sig_cache.
pub fn validate_tx_static_cached<H: Hasher, P: PublicKey>(
    signed: SignedTx<P>,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H, P>>,
) -> Result<VerifiedTx<H, P>, StaticValidationError> {
    validate_tx_static_with_registry(signed, config, sig_cache, None)
}

/// Runs full static analysis with optional verified-signature cache and sender
/// public-key registry (enabling compact `0x7f` registered transactions).
pub fn validate_tx_static_with_registry<H: Hasher, P: PublicKey>(
    signed: SignedTx<P>,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H, P>>,
    sender_registry: Option<&SenderKeyRegistry<P>>,
) -> Result<VerifiedTx<H, P>, StaticValidationError> {
    let sender = validate_unsigned_static_with_sender::<H, P>(&signed, config)?;
    let mut scratch = Vec::with_capacity(signed.encode_size());
    signed.tx.write(&mut scratch);
    let unsigned_len = scratch.len();
    if matches!(signed.auth, TxSenderAuth::Registered(_)) {
        scratch[0] = TX_TYPE_REGISTERED_BYTE;
    }
    signed.auth.write(&mut scratch);
    signed.signature.write(&mut scratch);
    let hash = H::hash(&[scratch.as_slice()]);
    if sig_cache.is_some_and(|cache| cache.contains(&hash)) {
        return Ok(VerifiedTx::from_parts(signed, sender, hash));
    }
    let pk = match &signed.auth {
        TxSenderAuth::PublicKey(raw_pk) => raw_pk
            .resolve()
            .ok_or(StaticValidationError::InvalidSignature)?,
        TxSenderAuth::Registered(addr) => sender_registry
            .and_then(|reg| reg.get_any(addr))
            .ok_or(StaticValidationError::InvalidSignature)?,
    };
    scratch[0] = TX_TYPE_BYTE;
    let digest = H::hash(&[&scratch[..unsigned_len]]);
    if !pk.verify(TX_NAMESPACE, digest.as_ref(), &signed.signature) {
        return Err(StaticValidationError::InvalidSignature);
    }
    if let (Some(reg), TxSenderAuth::PublicKey(raw_pk)) = (sender_registry, &signed.auth) {
        reg.insert_pending(sender, pk, raw_pk.clone());
    }
    if let Some(cache) = sig_cache {
        cache.insert(hash);
    }
    Ok(VerifiedTx::from_parts(signed, sender, hash))
}

/// Validates an HTTP ingress batch using single-pass encoding and fast-path
/// multi-scalar batch verification. If the batch signature check fails, falls
/// back to per-tx verification so valid transactions in the same batch are still admitted.
/// Output of batch HTTP transaction validation: admitted (tx, encoded_size) pairs
/// plus the count of statically or cryptographically rejected transactions.
pub type BatchValidationResult<H, P> = (Vec<(VerifiedTx<H, P>, usize)>, usize);

struct StagedTx<H: Hasher, P: PublicKey> {
    signed: SignedTx<P>,
    resolved_pk: P,
    sender: Address,
    signing_digest: H::Digest,
    tx_hash: H::Digest,
    encoded_size: usize,
}

pub fn validate_txs_batch<H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: Vec<SignedTx<P>>,
    config: &StaticValidationConfig,
) -> BatchValidationResult<H, P>
where
    H: Hasher,
    P: TxVerifier,
    R: CryptoRng,
    S: Strategy,
{
    validate_txs_batch_with_registry(rng, strategy, txs, config, None, None)
}

/// Validates an HTTP ingress batch using single-pass encoding, optional signature
/// cache lookups/population, and fast-path batch verification.
pub fn validate_txs_batch_cached<H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: Vec<SignedTx<P>>,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H, P>>,
) -> BatchValidationResult<H, P>
where
    H: Hasher,
    P: TxVerifier,
    R: CryptoRng,
    S: Strategy,
{
    validate_txs_batch_with_registry(rng, strategy, txs, config, sig_cache, None)
}

/// Validates an HTTP ingress batch with optional verified-signature cache and
/// shared sender public-key registry (recording newly verified `0x7e` keys as
/// pending and resolving `0x7f` registered transactions).
pub fn validate_txs_batch_with_registry<H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: Vec<SignedTx<P>>,
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H, P>>,
    sender_registry: Option<&SenderKeyRegistry<P>>,
) -> BatchValidationResult<H, P>
where
    H: Hasher,
    P: TxVerifier,
    R: CryptoRng,
    S: Strategy,
{
    if txs.is_empty() {
        return (Vec::new(), 0);
    }

    struct UncachedIngressTx<H: Hasher, P: PublicKey> {
        signed: SignedTx<P>,
        sender: Address,
        signing_digest: H::Digest,
        tx_hash: H::Digest,
        encoded_size: usize,
    }

    let resolver = RawPublicKey::<P>::resolver();
    let mut verified: Vec<(VerifiedTx<H, P>, usize)> = Vec::with_capacity(txs.len());
    let mut uncached: Vec<UncachedIngressTx<H, P>> = Vec::with_capacity(txs.len());
    let mut scratch = Vec::with_capacity(256 + P::SIZE + <P::Signature as FixedSize>::SIZE);
    let mut rejected = 0usize;

    for signed in txs {
        let sender = match validate_unsigned_static_with_sender::<H, P>(&signed, config) {
            Ok(sender) => sender,
            Err(_) => {
                rejected += 1;
                continue;
            }
        };
        scratch.clear();
        signed.tx.write(&mut scratch);
        let unsigned_len = scratch.len();
        if matches!(signed.auth, TxSenderAuth::Registered(_)) {
            scratch[0] = TX_TYPE_REGISTERED_BYTE;
        }
        signed.auth.write(&mut scratch);
        signed.signature.write(&mut scratch);
        let encoded_size = scratch.len();
        let tx_hash = H::hash(&[scratch.as_slice()]);
        if sig_cache.is_some_and(|cache| cache.contains(&tx_hash)) {
            verified.push((
                VerifiedTx::from_parts(signed, sender, tx_hash),
                encoded_size,
            ));
        } else {
            scratch[0] = TX_TYPE_BYTE;
            let signing_digest = H::hash(&[&scratch[..unsigned_len]]);
            uncached.push(UncachedIngressTx {
                signed,
                sender,
                signing_digest,
                tx_hash,
                encoded_size,
            });
        }
    }

    if uncached.is_empty() {
        return (verified, rejected);
    }

    // Batch-resolve inline public keys first so any Registered tx in the same
    // HTTP batch can also reference a sender introduced earlier in the batch.
    let mut inline_indices: Vec<usize> = Vec::new();
    let mut inline_raws: Vec<&RawPublicKey<P>> = Vec::new();
    for (idx, u) in uncached.iter().enumerate() {
        if let TxSenderAuth::PublicKey(raw_pk) = &u.signed.auth {
            inline_indices.push(idx);
            inline_raws.push(raw_pk);
        }
    }
    let resolved_inline = if inline_raws.is_empty() {
        Vec::new()
    } else {
        resolver.resolve_batch_lenient(&inline_raws)
    };
    let mut resolved_per_slot: Vec<Option<P>> = vec![None; uncached.len()];
    let mut in_batch_pks: AHashMap<Address, P> = AHashMap::new();
    for (slot_idx, maybe_pk) in inline_indices.into_iter().zip(resolved_inline) {
        if let Some(pk) = maybe_pk {
            in_batch_pks
                .entry(uncached[slot_idx].sender)
                .or_insert_with(|| pk.clone());
            resolved_per_slot[slot_idx] = Some(pk);
        }
    }

    let mut candidates: Vec<StagedTx<H, P>> = Vec::with_capacity(uncached.len());
    for (item, maybe_inline) in uncached.into_iter().zip(resolved_per_slot) {
        let resolved_pk = match &item.signed.auth {
            TxSenderAuth::PublicKey(_) => match maybe_inline {
                Some(pk) => pk,
                None => {
                    rejected += 1;
                    continue;
                }
            },
            TxSenderAuth::Registered(addr) => match sender_registry
                .and_then(|reg| reg.get_any(addr))
                .or_else(|| in_batch_pks.get(addr).cloned())
            {
                Some(pk) => pk,
                None => {
                    rejected += 1;
                    continue;
                }
            },
        };
        candidates.push(StagedTx {
            signed: item.signed,
            resolved_pk,
            sender: item.sender,
            signing_digest: item.signing_digest,
            tx_hash: item.tx_hash,
            encoded_size: item.encoded_size,
        });
    }

    if candidates.is_empty() {
        return (verified, rejected);
    }

    let batch_ok = if candidates.len() >= 4 {
        P::verify_batch_txs(
            rng,
            &candidates,
            |_i, item| BatchEntry {
                public_key: &item.resolved_pk,
                namespace: TX_NAMESPACE,
                message: item.signing_digest.as_ref(),
                signature: &item.signed.signature,
            },
            strategy,
        )
    } else {
        candidates.iter().all(|item| {
            item.resolved_pk.verify(
                TX_NAMESPACE,
                item.signing_digest.as_ref(),
                &item.signed.signature,
            )
        })
    };

    if batch_ok {
        if let Some(reg) = sender_registry {
            for item in &candidates {
                if let TxSenderAuth::PublicKey(raw_pk) = &item.signed.auth {
                    reg.insert_pending(item.sender, item.resolved_pk.clone(), raw_pk.clone());
                }
            }
        }
        if let Some(cache) = sig_cache {
            cache.insert_batch(candidates.iter().map(|item| item.tx_hash));
        }
        verified.extend(candidates.into_iter().map(|item| {
            (
                VerifiedTx::from_parts(item.signed, item.sender, item.tx_hash),
                item.encoded_size,
            )
        }));
        return (verified, rejected);
    }

    let mut newly_verified_hashes = Vec::with_capacity(candidates.len());
    for item in candidates {
        if item.resolved_pk.verify(
            TX_NAMESPACE,
            item.signing_digest.as_ref(),
            &item.signed.signature,
        ) {
            if let (Some(reg), TxSenderAuth::PublicKey(raw_pk)) =
                (sender_registry, &item.signed.auth)
            {
                reg.insert_pending(item.sender, item.resolved_pk, raw_pk.clone());
            }
            newly_verified_hashes.push(item.tx_hash);
            verified.push((
                VerifiedTx::from_parts(item.signed, item.sender, item.tx_hash),
                item.encoded_size,
            ));
        } else {
            rejected += 1;
        }
    }
    if let Some(cache) = sig_cache
        && !newly_verified_hashes.is_empty()
    {
        cache.insert_batch(newly_verified_hashes);
    }
    (verified, rejected)
}

/// Zero-clone block verification returning borrowed VerifiedTxRef views
/// directly referencing the caller's transaction slice.
pub fn validate_block_txs_batch_refs<'a, H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: &'a [SignedTx<P>],
    config: &StaticValidationConfig,
) -> Result<Vec<VerifiedTxRef<'a, H, P>>, StaticValidationError>
where
    H: Hasher,
    P: TxVerifier,
    R: CryptoRng,
    S: Strategy,
{
    validate_block_txs_batch_refs_with_registry(rng, strategy, txs, config, None, None, None)
}

/// Zero-clone block verification with an optional shared [VerifiedSigCache].
pub fn validate_block_txs_batch_refs_cached<'a, H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: &'a [SignedTx<P>],
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H, P>>,
) -> Result<Vec<VerifiedTxRef<'a, H, P>>, StaticValidationError>
where
    H: Hasher,
    P: TxVerifier,
    R: CryptoRng,
    S: Strategy,
{
    validate_block_txs_batch_refs_with_registry(rng, strategy, txs, config, sig_cache, None, None)
}

/// Zero-clone block verification with an optional shared [VerifiedSigCache],
/// finalized [SenderKeyRegistry], and per-block QMDB/in-block resolved keys for
/// compact `0x7f` registered transactions.
///
/// Static analysis runs unconditionally on every transaction. Transactions whose
/// canonical SignedTx hash is already in sig_cache skip signing-digest hashing,
/// public-key decoding, and signature verification; uncached transactions are
/// verified in parallel via `TxVerifier::verify_batch_txs`.
pub fn validate_block_txs_batch_refs_with_registry<'a, H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: &'a [SignedTx<P>],
    config: &StaticValidationConfig,
    sig_cache: Option<&VerifiedSigCache<H, P>>,
    sender_registry: Option<&SenderKeyRegistry<P>>,
    extra_registered: Option<&AHashMap<Address, P>>,
) -> Result<Vec<VerifiedTxRef<'a, H, P>>, StaticValidationError>
where
    H: Hasher,
    P: TxVerifier,
    R: CryptoRng,
    S: Strategy,
{
    if txs.is_empty() {
        return Ok(Vec::new());
    }

    struct UncachedTxMeta<H: Hasher, P: PublicKey> {
        tx_idx: usize,
        resolved_pk: P,
        signing_digest: H::Digest,
    }

    let resolver = RawPublicKey::<P>::resolver();
    let probe_cache = sig_cache.filter(|cache| cache.has_entries());
    // Stage 1: parallel chunked static analysis, canonical tx hashing,
    // signature-cache probing, and key resolution for cache misses only.
    let chunk_size = txs.len().div_ceil(24).max(128);
    let ranges: Vec<std::ops::Range<usize>> = (0..txs.len())
        .step_by(chunk_size)
        .map(|s| s..(s + chunk_size).min(txs.len()))
        .collect();
    let scratch_cap = 256 + P::SIZE + <P::Signature as FixedSize>::SIZE;

    let process_range = |range: &std::ops::Range<usize>| {
        let base = range.start;
        let chunk = &txs[range.clone()];
        let mut refs: Vec<VerifiedTxRef<'a, H, P>> = Vec::with_capacity(chunk.len());
        let mut inline_misses: Vec<(usize, H::Digest)> = Vec::new();
        let mut misses: Vec<UncachedTxMeta<H, P>> = Vec::new();
        let mut scratch = Vec::with_capacity(scratch_cap);

        for (offset, signed) in chunk.iter().enumerate() {
            let sender = validate_unsigned_static_with_sender::<H, P>(signed, config)?;
            scratch.clear();
            signed.tx.write(&mut scratch);
            let unsigned_len = scratch.len();
            if matches!(signed.auth, TxSenderAuth::Registered(_)) {
                scratch[0] = TX_TYPE_REGISTERED_BYTE;
            }
            signed.auth.write(&mut scratch);
            signed.signature.write(&mut scratch);
            let tx_hash = H::hash(&[scratch.as_slice()]);
            refs.push(VerifiedTxRef::new(signed, sender, tx_hash));
            if !probe_cache.is_some_and(|cache| cache.contains(&tx_hash)) {
                scratch[0] = TX_TYPE_BYTE;
                let signing_digest = H::hash(&[&scratch[..unsigned_len]]);
                match &signed.auth {
                    TxSenderAuth::PublicKey(_) => {
                        inline_misses.push((base + offset, signing_digest));
                    }
                    TxSenderAuth::Registered(addr) => {
                        let resolved_pk = sender_registry
                            .and_then(|reg| reg.get_committed(addr))
                            .or_else(|| extra_registered.and_then(|m| m.get(addr).cloned()))
                            .ok_or(StaticValidationError::InvalidSignature)?;
                        misses.push(UncachedTxMeta {
                            tx_idx: base + offset,
                            resolved_pk,
                            signing_digest,
                        });
                    }
                }
            }
        }

        if !inline_misses.is_empty() {
            let raw_pks: Vec<&RawPublicKey<P>> = inline_misses
                .iter()
                .map(|(tx_idx, _)| {
                    txs[*tx_idx]
                        .raw_public_key()
                        .expect("inline_misses only contains PublicKey auth")
                })
                .collect();
            let resolved_pks = resolver
                .resolve_batch(&raw_pks)
                .ok_or(StaticValidationError::InvalidSignature)?;
            misses.reserve(resolved_pks.len());
            for ((tx_idx, signing_digest), resolved_pk) in
                inline_misses.into_iter().zip(resolved_pks)
            {
                misses.push(UncachedTxMeta {
                    tx_idx,
                    resolved_pk,
                    signing_digest,
                });
            }
        }

        Ok::<_, StaticValidationError>((refs, misses))
    };

    let per_chunk = if ranges.len() <= 1 {
        ranges
            .iter()
            .map(process_range)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        strategy.try_map_collect_vec(&ranges, process_range)?
    };

    let mut out: Vec<VerifiedTxRef<'a, H, P>> = Vec::with_capacity(txs.len());
    let mut uncached: Vec<UncachedTxMeta<H, P>> = Vec::new();
    for (refs, misses) in per_chunk {
        out.extend(refs);
        uncached.extend(misses);
    }

    if uncached.is_empty() {
        return Ok(out);
    }

    // Stage 2: parallel batch verification across uncached transactions only so
    // commonware-cryptography-curve25519 runs 8-lane AVX-512 batch R decompression,
    // SIMD multi-buffer SHA-512, and a single wide-window parallel AVX-512 MSM.
    let sigs_ok = if uncached.len() >= 4 {
        P::verify_batch_txs(
            rng,
            &uncached,
            |_i, item| BatchEntry {
                public_key: &item.resolved_pk,
                namespace: TX_NAMESPACE,
                message: item.signing_digest.as_ref(),
                signature: &txs[item.tx_idx].signature,
            },
            strategy,
        )
    } else {
        uncached.iter().all(|item| {
            item.resolved_pk.verify(
                TX_NAMESPACE,
                item.signing_digest.as_ref(),
                &txs[item.tx_idx].signature,
            )
        })
    };
    if !sigs_ok {
        return Err(StaticValidationError::InvalidSignature);
    }

    Ok(out)
}

/// Validates all transactions in a candidate consensus block in parallel using
/// chunked static validation, single-pass hashing, and parallel batch verification.
pub fn validate_block_txs_batch<H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: &[SignedTx<P>],
    config: &StaticValidationConfig,
) -> Result<Vec<VerifiedTx<H, P>>, StaticValidationError>
where
    H: Hasher,
    P: TxVerifier,
    R: CryptoRng,
    S: Strategy,
{
    let refs = validate_block_txs_batch_refs::<H, P, R, S>(rng, strategy, txs, config)?;
    Ok(refs
        .into_iter()
        .map(|r| VerifiedTx::from_parts(r.signed.clone(), r.sender, r.hash))
        .collect())
}

/// Zero-clone builder for already-finalized blocks returning borrowed views.
pub fn build_unchecked_block_tx_refs<'a, H, P, S>(
    strategy: &S,
    txs: &'a [SignedTx<P>],
) -> Vec<VerifiedTxRef<'a, H, P>>
where
    H: Hasher,
    P: PublicKey,
    S: Strategy,
{
    if txs.is_empty() {
        return Vec::new();
    }
    let chunk_size = txs.len().div_ceil(20).max(128);
    let chunks: Vec<&'a [SignedTx<P>]> = txs.chunks(chunk_size).collect();
    let scratch_cap = 256 + P::SIZE + <P::Signature as FixedSize>::SIZE;
    let run_chunk = |chunk: &&'a [SignedTx<P>]| {
        let mut scratch = Vec::with_capacity(scratch_cap);
        let mut out = Vec::with_capacity(chunk.len());
        for signed in *chunk {
            let sender = signed.sender::<H>();
            let (hash, _) = signed.hash_with_scratch::<H>(&mut scratch);
            out.push(VerifiedTxRef::new(signed, sender, hash));
        }
        out
    };
    let per_chunk: Vec<Vec<VerifiedTxRef<'a, H, P>>> = if chunks.len() <= 1 {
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
pub fn build_unchecked_block_txs<H, P, S>(
    strategy: &S,
    txs: &[SignedTx<P>],
) -> Vec<VerifiedTx<H, P>>
where
    H: Hasher,
    P: PublicKey,
    S: Strategy,
{
    build_unchecked_block_tx_refs::<H, P, S>(strategy, txs)
        .into_iter()
        .map(|r| VerifiedTx::from_parts(r.signed.clone(), r.sender, r.hash))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evm::IValidatorManager,
        types::{AccessListEntry, UnsignedTx},
    };
    use alloy_primitives::Bytes;
    use alloy_sol_types::SolCall;
    use commonware_cryptography::{Sha256, Signer as _, ed25519};

    fn cfg() -> StaticValidationConfig {
        StaticValidationConfig {
            chain_id: 13370,
            min_base_fee: 1_000_000_000,
            max_tx_gas_limit: 10_000_000,
            block_gas_limit: 30_000_000,
        }
    }

    fn base_tx(to: Address) -> UnsignedTx {
        UnsignedTx {
            chain_id: 13370,
            nonce: 0,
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
        let signer = ed25519::PrivateKey::from_seed(1);
        let to = Address::repeat_byte(0x11);

        // Empty access list rejected.
        let mut tx = base_tx(to);
        tx.access_list.clear();
        assert_eq!(
            validate_tx_static::<Sha256, _>(tx.sign::<Sha256, _>(&signer), &cfg()),
            Err(StaticValidationError::EmptyAccessList)
        );

        // Value transfer with Read-only access rejected.
        let mut tx = base_tx(to);
        tx.access_list = vec![AccessListEntry::read(to, vec![])];
        assert_eq!(
            validate_tx_static::<Sha256, _>(tx.sign::<Sha256, _>(&signer), &cfg()),
            Err(StaticValidationError::ValueTransferRequiresWriteAccess(to))
        );

        // Duplicate address rejected.
        let mut tx = base_tx(to);
        tx.access_list.push(AccessListEntry::write(to, vec![]));
        assert_eq!(
            validate_tx_static::<Sha256, _>(tx.sign::<Sha256, _>(&signer), &cfg()),
            Err(StaticValidationError::DuplicateAccessListAddress(to))
        );

        // Mutating validator precompile with Read mode rejected.
        let mut tx = base_tx(VALIDATOR_PRECOMPILE_ADDRESS);
        tx.value = U256::ZERO;
        tx.data = Bytes::from(
            IValidatorManager::addValidatorCall {
                pubkey: Bytes::from(vec![1u8; 897]),
            }
            .abi_encode(),
        );
        tx.access_list = vec![AccessListEntry::read(VALIDATOR_PRECOMPILE_ADDRESS, vec![])];
        assert_eq!(
            validate_tx_static::<Sha256, _>(tx.sign::<Sha256, _>(&signer), &cfg()),
            Err(StaticValidationError::PrecompileMutationRequiresWriteAccess)
        );
    }

    #[test]
    fn rejects_low_gas_and_bad_signature() {
        let signer = ed25519::PrivateKey::from_seed(2);
        let to = Address::repeat_byte(0x22);

        let mut tx = base_tx(to);
        tx.gas_limit = 1_000;
        assert!(matches!(
            validate_tx_static::<Sha256, _>(tx.sign::<Sha256, _>(&signer), &cfg()),
            Err(StaticValidationError::GasLimitTooLow { .. })
        ));

        let mut signed = base_tx(to).sign::<Sha256, _>(&signer);
        signed.tx.nonce = 99;
        assert_eq!(
            validate_tx_static::<Sha256, _>(signed, &cfg()),
            Err(StaticValidationError::InvalidSignature)
        );
    }

    #[test]
    fn verified_sig_cache_hits_and_rejects_tampering_or_policy_violation() {
        use commonware_parallel::Sequential;
        use commonware_utils::test_rng;

        let mut rng = test_rng();
        let signer = ed25519::PrivateKey::from_seed(42);
        let to = Address::repeat_byte(0x33);
        let cache = VerifiedSigCache::<Sha256, ed25519::PublicKey>::new();
        let validation_cfg = cfg();

        let txs: Vec<_> = (0..8u64)
            .map(|nonce| {
                let mut tx = base_tx(to);
                tx.nonce = nonce;
                tx.sign::<Sha256, _>(&signer)
            })
            .collect();

        // Populate cache through mempool batch validation.
        let (admitted, rejected) = validate_txs_batch_cached::<Sha256, _, _, _>(
            &mut rng,
            &Sequential,
            txs.clone(),
            &validation_cfg,
            Some(&cache),
        );
        assert_eq!(rejected, 0);
        assert_eq!(admitted.len(), txs.len());
        for (vtx, _) in &admitted {
            assert!(cache.contains(&vtx.hash));
        }

        // Block verification hits cache for every admitted tx and matches uncached hashes.
        let cached_refs = validate_block_txs_batch_refs_cached::<Sha256, _, _, _>(
            &mut rng,
            &Sequential,
            &txs,
            &validation_cfg,
            Some(&cache),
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
            validate_block_txs_batch_refs_cached::<Sha256, _, _, _>(
                &mut rng,
                &Sequential,
                &tampered_payload,
                &validation_cfg,
                Some(&cache),
            )
            .err(),
            Some(StaticValidationError::InvalidSignature)
        );

        // Even when cached, stricter static config must still reject the transaction.
        let mut stricter_cfg = validation_cfg;
        stricter_cfg.min_base_fee = validation_cfg.min_base_fee + 1;
        assert!(matches!(
            validate_block_txs_batch_refs_cached::<Sha256, _, _, _>(
                &mut rng,
                &Sequential,
                &txs,
                &stricter_cfg,
                Some(&cache),
            ),
            Err(StaticValidationError::FeeTooLow { .. })
        ));
    }
}

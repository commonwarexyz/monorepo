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
        MAX_TX_CALLDATA_SIZE, MAX_TX_ENCODED_SIZE, RawPublicKey, SignedTx, TX_NAMESPACE,
        VerifiedTx, VerifiedTxRef,
    },
};
use ahash::AHashSet;
use alloy_primitives::{Address, U256};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{BatchEntry, BatchVerifier, Hasher, PublicKey};
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
use thiserror::Error;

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
    let sender = validate_unsigned_static_with_sender::<H, P>(&signed, config)?;
    let pk = signed
        .public_key
        .resolve()
        .ok_or(StaticValidationError::InvalidSignature)?;
    let mut scratch = Vec::with_capacity(signed.encode_size());
    let (digest, hash, _) = signed.signing_digest_and_hash::<H>(&mut scratch);
    if !pk.verify(TX_NAMESPACE, digest.as_ref(), &signed.signature) {
        return Err(StaticValidationError::InvalidSignature);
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

struct BlockTxMeta<H: Hasher, P: PublicKey> {
    resolved_pk: P,
    sender: Address,
    signing_digest: H::Digest,
    tx_hash: H::Digest,
}

pub fn validate_txs_batch<H, P, R, S>(
    rng: &mut R,
    strategy: &S,
    txs: Vec<SignedTx<P>>,
    config: &StaticValidationConfig,
) -> BatchValidationResult<H, P>
where
    H: Hasher,
    P: BatchVerifier,
    R: CryptoRng,
    S: Strategy,
{
    if txs.is_empty() {
        return (Vec::new(), 0);
    }

    let resolver = RawPublicKey::<P>::resolver();
    let mut pre_staged: Vec<(SignedTx<P>, Address)> = Vec::with_capacity(txs.len());
    let mut rejected = 0usize;

    for signed in txs {
        match validate_unsigned_static_with_sender::<H, P>(&signed, config) {
            Ok(sender) => pre_staged.push((signed, sender)),
            Err(_) => rejected += 1,
        }
    }

    if pre_staged.is_empty() {
        return (Vec::new(), rejected);
    }

    let raw_pks: Vec<&RawPublicKey<P>> = pre_staged.iter().map(|(s, _)| &s.public_key).collect();
    let resolved_pks = resolver.resolve_batch_lenient(&raw_pks);

    let mut scratch = Vec::with_capacity(512);
    let mut candidates: Vec<StagedTx<H, P>> = Vec::with_capacity(pre_staged.len());
    for ((signed, sender), maybe_pk) in pre_staged.into_iter().zip(resolved_pks) {
        let Some(resolved_pk) = maybe_pk else {
            rejected += 1;
            continue;
        };
        let (signing_digest, tx_hash, encoded_size) =
            signed.signing_digest_and_hash::<H>(&mut scratch);
        candidates.push(StagedTx {
            signed,
            resolved_pk,
            sender,
            signing_digest,
            tx_hash,
            encoded_size,
        });
    }

    if candidates.is_empty() {
        return (Vec::new(), rejected);
    }

    let batch_ok = if candidates.len() >= 4 {
        P::verify_batch(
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
        let verified = candidates
            .into_iter()
            .map(|item| {
                (
                    VerifiedTx::from_parts(item.signed, item.sender, item.tx_hash),
                    item.encoded_size,
                )
            })
            .collect();
        return (verified, rejected);
    }

    let mut verified = Vec::with_capacity(candidates.len());
    for item in candidates {
        if item.resolved_pk.verify(
            TX_NAMESPACE,
            item.signing_digest.as_ref(),
            &item.signed.signature,
        ) {
            verified.push((
                VerifiedTx::from_parts(item.signed, item.sender, item.tx_hash),
                item.encoded_size,
            ));
        } else {
            rejected += 1;
        }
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
    P: BatchVerifier,
    R: CryptoRng,
    S: Strategy,
{
    if txs.is_empty() {
        return Ok(Vec::new());
    }

    let resolver = RawPublicKey::<P>::resolver();
    // Stage 1: parallel chunked static analysis, cached key resolution, and
    // single-pass signing-digest + tx-hash computation.
    let chunk_size = txs.len().div_ceil(24).max(64);
    let chunks: Vec<&'a [SignedTx<P>]> = txs.chunks(chunk_size).collect();
    let per_chunk: Vec<Vec<BlockTxMeta<H, P>>> =
        strategy.try_map_collect_vec(&chunks, |chunk| {
            let mut senders = Vec::with_capacity(chunk.len());
            for signed in *chunk {
                senders.push(validate_unsigned_static_with_sender::<H, P>(
                    signed, config,
                )?);
            }
            let raw_pks: Vec<&RawPublicKey<P>> = chunk.iter().map(|s| &s.public_key).collect();
            let resolved_pks = resolver
                .resolve_batch(&raw_pks)
                .ok_or(StaticValidationError::InvalidSignature)?;

            let mut scratch = Vec::with_capacity(512);
            let mut local: Vec<BlockTxMeta<H, P>> = Vec::with_capacity(chunk.len());
            for ((signed, sender), resolved_pk) in chunk.iter().zip(senders).zip(resolved_pks) {
                let (signing_digest, tx_hash, _) =
                    signed.signing_digest_and_hash::<H>(&mut scratch);
                local.push(BlockTxMeta {
                    resolved_pk,
                    sender,
                    signing_digest,
                    tx_hash,
                });
            }
            Ok::<_, StaticValidationError>(local)
        })?;

    let mut meta: Vec<BlockTxMeta<H, P>> = Vec::with_capacity(txs.len());
    for group in per_chunk {
        meta.extend(group);
    }

    // Stage 2: full-block parallel batch verification so commonware-cryptography-curve25519
    // runs 8-lane AVX-512 batch R decompression, SIMD multi-buffer SHA-512, and a
    // single wide-window parallel AVX-512 MSM across all transactions in the block.
    let sigs_ok = if meta.len() >= 4 {
        P::verify_batch(
            rng,
            &meta,
            |i, item| BatchEntry {
                public_key: &item.resolved_pk,
                namespace: TX_NAMESPACE,
                message: item.signing_digest.as_ref(),
                signature: &txs[i].signature,
            },
            strategy,
        )
    } else {
        txs.iter().zip(meta.iter()).all(|(signed, item)| {
            item.resolved_pk.verify(
                TX_NAMESPACE,
                item.signing_digest.as_ref(),
                &signed.signature,
            )
        })
    };
    if !sigs_ok {
        return Err(StaticValidationError::InvalidSignature);
    }

    Ok(txs
        .iter()
        .zip(meta)
        .map(|(signed, item)| VerifiedTxRef::new(signed, item.sender, item.tx_hash))
        .collect())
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
    P: BatchVerifier,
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
    let chunk_size = txs.len().div_ceil(20).max(32);
    let chunks: Vec<&'a [SignedTx<P>]> = txs.chunks(chunk_size).collect();
    let per_chunk: Vec<Vec<VerifiedTxRef<'a, H, P>>> = strategy.map_collect_vec(&chunks, |chunk| {
        let mut scratch = Vec::with_capacity(512);
        let mut out = Vec::with_capacity(chunk.len());
        for signed in *chunk {
            let sender = signed.sender::<H>();
            let (hash, _) = signed.hash_with_scratch::<H>(&mut scratch);
            out.push(VerifiedTxRef::new(signed, sender, hash));
        }
        out
    });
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
    use alloy_primitives::{B256, Bytes};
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
                pubkey: B256::repeat_byte(1),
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
}

//! Native AA & Post-Quantum precompiles:
//! - [`ACCOUNT_MANAGER_ADDRESS`] (`0x201`): Native `IAccountManager` with depth-0
//!   confused-deputy guard, mandatory Proof-of-Possession (PoP), PQ-only `freezeClassical()`
//!   (atomically clearing EIP-7702 delegations), storage-only `FunctionCall` gas allowance,
//!   informational `txAuth()`, and single/multi-signer EIP-1271 `isValidSignature()`.
//! - `0x01`: Frozen-aware `ECRECOVER` returning empty bytes when the recovered classical address
//!   has `legacy_ecdsa_disabled == true` or `threshold > 1` (propagating DB/BAL errors fatally).
//! - [`FNDSA512_VERIFY_ADDRESS`] (`0x0202`): Native Falcon-512 verification precompile.
//! - [`MLDSA65_VERIFY_ADDRESS`] (`0x0203`): Native NIST FIPS 204 ML-DSA-65 verification precompile.

use crate::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, TxAuthRole,
    aa::{
        crypto::{
            KEY_BLOB_DEPOSIT_GAS_PER_BYTE, KEY_BLOB_LOAD_GAS, KeyType, decode_key_blob,
            eip1271_digest, encode_key_blob, pop_digest, verify_signature,
        },
        storage::{
            KeySlotMeta, MAX_FUNCTION_CALL_SELECTORS, load_key_blob, pack_selectors,
            read_account_meta, read_active_key_id, read_key_escrow, read_key_id, read_key_meta,
            read_key_target, stage_key_blob, write_account_meta, write_active_key_id,
            write_key_escrow, write_key_id, write_key_meta, write_key_selectors, write_key_target,
        },
        tx::{MAX_AA_SIGNERS, activate, is_forbidden_session_target},
        wots,
    },
};
use alloy_primitives::{Address, B256, Bytes, FixedBytes, KECCAK256_EMPTY, U256, address};
use alloy_sol_types::{SolCall as _, SolInterface as _, sol};
use evm2::{
    Evm, PrecompileError,
    bytecode::Bytecode,
    evm::precompile::PrecompileOutput,
    interpreter::{GasTracker, Message, MessageKind},
    precompiles::{Precompile, PrecompileId},
};
use std::collections::BTreeSet;

type PrecompileResult = Result<PrecompileOutput, PrecompileError>;

/// Standard Ethereum `ECRECOVER` precompile address (`0x01`).
pub const ECRECOVER_ADDRESS: Address = address!("0000000000000000000000000000000000000001");

/// Native **FN-DSA-512** (Falcon-512) signature verification precompile address (`0x0202`).
pub const FNDSA512_VERIFY_ADDRESS: Address = address!("0000000000000000000000000000000000000202");

/// Native **ML-DSA-65** (NIST FIPS 204) signature verification precompile address (`0x0203`).
pub const MLDSA65_VERIFY_ADDRESS: Address = address!("0000000000000000000000000000000000000203");

/// EIP-1271 `isValidSignature` success magic value (`bytes4(keccak256("isValidSignature(bytes32,bytes)"))`).
pub const EIP1271_MAGIC: FixedBytes<4> = FixedBytes([0x16, 0x26, 0xba, 0x7e]);

/// EIP-1271 invalid signature sentinel.
pub const EIP1271_INVALID: FixedBytes<4> = FixedBytes([0xff, 0xff, 0xff, 0xff]);

/// Base dispatch gas cost for `IAccountManager` calls.
const ACCOUNT_MANAGER_BASE_GAS: u64 = 5_000;
const COLD_SLOAD_GAS: u64 = 2_100;
const SSTORE_SET_GAS: u64 = 20_000;
const SSTORE_RESET_GAS: u64 = 5_000;

sol! {
    /// Native Account Abstraction & Post-Quantum Key Manager precompile (`0x201`).
    interface IAccountManager {
        function addFullAccessKey(
            uint8 keyType,
            bytes calldata pubkey,
            uint16 weight,
            uint48 validAfter,
            uint48 validUntil,
            bytes calldata popSig
        ) external returns (uint16 slot);

        function addFunctionCallKey(
            uint8 keyType,
            bytes calldata pubkey,
            address target,
            bytes4[] calldata selectors,
            uint256 allowance,
            uint48 validAfter,
            uint48 validUntil,
            bytes calldata popSig
        ) external returns (uint16 slot);

        function revokeKey(uint16 slot) external;

        function rotateKey(
            uint16 slot,
            uint8 newKeyType,
            bytes calldata newPubkey,
            bytes calldata popSig
        ) external;

        /// Relays a deterministic replacement signed by the current maintenance key.
        function resetWots(
            address account,
            uint16 slot,
            bytes calldata initialKey,
            bytes calldata nextKeys,
            bytes calldata signature
        ) external;

        function setThreshold(uint16 newThreshold) external;

        function freezeClassical() external;

        function topUpAllowance(uint16 slot, uint256 amount) external;

        function withdrawAllowance(uint16 slot, uint256 amount) external;

        /// Informational/telemetry helper returning the top-level transaction's authorization
        /// metadata (`role`, `keySlot`, `isPq`, `pqWeight`).
        ///
        /// WARNING: `txAuth()` reflects `tx.origin`'s authentication context and is readable at
        /// any call depth; third-party contracts MUST NOT use it for access control (the same
        /// confused-deputy caveat as `tx.origin`).
        function txAuth() external view returns (uint8 role, uint16 keySlot, bool isPq, uint16 pqWeight);

        function isFrozen(address account) external view returns (bool frozen);

        function accountConfig(address account) external view returns (
            bool aaEnabled,
            bool frozen,
            uint16 threshold,
            uint16 fullKeyCount,
            uint16 pqWeight
        );

        function getKey(address account, uint16 slot) external view returns (
            bool active,
            uint8 role,
            uint8 keyType,
            uint16 weight,
            bytes32 keyId,
            address target,
            uint256 allowance
        );

        function isValidSignature(
            address account,
            bytes32 hash,
            bytes calldata signature
        ) external view returns (bytes4 magic);
    }
}

/// Returns all Native AA & Post-Quantum precompiles (`0x01` frozen-aware `ECRECOVER`, `0x201`
/// `IAccountManager`, `0x0202` `FNDSA512_VERIFY`, `0x0203` `MLDSA65_VERIFY`).
pub fn aa_precompiles() -> Vec<Precompile<CwEvmTypes>> {
    vec![
        Precompile::new(
            ECRECOVER_ADDRESS,
            PrecompileId::custom("commonware_frozen_ecrecover"),
            frozen_aware_ecrecover,
        ),
        Precompile::new(
            ACCOUNT_MANAGER_ADDRESS,
            PrecompileId::custom("commonware_account_manager"),
            execute_account_manager,
        ),
        Precompile::new(
            FNDSA512_VERIFY_ADDRESS,
            PrecompileId::custom("commonware_fndsa512_verify"),
            execute_fndsa512_verify,
        ),
        Precompile::new(
            MLDSA65_VERIFY_ADDRESS,
            PrecompileId::custom("commonware_mldsa65_verify"),
            execute_mldsa65_verify,
        ),
    ]
}

const fn revert(msg: &'static [u8]) -> PrecompileError {
    PrecompileError::Revert(Bytes::from_static(msg))
}

/// Enforces the top-level confused-deputy guard for every state-mutating `IAccountManager` method:
/// 1. `message.depth == evm.initial_call_depth()` (top-level call ONLY — contracts CANNOT trick
///    users into calling `0x201` via nested `CALL`/`DELEGATECALL`).
/// 2. `message.caller == evm.tx_env().origin`.
/// 3. `!message.is_static() && message.kind == MessageKind::Call`.
/// 4. `message.value == 0` (`0x201.balance == 0` ALWAYS!).
/// 5. `evm.tx_env().ext.role == TxAuthRole::FullAccess` (`FunctionCall` keys cannot mutate keys).
fn enforce_mutating_guard(
    evm: &Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
) -> Result<(), PrecompileError> {
    if message.depth != evm.initial_call_depth() {
        return Err(revert(
            b"IAccountManager: top-level call required (depth-0 guard)",
        ));
    }
    if message.is_static() || message.kind != MessageKind::Call {
        return Err(revert(b"IAccountManager: mutable CALL required"));
    }
    if message.caller != evm.tx_env().origin {
        return Err(revert(b"IAccountManager: caller must equal tx.origin"));
    }
    if !message.value.is_zero() {
        return Err(revert(
            b"IAccountManager: non-zero ETH value forbidden (storage-only escrow)",
        ));
    }
    if evm.tx_env().ext.role != TxAuthRole::FullAccess {
        return Err(revert(b"IAccountManager: FullAccess key required"));
    }
    Ok(())
}

fn register_proof(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    kind: KeyType,
    id: B256,
    public: &[u8],
    digest: B256,
    signature: &[u8],
) -> Result<(), PrecompileError> {
    let first = wots::verify_initial(kind, public, digest, signature)
        .map_err(|_| revert(b"invalid proof of possession"))?;
    if let Some(first) = first {
        gas.spend(wots::INSTALL_GAS + COLD_SLOAD_GAS)?;
        let opening =
            wots::Opening::parse(public).map_err(|_| revert(b"invalid WOTS+C opening"))?;
        if !wots::enroll(evm, evm.tx_env().origin, id, opening, Some(first))? {
            return Err(revert(b"WOTS+C key previously enrolled"));
        }
    }
    Ok(())
}

fn execute_account_manager(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    gas.spend(ACCOUNT_MANAGER_BASE_GAS)?;
    let input = Bytes::copy_from_slice(evm.message_input(message));
    let call = IAccountManager::IAccountManagerCalls::abi_decode(&input)
        .map_err(|_| revert(b"IAccountManager: invalid calldata"))?;

    let caller = message.caller;
    let chain_id = evm.version().chain_id;

    match call {
        IAccountManager::IAccountManagerCalls::addFullAccessKey(c) => {
            enforce_mutating_guard(evm, message)?;
            let kt = KeyType::from_u8(c.keyType).ok_or_else(|| revert(b"unsupported keyType"))?;
            if c.weight == 0 {
                return Err(revert(b"weight must be >= 1"));
            }
            let valid_after = c.validAfter.to::<u64>();
            let valid_until = c.validUntil.to::<u64>();
            if valid_until != 0 && valid_after > valid_until {
                return Err(revert(b"invalid validity window"));
            }
            let blob = encode_key_blob(kt, &c.pubkey).map_err(|_| revert(b"invalid pubkey"))?;
            let blob_len = blob.len() as u64;
            let (key_id, is_new) = stage_key_blob(evm, blob)?;
            // Charge SLOAD (meta + uniqueness) + 4 SSTOREs (meta, kmeta, kid, kact) + verify + deposit.
            let extra_gas = (2 * COLD_SLOAD_GAS)
                .saturating_add(4 * SSTORE_SET_GAS)
                .saturating_add(kt.verify_gas())
                .saturating_add(if is_new {
                    blob_len.saturating_mul(KEY_BLOB_DEPOSIT_GAS_PER_BYTE)
                } else {
                    0
                });
            gas.spend(extra_gas)?;

            if read_active_key_id(evm, caller, key_id)? {
                return Err(revert(b"duplicate key already active on account"));
            }

            let pop = pop_digest(
                chain_id,
                caller,
                key_id,
                TxAuthRole::FullAccess as u8,
                c.weight,
            );
            register_proof(evm, gas, kt, key_id, &c.pubkey, pop, &c.popSig)?;

            let mut meta = read_account_meta(evm, caller)?;
            let slot = meta
                .alloc_slot()
                .ok_or_else(|| revert(b"key slots exhausted"))?;
            if !meta.aa_enabled {
                meta.aa_enabled = true;
                meta.threshold = 1;
            }
            meta.active_full_count = meta
                .active_full_count
                .checked_add(1)
                .ok_or_else(|| revert(b"full key count overflow"))?;
            meta.active_full_weight = meta
                .active_full_weight
                .checked_add(c.weight)
                .ok_or_else(|| revert(b"full weight overflow"))?;
            let kmeta = KeySlotMeta {
                active: true,
                role: TxAuthRole::FullAccess,
                key_type: kt,
                weight: c.weight,
                valid_after,
                valid_until,
                selector_count: 0,
            };
            if kt.is_post_quantum() {
                meta.total_pq_weight = meta
                    .total_pq_weight
                    .checked_add(c.weight)
                    .ok_or_else(|| revert(b"PQ weight overflow"))?;
                if kmeta.is_permanent_pq_full_access() {
                    meta.permanent_pq_weight = meta
                        .permanent_pq_weight
                        .checked_add(c.weight)
                        .ok_or_else(|| revert(b"permanent PQ weight overflow"))?;
                }
            }

            write_account_meta(evm, caller, meta)?;
            write_key_meta(evm, caller, slot, kmeta)?;
            write_key_id(evm, caller, slot, key_id)?;
            write_active_key_id(evm, caller, key_id, true)?;

            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::addFullAccessKeyCall::abi_encode_returns(&slot),
            )))
        }

        IAccountManager::IAccountManagerCalls::addFunctionCallKey(c) => {
            enforce_mutating_guard(evm, message)?;
            let kt = KeyType::from_u8(c.keyType).ok_or_else(|| revert(b"unsupported keyType"))?;
            if c.target == caller || is_forbidden_session_target(c.target) {
                return Err(revert(
                    b"FunctionCall target cannot be self, zero, or precompile",
                ));
            }
            if c.selectors.is_empty() || c.selectors.len() > MAX_FUNCTION_CALL_SELECTORS {
                return Err(revert(b"FunctionCall requires 1..=8 explicit selectors"));
            }
            let valid_after = c.validAfter.to::<u64>();
            let valid_until = c.validUntil.to::<u64>();
            if valid_until != 0 && valid_after > valid_until {
                return Err(revert(b"invalid validity window"));
            }
            let blob = encode_key_blob(kt, &c.pubkey).map_err(|_| revert(b"invalid pubkey"))?;
            let blob_len = blob.len() as u64;
            let (key_id, is_new) = stage_key_blob(evm, blob)?;
            // 2 SLOADs + 7 SSTOREs (meta, kmeta, kid, kact, ktgt, ksel, kesc) + verify + deposit.
            let extra_gas = (2 * COLD_SLOAD_GAS)
                .saturating_add(7 * SSTORE_SET_GAS)
                .saturating_add(kt.verify_gas())
                .saturating_add(if is_new {
                    blob_len.saturating_mul(KEY_BLOB_DEPOSIT_GAS_PER_BYTE)
                } else {
                    0
                });
            gas.spend(extra_gas)?;

            if read_active_key_id(evm, caller, key_id)? {
                return Err(revert(b"duplicate key already active on account"));
            }

            let pop = pop_digest(chain_id, caller, key_id, TxAuthRole::FunctionCall as u8, 0);
            register_proof(evm, gas, kt, key_id, &c.pubkey, pop, &c.popSig)?;

            let mut meta = read_account_meta(evm, caller)?;
            let slot = meta
                .alloc_slot()
                .ok_or_else(|| revert(b"key slots exhausted"))?;
            if !meta.aa_enabled {
                meta.aa_enabled = true;
                meta.threshold = 1;
            }

            let raw_sels: Vec<[u8; 4]> = c.selectors.iter().map(|s| s.0).collect();
            let packed = pack_selectors(&raw_sels);
            let kmeta = KeySlotMeta {
                active: true,
                role: TxAuthRole::FunctionCall,
                key_type: kt,
                weight: 0,
                valid_after,
                valid_until,
                selector_count: raw_sels.len() as u8,
            };

            write_account_meta(evm, caller, meta)?;
            write_key_meta(evm, caller, slot, kmeta)?;
            write_key_id(evm, caller, slot, key_id)?;
            write_active_key_id(evm, caller, key_id, true)?;
            write_key_target(evm, caller, slot, c.target)?;
            write_key_selectors(evm, caller, slot, packed)?;
            write_key_escrow(evm, caller, slot, c.allowance)?;

            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::addFunctionCallKeyCall::abi_encode_returns(&slot),
            )))
        }

        IAccountManager::IAccountManagerCalls::revokeKey(c) => {
            enforce_mutating_guard(evm, message)?;
            gas.spend(3 * COLD_SLOAD_GAS + 4 * SSTORE_RESET_GAS)?;
            let mut meta = read_account_meta(evm, caller)?;
            let mut kmeta =
                read_key_meta(evm, caller, c.slot)?.ok_or_else(|| revert(b"unknown slot"))?;
            if !kmeta.active {
                return Err(revert(b"key already inactive"));
            }
            let old_key_id = read_key_id(evm, caller, c.slot)?;

            if kmeta.role == TxAuthRole::FullAccess {
                let new_full_weight = meta
                    .active_full_weight
                    .checked_sub(kmeta.weight)
                    .ok_or_else(|| revert(b"full weight underflow"))?;
                let new_pq_weight = if kmeta.key_type.is_post_quantum() {
                    meta.total_pq_weight
                        .checked_sub(kmeta.weight)
                        .ok_or_else(|| revert(b"PQ weight underflow"))?
                } else {
                    meta.total_pq_weight
                };
                let new_perm_pq = if kmeta.is_permanent_pq_full_access() {
                    meta.permanent_pq_weight
                        .checked_sub(kmeta.weight)
                        .ok_or_else(|| revert(b"permanent PQ weight underflow"))?
                } else {
                    meta.permanent_pq_weight
                };
                if meta.frozen && new_perm_pq < meta.threshold {
                    return Err(revert(
                        b"cannot revoke: breaks permanent PQ anti-lockout threshold",
                    ));
                }
                if !meta.frozen && new_full_weight > 0 && new_full_weight < meta.threshold {
                    return Err(revert(b"cannot revoke: remaining weight below threshold"));
                }
                if !meta.frozen && meta.threshold > 1 && new_full_weight < meta.threshold {
                    return Err(revert(b"cannot revoke: remaining weight below threshold"));
                }
                meta.active_full_count = meta
                    .active_full_count
                    .checked_sub(1)
                    .ok_or_else(|| revert(b"full key count underflow"))?;
                meta.active_full_weight = new_full_weight;
                meta.total_pq_weight = new_pq_weight;
                meta.permanent_pq_weight = new_perm_pq;
            }

            kmeta.active = false;
            write_account_meta(evm, caller, meta)?;
            write_key_meta(evm, caller, c.slot, kmeta)?;
            write_active_key_id(evm, caller, old_key_id, false)?;
            write_key_escrow(evm, caller, c.slot, U256::ZERO)?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::rotateKey(c) => {
            enforce_mutating_guard(evm, message)?;
            let new_kt =
                KeyType::from_u8(c.newKeyType).ok_or_else(|| revert(b"unsupported keyType"))?;
            let blob =
                encode_key_blob(new_kt, &c.newPubkey).map_err(|_| revert(b"invalid new pubkey"))?;
            let blob_len = blob.len() as u64;
            let (new_key_id, is_new) = stage_key_blob(evm, blob)?;
            let extra_gas = (4 * COLD_SLOAD_GAS)
                .saturating_add(5 * SSTORE_RESET_GAS)
                .saturating_add(new_kt.verify_gas())
                .saturating_add(if is_new {
                    blob_len.saturating_mul(KEY_BLOB_DEPOSIT_GAS_PER_BYTE)
                } else {
                    0
                });
            gas.spend(extra_gas)?;

            let mut meta = read_account_meta(evm, caller)?;
            let mut kmeta =
                read_key_meta(evm, caller, c.slot)?.ok_or_else(|| revert(b"unknown slot"))?;
            if !kmeta.active {
                return Err(revert(b"cannot rotate inactive slot"));
            }
            let old_key_id = read_key_id(evm, caller, c.slot)?;
            if new_key_id != old_key_id && read_active_key_id(evm, caller, new_key_id)? {
                return Err(revert(b"duplicate key already active on account"));
            }

            let pop = pop_digest(chain_id, caller, new_key_id, kmeta.role as u8, kmeta.weight);
            register_proof(evm, gas, new_kt, new_key_id, &c.newPubkey, pop, &c.popSig)?;

            if kmeta.role == TxAuthRole::FullAccess {
                let mut new_pq_weight = meta.total_pq_weight;
                let mut new_perm_pq = meta.permanent_pq_weight;
                if kmeta.key_type.is_post_quantum() {
                    new_pq_weight = new_pq_weight
                        .checked_sub(kmeta.weight)
                        .ok_or_else(|| revert(b"PQ weight underflow"))?;
                }
                if kmeta.is_permanent_pq_full_access() {
                    new_perm_pq = new_perm_pq
                        .checked_sub(kmeta.weight)
                        .ok_or_else(|| revert(b"permanent PQ weight underflow"))?;
                }
                kmeta.key_type = new_kt;
                if new_kt.is_post_quantum() {
                    new_pq_weight = new_pq_weight
                        .checked_add(kmeta.weight)
                        .ok_or_else(|| revert(b"PQ weight overflow"))?;
                }
                if kmeta.is_permanent_pq_full_access() {
                    new_perm_pq = new_perm_pq
                        .checked_add(kmeta.weight)
                        .ok_or_else(|| revert(b"permanent PQ weight overflow"))?;
                }
                if meta.frozen && new_perm_pq < meta.threshold {
                    return Err(revert(
                        b"cannot downgrade permanent PQ key below frozen threshold",
                    ));
                }
                meta.total_pq_weight = new_pq_weight;
                meta.permanent_pq_weight = new_perm_pq;
            } else {
                kmeta.key_type = new_kt;
            }

            write_account_meta(evm, caller, meta)?;
            write_key_meta(evm, caller, c.slot, kmeta)?;
            write_key_id(evm, caller, c.slot, new_key_id)?;
            if new_key_id != old_key_id {
                write_active_key_id(evm, caller, old_key_id, false)?;
                write_active_key_id(evm, caller, new_key_id, true)?;
            }
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::resetWots(c) => {
            enforce_mutating_guard(evm, message)?;
            gas.spend(5 * COLD_SLOAD_GAS + KeyType::WotsC.verify_gas() + wots::INSTALL_GAS)?;
            let initial = wots::Opening::parse(&c.initialKey)
                .map_err(|_| revert(b"invalid original opening"))?;
            let next =
                wots::Opening::parse(&c.nextKeys).map_err(|_| revert(b"invalid replacement"))?;
            let blob = encode_key_blob(KeyType::WotsC, &c.initialKey)
                .map_err(|_| revert(b"invalid WOTS+C key"))?;
            let id = super::key_blob_id(&blob);

            // Before first use, the original opening must own the funded address.
            // After activation, only the live slot can authorize a reset.
            let enabled = read_account_meta(evm, c.account)?.aa_enabled;
            if enabled {
                let meta = read_key_meta(evm, c.account, c.slot)?
                    .ok_or_else(|| revert(b"unknown WOTS+C slot"))?;
                if !meta.active
                    || meta.key_type != KeyType::WotsC
                    || read_key_id(evm, c.account, c.slot)? != id
                {
                    return Err(revert(b"inactive WOTS+C credential"));
                }
            } else {
                let account = evm.state_mut().account(&c.account)?;
                if c.slot != 1
                    || account.nonce() != 0
                    || !matches!(account.code_hash(), KECCAK256_EMPTY | B256::ZERO)
                    || initial.spec().compute_address() != c.account
                {
                    return Err(revert(b"opening does not own this account"));
                }
            }

            if !wots::reset(
                evm,
                c.account,
                id,
                (!enabled).then_some(initial),
                next,
                &c.signature,
            )? {
                return Err(revert(b"invalid WOTS+C reset"));
            }

            // Only a counterfactual account needs a new slot and a collision guard.
            if !enabled {
                let deposit = blob.len() as u64 * KEY_BLOB_DEPOSIT_GAS_PER_BYTE;
                let (_, is_new) = stage_key_blob(evm, blob)?;
                gas.spend(5 * SSTORE_SET_GAS + if is_new { deposit } else { 0 })?;
                activate(evm, c.account, 1, 1, &[(KeyType::WotsC, id, 1)])?;
                evm.state_mut().account(&c.account)?.set_nonce(1);
            }
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::setThreshold(c) => {
            enforce_mutating_guard(evm, message)?;
            gas.spend(COLD_SLOAD_GAS + SSTORE_RESET_GAS)?;
            if c.newThreshold == 0 {
                return Err(revert(b"threshold must be >= 1"));
            }
            let mut meta = read_account_meta(evm, caller)?;
            if !meta.aa_enabled || meta.active_full_weight < c.newThreshold {
                return Err(revert(b"threshold exceeds active full-access weight"));
            }
            if meta.frozen && meta.permanent_pq_weight < c.newThreshold {
                return Err(revert(
                    b"threshold exceeds permanent PQ weight on frozen account",
                ));
            }
            meta.threshold = c.newThreshold;
            write_account_meta(evm, caller, meta)?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::freezeClassical(_) => {
            enforce_mutating_guard(evm, message)?;
            gas.spend(2 * COLD_SLOAD_GAS + SSTORE_RESET_GAS)?;
            let mut meta = read_account_meta(evm, caller)?;
            if !meta.aa_enabled || meta.threshold == 0 || meta.permanent_pq_weight < meta.threshold
            {
                return Err(revert(
                    b"freezeClassical requires non-expiring PQ weight >= threshold",
                ));
            }
            let auth = evm.tx_env().ext;
            if !auth.is_pq || auth.pq_verified_weight < meta.threshold {
                return Err(revert(
                    b"freezeClassical must be authorized by PQ key(s) meeting threshold",
                ));
            }

            meta.frozen = true;
            write_account_meta(evm, caller, meta)?;

            // Atomically clear any existing EIP-7702 delegation (`0xef0100...`) on `caller`,
            // propagating any database/BAL error fatally via `?`.
            let mut acc = evm.state_mut().account(&caller)?;
            let code = acc.load_code()?;
            let raw = code.original_bytes();
            let is_delegated =
                code.is_eip7702() || (raw.len() == 23 && raw[..3] == [0xef, 0x01, 0x00]);
            if is_delegated {
                acc.set_code(KECCAK256_EMPTY, Bytecode::default());
            }

            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::topUpAllowance(c) => {
            enforce_mutating_guard(evm, message)?;
            gas.spend(2 * COLD_SLOAD_GAS + SSTORE_RESET_GAS)?;
            let kmeta =
                read_key_meta(evm, caller, c.slot)?.ok_or_else(|| revert(b"unknown slot"))?;
            if !kmeta.active || kmeta.role != TxAuthRole::FunctionCall {
                return Err(revert(b"topUpAllowance requires active FunctionCall slot"));
            }
            let cur = read_key_escrow(evm, caller, c.slot)?;
            write_key_escrow(evm, caller, c.slot, cur.saturating_add(c.amount))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::withdrawAllowance(c) => {
            enforce_mutating_guard(evm, message)?;
            gas.spend(2 * COLD_SLOAD_GAS + SSTORE_RESET_GAS)?;
            let kmeta =
                read_key_meta(evm, caller, c.slot)?.ok_or_else(|| revert(b"unknown slot"))?;
            if kmeta.role != TxAuthRole::FunctionCall {
                return Err(revert(b"withdrawAllowance requires FunctionCall slot"));
            }
            let cur = read_key_escrow(evm, caller, c.slot)?;
            if cur < c.amount {
                return Err(revert(b"insufficient allowance"));
            }
            write_key_escrow(evm, caller, c.slot, cur - c.amount)?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::txAuth(_) => {
            let auth = evm.tx_env().ext;
            let ret =
                IAccountManager::txAuthCall::abi_encode_returns(&IAccountManager::txAuthReturn {
                    role: auth.role as u8,
                    keySlot: auth.key_slot,
                    isPq: auth.is_pq,
                    pqWeight: auth.pq_verified_weight,
                });
            Ok(PrecompileOutput::new(Bytes::from(ret)))
        }

        IAccountManager::IAccountManagerCalls::isFrozen(c) => {
            gas.spend(COLD_SLOAD_GAS)?;
            let frozen = read_account_meta(evm, c.account)?.frozen;
            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::isFrozenCall::abi_encode_returns(&frozen),
            )))
        }

        IAccountManager::IAccountManagerCalls::accountConfig(c) => {
            gas.spend(COLD_SLOAD_GAS)?;
            let meta = read_account_meta(evm, c.account)?;
            let ret = IAccountManager::accountConfigCall::abi_encode_returns(
                &IAccountManager::accountConfigReturn {
                    aaEnabled: meta.aa_enabled,
                    frozen: meta.frozen,
                    threshold: meta.threshold,
                    fullKeyCount: meta.active_full_count,
                    pqWeight: meta.total_pq_weight,
                },
            );
            Ok(PrecompileOutput::new(Bytes::from(ret)))
        }

        IAccountManager::IAccountManagerCalls::getKey(c) => {
            gas.spend(4 * COLD_SLOAD_GAS)?;
            let opt = read_key_meta(evm, c.account, c.slot)?;
            let out = match opt {
                None => IAccountManager::getKeyReturn {
                    active: false,
                    role: 0,
                    keyType: 0,
                    weight: 0,
                    keyId: B256::ZERO,
                    target: Address::ZERO,
                    allowance: U256::ZERO,
                },
                Some(k) => {
                    let key_id = read_key_id(evm, c.account, c.slot)?;
                    let target = read_key_target(evm, c.account, c.slot)?;
                    let allowance = read_key_escrow(evm, c.account, c.slot)?;
                    IAccountManager::getKeyReturn {
                        active: k.active,
                        role: k.role as u8,
                        keyType: k.key_type as u8,
                        weight: k.weight,
                        keyId: key_id,
                        target,
                        allowance,
                    }
                }
            };
            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::getKeyCall::abi_encode_returns(&out),
            )))
        }

        IAccountManager::IAccountManagerCalls::isValidSignature(c) => {
            gas.spend(COLD_SLOAD_GAS)?;
            let meta = read_account_meta(evm, c.account)?;
            let digest = eip1271_digest(chain_id, c.account, c.hash);
            let timestamp = evm.block().timestamp.to::<u64>();
            let mut valid = false;

            if meta.aa_enabled
                && c.signature.len() >= 3
                && c.signature[0] == 0
                && c.signature[1] == 0
            {
                // Multi-signer format: `0x00, 0x00, count (u8), [slot (u16 BE), sig_len (u16 BE), sig]...`
                let count = usize::from(c.signature[2]);
                if count > 0 && count <= MAX_AA_SIGNERS {
                    let mut pos = 3usize;
                    let mut total_weight: u16 = 0;
                    let mut seen_slots = BTreeSet::new();
                    let mut all_ok = true;
                    for _ in 0..count {
                        if pos + 4 > c.signature.len() {
                            all_ok = false;
                            break;
                        }
                        let slot = u16::from_be_bytes([c.signature[pos], c.signature[pos + 1]]);
                        let sig_len =
                            u16::from_be_bytes([c.signature[pos + 2], c.signature[pos + 3]])
                                as usize;
                        pos += 4;
                        if pos + sig_len > c.signature.len()
                            || slot == 0
                            || !seen_slots.insert(slot)
                        {
                            all_ok = false;
                            break;
                        }
                        let raw_sig = &c.signature[pos..pos + sig_len];
                        pos += sig_len;

                        gas.spend(2 * COLD_SLOAD_GAS)?;
                        let Some(kmeta) = read_key_meta(evm, c.account, slot)? else {
                            all_ok = false;
                            break;
                        };
                        if !kmeta.is_valid_at(timestamp)
                            || kmeta.role != TxAuthRole::FullAccess
                            || (meta.frozen && !kmeta.key_type.is_post_quantum())
                        {
                            all_ok = false;
                            break;
                        }
                        let key_id = read_key_id(evm, c.account, slot)?;
                        let Some(blob) = load_key_blob(evm, key_id)? else {
                            all_ok = false;
                            break;
                        };
                        let Ok((kt, pk)) = decode_key_blob(&blob) else {
                            all_ok = false;
                            break;
                        };
                        if kt != kmeta.key_type {
                            all_ok = false;
                            break;
                        }
                        gas.spend(KEY_BLOB_LOAD_GAS.saturating_add(kt.verify_gas()))?;
                        if verify_signature(kt, pk, digest, raw_sig).is_err() {
                            all_ok = false;
                            break;
                        }
                        let Some(next_w) = total_weight.checked_add(kmeta.weight) else {
                            all_ok = false;
                            break;
                        };
                        total_weight = next_w;
                    }
                    if all_ok && pos == c.signature.len() && total_weight >= meta.threshold.max(1) {
                        valid = true;
                    }
                }
            } else if c.signature.len() >= 2 && meta.aa_enabled {
                // Single-signer compact format: `slot (u16 BE, non-zero) || raw_sig`.
                let slot = u16::from_be_bytes([c.signature[0], c.signature[1]]);
                let raw_sig = &c.signature[2..];
                if slot != 0 {
                    gas.spend(2 * COLD_SLOAD_GAS)?;
                    if let Some(kmeta) = read_key_meta(evm, c.account, slot)?
                        && kmeta.is_valid_at(timestamp)
                        && kmeta.role == TxAuthRole::FullAccess
                        && kmeta.weight >= meta.threshold.max(1)
                        && (!meta.frozen || kmeta.key_type.is_post_quantum())
                    {
                        let key_id = read_key_id(evm, c.account, slot)?;
                        if let Some(blob) = load_key_blob(evm, key_id)?
                            && let Ok((kt, pk)) = decode_key_blob(&blob)
                            && kt == kmeta.key_type
                        {
                            gas.spend(KEY_BLOB_LOAD_GAS.saturating_add(kt.verify_gas()))?;
                            valid = verify_signature(kt, pk, digest, raw_sig).is_ok();
                        }
                    }
                }
            } else if !meta.frozen && meta.threshold <= 1 && c.signature.len() == 65 {
                gas.spend(KeyType::Secp256k1.verify_gas())?;
                valid = verify_signature(
                    KeyType::Secp256k1,
                    c.account.as_slice(),
                    digest,
                    &c.signature,
                )
                .is_ok();
            }

            let magic = if valid {
                EIP1271_MAGIC
            } else {
                EIP1271_INVALID
            };
            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::isValidSignatureCall::abi_encode_returns(&magic),
            )))
        }
    }
}

/// Frozen-aware `ECRECOVER (0x01)` precompile.
///
/// Identical to standard Ethereum `ECRECOVER` (3,000 gas, right-padded 128-byte input), EXCEPT
/// if the recovered classical address has frozen classical ECDSA (`freezeClassical()`) or enabled
/// a multi-key threshold (`threshold > 1`), returns empty bytes (`Bytes::new()`).
///
/// Database / BAL-coverage errors propagate fatally via `?` (`PrecompileError::Database`) so a
/// Byzantine proposer can NEVER bypass `freezeClassical()` by omitting `0x201` slots from the BAL!
fn frozen_aware_ecrecover(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    const ECRECOVER_GAS: u64 = 3_000;
    gas.spend(ECRECOVER_GAS)?;

    let msg_input = evm.message_input(message);
    let mut input = [0u8; 128];
    let copy_len = msg_input.len().min(128);
    input[..copy_len].copy_from_slice(&msg_input[..copy_len]);

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&input[0..32]);

    if input[32..63].iter().any(|&b| b != 0) {
        return Ok(PrecompileOutput::new(Bytes::new()));
    }
    let recid = match input[63] {
        27 => 0u8,
        28 => 1u8,
        _ => return Ok(PrecompileOutput::new(Bytes::new())),
    };
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&input[64..128]);

    let Ok(word) = evm2::precompiles::crypto().secp256k1_ecrecover(&sig, recid, &hash) else {
        return Ok(PrecompileOutput::new(Bytes::new()));
    };
    let recovered = Address::from_word(word.into());

    let meta = read_account_meta(evm, recovered)?;
    if meta.frozen || meta.threshold > 1 {
        return Ok(PrecompileOutput::new(Bytes::new()));
    }

    Ok(PrecompileOutput::new(Bytes::copy_from_slice(&word)))
}

/// Native **FN-DSA-512** (Falcon-512) verification precompile (`0x0202`).
///
/// Input layout: `pubkey_len (u16 BE) || pubkey || msg_hash (32B) || sig` (signed under
/// [`crate::aa::AA_CRYPTO_NAMESPACE`]).
/// Gas: `10,000`. Returns 32-byte `1` on valid signature, empty bytes otherwise.
fn execute_fndsa512_verify(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    gas.spend(KeyType::FnDsa512Draft.verify_gas())?;
    let input = Bytes::copy_from_slice(evm.message_input(message));
    Ok(verify_pq_precompile_input(KeyType::FnDsa512Draft, &input))
}

/// Native **ML-DSA-65** (NIST FIPS 204) verification precompile (`0x0203`).
///
/// Input layout: `pubkey_len (u16 BE) || pubkey || msg_hash (32B) || sig` (signed under
/// [`crate::aa::AA_CRYPTO_NAMESPACE`]).
/// Gas: `18,000`. Returns 32-byte `1` on valid signature, empty bytes otherwise.
fn execute_mldsa65_verify(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    gas.spend(KeyType::MlDsa65.verify_gas())?;
    let input = Bytes::copy_from_slice(evm.message_input(message));
    Ok(verify_pq_precompile_input(KeyType::MlDsa65, &input))
}

fn verify_pq_precompile_input(key_type: KeyType, input: &[u8]) -> PrecompileOutput {
    if input.len() < 2 + 32 {
        return PrecompileOutput::new(Bytes::new());
    }
    let pk_len = u16::from_be_bytes([input[0], input[1]]) as usize;
    if 2 + pk_len + 32 > input.len() {
        return PrecompileOutput::new(Bytes::new());
    }
    let pk = &input[2..2 + pk_len];
    let digest = B256::from_slice(&input[2 + pk_len..2 + pk_len + 32]);
    let sig = &input[2 + pk_len + 32..];
    if verify_signature(key_type, pk, digest, sig).is_ok() {
        PrecompileOutput::new(Bytes::copy_from_slice(&U256::ONE.to_be_bytes::<32>()))
    } else {
        PrecompileOutput::new(Bytes::new())
    }
}

/// Extracts candidate `CodeQmdb` key blob hashes (`0xefaa01` content-addressed IDs) referenced by
/// a top-level transaction's `BootstrapSpec` or `IAccountManager (0x201)` registration / rotation
/// calldata so parallel BAL followers can preload them in a single `CodeQmdb::get_many` pass.
pub fn extract_tx_key_blob_hashes(tx: &crate::CwTxEnvelope) -> Vec<B256> {
    use alloy_consensus::Transaction as _;

    let mut hashes = Vec::new();
    if let crate::CwTxEnvelope::AaNative(aa_tx) = tx
        && !aa_tx.bootstrap_spec.is_empty()
        && let Ok(spec) = crate::BootstrapSpec::from_rlp_bytes(&aa_tx.bootstrap_spec)
    {
        for k in &spec.keys {
            if let Some(kt) = KeyType::from_u8(k.key_type)
                && let Ok(blob) = encode_key_blob(kt, &k.pubkey)
            {
                hashes.push(crate::aa::key_blob_id(&blob));
            }
        }
    }
    if tx.to() == Some(ACCOUNT_MANAGER_ADDRESS)
        && let Some(h) = extract_account_manager_call_key_blob_hash(tx.input())
    {
        hashes.push(h);
    }
    hashes
}

fn extract_account_manager_call_key_blob_hash(input: &[u8]) -> Option<B256> {
    let call = IAccountManager::IAccountManagerCalls::abi_decode(input).ok()?;
    let (key_type, pubkey): (u8, &[u8]) = match &call {
        IAccountManager::IAccountManagerCalls::addFullAccessKey(c) => {
            (c.keyType, c.pubkey.as_ref())
        }
        IAccountManager::IAccountManagerCalls::addFunctionCallKey(c) => {
            (c.keyType, c.pubkey.as_ref())
        }
        IAccountManager::IAccountManagerCalls::rotateKey(c) => (c.newKeyType, c.newPubkey.as_ref()),
        IAccountManager::IAccountManagerCalls::resetWots(c) => {
            (KeyType::WotsC as u8, c.initialKey.as_ref())
        }
        _ => return None,
    };
    let kt = KeyType::from_u8(key_type)?;
    let blob = encode_key_blob(kt, pubkey).ok()?;
    Some(crate::aa::key_blob_id(&blob))
}

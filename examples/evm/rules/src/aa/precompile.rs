//! Native AA & Post-Quantum precompiles:
//! - [`ACCOUNT_MANAGER_ADDRESS`] (`0x201`): NEAR-inspired `IAccountManager` with depth-0
//!   confused-deputy guard, mandatory Proof-of-Possession (PoP), PQ-only `freezeClassical()`
//!   (atomically clearing EIP-7702 delegations), storage-only `FunctionCall` gas allowance,
//!   `txAuth()`, `isValidSignature()` (EIP-1271), and counterfactual `activatePqAccount()`.
//! - `0x01`: Frozen-aware `ECRECOVER` returning empty bytes when the recovered classical address
//!   has `legacy_ecdsa_disabled == true`.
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
            AccountMeta, KeySlotMeta, MAX_FUNCTION_CALL_SELECTORS, is_account_frozen,
            load_key_blob, pack_selectors, read_account_meta, read_key_escrow, read_key_id,
            read_key_meta, read_key_target, stage_key_blob, write_account_meta, write_key_escrow,
            write_key_id, write_key_meta, write_key_selectors, write_key_target,
        },
        tx::{BootstrapSpec, MAX_BOOTSTRAP_KEYS, is_forbidden_session_target},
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

/// Base gas cost for `IAccountManager` calls.
const ACCOUNT_MANAGER_BASE_GAS: u64 = 5_000;

sol! {
    /// NEAR-inspired Native Account Abstraction & Post-Quantum Key Manager precompile (`0x201`).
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

        function setThreshold(uint16 newThreshold) external;

        function freezeClassical() external;

        function topUpAllowance(uint16 slot, uint256 amount) external;

        function withdrawAllowance(uint16 slot, uint256 amount) external;

        function activatePqAccount(bytes calldata bootstrapSpec) external returns (address account);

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
            let blob = encode_key_blob(kt, &c.pubkey).map_err(|_| revert(b"invalid pubkey"))?;
            let blob_len = blob.len() as u64;
            let (key_id, is_new) = stage_key_blob(evm, blob).map_err(|_| revert(b"db error"))?;
            let extra_gas = kt.verify_gas().saturating_add(if is_new {
                blob_len.saturating_mul(KEY_BLOB_DEPOSIT_GAS_PER_BYTE)
            } else {
                0
            });
            gas.spend(extra_gas)?;

            let pop = pop_digest(
                chain_id,
                caller,
                key_id,
                TxAuthRole::FullAccess as u8,
                c.weight,
            );
            if verify_signature(kt, &c.pubkey, pop, &c.popSig).is_err() {
                return Err(revert(b"invalid PoP signature"));
            }

            let mut meta = read_account_meta(evm, caller).map_err(|_| revert(b"db error"))?;
            let slot = meta
                .alloc_slot()
                .ok_or_else(|| revert(b"key slots exhausted"))?;
            if !meta.aa_enabled {
                meta.aa_enabled = true;
                meta.threshold = 1;
            }
            meta.active_full_count = meta.active_full_count.saturating_add(1);
            meta.active_full_weight = meta.active_full_weight.saturating_add(c.weight);
            if kt.is_post_quantum() {
                meta.total_pq_weight = meta.total_pq_weight.saturating_add(c.weight);
            }

            let kmeta = KeySlotMeta {
                active: true,
                role: TxAuthRole::FullAccess,
                key_type: kt,
                weight: c.weight,
                valid_after: c.validAfter.to::<u64>(),
                valid_until: c.validUntil.to::<u64>(),
                selector_count: 0,
            };
            write_account_meta(evm, caller, meta).map_err(|_| revert(b"storage write failed"))?;
            write_key_meta(evm, caller, slot, kmeta)
                .map_err(|_| revert(b"storage write failed"))?;
            write_key_id(evm, caller, slot, key_id).map_err(|_| revert(b"storage write failed"))?;

            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::addFullAccessKeyCall::abi_encode_returns(&slot),
            )))
        }

        IAccountManager::IAccountManagerCalls::addFunctionCallKey(c) => {
            enforce_mutating_guard(evm, message)?;
            let kt = KeyType::from_u8(c.keyType).ok_or_else(|| revert(b"unsupported keyType"))?;
            if is_forbidden_session_target(c.target) {
                return Err(revert(b"FunctionCall target cannot be precompile or 0x201"));
            }
            if c.selectors.is_empty() || c.selectors.len() > MAX_FUNCTION_CALL_SELECTORS {
                return Err(revert(b"FunctionCall requires 1..=8 explicit selectors"));
            }
            let blob = encode_key_blob(kt, &c.pubkey).map_err(|_| revert(b"invalid pubkey"))?;
            let blob_len = blob.len() as u64;
            let (key_id, is_new) = stage_key_blob(evm, blob).map_err(|_| revert(b"db error"))?;
            let extra_gas = kt.verify_gas().saturating_add(if is_new {
                blob_len.saturating_mul(KEY_BLOB_DEPOSIT_GAS_PER_BYTE)
            } else {
                0
            });
            gas.spend(extra_gas)?;

            let pop = pop_digest(chain_id, caller, key_id, TxAuthRole::FunctionCall as u8, 0);
            if verify_signature(kt, &c.pubkey, pop, &c.popSig).is_err() {
                return Err(revert(b"invalid PoP signature"));
            }

            let mut meta = read_account_meta(evm, caller).map_err(|_| revert(b"db error"))?;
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
                valid_after: c.validAfter.to::<u64>(),
                valid_until: c.validUntil.to::<u64>(),
                selector_count: raw_sels.len() as u8,
            };

            write_account_meta(evm, caller, meta).map_err(|_| revert(b"storage write failed"))?;
            write_key_meta(evm, caller, slot, kmeta)
                .map_err(|_| revert(b"storage write failed"))?;
            write_key_id(evm, caller, slot, key_id).map_err(|_| revert(b"storage write failed"))?;
            write_key_target(evm, caller, slot, c.target)
                .map_err(|_| revert(b"storage write failed"))?;
            write_key_selectors(evm, caller, slot, packed)
                .map_err(|_| revert(b"storage write failed"))?;
            write_key_escrow(evm, caller, slot, c.allowance)
                .map_err(|_| revert(b"storage write failed"))?;

            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::addFunctionCallKeyCall::abi_encode_returns(&slot),
            )))
        }

        IAccountManager::IAccountManagerCalls::revokeKey(c) => {
            enforce_mutating_guard(evm, message)?;
            let mut meta = read_account_meta(evm, caller).map_err(|_| revert(b"db error"))?;
            let mut kmeta = read_key_meta(evm, caller, c.slot)
                .map_err(|_| revert(b"db error"))?
                .ok_or_else(|| revert(b"unknown slot"))?;
            if !kmeta.active {
                return Err(revert(b"key already inactive"));
            }

            if kmeta.role == TxAuthRole::FullAccess {
                let new_full_weight = meta.active_full_weight.saturating_sub(kmeta.weight);
                let new_pq_weight = if kmeta.key_type.is_post_quantum() {
                    meta.total_pq_weight.saturating_sub(kmeta.weight)
                } else {
                    meta.total_pq_weight
                };
                if meta.frozen && new_pq_weight < meta.threshold {
                    return Err(revert(b"cannot revoke: breaks PQ anti-lockout threshold"));
                }
                if !meta.frozen && new_full_weight > 0 && new_full_weight < meta.threshold {
                    return Err(revert(b"cannot revoke: remaining weight below threshold"));
                }
                meta.active_full_count = meta.active_full_count.saturating_sub(1);
                meta.active_full_weight = new_full_weight;
                meta.total_pq_weight = new_pq_weight;
            }

            kmeta.active = false;
            write_account_meta(evm, caller, meta).map_err(|_| revert(b"storage write failed"))?;
            write_key_meta(evm, caller, c.slot, kmeta)
                .map_err(|_| revert(b"storage write failed"))?;
            write_key_escrow(evm, caller, c.slot, U256::ZERO)
                .map_err(|_| revert(b"storage write failed"))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::rotateKey(c) => {
            enforce_mutating_guard(evm, message)?;
            let new_kt =
                KeyType::from_u8(c.newKeyType).ok_or_else(|| revert(b"unsupported keyType"))?;
            let mut meta = read_account_meta(evm, caller).map_err(|_| revert(b"db error"))?;
            let mut kmeta = read_key_meta(evm, caller, c.slot)
                .map_err(|_| revert(b"db error"))?
                .ok_or_else(|| revert(b"unknown slot"))?;
            if !kmeta.active {
                return Err(revert(b"cannot rotate inactive slot"));
            }
            let blob =
                encode_key_blob(new_kt, &c.newPubkey).map_err(|_| revert(b"invalid new pubkey"))?;
            let blob_len = blob.len() as u64;
            let (new_key_id, is_new) =
                stage_key_blob(evm, blob).map_err(|_| revert(b"db error"))?;
            let extra_gas = new_kt.verify_gas().saturating_add(if is_new {
                blob_len.saturating_mul(KEY_BLOB_DEPOSIT_GAS_PER_BYTE)
            } else {
                0
            });
            gas.spend(extra_gas)?;

            let pop = pop_digest(chain_id, caller, new_key_id, kmeta.role as u8, kmeta.weight);
            if verify_signature(new_kt, &c.newPubkey, pop, &c.popSig).is_err() {
                return Err(revert(b"invalid rotation PoP"));
            }

            if kmeta.role == TxAuthRole::FullAccess {
                let mut new_pq_weight = meta.total_pq_weight;
                if kmeta.key_type.is_post_quantum() {
                    new_pq_weight = new_pq_weight.saturating_sub(kmeta.weight);
                }
                if new_kt.is_post_quantum() {
                    new_pq_weight = new_pq_weight.saturating_add(kmeta.weight);
                }
                if meta.frozen && new_pq_weight < meta.threshold {
                    return Err(revert(b"cannot downgrade PQ key below frozen threshold"));
                }
                meta.total_pq_weight = new_pq_weight;
            }
            kmeta.key_type = new_kt;

            write_account_meta(evm, caller, meta).map_err(|_| revert(b"storage write failed"))?;
            write_key_meta(evm, caller, c.slot, kmeta)
                .map_err(|_| revert(b"storage write failed"))?;
            write_key_id(evm, caller, c.slot, new_key_id)
                .map_err(|_| revert(b"storage write failed"))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::setThreshold(c) => {
            enforce_mutating_guard(evm, message)?;
            if c.newThreshold == 0 {
                return Err(revert(b"threshold must be >= 1"));
            }
            let mut meta = read_account_meta(evm, caller).map_err(|_| revert(b"db error"))?;
            if !meta.aa_enabled || meta.active_full_weight < c.newThreshold {
                return Err(revert(b"threshold exceeds active full-access weight"));
            }
            if meta.frozen && meta.total_pq_weight < c.newThreshold {
                return Err(revert(
                    b"threshold exceeds active PQ weight on frozen account",
                ));
            }
            meta.threshold = c.newThreshold;
            write_account_meta(evm, caller, meta).map_err(|_| revert(b"storage write failed"))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::freezeClassical(_) => {
            enforce_mutating_guard(evm, message)?;
            let mut meta = read_account_meta(evm, caller).map_err(|_| revert(b"db error"))?;
            if !meta.aa_enabled || meta.threshold == 0 || meta.total_pq_weight < meta.threshold {
                return Err(revert(
                    b"freezeClassical requires active PQ weight >= threshold",
                ));
            }
            let auth = evm.tx_env().ext;
            if !auth.is_pq || auth.pq_verified_weight < meta.threshold {
                return Err(revert(
                    b"freezeClassical must be authorized by PQ key(s) meeting threshold",
                ));
            }

            meta.frozen = true;
            write_account_meta(evm, caller, meta).map_err(|_| revert(b"storage write failed"))?;

            // Atomically clear any existing EIP-7702 delegation (`0xef0100...`) on `caller`.
            // Check both `Bytecode::is_eip7702()` and the raw 23-byte `0xef0100` prefix as
            // defense-in-depth across arbitrary `DatabaseRef` implementations.
            if let Ok(mut acc) = evm.state_mut().account(&caller)
                && let Ok(code) = acc.load_code()
            {
                let raw = code.original_bytes();
                let is_delegated =
                    code.is_eip7702() || (raw.len() == 23 && raw[..3] == [0xef, 0x01, 0x00]);
                if is_delegated {
                    acc.set_code(KECCAK256_EMPTY, Bytecode::default());
                }
            }

            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::topUpAllowance(c) => {
            enforce_mutating_guard(evm, message)?;
            let kmeta = read_key_meta(evm, caller, c.slot)
                .map_err(|_| revert(b"db error"))?
                .ok_or_else(|| revert(b"unknown slot"))?;
            if !kmeta.active || kmeta.role != TxAuthRole::FunctionCall {
                return Err(revert(b"topUpAllowance requires active FunctionCall slot"));
            }
            let cur = read_key_escrow(evm, caller, c.slot).map_err(|_| revert(b"db error"))?;
            write_key_escrow(evm, caller, c.slot, cur.saturating_add(c.amount))
                .map_err(|_| revert(b"storage write failed"))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::withdrawAllowance(c) => {
            enforce_mutating_guard(evm, message)?;
            let kmeta = read_key_meta(evm, caller, c.slot)
                .map_err(|_| revert(b"db error"))?
                .ok_or_else(|| revert(b"unknown slot"))?;
            if kmeta.role != TxAuthRole::FunctionCall {
                return Err(revert(b"withdrawAllowance requires FunctionCall slot"));
            }
            let cur = read_key_escrow(evm, caller, c.slot).map_err(|_| revert(b"db error"))?;
            if cur < c.amount {
                return Err(revert(b"insufficient allowance"));
            }
            write_key_escrow(evm, caller, c.slot, cur - c.amount)
                .map_err(|_| revert(b"storage write failed"))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }

        IAccountManager::IAccountManagerCalls::activatePqAccount(c) => {
            if message.is_static() || !message.value.is_zero() || message.kind != MessageKind::Call
            {
                return Err(revert(
                    b"activatePqAccount requires value == 0 mutable CALL",
                ));
            }
            let spec = BootstrapSpec::from_rlp_bytes(&c.bootstrapSpec)
                .map_err(|_| revert(b"invalid BootstrapSpec"))?;
            if spec.keys.is_empty() || spec.keys.len() > MAX_BOOTSTRAP_KEYS || spec.threshold == 0 {
                return Err(revert(b"invalid bootstrap params"));
            }
            let account = spec.compute_address();
            let existing = read_account_meta(evm, account).map_err(|_| revert(b"db error"))?;
            if existing.aa_enabled {
                return Err(revert(b"already activated"));
            }
            {
                let mut acc = evm
                    .state_mut()
                    .account(&account)
                    .map_err(|_| revert(b"db error"))?;
                if acc.nonce() != 0
                    || (acc.code_hash() != KECCAK256_EMPTY && acc.code_hash() != B256::ZERO)
                {
                    return Err(revert(b"address already initialized"));
                }
                acc.set_nonce(1);
            }

            let mut total_weight = 0u32;
            let mut pq_weight = 0u32;
            let mut staged = Vec::with_capacity(spec.keys.len());
            for k in &spec.keys {
                let kt =
                    KeyType::from_u8(k.key_type).ok_or_else(|| revert(b"unsupported keyType"))?;
                if k.weight == 0 {
                    return Err(revert(b"zero key weight"));
                }
                let blob = encode_key_blob(kt, &k.pubkey).map_err(|_| revert(b"invalid pubkey"))?;
                let blen = blob.len() as u64;
                let (key_id, is_new) =
                    stage_key_blob(evm, blob).map_err(|_| revert(b"db error"))?;
                if is_new {
                    gas.spend(blen.saturating_mul(KEY_BLOB_DEPOSIT_GAS_PER_BYTE))?;
                }
                total_weight = total_weight.saturating_add(u32::from(k.weight));
                if kt.is_post_quantum() {
                    pq_weight = pq_weight.saturating_add(u32::from(k.weight));
                }
                staged.push((kt, key_id, k.weight));
            }
            if pq_weight < u32::from(spec.threshold) {
                return Err(revert(b"PQ weight must meet threshold"));
            }
            let next_slot = (staged.len() + 1) as u16;
            write_account_meta(
                evm,
                account,
                AccountMeta {
                    aa_enabled: true,
                    frozen: true,
                    threshold: spec.threshold,
                    active_full_count: staged.len() as u16,
                    active_full_weight: u16::try_from(total_weight).unwrap_or(u16::MAX),
                    total_pq_weight: u16::try_from(pq_weight).unwrap_or(u16::MAX),
                    next_slot,
                },
            )
            .map_err(|_| revert(b"storage write failed"))?;
            for (idx, (kt, key_id, weight)) in staged.into_iter().enumerate() {
                let slot = (idx + 1) as u16;
                write_key_meta(
                    evm,
                    account,
                    slot,
                    KeySlotMeta {
                        active: true,
                        role: TxAuthRole::FullAccess,
                        key_type: kt,
                        weight,
                        valid_after: 0,
                        valid_until: 0,
                        selector_count: 0,
                    },
                )
                .map_err(|_| revert(b"storage write failed"))?;
                write_key_id(evm, account, slot, key_id)
                    .map_err(|_| revert(b"storage write failed"))?;
            }
            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::activatePqAccountCall::abi_encode_returns(&account),
            )))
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
            let frozen = is_account_frozen(evm, c.account).map_err(|_| revert(b"db error"))?;
            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::isFrozenCall::abi_encode_returns(&frozen),
            )))
        }

        IAccountManager::IAccountManagerCalls::accountConfig(c) => {
            let meta = read_account_meta(evm, c.account).map_err(|_| revert(b"db error"))?;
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
            let opt = read_key_meta(evm, c.account, c.slot).map_err(|_| revert(b"db error"))?;
            let out = opt.map_or(
                IAccountManager::getKeyReturn {
                    active: false,
                    role: 0,
                    keyType: 0,
                    weight: 0,
                    keyId: B256::ZERO,
                    target: Address::ZERO,
                    allowance: U256::ZERO,
                },
                |k| {
                    let key_id = read_key_id(evm, c.account, c.slot).unwrap_or(B256::ZERO);
                    let target = read_key_target(evm, c.account, c.slot).unwrap_or(Address::ZERO);
                    let allowance = read_key_escrow(evm, c.account, c.slot).unwrap_or(U256::ZERO);
                    IAccountManager::getKeyReturn {
                        active: k.active,
                        role: k.role as u8,
                        keyType: k.key_type as u8,
                        weight: k.weight,
                        keyId: key_id,
                        target,
                        allowance,
                    }
                },
            );
            Ok(PrecompileOutput::new(Bytes::from(
                IAccountManager::getKeyCall::abi_encode_returns(&out),
            )))
        }

        IAccountManager::IAccountManagerCalls::isValidSignature(c) => {
            let meta = read_account_meta(evm, c.account).map_err(|_| revert(b"db error"))?;
            let digest = eip1271_digest(chain_id, c.account, c.hash);
            let timestamp = evm.block().timestamp.to::<u64>();
            let mut valid = false;

            if c.signature.len() >= 2 && meta.aa_enabled {
                let slot = u16::from_be_bytes([c.signature[0], c.signature[1]]);
                let raw_sig = &c.signature[2..];
                if let Ok(Some(kmeta)) = read_key_meta(evm, c.account, slot)
                    && kmeta.is_valid_at(timestamp)
                    && kmeta.role == TxAuthRole::FullAccess
                    && kmeta.weight >= meta.threshold.max(1)
                    && (!meta.frozen || kmeta.key_type.is_post_quantum())
                    && let Ok(key_id) = read_key_id(evm, c.account, slot)
                    && let Ok(Some(blob)) = load_key_blob(evm, key_id)
                    && let Ok((kt, pk)) = decode_key_blob(&blob)
                    && kt == kmeta.key_type
                {
                    let cost = KEY_BLOB_LOAD_GAS.saturating_add(kt.verify_gas());
                    gas.spend(cost)?;
                    valid = verify_signature(kt, pk, digest, raw_sig).is_ok();
                }
            } else if !meta.frozen && c.signature.len() == 65 {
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
/// if the recovered Ethereum address has permanently frozen classical ECDSA (`freezeClassical()`),
/// returns empty bytes (`Bytes::new()`).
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

    if is_account_frozen(evm, recovered).unwrap_or(false) {
        return Ok(PrecompileOutput::new(Bytes::new()));
    }

    Ok(PrecompileOutput::new(Bytes::copy_from_slice(&word)))
}

/// Native **FN-DSA-512** (Falcon-512) verification precompile (`0x0202`).
///
/// Input layout: `pubkey_len (u16 BE) || pubkey || msg_hash (32B) || sig`.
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
/// Input layout: `pubkey_len (u16 BE) || pubkey || msg_hash (32B) || sig`.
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

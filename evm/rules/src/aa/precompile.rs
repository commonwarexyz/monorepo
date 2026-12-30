//! Accounts manage their signers at `0x201`. Only a direct, full-access
//! transaction can edit keys. `ECRECOVER` honors the same signer set.

use crate::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, TxAuthRole,
    aa::{
        crypto::{
            KEY_BLOB_DEPOSIT_GAS_PER_BYTE, KEY_BLOB_LOAD_GAS, KeyType, decode_key_blob,
            eip1271_digest, encode_key_blob, key_blob_id, pop_digest, verify_signature,
        },
        storage::{
            AccountMeta, KeySlotMeta, MAX_FUNCTION_CALL_SELECTORS, can_delegate, ethereum_key,
            ethereum_signer, install_key, load_key_blob, pack_selectors, read_account_meta,
            read_active_slot, read_key_escrow, read_key_id, read_key_meta, read_key_target,
            stage_key_blob, write_account_meta, write_active_slot, write_key_escrow,
            write_key_meta, write_key_selectors, write_key_target,
        },
        tx::{MAX_AA_SIGNERS, WitnessSource, activate, is_forbidden_session_target},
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

        function topUpAllowance(uint16 slot, uint256 amount) external;

        function withdrawAllowance(uint16 slot, uint256 amount) external;

        /// Informational/telemetry helper returning the top-level transaction's authorization
        /// metadata (`role`, `keySlot`, `isPq`, `pqWeight`).
        ///
        /// WARNING: `txAuth()` reflects `tx.origin`'s authentication context and is readable at
        /// any call depth; third-party contracts MUST NOT use it for access control (the same
        /// confused-deputy caveat as `tx.origin`).
        function txAuth() external view returns (uint8 role, uint16 keySlot, bool isPq, uint16 pqWeight);

        function accountConfig(address account) external view returns (
            bool aaEnabled,
            uint16 threshold,
            uint16 fullKeyCount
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

/// Returns all Native AA & Post-Quantum precompiles (`0x01` signer-aware `ECRECOVER`, `0x201`
/// `IAccountManager`, `0x0202` `FNDSA512_VERIFY`, `0x0203` `MLDSA65_VERIFY`).
pub fn aa_precompiles() -> Vec<Precompile<CwEvmTypes>> {
    vec![
        Precompile::new(
            ECRECOVER_ADDRESS,
            PrecompileId::custom("commonware_ecrecover"),
            account_ecrecover,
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
    let first = wots::verify_initial(kind, public, digest, signature, WitnessSource::Local)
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

/// Adding a signer keeps the original Ethereum key as an ordinary owner.
/// A direct rotation can skip storing the key it replaces.
fn add_slot(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    account: Address,
    id: B256,
) -> Result<(AccountMeta, u16), PrecompileError> {
    let mut meta = read_account_meta(evm, account)?;
    if !meta.aa_enabled {
        let blob = ethereum_key(account);
        let deposit = blob.len() as u64 * KEY_BLOB_DEPOSIT_GAS_PER_BYTE;
        let (original, is_new) = stage_key_blob(evm, blob)?;
        gas.spend(3 * SSTORE_SET_GAS + if is_new { deposit } else { 0 })?;
        install_key(evm, account, 0, KeySlotMeta::DEFAULT_OWNER, original)?;
        meta.aa_enabled = true;
    }

    // A signer can hold only one live slot, including session keys.
    if read_active_slot(evm, account, id)?.is_some() {
        return Err(revert(b"duplicate key already active on account"));
    }
    let slot = meta
        .alloc_slot()
        .ok_or_else(|| revert(b"key slots exhausted"))?;
    Ok((meta, slot))
}

/// An edit must leave a signing quorum that fits in one transaction.
fn check_quorum(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    account: Address,
    meta: AccountMeta,
) -> Result<(), PrecompileError> {
    if meta.unrestricted_weight < meta.threshold {
        return Err(revert(b"insufficient unrestricted owner weight"));
    }

    // Every owner has positive weight. Only larger sets and thresholds
    // can require more witnesses than a transaction can carry.
    if usize::from(meta.active_full_count) <= MAX_AA_SIGNERS
        || usize::from(meta.threshold) <= MAX_AA_SIGNERS
    {
        return Ok(());
    }

    // Keep the heaviest usable witnesses, charging for each slot read.
    let mut weights = [0u16; MAX_AA_SIGNERS];
    let mut sum = 0u32;
    for slot in 0..meta.next_slot {
        gas.spend(COLD_SLOAD_GAS)?;
        let Some(key) = read_key_meta(evm, account, slot)? else {
            continue;
        };
        if key.is_unrestricted_owner() && key.weight > weights[0] {
            sum += u32::from(key.weight - weights[0]);
            if sum >= u32::from(meta.threshold) {
                return Ok(());
            }
            weights[0] = key.weight;
            weights.sort_unstable();
        }
    }
    Err(revert(b"threshold requires too many witnesses"))
}

/// Code installed by a recovered signer cannot outlive its authority.
fn clear_unauthorized_delegation(
    evm: &mut Evm<'_, CwEvmTypes>,
    caller: Address,
) -> Result<(), PrecompileError> {
    let hash = evm.state_mut().account(&caller)?.code_hash();
    if matches!(hash, KECCAK256_EMPTY | B256::ZERO) || can_delegate(evm, caller)? {
        return Ok(());
    }

    let mut account = evm.state_mut().account(&caller)?;
    let code = account.load_code()?;
    let raw = code.original_bytes();
    if code.is_eip7702() || (raw.len() == 23 && raw[..3] == [0xef, 0x01, 0x00]) {
        account.set_code(KECCAK256_EMPTY, Bytecode::default());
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

            let (mut meta, slot) = add_slot(evm, gas, caller, key_id)?;

            let pop = pop_digest(
                chain_id,
                caller,
                key_id,
                TxAuthRole::FullAccess as u8,
                c.weight,
            );
            register_proof(evm, gas, kt, key_id, &c.pubkey, pop, &c.popSig)?;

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
            if kmeta.is_unrestricted_owner() {
                meta.unrestricted_weight = meta
                    .unrestricted_weight
                    .checked_add(c.weight)
                    .ok_or_else(|| revert(b"owner weight overflow"))?;
            }

            write_account_meta(evm, caller, meta)?;
            install_key(evm, caller, slot, kmeta, key_id)?;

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

            let (meta, slot) = add_slot(evm, gas, caller, key_id)?;

            let pop = pop_digest(chain_id, caller, key_id, TxAuthRole::FunctionCall as u8, 0);
            register_proof(evm, gas, kt, key_id, &c.pubkey, pop, &c.popSig)?;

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
            install_key(evm, caller, slot, kmeta, key_id)?;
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
                meta.active_full_count = meta
                    .active_full_count
                    .checked_sub(1)
                    .ok_or_else(|| revert(b"full key count underflow"))?;
                meta.active_full_weight = meta
                    .active_full_weight
                    .checked_sub(kmeta.weight)
                    .ok_or_else(|| revert(b"full weight underflow"))?;
                if kmeta.is_unrestricted_owner() {
                    meta.unrestricted_weight = meta
                        .unrestricted_weight
                        .checked_sub(kmeta.weight)
                        .ok_or_else(|| revert(b"owner weight underflow"))?;
                }
            }

            // Check the remaining set inside the reversible call frame.
            kmeta.active = false;
            write_key_meta(evm, caller, c.slot, kmeta)?;
            write_active_slot(evm, caller, old_key_id, None)?;
            if kmeta.role == TxAuthRole::FullAccess {
                check_quorum(evm, gas, caller, meta)?;
                write_account_meta(evm, caller, meta)?;
                clear_unauthorized_delegation(evm, caller)?;
            } else {
                write_key_escrow(evm, caller, c.slot, U256::ZERO)?;
            }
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
            let mut kmeta = if !meta.aa_enabled && c.slot == 0 {
                gas.spend(4 * (SSTORE_SET_GAS - SSTORE_RESET_GAS))?;
                KeySlotMeta::DEFAULT_OWNER
            } else {
                read_key_meta(evm, caller, c.slot)?.ok_or_else(|| revert(b"unknown slot"))?
            };
            if !kmeta.active {
                return Err(revert(b"cannot rotate inactive slot"));
            }
            if let Some(other) = read_active_slot(evm, caller, new_key_id)?
                && other != c.slot
            {
                return Err(revert(b"duplicate key already active on account"));
            }

            let pop = pop_digest(chain_id, caller, new_key_id, kmeta.role as u8, kmeta.weight);
            register_proof(evm, gas, new_kt, new_key_id, &c.newPubkey, pop, &c.popSig)?;

            // Rotation preserves weight, validity, role and any session scope.
            if meta.aa_enabled {
                let old_key_id = read_key_id(evm, caller, c.slot)?;
                write_active_slot(evm, caller, old_key_id, None)?;
            } else {
                meta.aa_enabled = true;
                write_account_meta(evm, caller, meta)?;
            }
            kmeta.key_type = new_kt;
            install_key(evm, caller, c.slot, kmeta, new_key_id)?;
            clear_unauthorized_delegation(evm, caller)?;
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
            let previous = meta.threshold;
            meta.threshold = c.newThreshold;
            if meta.threshold > previous {
                check_quorum(evm, gas, caller, meta)?;
            }
            write_account_meta(evm, caller, meta)?;
            clear_unauthorized_delegation(evm, caller)?;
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

        IAccountManager::IAccountManagerCalls::accountConfig(c) => {
            gas.spend(COLD_SLOAD_GAS)?;
            let meta = read_account_meta(evm, c.account)?;
            let ret = IAccountManager::accountConfigCall::abi_encode_returns(
                &IAccountManager::accountConfigReturn {
                    aaEnabled: meta.aa_enabled,
                    threshold: meta.threshold,
                    fullKeyCount: meta.active_full_count,
                },
            );
            Ok(PrecompileOutput::new(Bytes::from(ret)))
        }

        IAccountManager::IAccountManagerCalls::getKey(c) => {
            gas.spend(4 * COLD_SLOAD_GAS)?;
            let implicit = c.slot == 0 && !read_account_meta(evm, c.account)?.aa_enabled;
            let opt = if implicit {
                Some(KeySlotMeta::DEFAULT_OWNER)
            } else {
                read_key_meta(evm, c.account, c.slot)?
            };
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
                    let key_id = if implicit {
                        key_blob_id(&ethereum_key(c.account))
                    } else {
                        read_key_id(evm, c.account, c.slot)?
                    };
                    let (target, allowance) = if k.role == TxAuthRole::FunctionCall {
                        (
                            read_key_target(evm, c.account, c.slot)?,
                            read_key_escrow(evm, c.account, c.slot)?,
                        )
                    } else {
                        (Address::ZERO, U256::ZERO)
                    };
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
            let digest = eip1271_digest(chain_id, c.account, c.hash);
            let valid = valid_account_signature(evm, gas, c.account, digest, &c.signature)?;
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

/// All registered encodings include at least two bytes of framing
/// before a signature of at least 64 bytes.
///
/// ```text
/// Ethereum       r | s | v
/// nonzero slot   slot | signature
/// counted        0x0000 | count | (slot | length | signature) ...
/// ```
fn valid_account_signature(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    account: Address,
    digest: B256,
    signature: &[u8],
) -> Result<bool, PrecompileError> {
    // Adding an owner preserves untagged signatures by the original key.
    if signature.len() == 65 {
        gas.spend(KeyType::Secp256k1.verify_gas())?;
        return Ok(ethereum_signer(evm, account)?.is_some()
            && verify_signature(KeyType::Secp256k1, account.as_slice(), digest, signature)
                .is_ok());
    }

    // Slot zero uses the counted form even when it signs alone.
    let meta = read_account_meta(evm, account)?;
    let Some((prefix, body)) = signature.split_first_chunk::<2>() else {
        return Ok(false);
    };
    if !meta.aa_enabled {
        return Ok(false);
    }
    let compact = u16::from_be_bytes(*prefix);
    let (count, mut rest) = if compact == 0 {
        let Some((&count, rest)) = body.split_first() else {
            return Ok(false);
        };
        (usize::from(count), rest)
    } else {
        (1, &[][..])
    };
    if !(1..=MAX_AA_SIGNERS).contains(&count) {
        return Ok(false);
    }

    // Every supplied witness must verify against a distinct live owner.
    let timestamp = evm.block().timestamp.to::<u64>();
    let mut seen = BTreeSet::new();
    let mut weight = 0u32;
    for _ in 0..count {
        let (slot, raw) = if compact == 0 {
            let Some((&[slot_hi, slot_lo, len_hi, len_lo], tail)) = rest.split_first_chunk::<4>()
            else {
                return Ok(false);
            };
            let slot = u16::from_be_bytes([slot_hi, slot_lo]);
            let length = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            let Some((raw, tail)) = tail.split_at_checked(length) else {
                return Ok(false);
            };
            if !seen.insert(slot) {
                return Ok(false);
            }
            rest = tail;
            (slot, raw)
        } else {
            (compact, body)
        };

        gas.spend(2 * COLD_SLOAD_GAS)?;
        let Some(key) = read_key_meta(evm, account, slot)? else {
            return Ok(false);
        };
        if !key.is_valid_at(timestamp)
            || key.role != TxAuthRole::FullAccess
            || (count == 1 && key.weight < meta.threshold)
        {
            return Ok(false);
        }
        let id = read_key_id(evm, account, slot)?;
        let Some(blob) = load_key_blob(evm, id)? else {
            return Ok(false);
        };
        let Ok((kind, public)) = decode_key_blob(&blob) else {
            return Ok(false);
        };
        gas.spend(KEY_BLOB_LOAD_GAS + kind.verify_gas())?;
        if kind != key.key_type || verify_signature(kind, public, digest, raw).is_err() {
            return Ok(false);
        }
        weight += u32::from(key.weight);
    }
    Ok(rest.is_empty() && weight >= u32::from(meta.threshold))
}

/// Return the recovered address only if that key can sign alone.
/// A missing proof of the signer set is a database error.
fn account_ecrecover(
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

    if ethereum_signer(evm, recovered)?.is_none() {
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

//! Pluggable staking / committee resolution policies and the default `IValidatorManager`
//! precompile (`0x0000...0200`).

use crate::{CwEvmTypes, VALIDATOR_PRECOMPILE_ADDRESS};
use alloy_primitives::{Address, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::PublicKey;
use commonware_utils::ordered::Set;
use evm2::{
    Evm,
    evm::precompile::PrecompileOutput,
    interpreter::{GasTracker, Message, MessageKind},
    precompiles::{Precompile, PrecompileError, PrecompileId, PrecompileResult},
};
use std::{future::Future, marker::PhantomData};

/// Maximum validator count supported by [`AdminValidatorPolicy`].
pub const MAX_VALIDATORS: usize = 256;

/// Storage stride (in 32-byte words) reserved per validator public key (up to 2,048 bytes,
/// accommodating FN-DSA-512 at 897 B and ML-DSA-65 at 1,952 B).
pub const VALIDATOR_KEY_WORDS: u64 = 64;

const SLOT_ADMIN: U256 = U256::from_limbs([0, 0, 0, 0]);
const SLOT_COUNT: U256 = U256::from_limbs([1, 0, 0, 0]);
const SLOT_MODIFIED_EPOCH_TAG: U256 = U256::from_limbs([2, 0, 0, 0]);
const SLOT_PREV_COUNT: U256 = U256::from_limbs([3, 0, 0, 0]);
const SLOT_REGISTRY_COUNT: U256 = U256::from_limbs([4, 0, 0, 0]);

/// Disjoint 1-word-per-member key-ID arrays (256 entries each: `0x1000..0x1100` and
/// `0x2000..0x2100`) pointing into the immutable key-material registry at [`KEY_REGISTRY_BASE`].
///
/// Storing key material once and snapshotting 1-word key IDs ensures epoch-boundary committee
/// snapshots remain O(N) words (~1M gas for 50 FN-DSA-512 validators, well under Osaka's
/// 16,777,216 per-tx gas cap) and completely eliminates range overlap across all 256 validators.
const CURRENT_IDS_BASE: u64 = 0x1000;
const PREV_IDS_BASE: u64 = 0x2000;
const KEY_REGISTRY_BASE: u64 = 0x10000;

sol! {
    /// Default admin-gated on-chain validator set manager precompile at `0x0000...0200`.
    interface IValidatorManager {
        function getAdmin() external view returns (address);
        function getValidatorCount() external view returns (uint256);
        function getValidator(uint256 index) external view returns (bytes);
        function getValidators() external view returns (bytes[]);
        function isValidator(bytes pubkey) external view returns (bool);
        function setAdmin(address newAdmin) external;
        function addValidator(bytes pubkey) external;
        function removeValidator(bytes pubkey) external;
        function setValidators(bytes[] pubkeys) external;
    }
}

/// Errors produced by [`StakingPolicy`] committee resolution or hooks.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// Storage read failed.
    #[error("state read failed: {0}")]
    State(String),
    /// Stored validator set is empty or invalid.
    #[error("invalid validator committee: {0}")]
    InvalidCommittee(String),
    /// Custom policy execution failure.
    #[error("policy error: {0}")]
    Custom(String),
}

/// Read-only storage snapshot used by [`StakingPolicy::resolve_committee`].
pub trait StateSnapshot: Send + Sync {
    /// Reads a storage slot at `address` from current state.
    fn storage(
        &self,
        address: Address,
        slot: U256,
    ) -> impl Future<Output = Result<U256, PolicyError>> + Send;
}

/// Pluggable staking / governance policy controlling on-chain committee resolution and optional
/// system precompiles.
pub trait StakingPolicy<P: PublicKey>: Clone + Send + Sync + 'static {
    /// Optional custom precompiles installed alongside Osaka base and Native AA precompiles.
    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>>;

    /// System account addresses initialized with `nonce = 1` at genesis (prevents EIP-161 pruning
    /// and `exoware-evm` `ACCOUNT_CLEAR` wiping precompile storage).
    fn system_accounts(&self) -> Vec<Address>;

    /// Genesis storage entries written at block 0 for `initial_validators`.
    fn genesis_storage(&self, initial_validators: &[P]) -> Vec<(Address, U256, U256)>;

    /// Resolves the active validator set for `epoch` strictly from current state.
    ///
    /// Must remain answerable even after a node state-syncs past an epoch boundary.
    fn resolve_committee<R: StateSnapshot>(
        &self,
        epoch: u64,
        state: &R,
    ) -> impl Future<Output = Result<Set<P>, PolicyError>> + Send;

    /// Optional end-of-block [`evm2::evm::SystemTx`] executed deterministically at EIP-7928 BAL
    /// index `N + 1` on both proposer and parallel followers and committed to both state and BAL.
    fn on_block_end_system_tx(&self, _epoch: u64, _height: u64) -> Option<evm2::evm::SystemTx> {
        None
    }
}

/// Fixed validator set policy for static PoA chains and deterministic tests.
#[derive(Clone, Debug)]
pub struct StaticCommitteePolicy<P: PublicKey> {
    participants: Set<P>,
}

impl<P: PublicKey> StaticCommitteePolicy<P> {
    /// Creates a policy with a fixed validator committee.
    pub const fn new(participants: Set<P>) -> Self {
        Self { participants }
    }
}

impl<P: PublicKey> StakingPolicy<P> for StaticCommitteePolicy<P> {
    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
        Vec::new()
    }

    fn system_accounts(&self) -> Vec<Address> {
        Vec::new()
    }

    fn genesis_storage(&self, _initial_validators: &[P]) -> Vec<(Address, U256, U256)> {
        Vec::new()
    }

    fn resolve_committee<R: StateSnapshot>(
        &self,
        _epoch: u64,
        _state: &R,
    ) -> impl Future<Output = Result<Set<P>, PolicyError>> + Send {
        let set = self.participants.clone();
        async move { Ok(set) }
    }
}

/// Default admin-gated on-chain validator set policy backed by `IValidatorManager` at `0x0200`.
///
/// Tracks an epoch-snapshot copy of the committee whenever modified so `resolve_committee(epoch)`
/// deterministically reads the set frozen at the boundary of `epoch - 1` even after state sync.
#[derive(Clone, Debug)]
pub struct AdminValidatorPolicy<P: PublicKey> {
    admin: Address,
    _marker: PhantomData<P>,
}

impl<P: PublicKey> AdminValidatorPolicy<P> {
    /// Creates a new admin-gated validator policy with initial `admin`.
    ///
    /// Under the default [`EoaPolicy::PqOnly`](crate::EoaPolicy::PqOnly) policy, `admin` should be
    /// a counterfactual post-quantum address derived from
    /// [`BootstrapSpec::compute_address`](crate::BootstrapSpec::compute_address) (see
    /// [`Self::from_bootstrap_spec`]) or a contract controlled by PQ accounts so validator
    /// rotations execute natively via `0x7a` without enabling classical secp256k1 origination.
    pub const fn new(admin: Address) -> Self {
        Self {
            admin,
            _marker: PhantomData,
        }
    }

    /// Creates a new admin-gated validator policy whose genesis admin is the counterfactual
    /// post-quantum address derived from `spec` (`spec.compute_address()`).
    ///
    /// Works out of the box under the default [`EoaPolicy::PqOnly`](crate::EoaPolicy::PqOnly)
    /// policy: the admin submits its first `0x7a` (`BootstrapPq`) transaction directly to `0x0200`
    /// to atomically activate its PQ keys and rotate the validator set in one shot.
    pub fn from_bootstrap_spec(spec: &crate::BootstrapSpec) -> Self {
        Self::new(spec.compute_address())
    }

    /// Returns the initial genesis admin address.
    pub const fn admin(&self) -> Address {
        self.admin
    }
}

const fn member_id_slot(base: u64, index: usize) -> U256 {
    U256::from_limbs([base + (index as u64), 0, 0, 0])
}

const fn registry_key_word_slot(key_id: u64, word: usize) -> U256 {
    U256::from_limbs([
        KEY_REGISTRY_BASE + key_id * VALIDATOR_KEY_WORDS + (word as u64),
        0,
        0,
        0,
    ])
}

fn key_id_lookup_slot(canonical_key: &[u8]) -> U256 {
    let mut buf = Vec::with_capacity(16 + canonical_key.len());
    buf.extend_from_slice(b"CW_VAL_KEY_ID_V1");
    buf.extend_from_slice(canonical_key);
    U256::from_be_bytes(keccak256(&buf).0)
}

fn encode_key_words(key_bytes: &[u8]) -> Result<Vec<U256>, PolicyError> {
    let max_bytes = ((VALIDATOR_KEY_WORDS - 1) * 32) as usize;
    if key_bytes.is_empty() || key_bytes.len() > max_bytes {
        return Err(PolicyError::InvalidCommittee(format!(
            "validator key length {} out of bounds (1..={max_bytes})",
            key_bytes.len()
        )));
    }
    let mut words = Vec::with_capacity(1 + key_bytes.len().div_ceil(32));
    words.push(U256::from(key_bytes.len()));
    for chunk in key_bytes.chunks(32) {
        let mut buf = [0u8; 32];
        buf[..chunk.len()].copy_from_slice(chunk);
        words.push(U256::from_be_bytes(buf));
    }
    Ok(words)
}

fn decode_key_words(len: usize, words: &[U256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for word in words {
        let remaining = len.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let bytes = word.to_be_bytes::<32>();
        let take = remaining.min(32);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

const COLD_SLOAD_GAS: u64 = 2_100;
const SSTORE_SET_GAS: u64 = 20_000;

fn read_slot(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    slot: U256,
) -> Result<U256, PrecompileError> {
    gas.spend(COLD_SLOAD_GAS)?;
    Ok(evm
        .state_mut()
        .storage_slot(&VALIDATOR_PRECOMPILE_ADDRESS, slot)?
        .current())
}

fn write_slot(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    slot: U256,
    value: U256,
) -> Result<(), PrecompileError> {
    gas.spend(SSTORE_SET_GAS)?;
    evm.state_mut()
        .storage_slot(&VALIDATOR_PRECOMPILE_ADDRESS, slot)?
        .set(value);
    Ok(())
}

fn read_key_by_id(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    key_id: u64,
) -> Result<Vec<u8>, PrecompileError> {
    let len = read_slot(evm, gas, registry_key_word_slot(key_id, 0))?.to::<usize>();
    let word_count = len.div_ceil(32);
    let mut words = Vec::with_capacity(word_count);
    for w in 0..word_count {
        words.push(read_slot(evm, gas, registry_key_word_slot(key_id, w + 1))?);
    }
    Ok(decode_key_words(len, &words))
}

fn read_member_ids(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    base: u64,
    count: usize,
) -> Result<Vec<u64>, PrecompileError> {
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        ids.push(read_slot(evm, gas, member_id_slot(base, i))?.to::<u64>());
    }
    Ok(ids)
}

fn write_member_ids(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    base: u64,
    old_count: usize,
    ids: &[u64],
) -> Result<(), PrecompileError> {
    for (i, &id) in ids.iter().enumerate() {
        write_slot(evm, gas, member_id_slot(base, i), U256::from(id))?;
    }
    for i in ids.len()..old_count {
        write_slot(evm, gas, member_id_slot(base, i), U256::ZERO)?;
    }
    Ok(())
}

/// Interns `canonical_key` in the immutable validator key registry, returning its 0-based `key_id`.
///
/// Key material is written once and reused across all future epoch snapshots and rotations.
fn intern_validator_key(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    canonical_key: &[u8],
) -> Result<u64, PrecompileError> {
    let lookup_slot = key_id_lookup_slot(canonical_key);
    let existing = read_slot(evm, gas, lookup_slot)?;
    if !existing.is_zero() {
        return Ok(existing.to::<u64>() - 1);
    }
    let words = encode_key_words(canonical_key)
        .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid key")))?;
    let next_id = read_slot(evm, gas, SLOT_REGISTRY_COUNT)?.to::<u64>();
    for (w, word) in words.iter().enumerate() {
        write_slot(evm, gas, registry_key_word_slot(next_id, w), *word)?;
    }
    write_slot(evm, gas, lookup_slot, U256::from(next_id + 1))?;
    write_slot(evm, gas, SLOT_REGISTRY_COUNT, U256::from(next_id + 1))?;
    Ok(next_id)
}

fn snapshot_before_epoch_mutation(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    let epoch_tag = U256::from(evm.block().ext.saturating_add(1));
    let last_tag = read_slot(evm, gas, SLOT_MODIFIED_EPOCH_TAG)?;
    if last_tag == epoch_tag {
        return Ok(());
    }
    let count = read_slot(evm, gas, SLOT_COUNT)?.to::<usize>();
    let prev_count = read_slot(evm, gas, SLOT_PREV_COUNT)?.to::<usize>();
    let current_ids = read_member_ids(evm, gas, CURRENT_IDS_BASE, count)?;
    write_member_ids(evm, gas, PREV_IDS_BASE, prev_count, &current_ids)?;
    write_slot(evm, gas, SLOT_PREV_COUNT, U256::from(count))?;
    write_slot(evm, gas, SLOT_MODIFIED_EPOCH_TAG, epoch_tag)?;
    Ok(())
}

fn require_admin_and_mutable(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    if message.is_static()
        || message.kind != MessageKind::Call
        || message.destination != VALIDATOR_PRECOMPILE_ADDRESS
        || !message.value.is_zero()
    {
        return Err(PrecompileError::Revert(Bytes::from_static(
            b"validator manager: direct zero-value mutable call required",
        )));
    }
    let admin_word = read_slot(evm, gas, SLOT_ADMIN)?;
    let admin = Address::from_word(admin_word.into());
    if message.caller != admin {
        return Err(PrecompileError::Revert(Bytes::from_static(
            b"validator manager: caller is not admin",
        )));
    }
    Ok(())
}

fn validator_manager_precompile<P: PublicKey>(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    gas.spend(2_500)?;
    let input = Bytes::copy_from_slice(evm.message_input(message));
    if input.len() < 4 {
        return Err(PrecompileError::Revert(Bytes::from_static(
            b"validator manager: missing selector",
        )));
    }
    let selector: [u8; 4] = input[..4].try_into().expect("4 bytes");

    match selector {
        IValidatorManager::getAdminCall::SELECTOR => {
            let admin = Address::from_word(read_slot(evm, gas, SLOT_ADMIN)?.into());
            Ok(PrecompileOutput::new(Bytes::from(
                IValidatorManager::getAdminCall::abi_encode_returns(&admin),
            )))
        }
        IValidatorManager::getValidatorCountCall::SELECTOR => {
            let count = read_slot(evm, gas, SLOT_COUNT)?;
            Ok(PrecompileOutput::new(Bytes::from(
                IValidatorManager::getValidatorCountCall::abi_encode_returns(&count),
            )))
        }
        IValidatorManager::getValidatorCall::SELECTOR => {
            let call = IValidatorManager::getValidatorCall::abi_decode(&input)
                .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid abi")))?;
            let count_u256 = read_slot(evm, gas, SLOT_COUNT)?;
            if call.index >= count_u256 {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator index out of bounds",
                )));
            }
            let idx = call.index.to::<usize>();
            let key_id = read_slot(evm, gas, member_id_slot(CURRENT_IDS_BASE, idx))?.to::<u64>();
            let key = Bytes::from(read_key_by_id(evm, gas, key_id)?);
            Ok(PrecompileOutput::new(Bytes::from(
                IValidatorManager::getValidatorCall::abi_encode_returns(&key),
            )))
        }
        IValidatorManager::getValidatorsCall::SELECTOR => {
            let count = read_slot(evm, gas, SLOT_COUNT)?.to::<usize>();
            let ids = read_member_ids(evm, gas, CURRENT_IDS_BASE, count)?;
            let mut keys = Vec::with_capacity(ids.len());
            for key_id in ids {
                keys.push(Bytes::from(read_key_by_id(evm, gas, key_id)?));
            }
            Ok(PrecompileOutput::new(Bytes::from(
                IValidatorManager::getValidatorsCall::abi_encode_returns(&keys),
            )))
        }
        IValidatorManager::isValidatorCall::SELECTOR => {
            let call = IValidatorManager::isValidatorCall::abi_decode(&input)
                .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid abi")))?;
            let lookup = read_slot(evm, gas, key_id_lookup_slot(call.pubkey.as_ref()))?;
            let found = if lookup.is_zero() {
                false
            } else {
                let target_id = lookup.to::<u64>() - 1;
                let count = read_slot(evm, gas, SLOT_COUNT)?.to::<usize>();
                let ids = read_member_ids(evm, gas, CURRENT_IDS_BASE, count)?;
                ids.contains(&target_id)
            };
            Ok(PrecompileOutput::new(Bytes::from(
                IValidatorManager::isValidatorCall::abi_encode_returns(&found),
            )))
        }
        IValidatorManager::setAdminCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::setAdminCall::abi_decode(&input)
                .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid abi")))?;
            if call.newAdmin == Address::ZERO {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator manager: zero admin",
                )));
            }
            write_slot(
                evm,
                gas,
                SLOT_ADMIN,
                U256::from_be_bytes(call.newAdmin.into_word().0),
            )?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }
        IValidatorManager::addValidatorCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::addValidatorCall::abi_decode(&input)
                .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid abi")))?;
            let parsed = P::decode(Copying(call.pubkey.as_ref())).map_err(|_| {
                PrecompileError::Revert(Bytes::from_static(b"validator manager: invalid pubkey"))
            })?;
            let canonical = parsed.encode().to_vec();
            let count = read_slot(evm, gas, SLOT_COUNT)?.to::<usize>();
            if count >= MAX_VALIDATORS {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator manager: max validators reached",
                )));
            }
            let mut ids = read_member_ids(evm, gas, CURRENT_IDS_BASE, count)?;
            let existing_lookup = read_slot(evm, gas, key_id_lookup_slot(&canonical))?;
            if !existing_lookup.is_zero() && ids.contains(&(existing_lookup.to::<u64>() - 1)) {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator manager: duplicate validator",
                )));
            }
            snapshot_before_epoch_mutation(evm, gas)?;
            let key_id = intern_validator_key(evm, gas, &canonical)?;
            ids.push(key_id);
            write_slot(
                evm,
                gas,
                member_id_slot(CURRENT_IDS_BASE, count),
                U256::from(key_id),
            )?;
            write_slot(evm, gas, SLOT_COUNT, U256::from(ids.len()))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }
        IValidatorManager::removeValidatorCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::removeValidatorCall::abi_decode(&input)
                .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid abi")))?;
            let lookup = read_slot(evm, gas, key_id_lookup_slot(call.pubkey.as_ref()))?;
            if lookup.is_zero() {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator manager: validator not found",
                )));
            }
            let target_id = lookup.to::<u64>() - 1;
            let count = read_slot(evm, gas, SLOT_COUNT)?.to::<usize>();
            let mut ids = read_member_ids(evm, gas, CURRENT_IDS_BASE, count)?;
            let Some(pos) = ids.iter().position(|&id| id == target_id) else {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator manager: validator not found",
                )));
            };
            if ids.len() <= 1 {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator manager: cannot remove last validator",
                )));
            }
            snapshot_before_epoch_mutation(evm, gas)?;
            ids.remove(pos);
            write_member_ids(evm, gas, CURRENT_IDS_BASE, count, &ids)?;
            write_slot(evm, gas, SLOT_COUNT, U256::from(ids.len()))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }
        IValidatorManager::setValidatorsCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::setValidatorsCall::abi_decode(&input)
                .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid abi")))?;
            if call.pubkeys.is_empty() || call.pubkeys.len() > MAX_VALIDATORS {
                return Err(PrecompileError::Revert(Bytes::from_static(
                    b"validator manager: invalid validator count",
                )));
            }
            let mut next_keys = Vec::with_capacity(call.pubkeys.len());
            for raw in &call.pubkeys {
                let parsed = P::decode(Copying(raw.as_ref())).map_err(|_| {
                    PrecompileError::Revert(Bytes::from_static(
                        b"validator manager: invalid pubkey",
                    ))
                })?;
                let canonical = parsed.encode().to_vec();
                if next_keys.contains(&canonical) {
                    return Err(PrecompileError::Revert(Bytes::from_static(
                        b"validator manager: duplicate validator",
                    )));
                }
                next_keys.push(canonical);
            }
            let count = read_slot(evm, gas, SLOT_COUNT)?.to::<usize>();
            snapshot_before_epoch_mutation(evm, gas)?;
            let mut next_ids = Vec::with_capacity(next_keys.len());
            for key in &next_keys {
                next_ids.push(intern_validator_key(evm, gas, key)?);
            }
            write_member_ids(evm, gas, CURRENT_IDS_BASE, count, &next_ids)?;
            write_slot(evm, gas, SLOT_COUNT, U256::from(next_ids.len()))?;
            Ok(PrecompileOutput::new(Bytes::new()))
        }
        _ => Err(PrecompileError::Revert(Bytes::from_static(
            b"validator manager: unknown selector",
        ))),
    }
}

impl<P: PublicKey> StakingPolicy<P> for AdminValidatorPolicy<P> {
    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
        vec![Precompile::new(
            VALIDATOR_PRECOMPILE_ADDRESS,
            PrecompileId::custom("VALIDATOR_MANAGER"),
            validator_manager_precompile::<P>,
        )]
    }

    fn system_accounts(&self) -> Vec<Address> {
        vec![VALIDATOR_PRECOMPILE_ADDRESS]
    }

    fn genesis_storage(&self, initial_validators: &[P]) -> Vec<(Address, U256, U256)> {
        let mut entries = Vec::new();
        entries.push((
            VALIDATOR_PRECOMPILE_ADDRESS,
            SLOT_ADMIN,
            U256::from_be_bytes(self.admin.into_word().0),
        ));
        entries.push((
            VALIDATOR_PRECOMPILE_ADDRESS,
            SLOT_COUNT,
            U256::from(initial_validators.len()),
        ));
        entries.push((
            VALIDATOR_PRECOMPILE_ADDRESS,
            SLOT_REGISTRY_COUNT,
            U256::from(initial_validators.len()),
        ));
        for (i, pk) in initial_validators.iter().enumerate() {
            let key_id = i as u64;
            let encoded = pk.encode();
            entries.push((
                VALIDATOR_PRECOMPILE_ADDRESS,
                member_id_slot(CURRENT_IDS_BASE, i),
                U256::from(key_id),
            ));
            entries.push((
                VALIDATOR_PRECOMPILE_ADDRESS,
                key_id_lookup_slot(encoded.as_ref()),
                U256::from(key_id + 1),
            ));
            let words = encode_key_words(encoded.as_ref()).expect("valid genesis validator key");
            for (w, word) in words.into_iter().enumerate() {
                entries.push((
                    VALIDATOR_PRECOMPILE_ADDRESS,
                    registry_key_word_slot(key_id, w),
                    word,
                ));
            }
        }
        entries
    }

    async fn resolve_committee<R: StateSnapshot>(
        &self,
        epoch: u64,
        state: &R,
    ) -> Result<Set<P>, PolicyError> {
        let tag = state
            .storage(VALIDATOR_PRECOMPILE_ADDRESS, SLOT_MODIFIED_EPOCH_TAG)
            .await?;
        let use_prev = tag == U256::from(epoch.saturating_add(1));
        let (base, count_slot) = if use_prev {
            (PREV_IDS_BASE, SLOT_PREV_COUNT)
        } else {
            (CURRENT_IDS_BASE, SLOT_COUNT)
        };
        let count = state
            .storage(VALIDATOR_PRECOMPILE_ADDRESS, count_slot)
            .await?
            .to::<usize>();
        if count == 0 || count > MAX_VALIDATORS {
            return Err(PolicyError::InvalidCommittee(format!(
                "invalid stored validator count {count} at epoch {epoch}"
            )));
        }
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let key_id = state
                .storage(VALIDATOR_PRECOMPILE_ADDRESS, member_id_slot(base, i))
                .await?
                .to::<u64>();
            let len = state
                .storage(
                    VALIDATOR_PRECOMPILE_ADDRESS,
                    registry_key_word_slot(key_id, 0),
                )
                .await?
                .to::<usize>();
            let word_count = len.div_ceil(32);
            let mut words = Vec::with_capacity(word_count);
            for w in 0..word_count {
                words.push(
                    state
                        .storage(
                            VALIDATOR_PRECOMPILE_ADDRESS,
                            registry_key_word_slot(key_id, w + 1),
                        )
                        .await?,
                );
            }
            let raw = decode_key_words(len, &words);
            let pk = P::decode(Copying(raw.as_slice())).map_err(|e| {
                PolicyError::InvalidCommittee(format!("failed to decode validator key {i}: {e}"))
            })?;
            keys.push(pk);
        }
        Set::try_from(keys)
            .map_err(|e| PolicyError::InvalidCommittee(format!("duplicate validator: {e}")))
    }
}

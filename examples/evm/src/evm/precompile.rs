//! Custom Validator Set precompile (`0x0000000000000000000000000000000000000200`).
//!
//! Manages the on-chain validator committee (each validator's 32-byte identity key
//! paired with its 897-byte Falcon-512 consensus public key) and administrator inside
//! the precompile's QMDB storage account. Only the stored admin account may mutate the
//! validator committee or transfer administration. All storage reads and writes go
//! through `evm2`'s `Host::sload` / `Host::sstore`, so reverts roll back cleanly and
//! mutations persist in the storage QMDB.
//!
//! # Storage Layout
//!
//! ```text
//! Slot 0x0000               : admin address (20 bytes, right-aligned in 32-byte word)
//! Slot 0x0001               : current validator count (u64)
//! Slot 0x0002               : last_modified_epoch_tag (0 at genesis; epoch + 1 on mutation)
//! Slot 0x0003               : prev_validator_count (snapshot before last_modified_epoch)
//! Slot 0x0100 + i           : current validator i identity public key (32 bytes)
//! Slot 0x0200 + i           : pre-epoch snapshot validator i identity public key (32 bytes)
//! Slot 0x1000 + i * 32 + w  : current validator i Falcon-512 public key word w (w in 0..29)
//! Slot 0x2000 + i * 32 + w  : pre-epoch snapshot validator i Falcon-512 public key word w (w in 0..29)
//! ```
//!
//! # Epoch Snapshot Invariant
//!
//! If no alterations occur during an epoch, no storage writes occur and the
//! validator committee carries forward unchanged. On the first mutation in epoch `e`
//! (`last_modified_epoch_tag < e + 1`), the precompile copies the current
//! validator list (identity keys and Falcon-512 consensus keys) to the `prev_*`
//! slots and sets `last_modified_epoch_tag = e + 1`.
//! Reading the validator committee as of the end of epoch `e - 1` from ANY height in
//! epoch `e` (even after restart or state sync) is therefore deterministic:
//! return `prev_*` if `last_modified_epoch_tag == e + 1`, else current slots.

use crate::{
    evm::CommonwareEvmTypes,
    types::{MAX_PARTICIPANTS, storage_db_key},
};
use alloy_primitives::{Address, B256, Bytes, U256, address};
use alloy_sol_types::{SolCall, sol};
use commonware_codec::{Copying, DecodeExt as _, FixedSize as _};
use commonware_cryptography::{
    Hasher, PublicKey,
    falcon::{self, Falcon512},
};
use commonware_utils::ordered::BiMap;
use evm2::{
    Evm, PrecompileError, PrecompileHalt, Precompiles, SpecId,
    evm::{
        PrewarmSet,
        precompile::{PrecompileOutput, PrecompileProvider},
    },
    interpreter::{GasTracker, Host, Message, MessageKind},
    precompiles::{MovePrecompileError, PrecompileId},
};
use std::marker::PhantomData;

/// Address of the custom Validator Set management precompile.
///
/// Placed at `0x200` so it never collides with Osaka's EIP-7951 `P256VERIFY` precompile at `0x100`.
pub const VALIDATOR_PRECOMPILE_ADDRESS: Address =
    address!("0000000000000000000000000000000000000200");

/// Encoded byte length of a Falcon-512 public key (897 bytes).
pub const FALCON512_PUBLIC_KEY_SIZE: usize = falcon::PublicKey::<Falcon512>::SIZE;

/// Number of 32-byte EVM storage words required to store one Falcon-512 public key (29 words = 928 bytes).
pub const FALCON512_PUBLIC_KEY_WORDS: usize = FALCON512_PUBLIC_KEY_SIZE.div_ceil(32);

/// Storage slot holding the administrator address.
pub const SLOT_ADMIN: U256 = U256::from_limbs([0, 0, 0, 0]);

/// Storage slot holding the current validator count.
pub const SLOT_VALIDATOR_COUNT: U256 = U256::from_limbs([1, 0, 0, 0]);

/// Storage slot holding `epoch + 1` of the latest validator-set mutation (0 at genesis).
pub const SLOT_LAST_MODIFIED_EPOCH_TAG: U256 = U256::from_limbs([2, 0, 0, 0]);

/// Storage slot holding the pre-epoch validator count snapshot.
pub const SLOT_PREV_VALIDATOR_COUNT: U256 = U256::from_limbs([3, 0, 0, 0]);

/// Base storage slot for current validator identity public keys (`0x100 + index`).
pub const SLOT_VALIDATORS_BASE: u64 = 0x100;

/// Base storage slot for pre-epoch snapshot validator identity public keys (`0x200 + index`).
pub const SLOT_PREV_VALIDATORS_BASE: u64 = 0x200;

/// Base storage slot for current validator Falcon-512 public keys (`0x1000 + index * 32 + word`).
pub const SLOT_FALCON_KEYS_BASE: u64 = 0x1000;

/// Base storage slot for pre-epoch snapshot validator Falcon-512 public keys (`0x2000 + index * 32 + word`).
pub const SLOT_PREV_FALCON_KEYS_BASE: u64 = 0x2000;

/// Stride (in slots) allocated per validator for its Falcon-512 public key.
const FALCON_KEY_STRIDE: u64 = 32;

/// Base gas charge for calling the validator precompile.
const PRECOMPILE_BASE_GAS: u64 = 1_000;

/// Per-slot read gas cost inside the validator precompile.
const PRECOMPILE_READ_GAS: u64 = 50;

/// Per-slot write gas cost inside the validator precompile.
const PRECOMPILE_WRITE_GAS: u64 = 200;

sol! {
    /// Solidity ABI interface for the on-chain Validator Set precompile.
    interface IValidatorManager {
        function getAdmin() external view returns (address);
        function getValidatorCount() external view returns (uint256);
        function getValidator(uint256 index) external view returns (bytes32);
        function getValidators() external view returns (bytes32[] memory);
        function getValidatorConsensusKey(bytes32 pubkey) external view returns (bytes memory);
        function isValidator(bytes32 pubkey) external view returns (bool);
        function setAdmin(address newAdmin) external;
        function addValidator(bytes32 pubkey, bytes calldata consensusPubkey) external;
        function removeValidator(bytes32 pubkey) external;
        function setValidators(bytes32[] calldata pubkeys, bytes[] calldata consensusPubkeys) external;
    }
}

/// Returns the storage slot for current validator `index` identity public key.
#[inline]
pub fn validator_slot(index: usize) -> U256 {
    U256::from(SLOT_VALIDATORS_BASE + index as u64)
}

/// Returns the storage slot for pre-epoch snapshot validator `index` identity public key.
#[inline]
pub fn prev_validator_slot(index: usize) -> U256 {
    U256::from(SLOT_PREV_VALIDATORS_BASE + index as u64)
}

/// Returns the storage slot for word `word` (`0..29`) of current validator `index`'s Falcon-512 key.
#[inline]
pub fn validator_falcon_slot(index: usize, word: usize) -> U256 {
    debug_assert!(word < FALCON512_PUBLIC_KEY_WORDS);
    U256::from(SLOT_FALCON_KEYS_BASE + (index as u64) * FALCON_KEY_STRIDE + word as u64)
}

/// Returns the storage slot for word `word` (`0..29`) of pre-epoch validator `index`'s Falcon-512 key.
#[inline]
pub fn prev_validator_falcon_slot(index: usize, word: usize) -> U256 {
    debug_assert!(word < FALCON512_PUBLIC_KEY_WORDS);
    U256::from(SLOT_PREV_FALCON_KEYS_BASE + (index as u64) * FALCON_KEY_STRIDE + word as u64)
}

/// Returns every storage slot the validator precompile can touch up to `max_participants`.
pub fn all_precompile_slots(max_participants: usize) -> Vec<U256> {
    let mut slots = Vec::with_capacity(4 + max_participants * 2 * (1 + FALCON512_PUBLIC_KEY_WORDS));
    slots.push(SLOT_ADMIN);
    slots.push(SLOT_VALIDATOR_COUNT);
    slots.push(SLOT_LAST_MODIFIED_EPOCH_TAG);
    slots.push(SLOT_PREV_VALIDATOR_COUNT);
    for i in 0..max_participants {
        slots.push(validator_slot(i));
        slots.push(prev_validator_slot(i));
        for w in 0..FALCON512_PUBLIC_KEY_WORDS {
            slots.push(validator_falcon_slot(i, w));
            slots.push(prev_validator_falcon_slot(i, w));
        }
    }
    slots
}

/// Returns whether calldata targets a mutating method of the validator precompile.
pub fn is_mutating_selector(input: &[u8]) -> Option<bool> {
    if input.len() < 4 {
        return None;
    }
    let selector: [u8; 4] = input[..4].try_into().ok()?;
    match selector {
        IValidatorManager::getAdminCall::SELECTOR
        | IValidatorManager::getValidatorCountCall::SELECTOR
        | IValidatorManager::getValidatorCall::SELECTOR
        | IValidatorManager::getValidatorsCall::SELECTOR
        | IValidatorManager::getValidatorConsensusKeyCall::SELECTOR
        | IValidatorManager::isValidatorCall::SELECTOR => Some(false),
        IValidatorManager::setAdminCall::SELECTOR
        | IValidatorManager::addValidatorCall::SELECTOR
        | IValidatorManager::removeValidatorCall::SELECTOR
        | IValidatorManager::setValidatorsCall::SELECTOR => Some(true),
        _ => None,
    }
}

/// Encodes an EVM [`Address`] into a right-aligned 32-byte storage word.
#[inline]
pub fn address_to_word(address: Address) -> U256 {
    let mut buf = [0u8; 32];
    buf[12..32].copy_from_slice(address.as_slice());
    U256::from_be_bytes(buf)
}

/// Decodes an EVM [`Address`] from a right-aligned 32-byte storage word.
#[inline]
pub fn word_to_address(word: U256) -> Address {
    let bytes = word.to_be_bytes::<32>();
    Address::from_slice(&bytes[12..32])
}

/// Encodes a 32-byte identity public key into a [`U256`] storage word.
#[inline]
pub fn pubkey_to_word<P: PublicKey>(pk: &P) -> U256 {
    let raw = pk.as_ref();
    assert_eq!(raw.len(), 32, "validator public keys must be 32 bytes");
    U256::from_be_slice(raw)
}

/// Decodes and validates an identity [`PublicKey`] from a 32-byte storage word.
pub fn word_to_pubkey<P: PublicKey>(word: U256) -> Option<P> {
    let bytes = word.to_be_bytes::<32>();
    P::decode(Copying(bytes.as_slice())).ok()
}

/// Encodes an 897-byte Falcon-512 public key into 29 big-endian 32-byte words.
pub fn falcon_pubkey_to_words(
    pk: &falcon::PublicKey<Falcon512>,
) -> [U256; FALCON512_PUBLIC_KEY_WORDS] {
    let raw = pk.as_ref();
    assert_eq!(raw.len(), FALCON512_PUBLIC_KEY_SIZE);
    let mut words = [U256::ZERO; FALCON512_PUBLIC_KEY_WORDS];
    for (w, dst) in words.iter_mut().enumerate() {
        let start = w * 32;
        let end = (start + 32).min(FALCON512_PUBLIC_KEY_SIZE);
        let mut buf = [0u8; 32];
        buf[..(end - start)].copy_from_slice(&raw[start..end]);
        *dst = U256::from_be_bytes(buf);
    }
    words
}

/// Decodes an 897-byte Falcon-512 public key from 29 big-endian 32-byte words.
pub fn words_to_falcon_pubkey(
    words: &[U256; FALCON512_PUBLIC_KEY_WORDS],
) -> Option<falcon::PublicKey<Falcon512>> {
    let mut raw = [0u8; FALCON512_PUBLIC_KEY_SIZE];
    for (w, word) in words.iter().enumerate() {
        let bytes = word.to_be_bytes::<32>();
        let start = w * 32;
        let end = (start + 32).min(FALCON512_PUBLIC_KEY_SIZE);
        raw[start..end].copy_from_slice(&bytes[..(end - start)]);
    }
    falcon::PublicKey::<Falcon512>::decode(Copying(raw.as_slice())).ok()
}

/// Produces the initial `(slot, word)` storage entries for genesis seeding.
pub fn genesis_storage_entries<P: PublicKey>(
    admin: Address,
    validators: &BiMap<P, falcon::PublicKey<Falcon512>>,
) -> Vec<(U256, U256)> {
    assert!(
        !validators.is_empty(),
        "genesis validator committee must be non-empty"
    );
    assert!(
        validators.len() <= MAX_PARTICIPANTS.get() as usize,
        "genesis validator committee exceeds MAX_PARTICIPANTS"
    );
    let mut entries = Vec::with_capacity(3 + validators.len() * (1 + FALCON512_PUBLIC_KEY_WORDS));
    entries.push((SLOT_ADMIN, address_to_word(admin)));
    entries.push((SLOT_VALIDATOR_COUNT, U256::from(validators.len() as u64)));
    entries.push((SLOT_LAST_MODIFIED_EPOCH_TAG, U256::ZERO));
    for (i, (pk, falcon_pk)) in validators.iter_pairs().enumerate() {
        entries.push((validator_slot(i), pubkey_to_word(pk)));
        let words = falcon_pubkey_to_words(falcon_pk);
        for (w, word) in words.into_iter().enumerate() {
            entries.push((validator_falcon_slot(i, w), word));
        }
    }
    entries
}

/// Reads the deterministic validator committee frozen as of the end of `epoch - 1`
/// (or genesis for `epoch == 0`) from any storage reader closure.
///
/// `read_slot` maps a QMDB storage key `H::Digest` to its stored `Option<U256>`.
pub fn read_validator_committee_for_epoch<H: Hasher, P: PublicKey, F>(
    epoch: u64,
    mut read_slot: F,
) -> Option<BiMap<P, falcon::PublicKey<Falcon512>>>
where
    F: FnMut(H::Digest) -> Option<U256>,
{
    let tag = read_slot(storage_db_key::<H>(
        VALIDATOR_PRECOMPILE_ADDRESS,
        SLOT_LAST_MODIFIED_EPOCH_TAG,
    ))
    .unwrap_or(U256::ZERO)
    .to::<u64>();

    let use_prev = tag == epoch.saturating_add(1);
    let count_slot = if use_prev {
        SLOT_PREV_VALIDATOR_COUNT
    } else {
        SLOT_VALIDATOR_COUNT
    };
    let count = read_slot(storage_db_key::<H>(
        VALIDATOR_PRECOMPILE_ADDRESS,
        count_slot,
    ))?
    .to::<usize>();
    if count == 0 || count > MAX_PARTICIPANTS.get() as usize {
        return None;
    }
    let mut pairs = Vec::with_capacity(count);
    for i in 0..count {
        let id_slot = if use_prev {
            prev_validator_slot(i)
        } else {
            validator_slot(i)
        };
        let id_word = read_slot(storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, id_slot))?;
        let pk = word_to_pubkey::<P>(id_word)?;
        let mut f_words = [U256::ZERO; FALCON512_PUBLIC_KEY_WORDS];
        for (w, dst) in f_words.iter_mut().enumerate() {
            let f_slot = if use_prev {
                prev_validator_falcon_slot(i, w)
            } else {
                validator_falcon_slot(i, w)
            };
            *dst = read_slot(storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, f_slot))
                .unwrap_or(U256::ZERO);
        }
        let falcon_pk = words_to_falcon_pubkey(&f_words)?;
        pairs.push((pk, falcon_pk));
    }
    BiMap::try_from(pairs).ok()
}

/// Precompile provider combining standard Ethereum precompiles with the
/// custom Validator Set management precompile.
#[derive(Clone, Debug)]
pub struct CustomPrecompiles<P: PublicKey> {
    base: Precompiles<CommonwareEvmTypes>,
    max_participants: usize,
    _public_key: PhantomData<P>,
}

impl<P: PublicKey> CustomPrecompiles<P> {
    /// Creates a provider for `spec_id` with standard precompiles plus the
    /// Validator Set precompile.
    pub fn new(spec_id: SpecId) -> Self {
        Self::with_max_participants(spec_id, MAX_PARTICIPANTS.get() as usize)
    }

    /// Creates a provider for `spec_id` enforcing `max_participants` as the
    /// upper bound on the validator set size.
    pub fn with_max_participants(spec_id: SpecId, max_participants: usize) -> Self {
        Self {
            base: Precompiles::base(spec_id),
            max_participants: max_participants.clamp(1, MAX_PARTICIPANTS.get() as usize),
            _public_key: PhantomData,
        }
    }
}

impl<P: PublicKey> PrecompileProvider<CommonwareEvmTypes> for CustomPrecompiles<P> {
    fn addresses(&self) -> Vec<Address> {
        let mut addrs = self.base.addresses();
        addrs.push(VALIDATOR_PRECOMPILE_ADDRESS);
        addrs
    }

    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.base.warm_addresses(warm);
        warm.warm(&VALIDATOR_PRECOMPILE_ADDRESS);
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        let mut ids = self.base.precompile_ids();
        ids.push((
            VALIDATOR_PRECOMPILE_ADDRESS,
            PrecompileId::custom("VALIDATOR_MANAGER"),
        ));
        ids
    }

    fn contains(&self, address: &Address) -> bool {
        *address == VALIDATOR_PRECOMPILE_ADDRESS || self.base.contains(address)
    }

    fn move_precompiles(
        &mut self,
        moves: &[(Address, Address)],
    ) -> Result<(), MovePrecompileError> {
        self.base.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut Evm<'_, CommonwareEvmTypes>,
        message: &Message<CommonwareEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        if message.call_target == VALIDATOR_PRECOMPILE_ADDRESS {
            return Some(execute_validator_precompile::<P>(
                evm,
                message,
                gas,
                self.max_participants,
            ));
        }
        self.base.execute(evm, message, gas)
    }
}

fn sload_word(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    slot: U256,
    gas: &mut GasTracker,
) -> Result<U256, PrecompileError> {
    gas.spend(PRECOMPILE_READ_GAS)?;
    Host::sload(evm, &VALIDATOR_PRECOMPILE_ADDRESS, &slot, false)
        .map(|s| s.value)
        .map_err(|_| PrecompileError::Halt(PrecompileHalt::Other("storage read failed".into())))
}

fn sstore_word(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    slot: U256,
    value: U256,
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    gas.spend(PRECOMPILE_WRITE_GAS)?;
    Host::sstore(evm, &VALIDATOR_PRECOMPILE_ADDRESS, &slot, &value, false)
        .map(|_| ())
        .map_err(|_| PrecompileError::Halt(PrecompileHalt::Other("storage write failed".into())))
}

fn revert_msg(msg: &str) -> PrecompileError {
    PrecompileError::Revert(Bytes::copy_from_slice(msg.as_bytes()))
}

type StoredCommitteeEntry = (B256, [U256; FALCON512_PUBLIC_KEY_WORDS]);

fn read_current_validators(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    gas: &mut GasTracker,
) -> Result<Vec<B256>, PrecompileError> {
    let count = sload_word(evm, SLOT_VALIDATOR_COUNT, gas)?.to::<usize>();
    let mut list = Vec::with_capacity(count);
    for i in 0..count {
        let word = sload_word(evm, validator_slot(i), gas)?;
        list.push(B256::from(word.to_be_bytes::<32>()));
    }
    Ok(list)
}

fn read_current_committee(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    gas: &mut GasTracker,
) -> Result<Vec<StoredCommitteeEntry>, PrecompileError> {
    let count = sload_word(evm, SLOT_VALIDATOR_COUNT, gas)?.to::<usize>();
    let mut list = Vec::with_capacity(count);
    for i in 0..count {
        let id_word = sload_word(evm, validator_slot(i), gas)?;
        let mut f_words = [U256::ZERO; FALCON512_PUBLIC_KEY_WORDS];
        for (w, dst) in f_words.iter_mut().enumerate() {
            *dst = sload_word(evm, validator_falcon_slot(i, w), gas)?;
        }
        list.push((B256::from(id_word.to_be_bytes::<32>()), f_words));
    }
    Ok(list)
}

/// Snapshots the pre-epoch validator committee into `prev_*` slots on the first
/// mutation within `current_epoch`.
fn ensure_epoch_snapshot(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    current: &[StoredCommitteeEntry],
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    let current_epoch = evm.block_env().ext.epoch;
    let target_tag = current_epoch.saturating_add(1);
    let stored_tag = sload_word(evm, SLOT_LAST_MODIFIED_EPOCH_TAG, gas)?.to::<u64>();
    if stored_tag < target_tag {
        let old_prev_count = sload_word(evm, SLOT_PREV_VALIDATOR_COUNT, gas)?.to::<usize>();
        sstore_word(
            evm,
            SLOT_PREV_VALIDATOR_COUNT,
            U256::from(current.len() as u64),
            gas,
        )?;
        for (i, (key, f_words)) in current.iter().enumerate() {
            sstore_word(evm, prev_validator_slot(i), U256::from_be_bytes(key.0), gas)?;
            for (w, word) in f_words.iter().enumerate() {
                sstore_word(evm, prev_validator_falcon_slot(i, w), *word, gas)?;
            }
        }
        for i in current.len()..old_prev_count {
            sstore_word(evm, prev_validator_slot(i), U256::ZERO, gas)?;
            for w in 0..FALCON512_PUBLIC_KEY_WORDS {
                sstore_word(evm, prev_validator_falcon_slot(i, w), U256::ZERO, gas)?;
            }
        }
        sstore_word(
            evm,
            SLOT_LAST_MODIFIED_EPOCH_TAG,
            U256::from(target_tag),
            gas,
        )?;
    }
    Ok(())
}

fn write_committee(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    old_len: usize,
    new_committee: &[StoredCommitteeEntry],
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    sstore_word(
        evm,
        SLOT_VALIDATOR_COUNT,
        U256::from(new_committee.len() as u64),
        gas,
    )?;
    for (i, (key, f_words)) in new_committee.iter().enumerate() {
        sstore_word(evm, validator_slot(i), U256::from_be_bytes(key.0), gas)?;
        for (w, word) in f_words.iter().enumerate() {
            sstore_word(evm, validator_falcon_slot(i, w), *word, gas)?;
        }
    }
    for i in new_committee.len()..old_len {
        sstore_word(evm, validator_slot(i), U256::ZERO, gas)?;
        for w in 0..FALCON512_PUBLIC_KEY_WORDS {
            sstore_word(evm, validator_falcon_slot(i, w), U256::ZERO, gas)?;
        }
    }
    Ok(())
}

fn require_admin_and_mutable(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    message: &Message<CommonwareEvmTypes>,
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    if message.caller_is_static || matches!(message.kind, MessageKind::StaticCall) {
        return Err(revert_msg("static call cannot mutate validator state"));
    }
    if message.kind != MessageKind::Call || message.destination != VALIDATOR_PRECOMPILE_ADDRESS {
        return Err(revert_msg(
            "validator state mutations require direct CALL to precompile",
        ));
    }
    let admin = word_to_address(sload_word(evm, SLOT_ADMIN, gas)?);
    if message.caller != admin {
        return Err(revert_msg("caller is not validator admin"));
    }
    Ok(())
}

fn validate_pubkey<P: PublicKey>(raw: B256) -> Result<P, PrecompileError> {
    P::decode(Copying(raw.as_slice())).map_err(|_| revert_msg("invalid validator public key"))
}

fn validate_falcon_pubkey(raw: &[u8]) -> Result<falcon::PublicKey<Falcon512>, PrecompileError> {
    if raw.len() != FALCON512_PUBLIC_KEY_SIZE {
        return Err(revert_msg("invalid Falcon-512 public key length"));
    }
    falcon::PublicKey::<Falcon512>::decode(Copying(raw))
        .map_err(|_| revert_msg("invalid Falcon-512 public key"))
}

fn execute_validator_precompile<P: PublicKey>(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    message: &Message<CommonwareEvmTypes>,
    gas: &mut GasTracker,
    max_participants: usize,
) -> Result<PrecompileOutput, PrecompileError> {
    gas.spend(PRECOMPILE_BASE_GAS)?;
    let input = evm.message_input(message).to_vec();
    if input.len() < 4 {
        return Err(revert_msg("missing function selector"));
    }
    let selector: [u8; 4] = input[..4].try_into().expect("len >= 4");

    match selector {
        IValidatorManager::getAdminCall::SELECTOR => {
            let admin = word_to_address(sload_word(evm, SLOT_ADMIN, gas)?);
            let out = IValidatorManager::getAdminCall::abi_encode_returns(&admin);
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::getValidatorCountCall::SELECTOR => {
            let count = sload_word(evm, SLOT_VALIDATOR_COUNT, gas)?;
            let out = IValidatorManager::getValidatorCountCall::abi_encode_returns(&count);
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::getValidatorCall::SELECTOR => {
            let call = IValidatorManager::getValidatorCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid getValidator calldata"))?;
            let count = sload_word(evm, SLOT_VALIDATOR_COUNT, gas)?.to::<usize>();
            let idx: usize = call
                .index
                .try_into()
                .map_err(|_| revert_msg("validator index out of bounds"))?;
            if idx >= count {
                return Err(revert_msg("validator index out of bounds"));
            }
            let word = sload_word(evm, validator_slot(idx), gas)?;
            let pk = B256::from(word.to_be_bytes::<32>());
            let out = IValidatorManager::getValidatorCall::abi_encode_returns(&pk);
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::getValidatorsCall::SELECTOR => {
            let validators = read_current_validators(evm, gas)?;
            let out = IValidatorManager::getValidatorsCall::abi_encode_returns(&validators);
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::getValidatorConsensusKeyCall::SELECTOR => {
            let call = IValidatorManager::getValidatorConsensusKeyCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid getValidatorConsensusKey calldata"))?;
            let validators = read_current_validators(evm, gas)?;
            let Some(pos) = validators.iter().position(|k| *k == call.pubkey) else {
                return Err(revert_msg("validator not found"));
            };
            let mut f_words = [U256::ZERO; FALCON512_PUBLIC_KEY_WORDS];
            for (w, dst) in f_words.iter_mut().enumerate() {
                *dst = sload_word(evm, validator_falcon_slot(pos, w), gas)?;
            }
            let falcon_pk = words_to_falcon_pubkey(&f_words)
                .ok_or_else(|| revert_msg("corrupt stored Falcon-512 key"))?;
            let out = IValidatorManager::getValidatorConsensusKeyCall::abi_encode_returns(
                &Bytes::copy_from_slice(falcon_pk.as_ref()),
            );
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::isValidatorCall::SELECTOR => {
            let call = IValidatorManager::isValidatorCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid isValidator calldata"))?;
            let validators = read_current_validators(evm, gas)?;
            let found = validators.contains(&call.pubkey);
            let out = IValidatorManager::isValidatorCall::abi_encode_returns(&found);
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::setAdminCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::setAdminCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid setAdmin calldata"))?;
            if call.newAdmin == Address::ZERO {
                return Err(revert_msg("admin cannot be zero address"));
            }
            sstore_word(evm, SLOT_ADMIN, address_to_word(call.newAdmin), gas)?;
            Ok(PrecompileOutput::default())
        }
        IValidatorManager::addValidatorCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::addValidatorCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid addValidator calldata"))?;
            let _ = validate_pubkey::<P>(call.pubkey)?;
            let falcon_pk = validate_falcon_pubkey(call.consensusPubkey.as_ref())?;
            let f_words = falcon_pubkey_to_words(&falcon_pk);
            let current = read_current_committee(evm, gas)?;
            if current.iter().any(|(k, _)| *k == call.pubkey) {
                return Err(revert_msg("validator already present"));
            }
            if current.iter().any(|(_, fw)| *fw == f_words) {
                return Err(revert_msg("duplicate Falcon-512 consensus public key"));
            }
            if current.len() >= max_participants {
                return Err(revert_msg("validator set exceeds max participants"));
            }
            ensure_epoch_snapshot(evm, &current, gas)?;
            let mut updated = current.clone();
            updated.push((call.pubkey, f_words));
            updated.sort_unstable_by_key(|(k, _)| *k);
            write_committee(evm, current.len(), &updated, gas)?;
            Ok(PrecompileOutput::default())
        }
        IValidatorManager::removeValidatorCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::removeValidatorCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid removeValidator calldata"))?;
            let current = read_current_committee(evm, gas)?;
            let Some(pos) = current.iter().position(|(k, _)| *k == call.pubkey) else {
                return Err(revert_msg("validator not found"));
            };
            if current.len() <= 1 {
                return Err(revert_msg("validator set cannot become empty"));
            }
            ensure_epoch_snapshot(evm, &current, gas)?;
            let mut updated = current.clone();
            updated.remove(pos);
            write_committee(evm, current.len(), &updated, gas)?;
            Ok(PrecompileOutput::default())
        }
        IValidatorManager::setValidatorsCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::setValidatorsCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid setValidators calldata"))?;
            if call.pubkeys.is_empty()
                || call.pubkeys.len() > max_participants
                || call.pubkeys.len() != call.consensusPubkeys.len()
            {
                return Err(revert_msg("invalid validator count or key array mismatch"));
            }
            let mut parsed = Vec::with_capacity(call.pubkeys.len());
            for (raw_id, raw_falcon) in call.pubkeys.iter().zip(&call.consensusPubkeys) {
                let _ = validate_pubkey::<P>(*raw_id)?;
                let falcon_pk = validate_falcon_pubkey(raw_falcon.as_ref())?;
                parsed.push((*raw_id, falcon_pubkey_to_words(&falcon_pk)));
            }
            parsed.sort_unstable_by_key(|(k, _)| *k);
            for pair in parsed.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(revert_msg("duplicate validator public key"));
                }
            }
            for i in 0..parsed.len() {
                for j in (i + 1)..parsed.len() {
                    if parsed[i].1 == parsed[j].1 {
                        return Err(revert_msg("duplicate Falcon-512 consensus public key"));
                    }
                }
            }
            let current = read_current_committee(evm, gas)?;
            if current == parsed {
                return Ok(PrecompileOutput::default());
            }
            ensure_epoch_snapshot(evm, &current, gas)?;
            write_committee(evm, current.len(), &parsed, gas)?;
            Ok(PrecompileOutput::default())
        }
        _ => Err(revert_msg("unknown validator precompile selector")),
    }
}

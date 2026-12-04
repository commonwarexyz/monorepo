//! Custom Validator Set precompile (`0x0000000000000000000000000000000000000200`).
//!
//! Manages the on-chain validator public-key set (generic over any
//! [`commonware_cryptography::PublicKey`], e.g. Ed25519, Secp256r1, or
//! public-key type `P: PublicKey`) and administrator inside the precompile's QMDB storage account.
//! Only the stored admin account may mutate the validator set or transfer
//! administration. All storage reads and writes go through `evm2`'s
//! `Host::sload` / `Host::sstore`, so reverts roll back cleanly and mutations
//! persist in the storage QMDB.
//!
//! # Storage Layout
//!
//! Each validator's encoded public key (`P::SIZE` bytes) is packed into
//! `W = ceil(P::SIZE / 32)` big-endian 32-byte storage words with a fixed
//! per-validator stride of [`VALIDATOR_KEY_STRIDE`] (`64` words = up to 2,048 B).
//!
//! ```text
//! Slot 0x0000               : admin address (20 bytes, right-aligned in 32-byte word)
//! Slot 0x0001               : current validator count (u64)
//! Slot 0x0002               : last_modified_epoch_tag (0 at genesis; epoch + 1 on mutation)
//! Slot 0x0003               : prev_validator_count (snapshot before last_modified_epoch)
//! Slot 0x1000 + i * 64 + w  : current validator i public key word w (w in 0..W)
//! Slot 0x2000 + i * 64 + w  : pre-epoch snapshot validator i public key word w (w in 0..W)
//! ```
//!
//! # Epoch Snapshot Invariant
//!
//! If no alterations occur during an epoch, no storage writes occur and the
//! validator set carries forward unchanged. On the first mutation in epoch `e`
//! (`last_modified_epoch_tag < e + 1`), the precompile copies the current
//! validator list to the `prev_*` slots and sets `last_modified_epoch_tag = e + 1`.
//! Reading the validator set as of the end of epoch `e - 1` from ANY height in
//! epoch `e` (even after restart or state sync) is therefore deterministic:
//! return `prev_*` if `last_modified_epoch_tag == e + 1`, else current slots.

use crate::{
    evm::CommonwareEvmTypes,
    types::{MAX_PARTICIPANTS, storage_db_key},
};
use alloy_primitives::{Address, Bytes, U256, address};
use alloy_sol_types::{SolCall, sol};
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_utils::ordered::Set;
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

/// Storage slot holding the administrator address.
pub const SLOT_ADMIN: U256 = U256::from_limbs([0, 0, 0, 0]);

/// Storage slot holding the current validator count.
pub const SLOT_VALIDATOR_COUNT: U256 = U256::from_limbs([1, 0, 0, 0]);

/// Storage slot holding `epoch + 1` of the latest validator-set mutation (0 at genesis).
pub const SLOT_LAST_MODIFIED_EPOCH_TAG: U256 = U256::from_limbs([2, 0, 0, 0]);

/// Storage slot holding the pre-epoch validator count snapshot.
pub const SLOT_PREV_VALIDATOR_COUNT: U256 = U256::from_limbs([3, 0, 0, 0]);

/// Base storage slot for current validator public keys (`0x1000 + index * 64 + word`).
pub const SLOT_VALIDATOR_KEYS_BASE: u64 = 0x1000;

/// Base storage slot for pre-epoch snapshot validator public keys (`0x2000 + index * 64 + word`).
pub const SLOT_PREV_VALIDATOR_KEYS_BASE: u64 = 0x2000;

/// Stride (in 32-byte slots) allocated per validator key (supports keys up to 2,048 bytes).
pub const VALIDATOR_KEY_STRIDE: u64 = 64;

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
        function getValidator(uint256 index) external view returns (bytes memory);
        function getValidators() external view returns (bytes[] memory);
        function isValidator(bytes calldata pubkey) external view returns (bool);
        function setAdmin(address newAdmin) external;
        function addValidator(bytes calldata pubkey) external;
        function removeValidator(bytes calldata pubkey) external;
        function setValidators(bytes[] calldata pubkeys) external;
    }
}

/// Number of 32-byte EVM storage words required to store one `P` public key.
#[inline]
pub const fn pubkey_words<P: PublicKey>() -> usize {
    let words = P::SIZE.div_ceil(32);
    assert!(
        words <= VALIDATOR_KEY_STRIDE as usize,
        "validator public key exceeds VALIDATOR_KEY_STRIDE"
    );
    words
}

/// Returns the storage slot for word `word` of current validator `index`'s public key.
#[inline]
pub fn validator_key_slot(index: usize, word: usize) -> U256 {
    debug_assert!(word < VALIDATOR_KEY_STRIDE as usize);
    U256::from(SLOT_VALIDATOR_KEYS_BASE + (index as u64) * VALIDATOR_KEY_STRIDE + word as u64)
}

/// Returns the storage slot for word `word` of pre-epoch validator `index`'s public key.
#[inline]
pub fn prev_validator_key_slot(index: usize, word: usize) -> U256 {
    debug_assert!(word < VALIDATOR_KEY_STRIDE as usize);
    U256::from(SLOT_PREV_VALIDATOR_KEYS_BASE + (index as u64) * VALIDATOR_KEY_STRIDE + word as u64)
}

/// Returns every storage slot the validator precompile can touch up to
/// `max_participants` for keys occupying `key_words` 32-byte storage words.
pub fn all_precompile_slots_for_words(max_participants: usize, key_words: usize) -> Vec<U256> {
    let words = key_words.min(VALIDATOR_KEY_STRIDE as usize);
    let mut slots = Vec::with_capacity(4 + max_participants * 2 * words);
    slots.push(SLOT_ADMIN);
    slots.push(SLOT_VALIDATOR_COUNT);
    slots.push(SLOT_LAST_MODIFIED_EPOCH_TAG);
    slots.push(SLOT_PREV_VALIDATOR_COUNT);
    for i in 0..max_participants {
        for w in 0..words {
            slots.push(validator_key_slot(i, w));
            slots.push(prev_validator_key_slot(i, w));
        }
    }
    slots
}

/// Returns every storage slot the validator precompile can touch for `P`.
pub fn all_precompile_slots<P: PublicKey>(max_participants: usize) -> Vec<U256> {
    all_precompile_slots_for_words(max_participants, pubkey_words::<P>())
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

/// Encodes a [`PublicKey`] into `pubkey_words::<P>()` big-endian 32-byte words.
pub fn pubkey_to_words<P: PublicKey>(pk: &P) -> Vec<U256> {
    let raw = pk.as_ref();
    assert_eq!(raw.len(), P::SIZE);
    let word_count = pubkey_words::<P>();
    let mut words = Vec::with_capacity(word_count);
    for w in 0..word_count {
        let start = w * 32;
        let end = (start + 32).min(P::SIZE);
        let mut buf = [0u8; 32];
        buf[..(end - start)].copy_from_slice(&raw[start..end]);
        words.push(U256::from_be_bytes(buf));
    }
    words
}

/// Decodes a [`PublicKey`] from `pubkey_words::<P>()` big-endian 32-byte words.
pub fn words_to_pubkey<P: PublicKey>(words: &[U256]) -> Option<P> {
    let word_count = pubkey_words::<P>();
    if words.len() != word_count {
        return None;
    }
    let mut raw = vec![0u8; P::SIZE];
    for (w, word) in words.iter().enumerate() {
        let bytes = word.to_be_bytes::<32>();
        let start = w * 32;
        let end = (start + 32).min(P::SIZE);
        raw[start..end].copy_from_slice(&bytes[..(end - start)]);
    }
    P::decode(Copying(raw.as_slice())).ok()
}

/// Produces the initial `(slot, word)` storage entries for genesis seeding.
pub fn genesis_storage_entries<P: PublicKey>(
    admin: Address,
    validators: &Set<P>,
) -> Vec<(U256, U256)> {
    assert!(
        !validators.is_empty(),
        "genesis validator committee must be non-empty"
    );
    assert!(
        validators.len() <= MAX_PARTICIPANTS.get() as usize,
        "genesis validator committee exceeds MAX_PARTICIPANTS"
    );
    let word_count = pubkey_words::<P>();
    let mut entries = Vec::with_capacity(3 + validators.len() * word_count);
    entries.push((SLOT_ADMIN, address_to_word(admin)));
    entries.push((SLOT_VALIDATOR_COUNT, U256::from(validators.len() as u64)));
    entries.push((SLOT_LAST_MODIFIED_EPOCH_TAG, U256::ZERO));
    for (i, pk) in validators.iter().enumerate() {
        for (w, word) in pubkey_to_words(pk).into_iter().enumerate() {
            entries.push((validator_key_slot(i, w), word));
        }
    }
    entries
}

/// Reads the deterministic validator set frozen as of the end of `epoch - 1`
/// (or genesis for `epoch == 0`) from any storage reader closure.
///
/// `read_slot` maps a QMDB storage key `H::Digest` to its stored `Option<U256>`.
pub fn read_validator_committee_for_epoch<H: Hasher, P: PublicKey, F>(
    epoch: u64,
    mut read_slot: F,
) -> Option<Set<P>>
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
    let word_count = pubkey_words::<P>();
    let mut keys = Vec::with_capacity(count);
    let mut words = vec![U256::ZERO; word_count];
    for i in 0..count {
        for (w, dst) in words.iter_mut().enumerate() {
            let slot = if use_prev {
                prev_validator_key_slot(i, w)
            } else {
                validator_key_slot(i, w)
            };
            *dst = read_slot(storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, slot))
                .unwrap_or(U256::ZERO);
        }
        keys.push(words_to_pubkey::<P>(&words)?);
    }
    Set::try_from(keys).ok()
}

/// Precompile provider combining standard Ethereum precompiles with the
/// custom Validator Set management precompile generic over `P: PublicKey`.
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

fn read_current_committee<P: PublicKey>(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    gas: &mut GasTracker,
) -> Result<Vec<Vec<U256>>, PrecompileError> {
    let count = sload_word(evm, SLOT_VALIDATOR_COUNT, gas)?.to::<usize>();
    let word_count = pubkey_words::<P>();
    let mut list = Vec::with_capacity(count);
    for i in 0..count {
        let mut words = Vec::with_capacity(word_count);
        for w in 0..word_count {
            words.push(sload_word(evm, validator_key_slot(i, w), gas)?);
        }
        list.push(words);
    }
    Ok(list)
}

fn words_to_bytes<P: PublicKey>(words: &[U256]) -> Result<Bytes, PrecompileError> {
    let pk = words_to_pubkey::<P>(words)
        .ok_or_else(|| revert_msg("corrupt stored validator public key"))?;
    Ok(Bytes::copy_from_slice(pk.as_ref()))
}

/// Snapshots the pre-epoch validator committee into `prev_*` slots on the first
/// mutation within `current_epoch`.
fn ensure_epoch_snapshot<P: PublicKey>(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    current: &[Vec<U256>],
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    let current_epoch = evm.block_env().ext.epoch;
    let target_tag = current_epoch.saturating_add(1);
    let stored_tag = sload_word(evm, SLOT_LAST_MODIFIED_EPOCH_TAG, gas)?.to::<u64>();
    if stored_tag < target_tag {
        let word_count = pubkey_words::<P>();
        let old_prev_count = sload_word(evm, SLOT_PREV_VALIDATOR_COUNT, gas)?.to::<usize>();
        sstore_word(
            evm,
            SLOT_PREV_VALIDATOR_COUNT,
            U256::from(current.len() as u64),
            gas,
        )?;
        for (i, words) in current.iter().enumerate() {
            for (w, word) in words.iter().enumerate() {
                sstore_word(evm, prev_validator_key_slot(i, w), *word, gas)?;
            }
        }
        for i in current.len()..old_prev_count {
            for w in 0..word_count {
                sstore_word(evm, prev_validator_key_slot(i, w), U256::ZERO, gas)?;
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

fn write_committee<P: PublicKey>(
    evm: &mut Evm<'_, CommonwareEvmTypes>,
    old_len: usize,
    new_committee: &[Vec<U256>],
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    let word_count = pubkey_words::<P>();
    sstore_word(
        evm,
        SLOT_VALIDATOR_COUNT,
        U256::from(new_committee.len() as u64),
        gas,
    )?;
    for (i, words) in new_committee.iter().enumerate() {
        for (w, word) in words.iter().enumerate() {
            sstore_word(evm, validator_key_slot(i, w), *word, gas)?;
        }
    }
    for i in new_committee.len()..old_len {
        for w in 0..word_count {
            sstore_word(evm, validator_key_slot(i, w), U256::ZERO, gas)?;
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

fn validate_pubkey<P: PublicKey>(raw: &[u8]) -> Result<P, PrecompileError> {
    if raw.len() != P::SIZE {
        return Err(revert_msg("invalid validator public key length"));
    }
    P::decode(Copying(raw)).map_err(|_| revert_msg("invalid validator public key"))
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
            let word_count = pubkey_words::<P>();
            let mut words = Vec::with_capacity(word_count);
            for w in 0..word_count {
                words.push(sload_word(evm, validator_key_slot(idx, w), gas)?);
            }
            let pk_bytes = words_to_bytes::<P>(&words)?;
            let out = IValidatorManager::getValidatorCall::abi_encode_returns(&pk_bytes);
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::getValidatorsCall::SELECTOR => {
            let current = read_current_committee::<P>(evm, gas)?;
            let mut validators = Vec::with_capacity(current.len());
            for words in &current {
                validators.push(words_to_bytes::<P>(words)?);
            }
            let out = IValidatorManager::getValidatorsCall::abi_encode_returns(&validators);
            Ok(PrecompileOutput::new(Bytes::from(out)))
        }
        IValidatorManager::isValidatorCall::SELECTOR => {
            let call = IValidatorManager::isValidatorCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid isValidator calldata"))?;
            let found = if let Ok(pk) = validate_pubkey::<P>(call.pubkey.as_ref()) {
                let target = pubkey_to_words(&pk);
                let current = read_current_committee::<P>(evm, gas)?;
                current.contains(&target)
            } else {
                false
            };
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
            let pk = validate_pubkey::<P>(call.pubkey.as_ref())?;
            let words = pubkey_to_words(&pk);
            let current = read_current_committee::<P>(evm, gas)?;
            if current.contains(&words) {
                return Err(revert_msg("validator already present"));
            }
            if current.len() >= max_participants {
                return Err(revert_msg("validator set exceeds max participants"));
            }
            ensure_epoch_snapshot::<P>(evm, &current, gas)?;
            let mut updated = current.clone();
            updated.push(words);
            updated.sort_unstable();
            write_committee::<P>(evm, current.len(), &updated, gas)?;
            Ok(PrecompileOutput::default())
        }
        IValidatorManager::removeValidatorCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::removeValidatorCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid removeValidator calldata"))?;
            let pk = validate_pubkey::<P>(call.pubkey.as_ref())?;
            let target = pubkey_to_words(&pk);
            let current = read_current_committee::<P>(evm, gas)?;
            let Some(pos) = current.iter().position(|w| *w == target) else {
                return Err(revert_msg("validator not found"));
            };
            if current.len() <= 1 {
                return Err(revert_msg("validator set cannot become empty"));
            }
            ensure_epoch_snapshot::<P>(evm, &current, gas)?;
            let mut updated = current.clone();
            updated.remove(pos);
            write_committee::<P>(evm, current.len(), &updated, gas)?;
            Ok(PrecompileOutput::default())
        }
        IValidatorManager::setValidatorsCall::SELECTOR => {
            require_admin_and_mutable(evm, message, gas)?;
            let call = IValidatorManager::setValidatorsCall::abi_decode(&input)
                .map_err(|_| revert_msg("invalid setValidators calldata"))?;
            if call.pubkeys.is_empty() || call.pubkeys.len() > max_participants {
                return Err(revert_msg("invalid validator count"));
            }
            let mut parsed = Vec::with_capacity(call.pubkeys.len());
            for raw_pk in &call.pubkeys {
                let pk = validate_pubkey::<P>(raw_pk.as_ref())?;
                parsed.push(pubkey_to_words(&pk));
            }
            parsed.sort_unstable();
            for pair in parsed.windows(2) {
                if pair[0] == pair[1] {
                    return Err(revert_msg("duplicate validator public key"));
                }
            }
            let current = read_current_committee::<P>(evm, gas)?;
            if current == parsed {
                return Ok(PrecompileOutput::default());
            }
            ensure_epoch_snapshot::<P>(evm, &current, gas)?;
            write_committee::<P>(evm, current.len(), &parsed, gas)?;
            Ok(PrecompileOutput::default())
        }
        _ => Err(revert_msg("unknown validator precompile selector")),
    }
}

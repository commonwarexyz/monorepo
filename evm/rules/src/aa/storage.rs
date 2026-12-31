//! Deterministic `StorageQmdb` schema for `IAccountManager (0x201)` and revert-safe `CodeQmdb`
//! `0xefaa01` key blob staging.
//!
//! All state lives under [`ACCOUNT_MANAGER_ADDRESS`] (`0x0000...0201`) with domain-separated
//! Keccak-256 storage slots so it NEVER collides with user contract storage.
//!
//! Storage helpers propagate database errors through the transaction handler.

use crate::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, KEY_BLOB_TSTORE_ADDR, TxAuthRole,
    aa::crypto::{KeyType, encode_key_blob, key_blob_id},
};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use evm2::{
    Evm,
    evm::{Database as _, DbResult},
};

/// Maximum number of explicit 4-byte function selectors allowed on a `FunctionCall` session key
/// (packed into a single 256-bit storage word: 8 × 32 bits = 256 bits).
pub const MAX_FUNCTION_CALL_SELECTORS: usize = 8;

/// Largest slot index representable by the account manager ABI.
pub const MAX_KEY_SLOT: u16 = u16::MAX;

/// An untouched Ethereum account has one owner at slot zero. Its first
/// edit stores the signer set. A PQ bootstrap installs its own set instead.
///
/// ```text
/// bits   0..15      16..31       32..47        48..63      64..79
///        threshold  owner count  total weight  next slot   unrestricted weight
/// ```
///
/// A zero word denotes the implicit Ethereum signer. Every stored set has
/// a positive threshold, even after replacing or revoking slot zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountMeta {
    /// Whether the owner set is explicit.
    pub aa_enabled: bool,
    /// Minimum weight required for full access.
    pub threshold: u16,
    /// Number of full-access keys that have not been revoked.
    pub active_full_count: u16,
    /// Sum of all active owner weights, including time-limited keys.
    pub active_full_weight: u16,
    /// Full-access weight available without a time restriction.
    pub unrestricted_weight: u16,
    /// Next unused slot. Slot zero starts with the original Ethereum owner.
    pub next_slot: u16,
}

impl Default for AccountMeta {
    fn default() -> Self {
        Self {
            aa_enabled: false,
            threshold: 1,
            active_full_count: 1,
            active_full_weight: 1,
            unrestricted_weight: 1,
            next_slot: 1,
        }
    }
}

impl AccountMeta {
    /// Packs an explicit signer set into one storage word.
    pub fn encode_word(self) -> U256 {
        if !self.aa_enabled {
            return U256::ZERO;
        }
        let lo = u64::from(self.threshold)
            | (u64::from(self.active_full_count) << 16)
            | (u64::from(self.active_full_weight) << 32)
            | (u64::from(self.next_slot) << 48);
        U256::from_limbs([lo, u64::from(self.unrestricted_weight), 0, 0])
    }

    /// Reads the stored signer set or the implicit Ethereum default.
    pub fn decode_word(word: U256) -> Self {
        if word.is_zero() {
            return Self::default();
        }
        let lo = word.as_limbs()[0];
        Self {
            aa_enabled: true,
            threshold: lo as u16,
            active_full_count: (lo >> 16) as u16,
            active_full_weight: (lo >> 32) as u16,
            unrestricted_weight: word.as_limbs()[1] as u16,
            next_slot: (lo >> 48) as u16,
        }
    }

    /// Allocates a fresh slot. Revoked slots are never reused.
    pub fn alloc_slot(&mut self) -> Option<u16> {
        let slot = self.next_slot;
        self.next_slot = slot.checked_add(1)?;
        Some(slot)
    }
}

/// Per-slot key metadata packed into a single 256-bit storage word.
///
/// Layout (LSB -> MSB):
/// - bit `0`: `active`
/// - bits `1..8`: `role` (`0` = `FullAccess`, `1` = `FunctionCall`)
/// - bits `8..16`: `key_type` (`KeyType as u8`)
/// - bits `16..32`: `weight` (`u16`)
/// - bits `32..80`: `valid_after` (`u64`, 48-bit Unix seconds; `0` = immediate)
/// - bits `80..128`: `valid_until` (`u64`, 48-bit Unix seconds; `0` = no expiry)
/// - bits `128..136`: `selector_count` (`u8`, `0..=8`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySlotMeta {
    /// Whether this key slot is active (not revoked).
    pub active: bool,
    /// `FullAccess` or scoped `FunctionCall`.
    pub role: TxAuthRole,
    /// Cryptographic algorithm type.
    pub key_type: KeyType,
    /// Multisig voting weight (`>= 1` for `FullAccess`, `0` for `FunctionCall`).
    pub weight: u16,
    /// Earliest Unix timestamp at which this key is valid (`0` = always).
    pub valid_after: u64,
    /// Latest Unix timestamp at which this key is valid (`0` = never expires).
    pub valid_until: u64,
    /// Number of packed 4-byte selectors (`1..=8` for `FunctionCall`, `0` for `FullAccess`).
    pub selector_count: u8,
}

impl KeySlotMeta {
    pub(super) const DEFAULT_OWNER: Self = Self {
        active: true,
        role: TxAuthRole::FullAccess,
        key_type: KeyType::Secp256k1,
        weight: 1,
        valid_after: 0,
        valid_until: 0,
        selector_count: 0,
    };

    /// Packs into a single 256-bit storage word.
    pub fn encode_word(self) -> U256 {
        let mut lo: u128 = 0;
        if self.active {
            lo |= 1;
        }
        lo |= u128::from(self.role as u8) << 1;
        lo |= u128::from(self.key_type as u8) << 8;
        lo |= u128::from(self.weight) << 16;
        lo |= u128::from(self.valid_after & 0xffff_ffff_ffff) << 32;
        lo |= u128::from(self.valid_until & 0xffff_ffff_ffff) << 80;
        let hi = u128::from(self.selector_count);
        U256::from_limbs([lo as u64, (lo >> 64) as u64, hi as u64, (hi >> 64) as u64])
    }

    /// Unpacks from a 256-bit storage word (`None` if word is zero or has unknown key type).
    pub fn decode_word(word: U256) -> Option<Self> {
        if word.is_zero() {
            return None;
        }
        let limbs = word.as_limbs();
        let lo = u128::from(limbs[0]) | (u128::from(limbs[1]) << 64);
        let active = (lo & 1) != 0;
        let role = match ((lo >> 1) & 0x7f) as u8 {
            0 => TxAuthRole::FullAccess,
            1 => TxAuthRole::FunctionCall,
            _ => return None,
        };
        let key_type = KeyType::from_u8(((lo >> 8) & 0xff) as u8)?;
        let weight = ((lo >> 16) & 0xffff) as u16;
        let valid_after = ((lo >> 32) & 0xffff_ffff_ffff) as u64;
        let valid_until = ((lo >> 80) & 0xffff_ffff_ffff) as u64;
        let selector_count = (limbs[2] & 0xff) as u8;
        Some(Self {
            active,
            role,
            key_type,
            weight,
            valid_after,
            valid_until,
            selector_count,
        })
    }

    /// Checks whether this key is valid at block `timestamp`.
    pub const fn is_valid_at(&self, timestamp: u64) -> bool {
        if !self.active {
            return false;
        }
        if self.valid_after != 0 && timestamp < self.valid_after {
            return false;
        }
        if self.valid_until != 0 && timestamp > self.valid_until {
            return false;
        }
        true
    }

    pub(super) const fn is_unrestricted_owner(&self) -> bool {
        self.active
            && matches!(self.role, TxAuthRole::FullAccess)
            && self.valid_after == 0
            && self.valid_until == 0
    }
}

/// Packs up to 8 4-byte selectors into a single 256-bit word.
pub fn pack_selectors(selectors: &[[u8; 4]]) -> U256 {
    let mut bytes = [0u8; 32];
    for (i, sel) in selectors
        .iter()
        .take(MAX_FUNCTION_CALL_SELECTORS)
        .enumerate()
    {
        bytes[i * 4..(i + 1) * 4].copy_from_slice(sel);
    }
    U256::from_be_bytes(bytes)
}

/// Checks if `selector` appears among the first `count` packed selectors in `word`.
pub fn selector_allowed(word: U256, count: u8, selector: [u8; 4]) -> bool {
    let bytes = word.to_be_bytes::<32>();
    let n = usize::from(count).min(MAX_FUNCTION_CALL_SELECTORS);
    for i in 0..n {
        if bytes[i * 4..(i + 1) * 4] == selector {
            return true;
        }
    }
    false
}

/// Deterministic storage slot for `account`'s [`AccountMeta`].
pub fn slot_account_meta(account: Address) -> U256 {
    U256::from_be_bytes(keccak256(account_meta_input(account)).0)
}

pub(super) fn account_meta_input(account: Address) -> Vec<u8> {
    slot_input(b"aa:meta", account, 0)
}

/// Deterministic storage slot for `(account, slot)`'s [`KeySlotMeta`].
pub fn slot_key_meta(account: Address, slot: u16) -> U256 {
    U256::from_be_bytes(keccak256(key_meta_input(account, slot)).0)
}

pub(super) fn key_meta_input(account: Address, slot: u16) -> Vec<u8> {
    slot_input(b"aa:kmeta", account, slot)
}

/// Deterministic storage slot for `(account, slot)`'s `key_id` (`keccak256(0xefaa01 || ...)`).
pub fn slot_key_id(account: Address, slot: u16) -> U256 {
    U256::from_be_bytes(keccak256(key_id_input(account, slot)).0)
}

pub(super) fn key_id_input(account: Address, slot: u16) -> Vec<u8> {
    slot_input(b"aa:kid", account, slot)
}

/// Deterministic storage slot for `(account, slot)`'s pinned `FunctionCall` target address.
pub fn slot_key_target(account: Address, slot: u16) -> U256 {
    slot_hash(b"aa:ktgt", account, slot)
}

/// Deterministic storage slot for `(account, slot)`'s packed `FunctionCall` selectors.
pub fn slot_key_selectors(account: Address, slot: u16) -> U256 {
    slot_hash(b"aa:ksel", account, slot)
}

/// Deterministic storage slot for `(account, slot)`'s storage-only `FunctionCall` gas allowance.
pub fn slot_key_escrow(account: Address, slot: u16) -> U256 {
    slot_hash(b"aa:kesc", account, slot)
}

/// Deterministic storage slot for `(account, nonce_key)` 2D nonce (`nonce_key >= 1`).
pub fn slot_nonce_2d(account: Address, nonce_key: u16) -> U256 {
    slot_hash(b"aa:n2d", account, nonce_key)
}

/// Reverse index from a key to its unique live slot plus one. Zero means absent.
pub fn slot_active_key_id(account: Address, key_id: B256) -> U256 {
    let mut buf = Vec::with_capacity(7 + 20 + 32);
    buf.extend_from_slice(b"aa:kact");
    buf.extend_from_slice(account.as_slice());
    buf.extend_from_slice(key_id.as_slice());
    U256::from_be_bytes(keccak256(&buf).0)
}

fn slot_input(tag: &[u8], account: Address, idx: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tag.len() + 22);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(account.as_slice());
    buf.extend_from_slice(&idx.to_be_bytes());
    buf
}

fn slot_hash(tag: &[u8], account: Address, idx: u16) -> U256 {
    U256::from_be_bytes(keccak256(slot_input(tag, account, idx)).0)
}

/// Reads [`AccountMeta`] for `account` from `0x201` storage.
pub fn read_account_meta(evm: &mut Evm<'_, CwEvmTypes>, account: Address) -> DbResult<AccountMeta> {
    account_meta_at(evm, slot_account_meta(account))
}

pub(super) fn account_meta_at(evm: &mut Evm<'_, CwEvmTypes>, slot: U256) -> DbResult<AccountMeta> {
    let word = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .current();
    Ok(AccountMeta::decode_word(word))
}

// Native manager writes bypass the interpreter's SSTORE instruction. Only
// allocating a word incurs state gas. An existing spending head can advance
// without buying another slot.
pub(super) fn put(evm: &mut Evm<'_, CwEvmTypes>, slot: U256, word: U256) -> DbResult<()> {
    let mut entry = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?;
    let fresh = !word.is_zero() && entry.current().is_zero() && entry.original().is_zero();
    entry.set(word);
    if fresh {
        evm.ext_mut().native_state_gas += evm
            .version()
            .gas_params
            .get(evm2::version::GasId::SstoreSetState);
    }
    Ok(())
}

/// Writes [`AccountMeta`] for `account` to `0x201` storage.
pub fn write_account_meta(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    meta: AccountMeta,
) -> DbResult<()> {
    let slot = slot_account_meta(account);
    put(evm, slot, meta.encode_word())
}

/// Ethereum signatures identify the signer by its recovered address.
pub(super) fn ethereum_key(account: Address) -> Bytes {
    encode_key_blob(KeyType::Secp256k1, account.as_slice())
        .expect("an Ethereum address is a canonical secp256k1 key")
}

/// Reverse lookup word for an Ethereum signer, including a re-enrolled owner.
pub fn slot_ethereum_signer(account: Address) -> U256 {
    slot_active_key_id(account, key_blob_id(&ethereum_key(account)))
}

/// Zero is absent. Each live reverse lookup stores the slot plus one.
pub fn active_slot(word: U256) -> Option<u16> {
    word.checked_sub(U256::ONE)
        .and_then(|index| u16::try_from(index).ok())
}

/// Returns the recovered signer's permissions only if it can act alone.
/// The owner may add the key back in any slot after revoking it.
pub(crate) fn ethereum_signer(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
) -> DbResult<Option<KeySlotMeta>> {
    let meta = read_account_meta(evm, account)?;
    if !meta.aa_enabled {
        return Ok(Some(KeySlotMeta::DEFAULT_OWNER));
    }

    let id = key_blob_id(&ethereum_key(account));
    let Some(slot) = read_active_slot(evm, account, id)? else {
        return Ok(None);
    };
    let time = evm.block().timestamp.to::<u64>();
    Ok(read_key_meta(evm, account, slot)?.filter(|key| {
        key.role == TxAuthRole::FullAccess
            && key.key_type == KeyType::Secp256k1
            && key.weight >= meta.threshold
            && key.is_valid_at(time)
    }))
}

/// A temporary signing permission cannot create a lasting delegation.
pub(super) fn can_delegate(evm: &mut Evm<'_, CwEvmTypes>, account: Address) -> DbResult<bool> {
    Ok(ethereum_signer(evm, account)?.is_some_and(|key| key.valid_until == 0))
}

pub(super) fn read_active_slot(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    key_id: B256,
) -> DbResult<Option<u16>> {
    let slot = slot_active_key_id(account, key_id);
    let word = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .current();
    Ok(active_slot(word))
}

pub(super) fn write_active_slot(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    key_id: B256,
    index: Option<u16>,
) -> DbResult<()> {
    let slot = slot_active_key_id(account, key_id);
    put(
        evm,
        slot,
        index.map_or(U256::ZERO, |i| U256::from(i) + U256::ONE),
    )
}

/// Keep the slot and its reverse lookup together on every enrollment.
pub(super) fn install_key(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
    meta: KeySlotMeta,
    id: B256,
) -> DbResult<()> {
    write_key_meta(evm, account, slot, meta)?;
    write_key_id(evm, account, slot, id)?;
    write_active_slot(evm, account, id, Some(slot))
}

/// Reads [`KeySlotMeta`] for `(account, slot)` from `0x201` storage.
pub fn read_key_meta(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
) -> DbResult<Option<KeySlotMeta>> {
    key_meta_at(evm, slot_key_meta(account, slot))
}

pub(super) fn key_meta_at(evm: &mut Evm<'_, CwEvmTypes>, s: U256) -> DbResult<Option<KeySlotMeta>> {
    let word = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .current();
    Ok(KeySlotMeta::decode_word(word))
}

/// Writes [`KeySlotMeta`] for `(account, slot)` to `0x201` storage.
pub fn write_key_meta(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
    meta: KeySlotMeta,
) -> DbResult<()> {
    let s = slot_key_meta(account, slot);
    put(evm, s, meta.encode_word())
}

/// Reads `key_id` for `(account, slot)` from `0x201` storage.
pub fn read_key_id(evm: &mut Evm<'_, CwEvmTypes>, account: Address, slot: u16) -> DbResult<B256> {
    key_id_at(evm, slot_key_id(account, slot))
}

pub(super) fn key_id_at(evm: &mut Evm<'_, CwEvmTypes>, s: U256) -> DbResult<B256> {
    let word = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .current();
    Ok(B256::from(word.to_be_bytes::<32>()))
}

/// Writes `key_id` for `(account, slot)` to `0x201` storage.
pub fn write_key_id(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
    key_id: B256,
) -> DbResult<()> {
    let s = slot_key_id(account, slot);
    put(evm, s, U256::from_be_bytes(key_id.0))
}

/// Reads `FunctionCall` pinned target address for `(account, slot)`.
pub fn read_key_target(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
) -> DbResult<Address> {
    let s = slot_key_target(account, slot);
    let word = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .current();
    Ok(Address::from_word(B256::from(word.to_be_bytes::<32>())))
}

/// Writes `FunctionCall` pinned target address for `(account, slot)`.
pub fn write_key_target(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
    target: Address,
) -> DbResult<()> {
    let s = slot_key_target(account, slot);
    put(evm, s, U256::from_be_bytes(target.into_word().0))
}

/// Reads packed `FunctionCall` selectors for `(account, slot)`.
pub fn read_key_selectors(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
) -> DbResult<U256> {
    let s = slot_key_selectors(account, slot);
    Ok(evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .current())
}

/// Writes packed `FunctionCall` selectors for `(account, slot)`.
pub fn write_key_selectors(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
    packed: U256,
) -> DbResult<()> {
    let s = slot_key_selectors(account, slot);
    put(evm, s, packed)
}

/// Reads storage-only gas allowance for `(account, slot)`.
pub fn read_key_escrow(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
) -> DbResult<U256> {
    let s = slot_key_escrow(account, slot);
    Ok(evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .current())
}

/// Writes storage-only gas allowance for `(account, slot)`.
pub fn write_key_escrow(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
    allowance: U256,
) -> DbResult<()> {
    let s = slot_key_escrow(account, slot);
    put(evm, s, allowance)
}

/// Read the full storage word so the handler can reject an out-of-range nonce.
pub fn read_nonce_2d(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    nonce_key: u16,
) -> DbResult<U256> {
    Ok(evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot_nonce_2d(account, nonce_key))?
        .current())
}

/// Writes the 2D nonce for `(account, nonce_key)` (`nonce_key >= 1`).
pub fn write_nonce_2d(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    nonce_key: u16,
    nonce: u64,
) -> DbResult<()> {
    let s = slot_nonce_2d(account, nonce_key);
    put(evm, s, U256::from(nonce))
}

/// Reads a committed `0xefaa01` key blob strictly from parent `CodeQmdb` (ignoring transient
/// staging).
pub fn load_committed_key_blob(
    evm: &mut Evm<'_, CwEvmTypes>,
    key_id: B256,
) -> DbResult<Option<Bytes>> {
    let bc = evm.overlay_db_mut().get_code_by_hash(&key_id)?;
    let raw = bc.original_bytes();
    if raw.is_empty() {
        Ok(None)
    } else {
        Ok(Some(raw))
    }
}

/// Loads a `0xefaa01` key blob by `key_id`.
///
/// Honors an in-tx staged blob ONLY when its journaled transient-storage marker under
/// [`KEY_BLOB_TSTORE_ADDR`] is still non-zero (so reverted sub-calls NEVER leak stale blobs!).
/// Otherwise falls through strictly to committed parent `CodeQmdb`.
pub fn load_key_blob(evm: &mut Evm<'_, CwEvmTypes>, key_id: B256) -> DbResult<Option<Bytes>> {
    let slot = U256::from_be_bytes(key_id.0);
    let live = !evm
        .state_mut()
        .tload(&KEY_BLOB_TSTORE_ADDR, &slot)
        .is_zero();
    if live && let Some(blob) = evm.ext().staged_key_blobs.get(&key_id) {
        return Ok(Some(blob.clone()));
    }
    load_committed_key_blob(evm, key_id)
}

/// Record the first deposit in versioned account storage. During replay the
/// code database may already contain blobs deposited at a later height.
pub fn slot_key_blob_registered(key_id: B256) -> U256 {
    let mut buf = [0u8; 21 + 32];
    buf[..21].copy_from_slice(b"CW_AA_KEY_BLOB_REG_V1");
    buf[21..].copy_from_slice(key_id.as_slice());
    U256::from_be_bytes(keccak256(buf).0)
}

/// Stage a key blob for commit if its frame succeeds. The journaled marker
/// charges the deposit once even if a later transaction registers the same key.
pub fn stage_key_blob(evm: &mut Evm<'_, CwEvmTypes>, blob: Bytes) -> DbResult<(B256, bool)> {
    let key_id = key_blob_id(&blob);
    let reg_slot = slot_key_blob_registered(key_id);
    let already_registered = !evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, reg_slot)?
        .current()
        .is_zero();
    if already_registered {
        return Ok((key_id, false));
    }
    put(evm, reg_slot, U256::ONE)?;
    evm.ext_mut().native_state_gas += evm.version().gas_params.code_deposit_state_gas(blob.len());
    let tslot = U256::from_be_bytes(key_id.0);
    evm.ext_mut().staged_key_blobs.insert(key_id, blob);
    evm.state_mut()
        .tstore(&KEY_BLOB_TSTORE_ADDR, &tslot, &U256::ONE);
    Ok((key_id, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_meta_word_roundtrip() {
        let meta = AccountMeta {
            aa_enabled: true,
            threshold: 2,
            active_full_count: 3,
            active_full_weight: 7,
            unrestricted_weight: 5,
            next_slot: 7,
        };
        assert_eq!(AccountMeta::decode_word(U256::ZERO), AccountMeta::default());
        assert_eq!(AccountMeta::default().encode_word(), U256::ZERO);
        assert_eq!(AccountMeta::decode_word(meta.encode_word()), meta);
    }

    #[test]
    fn key_slot_meta_and_selectors_roundtrip() {
        let meta = KeySlotMeta {
            active: true,
            role: TxAuthRole::FunctionCall,
            key_type: KeyType::FnDsa512Draft,
            weight: 0,
            valid_after: 1_700_000_000,
            valid_until: 1_800_000_000,
            selector_count: 2,
        };
        let w = meta.encode_word();
        assert_eq!(KeySlotMeta::decode_word(w), Some(meta));
        assert!(meta.is_valid_at(1_750_000_000));
        assert!(!meta.is_valid_at(1_600_000_000));
        assert!(!meta.is_valid_at(1_900_000_000));

        let packed = pack_selectors(&[[0xaa, 0xbb, 0xcc, 0xdd], [0x11, 0x22, 0x33, 0x44]]);
        assert!(selector_allowed(packed, 2, [0xaa, 0xbb, 0xcc, 0xdd]));
        assert!(selector_allowed(packed, 2, [0x11, 0x22, 0x33, 0x44]));
        assert!(!selector_allowed(packed, 2, [0x00, 0x00, 0x00, 0x00]));
    }
}

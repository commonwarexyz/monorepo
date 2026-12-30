//! Deterministic `StorageQmdb` schema for `IAccountManager (0x201)` and revert-safe `CodeQmdb`
//! `0xefaa01` key blob staging.
//!
//! All state lives under [`ACCOUNT_MANAGER_ADDRESS`] (`0x0000...0201`) with domain-separated
//! Keccak-256 storage slots so it NEVER collides with user contract storage.
//!
//! Every helper returns [`DbResult`] so BAL-coverage or database failures propagate directly as
//! fatal errors (`PrecompileError::Database` / `HandlerError`) and NEVER fail open.

use crate::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, KEY_BLOB_TSTORE_ADDR, TxAuthRole,
    aa::crypto::{KeyType, key_blob_id},
};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use evm2::{
    Evm,
    evm::{Database as _, DbResult},
};

/// Maximum number of explicit 4-byte function selectors allowed on a `FunctionCall` session key
/// (packed into a single 256-bit storage word: 8 × 32 bits = 256 bits).
pub const MAX_FUNCTION_CALL_SELECTORS: usize = 8;

/// Maximum key slots per account (`1..=65535`; slot `0` is reserved for implicit classical ECDSA).
pub const MAX_KEY_SLOT: u16 = u16::MAX;

/// Account-level Native AA metadata packed into a single 256-bit storage word.
///
/// Layout (LSB -> MSB):
/// - bits `0..8`: `version` (`1`)
/// - bit `8`: `aa_enabled`
/// - bit `9`: `frozen` (`legacy_ecdsa_disabled`)
/// - bits `16..32`: `threshold` (`u16`)
/// - bits `32..48`: `active_full_count` (`u16`)
/// - bits `48..64`: `active_full_weight` (`u16`)
/// - bits `64..80`: `total_pq_weight` (`u16`)
/// - bits `80..96`: `next_slot` (`u16`, starts at `1`)
/// - bits `96..112`: `permanent_pq_weight` (`u16`: non-expiring PQ `FullAccess` weight with
///   `valid_after == 0 && valid_until == 0`)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountMeta {
    /// Whether this account has registered AA keys (`>= 1`).
    pub aa_enabled: bool,
    /// Whether classical secp256k1 ECDSA (`0x00..=0x04`, EIP-7702, `ECRECOVER`) is permanently
    /// disabled for this account.
    pub frozen: bool,
    /// Required cumulative `FullAccess` weight to authorize a transaction or mutation.
    pub threshold: u16,
    /// Count of active `FullAccess` key slots.
    pub active_full_count: u16,
    /// Sum of weights of all active `FullAccess` key slots.
    pub active_full_weight: u16,
    /// Sum of weights of all active post-quantum `FullAccess` key slots.
    pub total_pq_weight: u16,
    /// Monotonic next slot ID to allocate (`>= 1`; `0` means uninitialized -> starts at `1`).
    pub next_slot: u16,
    /// Sum of weights of active **non-expiring** post-quantum `FullAccess` key slots
    /// (`valid_after == 0 && valid_until == 0`), enforced by `freezeClassical()` anti-lockout.
    pub permanent_pq_weight: u16,
}

impl AccountMeta {
    /// Packs into a single 256-bit storage word.
    pub fn encode_word(self) -> U256 {
        if !self.aa_enabled && !self.frozen && self.next_slot == 0 {
            return U256::ZERO;
        }
        let mut lo: u128 = 1; // version = 1
        if self.aa_enabled {
            lo |= 1 << 8;
        }
        if self.frozen {
            lo |= 1 << 9;
        }
        lo |= u128::from(self.threshold) << 16;
        lo |= u128::from(self.active_full_count) << 32;
        lo |= u128::from(self.active_full_weight) << 48;
        lo |= u128::from(self.total_pq_weight) << 64;
        lo |= u128::from(self.next_slot) << 80;
        lo |= u128::from(self.permanent_pq_weight) << 96;
        U256::from(lo)
    }

    /// Unpacks from a 256-bit storage word.
    pub fn decode_word(word: U256) -> Self {
        if word.is_zero() {
            return Self::default();
        }
        let lo = word.as_limbs()[0] as u128 | ((word.as_limbs()[1] as u128) << 64);
        Self {
            aa_enabled: ((lo >> 8) & 1) != 0,
            frozen: ((lo >> 9) & 1) != 0,
            threshold: ((lo >> 16) & 0xffff) as u16,
            active_full_count: ((lo >> 32) & 0xffff) as u16,
            active_full_weight: ((lo >> 48) & 0xffff) as u16,
            total_pq_weight: ((lo >> 64) & 0xffff) as u16,
            next_slot: ((lo >> 80) & 0xffff) as u16,
            permanent_pq_weight: ((lo >> 96) & 0xffff) as u16,
        }
    }

    /// Allocates and returns the next slot ID (`1..=65535`).
    pub fn alloc_slot(&mut self) -> Option<u16> {
        let slot = if self.next_slot == 0 {
            1
        } else {
            self.next_slot
        };
        let next = slot.checked_add(1)?;
        self.next_slot = next;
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

    /// Returns `true` iff this key is a permanent (non-expiring) PQ `FullAccess` key.
    pub const fn is_permanent_pq_full_access(&self) -> bool {
        self.active
            && matches!(self.role, TxAuthRole::FullAccess)
            && self.key_type.is_post_quantum()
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
    slot_hash(b"aa:meta", account, 0)
}

/// Deterministic storage slot for `(account, slot)`'s [`KeySlotMeta`].
pub fn slot_key_meta(account: Address, slot: u16) -> U256 {
    slot_hash(b"aa:kmeta", account, slot)
}

/// Deterministic storage slot for `(account, slot)`'s `key_id` (`keccak256(0xefaa01 || ...)`).
pub fn slot_key_id(account: Address, slot: u16) -> U256 {
    slot_hash(b"aa:kid", account, slot)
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

/// Deterministic O(1) uniqueness slot recording whether `key_id` is currently active on `account`
/// (prevents registering the same physical public key in multiple slots to double-count threshold).
pub fn slot_active_key_id(account: Address, key_id: B256) -> U256 {
    let mut buf = Vec::with_capacity(7 + 20 + 32);
    buf.extend_from_slice(b"aa:kact");
    buf.extend_from_slice(account.as_slice());
    buf.extend_from_slice(key_id.as_slice());
    U256::from_be_bytes(keccak256(&buf).0)
}

fn slot_hash(tag: &[u8], account: Address, idx: u16) -> U256 {
    let mut buf = Vec::with_capacity(tag.len() + 22);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(account.as_slice());
    buf.extend_from_slice(&idx.to_be_bytes());
    U256::from_be_bytes(keccak256(&buf).0)
}

/// Reads [`AccountMeta`] for `account` from `0x201` storage.
pub fn read_account_meta(evm: &mut Evm<'_, CwEvmTypes>, account: Address) -> DbResult<AccountMeta> {
    let slot = slot_account_meta(account);
    let word = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .current();
    Ok(AccountMeta::decode_word(word))
}

/// Writes [`AccountMeta`] for `account` to `0x201` storage.
pub fn write_account_meta(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    meta: AccountMeta,
) -> DbResult<()> {
    let slot = slot_account_meta(account);
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .set(meta.encode_word());
    Ok(())
}

/// Returns `true` if `account` has permanently frozen classical ECDSA (`legacy_ecdsa_disabled`).
pub fn is_account_frozen(evm: &mut Evm<'_, CwEvmTypes>, account: Address) -> DbResult<bool> {
    Ok(read_account_meta(evm, account)?.frozen)
}

/// Reads whether `key_id` is currently active in any slot of `account`.
pub fn read_active_key_id(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    key_id: B256,
) -> DbResult<bool> {
    let slot = slot_active_key_id(account, key_id);
    let word = evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .current();
    Ok(!word.is_zero())
}

/// Marks `key_id` as active or inactive on `account`.
pub fn write_active_key_id(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    key_id: B256,
    active: bool,
) -> DbResult<()> {
    let slot = slot_active_key_id(account, key_id);
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .set(if active { U256::ONE } else { U256::ZERO });
    Ok(())
}

/// Reads [`KeySlotMeta`] for `(account, slot)` from `0x201` storage.
pub fn read_key_meta(
    evm: &mut Evm<'_, CwEvmTypes>,
    account: Address,
    slot: u16,
) -> DbResult<Option<KeySlotMeta>> {
    let s = slot_key_meta(account, slot);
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
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .set(meta.encode_word());
    Ok(())
}

/// Reads `key_id` for `(account, slot)` from `0x201` storage.
pub fn read_key_id(evm: &mut Evm<'_, CwEvmTypes>, account: Address, slot: u16) -> DbResult<B256> {
    let s = slot_key_id(account, slot);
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
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .set(U256::from_be_bytes(key_id.0));
    Ok(())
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
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .set(U256::from_be_bytes(target.into_word().0));
    Ok(())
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
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .set(packed);
    Ok(())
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
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .set(allowance);
    Ok(())
}

/// A prior write in the block access list can claim any 256-bit word.
/// The handler must check the nonce width before using it.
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
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, s)?
        .set(U256::from(nonce));
    Ok(())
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

/// Versioned `0x201` storage slot marking whether content-addressed key blob `key_id` has
/// already been deposited to `CodeQmdb`.
///
/// Storing key-blob existence in height-versioned `0x201` storage (rather than querying unversioned
/// global `CODE(hash)` alone) guarantees identical first-registration deposit gas across:
/// - sequential proposers,
/// - parallel EIP-7928 BAL followers (tracked natively in the BAL), and
/// - historical `exoware-evm` replay (`debug_traceTransaction`, `debug_traceBlockByNumber`,
///   `trace_block`) where `STORAGE` is versioned at `N - 1` while `CODE` is global.
pub fn slot_key_blob_registered(key_id: B256) -> U256 {
    let mut buf = [0u8; 21 + 32];
    buf[..21].copy_from_slice(b"CW_AA_KEY_BLOB_REG_V1");
    buf[21..].copy_from_slice(key_id.as_slice());
    U256::from_be_bytes(keccak256(buf).0)
}

/// Stages a content-addressed `0xefaa01` key blob in journaled `0x201` storage + transient storage
/// + `CwEvmExt` so it commits to `CodeQmdb` ONLY if the enclosing frame does NOT revert.
///
/// `is_new` is determined from height-versioned `0x201` storage (`slot_key_blob_registered`)
/// rather than unversioned `CodeQmdb`, ensuring revert-safe rollback, EIP-7928 BAL tracking across
/// parallel followers, and exact historical replay in `exoware-evm`.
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
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, reg_slot)?
        .set(U256::ONE);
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
            frozen: true,
            threshold: 2,
            active_full_count: 3,
            active_full_weight: 5,
            total_pq_weight: 4,
            next_slot: 7,
            permanent_pq_weight: 3,
        };
        let w = meta.encode_word();
        assert_eq!(AccountMeta::decode_word(w), meta);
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

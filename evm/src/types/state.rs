//! QMDB keys, values and the state changes committed by a block.

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use bytes::BufMut;
use commonware_codec::{
    EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::{Hasher, keccak256};
use commonware_cryptography_keccak::Keccak256;
use commonware_parallel::Strategy;
use commonware_utils::sequence::FixedBytes;
use evm2::evm::AccountInfo;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum contract bytecode or registered PQ key blob size stored in `CodeQmdb` (24 KiB).
pub const MAX_CODE_SIZE: usize = 24_576;

/// 20-byte Ethereum account key in `AccountsQmdb`.
pub type AccountKey = FixedBytes<20>;

/// 32-byte storage slot value in `StorageQmdb`.
pub type StorageSlotValue = FixedBytes<32>;

/// 32-byte Keccak-256 hash key in `CodeQmdb`.
pub type CodeHashKey = FixedBytes<32>;

/// Converts an `Address` into an [`AccountKey`].
pub const fn account_key(address: Address) -> AccountKey {
    FixedBytes::new(address.0.0)
}

/// Converts a `U256` storage value into a [`StorageSlotValue`].
pub const fn storage_slot_value(value: U256) -> StorageSlotValue {
    FixedBytes::new(value.to_be_bytes::<32>())
}

/// Converts a [`StorageSlotValue`] back into a `U256`.
pub fn storage_value_u256(value: &StorageSlotValue) -> U256 {
    U256::from_be_slice(value.as_ref())
}

/// Converts a `B256` code hash into a [`CodeHashKey`].
pub const fn code_hash_key(hash: B256) -> CodeHashKey {
    FixedBytes::new(hash.0)
}

fn storage_key_input(address: Address, slot: U256) -> [u8; 52] {
    let mut input = [0u8; 52];
    input[..20].copy_from_slice(address.as_slice());
    input[20..].copy_from_slice(&slot.to_be_bytes::<32>());
    input
}

/// Computes the `StorageQmdb` key for `(address, slot)` using `Keccak256`.
pub fn storage_db_key(address: Address, slot: U256) -> keccak256::Digest {
    Keccak256::hash(&[&storage_key_input(address, slot)])
}

// Keep request order. Each staged position belongs to its input slot.
pub(crate) fn storage_db_keys(
    slots: impl Iterator<Item = (Address, U256)>,
    strategy: &impl Strategy,
) -> Vec<keccak256::Digest> {
    let inputs = slots
        .map(|(address, slot)| storage_key_input(address, slot))
        .collect::<Vec<_>>();
    Keccak256::hash_many(&inputs, strategy)
}

/// Fixed 72-byte EVM account record stored in `AccountsQmdb`:
/// `nonce (8B BE) || balance (32B BE) || code_hash (32B)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountRecord {
    /// Transaction / contract-creation nonce.
    pub nonce: u64,
    /// Account native balance in wei.
    pub balance: U256,
    /// Keccak-256 hash of deployed code (`KECCAK256_EMPTY` for EOAs).
    pub code_hash: B256,
}

impl Default for AccountRecord {
    fn default() -> Self {
        Self {
            nonce: 0,
            balance: U256::ZERO,
            code_hash: KECCAK256_EMPTY,
        }
    }
}

impl AccountRecord {
    /// Returns `true` if this account is empty under EIP-161.
    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code_hash == KECCAK256_EMPTY
    }

    /// Converts to `evm2`'s [`AccountInfo`] (without loading bytecode).
    pub const fn to_account_info(&self) -> AccountInfo {
        AccountInfo::new(self.balance, self.nonce, self.code_hash, None)
    }
}

impl FixedSize for AccountRecord {
    const SIZE: usize = 8 + 32 + 32;
}

impl Write for AccountRecord {
    fn write(&self, buf: &mut impl BufMut) {
        self.nonce.write(buf);
        buf.put_slice(&self.balance.to_be_bytes::<32>());
        buf.put_slice(self.code_hash.as_slice());
    }
}

impl Read for AccountRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _cfg: &()) -> Result<Self, CodecError> {
        let nonce = u64::read(buf)?;
        if buf.remaining() < 64 {
            return Err(CodecError::EndOfBuffer);
        }
        let mut bal = [0u8; 32];
        let mut code_hash = [0u8; 32];
        buf.copy_to_slice(&mut bal);
        buf.copy_to_slice(&mut code_hash);
        Ok(Self {
            nonce,
            balance: U256::from_be_bytes(bal),
            code_hash: B256::from(code_hash),
        })
    }
}

/// Variable-length contract bytecode or `0xefaa01` PQ public-key blob stored in `CodeQmdb`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeBytes(pub Bytes);

impl CodeBytes {
    /// Wraps raw bytecode / key blob bytes, enforcing [`MAX_CODE_SIZE`].
    pub fn new(bytes: Bytes) -> Result<Self, CodecError> {
        if bytes.len() > MAX_CODE_SIZE {
            return Err(CodecError::InvalidLength(bytes.len()));
        }
        Ok(Self(bytes))
    }

    /// Returns the Keccak-256 hash of these bytes.
    pub fn code_hash(&self) -> B256 {
        keccak256(&self.0)
    }

    /// Returns the raw byte slice.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Write for CodeBytes {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.as_ref().write(buf);
    }
}

impl EncodeSize for CodeBytes {
    fn encode_size(&self) -> usize {
        self.0.as_ref().encode_size()
    }
}

impl Read for CodeBytes {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _cfg: &()) -> Result<Self, CodecError> {
        let vec = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=MAX_CODE_SIZE), ()))?;
        Ok(Self(Bytes::from(vec)))
    }
}

/// Final account state or deletion at the end of a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDiff {
    /// Account address.
    pub address: Address,
    /// `false` denotes deletion tombstone (EIP-161 / `SELFDESTRUCT`).
    pub exists: bool,
    /// Final balance (ignored when `!exists`).
    pub balance: U256,
    /// Final nonce (ignored when `!exists`).
    pub nonce: u64,
    /// Final code hash (ignored when `!exists`).
    pub code_hash: B256,
}

impl AccountDiff {
    pub(crate) fn record(&self) -> Option<AccountRecord> {
        self.exists.then_some(AccountRecord {
            nonce: self.nonce,
            balance: self.balance,
            code_hash: self.code_hash,
        })
    }
}

/// Final value of a storage slot written by the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageDiff {
    /// Contract or precompile address.
    pub address: Address,
    /// Storage slot key.
    pub slot: U256,
    /// Final slot value (`U256::ZERO` clears the slot).
    pub value: U256,
}

/// Newly deployed contract bytecode or public key blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeDiff {
    /// Must equal `keccak256(&code)`.
    pub hash: B256,
    /// Raw bytecode or `0xefaa01` PQ key blob.
    pub code: Bytes,
}

/// Changes produced by one block. Execution emits one entry per changed
/// account and storage slot, and keys each bytecode by its Keccak-256 hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDiff {
    /// Modified or deleted accounts.
    pub accounts: Vec<AccountDiff>,
    /// Modified or cleared storage slots.
    pub storage: Vec<StorageDiff>,
    /// One entry per bytecode or key blob hash produced by this block.
    /// Redeployment publishes the bytes without appending the blob to QMDB again.
    pub code: Vec<CodeDiff>,
    /// Addresses whose pre-existing storage was wiped during this block (e.g. `SELFDESTRUCT`).
    pub cleared_storage: Vec<Address>,
}

impl StateDiff {
    /// Restore key order for publication and pending-state lookups.
    pub(crate) fn sort_keys(&mut self, strategy: &impl Strategy) {
        strategy.join(
            || {
                if !self.accounts.is_sorted_by_key(|a| a.address) {
                    strategy.sort_unstable_by(&mut self.accounts, |a, b| a.address.cmp(&b.address));
                }
            },
            || {
                if !self.storage.is_sorted_by_key(|s| (s.address, s.slot)) {
                    strategy.sort_unstable_by(&mut self.storage, |a, b| {
                        (a.address, a.slot).cmp(&(b.address, b.slot))
                    });
                }
            },
        );
    }

    /// Constructs a canonical, strictly deduplicated [`StateDiff`] from maps.
    pub fn from_maps(
        accounts: BTreeMap<Address, Option<AccountRecord>>,
        storage: BTreeMap<(Address, U256), U256>,
        code: BTreeMap<B256, Bytes>,
        cleared_storage: BTreeSet<Address>,
    ) -> Self {
        Self::from_sorted(accounts, storage, code, cleared_storage)
    }

    /// Both iterators must contain unique keys in ascending order.
    pub(crate) fn from_sorted(
        accounts: impl IntoIterator<Item = (Address, Option<AccountRecord>)>,
        storage: impl IntoIterator<Item = ((Address, U256), U256)>,
        code: BTreeMap<B256, Bytes>,
        cleared_storage: BTreeSet<Address>,
    ) -> Self {
        let accounts = accounts
            .into_iter()
            .map(|(address, rec)| {
                rec.map_or(
                    AccountDiff {
                        address,
                        exists: false,
                        balance: U256::ZERO,
                        nonce: 0,
                        code_hash: KECCAK256_EMPTY,
                    },
                    |r| AccountDiff {
                        address,
                        exists: true,
                        balance: r.balance,
                        nonce: r.nonce,
                        code_hash: r.code_hash,
                    },
                )
            })
            .collect();
        let storage = storage
            .into_iter()
            .map(|((address, slot), value)| StorageDiff {
                address,
                slot,
                value,
            })
            .collect();
        let code = code
            .into_iter()
            .map(|(hash, code)| CodeDiff { hash, code })
            .collect();
        let cleared_storage = cleared_storage.into_iter().collect();
        Self {
            accounts,
            storage,
            code,
            cleared_storage,
        }
    }

    /// Returns `true` if the diff contains no state mutations.
    pub const fn is_empty(&self) -> bool {
        self.accounts.is_empty()
            && self.storage.is_empty()
            && self.code.is_empty()
            && self.cleared_storage.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, Encode as _};

    #[test]
    fn account_record_fixed_codec_roundtrip() {
        let rec = AccountRecord {
            nonce: 7,
            balance: U256::from(123_456_789u64),
            code_hash: B256::repeat_byte(0x11),
        };
        let encoded = rec.encode();
        assert_eq!(encoded.len(), AccountRecord::SIZE);
        let decoded = AccountRecord::read(&mut Copying(encoded.as_ref())).unwrap();
        assert_eq!(decoded, rec);
    }

    #[test]
    fn code_bytes_enforces_max_len() {
        let ok = CodeBytes::new(Bytes::from(vec![0x60; MAX_CODE_SIZE])).unwrap();
        let encoded = ok.encode();
        let decoded = CodeBytes::read(&mut Copying(encoded.as_ref())).unwrap();
        assert_eq!(decoded, ok);
        assert!(CodeBytes::new(Bytes::from(vec![0x60; MAX_CODE_SIZE + 1])).is_err());
    }
}

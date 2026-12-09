//! QMDB key and value types for the three-database EVM state model.
//!
//! | QMDB Instance | Key | Value |
//! | --- | --- | --- |
//! | Accounts (fixed current) | `FixedBytes<20>` (`Address`) | `AccountRecord` (72 bytes) |
//! | Storage (fixed current) | `H::Digest = H(addr \|\| slot)` | `FixedBytes<32>` (`U256` BE) |
//! | Bytecode (immutable variable) | `FixedBytes<32>` (`code_hash`) | `CodeBytes` (<= 24 KiB) |
//!
//! Storage slots are keyed by `H::hash(&[address, slot_be])` rather than raw
//! `address || slot` so that a prefix translator (such as `TwoCap`) distributes
//! slots belonging to the same hot contract uniformly across all hash buckets
//! instead of collapsing them into a single collision chain.

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_utils::sequence::FixedBytes;
use evm2::AccountInfo;

/// Maximum deployed contract runtime bytecode size (EIP-170: 24 KiB).
pub const MAX_CONTRACT_CODE_SIZE: usize = 24_576;

/// Fixed-size QMDB key for the accounts database (20-byte EVM address).
pub type AccountKey = FixedBytes<20>;

/// Fixed-size QMDB value for the storage database (32-byte big-endian word).
pub type StorageSlotValue = FixedBytes<32>;

/// Fixed-size QMDB key for the immutable contract bytecode database (Keccak-256 code hash).
pub type CodeHashKey = FixedBytes<32>;

/// Converts an EVM [`Address`] into an [`AccountKey`].
#[inline]
pub const fn account_key(address: Address) -> AccountKey {
    AccountKey::new(address.into_array())
}

/// Converts a 32-byte code hash into a [`CodeHashKey`].
#[inline]
pub const fn code_hash_key(code_hash: B256) -> CodeHashKey {
    CodeHashKey::new(code_hash.0)
}

/// Converts a [`U256`] storage word into a [`StorageSlotValue`].
#[inline]
pub const fn storage_slot_value(word: U256) -> StorageSlotValue {
    StorageSlotValue::new(word.to_be_bytes::<32>())
}

/// Converts a [`StorageSlotValue`] back into a [`U256`] word.
#[inline]
pub fn storage_value_to_u256(value: &StorageSlotValue) -> U256 {
    U256::from_be_slice(value.as_ref())
}

/// Derives the 20-byte EVM [`Address`] for any Commonware [`PublicKey`] using
/// hash function `H`.
///
/// Takes the trailing 20 bytes of `H::hash(public_key.as_ref())`, mirroring the
/// standard Ethereum address derivation while remaining generic over both the
/// hash function and signature scheme.
#[inline]
pub fn derive_address<H: Hasher, P: PublicKey>(public_key: &P) -> Address {
    let digest = H::hash(&[public_key.as_ref()]);
    let bytes = digest.as_ref();
    assert!(
        bytes.len() >= 20,
        "hasher digest must be at least 20 bytes to derive an EVM address"
    );
    Address::from_slice(&bytes[bytes.len() - 20..])
}

/// Computes the uniform QMDB storage key for `(address, slot)` under hasher `H`.
#[inline]
pub fn storage_db_key<H: Hasher>(address: Address, slot: U256) -> H::Digest {
    let slot_bytes = slot.to_be_bytes::<32>();
    H::hash(&[address.as_slice(), &slot_bytes])
}

/// Fixed-size (104-byte) account value stored in the accounts QMDB.
///
/// Carries EVM account state (`nonce`, `balance`, `code_hash`) plus optional
/// stateful WOTS+C hash-chain account authentication state (`hc_label`, `hc_key`).
/// Empty accounts are represented by absence (`Slot::Delete`) in QMDB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountRecord {
    /// Transaction counter for EOAs or creation counter for contracts.
    pub nonce: u64,
    /// Native token balance (big-endian 256-bit unsigned integer).
    pub balance: U256,
    /// Keccak-256 hash of deployed runtime bytecode (`KECCAK256_EMPTY` if none).
    pub code_hash: B256,
    /// Immutable 16-byte WOTS+C hash-chain account label (set on first spend, counter 0).
    pub hc_label: [u8; 16],
    /// Current active 16-byte WOTS+C key hash `K_nonce` (rotated on every spend).
    pub hc_key: [u8; 16],
}

impl Default for AccountRecord {
    fn default() -> Self {
        Self {
            nonce: 0,
            balance: U256::ZERO,
            code_hash: KECCAK256_EMPTY,
            hc_label: [0u8; 16],
            hc_key: [0u8; 16],
        }
    }
}

impl AccountRecord {
    /// Creates an EOA account record with the given balance and nonce.
    #[inline]
    pub const fn new_eoa(nonce: u64, balance: U256) -> Self {
        Self {
            nonce,
            balance,
            code_hash: KECCAK256_EMPTY,
            hc_label: [0u8; 16],
            hc_key: [0u8; 16],
        }
    }

    /// Constructs a contract account record with the given `code_hash`.
    pub const fn new_contract(nonce: u64, balance: U256, code_hash: B256) -> Self {
        Self {
            nonce,
            balance,
            code_hash,
            hc_label: [0u8; 16],
            hc_key: [0u8; 16],
        }
    }

    /// Returns whether this account is empty under EIP-161 rules.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nonce == 0
            && self.balance.is_zero()
            && self.code_hash == KECCAK256_EMPTY
            && self.hc_label == [0u8; 16]
            && self.hc_key == [0u8; 16]
    }

    /// Converts this QMDB record into an `evm2` [`AccountInfo`] without
    /// attaching inline bytecode (bytecode is served separately from `CodeDb`).
    #[inline]
    pub const fn to_evm_account_info(&self) -> AccountInfo {
        AccountInfo::new(self.balance, self.nonce, self.code_hash, None)
    }

    /// Extracts an [`AccountRecord`] from an `evm2` [`AccountInfo`].
    #[inline]
    pub const fn from_evm_account_info(info: &AccountInfo) -> Self {
        Self {
            nonce: info.nonce,
            balance: info.balance,
            code_hash: info.code_hash,
            hc_label: [0u8; 16],
            hc_key: [0u8; 16],
        }
    }
}

impl FixedSize for AccountRecord {
    const SIZE: usize = u64::SIZE + 32 + 32 + 16 + 16;
}

impl Write for AccountRecord {
    fn write(&self, buf: &mut impl BufMut) {
        self.nonce.write(buf);
        buf.put_slice(&self.balance.to_be_bytes::<32>());
        buf.put_slice(self.code_hash.as_slice());
        buf.put_slice(&self.hc_label);
        buf.put_slice(&self.hc_key);
    }
}

impl Read for AccountRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let nonce = u64::read(buf)?;
        let balance_bytes = <[u8; 32]>::read(buf)?;
        let code_hash_bytes = <[u8; 32]>::read(buf)?;
        let hc_label = <[u8; 16]>::read(buf)?;
        let hc_key = <[u8; 16]>::read(buf)?;
        Ok(Self {
            nonce,
            balance: U256::from_be_bytes(balance_bytes),
            code_hash: B256::from(code_hash_bytes),
            hc_label,
            hc_key,
        })
    }
}

/// Variable-size contract bytecode stored in the immutable bytecode QMDB.
///
/// Enforces [`MAX_CONTRACT_CODE_SIZE`] on decode so state sync and local reads
/// reject oversized adversarial payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeBytes(pub Bytes);

impl CodeBytes {
    /// Wraps raw EVM bytecode bytes.
    #[inline]
    pub const fn new(bytes: Bytes) -> Self {
        Self(bytes)
    }

    /// Returns the raw bytecode slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Write for CodeBytes {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.as_ref().to_vec().write(buf);
    }
}

impl EncodeSize for CodeBytes {
    fn encode_size(&self) -> usize {
        commonware_codec::varint::UInt(self.0.len() as u64).encode_size() + self.0.len()
    }
}

impl Read for CodeBytes {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let bytes = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(0..=MAX_CONTRACT_CODE_SIZE), ()))?;
        Ok(Self(Bytes::from(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::{Blake3, Sha256, Signer as _, ed25519, secp256r1};

    #[test]
    fn account_record_fixed_roundtrip() {
        let rec = AccountRecord {
            nonce: 42,
            balance: U256::from(1_000_000_000_000_000_000_u128),
            code_hash: B256::repeat_byte(0xab),
            hc_label: [0x11u8; 16],
            hc_key: [0x22u8; 16],
        };
        let encoded = rec.encode();
        assert_eq!(encoded.len(), AccountRecord::SIZE);
        let decoded = AccountRecord::decode(encoded).expect("decode account record");
        assert_eq!(decoded, rec);
    }

    #[test]
    fn code_bytes_rejects_oversized_payload() {
        let oversized = vec![0xfe_u8; MAX_CONTRACT_CODE_SIZE + 1].encode();
        assert!(CodeBytes::decode(oversized).is_err());

        let valid = CodeBytes::new(Bytes::from(vec![0x60_u8, 0x00, 0x00]));
        let decoded = CodeBytes::decode(valid.encode()).expect("decode valid bytecode");
        assert_eq!(decoded, valid);
    }

    #[test]
    fn address_and_storage_keys_are_generic_over_hasher_and_signer() {
        let ed_pk = ed25519::PrivateKey::from_seed(1).public_key();
        let p256_pk = secp256r1::standard::PrivateKey::from_seed(1).public_key();

        let ed_sha = derive_address::<Sha256, _>(&ed_pk);
        let ed_blake = derive_address::<Blake3, _>(&ed_pk);
        let p256_sha = derive_address::<Sha256, _>(&p256_pk);
        assert_ne!(ed_sha, ed_blake);
        assert_ne!(ed_sha, p256_sha);

        let k1 = storage_db_key::<Sha256>(ed_sha, U256::from(1));
        let k2 = storage_db_key::<Sha256>(ed_sha, U256::from(2));
        assert_ne!(k1, k2);
        let b1 = storage_db_key::<Blake3>(ed_sha, U256::from(1));
        assert_ne!(b1.as_ref(), k1.as_ref());
    }
}

//! Custom WOTS+C hash-chain transaction format with mandatory read/write access lists.
//!
//! Only two wire transaction type bytes are supported by the execution layer:
//! - `TX_TYPE_INIT_BYTE = 0x7c`: first-spend (nonce 0) transaction
//!   carrying `(label, K_0, K_1)` plus a 272-byte WOTS+C signature.
//! - `TX_TYPE_BYTE = 0x7d`: steady-state (nonce >= 1) transaction
//!   carrying `(sender, K_{n+1})` plus a 272-byte WOTS+C signature (288 B auth).
//!
//! Each transaction declares every account and storage slot it will read or
//! write, enabling zero-I/O QMDB pre-warming and `O(T + A)` parallel wave
//! scheduling.

use crate::types::hash_chain::{
    HashChainAccount, HashChainSig, HashChainVerifyItem, derive_hash_chain_address,
    verify_hash_chain_one,
};
use alloy_eips::eip2718::Typed2718;
use alloy_primitives::{Address, Bytes, U256};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode as _, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
    varint::UInt,
};
use commonware_cryptography::Hasher;
use std::marker::PhantomData;

/// WOTS+C hash-chain first-spend transaction type (`0x7c`):
/// carries `label (16 B) + K_0 (16 B) + K_1 (16 B) + 272 B sig`.
pub const TX_TYPE_INIT_BYTE: u8 = 0x7c;

/// WOTS+C hash-chain steady-state transaction type (`0x7d`):
/// carries `sender (20 B) + K_{n+1} (16 B) + 272 B sig` (288 B auth).
pub const TX_TYPE_BYTE: u8 = 0x7d;

/// Maximum calldata size per transaction (128 KiB).
pub const MAX_TX_CALLDATA_SIZE: usize = 128 * 1024;

/// Maximum initcode size for contract creation transactions (EIP-3860: 48 KiB).
pub const MAX_INITCODE_SIZE: usize = 49_152;

/// Maximum account entries permitted in a transaction's mandatory access list.
pub const MAX_ACCESS_LIST_ACCOUNTS: usize = 256;

/// Maximum total storage keys permitted across all entries in a transaction's access list.
pub const MAX_ACCESS_LIST_STORAGE_KEYS: usize = 1_024;

/// Maximum encoded size of a single signed transaction accepted on wire or ingress.
pub const MAX_TX_ENCODED_SIZE: usize = 196 * 1024;

/// Whether a declared access-list resource is read-only or writable.
///
/// Read-only declarations allow concurrent transactions to share a wave (RAR)
/// and allow QMDB to batch-read them via `get_many` instead of `stage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AccessMode {
    /// Resource may only be read; mutating it triggers an access-list violation.
    Read = 0,
    /// Resource may be both read and written.
    Write = 1,
}

impl AccessMode {
    /// Returns whether this mode permits writes.
    #[inline]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write)
    }
}

impl FixedSize for AccessMode {
    const SIZE: usize = u8::SIZE;
}

impl Write for AccessMode {
    fn write(&self, buf: &mut impl BufMut) {
        (*self as u8).write(buf);
    }
}

impl Read for AccessMode {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Read),
            1 => Ok(Self::Write),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

/// One account entry in a transaction's mandatory access list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessListEntry {
    /// Target account address.
    pub address: Address,
    /// Whether the account metadata (balance/nonce/code) is read or written.
    pub account_mode: AccessMode,
    /// Declared storage slots for this account, each with its read/write mode.
    pub storage_keys: Vec<(U256, AccessMode)>,
}

const ACCESS_ENTRY_WRITE_BIT: u8 = 0x01;
const ACCESS_ENTRY_TO_REF_BIT: u8 = 0x02;
const ACCESS_ENTRY_INLINE_LEN_MAX: usize = 62;
const ACCESS_ENTRY_INLINE_LEN_OVERFLOW: u8 = 63;
const SLOT_WRITE_BIT: u8 = 0x80;
const SLOT_LEN_MASK: u8 = 0x7f;

#[inline]
fn u256_compact_len(v: &U256) -> usize {
    if v.is_zero() {
        0
    } else {
        (256 - v.leading_zeros()).div_ceil(8)
    }
}

#[inline]
fn write_compact_u256_body(v: &U256, n: usize, buf: &mut impl BufMut) {
    if n > 0 {
        let be = v.to_be_bytes::<32>();
        buf.put_slice(&be[32 - n..]);
    }
}

#[inline]
fn write_compact_u256(v: &U256, buf: &mut impl BufMut) {
    let n = u256_compact_len(v);
    (n as u8).write(buf);
    write_compact_u256_body(v, n, buf);
}

#[inline]
fn read_compact_u256_with_len(buf: &mut impl Buf, n: usize) -> Result<U256, CodecError> {
    if n == 0 {
        return Ok(U256::ZERO);
    }
    if n > 32 {
        return Err(CodecError::InvalidLength(n));
    }
    if buf.remaining() < n {
        return Err(CodecError::EndOfBuffer);
    }
    let mut be = [0u8; 32];
    let start = 32 - n;
    buf.copy_to_slice(&mut be[start..]);
    if be[start] == 0 {
        return Err(CodecError::Invalid("U256", "non-canonical leading zero"));
    }
    Ok(U256::from_be_bytes(be))
}

#[inline]
fn read_compact_u256(buf: &mut impl Buf) -> Result<U256, CodecError> {
    let n = u8::read(buf)? as usize;
    read_compact_u256_with_len(buf, n)
}

impl AccessListEntry {
    /// Declares read-only access to `address` and the given storage slots.
    pub const fn read(address: Address, storage_keys: Vec<(U256, AccessMode)>) -> Self {
        Self {
            address,
            account_mode: AccessMode::Read,
            storage_keys,
        }
    }

    /// Declares read-write access to `address` and the given storage slots.
    pub const fn write(address: Address, storage_keys: Vec<(U256, AccessMode)>) -> Self {
        Self {
            address,
            account_mode: AccessMode::Write,
            storage_keys,
        }
    }

    fn write_compact(&self, tx_to: Option<Address>, buf: &mut impl BufMut) {
        let is_to_ref = tx_to == Some(self.address);
        let slot_len = self.storage_keys.len();
        let inline_len = if slot_len <= ACCESS_ENTRY_INLINE_LEN_MAX {
            slot_len as u8
        } else {
            ACCESS_ENTRY_INLINE_LEN_OVERFLOW
        };
        let flags = (u8::from(self.account_mode.is_write()) * ACCESS_ENTRY_WRITE_BIT)
            | (u8::from(is_to_ref) * ACCESS_ENTRY_TO_REF_BIT)
            | (inline_len << 2);
        flags.write(buf);
        if !is_to_ref {
            buf.put_slice(self.address.as_slice());
        }
        if slot_len > ACCESS_ENTRY_INLINE_LEN_MAX {
            UInt(slot_len as u64).write(buf);
        }
        for (k, mode) in &self.storage_keys {
            let n = u256_compact_len(k);
            let hdr = (n as u8) | (u8::from(mode.is_write()) * SLOT_WRITE_BIT);
            hdr.write(buf);
            write_compact_u256_body(k, n, buf);
        }
    }

    fn encode_size_compact(&self, tx_to: Option<Address>) -> usize {
        let is_to_ref = tx_to == Some(self.address);
        let slot_len = self.storage_keys.len();
        let mut size = 1;
        if !is_to_ref {
            size += 20;
        }
        if slot_len > ACCESS_ENTRY_INLINE_LEN_MAX {
            size += UInt(slot_len as u64).encode_size();
        }
        for (k, _) in &self.storage_keys {
            size += 1 + u256_compact_len(k);
        }
        size
    }

    fn read_compact(tx_to: Option<Address>, buf: &mut impl Buf) -> Result<Self, CodecError> {
        let flags = u8::read(buf)?;
        let account_mode = if (flags & ACCESS_ENTRY_WRITE_BIT) != 0 {
            AccessMode::Write
        } else {
            AccessMode::Read
        };
        let is_to_ref = (flags & ACCESS_ENTRY_TO_REF_BIT) != 0;
        let inline_len = flags >> 2;
        let address = if is_to_ref {
            tx_to.ok_or(CodecError::Invalid(
                "AccessListEntry",
                "target-address reference without tx.to",
            ))?
        } else {
            let addr = Address::from(<[u8; 20]>::read(buf)?);
            if tx_to == Some(addr) {
                return Err(CodecError::Invalid(
                    "AccessListEntry",
                    "non-canonical target address encoding",
                ));
            }
            addr
        };
        let len = if inline_len < ACCESS_ENTRY_INLINE_LEN_OVERFLOW {
            inline_len as usize
        } else {
            let len_u64 = UInt::<u64>::read(buf)?.0;
            if len_u64 <= ACCESS_ENTRY_INLINE_LEN_MAX as u64
                || len_u64 > MAX_ACCESS_LIST_STORAGE_KEYS as u64
            {
                return Err(CodecError::InvalidLength(len_u64 as usize));
            }
            len_u64 as usize
        };
        let mut storage_keys = Vec::with_capacity(len.min(buf.remaining()));
        for _ in 0..len {
            let hdr = u8::read(buf)?;
            let mode = if (hdr & SLOT_WRITE_BIT) != 0 {
                AccessMode::Write
            } else {
                AccessMode::Read
            };
            let n = (hdr & SLOT_LEN_MASK) as usize;
            let slot = read_compact_u256_with_len(buf, n)?;
            storage_keys.push((slot, mode));
        }
        Ok(Self {
            address,
            account_mode,
            storage_keys,
        })
    }
}

impl Write for AccessListEntry {
    fn write(&self, buf: &mut impl BufMut) {
        self.write_compact(None, buf);
    }
}

impl EncodeSize for AccessListEntry {
    fn encode_size(&self) -> usize {
        self.encode_size_compact(None)
    }
}

impl Read for AccessListEntry {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Self::read_compact(None, buf)
    }
}

/// Unsigned transaction payload for the WOTS+C hash-chain transaction format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedTx {
    /// Network chain identifier (prevents cross-chain replay).
    pub chain_id: u64,
    /// Sender transaction counter.
    pub nonce: u64,
    /// Maximum gas units this transaction may consume.
    pub gas_limit: u64,
    /// Maximum fee per gas unit (in wei).
    pub max_fee_per_gas: u128,
    /// Call destination, or `None` for contract deployment (`CREATE`).
    pub to: Option<Address>,
    /// Native value transferred to the target (in wei).
    pub value: U256,
    /// Calldata (for calls) or initcode (for deployments).
    pub data: Bytes,
    /// Mandatory access list declaring all accessed accounts and storage slots.
    pub access_list: Vec<AccessListEntry>,
}

impl UnsignedTx {
    /// Returns the total number of storage keys declared across all access-list entries.
    #[inline]
    pub fn total_storage_keys(&self) -> usize {
        self.access_list
            .iter()
            .map(|entry| entry.storage_keys.len())
            .sum()
    }

    /// Computes the deterministic signing digest under hasher `H`.
    pub fn signing_digest<H: Hasher>(&self) -> H::Digest {
        H::hash(&[&self.encode()])
    }

    /// Signs a counter-0 WOTS+C hash-chain transaction (`0x7c`), publishing
    /// `(label, K_0, K_1)` and registering the account's hash-chain state on-chain.
    pub fn sign_hash_chain_init<H: Hasher>(
        self,
        account: &HashChainAccount,
        next_key_hash: [u8; 16],
    ) -> SignedTx {
        let digest = self.signing_digest::<H>();
        let sig = account.sign(self.nonce, next_key_hash, digest.as_ref());
        SignedTx {
            tx: self,
            auth: TxSenderAuth::HashChainInit {
                label: account.label(),
                initial_key_hash: account.initial_key_hash(),
                next_key_hash,
            },
            signature: sig,
        }
    }

    /// Signs a steady-state WOTS+C hash-chain transaction (`0x7d`) carrying
    /// `sender (20 B) + next_key_hash (16 B) + sig (272 B)` = 288 B auth.
    pub fn sign_hash_chain<H: Hasher>(
        self,
        account: &HashChainAccount,
        next_key_hash: [u8; 16],
    ) -> SignedTx {
        let digest = self.signing_digest::<H>();
        let sig = account.sign(self.nonce, next_key_hash, digest.as_ref());
        SignedTx {
            tx: self,
            auth: TxSenderAuth::HashChain {
                sender: account.address(),
                next_key_hash,
            },
            signature: sig,
        }
    }

    /// Signs a WOTS+C transaction, automatically selecting `0x7c` for nonce 0
    /// and `0x7d` for nonce >= 1.
    pub fn sign_hash_chain_auto<H: Hasher>(
        self,
        account: &HashChainAccount,
        next_key_hash: [u8; 16],
    ) -> SignedTx {
        if self.nonce == 0 {
            self.sign_hash_chain_init::<H>(account, next_key_hash)
        } else {
            self.sign_hash_chain::<H>(account, next_key_hash)
        }
    }

    fn write_with_type(&self, ty: u8, buf: &mut impl BufMut) {
        ty.write(buf);
        UInt(self.chain_id).write(buf);
        UInt(self.nonce).write(buf);
        UInt(self.gas_limit).write(buf);
        UInt(self.max_fee_per_gas).write(buf);
        self.to.map(Address::into_array).write(buf);
        write_compact_u256(&self.value, buf);
        UInt(self.data.len() as u64).write(buf);
        buf.put_slice(self.data.as_ref());
        UInt(self.access_list.len() as u64).write(buf);
        for entry in &self.access_list {
            entry.write_compact(self.to, buf);
        }
    }

    fn read_body(buf: &mut impl Buf) -> Result<Self, CodecError> {
        let chain_id = UInt::<u64>::read(buf)?.0;
        let nonce = UInt::<u64>::read(buf)?.0;
        let gas_limit = UInt::<u64>::read(buf)?.0;
        let max_fee_per_gas = UInt::<u128>::read(buf)?.0;
        let to = Option::<[u8; 20]>::read(buf)?.map(Address::from);
        let value = read_compact_u256(buf)?;
        let data_len_u64 = UInt::<u64>::read(buf)?.0;
        if data_len_u64 > MAX_TX_CALLDATA_SIZE as u64 {
            return Err(CodecError::InvalidLength(data_len_u64 as usize));
        }
        let data_len = data_len_u64 as usize;
        let data = if data_len == 0 {
            Bytes::new()
        } else {
            if buf.remaining() < data_len {
                return Err(CodecError::EndOfBuffer);
            }
            let mut v = vec![0u8; data_len];
            buf.copy_to_slice(&mut v);
            Bytes::from(v)
        };
        let al_len_u64 = UInt::<u64>::read(buf)?.0;
        if al_len_u64 > MAX_ACCESS_LIST_ACCOUNTS as u64 {
            return Err(CodecError::InvalidLength(al_len_u64 as usize));
        }
        let al_len = al_len_u64 as usize;
        let mut access_list = Vec::with_capacity(al_len.min(buf.remaining()));
        for _ in 0..al_len {
            access_list.push(AccessListEntry::read_compact(to, buf)?);
        }
        Ok(Self {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas,
            to,
            value,
            data,
            access_list,
        })
    }
}

impl Write for UnsignedTx {
    fn write(&self, buf: &mut impl BufMut) {
        self.write_with_type(TX_TYPE_BYTE, buf);
    }
}

impl EncodeSize for UnsignedTx {
    fn encode_size(&self) -> usize {
        let data_len = UInt(self.data.len() as u64).encode_size() + self.data.len();
        let al_len = UInt(self.access_list.len() as u64).encode_size()
            + self
                .access_list
                .iter()
                .map(|e| e.encode_size_compact(self.to))
                .sum::<usize>();
        u8::SIZE
            + UInt(self.chain_id).encode_size()
            + UInt(self.nonce).encode_size()
            + UInt(self.gas_limit).encode_size()
            + UInt(self.max_fee_per_gas).encode_size()
            + self.to.map(Address::into_array).encode_size()
            + 1
            + u256_compact_len(&self.value)
            + data_len
            + al_len
    }
}

impl Read for UnsignedTx {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let ty = u8::read(buf)?;
        if ty != TX_TYPE_BYTE {
            return Err(CodecError::InvalidEnum(ty));
        }
        Self::read_body(buf)
    }
}

/// Sender authentication payload carried on wire by a WOTS+C [`SignedTx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxSenderAuth {
    /// First-spend WOTS+C hash-chain account auth (`TX_TYPE_INIT_BYTE = 0x7c`).
    HashChainInit {
        label: [u8; 16],
        initial_key_hash: [u8; 16],
        next_key_hash: [u8; 16],
    },
    /// Steady-state WOTS+C hash-chain account auth (`TX_TYPE_BYTE = 0x7d`).
    /// Carries 20-byte sender address + 16-byte next key hash `K_{n+1}` (+ 272 B sig = 288 B auth).
    HashChain {
        sender: Address,
        next_key_hash: [u8; 16],
    },
}

impl TxSenderAuth {
    #[inline]
    pub const fn tx_type(&self) -> u8 {
        match self {
            Self::HashChainInit { .. } => TX_TYPE_INIT_BYTE,
            Self::HashChain { .. } => TX_TYPE_BYTE,
        }
    }

    #[inline]
    pub const fn encode_size(&self) -> usize {
        match self {
            Self::HashChainInit { .. } => 48,
            Self::HashChain { .. } => 36,
        }
    }

    #[inline]
    pub fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::HashChainInit {
                label,
                initial_key_hash,
                next_key_hash,
            } => {
                buf.put_slice(label);
                buf.put_slice(initial_key_hash);
                buf.put_slice(next_key_hash);
            }
            Self::HashChain {
                sender,
                next_key_hash,
            } => {
                buf.put_slice(sender.as_slice());
                buf.put_slice(next_key_hash);
            }
        }
    }

    /// Returns `(optional_new_label, next_key_hash)` rotated onto the sender account.
    #[inline]
    pub const fn hash_chain_update(&self) -> (Option<[u8; 16]>, [u8; 16]) {
        match self {
            Self::HashChainInit {
                label,
                next_key_hash,
                ..
            } => (Some(*label), *next_key_hash),
            Self::HashChain { next_key_hash, .. } => (None, *next_key_hash),
        }
    }
}

/// Signed WOTS+C hash-chain transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
    /// Unsigned transaction body.
    pub tx: UnsignedTx,
    /// WOTS+C sender authentication metadata (`0x7c` or `0x7d`).
    pub auth: TxSenderAuth,
    /// 272-byte WOTS+C one-time signature over `tx.signing_digest::<H>()`.
    pub signature: HashChainSig,
}

impl SignedTx {
    /// Derives the sender's 20-byte EVM address.
    #[inline]
    pub fn sender(&self) -> Address {
        match &self.auth {
            TxSenderAuth::HashChainInit {
                label,
                initial_key_hash,
                ..
            } => derive_hash_chain_address(label, initial_key_hash),
            TxSenderAuth::HashChain { sender, .. } => *sender,
        }
    }

    /// Computes the transaction hash under hasher `H`.
    pub fn hash<H: Hasher>(&self) -> H::Digest {
        H::hash(&[&self.encode()])
    }

    /// Verifies a self-contained counter-0 (`0x7c`) transaction signature under hasher `H`.
    /// Returns `false` for stateful (`0x7d`) transactions requiring on-chain `(label, K_n)`.
    pub fn verify_signature<H: Hasher>(&self) -> bool {
        let TxSenderAuth::HashChainInit {
            label,
            initial_key_hash,
            next_key_hash,
        } = self.auth
        else {
            return false;
        };
        if self.tx.nonce != 0 || label == [0u8; 16] {
            return false;
        }
        let digest = self.tx.signing_digest::<H>();
        verify_hash_chain_one(&HashChainVerifyItem {
            label,
            counter: 0,
            next_key_hash,
            expected_key_hash: initial_key_hash,
            tx_digest: digest.as_ref(),
            sig: &self.signature,
        })
    }

    /// Computes `(signing_digest, tx_hash, encoded_size)` in a single encoding pass
    /// reusing `scratch` so `UnsignedTx` is never encoded twice.
    pub fn signing_digest_and_hash<H: Hasher>(
        &self,
        scratch: &mut Vec<u8>,
    ) -> (H::Digest, H::Digest, usize) {
        scratch.clear();
        self.tx.write(scratch);
        let signing_digest = H::hash(&[scratch.as_slice()]);
        scratch[0] = self.auth.tx_type();
        self.auth.write(scratch);
        self.signature.write(scratch);
        let tx_hash = H::hash(&[scratch.as_slice()]);
        (signing_digest, tx_hash, scratch.len())
    }

    /// Computes `(tx_hash, encoded_size)` reusing `scratch` with zero heap allocations.
    pub fn hash_with_scratch<H: Hasher>(&self, scratch: &mut Vec<u8>) -> (H::Digest, usize) {
        scratch.clear();
        self.write(scratch);
        (H::hash(&[scratch.as_slice()]), scratch.len())
    }

    /// Verifies a self-contained counter-0 (`0x7c`) transaction and returns a [`VerifiedTx`].
    pub fn verify<H: Hasher>(self) -> Option<VerifiedTx<H>> {
        let TxSenderAuth::HashChainInit {
            label,
            initial_key_hash,
            next_key_hash,
        } = self.auth
        else {
            return None;
        };
        if self.tx.nonce != 0 || label == [0u8; 16] {
            return None;
        }
        let mut scratch = Vec::with_capacity(self.encode_size());
        let (digest, hash, _) = self.signing_digest_and_hash::<H>(&mut scratch);
        if !verify_hash_chain_one(&HashChainVerifyItem {
            label,
            counter: 0,
            next_key_hash,
            expected_key_hash: initial_key_hash,
            tx_digest: digest.as_ref(),
            sig: &self.signature,
        }) {
            return None;
        }
        let sender = self.sender();
        Some(VerifiedTx {
            signed: self,
            sender,
            hash,
            _hasher: PhantomData,
        })
    }
}

impl Typed2718 for SignedTx {
    fn ty(&self) -> u8 {
        self.auth.tx_type()
    }
}

impl Write for SignedTx {
    fn write(&self, buf: &mut impl BufMut) {
        self.tx.write_with_type(self.auth.tx_type(), buf);
        self.auth.write(buf);
        self.signature.write(buf);
    }
}

impl EncodeSize for SignedTx {
    fn encode_size(&self) -> usize {
        self.tx.encode_size() + self.auth.encode_size() + self.signature.encode_size()
    }
}

impl Read for SignedTx {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let ty = u8::read(buf)?;
        match ty {
            TX_TYPE_INIT_BYTE => {
                let tx = UnsignedTx::read_body(buf)?;
                let label = <[u8; 16]>::read(buf)?;
                let initial_key_hash = <[u8; 16]>::read(buf)?;
                let next_key_hash = <[u8; 16]>::read(buf)?;
                let signature = HashChainSig::read(buf)?;
                Ok(Self {
                    tx,
                    auth: TxSenderAuth::HashChainInit {
                        label,
                        initial_key_hash,
                        next_key_hash,
                    },
                    signature,
                })
            }
            TX_TYPE_BYTE => {
                let tx = UnsignedTx::read_body(buf)?;
                let sender = Address::from(<[u8; 20]>::read(buf)?);
                let next_key_hash = <[u8; 16]>::read(buf)?;
                let signature = HashChainSig::read(buf)?;
                Ok(Self {
                    tx,
                    auth: TxSenderAuth::HashChain {
                        sender,
                        next_key_hash,
                    },
                    signature,
                })
            }
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

/// A signed WOTS+C transaction whose signature has been verified, paired with
/// its derived sender address and transaction digest.
pub struct VerifiedTx<H: Hasher> {
    /// Verified signed transaction.
    pub signed: SignedTx,
    /// Derived 20-byte EVM sender address.
    pub sender: Address,
    /// Transaction digest under `H`.
    pub hash: H::Digest,
    _hasher: PhantomData<H>,
}

impl<H: Hasher> Clone for VerifiedTx<H> {
    fn clone(&self) -> Self {
        Self {
            signed: self.signed.clone(),
            sender: self.sender,
            hash: self.hash,
            _hasher: PhantomData,
        }
    }
}

impl<H: Hasher> PartialEq for VerifiedTx<H> {
    fn eq(&self, other: &Self) -> bool {
        self.signed == other.signed && self.sender == other.sender && self.hash == other.hash
    }
}

impl<H: Hasher> Eq for VerifiedTx<H> {}

impl<H: Hasher> std::fmt::Debug for VerifiedTx<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedTx")
            .field("sender", &self.sender)
            .field("hash", &self.hash)
            .field("nonce", &self.signed.tx.nonce)
            .finish()
    }
}

impl<H: Hasher> VerifiedTx<H> {
    /// Constructs a [`VerifiedTx`] without re-verifying the signature.
    ///
    /// Intended for finalized block replay where consensus has already
    /// verified every transaction signature.
    pub fn new_unchecked(signed: SignedTx) -> Self {
        let sender = signed.sender();
        let hash = signed.hash::<H>();
        Self {
            signed,
            sender,
            hash,
            _hasher: PhantomData,
        }
    }

    /// Constructs a VerifiedTx from precomputed `(sender, hash)` after batch verification.
    #[inline]
    pub const fn from_parts(signed: SignedTx, sender: Address, hash: H::Digest) -> Self {
        Self {
            signed,
            sender,
            hash,
            _hasher: PhantomData,
        }
    }

    /// Returns a reference to the unsigned transaction body.
    #[inline]
    pub const fn tx(&self) -> &UnsignedTx {
        &self.signed.tx
    }

    /// Returns the predicted contract address if this is a top-level `CREATE`.
    #[inline]
    pub fn create_address(&self) -> Option<Address> {
        self.signed
            .tx
            .to
            .is_none()
            .then(|| self.sender.create(self.signed.tx.nonce))
    }
}

impl<H: Hasher> AsRef<Self> for VerifiedTx<H> {
    #[inline]
    fn as_ref(&self) -> &Self {
        self
    }
}

impl<H: Hasher> Typed2718 for VerifiedTx<H> {
    fn ty(&self) -> u8 {
        self.signed.ty()
    }
}

/// Zero-copy borrowed view of a verified transaction inside a block slice.
///
/// Eliminates cloning thousands of SignedTx records during follower block
/// verification.
pub struct VerifiedTxRef<'a, H: Hasher> {
    /// Borrowed signed transaction from the candidate or finalized block.
    pub signed: &'a SignedTx,
    /// Verified sender address.
    pub sender: Address,
    /// Precomputed transaction digest.
    pub hash: H::Digest,
}

impl<H: Hasher> Clone for VerifiedTxRef<'_, H> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<H: Hasher> Copy for VerifiedTxRef<'_, H> {}

impl<'a, H: Hasher> VerifiedTxRef<'a, H> {
    /// Constructs a borrowed verified view from precomputed metadata.
    #[inline]
    pub const fn new(signed: &'a SignedTx, sender: Address, hash: H::Digest) -> Self {
        Self {
            signed,
            sender,
            hash,
        }
    }

    /// Returns a reference to the unsigned transaction body.
    #[inline]
    pub const fn tx(&self) -> &'a UnsignedTx {
        &self.signed.tx
    }
}

/// Computes a deterministic commitment over precomputed transaction digests.
pub fn txs_root_from_hashes<H: Hasher>(
    hashes: impl ExactSizeIterator<Item = H::Digest>,
) -> H::Digest {
    let mut hasher = H::default();
    let mut buf = [0u8; 4096];
    let len_bytes = (hashes.len() as u64).to_be_bytes();
    buf[..8].copy_from_slice(&len_bytes);
    let mut pos = 8usize;
    for digest in hashes {
        let bytes = digest.as_ref();
        if pos + bytes.len() > buf.len() {
            hasher.update(&buf[..pos]);
            pos = 0;
        }
        if bytes.len() > buf.len() {
            hasher.update(bytes);
        } else {
            buf[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        }
    }
    if pos > 0 {
        hasher.update(&buf[..pos]);
    }
    hasher.finalize().1
}

/// Parallel counterpart of [`txs_root_from_hashes`] using [`Hasher::hash_across`].
pub fn txs_root_from_hashes_parallel<H: Hasher, S: commonware_parallel::Strategy>(
    strategy: &S,
    hashes: impl ExactSizeIterator<Item = H::Digest>,
) -> H::Digest {
    let n = hashes.len();
    if n <= 64 {
        return txs_root_from_hashes::<H>(hashes);
    }
    let digest_len = <H::Digest as FixedSize>::SIZE;
    let mut flat = Vec::with_capacity(8 + n.saturating_mul(digest_len));
    flat.extend_from_slice(&(n as u64).to_be_bytes());
    for digest in hashes {
        flat.extend_from_slice(digest.as_ref());
    }
    H::hash_across(&[flat.as_slice()], strategy)
}

/// Computes a deterministic commitment over an ordered slice of transactions.
pub fn txs_root<H: Hasher>(txs: &[SignedTx]) -> H::Digest {
    txs_root_from_hashes::<H>(txs.iter().map(SignedTx::hash::<H>))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt as _};
    use commonware_cryptography::{Blake3, Sha256};

    fn sample_tx(nonce: u64) -> UnsignedTx {
        UnsignedTx {
            chain_id: 13370,
            nonce,
            gas_limit: 100_000,
            max_fee_per_gas: 2_000_000_000,
            to: Some(Address::repeat_byte(0x42)),
            value: U256::from(1000),
            data: Bytes::from_static(b"hello"),
            access_list: vec![AccessListEntry::write(
                Address::repeat_byte(0x42),
                vec![(U256::from(1), AccessMode::Write)],
            )],
        }
    }

    #[test]
    fn signed_tx_roundtrip_and_verification_wots_c_sha256_and_blake3() {
        let acct = HashChainAccount::from_seed(7);
        let k1 = acct.key_hash(1);
        let signed = sample_tx(0).sign_hash_chain_init::<Sha256>(&acct, k1);
        let encoded = signed.encode();
        let decoded = SignedTx::decode(encoded).expect("decode tx");
        assert_eq!(decoded, signed);
        assert_eq!(decoded.ty(), TX_TYPE_INIT_BYTE);
        assert!(decoded.verify_signature::<Sha256>());
        assert!(!decoded.verify_signature::<Blake3>());

        let verified = decoded.clone().verify::<Sha256>().expect("valid init tx");
        assert_eq!(verified.sender, acct.address());

        let mut tampered = decoded;
        tampered.tx.nonce += 1;
        assert!(!tampered.verify_signature::<Sha256>());

        // Blake3 signing digest also works generically.
        let b3_signed = sample_tx(0).sign_hash_chain_init::<Blake3>(&acct, k1);
        let b3_verified = b3_signed.verify::<Blake3>().expect("valid blake3 init tx");
        assert_eq!(b3_verified.sender, acct.address());
    }

    #[test]
    fn rejects_wrong_tx_type_byte() {
        let acct = HashChainAccount::from_seed(1);
        let mut raw = sample_tx(0)
            .sign_hash_chain_init::<Sha256>(&acct, acct.key_hash(1))
            .encode()
            .to_vec();
        for bad in [0x02u8, 0x7eu8, 0x7fu8] {
            raw[0] = bad;
            assert!(SignedTx::decode(Copying(raw.as_slice())).is_err());
        }
    }

    #[test]
    fn compact_tx_codec_roundtrip_and_size_savings() {
        let acct = HashChainAccount::from_seed(42);
        let to = Address::repeat_byte(0x77);
        let eoa = UnsignedTx {
            chain_id: 13370,
            nonce: 12,
            gas_limit: 24_000,
            max_fee_per_gas: 1_000_000_000,
            to: Some(to),
            value: U256::from(1_000_000_000u64),
            data: Bytes::new(),
            access_list: vec![AccessListEntry::write(to, Vec::new())],
        };
        let eoa_signed = eoa
            .clone()
            .sign_hash_chain::<Sha256>(&acct, acct.key_hash(13));
        let eoa_encoded = eoa_signed.encode();
        assert_eq!(eoa_encoded.len(), eoa_signed.encode_size());
        assert_eq!(eoa_signed.ty(), TX_TYPE_BYTE);
        assert!(
            eoa.encode().len() <= 55,
            "EOA UnsignedTx should fit in one 64-byte SHA-256 block, got {}",
            eoa.encode().len()
        );
        assert!(
            eoa_encoded.len() <= 360,
            "compact WOTS+C EOA SignedTx should be <=360 B, got {}",
            eoa_encoded.len()
        );
        assert_eq!(SignedTx::decode(eoa_encoded).unwrap(), eoa_signed);
        assert!(!std::mem::needs_drop::<TxSenderAuth>());
        assert!(!std::mem::needs_drop::<HashChainSig>());

        let create_tx = UnsignedTx {
            chain_id: 13370,
            nonce: 0,
            gas_limit: 500_000,
            max_fee_per_gas: u128::MAX,
            to: None,
            value: U256::MAX,
            data: Bytes::from_static(&[0x60, 0x00, 0x60, 0x00]),
            access_list: vec![AccessListEntry::write(
                Address::repeat_byte(0x11),
                vec![
                    (U256::ZERO, AccessMode::Read),
                    (U256::MAX, AccessMode::Write),
                ],
            )],
        };
        let create_enc = create_tx.encode();
        assert_eq!(create_enc.len(), create_tx.encode_size());
        assert_eq!(UnsignedTx::decode(create_enc).unwrap(), create_tx);
    }

    #[test]
    fn compact_tx_rejects_non_canonical_encodings() {
        // Non-canonical U256 with leading zero byte.
        let mut buf = Vec::new();
        2u8.write(&mut buf);
        buf.extend_from_slice(&[0x00, 0x01]);
        assert!(read_compact_u256(&mut Copying(buf.as_slice())).is_err());

        // Non-canonical AccessListEntry repeating tx.to explicitly instead of is_to_ref.
        let to = Address::repeat_byte(0x55);
        let mut raw_entry = Vec::new();
        ACCESS_ENTRY_WRITE_BIT.write(&mut raw_entry);
        raw_entry.extend_from_slice(to.as_slice());
        assert!(
            AccessListEntry::read_compact(Some(to), &mut Copying(raw_entry.as_slice())).is_err()
        );

        // Invalid is_to_ref when tx.to is None.
        let mut bad_ref = Vec::new();
        ACCESS_ENTRY_TO_REF_BIT.write(&mut bad_ref);
        assert!(AccessListEntry::read_compact(None, &mut Copying(bad_ref.as_slice())).is_err());
    }
}

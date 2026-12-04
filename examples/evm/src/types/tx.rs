//! Custom transaction format with mandatory read/write access lists.
//!
//! Only this single custom transaction type (`TX_TYPE_BYTE = 0x7e`) is
//! supported by the chain. Each transaction declares every account and storage
//! slot it will read or write, enabling:
//!
//! 1. **Zero-I/O execution**: QMDB pre-warms read-only keys via `get_many` and
//!    writable keys via `stage` before EVM execution begins.
//! 2. **`O(T + A)` parallel scheduling**: conflict-free waves are computed in a
//!    single linear pass without constructing a dependency graph or running a
//!    topological sort.
//! 3. **Generic cryptography**: transactions are signed with any Commonware
//!    [`Signer`] and hashed with any
//!    [`Hasher`].

use crate::types::TX_NAMESPACE;
use ahash::AHashMap;
use alloy_eips::eip2718::Typed2718;
use alloy_primitives::{Address, Bytes, U256};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError, FixedSize, Read,
    ReadExt as _, Write, varint::UInt,
};
use commonware_cryptography::{Hasher, PublicKey, Signer};
use commonware_utils::sync::RwLock;
use std::{
    any::{Any, TypeId},
    marker::PhantomData,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const INLINE_PK_CAP: usize = 48;
const PK_CACHE_SHARDS: usize = 4096;
const PK_CACHE_MAX_PER_SHARD_SMALL: usize = 256;
const PK_CACHE_MAX_PER_SHARD_LARGE: usize = 64;

#[inline]
const fn pk_cache_max_per_shard<P: PublicKey>() -> usize {
    if P::SIZE <= 64 {
        PK_CACHE_MAX_PER_SHARD_SMALL
    } else {
        PK_CACHE_MAX_PER_SHARD_LARGE
    }
}

#[inline]
fn pk_cache_key(bytes: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    if bytes.len() == 32 {
        key.copy_from_slice(bytes);
    } else if bytes.len() > 32 {
        // Skip byte 0 (e.g. Falcon header byte 0x09) so all 32 bytes carry key entropy.
        key.copy_from_slice(&bytes[1..33]);
    } else {
        key[..bytes.len()].copy_from_slice(bytes);
    }
    key
}

#[inline]
const fn pk_shard_index(key: &[u8; 32]) -> usize {
    let lo = u16::from_le_bytes([key[0], key[1]]) as usize;
    let hi = u16::from_le_bytes([key[2], key[3]]) as usize;
    (lo ^ (hi >> 2)) & (PK_CACHE_SHARDS - 1)
}

/// Fixed-width raw wire encoding of a PublicKey, avoiding expensive curve
/// point decompression (e.g. Ed25519 pow2k) or lattice key parsing (e.g.
/// Falcon-512 verifying-key hash + mod-q decode) during single-threaded block
/// or HTTP batch deserialization.
///
/// Parsing is deferred to parallel signature verification and accelerated by a
/// bounded, sharded process-wide cache of validated keys.
pub struct RawPublicKey<P: PublicKey> {
    inline: [u8; INLINE_PK_CAP],
    overflow: Option<Arc<[u8]>>,
    _marker: PhantomData<P>,
}

impl<P: PublicKey> Clone for RawPublicKey<P> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inline: self.inline,
            overflow: self.overflow.clone(),
            _marker: PhantomData,
        }
    }
}

impl<P: PublicKey> PartialEq for RawPublicKey<P> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<P: PublicKey> Eq for RawPublicKey<P> {}

impl<P: PublicKey> std::fmt::Debug for RawPublicKey<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RawPublicKey(len={})", P::SIZE)
    }
}

impl<P: PublicKey> RawPublicKey<P> {
    /// Captures the canonical wire bytes of pk.
    #[inline]
    pub fn from_public_key(pk: &P) -> Self {
        Self::from_slice(pk.as_ref())
    }

    /// Constructs a raw key wrapper from an exact-length canonical byte slice.
    #[inline]
    pub fn from_slice(src: &[u8]) -> Self {
        assert_eq!(src.len(), P::SIZE, "raw public key length mismatch");
        if P::SIZE <= INLINE_PK_CAP {
            let mut inline = [0u8; INLINE_PK_CAP];
            inline[..P::SIZE].copy_from_slice(src);
            Self {
                inline,
                overflow: None,
                _marker: PhantomData,
            }
        } else {
            Self {
                inline: [0u8; INLINE_PK_CAP],
                overflow: Some(Arc::from(src)),
                _marker: PhantomData,
            }
        }
    }

    /// Returns the raw canonical public-key bytes without decompressing or parsing.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.overflow
            .as_ref()
            .map_or_else(|| &self.inline[..P::SIZE], Arc::as_ref)
    }

    /// Acquires a lightweight resolver handle pointing directly at the typed
    /// sharded public-key cache so hot verification loops avoid per-transaction
    /// global registry lock lookups.
    #[inline]
    pub fn resolver() -> PublicKeyResolver<P> {
        PublicKeyResolver::new()
    }

    /// Resolves this raw key to a validated, parsed PublicKey using a bounded
    /// sharded cache (zero key decoding on repeated senders).
    #[inline]
    pub fn resolve(&self) -> Option<P> {
        Self::resolver().resolve(self)
    }
}

impl<P: PublicKey> Write for RawPublicKey<P> {
    #[inline]
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.as_bytes());
    }
}

impl<P: PublicKey> FixedSize for RawPublicKey<P> {
    const SIZE: usize = P::SIZE;
}

impl<P: PublicKey> Read for RawPublicKey<P> {
    type Cfg = ();

    #[inline]
    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        if buf.remaining() < P::SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        if P::SIZE <= INLINE_PK_CAP {
            let mut inline = [0u8; INLINE_PK_CAP];
            buf.copy_to_slice(&mut inline[..P::SIZE]);
            Ok(Self {
                inline,
                overflow: None,
                _marker: PhantomData,
            })
        } else {
            let mut v = vec![0u8; P::SIZE];
            buf.copy_to_slice(&mut v);
            Ok(Self {
                inline: [0u8; INLINE_PK_CAP],
                overflow: Some(Arc::from(v)),
                _marker: PhantomData,
            })
        }
    }
}

struct TypedPkCache<P: PublicKey> {
    shards: Vec<RwLock<AHashMap<[u8; 32], P>>>,
}

impl<P: PublicKey> TypedPkCache<P> {
    fn new() -> Self {
        Self {
            shards: (0..PK_CACHE_SHARDS)
                .map(|_| RwLock::new(AHashMap::new()))
                .collect(),
        }
    }
}

/// Reusable handle to the process-wide sharded PublicKey parse/decompression cache.
///
/// Works for any `P: PublicKey` width (e.g. 32-byte Ed25519 or 897-byte Falcon-512),
/// verifying full byte equality on hits whenever `P::SIZE != 32`.
pub struct PublicKeyResolver<P: PublicKey> {
    cache: &'static TypedPkCache<P>,
}

impl<P: PublicKey> Clone for PublicKeyResolver<P> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: PublicKey> Copy for PublicKeyResolver<P> {}

impl<P: PublicKey> PublicKeyResolver<P> {
    fn new() -> Self {
        static REGISTRY: OnceLock<RwLock<AHashMap<TypeId, &'static (dyn Any + Send + Sync)>>> =
            OnceLock::new();
        let reg = REGISTRY.get_or_init(|| RwLock::new(AHashMap::new()));
        let tid = TypeId::of::<P>();
        let existing = {
            let read = reg.read();
            read.get(&tid).copied()
        };
        let cache_ref = existing
            .unwrap_or_else(|| {
                let mut write = reg.write();
                *write.entry(tid).or_insert_with(|| {
                    let leaked: &'static TypedPkCache<P> =
                        Box::leak(Box::new(TypedPkCache::<P>::new()));
                    leaked as &'static (dyn Any + Send + Sync)
                })
            })
            .downcast_ref::<TypedPkCache<P>>()
            .expect("pk cache type mismatch");
        Self { cache: cache_ref }
    }

    #[inline]
    fn lookup_cached(&self, key: &[u8; 32], shard_idx: usize, full_bytes: &[u8]) -> Option<P> {
        let guard = self.cache.shards[shard_idx].read();
        let pk = guard.get(key)?;
        if P::SIZE == 32 || pk.as_ref() == full_bytes {
            Some(pk.clone())
        } else {
            None
        }
    }

    #[inline]
    fn insert_cached(&self, key: [u8; 32], shard_idx: usize, pk: &P) {
        let mut guard = self.cache.shards[shard_idx].write();
        if guard.len() >= pk_cache_max_per_shard::<P>() {
            guard.clear();
        }
        guard.insert(key, pk.clone());
    }

    /// Resolves raw public-key bytes to a validated, parsed PublicKey.
    #[inline]
    pub fn resolve(&self, raw: &RawPublicKey<P>) -> Option<P> {
        self.resolve_bytes(raw.as_bytes())
    }

    /// Resolves an exact-length canonical public-key byte slice using the cache.
    #[inline]
    pub fn resolve_bytes(&self, bytes: &[u8]) -> Option<P> {
        if bytes.len() != P::SIZE {
            return None;
        }
        let key = pk_cache_key(bytes);
        let shard_idx = pk_shard_index(&key);
        if let Some(pk) = self.lookup_cached(&key, shard_idx, bytes) {
            return Some(pk);
        }
        let decoded = P::decode(Copying(bytes)).ok()?;
        self.insert_cached(key, shard_idx, &decoded);
        Some(decoded)
    }

    /// Resolves a batch of raw public keys, failing fast if any key is invalid.
    ///
    /// Cache misses are deduplicated and decompressed in a single `P::read_vec` call
    /// so curve25519 keys use 8-lane AVX-512 batch decompression and large PQ keys
    /// parse each unique sender once per cache epoch.
    pub fn resolve_batch(&self, raws: &[&RawPublicKey<P>]) -> Option<Vec<P>> {
        if raws.is_empty() {
            return Some(Vec::new());
        }

        let mut out: Vec<Option<P>> = vec![None; raws.len()];
        let mut unique_misses: Vec<([u8; 32], usize, &[u8])> = Vec::new();
        let mut miss_index: AHashMap<&[u8], usize> = AHashMap::new();
        let mut miss_slots: Vec<(usize, usize)> = Vec::new();

        for (i, raw) in raws.iter().enumerate() {
            let bytes = raw.as_bytes();
            let key = pk_cache_key(bytes);
            let shard_idx = pk_shard_index(&key);
            if let Some(pk) = self.lookup_cached(&key, shard_idx, bytes) {
                out[i] = Some(pk);
                continue;
            }
            let u_idx = *miss_index.entry(bytes).or_insert_with(|| {
                let id = unique_misses.len();
                unique_misses.push((key, shard_idx, bytes));
                id
            });
            miss_slots.push((i, u_idx));
        }

        if !unique_misses.is_empty() {
            let mut buf = Vec::with_capacity(unique_misses.len() * P::SIZE);
            for &(_, _, bytes) in &unique_misses {
                buf.extend_from_slice(bytes);
            }
            let mut reader = Copying(buf.as_slice());
            let decoded = P::read_vec(&mut reader, unique_misses.len(), &()).ok()?;
            for (&(key, shard_idx, _), pk) in unique_misses.iter().zip(decoded.iter()) {
                self.insert_cached(key, shard_idx, pk);
            }
            for (slot_idx, u_idx) in miss_slots {
                out[slot_idx] = Some(decoded[u_idx].clone());
            }
        }

        out.into_iter().collect()
    }

    /// Resolves a batch of untrusted raw public keys, returning `None` only for
    /// individual invalid keys while still using batch decompression on the
    /// all-valid fast path.
    pub fn resolve_batch_lenient(&self, raws: &[&RawPublicKey<P>]) -> Vec<Option<P>> {
        if raws.is_empty() {
            return Vec::new();
        }

        let mut out: Vec<Option<P>> = vec![None; raws.len()];
        let mut unique_misses: Vec<([u8; 32], usize, &[u8])> = Vec::new();
        let mut miss_index: AHashMap<&[u8], usize> = AHashMap::new();
        let mut miss_slots: Vec<(usize, usize)> = Vec::new();

        for (i, raw) in raws.iter().enumerate() {
            let bytes = raw.as_bytes();
            let key = pk_cache_key(bytes);
            let shard_idx = pk_shard_index(&key);
            if let Some(pk) = self.lookup_cached(&key, shard_idx, bytes) {
                out[i] = Some(pk);
                continue;
            }
            let u_idx = *miss_index.entry(bytes).or_insert_with(|| {
                let id = unique_misses.len();
                unique_misses.push((key, shard_idx, bytes));
                id
            });
            miss_slots.push((i, u_idx));
        }

        if !unique_misses.is_empty() {
            let mut buf = Vec::with_capacity(unique_misses.len() * P::SIZE);
            for &(_, _, bytes) in &unique_misses {
                buf.extend_from_slice(bytes);
            }
            let mut reader = Copying(buf.as_slice());
            if let Ok(decoded) = P::read_vec(&mut reader, unique_misses.len(), &()) {
                for (&(key, shard_idx, _), pk) in unique_misses.iter().zip(decoded.iter()) {
                    self.insert_cached(key, shard_idx, pk);
                }
                for (slot_idx, u_idx) in miss_slots {
                    out[slot_idx] = Some(decoded[u_idx].clone());
                }
            } else {
                let mut per_miss: Vec<Option<P>> = Vec::with_capacity(unique_misses.len());
                for &(key, shard_idx, bytes) in &unique_misses {
                    if let Ok(pk) = P::decode(Copying(bytes)) {
                        self.insert_cached(key, shard_idx, &pk);
                        per_miss.push(Some(pk));
                    } else {
                        per_miss.push(None);
                    }
                }
                for (slot_idx, u_idx) in miss_slots {
                    out[slot_idx] = per_miss[u_idx].clone();
                }
            }
        }

        out
    }
}

const SENDER_REG_SHARDS: usize = 4096;
const SENDER_REG_MAX_PENDING_PER_SHARD: usize = 128;

#[inline]
fn addr_shard_index(addr: &Address) -> usize {
    let b = addr.as_slice();
    let lo = u16::from_le_bytes([b[0], b[1]]) as usize;
    let hi = u16::from_le_bytes([b[2], b[3]]) as usize;
    (lo ^ (hi >> 2)) & (SENDER_REG_SHARDS - 1)
}

struct SenderRegEntry<P: PublicKey> {
    pk: P,
    raw: RawPublicKey<P>,
    committed: bool,
}

/// Thread-safe, sharded registry mapping 20-byte sender addresses to parsed
/// public keys (and raw wire bytes for automatic fallback promotion).
///
/// Tracks two levels:
/// - **committed**: keys proven finalized in `CodeQmdb` (safe to accept
///   `TxSenderAuth::Registered` without querying QMDB).
/// - **pending**: keys seen in valid mempool ingress or unfinalized blocks
///   (usable for fast HTTP ingress signature verification, while consensus
///   proposal/verification still confirms on-chain registration via `CodeQmdb`).
pub struct SenderKeyRegistry<P: PublicKey> {
    shards: Vec<RwLock<AHashMap<Address, SenderRegEntry<P>>>>,
    has_committed: AtomicBool,
}

impl<P: PublicKey> Default for SenderKeyRegistry<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: PublicKey> SenderKeyRegistry<P> {
    /// Creates an empty sharded sender public-key registry.
    pub fn new() -> Self {
        Self {
            shards: (0..SENDER_REG_SHARDS)
                .map(|_| RwLock::new(AHashMap::new()))
                .collect(),
            has_committed: AtomicBool::new(false),
        }
    }

    /// Returns whether at least one sender key has been marked finalized on-chain.
    #[inline]
    pub fn has_committed(&self) -> bool {
        self.has_committed.load(Ordering::Acquire)
    }

    /// Records a verified sender key as pending (known to mempool/ingress, not
    /// necessarily finalized in `CodeQmdb` yet). Does not downgrade an already
    /// committed entry.
    pub fn insert_pending(&self, addr: Address, pk: P, raw: RawPublicKey<P>) {
        let mut shard = self.shards[addr_shard_index(&addr)].write();
        if let Some(existing) = shard.get(&addr)
            && existing.committed
        {
            return;
        }
        if shard.len() >= SENDER_REG_MAX_PENDING_PER_SHARD && !shard.contains_key(&addr) {
            shard.retain(|_, v| v.committed);
        }
        shard.insert(
            addr,
            SenderRegEntry {
                pk,
                raw,
                committed: false,
            },
        );
    }

    /// Batch-records pending sender keys (used after HTTP ingress batch verification).
    pub fn insert_pending_batch(
        &self,
        entries: impl IntoIterator<Item = (Address, P, RawPublicKey<P>)>,
    ) {
        for (addr, pk, raw) in entries {
            self.insert_pending(addr, pk, raw);
        }
    }

    /// Records a sender key as finalized in `CodeQmdb`.
    pub fn insert_committed(&self, addr: Address, pk: P, raw: RawPublicKey<P>) {
        let mut shard = self.shards[addr_shard_index(&addr)].write();
        shard.insert(
            addr,
            SenderRegEntry {
                pk,
                raw,
                committed: true,
            },
        );
        drop(shard);
        if !self.has_committed.load(Ordering::Relaxed) {
            self.has_committed.store(true, Ordering::Release);
        }
    }

    /// Promotes an already-known pending key to committed once a finalized block
    /// confirms its registration on-chain (e.g. after node restart/state sync).
    pub fn promote_to_committed(&self, addr: Address) {
        let mut shard = self.shards[addr_shard_index(&addr)].write();
        if let Some(entry) = shard.get_mut(&addr) {
            entry.committed = true;
            drop(shard);
            if !self.has_committed.load(Ordering::Relaxed) {
                self.has_committed.store(true, Ordering::Release);
            }
        }
    }

    /// Returns true iff `addr` is known to be finalized in `CodeQmdb`.
    #[inline]
    pub fn is_committed(&self, addr: &Address) -> bool {
        if !self.has_committed() {
            return false;
        }
        self.shards[addr_shard_index(addr)]
            .read()
            .get(addr)
            .is_some_and(|e| e.committed)
    }

    /// Looks up a finalized on-chain sender key.
    #[inline]
    pub fn get_committed(&self, addr: &Address) -> Option<P> {
        if !self.has_committed() {
            return None;
        }
        self.shards[addr_shard_index(addr)]
            .read()
            .get(addr)
            .and_then(|e| e.committed.then(|| e.pk.clone()))
    }

    /// Looks up a sender's parsed key from either committed or pending entries
    /// (used for mempool ingress verification).
    #[inline]
    pub fn get_any(&self, addr: &Address) -> Option<P> {
        self.shards[addr_shard_index(addr)]
            .read()
            .get(addr)
            .map(|e| e.pk.clone())
    }

    /// Looks up a sender's canonical raw wire key bytes for fallback promotion.
    #[inline]
    pub fn get_raw(&self, addr: &Address) -> Option<RawPublicKey<P>> {
        self.shards[addr_shard_index(addr)]
            .read()
            .get(addr)
            .map(|e| e.raw.clone())
    }
}

/// Custom transaction type byte carrying an inline full public key (`0x7e`).
pub const TX_TYPE_BYTE: u8 = 0x7e;

/// Compact custom transaction type byte referencing a previously registered
/// on-chain public key by its 20-byte sender address (`0x7f`).
pub const TX_TYPE_REGISTERED_BYTE: u8 = 0x7f;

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

/// Unsigned transaction payload for the single custom transaction type.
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

    /// Signs this transaction with `signer` under hasher `H`, embedding the full
    /// public key on wire (`TX_TYPE_BYTE = 0x7e`).
    pub fn sign<H: Hasher, S: Signer>(self, signer: &S) -> SignedTx<S::PublicKey> {
        let digest = self.signing_digest::<H>();
        let signature = signer.sign(TX_NAMESPACE, digest.as_ref());
        SignedTx {
            tx: self,
            auth: TxSenderAuth::PublicKey(RawPublicKey::from_public_key(&signer.public_key())),
            signature,
        }
    }

    /// Signs this transaction with `signer` under hasher `H`, emitting the compact
    /// registered-sender encoding (`TX_TYPE_REGISTERED_BYTE = 0x7f`) that carries
    /// only the 20-byte sender address instead of repeating a large PQ public key.
    pub fn sign_registered<H: Hasher, S: Signer>(self, signer: &S) -> SignedTx<S::PublicKey> {
        let digest = self.signing_digest::<H>();
        let signature = signer.sign(TX_NAMESPACE, digest.as_ref());
        let addr = crate::types::derive_address::<H, _>(&signer.public_key());
        SignedTx {
            tx: self,
            auth: TxSenderAuth::Registered(addr),
            signature,
        }
    }

    #[inline]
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

/// Sender authentication payload carried on wire by a [`SignedTx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxSenderAuth<P: PublicKey> {
    /// Full canonical raw public-key bytes (`TX_TYPE_BYTE = 0x7e`).
    /// First inclusion registers the key in `CodeQmdb` for future compact txs.
    PublicKey(RawPublicKey<P>),
    /// 20-byte sender address referencing a public key already registered in
    /// `CodeQmdb` or by an earlier `PublicKey` tx in the same block
    /// (`TX_TYPE_REGISTERED_BYTE = 0x7f`).
    Registered(Address),
}

impl<P: PublicKey> TxSenderAuth<P> {
    #[inline]
    pub const fn tx_type(&self) -> u8 {
        match self {
            Self::PublicKey(_) => TX_TYPE_BYTE,
            Self::Registered(_) => TX_TYPE_REGISTERED_BYTE,
        }
    }

    #[inline]
    pub const fn encode_size(&self) -> usize {
        match self {
            Self::PublicKey(_) => RawPublicKey::<P>::SIZE,
            Self::Registered(_) => 20,
        }
    }

    #[inline]
    pub fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::PublicKey(pk) => pk.write(buf),
            Self::Registered(addr) => buf.put_slice(addr.as_slice()),
        }
    }
}

/// Signed custom transaction generic over Commonware [`PublicKey`] (and its
/// associated [`Signature`](commonware_cryptography::Signature)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx<P: PublicKey> {
    /// Unsigned transaction body.
    pub tx: UnsignedTx,
    /// Inline full public key (`0x7e`) or registered 20-byte sender address (`0x7f`).
    pub auth: TxSenderAuth<P>,
    /// Cryptographic signature over `TX_NAMESPACE` and `tx.signing_digest::<H>()`.
    pub signature: P::Signature,
}

impl<P: PublicKey> SignedTx<P> {
    /// Returns the inline raw public key if this transaction carries one (`0x7e`).
    #[inline]
    pub const fn raw_public_key(&self) -> Option<&RawPublicKey<P>> {
        match &self.auth {
            TxSenderAuth::PublicKey(pk) => Some(pk),
            TxSenderAuth::Registered(_) => None,
        }
    }

    /// Derives the sender's 20-byte EVM address under hasher `H`.
    #[inline]
    pub fn sender<H: Hasher>(&self) -> Address {
        match &self.auth {
            TxSenderAuth::PublicKey(pk) => {
                let digest = H::hash(&[pk.as_bytes()]);
                let bytes = digest.as_ref();
                Address::from_slice(&bytes[bytes.len() - 20..])
            }
            TxSenderAuth::Registered(addr) => *addr,
        }
    }

    /// Computes the transaction hash under hasher `H`.
    pub fn hash<H: Hasher>(&self) -> H::Digest {
        H::hash(&[&self.encode()])
    }

    /// Verifies an inline-public-key transaction signature under hasher `H`.
    /// Returns `false` for `Registered` transactions (which require an external key lookup).
    pub fn verify_signature<H: Hasher>(&self) -> bool {
        let Some(pk) = self.raw_public_key().and_then(RawPublicKey::resolve) else {
            return false;
        };
        let digest = self.tx.signing_digest::<H>();
        pk.verify(TX_NAMESPACE, digest.as_ref(), &self.signature)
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
        if matches!(self.auth, TxSenderAuth::Registered(_)) {
            scratch[0] = TX_TYPE_REGISTERED_BYTE;
        }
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

    /// Verifies an inline-public-key transaction and returns a [`VerifiedTx`].
    pub fn verify<H: Hasher>(self) -> Option<VerifiedTx<H, P>> {
        let pk = self.raw_public_key()?.resolve()?;
        let mut scratch = Vec::with_capacity(self.encode_size());
        let (digest, hash, _) = self.signing_digest_and_hash::<H>(&mut scratch);
        if !pk.verify(TX_NAMESPACE, digest.as_ref(), &self.signature) {
            return None;
        }
        let sender = self.sender::<H>();
        Some(VerifiedTx {
            signed: self,
            sender,
            hash,
            _hasher: PhantomData,
        })
    }

    /// Promotes a `Registered` transaction into a self-contained `PublicKey`
    /// transaction without re-signing (valid because both wire formats sign the
    /// exact same canonical `UnsignedTx` digest).
    pub fn promote_with_public_key(&self, raw_pk: RawPublicKey<P>) -> Self {
        Self {
            tx: self.tx.clone(),
            auth: TxSenderAuth::PublicKey(raw_pk),
            signature: self.signature.clone(),
        }
    }
}

impl<P: PublicKey> Typed2718 for SignedTx<P> {
    fn ty(&self) -> u8 {
        self.auth.tx_type()
    }
}

impl<P: PublicKey> Write for SignedTx<P> {
    fn write(&self, buf: &mut impl BufMut) {
        self.tx.write_with_type(self.auth.tx_type(), buf);
        self.auth.write(buf);
        self.signature.write(buf);
    }
}

impl<P: PublicKey> EncodeSize for SignedTx<P> {
    fn encode_size(&self) -> usize {
        self.tx.encode_size() + self.auth.encode_size() + self.signature.encode_size()
    }
}

impl<P: PublicKey> Read for SignedTx<P> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let ty = u8::read(buf)?;
        match ty {
            TX_TYPE_BYTE => {
                let tx = UnsignedTx::read_body(buf)?;
                let public_key = RawPublicKey::<P>::read(buf)?;
                let signature = P::Signature::read(buf)?;
                Ok(Self {
                    tx,
                    auth: TxSenderAuth::PublicKey(public_key),
                    signature,
                })
            }
            TX_TYPE_REGISTERED_BYTE => {
                let tx = UnsignedTx::read_body(buf)?;
                let addr = Address::from(<[u8; 20]>::read(buf)?);
                let signature = P::Signature::read(buf)?;
                Ok(Self {
                    tx,
                    auth: TxSenderAuth::Registered(addr),
                    signature,
                })
            }
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

/// A signed transaction whose signature has been verified, paired with its
/// derived sender address and transaction digest.
pub struct VerifiedTx<H: Hasher, P: PublicKey> {
    /// Verified signed transaction.
    pub signed: SignedTx<P>,
    /// Derived 20-byte EVM sender address.
    pub sender: Address,
    /// Transaction digest under `H`.
    pub hash: H::Digest,
    _hasher: PhantomData<H>,
}

impl<H: Hasher, P: PublicKey> Clone for VerifiedTx<H, P> {
    fn clone(&self) -> Self {
        Self {
            signed: self.signed.clone(),
            sender: self.sender,
            hash: self.hash,
            _hasher: PhantomData,
        }
    }
}

impl<H: Hasher, P: PublicKey> PartialEq for VerifiedTx<H, P> {
    fn eq(&self, other: &Self) -> bool {
        self.signed == other.signed && self.sender == other.sender && self.hash == other.hash
    }
}

impl<H: Hasher, P: PublicKey> Eq for VerifiedTx<H, P> {}

impl<H: Hasher, P: PublicKey> std::fmt::Debug for VerifiedTx<H, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedTx")
            .field("sender", &self.sender)
            .field("hash", &self.hash)
            .field("nonce", &self.signed.tx.nonce)
            .finish()
    }
}

impl<H: Hasher, P: PublicKey> VerifiedTx<H, P> {
    /// Constructs a [`VerifiedTx`] without re-verifying the signature.
    ///
    /// Intended for finalized block replay where consensus has already
    /// verified every transaction signature.
    pub fn new_unchecked(signed: SignedTx<P>) -> Self {
        let sender = signed.sender::<H>();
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
    pub const fn from_parts(signed: SignedTx<P>, sender: Address, hash: H::Digest) -> Self {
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

impl<H: Hasher, P: PublicKey> AsRef<Self> for VerifiedTx<H, P> {
    #[inline]
    fn as_ref(&self) -> &Self {
        self
    }
}

impl<H: Hasher, P: PublicKey> Typed2718 for VerifiedTx<H, P> {
    fn ty(&self) -> u8 {
        TX_TYPE_BYTE
    }
}

/// Zero-copy borrowed view of a verified transaction inside a block slice.
///
/// Eliminates cloning thousands of SignedTx records during follower block
/// verification.
pub struct VerifiedTxRef<'a, H: Hasher, P: PublicKey> {
    /// Borrowed signed transaction from the candidate or finalized block.
    pub signed: &'a SignedTx<P>,
    /// Verified sender address.
    pub sender: Address,
    /// Precomputed transaction digest.
    pub hash: H::Digest,
}

impl<H: Hasher, P: PublicKey> Clone for VerifiedTxRef<'_, H, P> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<H: Hasher, P: PublicKey> Copy for VerifiedTxRef<'_, H, P> {}

impl<'a, H: Hasher, P: PublicKey> VerifiedTxRef<'a, H, P> {
    /// Constructs a borrowed verified view from precomputed metadata.
    #[inline]
    pub const fn new(signed: &'a SignedTx<P>, sender: Address, hash: H::Digest) -> Self {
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
    hasher.update(&(hashes.len() as u64).to_be_bytes());
    for digest in hashes {
        hasher.update(digest.as_ref());
    }
    hasher.finalize().1
}

/// Computes a deterministic commitment over an ordered slice of transactions.
pub fn txs_root<H: Hasher, P: PublicKey>(txs: &[SignedTx<P>]) -> H::Digest {
    txs_root_from_hashes::<H>(txs.iter().map(SignedTx::hash::<H>))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::derive_address;
    use commonware_cryptography::{Blake3, Sha256, ed25519, secp256r1};

    fn sample_tx() -> UnsignedTx {
        UnsignedTx {
            chain_id: 13370,
            nonce: 7,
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
    fn signed_tx_roundtrip_and_verification_ed25519_sha256() {
        let signer = ed25519::PrivateKey::from_seed(7);
        let signed = sample_tx().sign::<Sha256, _>(&signer);
        let encoded = signed.encode();
        let decoded = SignedTx::<ed25519::PublicKey>::decode(encoded).expect("decode tx");
        assert_eq!(decoded, signed);
        assert!(decoded.verify_signature::<Sha256>());
        assert!(!decoded.verify_signature::<Blake3>());

        let mut tampered = decoded;
        tampered.tx.nonce += 1;
        assert!(!tampered.verify_signature::<Sha256>());
    }

    #[test]
    fn signed_tx_roundtrip_and_verification_secp256r1_blake3() {
        let signer = secp256r1::standard::PrivateKey::from_seed(9);
        let signed = sample_tx().sign::<Blake3, _>(&signer);
        let encoded = signed.encode();
        let decoded =
            SignedTx::<secp256r1::standard::PublicKey>::decode(encoded).expect("decode tx");
        assert_eq!(decoded, signed);
        let verified = decoded.verify::<Blake3>().expect("valid secp256r1 sig");
        assert_eq!(
            verified.sender,
            derive_address::<Blake3, _>(&signer.public_key())
        );
    }

    #[test]
    fn signed_tx_roundtrip_and_verification_falcon512_sha256() {
        use commonware_cryptography::falcon::{self, Falcon512};

        let mut seed = [0u8; 32];
        seed[0] = 42;
        let signer = falcon::PrivateKey::<Falcon512>::decode(Copying(seed.as_slice()))
            .expect("decode falcon seed");
        let signed = sample_tx().sign::<Sha256, _>(&signer);
        let encoded = signed.encode();
        let decoded =
            SignedTx::<falcon::PublicKey<Falcon512>>::decode(encoded).expect("decode falcon tx");
        assert_eq!(decoded, signed);
        let verified = decoded.verify::<Sha256>().expect("valid falcon-512 sig");
        assert_eq!(
            verified.sender,
            derive_address::<Sha256, _>(&signer.public_key())
        );
    }

    #[test]
    fn rejects_wrong_tx_type_byte() {
        let signer = ed25519::PrivateKey::from_seed(1);
        let mut raw = sample_tx().sign::<Sha256, _>(&signer).encode().to_vec();
        raw[0] = 0x02;
        assert!(
            SignedTx::<ed25519::PublicKey>::decode(commonware_codec::Copying(raw.as_slice()))
                .is_err()
        );
    }

    #[test]
    fn rejects_invalid_ed25519_public_key_bytes_on_verify() {
        // 32 bytes that do not decompress to a valid Edwards25519 point (y = 2 has no square root).
        let mut bad_pk_bytes = [0u8; 32];
        bad_pk_bytes[0] = 2;
        assert!(ed25519::PublicKey::decode(Copying(bad_pk_bytes.as_slice())).is_err());

        let signer = ed25519::PrivateKey::from_seed(11);
        let mut signed = sample_tx().sign::<Sha256, _>(&signer);
        signed.auth = TxSenderAuth::PublicKey(RawPublicKey::from_slice(&bad_pk_bytes));

        let encoded = signed.encode();
        let decoded = SignedTx::<ed25519::PublicKey>::decode(encoded).expect("raw decode succeeds");
        assert!(decoded.raw_public_key().unwrap().resolve().is_none());
        assert!(!decoded.verify_signature::<Sha256>());
        assert!(decoded.verify::<Sha256>().is_none());
    }

    #[test]
    fn registered_falcon512_tx_roundtrip_size_and_resolver_cache() {
        use commonware_cryptography::falcon::{self, Falcon512};

        let mut seed = [0u8; 32];
        seed[0] = 77;
        let signer = falcon::PrivateKey::<Falcon512>::decode(Copying(seed.as_slice()))
            .expect("decode falcon seed");
        let full = sample_tx().sign::<Sha256, _>(&signer);
        let reg = sample_tx().sign_registered::<Sha256, _>(&signer);

        assert_eq!(full.ty(), TX_TYPE_BYTE);
        assert_eq!(reg.ty(), TX_TYPE_REGISTERED_BYTE);
        assert_eq!(full.sender::<Sha256>(), reg.sender::<Sha256>());
        assert_eq!(full.encode().len() - reg.encode().len(), 897 - 20);

        let decoded_reg =
            SignedTx::<falcon::PublicKey<Falcon512>>::decode(reg.encode()).expect("decode reg");
        assert_eq!(decoded_reg, reg);

        // Promoting Registered -> PublicKey preserves signature validity without re-signing.
        let promoted = decoded_reg
            .promote_with_public_key(RawPublicKey::from_public_key(&signer.public_key()));
        assert_eq!(promoted, full);
        assert!(promoted.verify_signature::<Sha256>());

        // PublicKeyResolver caches 897-byte Falcon-512 keys and rejects corrupted bytes.
        let resolver = RawPublicKey::<falcon::PublicKey<Falcon512>>::resolver();
        let raw_pk = RawPublicKey::from_public_key(&signer.public_key());
        let first = resolver.resolve(&raw_pk).expect("first decode");
        let second = resolver.resolve(&raw_pk).expect("cache hit");
        assert_eq!(first, second);
        let batch = resolver
            .resolve_batch(&[&raw_pk, &raw_pk])
            .expect("batch hit");
        assert_eq!(batch.len(), 2);

        let mut bad_bytes = raw_pk.as_bytes().to_vec();
        bad_bytes[0] = 0xff;
        let bad_raw = RawPublicKey::<falcon::PublicKey<Falcon512>>::from_slice(&bad_bytes);
        assert!(resolver.resolve(&bad_raw).is_none());
    }

    #[test]
    fn compact_tx_codec_roundtrip_and_size_savings() {
        let signer = ed25519::PrivateKey::from_seed(42);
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
        let eoa_signed = eoa.clone().sign::<Sha256, _>(&signer);
        let eoa_encoded = eoa_signed.encode();
        assert_eq!(eoa_encoded.len(), eoa_signed.encode_size());
        assert!(
            eoa.encode().len() <= 55,
            "EOA UnsignedTx should fit in one 64-byte SHA-256 block, got {}",
            eoa.encode().len()
        );
        assert!(
            eoa_encoded.len() <= 152,
            "compact EOA SignedTx should be <=152B, got {}",
            eoa_encoded.len()
        );
        assert_eq!(
            SignedTx::<ed25519::PublicKey>::decode(eoa_encoded).unwrap(),
            eoa_signed
        );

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

    #[test]
    fn public_key_resolver_batch_handles_valid_and_invalid_keys() {
        let signers: Vec<_> = (100..112).map(ed25519::PrivateKey::from_seed).collect();
        let raws: Vec<RawPublicKey<ed25519::PublicKey>> = signers
            .iter()
            .map(|s| RawPublicKey::from_public_key(&s.public_key()))
            .collect();
        let refs: Vec<&RawPublicKey<ed25519::PublicKey>> = raws.iter().collect();
        let resolver = RawPublicKey::<ed25519::PublicKey>::resolver();

        let resolved = resolver.resolve_batch(&refs).expect("all valid");
        assert_eq!(resolved.len(), signers.len());
        for (pk, signer) in resolved.iter().zip(signers.iter()) {
            assert_eq!(pk, &signer.public_key());
        }

        let mut bad_bytes = [0u8; 32];
        bad_bytes[0] = 2;
        let bad_raw = RawPublicKey::<ed25519::PublicKey>::from_slice(&bad_bytes);
        let mixed = vec![&raws[0], &bad_raw, &raws[1]];
        assert!(resolver.resolve_batch(&mixed).is_none());
        let lenient = resolver.resolve_batch_lenient(&mixed);
        assert_eq!(lenient[0].as_ref(), Some(&signers[0].public_key()));
        assert!(lenient[1].is_none());
        assert_eq!(lenient[2].as_ref(), Some(&signers[1].public_key()));
    }
}

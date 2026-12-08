//! Vinaigrette post-quantum threshold certificate scheme implementation.
//!
//! This module implements Commonware's [`Scheme`],
//! [`Verifier`](crate::certificate::Verifier),
//! [`PresignedScheme`](crate::certificate::PresignedScheme), and
//! [`MacScheme`](crate::certificate::MacScheme) traits on top of Vinaigrette over UOV:
//!
//! - **Constant-size post-quantum certificates**: Recovered certificates are standard Classic UOV
//!   signatures (`209 B` for the default `UovIII` NIST Level 3, `135 B` for `UovIp` NIST Level 1),
//!   independent of committee size.
//! - **Arbitrary `t`-of-`n` online quorums**: Offline preprocessing produces `(t, n)`
//!   Shamir-shared presignatures over `GF(256)`, so any `t` online validators can assemble
//!   a valid certificate even when up to `n - t` validators are offline or Byzantine.
//! - **Fast optimistic assembly with local MAC blame**: [`Scheme::optimistic_assemble`]
//!   interpolates the `t` partial shares and verifies the single standard UOV certificate
//!   directly (skipping per-attestation checks on the happy path). On failure, fallback
//!   verification checks each pending signer's per-verifier Carter-Wegman linear MAC tag
//!   locally in microseconds to pinpoint and report the exact malicious signer(s).
//! - **Column-sliced per-verifier MAC tags and write-once safety**: Each verifier checks
//!   only its own tag (`8 B` `Compact64` default, `16 B` `Full` for standalone `N3f1`, or
//!   `4 B` `Short` for `N5f1`) and records verdicts in a write-once check map per `(slot, signer)`,
//!   bounding any Byzantine signer to at most one guess per slot. Single-use signing slots
//!   cache identical replays and reject conflicting subjects.
//! - **Non-attributable**: Individual partial shares cannot be used as third-party fault
//!   evidence. Authenticated peer connections allow local blame and blocking.

#[cfg(feature = "mocks")]
pub mod mocks;

use crate::{
    PublicKey,
    certificate::{
        AssemblyError, Attestation, Namespace, Scheme, Signers, SlottedSubject, Subject,
        Verification,
    },
    vinaigrette::{
        ExpandedPublicKey, MacTag, MacTagConfig, Params, ShamirPresignatureShare, VerifierMacKey,
        combine_shamir_partials, combine_shamir_partials_with_blame, partial_sign_shamir_raw,
        verify_partial_mac_raw,
    },
};
use bytes::{Buf as _, BufMut, Bytes};
use commonware_codec::{
    Buf, Copying, Encode, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults, Participant,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    sync::Mutex,
    union_unique,
};
use core::{
    fmt::{self, Debug},
    hash::{Hash, Hasher},
    marker::PhantomData,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroize;

/// Fixed-size `(t, n)` Shamir partial signature share emitted by one committee member
/// for a Vinaigrette presignature slot.
///
/// Layout: `s_share_gf256[0..P::N] || salt[0..P::SALT_BYTES]`.
/// Size is constant for a given UOV parameter set (`135 B` for UOV-Ip, `209 B` for UOV-III),
/// independent of committee size `n`.
#[derive(Clone)]
pub struct PartialSignature<P: Params> {
    bytes: Bytes,
    _marker: PhantomData<P>,
}

impl<P: Params> PartialSignature<P> {
    /// Constructs a partial signature from a `P::N`-byte `GF(256)` share and
    /// `P::SALT_BYTES`-byte salt.
    pub fn from_parts(s_share_gf256: &[u8], salt: &[u8]) -> Option<Self> {
        if s_share_gf256.len() != P::N || salt.len() != P::SALT_BYTES {
            return None;
        }
        let mut buf = Vec::with_capacity(Self::SIZE);
        buf.extend_from_slice(s_share_gf256);
        buf.extend_from_slice(salt);
        Some(Self {
            bytes: Bytes::from(buf),
            _marker: PhantomData,
        })
    }

    /// Returns the raw `GF(256)^n` partial signature share bytes.
    #[inline]
    pub fn s_share(&self) -> &[u8] {
        &self.bytes[..P::N]
    }

    /// Returns the explicit UOV salt bytes.
    #[inline]
    pub fn salt(&self) -> &[u8] {
        &self.bytes[P::N..]
    }

    /// Returns the full encoded bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl<P: Params> Debug for PartialSignature<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartialSignature")
            .field("param", &P::NAME)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl<P: Params> PartialEq for PartialSignature<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<P: Params> Eq for PartialSignature<P> {}

impl<P: Params> Hash for PartialSignature<P> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl<P: Params> FixedSize for PartialSignature<P> {
    const SIZE: usize = P::N + P::SALT_BYTES;
}

impl<P: Params> Write for PartialSignature<P> {
    fn write(&self, writer: &mut impl BufMut) {
        writer.put_slice(&self.bytes);
    }
}

impl<P: Params> Read for PartialSignature<P> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if reader.remaining() < Self::SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        let bytes = reader.copy_to_bytes(Self::SIZE);
        Ok(Self {
            bytes,
            _marker: PhantomData,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<P: Params> arbitrary::Arbitrary<'_> for PartialSignature<P> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let bytes = Bytes::copy_from_slice(u.bytes(Self::SIZE)?);
        Ok(Self {
            bytes,
            _marker: PhantomData,
        })
    }
}

/// Recovered constant-size Vinaigrette threshold certificate (a standard UOV signature).
///
/// Size is `P::SIG_BYTES` (`135 B` for UOV-Ip, `209 B` for UOV-III), independent of
/// committee size `n`, and verifiable using standard single-party UOV verification.
#[derive(Clone)]
pub struct Certificate<P: Params> {
    bytes: Bytes,
    _marker: PhantomData<P>,
}

impl<P: Params> Certificate<P> {
    /// Wraps raw UOV signature bytes of length `P::SIG_BYTES`.
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Option<Self> {
        let bytes = bytes.into();
        if bytes.len() != Self::SIZE {
            return None;
        }
        Some(Self {
            bytes,
            _marker: PhantomData,
        })
    }

    /// Returns the underlying standard UOV signature bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl<P: Params> Debug for Certificate<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("param", &P::NAME)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl<P: Params> PartialEq for Certificate<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<P: Params> Eq for Certificate<P> {}

impl<P: Params> Hash for Certificate<P> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl<P: Params> FixedSize for Certificate<P> {
    const SIZE: usize = P::SIG_BYTES;
}

impl<P: Params> Write for Certificate<P> {
    fn write(&self, writer: &mut impl BufMut) {
        writer.put_slice(&self.bytes);
    }
}

impl<P: Params> Read for Certificate<P> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if reader.remaining() < Self::SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        let bytes = reader.copy_to_bytes(Self::SIZE);
        Ok(Self {
            bytes,
            _marker: PhantomData,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<P: Params> arbitrary::Arbitrary<'_> for Certificate<P> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let bytes = Bytes::copy_from_slice(u.bytes(Self::SIZE)?);
        Ok(Self {
            bytes,
            _marker: PhantomData,
        })
    }
}

/// Verifier-only per-slot metadata retained after a signer consumes its secret share.
struct VerifierSlotMaterial {
    /// Polynomial signing threshold `t_poly = (n + f) / 2 + 1` (`2f + 1` for `N3f1`,
    /// `3f + 1` for `N5f1`) enforcing quorum-intersection safety `2 * (t_poly - f) > n - f`.
    poly_threshold: usize,
    salt: Vec<u8>,
    pad_seeds: Vec<[u8; 16]>,
}

impl Drop for VerifierSlotMaterial {
    fn drop(&mut self) {
        for seed in &mut self.pad_seeds {
            seed.zeroize();
        }
    }
}

/// Write-once record of a locally signed slot, enabling deterministic replay while
/// forbidding presignature reuse on a conflicting subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSlotRecord<P: Params> {
    /// BLAKE3 domain-separated digest of the signed namespaced subject payload.
    pub payload_digest: [u8; 32],
    /// Emitted Shamir partial signature share for this slot.
    pub partial: PartialSignature<P>,
    /// Per-verifier Carter-Wegman MAC tag row produced alongside `partial`.
    pub tag_row: Vec<MacTag>,
}

impl<P: Params> Write for SignedSlotRecord<P> {
    fn write(&self, writer: &mut impl BufMut) {
        writer.put_slice(&self.payload_digest);
        self.partial.write(writer);
        let count = u16::try_from(self.tag_row.len()).expect("tag row fits in u16");
        writer.put_u16_le(count);
        for tag in &self.tag_row {
            tag.write(writer);
        }
    }
}

impl<P: Params> EncodeSize for SignedSlotRecord<P> {
    fn encode_size(&self) -> usize {
        32 + PartialSignature::<P>::SIZE
            + 2
            + self
                .tag_row
                .iter()
                .map(EncodeSize::encode_size)
                .sum::<usize>()
    }
}

impl<P: Params> Read for SignedSlotRecord<P> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if reader.remaining() < 32 {
            return Err(CodecError::EndOfBuffer);
        }
        let mut payload_digest = [0u8; 32];
        reader.copy_to_slice(&mut payload_digest);
        let partial = PartialSignature::<P>::read(reader)?;
        if reader.remaining() < 2 {
            return Err(CodecError::EndOfBuffer);
        }
        let count = reader.get_u16_le() as usize;
        if count > 255 {
            return Err(CodecError::Invalid(
                "SignedSlotRecord",
                "tag_row exceeds 255",
            ));
        }
        let mut tag_row = Vec::with_capacity(count);
        for _ in 0..count {
            tag_row.push(MacTag::read(reader)?);
        }
        Ok(Self {
            payload_digest,
            partial,
            tag_row,
        })
    }
}

/// Recovered durable slot-burn state loaded from a [`SlotStore`] on startup.
#[derive(Clone, Debug)]
pub struct PersistedSlotState<P: Params, Slot: Ord> {
    /// Highest pruned minimum slot watermark; slots strictly less than this are rejected.
    pub min_slot: Option<Slot>,
    /// Previously signed slots retained for idempotent replay and conflict rejection.
    pub signed: BTreeMap<Slot, SignedSlotRecord<P>>,
}

impl<P: Params, Slot: Ord> Default for PersistedSlotState<P, Slot> {
    fn default() -> Self {
        Self {
            min_slot: None,
            signed: BTreeMap::new(),
        }
    }
}

/// Durable persistence boundary for burning single-use Vinaigrette presignature slots.
///
/// Reusing a UOV presignature on two distinct messages breaks secret-key security.
/// Production deployments must supply a durable implementation (such as [`FileSlotStore`])
/// so consumed slots and pruned watermarks survive process crashes and restarts.
///
/// Implementations must flush/fsync inside [`Self::persist_signed`] before returning `Ok(())`.
/// If [`Self::persist_signed`] returns `Err`, signing fails closed and emits no partial share.
pub trait SlotStore<P: Params, Slot: Ord>: Send + Sync + 'static {
    /// Persistence error type.
    type Error: Debug + Send + Sync + 'static;

    /// Loads previously persisted watermarks and consumed slots on startup.
    fn load(&self) -> Result<PersistedSlotState<P, Slot>, Self::Error>;

    /// Durably records that `slot` has been consumed with `record` before emitting a share.
    fn persist_signed(&self, slot: &Slot, record: &SignedSlotRecord<P>) -> Result<(), Self::Error>;

    /// Durably advances the pruned `min_slot` watermark and reclaims entries `< min_slot`.
    fn persist_min_slot(&self, min_slot: &Slot) -> Result<(), Self::Error>;
}

/// In-memory no-op [`SlotStore`] for ephemeral tests and simulations.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemorySlotStore;

impl<P: Params, Slot: Ord + Send + Sync + 'static> SlotStore<P, Slot> for MemorySlotStore {
    type Error = core::convert::Infallible;

    fn load(&self) -> Result<PersistedSlotState<P, Slot>, Self::Error> {
        Ok(PersistedSlotState::default())
    }

    fn persist_signed(
        &self,
        _slot: &Slot,
        _record: &SignedSlotRecord<P>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn persist_min_slot(&self, _min_slot: &Slot) -> Result<(), Self::Error> {
        Ok(())
    }
}

const SLOT_WAL_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_SLOT_WAL_V1";
const WAL_RECORD_SIGNED: u8 = 1;
const WAL_RECORD_MIN_SLOT: u8 = 2;
const WAL_COMPACT_THRESHOLD: usize = 128;

struct WalHandle<P: Params, Slot: Ord> {
    file: File,
    state: PersistedSlotState<P, Slot>,
    records_since_compact: usize,
}

/// Crash-safe append-only WAL [`SlotStore`] backed by a local file with `sync_data()`.
///
/// Each record is framed with a length prefix and a 32-byte domain-separated BLAKE3
/// checksum. On startup, [`Self::load`] replays all valid records and stops cleanly at any
/// torn trailing record left by a mid-write crash. Pruning periodically compacts the WAL
/// atomically via a synced temporary file and rename.
pub struct FileSlotStore<P, Slot>
where
    P: Params,
    Slot: Clone + Debug + Ord + Write + Read<Cfg = ()> + EncodeSize + Send + Sync + 'static,
{
    path: PathBuf,
    inner: Mutex<WalHandle<P, Slot>>,
}

impl<P, Slot> Debug for FileSlotStore<P, Slot>
where
    P: Params,
    Slot: Clone + Debug + Ord + Write + Read<Cfg = ()> + EncodeSize + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSlotStore")
            .field("param", &P::NAME)
            .field("path", &self.path)
            .finish()
    }
}

fn wal_record_checksum(kind: u8, payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SLOT_WAL_DOMAIN);
    hasher.update(&[kind]);
    hasher.update(&(payload.len() as u32).to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn encode_wal_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let checksum = wal_record_checksum(kind, payload);
    let mut frame = Vec::with_capacity(1 + 4 + payload.len() + 32);
    frame.push(kind);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&checksum);
    frame
}

impl<P, Slot> FileSlotStore<P, Slot>
where
    P: Params,
    Slot: Clone + Debug + Ord + Write + Read<Cfg = ()> + EncodeSize + Send + Sync + 'static,
{
    /// Opens or creates a crash-safe WAL slot store at `path`, replaying existing valid
    /// records and truncating any torn trailing record from a prior crash.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut raw = Vec::new();
        if path.exists() {
            let mut reader = File::open(&path)?;
            reader.read_to_end(&mut raw)?;
        }

        // Upper bound covering SignedSlotRecord (32 B digest + PartialSignature + 2 B count +
        // up to 255 * 17 B Full MacTags) plus generous Slot framing headroom.
        let max_wal_payload_len: usize = 32 + PartialSignature::<P>::SIZE + 2 + 255 * 17 + 256;
        let mut state = PersistedSlotState::<P, Slot>::default();
        let mut cursor = 0usize;
        let mut records = 0usize;
        while cursor + 5 <= raw.len() {
            let kind = raw[cursor];
            let payload_len =
                u32::from_le_bytes(raw[cursor + 1..cursor + 5].try_into().unwrap()) as usize;
            if payload_len > max_wal_payload_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt WAL record payload length",
                ));
            }
            let end = match cursor
                .checked_add(5)
                .and_then(|v| v.checked_add(payload_len))
                .and_then(|v| v.checked_add(32))
            {
                Some(e) if e <= raw.len() => e,
                _ => {
                    // Only a torn trailing frame at EOF may be truncated; if more than one
                    // maximum frame remains, fail closed instead of silently discarding records.
                    if raw.len() - cursor > 5 + max_wal_payload_len + 32 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated or corrupt WAL frame before end of file",
                        ));
                    }
                    break;
                }
            };
            let payload = &raw[cursor + 5..cursor + 5 + payload_len];
            let expected_sum = &raw[cursor + 5 + payload_len..end];
            if wal_record_checksum(kind, payload).as_slice() != expected_sum {
                // Fail closed on mid-file corruption rather than silently truncating later
                // burned-slot records (only a torn final frame at EOF may be truncated).
                if end < raw.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt WAL record before end of file",
                    ));
                }
                break;
            }
            let mut buf = Copying(payload);
            let parsed = match kind {
                WAL_RECORD_SIGNED => Slot::read(&mut buf)
                    .ok()
                    .and_then(|slot| {
                        SignedSlotRecord::<P>::read(&mut buf)
                            .ok()
                            .map(|r| (slot, r))
                    })
                    .filter(|_| buf.remaining() == 0)
                    .map(|(slot, rec)| {
                        if state.min_slot.as_ref().is_none_or(|min| &slot >= min) {
                            state.signed.entry(slot).or_insert(rec);
                        }
                    }),
                WAL_RECORD_MIN_SLOT => Slot::read(&mut buf)
                    .ok()
                    .filter(|_| buf.remaining() == 0)
                    .map(|min_slot| {
                        if state.min_slot.as_ref().is_none_or(|cur| &min_slot > cur) {
                            state.min_slot = Some(min_slot.clone());
                            state.signed.retain(|s, _| s >= &min_slot);
                        }
                    }),
                _ => None,
            };
            if parsed.is_none() {
                if end < raw.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed WAL record before end of file",
                    ));
                }
                break;
            }
            cursor = end;
            records += 1;
        }

        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        if cursor < raw.len() {
            file.set_len(cursor as u64)?;
            file.sync_all()?;
        }
        drop(file);

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            inner: Mutex::new(WalHandle {
                file,
                state,
                records_since_compact: records,
            }),
        })
    }

    /// Returns the filesystem path backing this WAL store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn compact_locked(&self, handle: &mut WalHandle<P, Slot>) -> io::Result<()> {
        let mut tmp_name = self.path.as_os_str().to_os_string();
        tmp_name.push(".tmp");
        let tmp_path = PathBuf::from(tmp_name);

        let mut tmp = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        if let Some(min_slot) = &handle.state.min_slot {
            let payload = min_slot.encode();
            tmp.write_all(&encode_wal_frame(WAL_RECORD_MIN_SLOT, payload.as_ref()))?;
        }
        for (slot, rec) in &handle.state.signed {
            let mut payload = Vec::with_capacity(slot.encode_size() + rec.encode_size());
            slot.write(&mut payload);
            rec.write(&mut payload);
            tmp.write_all(&encode_wal_frame(WAL_RECORD_SIGNED, &payload))?;
        }
        tmp.flush()?;
        tmp.sync_all()?;
        drop(tmp);

        fs::rename(&tmp_path, &self.path)?;
        #[cfg(unix)]
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        handle.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        handle.records_since_compact =
            handle.state.signed.len() + usize::from(handle.state.min_slot.is_some());
        Ok(())
    }
}

impl<P, Slot> SlotStore<P, Slot> for FileSlotStore<P, Slot>
where
    P: Params,
    Slot: Clone + Debug + Ord + Write + Read<Cfg = ()> + EncodeSize + Send + Sync + 'static,
{
    type Error = io::Error;

    fn load(&self) -> Result<PersistedSlotState<P, Slot>, Self::Error> {
        Ok(self.inner.lock().state.clone())
    }

    fn persist_signed(&self, slot: &Slot, record: &SignedSlotRecord<P>) -> Result<(), Self::Error> {
        let mut handle = self.inner.lock();
        let mut payload = Vec::with_capacity(slot.encode_size() + record.encode_size());
        slot.write(&mut payload);
        record.write(&mut payload);
        let frame = encode_wal_frame(WAL_RECORD_SIGNED, &payload);
        handle.file.write_all(&frame)?;
        handle.file.flush()?;
        handle.file.sync_data()?;
        handle
            .state
            .signed
            .entry(slot.clone())
            .or_insert_with(|| record.clone());
        handle.records_since_compact += 1;
        Ok(())
    }

    fn persist_min_slot(&self, min_slot: &Slot) -> Result<(), Self::Error> {
        let mut handle = self.inner.lock();
        if handle
            .state
            .min_slot
            .as_ref()
            .is_some_and(|cur| min_slot <= cur)
        {
            return Ok(());
        }
        let payload = min_slot.encode();
        let frame = encode_wal_frame(WAL_RECORD_MIN_SLOT, payload.as_ref());
        handle.file.write_all(&frame)?;
        handle.file.flush()?;
        handle.file.sync_data()?;
        handle.state.min_slot = Some(min_slot.clone());
        handle.state.signed.retain(|s, _| s >= min_slot);
        handle.records_since_compact += 1;
        if handle.records_since_compact >= WAL_COMPACT_THRESHOLD {
            self.compact_locked(&mut handle)?;
        }
        Ok(())
    }
}

/// Object-safe wrapper around [`SlotStore`] so [`Generic`] stays parameter-light.
trait DynSlotStore<P: Params, Slot: Ord>: Send + Sync {
    fn persist_signed_erased(&self, slot: &Slot, record: &SignedSlotRecord<P>) -> bool;
    fn persist_min_slot_erased(&self, min_slot: &Slot) -> bool;
}

impl<P, Slot, S> DynSlotStore<P, Slot> for S
where
    P: Params,
    Slot: Ord,
    S: SlotStore<P, Slot>,
{
    fn persist_signed_erased(&self, slot: &Slot, record: &SignedSlotRecord<P>) -> bool {
        self.persist_signed(slot, record).is_ok()
    }

    fn persist_min_slot_erased(&self, min_slot: &Slot) -> bool {
        self.persist_min_slot(min_slot).is_ok()
    }
}

/// Write-once verification verdict for a `(slot, signer)` pair.
struct CheckedSlotRecord {
    payload_digest: [u8; 32],
    partial_digest: [u8; 32],
    valid: bool,
}

/// Interior mutable slot state shared across clones of a Vinaigrette scheme instance.
struct SlotState<P: Params, Slot: Ord> {
    /// Unconsumed single-use signer shares (dropped and zeroized immediately upon signing).
    signer_shares: BTreeMap<Slot, ShamirPresignatureShare<P>>,
    /// Per-slot verifier pad seeds and expected salt (kept until pruned).
    verifier_slots: BTreeMap<Slot, VerifierSlotMaterial>,
    /// Write-once cache of signed attestations and their per-verifier MAC tag rows.
    signed: BTreeMap<Slot, SignedSlotRecord<P>>,
    /// Write-once received per-verifier MAC tags indexed by `(slot, signer)`.
    received_tags: BTreeMap<(Slot, Participant), MacTag>,
    /// Write-once verification verdicts indexed by `(slot, signer)`.
    checked: BTreeMap<(Slot, Participant), CheckedSlotRecord>,
    /// Minimum slot accepted; slots strictly less than this watermark have been pruned.
    min_slot: Option<Slot>,
    /// Optional hook invoked when signing or `can_sign` sees an unpopulated slot.
    on_missing_slot: Option<Arc<dyn Fn(Slot) + Send + Sync>>,
}

impl<P: Params, Slot: Ord> Default for SlotState<P, Slot> {
    fn default() -> Self {
        Self {
            signer_shares: BTreeMap::new(),
            verifier_slots: BTreeMap::new(),
            signed: BTreeMap::new(),
            received_tags: BTreeMap::new(),
            checked: BTreeMap::new(),
            min_slot: None,
            on_missing_slot: None,
        }
    }
}

/// Compute a 32-byte domain-separated digest for write-once slot comparison.
fn digest_bytes(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

const SLOT_SUBJECT_DIGEST_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_SLOT_SUBJECT";
const SLOT_PARTIAL_DIGEST_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_SLOT_PARTIAL";
const MAX_FUTURE_TAGS_PER_SIGNER: usize = 256;

/// Generic Vinaigrette threshold signature certificate scheme.
///
/// An instance plays one of three roles:
/// - **Signer**: holds a participant index, private verifier MAC key, expanded UOV public
///   key, durable [`SlotStore`] persistence boundary, and interior-mutable presignature/MAC
///   slot state.
/// - **Verifier**: authenticates partial shares (using its verifier MAC key and slot pad
///   seeds) and certificates without signing capability.
/// - **CertificateVerifier**: lightweight external verifier holding only the expanded UOV
///   public key.
#[derive(Clone)]
enum Role<
    P: Params,
    Pk: PublicKey,
    N: Namespace,
    Slot: Clone + Debug + Ord + Hash + Send + Sync + 'static,
> {
    Signer {
        participants: Set<Pk>,
        quorum: u32,
        default_poly_threshold: usize,
        index: Participant,
        epk: Arc<ExpandedPublicKey<P>>,
        mac_key: Arc<VerifierMacKey<P>>,
        tag_config: MacTagConfig,
        state: Arc<Mutex<SlotState<P, Slot>>>,
        store: Arc<dyn DynSlotStore<P, Slot>>,
        namespace: N,
    },
    Verifier {
        participants: Set<Pk>,
        quorum: u32,
        default_poly_threshold: usize,
        epk: Arc<ExpandedPublicKey<P>>,
        mac_key: Option<Arc<VerifierMacKey<P>>>,
        tag_config: MacTagConfig,
        state: Arc<Mutex<SlotState<P, Slot>>>,
        namespace: N,
    },
    CertificateVerifier {
        epk: Arc<ExpandedPublicKey<P>>,
        namespace: N,
    },
}

#[derive(Clone)]
pub struct Generic<
    P: Params,
    Pk: PublicKey,
    N: Namespace,
    Slot: Clone + Debug + Ord + Hash + Send + Sync + 'static,
> {
    role: Role<P, Pk, N, Slot>,
}

impl<P, Pk, N, Slot> Debug for Generic<P, Pk, N, Slot>
where
    P: Params,
    Pk: PublicKey,
    N: Namespace + Debug,
    Slot: Clone + Debug + Ord + Hash + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.role {
            Role::Signer {
                participants,
                quorum,
                index,
                tag_config,
                ..
            } => f
                .debug_struct("Vinaigrette::Signer")
                .field("param", &P::NAME)
                .field("participants", &participants.len())
                .field("quorum", quorum)
                .field("index", index)
                .field("tag_config", tag_config)
                .finish(),
            Role::Verifier {
                participants,
                quorum,
                tag_config,
                ..
            } => f
                .debug_struct("Vinaigrette::Verifier")
                .field("param", &P::NAME)
                .field("participants", &participants.len())
                .field("quorum", quorum)
                .field("tag_config", tag_config)
                .finish(),
            Role::CertificateVerifier { .. } => f
                .debug_struct("Vinaigrette::CertificateVerifier")
                .field("param", &P::NAME)
                .finish(),
        }
    }
}

impl<P, Pk, N, Slot> Generic<P, Pk, N, Slot>
where
    P: Params,
    Pk: PublicKey,
    N: Namespace,
    Slot: Clone + Debug + Ord + Hash + Send + Sync + 'static,
{
    /// Constructs an in-memory signer instance for participant `index` in `participants`.
    ///
    /// For crash-safe production deployments, use [`Self::signer_with_store`] with a durable
    /// [`SlotStore`] such as [`FileSlotStore`].
    ///
    /// Returns `None` if `cpk` is not a valid compact UOV public key, if `index` is
    /// out of bounds for `participants`, or if `participants.len() > 255`.
    pub fn signer<M: Faults>(
        namespace: &[u8],
        participants: Set<Pk>,
        cpk: &[u8],
        index: Participant,
        mac_key: VerifierMacKey<P>,
        tag_config: MacTagConfig,
    ) -> Option<Self> {
        Self::signer_with_store::<M, _>(
            namespace,
            participants,
            cpk,
            index,
            mac_key,
            tag_config,
            MemorySlotStore,
        )
    }

    /// Constructs a signer instance backed by a durable [`SlotStore`].
    ///
    /// Hydrates previously persisted `min_slot` watermarks and consumed slot records before
    /// returning, guaranteeing single-use presignature safety across crashes and restarts.
    /// Returns `None` if key/index validation or [`SlotStore::load`] fails.
    pub fn signer_with_store<M: Faults, Store: SlotStore<P, Slot>>(
        namespace: &[u8],
        participants: Set<Pk>,
        cpk: &[u8],
        index: Participant,
        mac_key: VerifierMacKey<P>,
        tag_config: MacTagConfig,
        store: Store,
    ) -> Option<Self> {
        let n = participants.len();
        if n == 0 || n > 255 || usize::from(index) >= n {
            return None;
        }
        let epk = Arc::new(ExpandedPublicKey::<P>::from_compact(cpk)?);
        let persisted = store.load().ok()?;
        let quorum = participants.quorum::<M>();
        let max_f = M::max_faults(n as u32) as usize;
        let default_poly_threshold = ((n + max_f) / 2 + 1).min(n);
        let mut initial = SlotState::<P, Slot> {
            min_slot: persisted.min_slot,
            ..Default::default()
        };
        for (slot, rec) in persisted.signed {
            if let Some(&self_tag) = rec.tag_row.get(usize::from(index)) {
                initial
                    .received_tags
                    .entry((slot.clone(), index))
                    .or_insert(self_tag);
            }
            initial.signed.insert(slot, rec);
        }
        Some(Self {
            role: Role::Signer {
                participants,
                quorum,
                default_poly_threshold,
                index,
                epk,
                mac_key: Arc::new(mac_key),
                tag_config,
                state: Arc::new(Mutex::new(initial)),
                store: Arc::new(store),
                namespace: N::derive(namespace),
            },
        })
    }

    /// Constructs a committee verifier (no signing capability) with optional per-verifier
    /// MAC key for authenticating individual partial shares.
    pub fn verifier<M: Faults>(
        namespace: &[u8],
        participants: Set<Pk>,
        cpk: &[u8],
        mac_key: Option<VerifierMacKey<P>>,
        tag_config: MacTagConfig,
    ) -> Option<Self> {
        let n = participants.len();
        if n == 0 || n > 255 {
            return None;
        }
        let epk = Arc::new(ExpandedPublicKey::<P>::from_compact(cpk)?);
        let quorum = participants.quorum::<M>();
        let max_f = M::max_faults(n as u32) as usize;
        let default_poly_threshold = ((n + max_f) / 2 + 1).min(n);
        Some(Self {
            role: Role::Verifier {
                participants,
                quorum,
                default_poly_threshold,
                epk,
                mac_key: mac_key.map(Arc::new),
                tag_config,
                state: Arc::new(Mutex::new(SlotState::default())),
                namespace: N::derive(namespace),
            },
        })
    }

    /// Constructs a lightweight certificate-only verifier from a compact UOV public key.
    pub fn certificate_verifier(namespace: &[u8], cpk: &[u8]) -> Option<Self> {
        let epk = Arc::new(ExpandedPublicKey::<P>::from_compact(cpk)?);
        Some(Self {
            role: Role::CertificateVerifier {
                epk,
                namespace: N::derive(namespace),
            },
        })
    }

    /// Returns the ordered set of committee participants.
    pub fn participants(&self) -> &Set<Pk> {
        match &self.role {
            Role::Signer { participants, .. } | Role::Verifier { participants, .. } => participants,
            Role::CertificateVerifier { .. } => {
                panic!("can only be called for signer and verifier")
            }
        }
    }

    /// Returns the expanded UOV public key of the committee.
    pub fn expanded_public_key(&self) -> &ExpandedPublicKey<P> {
        match &self.role {
            Role::Signer { epk, .. }
            | Role::Verifier { epk, .. }
            | Role::CertificateVerifier { epk, .. } => epk,
        }
    }

    /// Returns the signer index if this instance can sign.
    pub const fn signer_index(&self) -> Option<Participant> {
        match &self.role {
            Role::Signer { index, .. } => Some(*index),
            _ => None,
        }
    }

    /// Returns the configured MAC tag byte length.
    pub const fn mac_tag_len(&self) -> usize {
        match &self.role {
            Role::Signer { tag_config, .. } | Role::Verifier { tag_config, .. } => {
                tag_config.bytes()
            }
            Role::CertificateVerifier { .. } => MacTagConfig::Full.bytes(),
        }
    }

    /// Returns the configured [`MacTagConfig`].
    pub const fn tag_config(&self) -> MacTagConfig {
        match &self.role {
            Role::Signer { tag_config, .. } | Role::Verifier { tag_config, .. } => *tag_config,
            Role::CertificateVerifier { .. } => MacTagConfig::Full,
        }
    }

    const fn namespace(&self) -> &N {
        match &self.role {
            Role::Signer { namespace, .. }
            | Role::Verifier { namespace, .. }
            | Role::CertificateVerifier { namespace, .. } => namespace,
        }
    }

    const fn state(&self) -> Option<&Arc<Mutex<SlotState<P, Slot>>>> {
        match &self.role {
            Role::Signer { state, .. } | Role::Verifier { state, .. } => Some(state),
            Role::CertificateVerifier { .. } => None,
        }
    }

    /// Installs a single-use Shamir presignature share for `slot`.
    pub fn install_presignature(
        &self,
        slot: Slot,
        presignature: ShamirPresignatureShare<P>,
    ) -> bool {
        let Some(state_lock) = self.state() else {
            return false;
        };
        let (expected_n, expected_t, expected_signer_idx) = match &self.role {
            Role::Signer {
                participants,
                quorum,
                index,
                ..
            } => (
                participants.len(),
                *quorum as usize,
                Some(usize::from(*index)),
            ),
            Role::Verifier {
                participants,
                quorum,
                ..
            } => (participants.len(), *quorum as usize, None),
            Role::CertificateVerifier { .. } => return false,
        };
        let pads_ok = if presignature.mac_width == 0 {
            presignature.verifier_pad_seeds.is_empty()
                || presignature.verifier_pad_seeds.len() == expected_n
        } else {
            presignature.verifier_pad_seeds.len() == expected_n
        };
        if presignature.n != expected_n
            || presignature.t == 0
            || presignature.t > expected_t
            || presignature.salt.len() != P::SALT_BYTES
            || !pads_ok
        {
            return false;
        }
        if let Some(idx) = expected_signer_idx
            && (presignature.index != idx || !presignature.can_sign())
        {
            return false;
        }

        let mut state = state_lock.lock();
        if let Some(min_slot) = &state.min_slot
            && &slot < min_slot
        {
            return false;
        }
        if state.verifier_slots.contains_key(&slot) || state.signed.contains_key(&slot) {
            return false;
        }

        state.verifier_slots.insert(
            slot.clone(),
            VerifierSlotMaterial {
                poly_threshold: presignature.t,
                salt: presignature.salt.clone(),
                pad_seeds: presignature.verifier_pad_seeds.clone(),
            },
        );
        if expected_signer_idx.is_some() {
            state.signer_shares.insert(slot, presignature);
        }
        true
    }

    /// Returns whether `slot` has an unconsumed presignature or a cached signed attestation.
    pub fn has_presignature(&self, slot: &Slot) -> bool {
        let Some(state_lock) = self.state() else {
            return false;
        };
        let state = state_lock.lock();
        match &self.role {
            Role::Signer { .. } => {
                state.signer_shares.contains_key(slot) || state.signed.contains_key(slot)
            }
            Role::Verifier { .. } => state.verifier_slots.contains_key(slot),
            Role::CertificateVerifier { .. } => false,
        }
    }

    /// Returns the number of currently buffered unconsumed presignature slots.
    pub fn buffered_slots(&self) -> usize {
        let Some(state_lock) = self.state() else {
            return 0;
        };
        let state = state_lock.lock();
        match &self.role {
            Role::Signer { .. } => state.signer_shares.len(),
            Role::Verifier { .. } => state.verifier_slots.len(),
            Role::CertificateVerifier { .. } => 0,
        }
    }

    /// Prunes all state for slots strictly less than `min_slot`, durably advancing the
    /// [`SlotStore`] watermark for signers.
    pub fn prune_slots(&self, min_slot: &Slot) -> usize {
        let Some(state_lock) = self.state() else {
            return 0;
        };
        let mut state = state_lock.lock();
        if state.min_slot.as_ref().is_none_or(|cur| min_slot > cur) {
            if let Role::Signer { store, .. } = &self.role
                && !store.persist_min_slot_erased(min_slot)
            {
                return 0;
            }
            state.min_slot = Some(min_slot.clone());
        }
        let before = state.verifier_slots.len();
        state.signer_shares.retain(|s, _| s >= min_slot);
        state.verifier_slots.retain(|s, _| s >= min_slot);
        state.signed.retain(|s, _| s >= min_slot);
        state.received_tags.retain(|(s, _), _| s >= min_slot);
        state.checked.retain(|(s, _), _| s >= min_slot);
        before.saturating_sub(state.verifier_slots.len())
    }

    /// Hydrates an already-consumed slot from an external consensus journal (such as Simplex
    /// voter replay on startup), permanently forbidding reuse on any conflicting subject.
    ///
    /// Drops any unconsumed presignature share for `slot` and persists the burn record to
    /// the configured [`SlotStore`]. Returns `false` if `slot` was already signed for a
    /// conflicting subject or if durable persistence fails.
    pub fn hydrate_consumed_slot(
        &self,
        subject: impl SlottedSubject<Namespace = N, Slot = Slot>,
        partial: PartialSignature<P>,
        tag_row: Vec<MacTag>,
    ) -> bool {
        let Role::Signer {
            index,
            state,
            store,
            ..
        } = &self.role
        else {
            return false;
        };
        let slot = subject.slot();
        let payload = union_unique(subject.namespace(self.namespace()), &subject.message());
        let payload_digest = digest_bytes(SLOT_SUBJECT_DIGEST_DOMAIN, &payload);
        let mut guard = state.lock();
        if let Some(min_slot) = &guard.min_slot
            && &slot < min_slot
        {
            return true;
        }
        if let Some(existing) = guard.signed.get(&slot) {
            return existing.payload_digest == payload_digest;
        }
        let record = SignedSlotRecord {
            payload_digest,
            partial,
            tag_row,
        };
        guard.signer_shares.remove(&slot);
        if !store.persist_signed_erased(&slot, &record) {
            return false;
        }
        if let Some(&self_tag) = record.tag_row.get(usize::from(*index)) {
            guard
                .received_tags
                .entry((slot.clone(), *index))
                .or_insert(self_tag);
        }
        guard.signed.insert(slot, record);
        true
    }

    /// Returns the cached MAC tag row for `slot` produced when this signer signed `slot`.
    ///
    /// Returns `None` if `slot` has not been signed or was signed in zero-MAC (`OptimisticNoMac`)
    /// mode.
    pub fn tag_row(&self, slot: &Slot) -> Option<Vec<MacTag>> {
        let state_lock = self.state()?;
        let state = state_lock.lock();
        state.signed.get(slot).and_then(|rec| {
            if rec.tag_row.is_empty() {
                None
            } else {
                Some(rec.tag_row.clone())
            }
        })
    }

    /// Installs a received per-verifier MAC tag for `(slot, signer)` (write-once).
    pub fn install_mac_tag(&self, slot: Slot, signer: Participant, tag: MacTag) -> bool {
        let Some(state_lock) = self.state() else {
            return false;
        };
        if tag.as_bytes().len() != self.mac_tag_len() {
            return false;
        }
        let n = self.participants().len();
        if usize::from(signer) >= n {
            return false;
        }
        let mut state = state_lock.lock();
        if let Some(min_slot) = &state.min_slot
            && &slot < min_slot
        {
            return false;
        }
        let key = (slot.clone(), signer);
        if state.received_tags.contains_key(&key) {
            return false;
        }
        // Bound unverified future-slot tags per signer so a Byzantine peer cannot exhaust RAM
        // by spamming fabricated future view numbers.
        if !state.verifier_slots.contains_key(&slot) {
            let future_for_signer = state
                .received_tags
                .keys()
                .filter(|(s, p)| *p == signer && !state.verifier_slots.contains_key(s))
                .count();
            if future_for_signer >= MAX_FUTURE_TAGS_PER_SIGNER {
                return false;
            }
        }
        state.received_tags.insert(key, tag);
        true
    }

    /// Returns the recorded write-once verification verdict for `(slot, signer)`, if any.
    pub fn check_slot_status(&self, slot: &Slot, signer: Participant) -> Option<bool> {
        let state_lock = self.state()?;
        let state = state_lock.lock();
        state.checked.get(&(slot.clone(), signer)).map(|r| r.valid)
    }

    /// Registers a callback invoked when `can_sign` or `sign` encounters a missing slot.
    pub fn set_missing_slot_hook(&self, hook: Arc<dyn Fn(Slot) + Send + Sync>) {
        if let Some(state_lock) = self.state() {
            state_lock.lock().on_missing_slot = Some(hook);
        }
    }

    /// Returns whether this signer can currently sign `subject`.
    pub fn can_sign(&self, subject: &impl SlottedSubject<Namespace = N, Slot = Slot>) -> bool {
        let Role::Signer { state, .. } = &self.role else {
            return false;
        };
        let slot = subject.slot();
        let missing_hook = {
            let state = state.lock();
            if state.signer_shares.contains_key(&slot) {
                return true;
            }
            if let Some(rec) = state.signed.get(&slot) {
                let payload = union_unique(subject.namespace(self.namespace()), &subject.message());
                let payload_digest = digest_bytes(SLOT_SUBJECT_DIGEST_DOMAIN, &payload);
                return rec.payload_digest == payload_digest;
            }
            if state.min_slot.as_ref().is_some_and(|min| &slot < min) {
                None
            } else {
                state.on_missing_slot.clone()
            }
        };
        if let Some(hook) = missing_hook {
            hook(slot);
        }
        false
    }

    /// Signs `subject` using the single-use Shamir presignature installed for `subject.slot()`.
    ///
    /// Re-signing the exact same `(slot, subject)` returns the cached attestation.
    /// Signing a different subject in an already-consumed slot returns `None`.
    pub fn sign<S>(
        &self,
        subject: impl SlottedSubject<Namespace = N, Slot = Slot>,
    ) -> Option<Attestation<S>>
    where
        S: Scheme<Signature = PartialSignature<P>>,
    {
        let Role::Signer {
            index,
            tag_config,
            state,
            store,
            ..
        } = &self.role
        else {
            return None;
        };
        let slot = subject.slot();
        let payload = union_unique(subject.namespace(self.namespace()), &subject.message());
        let payload_digest = digest_bytes(SLOT_SUBJECT_DIGEST_DOMAIN, &payload);

        // Pop the single-use share (or hit the idempotent write-once cache) under the lock,
        // then run SIMD crypto outside the lock to minimize contention.
        let share = {
            let mut guard = state.lock();
            if let Some(rec) = guard.signed.get(&slot) {
                if rec.payload_digest == payload_digest {
                    return Some(Attestation {
                        signer: *index,
                        signature: rec.partial.clone().into(),
                    });
                }
                return None;
            }
            match guard.signer_shares.remove(&slot) {
                Some(share) => share,
                None => {
                    let hook = if guard.min_slot.as_ref().is_some_and(|min| &slot < min) {
                        None
                    } else {
                        guard.on_missing_slot.clone()
                    };
                    drop(guard);
                    if let Some(hook) = hook {
                        hook(slot);
                    }
                    return None;
                }
            }
        };

        let (s_share, tags) = partial_sign_shamir_raw::<P>(&share, &payload, *tag_config);
        let partial = PartialSignature::<P>::from_parts(&s_share, &share.salt)?;
        let self_tag = tags.get(usize::from(*index)).copied();

        // Share is dropped and zeroized after leaving scope.
        drop(share);

        let record = SignedSlotRecord {
            payload_digest,
            partial: partial.clone(),
            tag_row: tags,
        };

        let mut guard = state.lock();
        if let Some(min_slot) = &guard.min_slot
            && &slot < min_slot
        {
            return None;
        }
        if let Some(rec) = guard.signed.get(&slot) {
            if rec.payload_digest == payload_digest {
                return Some(Attestation {
                    signer: *index,
                    signature: rec.partial.clone().into(),
                });
            }
            return None;
        }
        // Durably burn the slot BEFORE emitting the partial share; fail closed on I/O error.
        if !store.persist_signed_erased(&slot, &record) {
            return None;
        }
        if let Some(self_tag) = self_tag {
            guard
                .received_tags
                .entry((slot.clone(), *index))
                .or_insert(self_tag);
        }
        guard.signed.insert(slot, record);

        Some(Attestation {
            signer: *index,
            signature: partial.into(),
        })
    }

    /// Verifies a single partial attestation locally using verifier `v`'s private Carter-Wegman
    /// MAC key and write-once check map `Chk[(slot, signer)]`.
    pub fn verify_attestation<S>(
        &self,
        subject: impl SlottedSubject<Namespace = N, Slot = Slot>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Scheme<Signature = PartialSignature<P>>,
    {
        let (mac_key, tag_config, state_lock) = match &self.role {
            Role::Signer {
                mac_key,
                tag_config,
                state,
                ..
            } => (mac_key.as_ref(), *tag_config, state),
            Role::Verifier {
                mac_key: Some(mac_key),
                tag_config,
                state,
                ..
            } => (mac_key.as_ref(), *tag_config, state),
            _ => return false,
        };
        let signer = attestation.signer;
        let signer_idx = usize::from(signer);
        if signer_idx >= self.participants().len() {
            return false;
        }
        let Some(partial) = attestation.signature.get() else {
            return false;
        };

        let slot = subject.slot();
        let payload = union_unique(subject.namespace(self.namespace()), &subject.message());
        let payload_digest = digest_bytes(SLOT_SUBJECT_DIGEST_DOMAIN, &payload);
        let partial_digest = digest_bytes(SLOT_PARTIAL_DIGEST_DOMAIN, partial.as_bytes());

        let (pad_seed, expected_salt, received_tag) = {
            let guard = state_lock.lock();
            if let Some(rec) = guard.checked.get(&(slot.clone(), signer)) {
                return rec.valid
                    && rec.payload_digest == payload_digest
                    && rec.partial_digest == partial_digest;
            }
            let Some(vslot) = guard.verifier_slots.get(&slot) else {
                return false;
            };
            let Some(&pad_seed) = vslot.pad_seeds.get(signer_idx) else {
                return false;
            };
            let Some(&tag) = guard.received_tags.get(&(slot.clone(), signer)) else {
                return false;
            };
            (pad_seed, vslot.salt.clone(), tag)
        };

        let valid = partial.salt() == expected_salt.as_slice()
            && verify_partial_mac_raw::<P>(
                mac_key,
                &pad_seed,
                partial.salt(),
                &payload,
                partial.s_share(),
                &received_tag,
                tag_config,
            );

        let mut guard = state_lock.lock();
        let entry = guard
            .checked
            .entry((slot, signer))
            .or_insert(CheckedSlotRecord {
                payload_digest,
                partial_digest,
                valid,
            });
        entry.valid
            && entry.payload_digest == payload_digest
            && entry.partial_digest == partial_digest
    }

    /// Parallel batch verification of partial attestations via per-verifier Carter-Wegman MACs.
    pub fn verify_attestations<S, I>(
        &self,
        subject: impl SlottedSubject<Namespace = N, Slot = Slot>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<S>
    where
        S: Scheme<Signature = PartialSignature<P>>,
        I: IntoIterator<Item = Attestation<S>>,
        I::IntoIter: Send,
    {
        let items: Vec<Attestation<S>> = attestations.into_iter().collect();
        if items.is_empty() {
            return Verification::new(Vec::new(), Vec::new());
        }
        let results = strategy.map_collect_vec(&items, |att| {
            self.verify_attestation::<S>(subject.clone(), att)
        });
        let mut verified = Vec::with_capacity(items.len());
        let mut invalid = BTreeSet::new();
        for (att, ok) in items.into_iter().zip(results) {
            if ok {
                verified.push(att);
            } else {
                invalid.insert(att.signer);
            }
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn default_poly_threshold(&self) -> usize {
        match &self.role {
            Role::Signer {
                default_poly_threshold,
                ..
            }
            | Role::Verifier {
                default_poly_threshold,
                ..
            } => *default_poly_threshold,
            Role::CertificateVerifier { .. } => {
                panic!("can only be called for signer and verifier")
            }
        }
    }

    fn poly_threshold_for_slot(&self, slot: &Slot) -> usize {
        let default_t = self.default_poly_threshold();
        self.state()
            .and_then(|s| s.lock().verifier_slots.get(slot).map(|v| v.poly_threshold))
            .unwrap_or(default_t)
    }

    fn assemble_with_poly_threshold<S, I>(
        &self,
        attestations: NonEmpty<I>,
        poly_t: usize,
    ) -> Result<Certificate<P>, AssemblyError>
    where
        S: Scheme<Signature = PartialSignature<P>>,
        I: Iterator<Item = Attestation<S>>,
    {
        let n = self.participants().len();

        let mut decoded = Vec::new();
        for att in attestations {
            let idx = att.signer;
            if usize::from(idx) >= n {
                return Err(AssemblyError::UnknownSigner(idx));
            }
            let partial = att
                .signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(idx))?;
            decoded.push((idx, partial));
        }

        Signers::try_from((self.participants(), decoded.iter().map(|(idx, _)| *idx)))?
            .require(poly_t as u32)?;

        let refs: Vec<(usize, &[u8], &[u8])> = decoded
            .iter()
            .take(poly_t)
            .map(|(idx, partial)| (usize::from(*idx), partial.s_share(), partial.salt()))
            .collect();

        let sig_bytes = combine_shamir_partials::<P>(n, poly_t, &refs)
            .map_err(|_| AssemblyError::RecoveryFailed)?;
        Certificate::<P>::from_bytes(sig_bytes).ok_or(AssemblyError::RecoveryFailed)
    }

    /// Assembles a constant-size UOV certificate from distinct Shamir partial shares.
    pub fn assemble<S, I>(&self, attestations: NonEmpty<I>) -> Result<Certificate<P>, AssemblyError>
    where
        S: Scheme<Signature = PartialSignature<P>>,
        I: Iterator<Item = Attestation<S>>,
    {
        let n = self.participants().len();

        let mut decoded = Vec::new();
        for att in attestations {
            let idx = att.signer;
            if usize::from(idx) >= n {
                return Err(AssemblyError::UnknownSigner(idx));
            }
            let partial = att
                .signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(idx))?;
            decoded.push((idx, partial));
        }

        let unique_count =
            Signers::try_from((self.participants(), decoded.iter().map(|(idx, _)| *idx)))?.count();
        // Determine polynomial threshold from any matching slot salt, falling back to the
        // scheme's quorum-intersection polynomial threshold.
        let poly_t = self
            .state()
            .and_then(|s| {
                let g = s.lock();
                let first_salt = decoded.first().map(|(_, p)| p.salt())?;
                g.verifier_slots
                    .values()
                    .find(|v| v.salt.as_slice() == first_salt)
                    .map(|v| v.poly_threshold)
            })
            .unwrap_or_else(|| self.default_poly_threshold());

        if unique_count < poly_t {
            return Err(AssemblyError::InsufficientAttestations(
                poly_t as u32,
                unique_count as u32,
            ));
        }

        let refs: Vec<(usize, &[u8], &[u8])> = decoded
            .iter()
            .take(poly_t)
            .map(|(idx, partial)| (usize::from(*idx), partial.s_share(), partial.salt()))
            .collect();

        let sig_bytes = combine_shamir_partials::<P>(n, poly_t, &refs)
            .map_err(|_| AssemblyError::RecoveryFailed)?;
        Certificate::<P>::from_bytes(sig_bytes).ok_or(AssemblyError::RecoveryFailed)
    }

    /// Optimistic certificate assembly with fast-path UOV verification, `N5f1` zero-MAC
    /// Reed-Solomon Berlekamp-Welch blame (with quorum-intersection-safe `poly_t = (n + f) / 2 + 1`
    /// and zero false blames when additional votes are still needed), and `N3f1` per-verifier
    /// Carter-Wegman MAC blame fallback.
    pub fn optimistic_assemble<'a, S, I, J>(
        &self,
        subject: impl SlottedSubject<Namespace = N, Slot = Slot>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Certificate<P>, Verification<S>>
    where
        S: Scheme<Signature = PartialSignature<P>>,
        I: IntoIterator<Item = Attestation<S>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<S>>,
        J::IntoIter: Send,
    {
        let pending_vec: Vec<Attestation<S>> = pending.into_iter().collect();
        let verified_vec: Vec<Attestation<S>> = verified.into_iter().cloned().collect();
        let slot = subject.slot();
        let poly_t = self.poly_threshold_for_slot(&slot);

        if pending_vec.is_empty() {
            let Some(all) = NonEmpty::try_new(verified_vec.into_iter()) else {
                return Err(Verification::new(Vec::new(), Vec::new()));
            };
            return self
                .assemble_with_poly_threshold::<S, _>(all, poly_t)
                .map_err(|_| Verification::new(Vec::new(), Vec::new()));
        }

        // 1. Fast optimistic path: interpolate the first `poly_t` shares and verify 1 UOV cert.
        if let Some(all) = NonEmpty::try_new(
            verified_vec
                .iter()
                .cloned()
                .chain(pending_vec.iter().cloned()),
        ) && let Ok(cert) = self.assemble_with_poly_threshold::<S, _>(all, poly_t)
            && self.verify_certificate(subject.clone(), &cert)
        {
            return Ok(cert);
        }

        // Inspect slot metadata once: expected salt enables instant wrong-salt rejection,
        // and `has_verifier_macs` is true ONLY when the slot is locally installed AND carries
        // per-verifier MAC pads. When the slot is missing locally (e.g., syncing/lagging node
        // or lazy Nullify), NEVER fall through to MAC verification (which would falsely blame
        // honest pending voters).
        let (expected_salt, has_verifier_macs) = self
            .state()
            .and_then(|s| {
                s.lock()
                    .verifier_slots
                    .get(&slot)
                    .map(|v| (Some(v.salt.clone()), !v.pad_seeds.is_empty()))
            })
            .unwrap_or((None, false));

        // 2. N5f1 / redundant-quorum Reed-Solomon Berlekamp-Welch fallback: with safe
        //    `poly_t = (n + f) / 2 + 1` (`3f + 1` for `n = 5f + 1`), once `>= poly_t + 2b`
        //    valid-format shares have arrived (guaranteed at `(n - f) + b` since `offline + b <= f`),
        //    Berlekamp-Welch simultaneously recovers the valid UOV signature (verified against
        //    `cpk`) and pinpoints all `b` Byzantine voters with ZERO per-verifier MACs.
        let n = self.participants().len();
        let mut combined: Vec<(Participant, PartialSignature<P>)> =
            Vec::with_capacity(verified_vec.len() + pending_vec.len());
        let mut malformed_signers = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for att in verified_vec.iter().chain(pending_vec.iter()) {
            let idx = usize::from(att.signer);
            if idx >= n || !seen.insert(att.signer) {
                continue;
            }
            if let Some(p) = att.signature.get()
                && expected_salt.as_deref().is_none_or(|s| p.salt() == s)
            {
                combined.push((att.signer, p.clone()));
            } else {
                malformed_signers.insert(att.signer);
            }
        }
        if combined.len() >= poly_t {
            let refs: Vec<(usize, &[u8], &[u8])> = combined
                .iter()
                .map(|(p, sig)| (usize::from(*p), sig.s_share(), sig.salt()))
                .collect();
            if let Ok((sig_bytes, cheater_ids)) =
                combine_shamir_partials_with_blame::<P>(n, poly_t, &refs)
                && let Some(cert) = Certificate::<P>::from_bytes(sig_bytes)
                && self.verify_certificate(subject.clone(), &cert)
            {
                let mut invalid: BTreeSet<Participant> = malformed_signers;
                for cid in cheater_ids {
                    invalid.insert(Participant::new(cid as u32));
                }
                if invalid.is_empty() {
                    return Ok(cert);
                }
                let mut honest_pending = Vec::with_capacity(pending_vec.len());
                for att in pending_vec {
                    if !invalid.contains(&att.signer) {
                        honest_pending.push(att);
                    }
                }
                return Err(Verification::new(
                    honest_pending,
                    invalid.into_iter().collect(),
                ));
            }
        }

        // In zero-MAC (OptimisticNoMac) mode, never fall through to MAC verification (which has
        // no MAC keys and would falsely reject honest shares). Return only provably malformed /
        // wrong-salt signers and leave well-formed shares undecided until more arrivals supply
        // enough RS parity (`>= poly_t + 2b`).
        if !has_verifier_macs {
            return Err(Verification::new(
                Vec::new(),
                malformed_signers.into_iter().collect(),
            ));
        }

        // 3. N3f1 per-verifier Carter-Wegman MAC fallback (<1 us per vote).
        //    Verify the assembled UOV certificate whenever the MAC-verified set reaches
        //    quorum so a lucky short-tag forgery (e.g. 2^-32 under MacTagConfig::Short)
        //    cannot sneak an invalid certificate past fallback assembly.
        let mut mac_res = self.verify_attestations::<S, _>(subject.clone(), pending_vec, strategy);
        if verified_vec.len() + mac_res.verified.len() >= poly_t {
            let valid_cert = NonEmpty::try_new(
                verified_vec
                    .iter()
                    .cloned()
                    .chain(mac_res.verified.iter().cloned()),
            )
            .and_then(|all| {
                self.assemble_with_poly_threshold::<S, _>(all, poly_t)
                    .ok()
                    .filter(|cert| self.verify_certificate(subject.clone(), cert))
            })
            .is_some();
            if !valid_cert {
                // If we have at least one redundant MAC-verified pending share, try leave-one-out
                // to pinpoint and blame a single lucky short-tag forger immediately.
                let mut blamed_idx = None;
                if verified_vec.len() + mac_res.verified.len() > poly_t {
                    for skip in 0..mac_res.verified.len() {
                        let subset = verified_vec.iter().cloned().chain(
                            mac_res
                                .verified
                                .iter()
                                .enumerate()
                                .filter(|(i, _)| *i != skip)
                                .map(|(_, att)| att.clone()),
                        );
                        if let Some(ne) = NonEmpty::try_new(subset)
                            && let Ok(cert) = self.assemble_with_poly_threshold::<S, _>(ne, poly_t)
                            && self.verify_certificate(subject.clone(), &cert)
                        {
                            blamed_idx = Some(skip);
                            break;
                        }
                    }
                }
                if let Some(skip) = blamed_idx {
                    let bad = mac_res.verified.remove(skip);
                    if !mac_res.invalid.contains(&bad.signer) {
                        mac_res.invalid.push(bad.signer);
                    }
                } else {
                    // Exact quorum failed UOV verification despite passing MACs; leave pending
                    // votes undecided until another honest vote arrives rather than assembling
                    // an invalid UOV certificate.
                    mac_res.verified.clear();
                }
            }
        }
        Err(mac_res)
    }

    /// Verifies a recovered constant-size UOV certificate.
    pub fn verify_certificate(
        &self,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<P>,
    ) -> bool {
        let payload = union_unique(subject.namespace(self.namespace()), &subject.message());
        self.expanded_public_key()
            .verify_raw(&payload, certificate.as_bytes())
    }

    /// Batch-verifies recovered UOV certificates using tiled SIMD + parallel dispatch.
    pub fn verify_certificates<'a, Sub, I>(
        &self,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        Sub: Subject<Namespace = N>,
        I: Iterator<Item = (Sub, &'a Certificate<P>)>,
    {
        let ns = self.namespace();
        let owned: Vec<(Vec<u8>, &'a [u8])> = certificates
            .into_iter()
            .map(|(subject, cert)| {
                let payload = union_unique(subject.namespace(ns), &subject.message());
                (payload, cert.as_bytes())
            })
            .collect();
        let items: Vec<(&[u8], &[u8])> = owned
            .iter()
            .map(|(payload, sig)| (payload.as_slice(), *sig))
            .collect();
        self.expanded_public_key().verify_batch_raw(
            &items,
            |_, &(payload, sig)| (payload, sig),
            strategy,
        )
    }

    pub const fn is_attributable() -> bool {
        false
    }

    pub const fn is_batchable() -> bool {
        true
    }

    pub const fn certificate_codec_config(&self) {}

    pub const fn certificate_codec_config_unbounded() {}
}

/// Generates a Vinaigrette post-quantum threshold signing scheme wrapper for a protocol.
///
/// The generated `Scheme<Pk, P>` implements
/// [`Verifier`](crate::certificate::Verifier), [`Scheme`],
/// [`PresignedScheme`](crate::certificate::PresignedScheme), and
/// [`MacScheme`](crate::certificate::MacScheme).
///
/// # Parameters
///
/// - `$subject`: The subject type implementing [`SlottedSubject`] (using `'a` and `D`).
/// - `$namespace`: The namespace type implementing [`Namespace`].
/// - `$slot`: The deterministic slot type matching `$subject::Slot`.
/// - `$faults`: The fault model type (e.g. `N3f1` or `N5f1`).
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
#[macro_export]
macro_rules! impl_certificate_vinaigrette {
    ($subject:ty, $namespace:ty, $slot:ty, $faults:ty) => {
        /// Vinaigrette threshold signature scheme wrapper.
        ///
        /// Defaults to [`UovIII`]($crate::vinaigrette::UovIII) (NIST Round 3 Level 3, 189,232 B
        /// compact pk, 209 B cert).
        #[derive(Clone, Debug)]
        pub struct Scheme<
            Pk: $crate::PublicKey,
            P: $crate::vinaigrette::Params = $crate::vinaigrette::UovIII,
        > {
            generic: $crate::vinaigrette::certificate::Generic<P, Pk, $namespace, $slot>,
            member: Option<commonware_utils::Participant>,
        }

        impl<Pk: $crate::PublicKey, P: $crate::vinaigrette::Params> Scheme<Pk, P> {
            /// Creates an in-memory signer instance for participant `index`.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<Pk>,
                cpk: &[u8],
                index: commonware_utils::Participant,
                mac_key: $crate::vinaigrette::VerifierMacKey<P>,
                tag_config: $crate::vinaigrette::MacTagConfig,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::vinaigrette::certificate::Generic::signer::<$faults>(
                        namespace,
                        participants,
                        cpk,
                        index,
                        mac_key,
                        tag_config,
                    )?,
                    member: None,
                })
            }

            /// Creates a signer instance backed by a durable
            /// [`SlotStore`]($crate::vinaigrette::certificate::SlotStore).
            pub fn signer_with_store<Store>(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<Pk>,
                cpk: &[u8],
                index: commonware_utils::Participant,
                mac_key: $crate::vinaigrette::VerifierMacKey<P>,
                tag_config: $crate::vinaigrette::MacTagConfig,
                store: Store,
            ) -> Option<Self>
            where
                Store: $crate::vinaigrette::certificate::SlotStore<P, $slot>,
            {
                Some(Self {
                    generic: $crate::vinaigrette::certificate::Generic::signer_with_store::<
                        $faults,
                        _,
                    >(
                        namespace,
                        participants,
                        cpk,
                        index,
                        mac_key,
                        tag_config,
                        store,
                    )?,
                    member: None,
                })
            }

            /// Hydrates an already-consumed slot from an external consensus journal.
            pub fn hydrate_consumed_slot<'a, D: $crate::Digest>(
                &self,
                subject: $subject,
                partial: $crate::vinaigrette::certificate::PartialSignature<P>,
                tag_row: std::vec::Vec<$crate::vinaigrette::MacTag>,
            ) -> bool {
                self.generic.hydrate_consumed_slot(subject, partial, tag_row)
            }

            /// Creates a committee verifier (no signing capability).
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<Pk>,
                cpk: &[u8],
                mac_key: Option<$crate::vinaigrette::VerifierMacKey<P>>,
                tag_config: $crate::vinaigrette::MacTagConfig,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::vinaigrette::certificate::Generic::verifier::<$faults>(
                        namespace,
                        participants,
                        cpk,
                        mac_key,
                        tag_config,
                    )?,
                    member: None,
                })
            }

            /// Creates a committee member that verifies without signing capability.
            pub fn member(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<Pk>,
                cpk: &[u8],
                public_key: &Pk,
                mac_key: Option<$crate::vinaigrette::VerifierMacKey<P>>,
                tag_config: $crate::vinaigrette::MacTagConfig,
            ) -> Option<Self> {
                let member = commonware_utils::ordered::Quorum::index(&participants, public_key)?;
                Some(Self {
                    generic: $crate::vinaigrette::certificate::Generic::verifier::<$faults>(
                        namespace,
                        participants,
                        cpk,
                        mac_key,
                        tag_config,
                    )?,
                    member: Some(member),
                })
            }

            /// Creates a lightweight certificate-only verifier from a compact UOV public key.
            pub fn certificate_verifier(namespace: &[u8], cpk: &[u8]) -> Option<Self> {
                Some(Self {
                    generic: $crate::vinaigrette::certificate::Generic::certificate_verifier(
                        namespace, cpk,
                    )?,
                    member: None,
                })
            }

            /// Returns the expanded UOV public key of the committee.
            pub fn expanded_public_key(&self) -> &$crate::vinaigrette::ExpandedPublicKey<P> {
                self.generic.expanded_public_key()
            }

            /// Returns the configured MAC tag policy.
            pub const fn tag_config(&self) -> $crate::vinaigrette::MacTagConfig {
                self.generic.tag_config()
            }
        }

        impl<Pk: $crate::PublicKey, P: $crate::vinaigrette::Params> $crate::certificate::Verifier
            for Scheme<Pk, P>
        {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type PublicKey = Pk;
            type Certificate = $crate::vinaigrette::certificate::Certificate<P>;

            fn verify_certificate<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic.verify_certificate(subject, certificate)
            }

            fn verify_certificates<'a, R, D, I>(
                &self,
                _rng: &mut R,
                certificates: commonware_utils::iter::NonEmpty<I>,
                strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
            {
                self.generic.verify_certificates(certificates, strategy)
            }

            fn is_batchable() -> bool {
                $crate::vinaigrette::certificate::Generic::<P, Pk, $namespace, $slot>::is_batchable()
            }

            fn max_certificate_size(_participants: u32) -> usize {
                <Self::Certificate as commonware_codec::FixedSize>::SIZE
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as commonware_codec::Read>::Cfg {
                self.generic.certificate_codec_config()
            }

            fn certificate_codec_config_unbounded()
            -> <Self::Certificate as commonware_codec::Read>::Cfg {
                $crate::vinaigrette::certificate::Generic::<P, Pk, $namespace, $slot>::certificate_codec_config_unbounded()
            }
        }

        impl<Pk: $crate::PublicKey, P: $crate::vinaigrette::Params> $crate::certificate::Scheme
            for Scheme<Pk, P>
        {
            type Signature = $crate::vinaigrette::certificate::PartialSignature<P>;

            fn me(&self) -> Option<$crate::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map($crate::certificate::Membership::Signer)
                    .or_else(|| self.member.map($crate::certificate::Membership::Member))
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::PublicKey> {
                self.generic.participants()
            }

            fn can_sign<D: $crate::Digest>(&self, subject: &Self::Subject<'_, D>) -> bool {
                self.generic.can_sign(subject)
            }

            fn sign<D: $crate::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
            ) -> Option<$crate::certificate::Attestation<Self>> {
                self.generic.sign::<Self>(subject)
            }

            fn verify_attestation<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestation: &$crate::certificate::Attestation<Self>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic.verify_attestation::<Self>(subject, attestation)
            }

            fn verify_attestations<R, D, I>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestations: I,
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
                I::IntoIter: Send,
            {
                self.generic
                    .verify_attestations::<Self, _>(subject, attestations, strategy)
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                pending: I,
                verified: J,
                strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::Verification<Self>>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
                I::IntoIter: ExactSizeIterator + Send,
                J: IntoIterator<Item = &'a $crate::certificate::Attestation<Self>>,
                J::IntoIter: Send,
            {
                self.generic
                    .optimistic_assemble::<Self, _, _>(subject, pending, verified, strategy)
            }

            fn assemble<I>(
                &self,
                attestations: commonware_utils::iter::NonEmpty<I>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::AssemblyError>
            where
                I: Iterator<Item = $crate::certificate::Attestation<Self>> + Send,
            {
                self.generic.assemble::<Self, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::vinaigrette::certificate::Generic::<P, Pk, $namespace, $slot>::is_attributable()
            }
        }

        impl<Pk: $crate::PublicKey, P: $crate::vinaigrette::Params>
            $crate::certificate::PresignedScheme for Scheme<Pk, P>
        {
            type Slot = $slot;
            type Presignature = $crate::vinaigrette::ShamirPresignatureShare<P>;

            fn slot<D: $crate::Digest>(subject: &Self::Subject<'_, D>) -> Self::Slot {
                $crate::certificate::SlottedSubject::slot(subject)
            }

            fn install_presignature(
                &self,
                slot: Self::Slot,
                presignature: Self::Presignature,
            ) -> bool {
                self.generic.install_presignature(slot, presignature)
            }

            fn has_presignature(&self, slot: &Self::Slot) -> bool {
                self.generic.has_presignature(slot)
            }

            fn buffered_slots(&self) -> usize {
                self.generic.buffered_slots()
            }

            fn prune_slots(&self, min_slot: &Self::Slot) -> usize {
                self.generic.prune_slots(min_slot)
            }

            fn set_missing_slot_hook(
                &self,
                hook: std::sync::Arc<dyn Fn(Self::Slot) + Send + Sync>,
            ) {
                self.generic.set_missing_slot_hook(hook);
            }
        }

        impl<Pk: $crate::PublicKey, P: $crate::vinaigrette::Params> $crate::certificate::MacScheme
            for Scheme<Pk, P>
        {
            type MacTag = $crate::vinaigrette::MacTag;

            fn mac_tag_len(&self) -> usize {
                self.generic.mac_tag_len()
            }

            fn tag_row(&self, slot: &Self::Slot) -> Option<Vec<Self::MacTag>> {
                self.generic.tag_row(slot)
            }

            fn install_mac_tag(
                &self,
                slot: Self::Slot,
                signer: commonware_utils::Participant,
                tag: Self::MacTag,
            ) -> bool {
                self.generic.install_mac_tag(slot, signer, tag)
            }

            fn check_slot_status(
                &self,
                slot: &Self::Slot,
                signer: commonware_utils::Participant,
            ) -> Option<bool> {
                self.generic.check_slot_status(slot, signer)
            }
        }
    };
}

#[cfg(all(test, feature = "mocks"))]
mod tests {
    use super::*;
    use crate::{
        Digest,
        certificate::{Verifier as _, mocks::Fixture},
        ed25519,
        sha256::Digest as Sha256Digest,
        vinaigrette::{CommitteeSession, UovIII, UovIp, deal},
    };
    use commonware_codec::{DecodeExt, Encode};
    use commonware_parallel::Sequential;
    use commonware_utils::{N3f1, N5f1, ordered::Quorum, test_rng};

    #[derive(Clone, Debug)]
    pub struct TestSubject<'a, D: Digest> {
        slot: u64,
        msg: &'a [u8],
        _marker: PhantomData<D>,
    }

    impl<D: Digest> Subject for TestSubject<'_, D> {
        type Namespace = Vec<u8>;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            derived
        }

        fn message(&self) -> Bytes {
            Bytes::copy_from_slice(self.msg)
        }
    }

    impl<D: Digest> SlottedSubject for TestSubject<'_, D> {
        type Slot = u64;

        fn slot(&self) -> u64 {
            self.slot
        }
    }

    use crate::certificate::{MacScheme as _, PresignedScheme as _};

    #[allow(dead_code)]
    mod n3f1 {
        use super::TestSubject;
        use commonware_utils::N3f1;
        use std::vec::Vec;
        impl_certificate_vinaigrette!(TestSubject<'a, D>, Vec<u8>, u64, N3f1);
    }

    #[allow(dead_code)]
    mod n5f1 {
        use super::TestSubject;
        use commonware_utils::N5f1;
        use std::vec::Vec;
        impl_certificate_vinaigrette!(TestSubject<'a, D>, Vec<u8>, u64, N5f1);
    }

    fn setup_n3f1<P: Params>(
        n: u32,
        tag_config: MacTagConfig,
    ) -> (
        Fixture<n3f1::Scheme<ed25519::PublicKey, P>>,
        CommitteeSession<P>,
        Vec<u8>,
    ) {
        let mut rng = test_rng();
        let associated = ed25519::certificate::mocks::participants(&mut rng, n);
        let participants = associated.keys().clone();
        let participants_vec: Vec<_> = participants.clone().into();
        let private_keys: Vec<_> = participants_vec
            .iter()
            .map(|pk| associated.get_value(pk).unwrap().clone())
            .collect();
        let t = participants.quorum::<N3f1>() as usize;
        let (cpk, key_shares) = deal::<P, _>(&mut rng, n as usize, t).unwrap();
        let mac_keys: Vec<_> = (0..n as usize)
            .map(|_| VerifierMacKey::<P>::random(&mut rng))
            .collect();
        let session = CommitteeSession::<P>::new_with_mac_size(
            &cpk,
            &key_shares[..t],
            mac_keys.clone(),
            tag_config.key_size(),
        )
        .unwrap();
        let schemes: Vec<_> = mac_keys
            .into_iter()
            .enumerate()
            .map(|(idx, mk)| {
                n3f1::Scheme::<ed25519::PublicKey, P>::signer(
                    b"test-ns",
                    participants.clone(),
                    &cpk,
                    Participant::new(idx as u32),
                    mk,
                    tag_config,
                )
                .unwrap()
            })
            .collect();
        let verifier =
            n3f1::Scheme::<ed25519::PublicKey, P>::certificate_verifier(b"test-ns", &cpk).unwrap();
        (
            Fixture {
                participants: participants_vec,
                private_keys,
                schemes,
                verifier,
            },
            session,
            cpk,
        )
    }

    #[test]
    fn arbitrary_quorum_optimistic_and_byzantine_fallback() {
        let mut rng = test_rng();
        let (fixture, session, _) = setup_n3f1::<UovIp>(5, MacTagConfig::Full);
        let shares = session.preprocess_one(&mut rng, &Sequential).unwrap();
        for (scheme, share) in fixture.schemes.iter().zip(shares) {
            assert!(scheme.install_presignature(7, share));
        }

        let subject = TestSubject::<Sha256Digest> {
            slot: 7,
            msg: b"simplex-view-7-notarize",
            _marker: PhantomData,
        };
        assert!(fixture.schemes[0].can_sign(&subject));

        let atts: Vec<_> = fixture
            .schemes
            .iter()
            .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap())
            .collect();
        for (p, s) in fixture.schemes.iter().enumerate() {
            let tag = s.tag_for(&7, Participant::new(0)).unwrap();
            assert_eq!(tag.as_bytes().len(), 16);
            if p != 0 {
                assert!(fixture.schemes[0].install_mac_tag(7, Participant::new(p as u32), tag));
            }
        }

        // Idempotent replay succeeds; conflicting subject in the same slot is rejected.
        assert_eq!(
            fixture.schemes[0].sign::<Sha256Digest>(subject.clone()),
            Some(atts[0].clone())
        );
        let conflict = TestSubject::<Sha256Digest> {
            slot: 7,
            msg: b"conflicting-proposal",
            _marker: PhantomData,
        };
        assert!(!fixture.schemes[0].can_sign(&conflict));
        assert!(fixture.schemes[0].sign::<Sha256Digest>(conflict).is_none());

        // Any 4-of-5 subset assembles the exact valid standard UOV-Ip certificate (135 B).
        let subset_a = vec![
            atts[0].clone(),
            atts[2].clone(),
            atts[3].clone(),
            atts[4].clone(),
        ];
        let Ok(cert_a) = fixture.schemes[0].optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            subject.clone(),
            subset_a,
            core::iter::empty(),
            &Sequential,
        ) else {
            panic!("honest subset_a optimistic_assemble must succeed");
        };
        assert_eq!(cert_a.as_bytes().len(), UovIp::SIG_BYTES);
        assert!(fixture.verifier.verify_certificate(
            &mut rng,
            subject.clone(),
            &cert_a,
            &Sequential,
        ));

        // Codec roundtrip on PartialSignature & Certificate.
        let encoded_cert = cert_a.encode();
        assert_eq!(encoded_cert.len(), UovIp::SIG_BYTES);
        assert_eq!(Certificate::<UovIp>::decode(encoded_cert).unwrap(), cert_a);
        let encoded_att = atts[1].encode();
        let decoded_att =
            Attestation::<n3f1::Scheme<ed25519::PublicKey, UovIp>>::decode(encoded_att).unwrap();
        assert_eq!(decoded_att, atts[1]);

        // Byzantine fault: corrupt signer 1 share by 1 bit and feed all 5 to optimistic_assemble.
        let mut bad_att = atts[1].clone();
        let orig = bad_att.signature.get().unwrap();
        let mut corrupted_s = orig.s_share().to_vec();
        corrupted_s[0] ^= 0x01;
        bad_att.signature = PartialSignature::<UovIp>::from_parts(&corrupted_s, orig.salt())
            .unwrap()
            .into();

        let pending_with_cheater = vec![
            bad_att,
            atts[0].clone(),
            atts[2].clone(),
            atts[3].clone(),
            atts[4].clone(),
        ];
        let fallback = fixture.schemes[0]
            .optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                subject.clone(),
                pending_with_cheater,
                core::iter::empty(),
                &Sequential,
            )
            .expect_err("corrupted share must trigger MAC fallback");
        assert_eq!(fallback.invalid, vec![Participant::new(1)]);
        assert_eq!(fallback.verified.len(), 4);

        // Write-once check map permanently rejects signer 1 for slot 7 even on later honest replay.
        assert_eq!(
            fixture.schemes[0].check_slot_status(&7, Participant::new(1)),
            Some(false)
        );
        assert!(!fixture.schemes[0].verify_attestation(
            &mut rng,
            subject.clone(),
            &atts[1],
            &Sequential,
        ));

        // Remaining 4 honest verified shares assemble into a valid certificate.
        let cert_recovered = fixture.schemes[0]
            .assemble(
                NonEmpty::try_new(fallback.verified.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        assert!(fixture.verifier.verify_certificate(
            &mut rng,
            subject,
            &cert_recovered,
            &Sequential,
        ));

        // Slot pruning cleans up old state and rejects stale installs.
        assert_eq!(fixture.schemes[0].prune_slots(&8), 1);
        assert!(!fixture.schemes[0].has_presignature(&7));
        assert!(fixture.schemes[0].tag_row(&7).is_none());
    }

    #[test]
    fn uov_ip_batch_certificates_and_short_n5f1_tags() {
        let mut rng = test_rng();
        let (fixture, session, _) = setup_n3f1::<UovIp>(4, MacTagConfig::Full);
        let mut certs = Vec::new();
        let msgs = [
            b"view-1".as_slice(),
            b"view-2".as_slice(),
            b"view-3".as_slice(),
        ];
        for (slot, &msg) in msgs.iter().enumerate() {
            let shares = session.preprocess_one(&mut rng, &Sequential).unwrap();
            for (s, sh) in fixture.schemes.iter().zip(shares) {
                assert!(s.install_presignature(slot as u64, sh));
            }
            let sub = TestSubject::<Sha256Digest> {
                slot: slot as u64,
                msg,
                _marker: PhantomData,
            };
            let atts: Vec<_> = fixture.schemes[..3]
                .iter()
                .map(|s| s.sign::<Sha256Digest>(sub.clone()).unwrap())
                .collect();
            let Ok(cert) = fixture.schemes[0].optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                sub,
                atts,
                core::iter::empty(),
                &Sequential,
            ) else {
                panic!("uov_ip optimistic_assemble must succeed");
            };
            assert_eq!(cert.as_bytes().len(), UovIp::SIG_BYTES);
            certs.push(cert);
        }

        let batch: Vec<_> = msgs
            .iter()
            .enumerate()
            .map(|(i, &msg)| {
                (
                    TestSubject::<Sha256Digest> {
                        slot: i as u64,
                        msg,
                        _marker: PhantomData,
                    },
                    &certs[i],
                )
            })
            .collect();
        assert!(fixture.verifier.verify_certificates(
            &mut rng,
            NonEmpty::try_new(batch.into_iter()).unwrap(),
            &Sequential,
        ));

        // Verify N5f1 short Return-of-the-MAC tags (n = 6, f = 1, 4-byte tags).
        let associated = ed25519::certificate::mocks::participants(&mut rng, 6);
        let participants = associated.keys().clone();
        let t = participants.quorum::<N5f1>() as usize;
        assert_eq!(t, 5);
        let tag_cfg = MacTagConfig::recommended_short(2, 64);
        assert_eq!(tag_cfg.bytes(), 4);
        let (cpk, key_shares) = deal::<UovIp, _>(&mut rng, 6, t).unwrap();
        let mac_keys: Vec<_> = (0..6)
            .map(|_| VerifierMacKey::<UovIp>::random(&mut rng))
            .collect();
        let sess5 = CommitteeSession::<UovIp>::new_with_mac_size(
            &cpk,
            &key_shares[..t],
            mac_keys.clone(),
            tag_cfg.key_size(),
        )
        .unwrap();
        let schemes5: Vec<_> = mac_keys
            .into_iter()
            .enumerate()
            .map(|(i, mk)| {
                n5f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
                    b"n5f1-ns",
                    participants.clone(),
                    &cpk,
                    Participant::new(i as u32),
                    mk,
                    tag_cfg,
                )
                .unwrap()
            })
            .collect();
        let sh5 = sess5.preprocess_one(&mut rng, &Sequential).unwrap();
        for (s, sh) in schemes5.iter().zip(sh5) {
            assert!(s.install_presignature(1, sh));
        }
        let sub = TestSubject::<Sha256Digest> {
            slot: 1,
            msg: b"n5f1-short-tag-vote",
            _marker: PhantomData,
        };
        let att2 = schemes5[2].sign::<Sha256Digest>(sub.clone()).unwrap();
        let tag_for_0 = schemes5[2].tag_for(&1, Participant::new(0)).unwrap();
        assert_eq!(tag_for_0.as_bytes().len(), 4);
        assert!(schemes5[0].install_mac_tag(1, Participant::new(2), tag_for_0));
        assert!(schemes5[0].verify_attestation(&mut rng, sub, &att2, &Sequential));
    }

    #[test]
    fn file_slot_store_crash_recovery_and_fail_closed() {
        let mut rng = test_rng();
        let associated = ed25519::certificate::mocks::participants(&mut rng, 4);
        let participants = associated.keys().clone();
        let t = participants.quorum::<N3f1>() as usize;
        let (cpk, key_shares) = deal::<UovIII, _>(&mut rng, 4, t).unwrap();
        let mac_keys: Vec<_> = (0..4)
            .map(|_| VerifierMacKey::<UovIII>::random(&mut rng))
            .collect();
        let session = CommitteeSession::<UovIII>::new_with_mac_size(
            &cpk,
            &key_shares[..t],
            mac_keys.clone(),
            MacTagConfig::Full.key_size(),
        )
        .unwrap();
        let shares_slot1 = session.preprocess_one(&mut rng, &Sequential).unwrap();
        let shares_slot2 = session.preprocess_one(&mut rng, &Sequential).unwrap();

        let tmp_dir =
            std::env::temp_dir().join(format!("vinaigrette_wal_test_{}", std::process::id()));
        let wal_path = tmp_dir.join("signer0.wal");
        let _ = std::fs::remove_file(&wal_path);

        let sub1 = TestSubject::<Sha256Digest> {
            slot: 1,
            msg: b"block-1",
            _marker: PhantomData,
        };
        let sub1_conflict = TestSubject::<Sha256Digest> {
            slot: 1,
            msg: b"equivocating-block-1",
            _marker: PhantomData,
        };
        let sub2 = TestSubject::<Sha256Digest> {
            slot: 2,
            msg: b"block-2",
            _marker: PhantomData,
        };

        // Run 1: sign slot 1, then simulate a hard crash with a torn trailing WAL write.
        let att1_first = {
            let store = FileSlotStore::<UovIII, u64>::open(&wal_path).unwrap();
            let signer = n3f1::Scheme::<ed25519::PublicKey, UovIII>::signer_with_store(
                b"wal-ns",
                participants.clone(),
                &cpk,
                Participant::new(0),
                mac_keys[0].clone(),
                MacTagConfig::Full,
                store,
            )
            .unwrap();
            assert!(signer.install_presignature(1, shares_slot1[0].clone()));
            let att = signer.sign::<Sha256Digest>(sub1.clone()).unwrap();
            assert!(signer.tag_row(&1).is_some());
            att
        };
        // Append garbage torn tail to simulate mid-write crash.
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(&[WAL_RECORD_SIGNED, 0x20, 0x00, 0x00, 0x00, 0xde, 0xad])
                .unwrap();
            f.sync_all().unwrap();
        }

        // Run 2: restart from WAL; re-install presignature for slot 1 (as if presigner replayed).
        {
            let store = FileSlotStore::<UovIII, u64>::open(&wal_path).unwrap();
            let signer = n3f1::Scheme::<ed25519::PublicKey, UovIII>::signer_with_store(
                b"wal-ns",
                participants.clone(),
                &cpk,
                Participant::new(0),
                mac_keys[0].clone(),
                MacTagConfig::Full,
                store,
            )
            .unwrap();
            // Re-installing slot 1 is rejected because slot 1 is already durably burned.
            assert!(!signer.install_presignature(1, shares_slot1[0].clone()));
            // Identical replay returns the exact cached attestation + MAC tag row.
            let att1_replay = signer.sign::<Sha256Digest>(sub1.clone()).unwrap();
            assert_eq!(att1_first, att1_replay);
            assert!(signer.tag_row(&1).is_some());
            // Conflicting subject in slot 1 is permanently rejected even after restart.
            assert!(signer.sign::<Sha256Digest>(sub1_conflict.clone()).is_none());
            assert!(!signer.can_sign(&sub1_conflict));
            // Prune below slot 2 and verify min_slot persists across restart.
            signer.prune_slots(&2);
        }

        // Run 3: verify min_slot=2 persisted and hydrate_consumed_slot works.
        {
            let store = FileSlotStore::<UovIII, u64>::open(&wal_path).unwrap();
            let signer = n3f1::Scheme::<ed25519::PublicKey, UovIII>::signer_with_store(
                b"wal-ns",
                participants.clone(),
                &cpk,
                Participant::new(0),
                mac_keys[0].clone(),
                MacTagConfig::Full,
                store,
            )
            .unwrap();
            assert!(!signer.install_presignature(1, shares_slot1[0].clone()));
            assert!(signer.install_presignature(2, shares_slot2[0].clone()));
            let hydrated_partial = PartialSignature::<UovIII>::from_parts(
                &[0x11u8; UovIII::N],
                &[0x22u8; UovIII::SALT_BYTES],
            )
            .unwrap();
            assert!(signer.hydrate_consumed_slot::<Sha256Digest>(
                sub2.clone(),
                hydrated_partial.clone(),
                Vec::new(),
            ));
            let replayed = signer.sign::<Sha256Digest>(sub2).unwrap();
            assert_eq!(replayed.signature.get(), Some(&hydrated_partial));
            let sub2_conflict = TestSubject::<Sha256Digest> {
                slot: 2,
                msg: b"other-block-2",
                _marker: PhantomData,
            };
            assert!(signer.sign::<Sha256Digest>(sub2_conflict).is_none());
        }

        // Failing SlotStore causes sign() to fail closed (returns None, emits nothing).
        struct FailingStore;
        impl SlotStore<UovIII, u64> for FailingStore {
            type Error = &'static str;
            fn load(&self) -> Result<PersistedSlotState<UovIII, u64>, Self::Error> {
                Ok(PersistedSlotState::default())
            }
            fn persist_signed(
                &self,
                _: &u64,
                _: &SignedSlotRecord<UovIII>,
            ) -> Result<(), Self::Error> {
                Err("disk full")
            }
            fn persist_min_slot(&self, _: &u64) -> Result<(), Self::Error> {
                Err("disk full")
            }
        }
        let failing_signer = n3f1::Scheme::<ed25519::PublicKey, UovIII>::signer_with_store(
            b"wal-ns",
            participants,
            &cpk,
            Participant::new(0),
            mac_keys[0].clone(),
            MacTagConfig::Full,
            FailingStore,
        )
        .unwrap();
        assert!(failing_signer.install_presignature(1, shares_slot1[0].clone()));
        assert!(failing_signer.sign::<Sha256Digest>(sub1).is_none());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn n5f1_quorum_intersection_safety_rejects_f_byzantine_split() {
        let mut rng = test_rng();
        for (n, f) in [
            (6u32, 1usize),
            (10u32, 1usize),
            (11u32, 2usize),
            (16u32, 3usize),
            (51u32, 10usize),
        ] {
            let n_usize = n as usize;
            let honest = n_usize - f;
            let t_poly = (n_usize + f) / 2 + 1;
            // Core quorum-intersection invariant: f Byzantine nodes cannot reach t_poly on
            // two disjoint partitions of the (n - f) honest validators.
            assert!(
                2 * (t_poly - f) > honest,
                "safety violated for n={n}, f={f}, t_poly={t_poly}"
            );

            let associated = ed25519::certificate::mocks::participants(&mut rng, n);
            let participants = associated.keys().clone();
            let (cpk, key_shares) = deal::<UovIp, _>(&mut rng, n_usize, t_poly).unwrap();
            let mac_keys: Vec<_> = (0..n_usize)
                .map(|_| VerifierMacKey::<UovIp>::random(&mut rng))
                .collect();
            let session = CommitteeSession::<UovIp>::new_with_mac_size(
                &cpk,
                &key_shares[..t_poly],
                mac_keys.clone(),
                MacTagConfig::Full.key_size(),
            )
            .unwrap();
            let schemes: Vec<_> = mac_keys
                .into_iter()
                .enumerate()
                .map(|(i, mk)| {
                    n5f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
                        b"n5f1-safety-ns",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        mk,
                        MacTagConfig::Full,
                    )
                    .unwrap()
                })
                .collect();
            let verifier = n5f1::Scheme::<ed25519::PublicKey, UovIp>::certificate_verifier(
                b"n5f1-safety-ns",
                &cpk,
            )
            .unwrap();

            let shares = session.preprocess_one_no_mac(&mut rng, t_poly).unwrap();
            for (s, sh) in schemes.iter().zip(shares) {
                assert!(s.install_presignature(7, sh));
            }

            // Partition the (n - f) honest validators as evenly as possible into side A (block A)
            // and side B (block B); all f Byzantine validators equivocate and sign BOTH sides.
            let side_a_honest = honest / 2;
            let sub_a = TestSubject::<Sha256Digest> {
                slot: 7,
                msg: b"block-A",
                _marker: PhantomData,
            };
            let sub_b = TestSubject::<Sha256Digest> {
                slot: 7,
                msg: b"block-B",
                _marker: PhantomData,
            };

            let atts_a: Vec<_> = schemes[..side_a_honest]
                .iter()
                .map(|s| s.sign::<Sha256Digest>(sub_a.clone()).unwrap())
                .collect();
            let atts_b: Vec<_> = schemes[side_a_honest..honest]
                .iter()
                .map(|s| s.sign::<Sha256Digest>(sub_b.clone()).unwrap())
                .collect();
            // Byzantine indices [honest..n] sign both conflicting subjects (using raw share directly).
            // Even granting the adversary both partial shares, at least one side has < t_poly shares.
            let side_a_total = atts_a.len() + f;
            let side_b_total = atts_b.len() + f;
            assert!(
                side_a_total < t_poly || side_b_total < t_poly,
                "adversary must not reach t_poly={t_poly} on both sides (a={side_a_total}, b={side_b_total})"
            );

            // Verify that (t_poly - 1) genuine shares cannot assemble a valid certificate.
            let sub_all = TestSubject::<Sha256Digest> {
                slot: 8,
                msg: b"subthreshold",
                _marker: PhantomData,
            };
            let shares2 = session.preprocess_one_no_mac(&mut rng, t_poly).unwrap();
            for (s, sh) in schemes.iter().zip(shares2) {
                assert!(s.install_presignature(8, sh));
            }
            let sub_atts: Vec<_> = schemes[..t_poly - 1]
                .iter()
                .map(|s| s.sign::<Sha256Digest>(sub_all.clone()).unwrap())
                .collect();
            assert!(
                schemes[0]
                    .assemble(
                        NonEmpty::try_new(sub_atts.clone().into_iter()).unwrap(),
                        &Sequential
                    )
                    .is_err()
            );
            let err = schemes[0]
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    sub_all.clone(),
                    sub_atts,
                    core::iter::empty(),
                    &Sequential,
                )
                .expect_err("sub-threshold shares must not assemble");
            assert!(
                err.invalid.is_empty(),
                "zero-MAC must never falsely blame honest shares"
            );

            // Sanity: t_poly genuine shares DO assemble and verify cleanly.
            let exact_atts: Vec<_> = schemes[..t_poly]
                .iter()
                .map(|s| s.sign::<Sha256Digest>(sub_all.clone()).unwrap())
                .collect();
            let cert = schemes[0]
                .assemble(
                    NonEmpty::try_new(exact_atts.into_iter()).unwrap(),
                    &Sequential,
                )
                .unwrap();
            assert!(verifier.verify_certificate(&mut rng, sub_all, &cert, &Sequential));
        }
    }

    #[test]
    fn n5f1_optimistic_no_mac_rs_blame_recovers_all_fault_splits_without_false_blames() {
        let mut rng = test_rng();
        for (n, f) in [
            (6u32, 1usize),
            (11u32, 2usize),
            (16u32, 3usize),
            (51u32, 10usize),
        ] {
            let n_usize = n as usize;
            let honest = n_usize - f;
            let quorum = participants_quorum_n5f1(n);
            assert_eq!(quorum, honest);
            // Safe quorum-intersection threshold t_poly = (n + f) / 2 + 1 = 3f + 1.
            let t_poly = (n_usize + f) / 2 + 1;
            assert_eq!(t_poly, 3 * f + 1);

            let associated = ed25519::certificate::mocks::participants(&mut rng, n);
            let participants = associated.keys().clone();
            let (cpk, key_shares) = deal::<UovIp, _>(&mut rng, n_usize, t_poly).unwrap();
            let mac_keys: Vec<_> = (0..n_usize)
                .map(|_| VerifierMacKey::<UovIp>::random(&mut rng))
                .collect();
            let session = CommitteeSession::<UovIp>::new_with_mac_size(
                &cpk,
                &key_shares[..t_poly],
                mac_keys.clone(),
                MacTagConfig::Full.key_size(),
            )
            .unwrap();
            let schemes: Vec<_> = mac_keys
                .into_iter()
                .enumerate()
                .map(|(i, mk)| {
                    n5f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
                        b"n5f1-rs-blame-ns",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        mk,
                        MacTagConfig::Full,
                    )
                    .unwrap()
                })
                .collect();
            let verifier = n5f1::Scheme::<ed25519::PublicKey, UovIp>::certificate_verifier(
                b"n5f1-rs-blame-ns",
                &cpk,
            )
            .unwrap();

            // Test every fault split (b active cheaters, o = f - b offline) for b in {0, 1, f/2, f}.
            let mut b_cases = vec![0usize, 1, f / 2, f];
            b_cases.sort_unstable();
            b_cases.dedup();
            for (case_idx, b) in b_cases.into_iter().enumerate() {
                let slot = 100 + case_idx as u64;
                let shares = session.preprocess_one_no_mac(&mut rng, t_poly).unwrap();
                for (s, sh) in schemes.iter().zip(shares) {
                    assert_eq!(sh.mac_width, 0);
                    assert_eq!(sh.t, t_poly);
                    assert!(s.install_presignature(slot, sh));
                }
                assert!(schemes[0].tag_row(&slot).is_none());

                let subject = TestSubject::<Sha256Digest> {
                    slot,
                    msg: b"n5f1-no-mac-block",
                    _marker: PhantomData,
                };
                // All (n - f) honest voters + b active Byzantine voters arrive; o = f - b are offline.
                let arrived = honest + b;
                let mut atts: Vec<_> = schemes[..arrived]
                    .iter()
                    .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap())
                    .collect();

                if b == 0 {
                    let Ok(cert_honest) = schemes[0].optimistic_assemble::<_, Sha256Digest, _, _>(
                        &mut rng,
                        subject.clone(),
                        atts,
                        core::iter::empty(),
                        &Sequential,
                    ) else {
                        panic!("honest N5f1 quorum must assemble cleanly");
                    };
                    assert!(verifier.verify_certificate(
                        &mut rng,
                        subject,
                        &cert_honest,
                        &Sequential
                    ));
                    continue;
                }

                // Corrupt b voters at early indices in the SAME coordinate (byte 0) to
                // exercise worst-case colluding b-error Reed-Solomon decoding.
                let mut expected_cheaters = Vec::with_capacity(b);
                for k in 0..b {
                    let idx = 1 + k * 2;
                    expected_cheaters.push(Participant::new(idx as u32));
                    let orig = atts[idx].signature.get().unwrap();
                    let mut bad_s = orig.s_share().to_vec();
                    bad_s[0] ^= 0x80 ^ ((k as u8) + 1);
                    atts[idx].signature =
                        PartialSignature::<UovIp>::from_parts(&bad_s, orig.salt())
                            .unwrap()
                            .into();
                }

                // If we only have an intermediate subset (arrived < t_poly + 2b, e.g. quorum = 4f+1
                // when b = f), optimistic_assemble must NOT falsely blame any honest voter!
                if quorum < t_poly + 2 * b {
                    let inter = schemes[0]
                        .optimistic_assemble::<_, Sha256Digest, _, _>(
                            &mut rng,
                            subject.clone(),
                            atts[..quorum].to_vec(),
                            core::iter::empty(),
                            &Sequential,
                        )
                        .expect_err("insufficient parity must defer rather than forge");
                    assert!(
                        inter.invalid.is_empty(),
                        "intermediate zero-MAC attempt must never falsely blame honest voters (n={n}, f={f}, b={b})"
                    );
                    assert!(inter.verified.is_empty());

                    // Even at intermediate count, a wrong-salt share IS immediately caught without
                    // blaming any honest peer.
                    let mut with_bad_salt = atts[..quorum].to_vec();
                    let bad_salt_idx = expected_cheaters[0];
                    let orig = with_bad_salt[usize::from(bad_salt_idx)]
                        .signature
                        .get()
                        .unwrap();
                    let mut wrong_salt = orig.salt().to_vec();
                    wrong_salt[0] ^= 0xFF;
                    with_bad_salt[usize::from(bad_salt_idx)].signature =
                        PartialSignature::<UovIp>::from_parts(orig.s_share(), &wrong_salt)
                            .unwrap()
                            .into();
                    let salt_err = schemes[0]
                        .optimistic_assemble::<_, Sha256Digest, _, _>(
                            &mut rng,
                            subject.clone(),
                            with_bad_salt,
                            core::iter::empty(),
                            &Sequential,
                        )
                        .expect_err("wrong-salt share must be rejected");
                    assert_eq!(salt_err.invalid, vec![bad_salt_idx]);
                }

                // Once all (honest + b) votes arrive, parity = (honest + b) - t_poly = f + b >= 2b,
                // so Berlekamp-Welch uniquely recovers the UOV cert and pinpoints all b cheaters.
                let err = schemes[0]
                    .optimistic_assemble::<_, Sha256Digest, _, _>(
                        &mut rng,
                        subject.clone(),
                        atts,
                        core::iter::empty(),
                        &Sequential,
                    )
                    .expect_err("b corrupted shares must trigger RS blame");
                assert_eq!(err.invalid, expected_cheaters);
                assert_eq!(err.verified.len(), honest);

                let cert_recovered = schemes[0]
                    .assemble(
                        NonEmpty::try_new(err.verified.into_iter()).unwrap(),
                        &Sequential,
                    )
                    .unwrap();
                assert!(verifier.verify_certificate(
                    &mut rng,
                    subject,
                    &cert_recovered,
                    &Sequential
                ));
            }
        }
    }

    fn participants_quorum_n5f1(n: u32) -> usize {
        <N5f1 as commonware_utils::Faults>::quorum(n) as usize
    }

    #[test]
    fn missing_slot_optimistic_assemble_never_blames_honest_voters() {
        let mut rng = test_rng();
        // N3f1 lagging node (n = 4, t = 3) with NO local presignature installed for slot 55:
        // 1 Byzantine voter corrupts its share -> optimistic_assemble MUST defer with ZERO
        // false blames on honest voters rather than falling through to verify_attestations!
        {
            let associated = ed25519::certificate::mocks::participants(&mut rng, 4);
            let participants = associated.keys().clone();
            let (cpk, key_shares) = deal::<UovIp, _>(&mut rng, 4, 3).unwrap();
            let mac_keys: Vec<_> = (0..4)
                .map(|_| VerifierMacKey::<UovIp>::random(&mut rng))
                .collect();
            let session = CommitteeSession::<UovIp>::new_with_mac_size(
                &cpk,
                &key_shares[..3],
                mac_keys.clone(),
                MacTagConfig::Compact64.key_size(),
            )
            .unwrap();
            let schemes: Vec<_> = mac_keys
                .into_iter()
                .enumerate()
                .map(|(i, mk)| {
                    n3f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
                        b"missing-slot-n3f1",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        mk,
                        MacTagConfig::Compact64,
                    )
                    .unwrap()
                })
                .collect();
            let shares = session.preprocess_one(&mut rng, &Sequential).unwrap();
            // Peers 1..4 have slot 55 installed; lagging peer 0 does NOT!
            for i in 1..4 {
                assert!(schemes[i].install_presignature(55, shares[i].clone()));
            }
            let subject = TestSubject::<Sha256Digest> {
                slot: 55,
                msg: b"lagging-view",
                _marker: PhantomData,
            };
            let mut atts: Vec<_> = (1..4)
                .map(|i| schemes[i].sign::<Sha256Digest>(subject.clone()).unwrap())
                .collect();
            // Peer 3 sends a corrupted share.
            let orig = atts[2].signature.get().unwrap();
            let mut bad_s = orig.s_share().to_vec();
            bad_s[0] ^= 0xff;
            atts[2].signature = PartialSignature::<UovIp>::from_parts(&bad_s, orig.salt())
                .unwrap()
                .into();
            let err = schemes[0]
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    subject,
                    atts,
                    core::iter::empty(),
                    &Sequential,
                )
                .expect_err("corrupted N3f1 quorum without local slot must defer");
            assert!(
                err.invalid.is_empty(),
                "lagging node without local slot must NEVER falsely blame honest voters"
            );
            assert!(err.verified.is_empty());
        }

        // N5f1 lagging node (n = 6, f = 1, t_poly = 4) with NO local presignature installed:
        // default_poly_threshold = 4 lets it STILL recover and pinpoint the 1 cheater via RS!
        {
            let associated = ed25519::certificate::mocks::participants(&mut rng, 6);
            let participants = associated.keys().clone();
            let (cpk, key_shares) = deal::<UovIp, _>(&mut rng, 6, 4).unwrap();
            let mac_keys: Vec<_> = (0..6)
                .map(|_| VerifierMacKey::<UovIp>::random(&mut rng))
                .collect();
            let session = CommitteeSession::<UovIp>::new_with_mac_size(
                &cpk,
                &key_shares[..4],
                mac_keys.clone(),
                MacTagConfig::Compact64.key_size(),
            )
            .unwrap();
            let schemes: Vec<_> = mac_keys
                .into_iter()
                .enumerate()
                .map(|(i, mk)| {
                    n5f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
                        b"missing-slot-n5f1",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        mk,
                        MacTagConfig::Compact64,
                    )
                    .unwrap()
                })
                .collect();
            let lagging_verifier = n5f1::Scheme::<ed25519::PublicKey, UovIp>::verifier(
                b"missing-slot-n5f1",
                participants,
                &cpk,
                None,
                MacTagConfig::Compact64,
            )
            .unwrap();
            let shares = session.preprocess_one_no_mac(&mut rng, 4).unwrap();
            for (s, sh) in schemes.iter().zip(shares) {
                assert!(s.install_presignature(56, sh));
            }
            let subject = TestSubject::<Sha256Digest> {
                slot: 56,
                msg: b"lagging-n5f1",
                _marker: PhantomData,
            };
            let mut atts: Vec<_> = schemes
                .iter()
                .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap())
                .collect();
            let orig = atts[2].signature.get().unwrap();
            let mut bad_s = orig.s_share().to_vec();
            bad_s[0] ^= 0xff;
            atts[2].signature = PartialSignature::<UovIp>::from_parts(&bad_s, orig.salt())
                .unwrap()
                .into();
            let err = lagging_verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    subject,
                    atts,
                    core::iter::empty(),
                    &Sequential,
                )
                .expect_err(
                    "lagging N5f1 verifier should pinpoint cheater via default_poly_threshold",
                );
            assert_eq!(err.invalid, vec![Participant::new(2)]);
            assert_eq!(err.verified.len(), 5);
        }
    }

    #[test]
    fn install_mac_tag_caps_fabricated_future_slots() {
        let mut rng = test_rng();
        let associated = ed25519::certificate::mocks::participants(&mut rng, 4);
        let participants = associated.keys().clone();
        let (cpk, _) = deal::<UovIp, _>(&mut rng, 4, 3).unwrap();
        let mk = VerifierMacKey::<UovIp>::random(&mut rng);
        let scheme = n3f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
            b"cap-future-tags",
            participants,
            &cpk,
            Participant::new(0),
            mk,
            MacTagConfig::Compact64,
        )
        .unwrap();
        let tag = MacTag::from_slice(&[0xAB; 8]).unwrap();
        let mut accepted = 0usize;
        for v in 1..=(MAX_FUTURE_TAGS_PER_SIGNER as u64 + 200) {
            if scheme.install_mac_tag(v, Participant::new(1), tag) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, MAX_FUTURE_TAGS_PER_SIGNER);
    }

    #[test]
    fn file_slot_store_mid_file_corruption_fails_closed() {
        let mut rng = test_rng();
        let associated = ed25519::certificate::mocks::participants(&mut rng, 4);
        let participants = associated.keys().clone();
        let (cpk, key_shares) = deal::<UovIp, _>(&mut rng, 4, 3).unwrap();
        let mac_keys: Vec<_> = (0..4)
            .map(|_| VerifierMacKey::<UovIp>::random(&mut rng))
            .collect();
        let session = CommitteeSession::<UovIp>::new_with_mac_size(
            &cpk,
            &key_shares[..3],
            mac_keys.clone(),
            MacTagConfig::Compact64.key_size(),
        )
        .unwrap();

        let tmp_dir =
            std::env::temp_dir().join(format!("vinaigrette_wal_midcorrupt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let wal_path = tmp_dir.join("slots.wal");
        let store = FileSlotStore::<UovIp, u64>::open(&wal_path).unwrap();
        let signer = n3f1::Scheme::<ed25519::PublicKey, UovIp>::signer_with_store(
            b"wal-mid-corrupt",
            participants,
            &cpk,
            Participant::new(0),
            mac_keys[0].clone(),
            MacTagConfig::Compact64,
            store,
        )
        .unwrap();

        for slot in [1u64, 2u64] {
            let shares = session.preprocess_one(&mut rng, &Sequential).unwrap();
            assert!(signer.install_presignature(slot, shares[0].clone()));
            let sub = TestSubject::<Sha256Digest> {
                slot,
                msg: b"wal-slot-msg",
                _marker: PhantomData,
            };
            assert!(signer.sign::<Sha256Digest>(sub).is_some());
        }
        drop(signer);

        // Corrupt 1 bit inside record #1 (leaving record #2 intact after it):
        // FileSlotStore::open MUST fail closed with InvalidData rather than truncating record #2!
        let mut raw = std::fs::read(&wal_path).unwrap();
        raw[10] ^= 0x01;
        std::fs::write(&wal_path, &raw).unwrap();
        let err = FileSlotStore::<UovIp, u64>::open(&wal_path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
    #[test]
    fn file_slot_store_roundtrips_max_committee_uov_iii_full_tags() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "vinaigrette_wal_uoviii_n255_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let wal_path = tmp_dir.join("slots.wal");
        let store = FileSlotStore::<UovIII, u64>::open(&wal_path).unwrap();
        let partial =
            PartialSignature::<UovIII>::from_parts(&[0x55; UovIII::N], &[0x66; UovIII::SALT_BYTES])
                .unwrap();
        let tags: Vec<MacTag> = (0..255)
            .map(|i| MacTag::from_slice(&[i as u8; 16]).unwrap())
            .collect();
        let record = SignedSlotRecord {
            payload_digest: [0x11; 32],
            partial,
            tag_row: tags,
        };
        store.persist_signed(&42u64, &record).unwrap();
        drop(store);

        let reopened = FileSlotStore::<UovIII, u64>::open(&wal_path).unwrap();
        let loaded = reopened
            .load()
            .unwrap()
            .signed
            .get(&42u64)
            .cloned()
            .expect("record reloaded");
        assert_eq!(loaded.payload_digest, [0x11; 32]);
        assert_eq!(loaded.tag_row.len(), 255);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::{Certificate, PartialSignature};
    use crate::vinaigrette::{MacTag, UovIII, UovIp};
    use commonware_codec::conformance::CodecConformance;

    commonware_conformance::conformance_tests! {
        CodecConformance<MacTag>,
        CodecConformance<PartialSignature<UovIp>>,
        CodecConformance<Certificate<UovIp>>,
        CodecConformance<PartialSignature<UovIII>>,
        CodecConformance<Certificate<UovIII>>,
    }
}

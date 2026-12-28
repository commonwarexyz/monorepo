//! The libFuzzer-facing inputs, their config extensions and their decoders.
//!
//! Every input reads the composable static-extension format of
//! [`super::framing`]: fixed config extensions from byte 0, then the run's
//! byte tape, which seeds the deterministic runtime and every sampler in the
//! harness. The probe input puts its event program between its header and its
//! tape. The tape is never printed in `Debug` output.

use super::{
    MAX_ADVANCE_STEPS, MAX_CASES, MAX_EXTRA_HEIGHTS, MAX_JOIN_AFTER, MAX_JOINER_CRASH_STEPS,
    MAX_MAINTENANCE_INTERVAL, MAX_MINIMUM_EPOCH, MAX_POST_HEIGHTS, MAX_PREFIX_ROUNDS,
    MAX_PROBE_EVENTS, MAX_RAW_PAYLOAD, MAX_REQUIRED_HEIGHTS, MAX_RETAINED_BLOCKS,
    MAX_SERVED_HEIGHTS, MAX_SOURCE_HEIGHT, MAX_SYNC_BATCH, MAX_TERM_LENGTH, NUM_SOURCES,
    app::FaultArming,
    framing::{
        ConfigExtension, FramedInput, MIN_TAPE_LEN, PROBE_TAPE_TAG, extension, framed_arbitrary,
        index_aligned_pad,
    },
    stack::PipelineConfig,
};
use commonware_consensus::types::TermLength;
use commonware_glue::stateful::PruneConfig;
use commonware_utils::{NZU32, NZU64, NZUsize};
use std::{fmt, num::NonZeroU64};

/// Largest tape a run consumes.
pub(crate) const MAX_RAW_BYTES: usize = 32_768;

/// Largest restart schedule a run may draw.
pub(super) const MAX_RESTARTS: u8 = 3;

/// Draws, beside one for each length of the prefix, that script every round.
const WHOLE_RUN_DRAWS: u8 = 4;

/// Most requests a database-set sync keeps outstanding at once.
const MAX_OUTSTANDING_REQUESTS: u8 = 4;

/// Largest target-update channel a database-set sync uses.
const MAX_UPDATE_CHANNEL_SIZE: u8 = 4;

/// Largest density, out of eight, of delayed or divergent peer answers.
const MAX_PEER_DENSITY: u8 = 4;

/// A three-bit fault lane with this value disarms its deviation.
const DISARMED_LANE: u16 = 0x07;

// The bit widths of the extensions below hold exactly these ranges.
const _: () = {
    assert!(MAX_TERM_LENGTH == 4);
    assert!(MAX_MAINTENANCE_INTERVAL == 8);
    assert!(MAX_RETAINED_BLOCKS == 6);
    assert!(MAX_CASES == 64);
    assert!(MAX_SYNC_BATCH == 16);
    assert!(MAX_SERVED_HEIGHTS == 8);
    assert!(MAX_RESTARTS == 3);
    assert!(MAX_MINIMUM_EPOCH == 1);
    assert!(NUM_SOURCES == 3);
    assert!(SetShape::ALL.len() == 8);
};

/// Leader term length `1..=MAX_TERM_LENGTH` from its two-bit field.
fn term_length(bits: u8) -> TermLength {
    TermLength::new(NZU32!(u32::from(bits & 0x03) + 1))
}

/// The two-bit field of a leader term length.
fn term_bits(term_length: TermLength) -> u8 {
    (term_length.get().saturating_sub(1) as u8) & 0x03
}

/// The run length and leader term of a cluster target (1 byte).
///
/// `required_heights` (bits 0..=5): `1 + bits % MAX_REQUIRED_HEIGHTS`;
/// `term_length` (bits 6..=7): `1 + bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RunBaseExt {
    pub(crate) required_heights: u8,
    pub(crate) term_length: TermLength,
}

impl ConfigExtension for RunBaseExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = 0x30;

    fn mild_default() -> Self {
        Self {
            required_heights: 1,
            term_length: term_length(0),
        }
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            required_heights: 1 + (bytes[0] & 0x3f) % MAX_REQUIRED_HEIGHTS,
            term_length: term_length(bytes[0] >> 6),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] =
            (self.required_heights.saturating_sub(1) & 0x3f) | (term_bits(self.term_length) << 6);
    }
}

/// The database every node manages (1 byte): `DatabaseKind::ALL[byte % 6]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DatabaseExt {
    pub(crate) database: DatabaseKind,
}

impl ConfigExtension for DatabaseExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = 0x31;

    fn mild_default() -> Self {
        Self {
            database: DatabaseKind::Any,
        }
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            database: DatabaseKind::ALL[usize::from(bytes[0]) % DatabaseKind::ALL.len()],
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = self.database.tag();
    }
}

/// Periodic pruning, or none (2 bytes); zero is no pruning.
///
/// Byte 0: the mode (bits 0..=1), `maintenance_interval - 1` (bits 2..=4) and
/// `retained_marshal_blocks` (bits 5..=7, 7 reads as 0). Byte 1:
/// `retained_qmdb_blocks`, modulo `retained_marshal_blocks + 1`. With `HALF`
/// false a mode of 0 is no pruning (a quarter of the bytes); with `HALF` true
/// bit 0 clear is no pruning (half of them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PruneExt<const HALF: bool> {
    pub(crate) prune: Option<PruneControls>,
}

impl<const HALF: bool> ConfigExtension for PruneExt<HALF> {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = 0x32;

    fn mild_default() -> Self {
        Self { prune: None }
    }

    fn decode(bytes: &[u8]) -> Self {
        let (b0, b1) = (bytes[0], bytes[1]);
        let enabled = if HALF { b0 & 0x01 != 0 } else { b0 & 0x03 != 0 };
        let prune = enabled.then(|| {
            let marshal = b0 >> 5;
            let retained_marshal_blocks = if marshal > MAX_RETAINED_BLOCKS {
                0
            } else {
                marshal
            };
            PruneControls {
                maintenance_interval: 1 + ((b0 >> 2) & 0x07),
                retained_marshal_blocks,
                retained_qmdb_blocks: b1 % (retained_marshal_blocks + 1),
            }
        });
        Self { prune }
    }

    fn encode(&self, out: &mut [u8]) {
        let [b0, b1] = match self.prune {
            None => [0, 0],
            Some(prune) => [
                1 | ((prune.maintenance_interval.saturating_sub(1) & 0x07) << 2)
                    | ((prune.retained_marshal_blocks & 0x07) << 5),
                prune.retained_qmdb_blocks,
            ],
        };
        out[0] = b0;
        out[1] = b1;
    }
}

/// The restart schedule's length (1 byte): `1 + byte % MAX_RESTARTS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RestartsExt {
    pub(crate) restarts: u8,
}

impl ConfigExtension for RestartsExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = 0x33;

    fn mild_default() -> Self {
        Self { restarts: 1 }
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            restarts: 1 + bytes[0] % MAX_RESTARTS,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = self.restarts.saturating_sub(1);
    }
}

/// The Twins scenario controls (4 bytes).
///
/// Byte 0: `case_selector` (bits 0..=5) and `sustained` (bit 6). Byte 1: the
/// prefix, `byte % 20`: below `MAX_PREFIX_ROUNDS` it scripts that many rounds
/// plus one, otherwise every round. Bytes 2..=3, little-endian: one three-bit
/// lane per deviation (reject, abstain, divergent, decline), armed unless the
/// lane is 7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TwinsExt {
    pub(crate) case_selector: u16,
    pub(crate) sustained: bool,
    pub(crate) prefix: Option<u8>,
    pub(crate) faults: FaultArming,
}

impl ConfigExtension for TwinsExt {
    const LEN: usize = 4;
    const FALLBACK_TAG: u8 = 0x34;

    fn mild_default() -> Self {
        Self::decode(&[0; Self::LEN])
    }

    fn decode(bytes: &[u8]) -> Self {
        let sample = bytes[1] % (MAX_PREFIX_ROUNDS + WHOLE_RUN_DRAWS);
        let word = u16::from_le_bytes([bytes[2], bytes[3]]);
        let armed = |shift: u16| (word >> shift) & DISARMED_LANE != DISARMED_LANE;
        Self {
            case_selector: u16::from(bytes[0] & 0x3f),
            sustained: bytes[0] & 0x40 != 0,
            prefix: (sample < MAX_PREFIX_ROUNDS).then_some(sample + 1),
            faults: FaultArming {
                reject_verification: armed(0),
                abstain_verification: armed(3),
                divergent_proposal: armed(6),
                decline_proposal: armed(9),
            },
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.case_selector % MAX_CASES as u16) as u8 | (u8::from(self.sustained) << 6);
        out[1] = match self.prefix {
            Some(rounds) => rounds.saturating_sub(1),
            None => MAX_PREFIX_ROUNDS,
        };
        let lane = |armed: bool| if armed { 0 } else { DISARMED_LANE };
        let word = lane(self.faults.reject_verification)
            | (lane(self.faults.abstain_verification) << 3)
            | (lane(self.faults.divergent_proposal) << 6)
            | (lane(self.faults.decline_proposal) << 9);
        out[2..4].copy_from_slice(&word.to_le_bytes());
    }
}

/// The late joiner's controls (3 bytes).
///
/// Byte 0: `join_after`, `1 + byte % MAX_JOIN_AFTER`. Byte 1: `sync_batch - 1`
/// (bits 0..=3), whether the joiner crashes (bit 4) and `restarts` (bits
/// 5..=6). Byte 2: the joiner's crash steps, modulo
/// `MAX_JOINER_CRASH_STEPS + 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StateSyncExt {
    pub(crate) join_after: u8,
    pub(crate) sync_batch: NonZeroU64,
    pub(crate) joiner_crash: Option<u8>,
    pub(crate) restarts: u8,
}

impl ConfigExtension for StateSyncExt {
    const LEN: usize = 3;
    const FALLBACK_TAG: u8 = 0x35;

    fn mild_default() -> Self {
        Self {
            join_after: 1,
            sync_batch: NZU64!(1),
            joiner_crash: None,
            restarts: 0,
        }
    }

    fn decode(bytes: &[u8]) -> Self {
        let (b0, b1, b2) = (bytes[0], bytes[1], bytes[2]);
        Self {
            join_after: 1 + b0 % MAX_JOIN_AFTER,
            sync_batch: NZU64!(u64::from(b1 & 0x0f) + 1),
            joiner_crash: (b1 & 0x10 != 0).then_some(b2 % (MAX_JOINER_CRASH_STEPS + 1)),
            restarts: (b1 >> 5) & 0x03,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = self.join_after.saturating_sub(1);
        out[1] = (self.sync_batch.get().saturating_sub(1) as u8 & 0x0f)
            | (u8::from(self.joiner_crash.is_some()) << 4)
            | ((self.restarts & 0x03) << 5);
        out[2] = self.joiner_crash.unwrap_or(0);
    }
}

/// The database-set target's controls (5 bytes).
///
/// Byte 0: `shape` (bits 0..=2), `served_heights - 1` (bits 3..=5) and
/// `max_outstanding_requests - 1` (bits 6..=7). Byte 1: `fetch_batch_size - 1`
/// (bits 0..=3) and `apply_batch_size - 1` (bits 4..=7). Byte 2:
/// `extra_heights`, bits 0..=5 modulo `MAX_EXTRA_HEIGHTS + 1`, and
/// `update_channel_size - 1` (bits 6..=7). Byte 3: `post_heights`, bits 0..=3
/// modulo `MAX_POST_HEIGHTS + 1`, and the divergent density, bits 4..=7 modulo
/// `MAX_PEER_DENSITY + 1`. Byte 4: the delayed density, modulo
/// `MAX_PEER_DENSITY + 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DbSyncExt {
    pub(crate) shape: SetShape,
    pub(crate) served_heights: u8,
    pub(crate) extra_heights: u8,
    pub(crate) post_heights: u8,
    pub(crate) sync: SyncControls,
    pub(crate) peer: PeerControls,
}

impl ConfigExtension for DbSyncExt {
    const LEN: usize = 5;
    const FALLBACK_TAG: u8 = 0x36;

    fn mild_default() -> Self {
        Self::decode(&[0; Self::LEN])
    }

    fn decode(bytes: &[u8]) -> Self {
        let (b0, b1, b2, b3, b4) = (bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]);
        Self {
            shape: SetShape::ALL[usize::from(b0 & 0x07)],
            served_heights: 1 + ((b0 >> 3) & 0x07),
            extra_heights: (b2 & 0x3f) % (MAX_EXTRA_HEIGHTS + 1),
            post_heights: (b3 & 0x0f) % (MAX_POST_HEIGHTS + 1),
            sync: SyncControls {
                fetch_batch_size: NZU64!(u64::from(b1 & 0x0f) + 1),
                apply_batch_size: NZU64!(u64::from(b1 >> 4) + 1),
                max_outstanding_requests: 1 + (b0 >> 6) % MAX_OUTSTANDING_REQUESTS,
                update_channel_size: 1 + (b2 >> 6) % MAX_UPDATE_CHANNEL_SIZE,
            },
            peer: PeerControls {
                divergent: (b3 >> 4) % (MAX_PEER_DENSITY + 1),
                delayed: b4 % (MAX_PEER_DENSITY + 1),
            },
        }
    }

    fn encode(&self, out: &mut [u8]) {
        let batch = |size: NonZeroU64| size.get().saturating_sub(1) as u8 & 0x0f;
        out[0] = self.shape.index()
            | ((self.served_heights.saturating_sub(1) & 0x07) << 3)
            | ((self.sync.max_outstanding_requests.saturating_sub(1) & 0x03) << 6);
        out[1] = batch(self.sync.fetch_batch_size) | (batch(self.sync.apply_batch_size) << 4);
        out[2] = (self.extra_heights & 0x3f)
            | ((self.sync.update_channel_size.saturating_sub(1) & 0x03) << 6);
        out[3] = (self.post_heights & 0x0f) | ((self.peer.divergent & 0x0f) << 4);
        out[4] = self.peer.delayed;
    }
}

/// Source heights `0..=MAX_SOURCE_HEIGHT` are the digits of the source word
/// in this radix.
const SOURCE_RADIX: u16 = MAX_SOURCE_HEIGHT as u16 + 1;

/// Every combination of source heights.
const SOURCE_COMBINATIONS: u16 = SOURCE_RADIX.pow(NUM_SOURCES as u32);

/// The probe target's header (3 bytes).
///
/// Bytes 0..=1, little-endian, modulo the 216 combinations: the source heights
/// as base-6 digits, source 0 lowest. Byte 2: whether each source is
/// unverifiable (bits 0..=2) and the minimum epoch (bit 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProbeHeaderExt {
    pub(crate) sources: [u8; NUM_SOURCES as usize],
    pub(crate) unverifiable: [bool; NUM_SOURCES as usize],
    pub(crate) minimum_epoch: u8,
}

impl ConfigExtension for ProbeHeaderExt {
    const LEN: usize = 3;
    const FALLBACK_TAG: u8 = 0x38;

    fn mild_default() -> Self {
        Self {
            sources: [0; NUM_SOURCES as usize],
            unverifiable: [false; NUM_SOURCES as usize],
            minimum_epoch: 0,
        }
    }

    fn decode(bytes: &[u8]) -> Self {
        let mut word = u16::from_le_bytes([bytes[0], bytes[1]]) % SOURCE_COMBINATIONS;
        let mut sources = [0u8; NUM_SOURCES as usize];
        for source in &mut sources {
            *source = (word % SOURCE_RADIX) as u8;
            word /= SOURCE_RADIX;
        }
        let mut unverifiable = [false; NUM_SOURCES as usize];
        for (index, source) in unverifiable.iter_mut().enumerate() {
            *source = bytes[2] & (1 << index) != 0;
        }
        Self {
            sources,
            unverifiable,
            minimum_epoch: (bytes[2] >> NUM_SOURCES) & 0x01,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        let word = self.sources.iter().rev().fold(0u16, |word, source| {
            word * SOURCE_RADIX + u16::from(*source) % SOURCE_RADIX
        });
        out[0..2].copy_from_slice(&word.to_le_bytes());
        let flags = self
            .unverifiable
            .iter()
            .enumerate()
            .fold(0u8, |flags, (index, source)| {
                flags | (u8::from(*source) << index)
            });
        out[2] = flags | ((self.minimum_epoch & 0x01) << NUM_SOURCES);
    }
}

/// The extensions of the Twins targets (5 bytes).
pub(crate) type TwinsLayout = (RunBaseExt, TwinsExt);

/// The extensions of the database-adapter Twins targets (6 bytes).
pub(crate) type TwinsDbLayout = (DatabaseExt, RunBaseExt, TwinsExt);

/// The extensions of the restart target (4 bytes).
pub(crate) type RestartsLayout = (RunBaseExt, RestartsExt, PruneExt<false>);

/// The extensions of the database-adapter restart target and of the inner
/// input of the clogged one (5 bytes).
pub(crate) type DbRestartsLayout = (DatabaseExt, RunBaseExt, RestartsExt, PruneExt<true>);

/// The extensions of the rollback target (4 bytes).
pub(crate) type RollbackDbLayout = (DatabaseExt, RunBaseExt, PruneExt<false>);

/// The extensions of the state-sync target (6 bytes).
pub(crate) type StateSyncLayout = (RunBaseExt, StateSyncExt, PruneExt<true>);

/// The extensions of the database-set target (5 bytes).
pub(crate) type DbSyncLayout = (DbSyncExt,);

/// One run of the stateful twins target.
#[derive(Clone)]
pub struct StatefulTwinsFuzzInput {
    /// Selects one case from the sampled twins scenario set.
    pub case_selector: u16,
    /// Repeat one partition pattern across the adversarial prefix.
    pub sustained: bool,
    /// The adversarial prefix: the leading rounds the twins scenario scripts,
    /// from 1 to 16, or `None` if it scripts every round and the run has no
    /// synchronous suffix.
    pub prefix: Option<u8>,
    /// Which deviations the faulty application may take.
    pub faults: FaultArming,
    /// Heights each correct node must deliver, past the script's last round,
    /// before the run ends.
    pub required_heights: u8,
    /// Leader term length. A term longer than one view makes the scenario's
    /// scripted leader stable across several views.
    pub term_length: TermLength,
    /// Byte tape seeding the deterministic runtime, the scenario sampler, the
    /// fault schedule, and the restart schedule.
    pub raw_bytes: Vec<u8>,
}

impl StatefulTwinsFuzzInput {
    /// Decodes the fuzzer's input `raw` (`TwinsLayout`).
    pub fn decode(raw: &[u8]) -> Self {
        let FramedInput {
            extensions: (base, twins),
            tape,
        } = FramedInput::<TwinsLayout>::decode(raw);
        Self::from_parts(base, twins, tape)
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        FramedInput {
            extensions: self.parts(),
            tape: self.raw_bytes.clone(),
        }
        .encode()
    }

    fn from_parts(base: RunBaseExt, twins: TwinsExt, raw_bytes: Vec<u8>) -> Self {
        Self {
            case_selector: twins.case_selector,
            sustained: twins.sustained,
            prefix: twins.prefix,
            faults: twins.faults,
            required_heights: base.required_heights,
            term_length: base.term_length,
            raw_bytes,
        }
    }

    const fn parts(&self) -> (RunBaseExt, TwinsExt) {
        (
            RunBaseExt {
                required_heights: self.required_heights,
                term_length: self.term_length,
            },
            TwinsExt {
                case_selector: self.case_selector,
                sustained: self.sustained,
                prefix: self.prefix,
                faults: self.faults,
            },
        )
    }

    /// Deterministic per-run pipeline configuration seeded from this input's
    /// decoded controls and byte tape.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        let faults = u8::from(self.faults.reject_verification)
            | (u8::from(self.faults.abstain_verification) << 1)
            | (u8::from(self.faults.divergent_proposal) << 2)
            | (u8::from(self.faults.decline_proposal) << 3);
        let [sel_lo, sel_hi] = self.case_selector.to_le_bytes();
        let knobs = [
            sel_lo,
            sel_hi,
            u8::from(self.sustained),
            self.prefix.unwrap_or(0),
            faults,
            self.required_heights,
            self.term_length.get() as u8,
        ];
        PipelineConfig::draw(&knobs, &self.raw_bytes, self.term_length)
    }
}

impl fmt::Debug for StatefulTwinsFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulTwinsFuzzInput")
            .field("case_selector", &self.case_selector)
            .field("sustained", &self.sustained)
            .field("prefix", &self.prefix)
            .field("faults", &self.faults)
            .field("required_heights", &self.required_heights)
            .field("term_length", &self.term_length)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

/// One run of the database-adapter twins target: the twins target's controls
/// over a selected adapter class.
#[derive(Clone)]
pub struct StatefulTwinsDbFuzzInput {
    /// The database every engine manages.
    pub database: DatabaseKind,
    /// The twins target's controls and tape.
    pub twins: StatefulTwinsFuzzInput,
}

impl StatefulTwinsDbFuzzInput {
    /// Decodes the fuzzer's input `raw` (`TwinsDbLayout`) in one pass.
    pub fn decode(raw: &[u8]) -> Self {
        let FramedInput {
            extensions: (database, base, twins),
            tape,
        } = FramedInput::<TwinsDbLayout>::decode(raw);
        Self {
            database: database.database,
            twins: StatefulTwinsFuzzInput::from_parts(base, twins, tape),
        }
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        let (base, twins) = self.twins.parts();
        FramedInput {
            extensions: (
                DatabaseExt {
                    database: self.database,
                },
                base,
                twins,
            ),
            tape: self.twins.raw_bytes.clone(),
        }
        .encode()
    }

    /// Deterministic per-run pipeline configuration of the twins run this
    /// input dispatches to.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        self.twins.pipeline()
    }
}

impl fmt::Debug for StatefulTwinsDbFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulTwinsDbFuzzInput")
            .field("database", &self.database)
            .field("twins", &self.twins)
            .finish()
    }
}

/// The periodic pruning every node in a restart run performs.
///
/// The stateful actor prunes marshal and QMDB history behind its
/// acknowledgement window; the retention windows here are what it keeps
/// beyond that. QMDB retention never exceeds marshal retention, which the
/// actor asserts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruneControls {
    /// Finalized blocks between pruning attempts.
    pub maintenance_interval: u8,
    /// Finalized blocks retained in marshal beyond the acknowledgement window.
    pub retained_marshal_blocks: u8,
    /// Finalized blocks' worth of operations retained in QMDB beyond the
    /// acknowledgement window, at most `retained_marshal_blocks`.
    pub retained_qmdb_blocks: u8,
}

impl PruneControls {
    /// The actor configuration these controls name.
    pub fn config(self) -> PruneConfig {
        PruneConfig {
            maintenance_interval: NZUsize!(usize::from(self.maintenance_interval)),
            retained_marshal_blocks: usize::from(self.retained_marshal_blocks),
            retained_qmdb_blocks: usize::from(self.retained_qmdb_blocks),
        }
    }
}

/// One run of the stateful restart target.
///
/// Every identity is correct here; the only fault is environmental.
#[derive(Clone)]
pub struct StatefulRestartsFuzzInput {
    /// Heights each node must apply before the run ends.
    pub required_heights: u8,
    /// Leader term length.
    pub term_length: TermLength,
    /// Number of scheduled crash/restart events over correct identities.
    pub restarts: u8,
    /// Periodic pruning, or none.
    pub prune: Option<PruneControls>,
    /// Byte tape seeding the deterministic runtime and the restart schedule.
    pub raw_bytes: Vec<u8>,
}

/// Encodes optional pruning controls into a fixed 4-byte tag for pipeline
/// stream seeding.
const fn prune_knob_bytes(prune: Option<PruneControls>) -> [u8; 4] {
    match prune {
        None => [0, 0, 0, 0],
        Some(p) => [
            1,
            p.maintenance_interval,
            p.retained_marshal_blocks,
            p.retained_qmdb_blocks,
        ],
    }
}

/// Encodes restart controls into a fixed 7-byte knob slice shared by the
/// restart and database-adapter targets so `DatabaseKind::Any` matches the
/// restart target identically.
const fn restart_knob_bytes(
    required_heights: u8,
    term_length: TermLength,
    restarts: u8,
    prune: Option<PruneControls>,
) -> [u8; 7] {
    let [p0, p1, p2, p3] = prune_knob_bytes(prune);
    [
        required_heights,
        term_length.get() as u8,
        restarts,
        p0,
        p1,
        p2,
        p3,
    ]
}

impl StatefulRestartsFuzzInput {
    /// Decodes the fuzzer's input `raw` (`RestartsLayout`).
    pub fn decode(raw: &[u8]) -> Self {
        let FramedInput {
            extensions: (base, restarts, prune),
            tape,
        } = FramedInput::<RestartsLayout>::decode(raw);
        Self {
            required_heights: base.required_heights,
            term_length: base.term_length,
            restarts: restarts.restarts,
            prune: prune.prune,
            raw_bytes: tape,
        }
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        FramedInput::<RestartsLayout> {
            extensions: (
                RunBaseExt {
                    required_heights: self.required_heights,
                    term_length: self.term_length,
                },
                RestartsExt {
                    restarts: self.restarts,
                },
                PruneExt { prune: self.prune },
            ),
            tape: self.raw_bytes.clone(),
        }
        .encode()
    }

    /// Deterministic per-run pipeline configuration seeded from this input's
    /// decoded controls and byte tape.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        let knobs = restart_knob_bytes(
            self.required_heights,
            self.term_length,
            self.restarts,
            self.prune,
        );
        PipelineConfig::draw(&knobs, &self.raw_bytes, self.term_length)
    }
}

impl fmt::Debug for StatefulRestartsFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulRestartsFuzzInput")
            .field("required_heights", &self.required_heights)
            .field("term_length", &self.term_length)
            .field("restarts", &self.restarts)
            .field("prune", &self.prune)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

/// One database-adapter class the database target can select.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseKind {
    /// The `any` adapter: keyed reads and writes.
    Any,
    /// The `current` adapter: keyed reads and writes over a grafted database
    /// whose canonical root differs from its operations root.
    Current,
    /// The journaled immutable adapter: fresh-key inserts.
    ImmutableStandard,
    /// The compact immutable adapter: fresh-key inserts, no historical reads.
    ImmutableCompact,
    /// The journaled keyless adapter: appends.
    KeylessStandard,
    /// The compact keyless adapter: appends, no historical reads.
    KeylessCompact,
}

impl DatabaseKind {
    /// Every adapter class, in selector order.
    pub const ALL: [Self; 6] = [
        Self::Any,
        Self::Current,
        Self::ImmutableStandard,
        Self::ImmutableCompact,
        Self::KeylessStandard,
        Self::KeylessCompact,
    ];

    /// Stable byte tag for pipeline stream seeding: the selector index.
    const fn tag(self) -> u8 {
        match self {
            Self::Any => 0,
            Self::Current => 1,
            Self::ImmutableStandard => 2,
            Self::ImmutableCompact => 3,
            Self::KeylessStandard => 4,
            Self::KeylessCompact => 5,
        }
    }
}

/// One run of the database-adapter target: the restart target's controls over
/// a selected adapter class.
#[derive(Clone)]
pub struct StatefulDbRestartsFuzzInput {
    /// The database every node manages.
    pub database: DatabaseKind,
    /// Heights each node must apply before the run ends.
    pub required_heights: u8,
    /// Leader term length.
    pub term_length: TermLength,
    /// Number of scheduled crash/restart events over correct identities.
    pub restarts: u8,
    /// Periodic pruning, or none.
    pub prune: Option<PruneControls>,
    /// Byte tape seeding the deterministic runtime and the restart schedule.
    pub raw_bytes: Vec<u8>,
}

impl StatefulDbRestartsFuzzInput {
    /// Decodes the fuzzer's input `raw` (`DbRestartsLayout`).
    pub fn decode(raw: &[u8]) -> Self {
        Self::from_layout(FramedInput::decode(raw))
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.clone().into_layout().encode()
    }

    fn from_layout(framed: FramedInput<DbRestartsLayout>) -> Self {
        let FramedInput {
            extensions: (database, base, restarts, prune),
            tape,
        } = framed;
        Self {
            database: database.database,
            required_heights: base.required_heights,
            term_length: base.term_length,
            restarts: restarts.restarts,
            prune: prune.prune,
            raw_bytes: tape,
        }
    }

    fn into_layout(self) -> FramedInput<DbRestartsLayout> {
        FramedInput {
            extensions: (
                DatabaseExt {
                    database: self.database,
                },
                RunBaseExt {
                    required_heights: self.required_heights,
                    term_length: self.term_length,
                },
                RestartsExt {
                    restarts: self.restarts,
                },
                PruneExt { prune: self.prune },
            ),
            tape: self.raw_bytes,
        }
    }

    /// Deterministic per-run pipeline configuration matching the restart
    /// controls that this run dispatches to.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        let knobs = restart_knob_bytes(
            self.required_heights,
            self.term_length,
            self.restarts,
            self.prune,
        );
        PipelineConfig::draw(&knobs, &self.raw_bytes, self.term_length)
    }

    /// Split into the selected adapter and the restart controls it runs under.
    pub(super) fn into_controls(self) -> (DatabaseKind, StatefulRestartsFuzzInput) {
        (
            self.database,
            StatefulRestartsFuzzInput {
                required_heights: self.required_heights,
                term_length: self.term_length,
                restarts: self.restarts,
                prune: self.prune,
                raw_bytes: self.raw_bytes,
            },
        )
    }
}

#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
impl super::framing::FramedInner for StatefulDbRestartsFuzzInput {
    type Config = DbRestartsLayout;

    fn from_framed(framed: FramedInput<Self::Config>) -> Self {
        Self::from_layout(framed)
    }

    fn into_framed(self) -> FramedInput<Self::Config> {
        self.into_layout()
    }
}

impl fmt::Debug for StatefulDbRestartsFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulDbRestartsFuzzInput")
            .field("database", &self.database)
            .field("required_heights", &self.required_heights)
            .field("term_length", &self.term_length)
            .field("restarts", &self.restarts)
            .field("prune", &self.prune)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

/// One run of the rollback target: the database-adapter target's controls
/// without a restart count. The rollback's leader crashes at most once, and
/// its plan is drawn from the tape.
#[derive(Clone)]
pub struct StatefulRollbackDbFuzzInput {
    /// The database every node manages.
    pub database: DatabaseKind,
    /// Heights each node must apply, in views after the rollback's target
    /// term, before the run ends.
    pub required_heights: u8,
    /// Leader term length.
    pub term_length: TermLength,
    /// Periodic pruning, or none.
    pub prune: Option<PruneControls>,
    /// Byte tape seeding the deterministic runtime and, read through a tag,
    /// the rollback plan.
    pub raw_bytes: Vec<u8>,
}

impl StatefulRollbackDbFuzzInput {
    /// Decodes the fuzzer's input `raw` (`RollbackDbLayout`).
    pub fn decode(raw: &[u8]) -> Self {
        let FramedInput {
            extensions: (database, base, prune),
            tape,
        } = FramedInput::<RollbackDbLayout>::decode(raw);
        Self {
            database: database.database,
            required_heights: base.required_heights,
            term_length: base.term_length,
            prune: prune.prune,
            raw_bytes: tape,
        }
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        FramedInput::<RollbackDbLayout> {
            extensions: (
                DatabaseExt {
                    database: self.database,
                },
                RunBaseExt {
                    required_heights: self.required_heights,
                    term_length: self.term_length,
                },
                PruneExt { prune: self.prune },
            ),
            tape: self.raw_bytes.clone(),
        }
        .encode()
    }

    /// Deterministic per-run pipeline configuration seeded from this input's
    /// decoded controls and byte tape.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        let [p0, p1, p2, p3] = prune_knob_bytes(self.prune);
        let knobs = [
            self.database.tag(),
            self.required_heights,
            self.term_length.get() as u8,
            p0,
            p1,
            p2,
            p3,
        ];
        PipelineConfig::draw(&knobs, &self.raw_bytes, self.term_length)
    }
}

impl fmt::Debug for StatefulRollbackDbFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulRollbackDbFuzzInput")
            .field("database", &self.database)
            .field("required_heights", &self.required_heights)
            .field("term_length", &self.term_length)
            .field("prune", &self.prune)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

/// One run of the state-sync target: three serving nodes, a late joiner
/// that peer syncs, and restarts over all of them.
#[derive(Clone)]
pub struct StatefulStateSyncFuzzInput {
    /// Heights each node, the joiner included, must apply before the run
    /// ends.
    pub required_heights: u8,
    /// Leader term length.
    pub term_length: TermLength,
    /// Heights the serving nodes apply before the joiner starts.
    pub join_after: u8,
    /// Operations the joiner fetches and applies per sync step.
    pub sync_batch: NonZeroU64,
    /// Crash the joiner once, before the general restart schedule, at the
    /// stage of its life these steps pick: below 14, during its sync, that
    /// many steps of ten simulated milliseconds after it starts, so a sync in
    /// flight is interrupted and must resume; below 28, at its handoff, its
    /// first applied height; from 28 on, once it has applied two to five
    /// heights, at most one fewer than `required_heights` (at once, during the
    /// sync, when that is one). A stage the joiner does not reach within three
    /// seconds crashes it where it is.
    pub joiner_crash: Option<u8>,
    /// Number of scheduled crash/restart events over every node.
    pub restarts: u8,
    /// Periodic pruning on every node, or none.
    pub prune: Option<PruneControls>,
    /// Byte tape seeding the deterministic runtime and the restart schedule.
    pub raw_bytes: Vec<u8>,
}

impl StatefulStateSyncFuzzInput {
    /// Decodes the fuzzer's input `raw` (`StateSyncLayout`).
    pub fn decode(raw: &[u8]) -> Self {
        let FramedInput {
            extensions: (base, sync, prune),
            tape,
        } = FramedInput::<StateSyncLayout>::decode(raw);
        Self {
            required_heights: base.required_heights,
            term_length: base.term_length,
            join_after: sync.join_after,
            sync_batch: sync.sync_batch,
            joiner_crash: sync.joiner_crash,
            restarts: sync.restarts,
            prune: prune.prune,
            raw_bytes: tape,
        }
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        FramedInput::<StateSyncLayout> {
            extensions: (
                RunBaseExt {
                    required_heights: self.required_heights,
                    term_length: self.term_length,
                },
                StateSyncExt {
                    join_after: self.join_after,
                    sync_batch: self.sync_batch,
                    joiner_crash: self.joiner_crash,
                    restarts: self.restarts,
                },
                PruneExt { prune: self.prune },
            ),
            tape: self.raw_bytes.clone(),
        }
        .encode()
    }

    /// Deterministic per-run pipeline configuration seeded from this input's
    /// decoded controls and byte tape.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        let [p0, p1, p2, p3] = prune_knob_bytes(self.prune);
        let (crash_tag, crash_steps) = match self.joiner_crash {
            None => (0, 0),
            Some(steps) => (1, steps),
        };
        let knobs = [
            self.required_heights,
            self.term_length.get() as u8,
            self.join_after,
            self.sync_batch.get() as u8,
            crash_tag,
            crash_steps,
            self.restarts,
            p0,
            p1,
            p2,
            p3,
        ];
        PipelineConfig::draw(&knobs, &self.raw_bytes, self.term_length)
    }
}

impl fmt::Debug for StatefulStateSyncFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulStateSyncFuzzInput")
            .field("required_heights", &self.required_heights)
            .field("term_length", &self.term_length)
            .field("join_after", &self.join_after)
            .field("sync_batch", &self.sync_batch)
            .field("joiner_crash", &self.joiner_crash)
            .field("restarts", &self.restarts)
            .field("prune", &self.prune)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

/// One shape of database set the database-set target can sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetShape {
    /// A single database of one adapter class.
    Single(DatabaseKind),
    /// An `any` database beside a compact immutable one.
    Pair,
    /// A `current` database beside a journaled and a compact keyless one.
    Triple,
}

impl SetShape {
    /// Every shape, in selector order.
    pub const ALL: [Self; 8] = [
        Self::Single(DatabaseKind::Any),
        Self::Single(DatabaseKind::Current),
        Self::Single(DatabaseKind::ImmutableStandard),
        Self::Single(DatabaseKind::ImmutableCompact),
        Self::Single(DatabaseKind::KeylessStandard),
        Self::Single(DatabaseKind::KeylessCompact),
        Self::Pair,
        Self::Triple,
    ];

    /// The shape's selector index in [`Self::ALL`].
    const fn index(self) -> u8 {
        match self {
            Self::Single(database) => database.tag(),
            Self::Pair => 6,
            Self::Triple => 7,
        }
    }
}

/// The sync engine tuning a database-set run syncs under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncControls {
    /// Operations fetched per request.
    pub fetch_batch_size: NonZeroU64,
    /// Operations applied per local step.
    pub apply_batch_size: NonZeroU64,
    /// Outstanding requests at once.
    pub max_outstanding_requests: u8,
    /// Capacity of the per-database target-update channels and of the tip
    /// update channel feeding the coordinator.
    pub update_channel_size: u8,
}

/// How the peers of a database-set run answer, as densities out of eight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerControls {
    /// Answers served from the divergent set.
    pub divergent: u8,
    /// Answers served after a delay.
    pub delayed: u8,
}

/// One run of the database-set target: a state sync of one set shape from a
/// serving set, followed by pruning, replay, and a reopen of the result at the anchor.
#[derive(Clone)]
pub struct StatefulDbSyncFuzzInput {
    /// The set shape to sync.
    pub shape: SetShape,
    /// Heights the serving set applies before the sync starts.
    pub served_heights: u8,
    /// Heights the serving set applies while the sync runs.
    pub extra_heights: u8,
    /// Heights the serving set applies after the sync converges, for the
    /// synced set to reproduce.
    pub post_heights: u8,
    /// Sync engine tuning.
    pub sync: SyncControls,
    /// Peer answer densities.
    pub peer: PeerControls,
    /// Byte tape seeding the deterministic runtime, the peer schedule, and
    /// the tip update schedule.
    pub raw_bytes: Vec<u8>,
}

impl StatefulDbSyncFuzzInput {
    /// Decodes the fuzzer's input `raw` (`DbSyncLayout`).
    pub fn decode(raw: &[u8]) -> Self {
        let FramedInput {
            extensions: (ext,),
            tape,
        } = FramedInput::<DbSyncLayout>::decode(raw);
        Self {
            shape: ext.shape,
            served_heights: ext.served_heights,
            extra_heights: ext.extra_heights,
            post_heights: ext.post_heights,
            sync: ext.sync,
            peer: ext.peer,
            raw_bytes: tape,
        }
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        FramedInput::<DbSyncLayout> {
            extensions: (DbSyncExt {
                shape: self.shape,
                served_heights: self.served_heights,
                extra_heights: self.extra_heights,
                post_heights: self.post_heights,
                sync: self.sync,
                peer: self.peer,
            },),
            tape: self.raw_bytes.clone(),
        }
        .encode()
    }
}

impl fmt::Debug for StatefulDbSyncFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulDbSyncFuzzInput")
            .field("shape", &self.shape)
            .field("served_heights", &self.served_heights)
            .field("extra_heights", &self.extra_heights)
            .field("post_heights", &self.post_heights)
            .field("sync", &self.sync)
            .field("peer", &self.peer)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

/// One step of the probe target's adversarial event program.
///
/// Sources are numbered `0..NUM_SOURCES`; a node index of zero is the
/// discovering probe and `1..=NUM_SOURCES` its sources. An origin names a
/// source, or the non-member identity when it is `NUM_SOURCES` or more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeEvent {
    /// Open a floor subscription on the discovering probe.
    Subscribe,
    /// Drop the oldest open floor subscription.
    Unsubscribe,
    /// Attach a node's marshal mailbox to its probe.
    Attach {
        /// The node, modulo the node count.
        node: u8,
    },
    /// Deliver the response most recently captured from a source, from that
    /// source.
    Release {
        /// The source, modulo the source count.
        source: u8,
    },
    /// Deliver a source's captured response again, from that source.
    Duplicate {
        /// The source, modulo the source count.
        source: u8,
    },
    /// Deliver a source's captured response from the non-member identity.
    Replay {
        /// The source, modulo the source count.
        source: u8,
    },
    /// Deliver a strict prefix, possibly empty, of a source's captured
    /// response from that source. Only a response the discovering probe
    /// judges is truncated, so the result is always malformed.
    Truncate {
        /// The source, modulo the source count.
        source: u8,
        /// The prefix length, modulo the response length.
        keep: u8,
    },
    /// Deliver a strict prefix, possibly empty, of a source's captured
    /// response from any identity. Only a response the discovering probe
    /// judges is used, so the result is always malformed.
    Fragment {
        /// The sending identity: a source, or the non-member.
        origin: u8,
        /// The source whose response is used, modulo the source count.
        source: u8,
        /// The prefix length, modulo the response length.
        keep: u8,
    },
    /// Deliver bytes starting like neither message the probe exchanges, from
    /// any identity: malformed by construction. The bytes are shorter than
    /// any encoded response; if they start like a request or a response, or
    /// no response has been captured yet to compare against, nothing is sent.
    Junk {
        /// The sending identity: a source, or the non-member.
        origin: u8,
        /// The bytes, at least one.
        payload: Vec<u8>,
    },
    /// Advance deterministic time, possibly across a retry boundary.
    Advance {
        /// Steps of the probe target's time unit.
        steps: u8,
    },
}

/// The kinds of [`ProbeEvent`], selected by the first byte of an event
/// modulo this count.
const PROBE_EVENT_KINDS: u8 = 10;

impl ProbeEvent {
    /// Decodes the event at the start of `bytes` and returns it with the bytes
    /// after it, or `None` when `bytes` end before the event's parameters.
    ///
    /// The first byte, modulo [`PROBE_EVENT_KINDS`], selects the variant in
    /// declaration order; each parameter takes one byte. A junk event reads its
    /// payload length (`1 + byte % MAX_RAW_PAYLOAD`), then its origin, then up
    /// to that many payload bytes, at least one.
    fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (&kind, rest) = bytes.split_first()?;
        // A node or an origin: the discovering probe or the non-member, or a
        // source.
        let identity = |byte: u8| byte % (NUM_SOURCES + 1);
        let source = |byte: u8| byte % NUM_SOURCES;
        Some(match kind % PROBE_EVENT_KINDS {
            0 => (Self::Subscribe, rest),
            1 => (Self::Unsubscribe, rest),
            2 => {
                let (&node, rest) = rest.split_first()?;
                (
                    Self::Attach {
                        node: identity(node),
                    },
                    rest,
                )
            }
            3 => {
                let (&byte, rest) = rest.split_first()?;
                (
                    Self::Release {
                        source: source(byte),
                    },
                    rest,
                )
            }
            4 => {
                let (&byte, rest) = rest.split_first()?;
                (
                    Self::Duplicate {
                        source: source(byte),
                    },
                    rest,
                )
            }
            5 => {
                let (&byte, rest) = rest.split_first()?;
                (
                    Self::Replay {
                        source: source(byte),
                    },
                    rest,
                )
            }
            6 => {
                let ([byte, keep], rest) = rest.split_first_chunk()?;
                (
                    Self::Truncate {
                        source: source(*byte),
                        keep: *keep,
                    },
                    rest,
                )
            }
            7 => {
                let ([from, byte, keep], rest) = rest.split_first_chunk()?;
                (
                    Self::Fragment {
                        origin: identity(*from),
                        source: source(*byte),
                        keep: *keep,
                    },
                    rest,
                )
            }
            8 => {
                let ([len, from], rest) = rest.split_first_chunk()?;
                let len = usize::from(1 + len % MAX_RAW_PAYLOAD);
                let available = rest.len().min(len);
                if available == 0 {
                    return None;
                }
                let (payload, rest) = rest.split_at(available);
                (
                    Self::Junk {
                        origin: identity(*from),
                        payload: payload.to_vec(),
                    },
                    rest,
                )
            }
            _ => {
                let (&steps, rest) = rest.split_first()?;
                (
                    Self::Advance {
                        steps: 1 + steps % MAX_ADVANCE_STEPS,
                    },
                    rest,
                )
            }
        })
    }

    /// Appends the bytes [`Self::decode`] reads back as this event, for an
    /// event whose fields are in their ranges.
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Subscribe => out.push(0),
            Self::Unsubscribe => out.push(1),
            Self::Attach { node } => out.extend([2, *node]),
            Self::Release { source } => out.extend([3, *source]),
            Self::Duplicate { source } => out.extend([4, *source]),
            Self::Replay { source } => out.extend([5, *source]),
            Self::Truncate { source, keep } => out.extend([6, *source, *keep]),
            Self::Fragment {
                origin,
                source,
                keep,
            } => out.extend([7, *origin, *source, *keep]),
            Self::Junk { origin, payload } => {
                out.extend([8, payload.len().saturating_sub(1) as u8, *origin]);
                out.extend_from_slice(payload);
            }
            Self::Advance { steps } => out.extend([9, steps.saturating_sub(1)]),
        }
    }
}

/// One run of the probe target.
#[derive(Clone)]
pub struct StatefulProbeFuzzInput {
    /// The finalized height each source holds; zero holds none. The height
    /// decides the finalization's epoch, and with it whether the discovering
    /// probe can judge the response and whether it is stale.
    pub sources: [u8; NUM_SOURCES as usize],
    /// Whether each source's history is certified by a committee the
    /// discovering probe does not know, so its responses decode but cannot
    /// verify.
    pub unverifiable: [bool; NUM_SOURCES as usize],
    /// The epoch below which the discovering probe treats responses as stale.
    pub minimum_epoch: u8,
    /// The adversarial event program.
    pub events: Vec<ProbeEvent>,
    /// Byte tape seeding the deterministic runtime.
    pub raw_bytes: Vec<u8>,
}

impl StatefulProbeFuzzInput {
    /// Decodes the fuzzer's input `raw`: the 3-byte header at byte 0, the
    /// event count at byte 3 (modulo `MAX_PROBE_EVENTS + 1`), up to that many
    /// events, and the tape.
    ///
    /// The empty input has the mild header, no event and an empty tape. Any
    /// other input completes a short header as every short framed input does,
    /// stops its events where its bytes end, and takes the bytes after its
    /// events as its tape, completed to `MIN_TAPE_LEN` under its own tag when
    /// there are fewer.
    pub fn decode(raw: &[u8]) -> Self {
        if raw.is_empty() {
            return Self::from_parts(ProbeHeaderExt::mild_default(), Vec::new(), Vec::new());
        }
        let header = extension::<ProbeHeaderExt>(raw, 0);
        let mut events = Vec::new();
        let mut literal: &[u8] = &[];
        if let Some((count, mut rest)) =
            raw.get(ProbeHeaderExt::LEN..).and_then(<[u8]>::split_first)
        {
            for _ in 0..count % (MAX_PROBE_EVENTS + 1) {
                let Some((event, after)) = ProbeEvent::decode(rest) else {
                    break;
                };
                events.push(event);
                rest = after;
            }
            literal = rest;
        }
        let raw_bytes = if literal.len() >= MIN_TAPE_LEN {
            literal[..literal.len().min(MAX_RAW_BYTES)].to_vec()
        } else {
            index_aligned_pad(raw, literal, PROBE_TAPE_TAG)
        };
        Self::from_parts(header, events, raw_bytes)
    }

    /// The header, the event count, every event and then the tape. Decodes
    /// back to this input when it has at most `MAX_PROBE_EVENTS` events, each
    /// in its ranges with a junk payload of 1 to `MAX_RAW_PAYLOAD` bytes, and
    /// a tape of `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; ProbeHeaderExt::LEN];
        ProbeHeaderExt {
            sources: self.sources,
            unverifiable: self.unverifiable,
            minimum_epoch: self.minimum_epoch,
        }
        .encode(&mut out);
        out.push(self.events.len() as u8);
        for event in &self.events {
            event.encode(&mut out);
        }
        out.extend_from_slice(&self.raw_bytes);
        out
    }

    fn from_parts(header: ProbeHeaderExt, events: Vec<ProbeEvent>, raw_bytes: Vec<u8>) -> Self {
        Self {
            sources: header.sources,
            unverifiable: header.unverifiable,
            minimum_epoch: header.minimum_epoch,
            events,
            raw_bytes,
        }
    }
}

impl fmt::Debug for StatefulProbeFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulProbeFuzzInput")
            .field("sources", &self.sources)
            .field("unverifiable", &self.unverifiable)
            .field("minimum_epoch", &self.minimum_epoch)
            .field("events", &self.events)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

framed_arbitrary!(
    StatefulTwinsFuzzInput,
    StatefulTwinsDbFuzzInput,
    StatefulRestartsFuzzInput,
    StatefulDbRestartsFuzzInput,
    StatefulRollbackDbFuzzInput,
    StatefulStateSyncFuzzInput,
    StatefulDbSyncFuzzInput,
    StatefulProbeFuzzInput,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::framing::{
        TAPE_PAD_TAG,
        tests::{
            Framed, boundary_reach_and_locality, defined_region, extension_round_trips,
            framed_contract, random_bytes,
        },
    };
    use std::collections::BTreeSet;

    macro_rules! framed {
        ($($input:ty => $prefix:expr),+ $(,)?) => {$(
            impl Framed for $input {
                const PREFIX: usize = $prefix;

                fn decode(raw: &[u8]) -> Self {
                    Self::decode(raw)
                }

                fn encode_from(&self, _: &[u8]) -> Vec<u8> {
                    self.encode()
                }

                fn tape(&self) -> Vec<u8> {
                    self.raw_bytes.clone()
                }
            }
        )+};
    }

    framed!(
        StatefulTwinsFuzzInput => 5,
        StatefulRestartsFuzzInput => 4,
        StatefulDbRestartsFuzzInput => 5,
        StatefulRollbackDbFuzzInput => 4,
        StatefulStateSyncFuzzInput => 6,
        StatefulDbSyncFuzzInput => 5,
    );

    impl Framed for StatefulTwinsDbFuzzInput {
        const PREFIX: usize = 6;

        fn decode(raw: &[u8]) -> Self {
            Self::decode(raw)
        }

        fn encode_from(&self, _: &[u8]) -> Vec<u8> {
            self.encode()
        }

        fn tape(&self) -> Vec<u8> {
            self.twins.raw_bytes.clone()
        }
    }

    impl Framed for StatefulProbeFuzzInput {
        const PREFIX: usize = 4;
        const FIXED: bool = false;
        const TAPE_TAG: u8 = PROBE_TAPE_TAG;
        // The longest event is a junk event: its kind, length and origin
        // bytes and up to `MAX_RAW_PAYLOAD` payload bytes.
        const MAX_VARIABLE: usize = MAX_PROBE_EVENTS as usize * (3 + MAX_RAW_PAYLOAD as usize);

        fn decode(raw: &[u8]) -> Self {
            Self::decode(raw)
        }

        fn encode_from(&self, _: &[u8]) -> Vec<u8> {
            self.encode()
        }

        fn tape(&self) -> Vec<u8> {
            self.raw_bytes.clone()
        }
    }

    #[test]
    fn the_layouts_have_their_prefix_lengths() {
        assert_eq!(FramedInput::<TwinsLayout>::PREFIX_LEN, 5);
        assert_eq!(FramedInput::<TwinsDbLayout>::PREFIX_LEN, 6);
        assert_eq!(FramedInput::<RestartsLayout>::PREFIX_LEN, 4);
        assert_eq!(FramedInput::<DbRestartsLayout>::PREFIX_LEN, 5);
        assert_eq!(FramedInput::<RollbackDbLayout>::PREFIX_LEN, 4);
        assert_eq!(FramedInput::<StateSyncLayout>::PREFIX_LEN, 6);
        assert_eq!(FramedInput::<DbSyncLayout>::PREFIX_LEN, 5);
    }

    #[test]
    fn config_extensions_round_trip() {
        extension_round_trips::<RunBaseExt>();
        extension_round_trips::<DatabaseExt>();
        extension_round_trips::<PruneExt<false>>();
        extension_round_trips::<PruneExt<true>>();
        extension_round_trips::<RestartsExt>();
        extension_round_trips::<TwinsExt>();
        extension_round_trips::<StateSyncExt>();
        extension_round_trips::<DbSyncExt>();
        extension_round_trips::<ProbeHeaderExt>();
    }

    #[test]
    fn inputs_keep_the_format_contract() {
        framed_contract::<StatefulTwinsFuzzInput>();
        framed_contract::<StatefulTwinsDbFuzzInput>();
        framed_contract::<StatefulRestartsFuzzInput>();
        framed_contract::<StatefulDbRestartsFuzzInput>();
        framed_contract::<StatefulRollbackDbFuzzInput>();
        framed_contract::<StatefulStateSyncFuzzInput>();
        framed_contract::<StatefulDbSyncFuzzInput>();
        framed_contract::<StatefulProbeFuzzInput>();
    }

    /// The empty input runs the mildest run of each target: no pruning, the
    /// fewest heights and restarts, every Twins deviation armed, no event and
    /// an empty tape.
    #[test]
    fn the_empty_input_decodes_to_the_mild_defaults() {
        let twins = StatefulTwinsDbFuzzInput::decode(&[]);
        assert_eq!(twins.database, DatabaseKind::Any);
        let twins = twins.twins;
        assert_eq!(
            (twins.case_selector, twins.sustained, twins.prefix),
            (0, false, Some(1))
        );
        assert_eq!(
            twins.faults,
            FaultArming {
                reject_verification: true,
                abstain_verification: true,
                divergent_proposal: true,
                decline_proposal: true,
            }
        );
        assert_eq!((twins.required_heights, twins.term_length.get()), (1, 1));

        let restarts = StatefulDbRestartsFuzzInput::decode(&[]);
        assert_eq!(restarts.database, DatabaseKind::Any);
        assert_eq!((restarts.required_heights, restarts.restarts), (1, 1));
        assert_eq!(restarts.prune, None);

        let sync = StatefulStateSyncFuzzInput::decode(&[]);
        assert_eq!(
            (sync.join_after, sync.sync_batch.get(), sync.joiner_crash),
            (1, 1, None)
        );
        assert_eq!((sync.restarts, sync.prune), (0, None));

        let db_sync = StatefulDbSyncFuzzInput::decode(&[]);
        assert_eq!(db_sync.shape, SetShape::Single(DatabaseKind::Any));
        assert_eq!(
            (
                db_sync.served_heights,
                db_sync.extra_heights,
                db_sync.post_heights
            ),
            (1, 0, 0)
        );

        let probe = StatefulProbeFuzzInput::decode(&[]);
        assert_eq!(probe.sources, [0; 3]);
        assert!(probe.events.is_empty() && probe.raw_bytes.is_empty());
    }

    /// With the rest of the input zero, exactly 64 of the 256 values of the
    /// first prune byte (byte 2) give no pruning on the restart and rollback
    /// targets.
    #[test]
    fn prune_none_share_is_one_quarter() {
        let mut restart_none = 0usize;
        let mut rollback_none = 0usize;
        for selector in 0..=u8::MAX {
            let mut raw = [0u8; 4 + MIN_TAPE_LEN];
            raw[2] = selector;
            restart_none += usize::from(StatefulRestartsFuzzInput::decode(&raw).prune.is_none());
            rollback_none += usize::from(StatefulRollbackDbFuzzInput::decode(&raw).prune.is_none());
        }
        assert_eq!(restart_none, 64);
        assert_eq!(rollback_none, 64);
    }

    /// With the rest of the input zero, exactly half of the values of the
    /// first prune byte (byte 3) give no pruning on the database-adapter
    /// input, which the clogged and torn-crash targets read as well.
    #[test]
    fn database_adapter_prune_none_share_is_one_half() {
        let none = (0..=u8::MAX)
            .filter(|selector| {
                let mut raw = [0u8; 5 + MIN_TAPE_LEN];
                raw[3] = *selector;
                StatefulDbRestartsFuzzInput::decode(&raw).prune.is_none()
            })
            .count();
        assert_eq!(none, 128);
    }

    /// Exactly half of the values of the first prune byte (byte 4) give no
    /// pruning on the state-sync target.
    #[test]
    fn state_sync_prune_none_share_is_one_half() {
        let none = (0..=u8::MAX)
            .filter(|selector| {
                let mut raw = [0u8; 6 + MIN_TAPE_LEN];
                raw[4] = *selector;
                StatefulStateSyncFuzzInput::decode(&raw).prune.is_none()
            })
            .count();
        assert_eq!(none, 128);
    }

    /// Each deviation is armed by exactly 7 of every 8 values of its lane.
    #[test]
    fn twins_deviations_are_armed_seven_times_in_eight() {
        let mut armed = [0usize; 4];
        for word in 0..=u16::MAX {
            let [lo, hi] = word.to_le_bytes();
            let faults = TwinsExt::decode(&[0, 0, lo, hi]).faults;
            for (count, on) in armed.iter_mut().zip([
                faults.reject_verification,
                faults.abstain_verification,
                faults.divergent_proposal,
                faults.decline_proposal,
            ]) {
                *count += usize::from(on);
            }
        }
        assert_eq!(armed, [(1 << 16) * 7 / 8; 4]);

        let prefixes: BTreeSet<_> = (0..=u8::MAX)
            .map(|byte| TwinsExt::decode(&[0, byte, 0, 0]).prefix)
            .collect();
        let mut expected: BTreeSet<_> = (1..=MAX_PREFIX_ROUNDS).map(Some).collect();
        expected.insert(None);
        assert_eq!(prefixes, expected);
    }

    /// Half of the values of the control byte crash the joiner, at every
    /// step count `0..=MAX_JOINER_CRASH_STEPS`.
    #[test]
    fn the_joiner_crashes_in_half_of_the_draws() {
        let crashes = (0..=u8::MAX)
            .filter(|byte| StateSyncExt::decode(&[0, *byte, 0]).joiner_crash.is_some())
            .count();
        assert_eq!(crashes, 128);
        let steps: BTreeSet<_> = (0..=u8::MAX)
            .filter_map(|byte| StateSyncExt::decode(&[0, 0x10, byte]).joiner_crash)
            .collect();
        assert_eq!(steps, (0..=MAX_JOINER_CRASH_STEPS).collect());
    }

    /// The probe header reaches every combination of source heights.
    #[test]
    fn the_probe_header_reaches_every_source_triple() {
        let triples: BTreeSet<_> = (0..=u16::MAX)
            .map(|word| {
                let [lo, hi] = word.to_le_bytes();
                ProbeHeaderExt::decode(&[lo, hi, 0]).sources
            })
            .collect();
        assert_eq!(triples.len(), 216);
        assert!(
            triples
                .iter()
                .flatten()
                .all(|height| *height <= MAX_SOURCE_HEIGHT)
        );
    }

    /// Every kind of probe event, junk of every payload length included,
    /// encodes to bytes that decode back to it.
    #[test]
    fn probe_events_round_trip() {
        let mut events = vec![
            ProbeEvent::Subscribe,
            ProbeEvent::Unsubscribe,
            ProbeEvent::Attach { node: 3 },
            ProbeEvent::Release { source: 2 },
            ProbeEvent::Duplicate { source: 1 },
            ProbeEvent::Replay { source: 0 },
            ProbeEvent::Truncate {
                source: 2,
                keep: 200,
            },
            ProbeEvent::Fragment {
                origin: 3,
                source: 1,
                keep: 9,
            },
            ProbeEvent::Advance {
                steps: MAX_ADVANCE_STEPS,
            },
        ];
        for len in 1..=MAX_RAW_PAYLOAD {
            events.push(ProbeEvent::Junk {
                origin: len % (NUM_SOURCES + 1),
                payload: (0..len).collect(),
            });
        }
        let tape: Vec<u8> = (0..MIN_TAPE_LEN as u8).collect();
        for chunk in events.chunks(usize::from(MAX_PROBE_EVENTS)) {
            let input = StatefulProbeFuzzInput {
                sources: [1, 4, 5],
                unverifiable: [true, false, true],
                minimum_epoch: 1,
                events: chunk.to_vec(),
                raw_bytes: tape.clone(),
            };
            let decoded = StatefulProbeFuzzInput::decode(&input.encode());
            assert_eq!(decoded.sources, input.sources);
            assert_eq!(decoded.unverifiable, input.unverifiable);
            assert_eq!(decoded.minimum_epoch, input.minimum_epoch);
            assert_eq!(decoded.events, input.events);
            assert_eq!(decoded.raw_bytes, input.raw_bytes);
        }
    }

    /// Every prefix of an encoded program decodes to a prefix of its events,
    /// and only a junk event may come out shorter than it went in.
    #[test]
    fn truncated_probe_programs_decode_to_event_prefixes() {
        let input = StatefulProbeFuzzInput {
            sources: [2, 0, 3],
            unverifiable: [false; 3],
            minimum_epoch: 0,
            events: vec![
                ProbeEvent::Fragment {
                    origin: 1,
                    source: 2,
                    keep: 4,
                },
                ProbeEvent::Junk {
                    origin: 0,
                    payload: vec![9; 12],
                },
                ProbeEvent::Truncate { source: 1, keep: 3 },
                ProbeEvent::Advance { steps: 4 },
            ],
            raw_bytes: vec![5; MIN_TAPE_LEN],
        };
        let encoded = input.encode();
        for len in 0..=encoded.len() {
            let decoded = StatefulProbeFuzzInput::decode(&encoded[..len]);
            assert!(decoded.events.len() <= input.events.len());
            for (index, (event, original)) in decoded.events.iter().zip(&input.events).enumerate() {
                let last = index + 1 == decoded.events.len();
                match (event, original) {
                    (
                        ProbeEvent::Junk { origin, payload },
                        ProbeEvent::Junk {
                            origin: original_origin,
                            payload: original_payload,
                        },
                    ) if last => {
                        assert_eq!(origin, original_origin);
                        assert!(original_payload.starts_with(payload) && !payload.is_empty());
                    }
                    _ => assert_eq!(event, original, "{len} bytes"),
                }
            }
            assert!(len == 0 || decoded.raw_bytes.len() >= MIN_TAPE_LEN);
        }
    }

    /// A short input fills each region it does not cover from its own tag,
    /// keeping its literal bytes, in one pass over the whole input.
    #[test]
    fn short_inputs_complete_each_region_under_its_tag() {
        let mut rng = commonware_utils::test_rng();
        for len in 1..6 + MIN_TAPE_LEN {
            for _ in 0..64 {
                let raw = random_bytes(&mut rng, len);
                let region = |offset, len, tag| defined_region(&raw, offset, len, tag);

                let sync = StatefulStateSyncFuzzInput::decode(&raw);
                let base = RunBaseExt::decode(&region(0, 1, 0x30));
                let ext = StateSyncExt::decode(&region(1, 3, 0x35));
                let prune = PruneExt::<true>::decode(&region(4, 2, 0x32));
                assert_eq!(
                    (sync.required_heights, sync.term_length),
                    (base.required_heights, base.term_length)
                );
                assert_eq!(
                    (
                        sync.join_after,
                        sync.sync_batch,
                        sync.joiner_crash,
                        sync.restarts
                    ),
                    (
                        ext.join_after,
                        ext.sync_batch,
                        ext.joiner_crash,
                        ext.restarts
                    )
                );
                assert_eq!(sync.prune, prune.prune);

                let twins = StatefulTwinsDbFuzzInput::decode(&raw);
                assert_eq!(
                    twins.database,
                    DatabaseExt::decode(&region(0, 1, 0x31)).database
                );
                let base = RunBaseExt::decode(&region(1, 1, 0x30));
                let ext = TwinsExt::decode(&region(2, 4, 0x34));
                assert_eq!(twins.twins.required_heights, base.required_heights);
                assert_eq!(
                    (
                        twins.twins.case_selector,
                        twins.twins.prefix,
                        twins.twins.faults
                    ),
                    (ext.case_selector, ext.prefix, ext.faults)
                );
                assert_eq!(twins.twins.raw_bytes, region(6, MIN_TAPE_LEN, TAPE_PAD_TAG));
            }
        }
    }

    #[test]
    fn boundary_inputs_reach_every_field_and_mutate_locally() {
        boundary_reach_and_locality::<StatefulStateSyncFuzzInput>(&[0..1, 1..4, 4..6]);
        boundary_reach_and_locality::<StatefulTwinsDbFuzzInput>(&[0..1, 1..2, 2..6]);
        boundary_reach_and_locality::<StatefulProbeFuzzInput>(&[0..2, 2..3]);
    }
}

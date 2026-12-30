//! The composable static-extension input format.
//!
//! A framed input is a fixed list of typed extensions, each at a fixed offset,
//! and then the runtime tape. A target reads only the extensions its runner
//! uses. No tag or length goes on the wire, so a mutation of one field never
//! shifts another. The extensions live in [`crate::extensions`]; the format
//! is specified in `consensus/fuzz/experimental/specs/composable-fuzz-input-format.md`.
//!
//! With `P` the length of the extensions, an input decodes by its length:
//!
//! - The empty input gives every config extension its mild default, every plan
//!   extension its empty baseline, and an empty tape.
//! - A short input (`1 <= len < P + MIN_TAPE_LEN`) fills each region it does
//!   not cover from a [`FuzzRng`] over the input XOR the region's tag, then
//!   puts back the literal bytes that do cover it.
//! - A normal input (`len >= P + MIN_TAPE_LEN`) reads every region literally;
//!   the tape is the rest of the input, capped at [`MAX_RAW_BYTES`].

use crate::{
    BlockFilterChoice, CertifyChoice, Configuration, FuzzInput, MAX_RAW_BYTES,
    QUIET_PAIR_MIN_CONTAINERS, ReporterWiring,
    channel_cut::ChannelCutPlan,
    congestion::CongestionPlan,
    extensions::{BaseExt, NetworkExt, StandardN4, StrategyExt, TermExt, WithholdExt},
    fault_envelope::PLAN_SLOT_BYTES,
    fault_profile::FaultProfilePlan,
    hetero::HeteroPlan,
    knobs::KnobPlan,
    storage_io::StorageIoPlan,
    utils::Partition,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use commonware_utils::FuzzRng;
use rand::Rng as _;
use std::num::NonZeroUsize;

/// The fewest runtime tape bytes a non-empty input gets.
pub const MIN_TAPE_LEN: usize = 8;

/// The tag of the bytes that complete the runtime tape of a short input.
pub const TAPE_PAD_TAG: u8 = 0x1c;

/// The tag of the bytes that complete the runtime entropy of a short Mallory
/// input.
pub const MALLORY_ENTROPY_TAG: u8 = 0x1d;

/// The longest config extension.
pub const MAX_CONFIG_LEN: usize = 8;

/// A bit-packed configuration or scenario extension.
///
/// `Self::decode(&[0; Self::LEN])` is `Self::mild_default()`, and decoding the
/// bytes `encode` writes gives the same value back.
pub trait ConfigExtension: Sized {
    /// Bytes on the wire, at most [`MAX_CONFIG_LEN`].
    const LEN: usize;

    /// Mixed into a short input to complete the extension's bytes.
    const FALLBACK_TAG: u8;

    /// The value of the empty input and of all-zero bytes.
    fn mild_default() -> Self;

    /// Decodes `LEN` bytes.
    fn decode(bytes: &[u8]) -> Self;

    /// Encodes into `LEN` bytes.
    fn encode(&self, out: &mut [u8]);

    /// Writes the [`FuzzInput`] fields the extension carries into `draft`.
    /// An extension whose value its target reads itself writes nothing.
    fn fill(&self, draft: &mut Draft) {
        let _ = draft;
    }
}

/// A fault-plan extension drawn from a raw 16-byte slot.
///
/// The empty input gives the empty baseline; any other input decodes its slot,
/// all-zero or not. The value keeps the slot, so `encode_slot` writes the
/// bytes it was decoded from.
pub trait PlanExtension: Sized {
    /// Bytes on the wire.
    const LEN: usize = PLAN_SLOT_BYTES;

    /// Mixed into a short input to complete the slot.
    const FALLBACK_TAG: u8;

    /// The value of the empty input.
    fn empty_baseline() -> Self;

    /// Decodes a slot.
    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self;

    /// Writes the slot.
    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]);
}

/// A fixed list of config extensions, laid out one after another from offset
/// 0. Implemented for tuples of 1 to 12 extensions.
pub trait ConfigTuple: Sized {
    /// The total length of the extensions.
    const LEN: usize;

    /// Every extension's mild default.
    fn mild_default() -> Self;

    /// Decodes every extension of a non-empty input.
    fn decode_input(raw: &[u8]) -> Self;

    /// Encodes every extension into `LEN` bytes.
    fn encode_into(&self, out: &mut [u8]);

    /// Writes every extension's fields into `draft`, in order.
    fn fill(&self, draft: &mut Draft);
}

/// Copies the `out.len()` bytes of `raw` from `offset` into `out`. When `raw`
/// ends before them, the missing bytes come from a [`FuzzRng`] over `raw` XOR
/// `tag`, and the literal bytes keep their places.
fn region(raw: &[u8], offset: usize, out: &mut [u8], tag: u8) {
    let literal = raw.get(offset..).unwrap_or_default();
    if literal.len() >= out.len() {
        out.copy_from_slice(&literal[..out.len()]);
        return;
    }
    FuzzRng::new(raw.iter().map(|byte| byte ^ tag).collect()).fill_bytes(out);
    out[..literal.len()].copy_from_slice(literal);
}

/// The extension `E` of `raw` at `offset`.
fn extension<E: ConfigExtension>(raw: &[u8], offset: usize) -> E {
    const { assert!(E::LEN <= MAX_CONFIG_LEN) };
    let mut bytes = [0u8; MAX_CONFIG_LEN];
    let bytes = &mut bytes[..E::LEN];
    region(raw, offset, bytes, E::FALLBACK_TAG);
    E::decode(bytes)
}

/// [`MIN_TAPE_LEN`] bytes from a [`FuzzRng`] over `raw` XOR `tag`, with the
/// first bytes of `literal` in place at the start: the runtime tape of a short
/// input whose literal tape bytes are `literal`.
pub fn index_aligned_pad(raw: &[u8], literal: &[u8], tag: u8) -> Vec<u8> {
    let mut tape = vec![0u8; MIN_TAPE_LEN];
    FuzzRng::new(raw.iter().map(|byte| byte ^ tag).collect()).fill_bytes(&mut tape);
    let kept = literal.len().min(MIN_TAPE_LEN);
    tape[..kept].copy_from_slice(&literal[..kept]);
    tape
}

/// The runtime tape of `raw` with extensions of `prefix` bytes.
fn runtime_tape(raw: &[u8], prefix: usize) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let literal = raw.get(prefix..).unwrap_or_default();
    if literal.len() >= MIN_TAPE_LEN {
        literal[..literal.len().min(MAX_RAW_BYTES)].to_vec()
    } else {
        index_aligned_pad(raw, literal, TAPE_PAD_TAG)
    }
}

macro_rules! config_tuple {
    ($($ext:ident),+) => {
        impl<$($ext: ConfigExtension),+> ConfigTuple for ($($ext,)+) {
            const LEN: usize = 0 $(+ $ext::LEN)+;

            fn mild_default() -> Self {
                ($($ext::mild_default(),)+)
            }

            #[allow(unused_assignments)]
            fn decode_input(raw: &[u8]) -> Self {
                let mut offset = 0;
                ($({
                    let value = extension::<$ext>(raw, offset);
                    offset += $ext::LEN;
                    value
                },)+)
            }

            #[allow(non_snake_case, unused_assignments)]
            fn encode_into(&self, out: &mut [u8]) {
                let ($($ext,)+) = self;
                let mut offset = 0;
                $(
                    $ext.encode(&mut out[offset..offset + <$ext as ConfigExtension>::LEN]);
                    offset += <$ext as ConfigExtension>::LEN;
                )+
            }

            #[allow(non_snake_case)]
            fn fill(&self, draft: &mut Draft) {
                let ($($ext,)+) = self;
                $($ext.fill(draft);)+
            }
        }
    };
}

config_tuple!(A);
config_tuple!(A, B);
config_tuple!(A, B, C);
config_tuple!(A, B, C, D);
config_tuple!(A, B, C, D, E);
config_tuple!(A, B, C, D, E, F);
config_tuple!(A, B, C, D, E, F, G);
config_tuple!(A, B, C, D, E, F, G, H);
config_tuple!(A, B, C, D, E, F, G, H, I);
config_tuple!(A, B, C, D, E, F, G, H, I, J);
config_tuple!(A, B, C, D, E, F, G, H, I, J, K);
config_tuple!(A, B, C, D, E, F, G, H, I, J, K, L);

/// The [`FuzzInput`] fields of a framed input as its extensions give them,
/// before [`FramedInput::into_fuzz_input`] resolves the fields that depend on
/// more than one extension. An omitted extension leaves its mild default:
/// [`Draft::default`] holds the fields of the mild [`BaseExt`] and
/// [`NetworkExt`] of [`StandardN4`], [`TermExt`], [`StrategyExt`],
/// [`WithholdExt`], [`crate::knobs::KnobsExt`],
/// [`crate::congestion::CongestionExt`], [`crate::hetero::HeteroExt`],
/// [`crate::channel_cut::ChannelCutExt`], [`crate::storage_io::StorageIoExt`]
/// and [`crate::fault_profile::FaultProfileExt`].
#[derive(Clone, Debug)]
pub struct Draft {
    pub(crate) required_containers: u64,
    pub(crate) forwarding: ForwardPolicy,
    pub(crate) sizes_enable: bool,
    pub(crate) mailbox_size: NonZeroUsize,
    pub(crate) reporting: ReporterWiring,
    pub(crate) term_length: TermLength,
    /// The raw lookahead selector ([`TermExt::lookahead`]).
    pub(crate) lookahead: u8,
    pub(crate) handoff: Handoff<()>,
    pub(crate) configuration: Configuration,
    pub(crate) quiet_pair: bool,
    /// The partition before the quiet-pair coercion.
    pub(crate) partition: Partition,
    /// Whether the input draws degraded links, before they are limited to a
    /// connected run that is not a quiet pair.
    pub(crate) degraded_draw: bool,
    /// The raw degraded victim selector.
    pub(crate) victim: u8,
    pub(crate) slow_certifiers: bool,
    pub(crate) certify: CertifyChoice,
    pub(crate) strategy: StrategyExt,
    pub(crate) withhold: WithholdExt,
    pub(crate) knobs: KnobPlan,
    pub(crate) congestion: CongestionPlan,
    pub(crate) hetero: HeteroPlan,
    pub(crate) channel_cut: ChannelCutPlan,
    pub(crate) storage_io: StorageIoPlan,
    pub(crate) fault_profile: FaultProfilePlan,
    /// Whether the input draws from the liveness lane
    /// ([`crate::knobs::KnobsExt::liveness_lane`]).
    pub(crate) liveness_lane: bool,
}

impl Default for Draft {
    fn default() -> Self {
        let base = BaseExt::<StandardN4>::mild_default();
        let term = TermExt::mild_default();
        let network = NetworkExt::<StandardN4>::mild_default();
        let (configuration, quiet_pair) = network.configuration();
        Self {
            required_containers: base.required_containers(),
            forwarding: base.forwarding_policy(),
            sizes_enable: base.sizes_enable,
            mailbox_size: base.mailbox_size(),
            reporting: base.reporter_wiring(),
            term_length: term.term_length(),
            lookahead: term.lookahead,
            handoff: term.handoff_decision(),
            configuration,
            quiet_pair,
            partition: network.partition(),
            degraded_draw: false,
            victim: network.victim,
            slow_certifiers: network.slow_certifiers,
            certify: CertifyChoice::Always,
            strategy: StrategyExt::mild_default(),
            withhold: WithholdExt::mild_default(),
            knobs: KnobPlan::DEFAULT,
            congestion: CongestionPlan::OFF,
            hetero: HeteroPlan::DEFAULT,
            channel_cut: ChannelCutPlan::OFF,
            storage_io: StorageIoPlan::OFF,
            fault_profile: FaultProfilePlan::OFF,
            liveness_lane: false,
        }
    }
}

impl Draft {
    /// Resolves the fields that depend on more than one extension, in order:
    /// the honest degraded victim, the strategy, the withheld block, the
    /// liveness lane, the lookahead (none at term length 1) and, last, the
    /// quiet-pair coercion. The liveness lane keeps every block and makes
    /// persistent congestion, a persistent channel cut and a persistent
    /// fault profile temporary and aggressive heterogeneous settings
    /// liveness-safe, as `KnobsExt` does for its own plan, so the run keeps
    /// its liveness check; outside the lane every extension draws as it
    /// decodes. The tape is both the runtime tape and the raw bytes.
    fn finish(self, tape: Vec<u8>) -> FuzzInput {
        let Self {
            required_containers,
            forwarding,
            sizes_enable,
            mailbox_size,
            reporting,
            term_length,
            lookahead,
            handoff,
            configuration,
            quiet_pair,
            partition,
            degraded_draw,
            victim,
            slow_certifiers,
            certify,
            strategy,
            withhold,
            knobs,
            congestion,
            hetero,
            channel_cut,
            storage_io,
            fault_profile,
            liveness_lane,
        } = self;

        let degraded_victim =
            (configuration.faults + u32::from(victim) % configuration.correct) as usize;
        let (strategy, fault_rounds_bound) = strategy.resolve(required_containers);
        let block_filter = if liveness_lane {
            BlockFilterChoice::None
        } else {
            withhold.resolve(fault_rounds_bound, configuration)
        };
        let (congestion, hetero, channel_cut, fault_profile) = if liveness_lane {
            (
                congestion.liveness_safe(),
                hetero.liveness_safe(),
                channel_cut.liveness_safe(),
                fault_profile.liveness_safe(),
            )
        } else {
            (congestion, hetero, channel_cut, fault_profile)
        };
        let optimistic_views = if term_length.get() == 1 {
            0
        } else {
            crate::extensions::optimistic_views(lookahead, term_length)
        };
        let degraded_network = degraded_draw && partition.is_connected() && !quiet_pair;

        let mut input = FuzzInput {
            required_containers,
            term_length,
            optimistic_views: ViewDelta::new(optimistic_views),
            slow_certifiers,
            handoff,
            degraded_network,
            degraded_victim,
            configuration,
            partition,
            strategy,
            mailbox_size,
            forwarding,
            certify,
            block_filter,
            reporting,
            sizes_enable,
            knobs,
            congestion,
            hetero,
            channel_cut,
            storage_io,
            fault_profile,
            tape: tape.clone(),
            raw_bytes: tape,
        };
        if quiet_pair {
            input.partition = Partition::Connected;
            input.certify = CertifyChoice::Always;
            input.block_filter = BlockFilterChoice::None;
            input.slow_certifiers = true;
            input.optimistic_views = ViewDelta::new(optimistic_views.max(1));
            input.required_containers = required_containers.max(QUIET_PAIR_MIN_CONTAINERS);
            if term_length.get() == 1 {
                input.handoff = Handoff::Vote(());
            }
        }
        input
    }
}

/// A framed input of the config extensions `T` and the runtime tape.
#[derive(Clone, Debug, PartialEq)]
pub struct FramedInput<T> {
    /// The extensions.
    pub extensions: T,
    /// The runtime tape: empty for the empty input, at least
    /// [`MIN_TAPE_LEN`] bytes otherwise.
    pub tape: Vec<u8>,
}

impl<T: ConfigTuple> FramedInput<T> {
    /// The length of the extensions; the tape starts here.
    pub const PREFIX_LEN: usize = T::LEN;

    /// Decodes `raw`.
    pub fn decode(raw: &[u8]) -> Self {
        if raw.is_empty() {
            return Self {
                extensions: T::mild_default(),
                tape: Vec::new(),
            };
        }
        Self {
            extensions: T::decode_input(raw),
            tape: runtime_tape(raw, Self::PREFIX_LEN),
        }
    }

    /// Decodes the extensions of `raw` as [`Self::decode`] does, with an
    /// empty tape: for a target that reads the bytes after the extensions
    /// itself.
    pub fn decode_header_only(raw: &[u8]) -> Self {
        let extensions = if raw.is_empty() {
            T::mild_default()
        } else {
            T::decode_input(raw)
        };
        Self {
            extensions,
            tape: Vec::new(),
        }
    }

    /// The extensions and then the tape. Decodes back to `self` when the tape
    /// has [`MIN_TAPE_LEN`] to [`MAX_RAW_BYTES`] bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; Self::PREFIX_LEN];
        self.extensions.encode_into(&mut out);
        out.extend_from_slice(&self.tape);
        out
    }

    /// The [`FuzzInput`] of the extensions, with the tape as its runtime tape
    /// and raw bytes.
    pub fn into_fuzz_input(self) -> FuzzInput {
        let mut draft = Draft::default();
        self.extensions.fill(&mut draft);
        draft.finish(self.tape)
    }
}

impl<'a, T: ConfigTuple> Arbitrary<'a> for FramedInput<T> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw = u.bytes(u.len())?;
        Ok(Self::decode(raw))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.take_rest()))
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (0, None)
    }
}

/// A framed input of the config extensions `T`, one plan extension `P` and the
/// runtime tape.
#[derive(Clone, Debug, PartialEq)]
pub struct SlottedFramedInput<T, P> {
    /// The config extensions.
    pub extensions: T,
    /// The plan extension, after the config extensions.
    pub plan: P,
    /// The runtime tape: empty for the empty input, at least
    /// [`MIN_TAPE_LEN`] bytes otherwise.
    pub tape: Vec<u8>,
}

impl<T: ConfigTuple, P: PlanExtension> SlottedFramedInput<T, P> {
    /// The length of the extensions and the slot; the tape starts here.
    pub const PREFIX_LEN: usize = T::LEN + PLAN_SLOT_BYTES;

    /// Decodes `raw`.
    pub fn decode(raw: &[u8]) -> Self {
        if raw.is_empty() {
            return Self {
                extensions: T::mild_default(),
                plan: P::empty_baseline(),
                tape: Vec::new(),
            };
        }
        let mut slot = [0u8; PLAN_SLOT_BYTES];
        region(raw, T::LEN, &mut slot, P::FALLBACK_TAG);
        Self {
            extensions: T::decode_input(raw),
            plan: P::decode_slot(&slot),
            tape: runtime_tape(raw, Self::PREFIX_LEN),
        }
    }

    /// The extensions, the slot and then the tape. Decodes back to `self`
    /// when the tape has [`MIN_TAPE_LEN`] to [`MAX_RAW_BYTES`] bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; Self::PREFIX_LEN];
        self.extensions.encode_into(&mut out[..T::LEN]);
        let mut slot = [0u8; PLAN_SLOT_BYTES];
        self.plan.encode_slot(&mut slot);
        out[T::LEN..].copy_from_slice(&slot);
        out.extend_from_slice(&self.tape);
        out
    }

    /// The [`FuzzInput`] of the config extensions, as
    /// [`FramedInput::into_fuzz_input`] gives it, and the plan extension.
    pub fn into_fuzz_input(self) -> (FuzzInput, P) {
        let mut draft = Draft::default();
        self.extensions.fill(&mut draft);
        (draft.finish(self.tape), self.plan)
    }
}

impl<'a, T: ConfigTuple, P: PlanExtension> Arbitrary<'a> for SlottedFramedInput<T, P> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw = u.bytes(u.len())?;
        Ok(Self::decode(raw))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.take_rest()))
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (0, None)
    }
}

/// The extension tuples of the target catalog
/// (`specs/composable-fuzz-input-format.md`, Section 5). A target reads its
/// input as a [`FramedInput`] or [`SlottedFramedInput`] of one of them.
pub mod catalog {
    use crate::{
        channel_cut::ChannelCutExt,
        congestion::CongestionExt,
        extensions::{
            BaseExt, FastN4, GhostExt, GhostNetExt, LowCapVrfN4, NetworkExt, NotarizeOmissionExt,
            RejectCertExt, StandardN4, StandardN7, StorageCopyExt, StrategyExt, TermExt,
            TwinConfigExt, WithholdExt,
        },
        fault_profile::FaultProfileExt,
        hetero::HeteroExt,
        knobs::KnobsExt,
        storage_io::StorageIoExt,
    };

    /// The VRF chaos target (18 bytes): the extensions of [`Chaos`] on the
    /// VRF base. The VRF scheme ignores the term length and the lookahead,
    /// not the handoff decision.
    pub type VrfChaos = (
        BaseExt<LowCapVrfN4>,
        TermExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
        StorageIoExt,
        FaultProfileExt,
    );
    /// The VRF Twins mutator target (15 bytes): the extensions of
    /// [`TwinsMutator`] on the VRF base.
    pub type VrfTwinsMutator = (
        BaseExt<LowCapVrfN4>,
        TermExt,
        StrategyExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
    );
    /// The notarize-omission audit target (3 bytes).
    pub type NotarizeOmission = (BaseExt<StandardN4>, NotarizeOmissionExt);
    /// The fast target (4 bytes).
    pub type Fast = (BaseExt<FastN4>, TermExt);
    /// The ByzzFuzz, Twins and chaos Twins campaign targets and the Mallory
    /// header (4 bytes): their runners pin the network and run no Disrupter.
    pub type Campaign = (BaseExt<StandardN4>, TermExt);
    /// The chaos targets, on one runtime and on hosts (18 bytes): the
    /// campaign tuple, the engine knobs, the congestion, the heterogeneous
    /// settings, the channel cut, the storage faults and the fault profile.
    pub type Chaos = (
        BaseExt<StandardN4>,
        TermExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
        StorageIoExt,
        FaultProfileExt,
    );
    /// The Twins mutator targets (15 bytes): the base, the term, the
    /// Disrupter's strategy, the engine knobs, the congestion, the
    /// heterogeneous settings and the channel cut.
    pub type TwinsMutator = (
        BaseExt<StandardN4>,
        TermExt,
        StrategyExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
    );
    /// The storage copy targets (5 bytes).
    pub type StorageCopy = (BaseExt<StandardN4>, TermExt, StorageCopyExt);
    /// The VRF audit target (22 bytes): the extensions of [`Standard`] but
    /// the storage faults, on the VRF base.
    pub type VrfAudit = (
        BaseExt<LowCapVrfN4>,
        TermExt,
        NetworkExt<LowCapVrfN4>,
        StrategyExt,
        WithholdExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
        FaultProfileExt,
    );
    /// The ghost cluster target (8 bytes).
    pub type Ghost = (BaseExt<StandardN4>, TermExt, GhostNetExt, GhostExt);
    /// The twin config targets (10 bytes).
    pub type TwinConfig = (BaseExt<StandardN4>, TermExt, TwinConfigExt);
    /// The standard targets and [`crate::FuzzInput`]'s own decoder (24 bytes):
    /// four nodes, or five or six for one configuration selector each.
    pub type Standard = (
        BaseExt<StandardN4>,
        TermExt,
        NetworkExt<StandardN4>,
        StrategyExt,
        WithholdExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
        FaultProfileExt,
        StorageIoExt,
    );
    /// The audit targets on the standard profile (23 bytes): four nodes, or
    /// five or six for one configuration selector each.
    pub type Audit = (
        BaseExt<StandardN4>,
        TermExt,
        NetworkExt<StandardN4>,
        StrategyExt,
        WithholdExt,
        RejectCertExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
        FaultProfileExt,
    );
    /// The seven-node audit target (25 bytes): seven nodes, or five or six
    /// for one configuration selector each.
    pub type N7Audit = (
        BaseExt<StandardN7>,
        TermExt,
        NetworkExt<StandardN7>,
        StrategyExt,
        WithholdExt,
        RejectCertExt,
        KnobsExt,
        CongestionExt,
        HeteroExt,
        ChannelCutExt,
        FaultProfileExt,
        StorageIoExt,
    );
}

#[cfg(test)]
mod tests {
    use super::{catalog::*, *};
    use crate::{
        MIN_NUMBER_OF_FAULTS, N4F0C4, N7F0C7,
        channel_cut::{CHANNEL_CUT_TAG, ChannelCutExt, ChannelCutMode},
        congestion::{CONGESTION_TAG, CongestionExt, CongestionMode},
        extensions::*,
        fault_envelope::{AXES_TAG, Axes, CLOG_TAG, CRASH_TAG, CUT_TAG, SLOW_TAG},
        fault_profile::{
            FAULT_PROFILE_TAG, FP_CLOG_TAG, FP_CUT_TAG, FP_GRAY_TAG, FP_ROLLBACK_TAG, FP_SLOW_TAG,
            FaultProfileExt, Profile,
        },
        hetero::{HETERO_TAG, HeteroExt, HeteroMode},
        knobs::{KNOBS_TAG, KnobsExt, LIVENESS_LANE},
        slow::SlowPlan,
        storage_io::{STORAGE_IO_TAG, StorageIoExt},
    };
    use rand::RngExt as _;
    use std::{
        collections::{BTreeMap, BTreeSet},
        fmt::Debug,
    };

    /// The runtime tape the format defines for a short input with extensions
    /// of `prefix` bytes, written from the definition apart from the
    /// decoder's helpers: eight bytes from a `FuzzRng` over every input byte
    /// XOR 0x1c, then the literal bytes after the prefix in place.
    fn defined_tape(raw: &[u8], prefix: usize) -> Vec<u8> {
        let mut tape = [0u8; 8];
        FuzzRng::new(raw.iter().map(|byte| byte ^ 0x1c).collect()).fill_bytes(&mut tape);
        for (place, byte) in tape.iter_mut().zip(raw.iter().skip(prefix)) {
            *place = *byte;
        }
        tape.to_vec()
    }

    /// The `len` bytes the format defines for the region at `offset` of a
    /// short input under fallback tag `tag`: a `FuzzRng` over every input byte
    /// XOR `tag`, then the literal bytes in place.
    fn defined_region(raw: &[u8], offset: usize, len: usize, tag: u8) -> Vec<u8> {
        let mut region = vec![0u8; len];
        FuzzRng::new(raw.iter().map(|byte| byte ^ tag).collect()).fill_bytes(&mut region);
        for (place, byte) in region.iter_mut().zip(raw.iter().skip(offset)) {
            *place = *byte;
        }
        region
    }

    fn bytes(rng: &mut impl rand::Rng, len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        rng.fill_bytes(&mut data);
        data
    }

    /// The prefix lengths of the catalog.
    #[test]
    fn the_catalog_tuples_have_their_prefix_lengths() {
        assert_eq!(FramedInput::<VrfChaos>::PREFIX_LEN, 18);
        assert_eq!(FramedInput::<VrfTwinsMutator>::PREFIX_LEN, 15);
        assert_eq!(FramedInput::<NotarizeOmission>::PREFIX_LEN, 3);
        assert_eq!(FramedInput::<Fast>::PREFIX_LEN, 4);
        assert_eq!(FramedInput::<Campaign>::PREFIX_LEN, 4);
        assert_eq!(FramedInput::<Chaos>::PREFIX_LEN, 18);
        assert_eq!(FramedInput::<TwinsMutator>::PREFIX_LEN, 15);
        assert_eq!(FramedInput::<StorageCopy>::PREFIX_LEN, 5);
        assert_eq!(FramedInput::<VrfAudit>::PREFIX_LEN, 22);
        assert_eq!(FramedInput::<Ghost>::PREFIX_LEN, 8);
        assert_eq!(FramedInput::<TwinConfig>::PREFIX_LEN, 10);
        assert_eq!(FramedInput::<Standard>::PREFIX_LEN, 24);
        assert_eq!(FramedInput::<Audit>::PREFIX_LEN, 23);
        assert_eq!(FramedInput::<N7Audit>::PREFIX_LEN, 25);
        assert_eq!(SlottedFramedInput::<Campaign, ClogExt>::PREFIX_LEN, 20);
        assert_eq!(SlottedFramedInput::<Standard, ClogExt>::PREFIX_LEN, 40);
        assert_eq!(SlottedFramedInput::<Standard, SlowExt>::PREFIX_LEN, 40);
        assert_eq!(SlottedFramedInput::<Standard, CompoundExt>::PREFIX_LEN, 40);
    }

    /// The format's tags are `0x10..=0x23`, each used once, and none is a tag
    /// constant of the core crate.
    #[test]
    fn the_new_tags_are_unique_and_disjoint_from_the_core_tags() {
        let new = [
            BASE_TAG,
            TERM_TAG,
            NETWORK_TAG,
            STRATEGY_TAG,
            WITHHOLD_TAG,
            REJECT_CERT_TAG,
            NOTARIZE_OMISSION_TAG,
            STORAGE_COPY_TAG,
            FAULT_PLAN_TAG,
            TWIN_CONFIG_TAG,
            GHOST_NET_TAG,
            GHOST_TAG,
            TAPE_PAD_TAG,
            MALLORY_ENTROPY_TAG,
            KNOBS_TAG,
            CONGESTION_TAG,
            HETERO_TAG,
            CHANNEL_CUT_TAG,
            STORAGE_IO_TAG,
            FAULT_PROFILE_TAG,
        ];
        let unique: BTreeSet<u8> = new.into_iter().collect();
        assert_eq!(unique.len(), new.len());
        assert_eq!(unique, (0x10..=0x23).collect());
        for tag in [
            AXES_TAG,
            CLOG_TAG,
            CRASH_TAG,
            CUT_TAG,
            SLOW_TAG,
            crate::block_relay::PER_REQUEST_TAG,
            crate::clog::PLAN_TAG,
            crate::disrupter::PLAN_TAG,
            crate::gray_failure::GRAY_TAG,
            crate::late_timers::LATE_TIMER_TAG,
            crate::rollback::ROLLBACK_TAG,
            crate::simplex::STALL_TAG,
            crate::single_node_tear::TEAR_TAG,
            crate::sizes::SIZES_TAG,
            crate::slow::PLAN_TAG,
            crate::storage_io::STORAGE_IO_SECOND_TAG,
            crate::storage_latency::STORAGE_LATENCY_TAG,
            FP_CLOG_TAG,
            FP_SLOW_TAG,
            FP_GRAY_TAG,
            FP_ROLLBACK_TAG,
            FP_CUT_TAG,
        ] {
            assert!(!unique.contains(&tag), "{tag:#04x} is taken");
        }
    }

    /// The empty input, `&[0; P]` and `&[0; P + 8]` of a config-only tuple:
    /// every extension mild, and the tape empty, synthesized from the zeros
    /// and the tape tag, and literal.
    fn zero_baseline<T: ConfigTuple + PartialEq + Debug>() {
        let prefix = FramedInput::<T>::PREFIX_LEN;
        let empty = FramedInput::<T>::decode(&[]);
        assert_eq!(empty.extensions, T::mild_default());
        assert!(empty.tape.is_empty());
        assert!(empty.into_fuzz_input().runtime_tape().is_empty());

        let zeros = vec![0u8; prefix];
        let short = FramedInput::<T>::decode(&zeros);
        assert_eq!(short.extensions, T::mild_default());
        assert_eq!(short.tape, defined_tape(&zeros, prefix));
        assert_ne!(short.tape, [0; MIN_TAPE_LEN]);

        let normal = FramedInput::<T>::decode(&vec![0u8; prefix + MIN_TAPE_LEN]);
        assert_eq!(normal.extensions, T::mild_default());
        assert_eq!(normal.tape, [0; MIN_TAPE_LEN]);
    }

    #[test]
    fn unwrapped_tuples_have_a_mild_zero_baseline() {
        zero_baseline::<VrfChaos>();
        zero_baseline::<VrfTwinsMutator>();
        zero_baseline::<NotarizeOmission>();
        zero_baseline::<Fast>();
        zero_baseline::<Campaign>();
        zero_baseline::<Chaos>();
        zero_baseline::<TwinsMutator>();
        zero_baseline::<StorageCopy>();
        zero_baseline::<VrfAudit>();
        zero_baseline::<Ghost>();
        zero_baseline::<TwinConfig>();
        zero_baseline::<Standard>();
        zero_baseline::<Audit>();
        zero_baseline::<N7Audit>();

        let twin = FramedInput::<TwinConfig>::decode(&[0; 10]).extensions.2;
        assert_eq!(
            twin.plan_bytes(),
            [TWIN_CONFIG_SAME_AS_PRIMARY, 0, 0, 0, 0, 0]
        );
        assert_eq!(FramedInput::<Ghost>::decode(&[0; 8]).extensions.3.byte, 0);
    }

    /// [`zero_baseline`] for a tuple with a plan slot: the empty input has the
    /// empty plan, the all-zero inputs decode the all-zero slot.
    fn slotted_zero_baseline<
        T: ConfigTuple + PartialEq + Debug,
        P: PlanExtension + PartialEq + Debug,
    >() {
        let prefix = SlottedFramedInput::<T, P>::PREFIX_LEN;
        let empty = SlottedFramedInput::<T, P>::decode(&[]);
        assert_eq!(empty.extensions, T::mild_default());
        assert_eq!(empty.plan, P::empty_baseline());
        assert!(empty.tape.is_empty());

        let zeros = vec![0u8; prefix];
        let short = SlottedFramedInput::<T, P>::decode(&zeros);
        assert_eq!(short.extensions, T::mild_default());
        assert_eq!(short.plan, P::decode_slot(&[0; PLAN_SLOT_BYTES]));
        assert_eq!(short.tape, defined_tape(&zeros, prefix));

        let normal = SlottedFramedInput::<T, P>::decode(&vec![0u8; prefix + MIN_TAPE_LEN]);
        assert_eq!(normal.extensions, T::mild_default());
        assert_eq!(normal.plan, P::decode_slot(&[0; PLAN_SLOT_BYTES]));
        assert_eq!(normal.tape, [0; MIN_TAPE_LEN]);
    }

    #[test]
    fn fault_wrapped_tuples_have_an_unarmed_empty_input_and_an_armed_zero_slot() {
        slotted_zero_baseline::<Campaign, ClogExt>();
        slotted_zero_baseline::<Standard, ClogExt>();
        slotted_zero_baseline::<Standard, SlowExt>();
        slotted_zero_baseline::<Standard, CompoundExt>();

        let clog = SlottedFramedInput::<Campaign, ClogExt>::decode(&[]).plan;
        assert!(clog.plan.is_empty());
        assert!(
            !SlottedFramedInput::<Campaign, ClogExt>::decode(&[0; 20])
                .plan
                .plan
                .is_empty()
        );
        let slow = SlottedFramedInput::<Standard, SlowExt>::decode(&[]).plan;
        assert_eq!(slow.plan, SlowPlan::default());
        let len = SlottedFramedInput::<Standard, CompoundExt>::PREFIX_LEN + MIN_TAPE_LEN;
        let compound = SlottedFramedInput::<Standard, CompoundExt>::decode(&vec![0; len]).plan;
        assert_eq!(compound.plans.axes, Axes::new(Axes::CLOG));
    }

    /// A normal input decodes, encodes back to its own bytes, and decodes to
    /// the same value again.
    fn round_trips<T: ConfigTuple + PartialEq + Debug>(lossless: bool) {
        let mut rng = commonware_utils::test_rng();
        let prefix = FramedInput::<T>::PREFIX_LEN;
        for _ in 0..512 {
            let len = rng.random_range(prefix + MIN_TAPE_LEN..prefix + 96);
            let raw = bytes(&mut rng, len);
            let framed = FramedInput::<T>::decode(&raw);
            assert_eq!(framed.tape, raw[prefix..]);
            let encoded = framed.encode();
            assert_eq!(FramedInput::<T>::decode(&encoded), framed);
            if lossless {
                assert_eq!(encoded, raw);
            }
        }
    }

    #[test]
    fn normal_inputs_round_trip_through_encode() {
        round_trips::<NotarizeOmission>(true);
        round_trips::<Fast>(true);
        round_trips::<TwinConfig>(true);
        round_trips::<Standard>(true);
        round_trips::<Chaos>(true);
        round_trips::<VrfAudit>(true);
        round_trips::<StorageCopy>(false);
        round_trips::<Ghost>(false);
        round_trips::<N7Audit>(false);

        let mut rng = commonware_utils::test_rng();
        let config = FramedInput::<Standard>::PREFIX_LEN;
        let prefix = SlottedFramedInput::<Standard, CompoundExt>::PREFIX_LEN;
        for _ in 0..512 {
            let len = rng.random_range(prefix + MIN_TAPE_LEN..128);
            let raw = bytes(&mut rng, len);
            let framed = SlottedFramedInput::<Standard, CompoundExt>::decode(&raw);
            assert_eq!(framed.plan.slot, raw[config..config + 16]);
            assert_eq!(framed.encode(), raw);
            assert_eq!(
                SlottedFramedInput::<Standard, CompoundExt>::decode(&raw),
                framed
            );
        }
    }

    /// Every short input of a config-only tuple, up to `P + 8` bytes, has the
    /// tape the format defines.
    fn defined_short_tapes<T: ConfigTuple>() {
        let mut rng = commonware_utils::test_rng();
        let prefix = FramedInput::<T>::PREFIX_LEN;
        for len in 1..=prefix + MIN_TAPE_LEN {
            for _ in 0..64 {
                let raw = bytes(&mut rng, len);
                let tape = FramedInput::<T>::decode(&raw).tape;
                assert_eq!(tape, defined_tape(&raw, prefix), "{raw:?}");
            }
        }
    }

    /// Every short input of a tuple with a plan slot, up to `P + 8` bytes, has
    /// the config extensions of its first bytes, and the slot and the tape the
    /// format defines.
    fn defined_short_slots<
        T: ConfigTuple + PartialEq + Debug,
        P: PlanExtension + PartialEq + Debug,
    >() {
        let mut rng = commonware_utils::test_rng();
        let prefix = SlottedFramedInput::<T, P>::PREFIX_LEN;
        for len in 1..=prefix + MIN_TAPE_LEN {
            for _ in 0..64 {
                let raw = bytes(&mut rng, len);
                let framed = SlottedFramedInput::<T, P>::decode(&raw);
                let config = FramedInput::<T>::decode(&raw[..len.min(T::LEN)]).extensions;
                assert_eq!(framed.extensions, config, "{raw:?}");
                let slot = defined_region(&raw, T::LEN, PLAN_SLOT_BYTES, 0x18);
                let slot: [u8; PLAN_SLOT_BYTES] = slot.try_into().unwrap();
                assert_eq!(framed.plan, P::decode_slot(&slot), "{raw:?}");
                assert_eq!(framed.tape, defined_tape(&raw, prefix), "{raw:?}");
            }
        }
    }

    /// Checks that `value` is the extension the format defines for the region
    /// of `len` bytes at `offset` under fallback tag `tag`.
    fn defined_extension<E: ConfigExtension + PartialEq + Debug>(
        value: &E,
        raw: &[u8],
        offset: usize,
        len: usize,
        tag: u8,
    ) {
        let expected = E::decode(&defined_region(raw, offset, len, tag));
        assert_eq!(*value, expected, "offset {offset}: {raw:?}");
    }

    /// A short input, up to `P + 8` bytes, decodes deterministically, keeps
    /// every literal byte in its place, and completes the rest from the
    /// region's tagged `FuzzRng`: each of the 17 config extensions, whether
    /// the input covers none, part or all of its bytes, the plan slot and the
    /// tape, for every prefix length of the catalog.
    #[test]
    fn short_inputs_keep_their_literal_bytes_and_complete_the_rest_as_defined() {
        let mut rng = commonware_utils::test_rng();
        for len in 1..=25 + MIN_TAPE_LEN {
            for _ in 0..64 {
                let raw = bytes(&mut rng, len);
                let framed = FramedInput::<N7Audit>::decode(&raw);
                assert_eq!(framed, FramedInput::<N7Audit>::decode(&raw));
                let (
                    base,
                    term,
                    network,
                    strategy,
                    withhold,
                    reject,
                    knobs,
                    congestion,
                    hetero,
                    channel_cut,
                    fault_profile,
                    storage_io,
                ) = framed.extensions;
                defined_extension(&base, &raw, 0, 2, 0x10);
                defined_extension(&term, &raw, 2, 2, 0x11);
                defined_extension(&network, &raw, 4, 4, 0x12);
                defined_extension(&strategy, &raw, 8, 1, 0x13);
                defined_extension(&withhold, &raw, 9, 1, 0x14);
                defined_extension(&reject, &raw, 10, 1, 0x15);
                defined_extension(&knobs, &raw, 11, 4, 0x1e);
                defined_extension(&congestion, &raw, 15, 2, 0x1f);
                defined_extension(&hetero, &raw, 17, 2, 0x20);
                defined_extension(&channel_cut, &raw, 19, 2, 0x21);
                defined_extension(&fault_profile, &raw, 21, 2, 0x23);
                defined_extension(&storage_io, &raw, 23, 2, 0x22);
                assert_eq!(framed.tape, defined_tape(&raw, 25), "{raw:?}");

                let (_, omission) = FramedInput::<NotarizeOmission>::decode(&raw).extensions;
                defined_extension(&omission, &raw, 2, 1, 0x16);
                let (_, _, copy) = FramedInput::<StorageCopy>::decode(&raw).extensions;
                defined_extension(&copy, &raw, 4, 1, 0x17);
                let (_, _, twin) = FramedInput::<TwinConfig>::decode(&raw).extensions;
                defined_extension(&twin, &raw, 4, 6, 0x19);
                let (_, _, ghost_net, ghost) = FramedInput::<Ghost>::decode(&raw).extensions;
                defined_extension(&ghost_net, &raw, 4, 3, 0x1a);
                defined_extension(&ghost, &raw, 7, 1, 0x1b);
                let (_, _, knobs, congestion, hetero, channel_cut, storage_io, fault_profile) =
                    FramedInput::<Chaos>::decode(&raw).extensions;
                defined_extension(&knobs, &raw, 4, 4, 0x1e);
                defined_extension(&congestion, &raw, 8, 2, 0x1f);
                defined_extension(&hetero, &raw, 10, 2, 0x20);
                defined_extension(&channel_cut, &raw, 12, 2, 0x21);
                defined_extension(&storage_io, &raw, 14, 2, 0x22);
                defined_extension(&fault_profile, &raw, 16, 2, 0x23);
                let (.., congestion, hetero, channel_cut, fault_profile, storage_io) =
                    FramedInput::<Standard>::decode(&raw).extensions;
                defined_extension(&congestion, &raw, 14, 2, 0x1f);
                defined_extension(&hetero, &raw, 16, 2, 0x20);
                defined_extension(&channel_cut, &raw, 18, 2, 0x21);
                defined_extension(&fault_profile, &raw, 20, 2, 0x23);
                defined_extension(&storage_io, &raw, 22, 2, 0x22);
            }
        }
        defined_short_tapes::<VrfChaos>();
        defined_short_tapes::<Chaos>();
        defined_short_tapes::<NotarizeOmission>();
        defined_short_tapes::<Fast>();
        defined_short_tapes::<StorageCopy>();
        defined_short_tapes::<Ghost>();
        defined_short_tapes::<TwinConfig>();
        defined_short_slots::<Campaign, ClogExt>();
        defined_short_slots::<Standard, SlowExt>();
        defined_short_slots::<Standard, CompoundExt>();
    }

    /// Inputs one byte either side of each boundary reach every mode: the
    /// completed bytes of a short input draw as widely as literal ones.
    #[test]
    fn inputs_at_the_boundaries_reach_every_mode() {
        let mut rng = commonware_utils::test_rng();
        for len in [24, 25, 26, 32, 33] {
            let mut modes: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
            for _ in 0..4_096 {
                let framed = FramedInput::<N7Audit>::decode(&bytes(&mut rng, len));
                let reject = framed.extensions.5.reject_cert;
                let knobs = framed.extensions.6.mode();
                let congestion = framed.extensions.7.mode();
                let hetero = framed.extensions.8.mode();
                let channel_cut = framed.extensions.9.mode();
                let profile = framed.extensions.10.profile();
                let storage_io = framed.extensions.11.mode();
                let input = framed.into_fuzz_input();
                let mut see = |name, value: String| {
                    modes.entry(name).or_default().insert(value);
                };
                see("reject_cert", format!("{reject}"));
                see("knobs", format!("{knobs:?}"));
                see("congestion", format!("{congestion:?}"));
                see("hetero", format!("{hetero:?}"));
                see("channel_cut", format!("{channel_cut:?}"));
                see("fault_profile", format!("{profile:?}"));
                see("storage_io", format!("{storage_io:?}"));
                see("forwarding", format!("{:?}", input.forwarding));
                see(
                    "strategy",
                    format!("{:?}", std::mem::discriminant(&input.strategy)),
                );
                see(
                    "withhold",
                    format!("{}", input.block_filter != crate::BlockFilterChoice::None),
                );
                see(
                    "certify",
                    format!("{:?}", std::mem::discriminant(&input.certify)),
                );
                see(
                    "partition",
                    format!("{:?}", std::mem::discriminant(&input.partition)),
                );
                see("reporting", format!("{:?}", input.reporting));
                see("faults", format!("{}", input.configuration.faults));
                see("degraded", format!("{}", input.degraded_network));
                see("sizes", format!("{}", input.sizes_enable));
            }
            let expected = [
                ("reject_cert", 2),
                ("knobs", 3),
                ("congestion", 4),
                ("hetero", 3),
                ("channel_cut", 3),
                ("fault_profile", 12),
                ("storage_io", 4),
                ("forwarding", 3),
                ("strategy", 3),
                ("withhold", 2),
                ("certify", 3),
                ("partition", 3),
                ("reporting", 9),
                ("faults", 4),
                ("degraded", 2),
                ("sizes", 2),
            ];
            for (name, count) in expected {
                assert_eq!(
                    modes[name].len(),
                    count,
                    "len {len} {name}: {:?}",
                    modes[name]
                );
            }
        }
        for len in [39, 40, 41, 47, 48] {
            let masks: BTreeSet<u8> = (0..1_024)
                .map(|_| {
                    let raw = bytes(&mut rng, len);
                    SlottedFramedInput::<Standard, CompoundExt>::decode(&raw)
                        .plan
                        .plans
                        .axes
                        .bits()
                })
                .collect();
            assert_eq!(masks, (1..=7).collect(), "len {len}");
        }
    }

    /// The fields that depend on more than one extension resolve as the
    /// assembly order says, on every profile.
    fn resolves_in_order<T: ConfigTuple>(quiet: impl Fn(&T) -> bool) {
        let mut rng = commonware_utils::test_rng();
        let mut quiet_runs = 0;
        for _ in 0..4_096 {
            let len = rng.random_range(1..64);
            let framed = FramedInput::<T>::decode(&bytes(&mut rng, len));
            let quiet_pair = quiet(&framed.extensions);
            let tape = framed.tape.clone();
            let input = framed.into_fuzz_input();
            let configuration = input.configuration;
            let honest = configuration.faults as usize..configuration.n as usize;

            assert!(honest.contains(&input.degraded_victim), "{input:?}");
            if input.degraded_network {
                assert!(input.partition.is_connected() && !quiet_pair);
            }
            if configuration.faults != 0 {
                assert_eq!(input.certify, CertifyChoice::Always);
            }
            let bound = match input.strategy {
                crate::strategy::StrategyChoice::SmallScope {
                    fault_rounds_bound, ..
                }
                | crate::strategy::StrategyChoice::FutureScope {
                    fault_rounds_bound, ..
                } => {
                    assert!((1..=input.required_containers).contains(&fault_rounds_bound));
                    Some(fault_rounds_bound)
                }
                _ => None,
            };
            if let crate::BlockFilterChoice::DropRecipient { view, target_idx } = input.block_filter
            {
                assert!(honest.contains(&usize::from(target_idx)));
                if let Some(bound) = bound {
                    assert!(view.get() <= bound);
                }
            }
            let term = input.term_length.get();
            assert!(input.optimistic_views.get() <= term + 2);
            if quiet_pair {
                quiet_runs += 1;
                assert!(input.partition.is_connected());
                assert_eq!(input.certify, CertifyChoice::Always);
                assert_eq!(input.block_filter, crate::BlockFilterChoice::None);
                assert!(input.slow_certifiers);
                assert!(input.optimistic_views.get() >= 1);
                assert!(input.required_containers >= QUIET_PAIR_MIN_CONTAINERS);
                if term == 1 {
                    assert_eq!(input.handoff, Handoff::Vote(()));
                }
            } else if term == 1 {
                assert_eq!(input.optimistic_views.get(), 0);
            }
            assert_eq!(input.tape, tape);
            assert_eq!(input.raw_bytes, tape);
            assert_eq!(input.runtime_tape(), tape);
        }
        assert!(quiet_runs > 0);
    }

    #[test]
    fn into_fuzz_input_resolves_the_shared_fields_in_order() {
        resolves_in_order::<Standard>(|(_, _, network, ..)| network.configuration().1);
        resolves_in_order::<N7Audit>(|(_, _, network, ..)| network.configuration().1);
    }

    /// The liveness lane draws every safety-only mode of a Standard input at a
    /// mode that keeps the liveness check, with the same parameters, and
    /// leaves a liveness-safe draw unchanged; without the lane bit each
    /// extension draws as it decodes.
    #[test]
    fn the_liveness_lane_keeps_every_liveness_check() {
        let stress = |lane: u8| {
            let mut framed = FramedInput::<Standard>::decode(&[]);
            framed.extensions.4 = WithholdExt {
                draw: 7,
                view: 0,
                target: 0,
            };
            framed.extensions.5 = KnobsExt {
                raw: [14 | lane, 0x21, 0, 0],
            };
            framed.extensions.6 = CongestionExt { raw: [7, 0x09] };
            framed.extensions.7 = HeteroExt { raw: [7, 0x05] };
            framed.extensions.8 = ChannelCutExt { raw: [7, 0x03] };
            framed.extensions.9 = FaultProfileExt {
                raw: [4 | 3 << 3 | 0x80, 0x11],
            };
            framed.into_fuzz_input()
        };
        let drawn = stress(0);
        assert_ne!(drawn.block_filter, crate::BlockFilterChoice::None);
        assert!(!drawn.knobs.is_liveness_safe());
        assert_eq!(drawn.congestion.mode, CongestionMode::Persistent);
        assert_eq!(drawn.hetero.mode(), HeteroMode::Aggressive);
        assert_eq!(drawn.channel_cut.mode, ChannelCutMode::Persistent);
        assert_eq!(drawn.fault_profile.profile, Profile::PersistentGrayAndClog);

        let lane = stress(LIVENESS_LANE);
        assert_eq!(lane.block_filter, crate::BlockFilterChoice::None);
        assert!(lane.knobs.is_liveness_safe() && !lane.knobs.is_default());
        assert_eq!(
            lane.congestion,
            CongestionPlan {
                mode: CongestionMode::Temporary,
                ..drawn.congestion
            }
        );
        assert_eq!(lane.hetero.mode(), HeteroMode::LivenessSafe);
        assert_eq!(lane.hetero.axes(), drawn.hetero.axes());
        assert_eq!(
            lane.channel_cut,
            ChannelCutPlan {
                mode: ChannelCutMode::Temporary,
                ..drawn.channel_cut
            }
        );
        assert_eq!(
            lane.fault_profile,
            FaultProfilePlan {
                profile: Profile::GrayAndClog,
                ..drawn.fault_profile
            }
        );

        let mut safe = FramedInput::<Standard>::decode(&[]);
        safe.extensions.5 = KnobsExt {
            raw: [10, 0x21, 0, 0],
        };
        safe.extensions.6 = CongestionExt { raw: [5, 0x09] };
        safe.extensions.7 = HeteroExt { raw: [4, 0x05] };
        safe.extensions.8 = ChannelCutExt { raw: [4, 0x03] };
        safe.extensions.9 = FaultProfileExt { raw: [4, 0x11] };
        let mut in_lane = safe.clone();
        in_lane.extensions.5.raw[0] |= LIVENESS_LANE;
        assert_eq!(
            format!("{:?}", in_lane.into_fuzz_input()),
            format!("{:?}", safe.into_fuzz_input())
        );
    }

    /// The degraded victim is honest node `faults + selector % correct`, and
    /// the quiet pair keeps neither degraded links nor its own partition.
    #[test]
    fn the_degraded_victim_follows_its_selector() {
        for victim in 0..8 {
            let mut framed = FramedInput::<Standard>::decode(&[]);
            framed.extensions.2.degraded = 7;
            framed.extensions.2.victim = victim;
            let input = framed.clone().into_fuzz_input();
            assert!(input.degraded_network);
            assert_eq!(input.degraded_victim, 1 + usize::from(victim) % 3);

            framed.extensions.2.configuration = 14;
            framed.extensions.2.partition = 2;
            let quiet = framed.into_fuzz_input();
            assert_eq!(quiet.configuration, N4F0C4);
            assert!(!quiet.degraded_network && quiet.partition.is_connected());
            assert_eq!(quiet.degraded_victim, usize::from(victim) % 4);
        }
        let mut framed = FramedInput::<N7Audit>::decode(&[]);
        framed.extensions.2.configuration = 14;
        framed.extensions.2.victim = 6;
        let input = framed.into_fuzz_input();
        assert_eq!(input.configuration, N7F0C7);
        assert_eq!(input.degraded_victim, 6);
    }

    /// An omitted extension leaves the fields of its mild default.
    #[test]
    fn omitted_extensions_leave_their_mild_fields() {
        let mut rng = commonware_utils::test_rng();
        for _ in 0..256 {
            let raw = bytes(&mut rng, 32);
            let campaign = FramedInput::<Campaign>::decode(&raw).into_fuzz_input();
            assert_eq!(campaign.configuration, crate::N4F1C3);
            assert!(campaign.partition.is_connected() && !campaign.degraded_network);
            assert_eq!(campaign.certify, CertifyChoice::Always);
            assert_eq!(campaign.block_filter, crate::BlockFilterChoice::None);
            let required = campaign.required_containers;
            assert!(matches!(
                campaign.strategy,
                crate::strategy::StrategyChoice::SmallScope {
                    fault_rounds,
                    fault_rounds_bound,
                } if fault_rounds == MIN_NUMBER_OF_FAULTS.min(required) && fault_rounds_bound == required
            ));

            let omission = FramedInput::<NotarizeOmission>::decode(&raw);
            let handoff = omission.extensions.1.handoff_decision();
            let omission = omission.into_fuzz_input();
            assert_eq!(omission.handoff, handoff);
            assert_eq!(omission.term_length.get(), 1);
            assert_eq!(omission.optimistic_views.get(), 0);

            let fast = FramedInput::<Fast>::decode(&raw);
            let slow_certifiers = fast.extensions.0.slow_certifiers;
            assert_eq!(fast.into_fuzz_input().slow_certifiers, slow_certifiers);

            let chaos = FramedInput::<VrfChaos>::decode(&raw);
            let required = chaos.extensions.0.required_containers();
            let handoff = chaos.extensions.1.handoff_decision();
            let chaos = chaos.into_fuzz_input();
            assert_eq!(chaos.required_containers, required);
            assert!(required <= 8);
            assert_eq!(chaos.handoff, handoff);
            assert_eq!(chaos.configuration, crate::N4F1C3);
            assert!(chaos.partition.is_connected() && !chaos.degraded_network);
        }
    }

    /// The knobs extension, at its offset in each tuple that has it, gives the
    /// input its plan, in the liveness lane when its lane bit is set, also on
    /// a quiet pair; a tuple without it gives the default plan.
    #[test]
    fn the_knobs_extension_gives_the_input_its_plan() {
        let mut rng = commonware_utils::test_rng();
        let mut changed = 0;
        for _ in 0..1_024 {
            let raw = bytes(&mut rng, 40);
            let plan = |offset: usize| {
                let ext = KnobsExt::decode(&raw[offset..offset + 4]);
                if ext.liveness_lane() {
                    ext.resolve_in_lane()
                } else {
                    ext.resolve()
                }
            };
            let standard = FramedInput::<Standard>::decode(&raw).into_fuzz_input();
            assert_eq!(standard.knobs, plan(10));
            for knobs in [
                FramedInput::<Chaos>::decode(&raw).into_fuzz_input().knobs,
                FramedInput::<VrfChaos>::decode(&raw)
                    .into_fuzz_input()
                    .knobs,
            ] {
                assert_eq!(knobs, plan(4));
            }
            assert_eq!(
                FramedInput::<VrfAudit>::decode(&raw)
                    .into_fuzz_input()
                    .knobs,
                plan(10)
            );
            for knobs in [
                FramedInput::<N7Audit>::decode(&raw).into_fuzz_input().knobs,
                FramedInput::<Audit>::decode(&raw).into_fuzz_input().knobs,
            ] {
                assert_eq!(knobs, plan(11));
            }
            for knobs in [
                FramedInput::<TwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .knobs,
                FramedInput::<VrfTwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .knobs,
            ] {
                assert_eq!(knobs, plan(5));
            }
            let campaign = FramedInput::<Campaign>::decode(&raw).into_fuzz_input();
            assert!(campaign.knobs.is_default());
            changed += usize::from(!standard.knobs.is_default());
        }
        assert!(changed > 0);
    }

    /// The congestion extension, at its offset in each tuple that has it,
    /// gives the input its plan, made liveness-safe in the liveness lane, also
    /// on a quiet pair; a tuple without it gives no congestion.
    #[test]
    fn the_congestion_extension_gives_the_input_its_plan() {
        let mut rng = commonware_utils::test_rng();
        let mut congested = 0;
        for _ in 0..1_024 {
            let raw = bytes(&mut rng, 40);
            let plan = |offset: usize, knobs: usize| {
                let plan = CongestionExt::decode(&raw[offset..offset + 2]).resolve();
                if raw[knobs] & LIVENESS_LANE != 0 {
                    plan.liveness_safe()
                } else {
                    plan
                }
            };
            let standard = FramedInput::<Standard>::decode(&raw).into_fuzz_input();
            assert_eq!(standard.congestion, plan(14, 10));
            for congestion in [
                FramedInput::<Chaos>::decode(&raw)
                    .into_fuzz_input()
                    .congestion,
                FramedInput::<VrfChaos>::decode(&raw)
                    .into_fuzz_input()
                    .congestion,
            ] {
                assert_eq!(congestion, plan(8, 4));
            }
            assert_eq!(
                FramedInput::<VrfAudit>::decode(&raw)
                    .into_fuzz_input()
                    .congestion,
                plan(14, 10)
            );
            for congestion in [
                FramedInput::<N7Audit>::decode(&raw)
                    .into_fuzz_input()
                    .congestion,
                FramedInput::<Audit>::decode(&raw)
                    .into_fuzz_input()
                    .congestion,
            ] {
                assert_eq!(congestion, plan(15, 11));
            }
            for congestion in [
                FramedInput::<TwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .congestion,
                FramedInput::<VrfTwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .congestion,
            ] {
                assert_eq!(congestion, plan(9, 5));
            }
            let campaign = FramedInput::<Campaign>::decode(&raw).into_fuzz_input();
            assert!(campaign.congestion.is_mild());
            congested += usize::from(standard.congestion.has_bandwidth_fault());
        }
        assert!(congested > 0);
    }

    /// The heterogeneous settings extension, at its offset in each tuple that
    /// has it, gives the input its plan, made liveness-safe in the liveness
    /// lane, also on a quiet pair; a tuple without it keeps every node at the
    /// run's settings.
    #[test]
    fn the_hetero_extension_gives_the_input_its_plan() {
        let mut rng = commonware_utils::test_rng();
        let mut varied = 0;
        for _ in 0..1_024 {
            let raw = bytes(&mut rng, 42);
            let plan = |offset: usize, knobs: usize| {
                let plan = HeteroExt::decode(&raw[offset..offset + 2]).resolve();
                if raw[knobs] & LIVENESS_LANE != 0 {
                    plan.liveness_safe()
                } else {
                    plan
                }
            };
            let standard = FramedInput::<Standard>::decode(&raw).into_fuzz_input();
            assert_eq!(standard.hetero, plan(16, 10));
            for hetero in [
                FramedInput::<Chaos>::decode(&raw).into_fuzz_input().hetero,
                FramedInput::<VrfChaos>::decode(&raw)
                    .into_fuzz_input()
                    .hetero,
            ] {
                assert_eq!(hetero, plan(10, 4));
            }
            assert_eq!(
                FramedInput::<VrfAudit>::decode(&raw)
                    .into_fuzz_input()
                    .hetero,
                plan(16, 10)
            );
            for hetero in [
                FramedInput::<N7Audit>::decode(&raw)
                    .into_fuzz_input()
                    .hetero,
                FramedInput::<Audit>::decode(&raw).into_fuzz_input().hetero,
            ] {
                assert_eq!(hetero, plan(17, 11));
            }
            for hetero in [
                FramedInput::<TwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .hetero,
                FramedInput::<VrfTwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .hetero,
            ] {
                assert_eq!(hetero, plan(11, 5));
            }
            let campaign = FramedInput::<Campaign>::decode(&raw).into_fuzz_input();
            assert!(campaign.hetero.is_homogeneous());
            varied += usize::from(!standard.hetero.is_homogeneous());
        }
        assert!(varied > 0);
    }

    /// The channel cut extension, at its offset in each tuple that has it,
    /// gives the input its plan, made liveness-safe in the liveness lane, also
    /// on a quiet pair; a tuple without it gives no cut.
    #[test]
    fn the_channel_cut_extension_gives_the_input_its_plan() {
        let mut rng = commonware_utils::test_rng();
        let mut cut = 0;
        for _ in 0..1_024 {
            let raw = bytes(&mut rng, 44);
            let plan = |offset: usize, knobs: usize| {
                let plan = ChannelCutExt::decode(&raw[offset..offset + 2]).resolve();
                if raw[knobs] & LIVENESS_LANE != 0 {
                    plan.liveness_safe()
                } else {
                    plan
                }
            };
            let standard = FramedInput::<Standard>::decode(&raw).into_fuzz_input();
            assert_eq!(standard.channel_cut, plan(18, 10));
            for channel_cut in [
                FramedInput::<Chaos>::decode(&raw)
                    .into_fuzz_input()
                    .channel_cut,
                FramedInput::<VrfChaos>::decode(&raw)
                    .into_fuzz_input()
                    .channel_cut,
            ] {
                assert_eq!(channel_cut, plan(12, 4));
            }
            assert_eq!(
                FramedInput::<VrfAudit>::decode(&raw)
                    .into_fuzz_input()
                    .channel_cut,
                plan(18, 10)
            );
            for channel_cut in [
                FramedInput::<N7Audit>::decode(&raw)
                    .into_fuzz_input()
                    .channel_cut,
                FramedInput::<Audit>::decode(&raw)
                    .into_fuzz_input()
                    .channel_cut,
            ] {
                assert_eq!(channel_cut, plan(19, 11));
            }
            for channel_cut in [
                FramedInput::<TwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .channel_cut,
                FramedInput::<VrfTwinsMutator>::decode(&raw)
                    .into_fuzz_input()
                    .channel_cut,
            ] {
                assert_eq!(channel_cut, plan(13, 5));
            }
            let campaign = FramedInput::<Campaign>::decode(&raw).into_fuzz_input();
            assert!(campaign.channel_cut.is_mild());
            cut += usize::from(standard.channel_cut.is_active());
        }
        assert!(cut > 0);
    }

    /// The storage fault extension, at its offset in the chaos, standard and
    /// seven-node audit tuples, gives the input its plan; a tuple without it
    /// gives no fault.
    #[test]
    fn the_storage_io_extension_gives_the_input_its_plan() {
        let mut rng = commonware_utils::test_rng();
        let mut faulted = 0;
        for _ in 0..1_024 {
            let raw = bytes(&mut rng, 40);
            let plan = |offset: usize| StorageIoExt::decode(&raw[offset..offset + 2]).resolve();
            let chaos = FramedInput::<Chaos>::decode(&raw).into_fuzz_input();
            assert_eq!(chaos.storage_io, plan(14));
            let vrf_chaos = FramedInput::<VrfChaos>::decode(&raw).into_fuzz_input();
            assert_eq!(vrf_chaos.storage_io, plan(14));
            let standard = FramedInput::<Standard>::decode(&raw).into_fuzz_input();
            assert_eq!(standard.storage_io, plan(22));
            let n7 = FramedInput::<N7Audit>::decode(&raw).into_fuzz_input();
            assert_eq!(n7.storage_io, plan(23));
            for input in [
                FramedInput::<VrfAudit>::decode(&raw).into_fuzz_input(),
                FramedInput::<Campaign>::decode(&raw).into_fuzz_input(),
                FramedInput::<Audit>::decode(&raw).into_fuzz_input(),
                FramedInput::<TwinsMutator>::decode(&raw).into_fuzz_input(),
            ] {
                assert!(input.storage_io.is_mild());
            }
            faulted += usize::from(!chaos.storage_io.is_mild());
            faulted += usize::from(!standard.storage_io.is_mild() && !n7.storage_io.is_mild());
        }
        assert!(faulted > 0);
    }

    /// The fault profile extension, at its offset in each tuple that has it, gives the
    /// input its plan, made liveness-safe in the liveness lane, also on a
    /// quiet pair; a tuple without it gives no profile.
    #[test]
    fn the_fault_profile_extension_gives_the_input_its_plan() {
        let mut rng = commonware_utils::test_rng();
        let (mut active, mut quiet) = (0, 0);
        for _ in 0..1_024 {
            let raw = bytes(&mut rng, 40);
            let plan = |offset: usize, knobs: usize| {
                let plan = FaultProfileExt::decode(&raw[offset..offset + 2]).resolve();
                if raw[knobs] & LIVENESS_LANE != 0 {
                    plan.liveness_safe()
                } else {
                    plan
                }
            };
            let framed = FramedInput::<Standard>::decode(&raw);
            let quiet_pair = framed.extensions.2.configuration().1;
            let standard = framed.into_fuzz_input();
            assert_eq!(standard.fault_profile, plan(20, 10));
            for fault_profile in [
                FramedInput::<Chaos>::decode(&raw)
                    .into_fuzz_input()
                    .fault_profile,
                FramedInput::<VrfChaos>::decode(&raw)
                    .into_fuzz_input()
                    .fault_profile,
            ] {
                assert_eq!(fault_profile, plan(16, 4));
            }
            assert_eq!(
                FramedInput::<VrfAudit>::decode(&raw)
                    .into_fuzz_input()
                    .fault_profile,
                plan(20, 10)
            );
            for fault_profile in [
                FramedInput::<N7Audit>::decode(&raw)
                    .into_fuzz_input()
                    .fault_profile,
                FramedInput::<Audit>::decode(&raw)
                    .into_fuzz_input()
                    .fault_profile,
            ] {
                assert_eq!(fault_profile, plan(21, 11));
            }
            for input in [
                FramedInput::<Campaign>::decode(&raw).into_fuzz_input(),
                FramedInput::<TwinsMutator>::decode(&raw).into_fuzz_input(),
            ] {
                assert!(input.fault_profile.is_mild());
            }
            active += usize::from(standard.fault_profile.is_active());
            quiet += usize::from(quiet_pair && standard.fault_profile.is_active());
        }
        assert!(active > 0 && quiet > 0);
    }

    /// Tuples of 11 and 12 extensions decode, encode and fill like shorter
    /// ones.
    #[test]
    fn tuples_of_eleven_and_twelve_extensions_compose() {
        type Eleven = (
            BaseExt<StandardN4>,
            TermExt,
            NetworkExt<StandardN4>,
            StrategyExt,
            WithholdExt,
            RejectCertExt,
            KnobsExt,
            CongestionExt,
            StorageIoExt,
            StorageCopyExt,
            FaultProfileExt,
        );
        type Twelve = (
            BaseExt<StandardN4>,
            TermExt,
            NetworkExt<StandardN4>,
            StrategyExt,
            WithholdExt,
            RejectCertExt,
            KnobsExt,
            CongestionExt,
            StorageIoExt,
            StorageCopyExt,
            NotarizeOmissionExt,
            FaultProfileExt,
        );
        assert_eq!(FramedInput::<Eleven>::PREFIX_LEN, 22);
        assert_eq!(FramedInput::<Twelve>::PREFIX_LEN, 23);
        round_trips::<Eleven>(false);
        round_trips::<Twelve>(false);
        let raw: Vec<u8> = (0..40u8).map(|byte| byte.wrapping_mul(29)).collect();
        assert_eq!(
            FramedInput::<Twelve>::decode(&raw)
                .into_fuzz_input()
                .fault_profile,
            FaultProfileExt::decode(&raw[21..23]).resolve()
        );
    }

    #[test]
    fn the_default_draft_is_the_fill_of_the_mild_defaults() {
        let mut draft = Draft::default();
        <Standard as ConfigTuple>::mild_default().fill(&mut draft);
        assert_eq!(format!("{draft:?}"), format!("{:?}", Draft::default()));
    }

    #[test]
    fn the_tape_is_capped_and_arbitrary_takes_the_whole_input() {
        let raw = vec![7u8; FramedInput::<Standard>::PREFIX_LEN + MAX_RAW_BYTES + 100];
        let framed = FramedInput::<Standard>::decode(&raw);
        assert_eq!(framed.tape.len(), MAX_RAW_BYTES);

        let mut rng = commonware_utils::test_rng();
        let raw = bytes(&mut rng, 40);
        let decoded = FramedInput::<Standard>::decode(&raw);
        let taken = FramedInput::<Standard>::arbitrary_take_rest(Unstructured::new(&raw)).unwrap();
        assert_eq!(taken, decoded);
        let mut u = Unstructured::new(&raw);
        assert_eq!(FramedInput::<Standard>::arbitrary(&mut u).unwrap(), decoded);
        assert!(u.is_empty());
        let slotted =
            SlottedFramedInput::<Standard, ClogExt>::arbitrary_take_rest(Unstructured::new(&raw))
                .unwrap();
        assert_eq!(slotted, SlottedFramedInput::decode(&raw));
    }
}

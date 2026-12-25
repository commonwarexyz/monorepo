//! The extensions of the composable input format ([`crate::framing`]).
//!
//! Each config extension decodes raw bit selectors from its own bytes, with no
//! coupling to another extension, and maps the all-zero bytes to its mild
//! default. Bit 0 is the least significant bit and multi-byte integers are
//! little-endian. The fields that depend on more than one extension are
//! resolved by [`crate::framing::FramedInput::into_fuzz_input`].
//!
//! The plan extensions keep their raw 16-byte slot next to the plan they draw
//! from it, so the slot round-trips without inverting [`commonware_utils::FuzzRng`].

use crate::{
    BlockFilterChoice, CertifyChoice, Configuration, DEFAULT_MAILBOX_SIZE, FAULT_INJECTION_RATIO,
    MIN_NUMBER_OF_FAULTS, N4F0C4, N4F1C3, N5F1C4, N6F1C5, N7F0C7, N7F1C6, N7F2C5, N7F5C2,
    ReporterWiring,
    clog::ClogPlan,
    fault_envelope::{PLAN_SLOT_BYTES, Plans},
    framing::{ConfigExtension, Draft, PlanExtension},
    slow::{self, SlowPlan},
    strategy::StrategyChoice,
    utils::{Partition, SetPartition},
};
use commonware_actor::Feedback;
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, View},
};
use commonware_utils::{FuzzRng, NZU32, NZUsize};
use std::{marker::PhantomData, num::NonZeroUsize};

/// The fallback tag of [`BaseExt`].
pub const BASE_TAG: u8 = 0x10;
/// The fallback tag of [`TermExt`].
pub const TERM_TAG: u8 = 0x11;
/// The fallback tag of [`NetworkExt`].
pub const NETWORK_TAG: u8 = 0x12;
/// The fallback tag of [`StrategyExt`].
pub const STRATEGY_TAG: u8 = 0x13;
/// The fallback tag of [`WithholdExt`].
pub const WITHHOLD_TAG: u8 = 0x14;
/// The fallback tag of [`RejectCertExt`].
pub const REJECT_CERT_TAG: u8 = 0x15;
/// The fallback tag of [`NotarizeOmissionExt`].
pub const NOTARIZE_OMISSION_TAG: u8 = 0x16;
/// The fallback tag of [`StorageCopyExt`].
pub const STORAGE_COPY_TAG: u8 = 0x17;
/// The fallback tag of the plan extensions ([`ClogExt`], [`SlowExt`],
/// [`CompoundExt`]).
pub const FAULT_PLAN_TAG: u8 = 0x18;
/// The fallback tag of [`TwinConfigExt`].
pub const TWIN_CONFIG_TAG: u8 = 0x19;
/// The fallback tag of [`GhostNetExt`].
pub const GHOST_NET_TAG: u8 = 0x1a;
/// The fallback tag of [`GhostExt`].
pub const GHOST_TAG: u8 = 0x1b;

/// The number of mid-run storage copy plans [`StorageCopyExt`] selects from.
pub const STORAGE_COPY_PLANS: u8 = 32;

/// The first byte of a twin config plan that keeps the primary's timers.
/// [`TwinConfigExt`] XORs it into its first byte, so the all-zero slot gives
/// that plan.
pub const TWIN_CONFIG_SAME_AS_PRIMARY: u8 = 0xA8;

/// The run-shape tables of one target family: how [`BaseExt`] and
/// [`NetworkExt`] map their selectors.
pub trait CoreProfile {
    /// Whether [`BaseExt`] carries `slow_certifiers` at bit 4 of its first
    /// byte, leaving four bits for `required_containers`.
    const SLOW_CERTIFIERS_IN_BASE: bool = false;

    /// The required containers of a `required_containers` selector.
    fn required_containers(selector: u8) -> u64;

    /// The configuration of a 4-bit selector, and whether it is the quiet pair.
    fn configuration(selector: u8) -> (Configuration, bool);

    /// The static partition of `n` nodes for a 14-bit seed, with at least two
    /// blocks.
    fn static_partition(n: usize, seed: u16) -> SetPartition {
        // Four nodes read one of their 14 non-trivial set partitions; other
        // counts feed the seed's two little-endian bytes, then six zero bytes,
        // to `SetPartition::sample_nontrivial`.
        if n == 4 {
            n4_partition(seed)
        } else {
            SetPartition::sample_nontrivial(
                n,
                &mut FuzzRng::new(u64::from(seed).to_le_bytes().to_vec()),
            )
        }
    }
}

/// The static partition of four nodes for `seed`: one of the 14 non-trivial
/// set partitions.
fn n4_partition(seed: u16) -> SetPartition {
    SetPartition::n4(1 + usize::from(seed) % 14)
}

/// Standard runs: four nodes, or five or six for one configuration selector
/// each; up to 30 containers, with a quiet-pair arm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StandardN4;

impl CoreProfile for StandardN4 {
    fn required_containers(selector: u8) -> u64 {
        match selector & 0x1f {
            selector @ 0..=29 => u64::from(selector) + 1,
            30 => 4,
            _ => 8,
        }
    }

    fn configuration(selector: u8) -> (Configuration, bool) {
        match selector & 0x0f {
            0..=11 => (N4F1C3, false),
            12 => (N5F1C4, false),
            13 => (N6F1C5, false),
            14 => (N4F0C4, true),
            _ => (N4F0C4, false),
        }
    }
}

/// Seven-node runs, or five or six nodes for one configuration selector each:
/// up to 16 containers, with a quiet-pair arm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StandardN7;

impl CoreProfile for StandardN7 {
    fn required_containers(selector: u8) -> u64 {
        1 + u64::from(selector % 16)
    }

    fn configuration(selector: u8) -> (Configuration, bool) {
        match selector & 0x0f {
            0..=9 => (N7F2C5, false),
            10 => (N5F1C4, false),
            11 => (N6F1C5, false),
            12 => (N7F1C6, false),
            13 => (N7F0C7, true),
            14 => (N7F0C7, false),
            _ => (N7F5C2, false),
        }
    }
}

/// Fast four-node runs: up to 16 containers and the slow-certifier draw in
/// [`BaseExt`]. Fast targets carry no [`NetworkExt`]; its tables are those of
/// [`StandardN4`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastN4;

impl CoreProfile for FastN4 {
    const SLOW_CERTIFIERS_IN_BASE: bool = true;

    fn required_containers(selector: u8) -> u64 {
        1 + u64::from(selector & 0x0f)
    }

    fn configuration(selector: u8) -> (Configuration, bool) {
        StandardN4::configuration(selector)
    }
}

/// Four-node runs of the costly VRF scheme: up to 8 containers and no quiet
/// pair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LowCapVrfN4;

impl CoreProfile for LowCapVrfN4 {
    fn required_containers(selector: u8) -> u64 {
        1 + u64::from(selector % 8)
    }

    fn configuration(selector: u8) -> (Configuration, bool) {
        match selector & 0x0f {
            0..=13 => (N4F1C3, false),
            _ => (N4F0C4, false),
        }
    }
}

/// The forwarding policies of [`BaseExt::forwarding`].
const FORWARDING: [ForwardPolicy; 4] = [
    ForwardPolicy::Disabled,
    ForwardPolicy::SilentVoters,
    ForwardPolicy::SilentLeader,
    ForwardPolicy::SilentVoters,
];

/// The mailbox size of a 4-bit selector.
fn mailbox_size(selector: u8) -> NonZeroUsize {
    match selector & 0x0f {
        0..=7 => DEFAULT_MAILBOX_SIZE,
        8..=9 => NZUsize!(1),
        10 => NZUsize!(2),
        11..=12 => NZUsize!(4),
        13..=14 => NZUsize!(512),
        _ => NZUsize!(2048),
    }
}

/// The reporter wiring of a 4-bit selector.
fn reporting(selector: u8) -> ReporterWiring {
    const FEEDBACK: [Feedback; 3] = [Feedback::Ok, Feedback::Backoff, Feedback::Closed];
    match selector & 0x0f {
        0..=3 => ReporterWiring::Solo,
        4..=5 => ReporterWiring::SecondSlot,
        6..=7 => ReporterWiring::EmptySlot,
        selector @ 8..=10 => ReporterWiring::ProbeSecond(FEEDBACK[usize::from(selector - 8)]),
        selector @ 11..=13 => ReporterWiring::ProbeFirst(FEEDBACK[usize::from(selector - 11)]),
        14 => ReporterWiring::ProbeSecond(Feedback::Closed),
        _ => ReporterWiring::ProbeFirst(Feedback::Closed),
    }
}

/// The run shape every target reads (2 bytes).
///
/// Byte 0: `required_containers` (bits 0..=4; bits 0..=3 with
/// `slow_certifiers` at bit 4 for [`FastN4`]), `forwarding` (bits 5..=6),
/// `sizes_enable` (bit 7). Byte 1: `mailbox` (bits 0..=3), `reporting`
/// (bits 4..=7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseExt<P> {
    /// The `required_containers` selector ([`CoreProfile::required_containers`]).
    pub containers: u8,
    /// Slow certifiers, for profiles that carry them here
    /// ([`CoreProfile::SLOW_CERTIFIERS_IN_BASE`]); `false` otherwise.
    pub slow_certifiers: bool,
    /// The forwarding selector: disabled, silent voters, silent leader, silent
    /// voters.
    pub forwarding: u8,
    /// Whether the run may arm fuzzed store and buffer sizes.
    pub sizes_enable: bool,
    /// The mailbox size selector: the default size for 0..=7.
    pub mailbox: u8,
    /// The reporter wiring selector: [`ReporterWiring::Solo`] for 0..=3.
    pub reporting: u8,
    /// The profile whose tables map the selectors.
    pub profile: PhantomData<P>,
}

impl<P: CoreProfile> BaseExt<P> {
    /// The required containers.
    pub fn required_containers(&self) -> u64 {
        P::required_containers(self.containers)
    }

    /// The forwarding policy.
    pub fn forwarding_policy(&self) -> ForwardPolicy {
        FORWARDING[usize::from(self.forwarding & 0x03)]
    }

    /// The mailbox size.
    pub fn mailbox_size(&self) -> NonZeroUsize {
        mailbox_size(self.mailbox)
    }

    /// The reporter wiring.
    pub fn reporter_wiring(&self) -> ReporterWiring {
        reporting(self.reporting)
    }

    /// The mask of the `required_containers` selector in byte 0.
    const fn containers_mask() -> u8 {
        if P::SLOW_CERTIFIERS_IN_BASE {
            0x0f
        } else {
            0x1f
        }
    }
}

impl<P: CoreProfile> ConfigExtension for BaseExt<P> {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = BASE_TAG;

    fn mild_default() -> Self {
        Self {
            containers: 0,
            slow_certifiers: false,
            forwarding: 0,
            sizes_enable: false,
            mailbox: 0,
            reporting: 0,
            profile: PhantomData,
        }
    }

    fn decode(bytes: &[u8]) -> Self {
        let (byte0, byte1) = (bytes[0], bytes[1]);
        Self {
            containers: byte0 & Self::containers_mask(),
            slow_certifiers: P::SLOW_CERTIFIERS_IN_BASE && byte0 & 0x10 != 0,
            forwarding: (byte0 >> 5) & 0x03,
            sizes_enable: byte0 & 0x80 != 0,
            mailbox: byte1 & 0x0f,
            reporting: byte1 >> 4,
            profile: PhantomData,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        let slow = if P::SLOW_CERTIFIERS_IN_BASE && self.slow_certifiers {
            0x10
        } else {
            0
        };
        out[0] = (self.containers & Self::containers_mask())
            | slow
            | (self.forwarding & 0x03) << 5
            | u8::from(self.sizes_enable) << 7;
        out[1] = (self.mailbox & 0x0f) | (self.reporting & 0x0f) << 4;
    }

    fn fill(&self, draft: &mut Draft) {
        draft.required_containers = self.required_containers();
        draft.forwarding = self.forwarding_policy();
        draft.sizes_enable = self.sizes_enable;
        draft.mailbox_size = self.mailbox_size();
        draft.reporting = self.reporter_wiring();
        if P::SLOW_CERTIFIERS_IN_BASE {
            draft.slow_certifiers = self.slow_certifiers;
        }
    }
}

/// The term lengths of [`TermExt::term`], weighted away from 1, where the
/// lookahead is unused.
const TERM_LENGTHS: [u32; 16] = [1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5];

/// The handoff of a byte: wait, stage and vote for about a third each.
fn handoff(byte: u8) -> Handoff<()> {
    match byte {
        0..=85 => Handoff::Wait,
        86..=170 => Handoff::Stage(()),
        _ => Handoff::Vote(()),
    }
}

/// The optimistic lookahead of a 4-bit selector under `term_length`: zero when
/// bit 3 is clear, otherwise `1 + (bits 0..=2 % (term_length + 2))`.
pub(crate) fn optimistic_views(selector: u8, term_length: TermLength) -> u64 {
    if selector & 0x08 == 0 {
        0
    } else {
        1 + u64::from(selector & 0x07) % crate::max_optimistic_views(term_length)
    }
}

/// The leader terms of a multi-term run (2 bytes).
///
/// Byte 0: `term` (bits 0..=3), `lookahead` (bits 4..=7). Byte 1: `handoff`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TermExt {
    /// The term length selector: term length 1 for 0..=1.
    pub term: u8,
    /// The optimistic lookahead selector: zero when bit 3 is clear, and zero
    /// at term length 1.
    pub lookahead: u8,
    /// The handoff selector: wait for 0..=85, stage for 86..=170, vote above.
    pub handoff: u8,
}

impl TermExt {
    /// The term length.
    pub fn term_length(&self) -> TermLength {
        TermLength::new(NZU32!(TERM_LENGTHS[usize::from(self.term & 0x0f)]))
    }

    /// The handoff decision.
    pub fn handoff_decision(&self) -> Handoff<()> {
        handoff(self.handoff)
    }
}

impl ConfigExtension for TermExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = TERM_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            term: bytes[0] & 0x0f,
            lookahead: bytes[0] >> 4,
            handoff: bytes[1],
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.term & 0x0f) | (self.lookahead & 0x0f) << 4;
        out[1] = self.handoff;
    }

    fn fill(&self, draft: &mut Draft) {
        draft.term_length = self.term_length();
        draft.lookahead = self.lookahead;
        draft.handoff = self.handoff_decision();
    }
}

/// The certify choice of a configuration: a single-target choice only without
/// faults, where disabling one certifier still leaves a finalize quorum.
fn certify(configuration: Configuration, target: u8, mode: u8) -> CertifyChoice {
    if configuration.faults != 0 {
        return CertifyChoice::Always;
    }
    let target_idx = target % configuration.n as u8;
    match mode & 0x03 {
        0..=1 => CertifyChoice::Always,
        2 => CertifyChoice::SinglePending { target_idx },
        _ => CertifyChoice::SingleCancel { target_idx },
    }
}

/// The committee and network of a run (4 bytes).
///
/// Byte 0: `partition` (bits 0..=1), `degraded` (bits 2..=4), `victim`
/// (bits 5..=7). Byte 1: `configuration` (bits 0..=3), `slow_certifiers`
/// (bit 4), `certify_target` (bits 5..=7). Bytes 2..=3 (little-endian):
/// `static_part_seed` (bits 0..=13), `certify_mode` (bits 14..=15).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkExt<P> {
    /// The partition selector: connected, static, adaptive, adaptive.
    pub partition: u8,
    /// The degraded links selector: degraded links for 7 only.
    pub degraded: u8,
    /// The degraded victim selector: honest node `faults + victim % correct`.
    pub victim: u8,
    /// The configuration selector ([`CoreProfile::configuration`]).
    pub configuration: u8,
    /// Slow certifiers.
    pub slow_certifiers: bool,
    /// The certify target selector: node `certify_target % n`.
    pub certify_target: u8,
    /// The static partition seed ([`CoreProfile::static_partition`]).
    pub static_part_seed: u16,
    /// The certify mode selector: always for 0..=1, single pending for 2,
    /// single cancel for 3. Applies only to configurations without faults.
    pub certify_mode: u8,
    /// The profile whose tables map the selectors.
    pub profile: PhantomData<P>,
}

impl<P: CoreProfile> NetworkExt<P> {
    /// The configuration, and whether it is the quiet pair.
    pub fn configuration(&self) -> (Configuration, bool) {
        P::configuration(self.configuration)
    }

    /// The partition, before the quiet-pair coercion. A static partition
    /// covers the nodes of the configuration.
    pub fn partition(&self) -> Partition {
        match self.partition & 0x03 {
            0 => Partition::Connected,
            1 => Partition::Static(P::static_partition(
                self.configuration().0.n as usize,
                self.static_part_seed & 0x3fff,
            )),
            _ => Partition::Adaptive(Vec::new()),
        }
    }
}

impl<P: CoreProfile> ConfigExtension for NetworkExt<P> {
    const LEN: usize = 4;
    const FALLBACK_TAG: u8 = NETWORK_TAG;

    fn mild_default() -> Self {
        Self::decode(&[0; 4])
    }

    fn decode(bytes: &[u8]) -> Self {
        let word = u16::from_le_bytes([bytes[2], bytes[3]]);
        Self {
            partition: bytes[0] & 0x03,
            degraded: (bytes[0] >> 2) & 0x07,
            victim: bytes[0] >> 5,
            configuration: bytes[1] & 0x0f,
            slow_certifiers: bytes[1] & 0x10 != 0,
            certify_target: bytes[1] >> 5,
            static_part_seed: word & 0x3fff,
            certify_mode: (word >> 14) as u8,
            profile: PhantomData,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.partition & 0x03) | (self.degraded & 0x07) << 2 | (self.victim & 0x07) << 5;
        out[1] = (self.configuration & 0x0f)
            | u8::from(self.slow_certifiers) << 4
            | (self.certify_target & 0x07) << 5;
        let word = (self.static_part_seed & 0x3fff) | u16::from(self.certify_mode & 0x03) << 14;
        out[2..4].copy_from_slice(&word.to_le_bytes());
    }

    fn fill(&self, draft: &mut Draft) {
        let (configuration, quiet_pair) = self.configuration();
        draft.configuration = configuration;
        draft.quiet_pair = quiet_pair;
        draft.partition = self.partition();
        draft.degraded_draw = self.degraded & 0x07 == 7;
        draft.victim = self.victim & 0x07;
        draft.slow_certifiers = self.slow_certifiers;
        draft.certify = certify(configuration, self.certify_target, self.certify_mode);
    }
}

/// The fault bounds of [`StrategyExt::fault_bound`], as fractions
/// `(numerator, denominator)` of the required containers.
const FAULT_BOUND_FRACTIONS: [(u64, u64); 8] = [
    (1, 1),
    (1, 1),
    (3, 4),
    (1, 2),
    (1, 3),
    (1, 4),
    (1, 8),
    (0, 1),
];

/// The Byzantine strategy (1 byte): `fault_bound` (bits 0..=2), `fault_rounds`
/// (bits 3..=4), `strategy` (bits 5..=7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StrategyExt {
    /// The fault bound selector: the fraction 1, 1, 3/4, 1/2, 1/3, 1/4, 1/8 or
    /// 0 of the required containers, clamped to `1..=required_containers`.
    pub fault_bound: u8,
    /// The fault rounds selector: linear over the rounds the bound allows.
    pub fault_rounds: u8,
    /// The strategy selector: small scope for 0..=5, future scope for 6, any
    /// scope for 7.
    pub strategy: u8,
}

impl StrategyExt {
    /// The strategy for `required_containers` (zero counts as one), and its
    /// fault bound.
    pub fn resolve(&self, required_containers: u64) -> (StrategyChoice, u64) {
        let required_containers = required_containers.max(1);
        let (numerator, denominator) = FAULT_BOUND_FRACTIONS[usize::from(self.fault_bound & 0x07)];
        let fraction =
            u128::from(required_containers) * u128::from(numerator) / u128::from(denominator);
        let fault_rounds_bound = u64::try_from(fraction)
            .expect("a fraction of at most one fits")
            .clamp(1, required_containers);
        let min = MIN_NUMBER_OF_FAULTS.min(fault_rounds_bound);
        let max = (fault_rounds_bound / FAULT_INJECTION_RATIO).max(min);
        let fault_rounds = min + (max - min) * u64::from(self.fault_rounds & 0x03) / 3;
        let strategy = match self.strategy & 0x07 {
            0..=5 => StrategyChoice::SmallScope {
                fault_rounds,
                fault_rounds_bound,
            },
            6 => StrategyChoice::FutureScope {
                fault_rounds,
                fault_rounds_bound,
            },
            _ => StrategyChoice::AnyScope,
        };
        (strategy, fault_rounds_bound)
    }
}

impl ConfigExtension for StrategyExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = STRATEGY_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            fault_bound: bytes[0] & 0x07,
            fault_rounds: (bytes[0] >> 3) & 0x03,
            strategy: bytes[0] >> 5,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.fault_bound & 0x07)
            | (self.fault_rounds & 0x03) << 3
            | (self.strategy & 0x07) << 5;
    }

    fn fill(&self, draft: &mut Draft) {
        draft.strategy = *self;
    }
}

/// Withheld block delivery (1 byte): `draw` (bits 0..=2), `view` (bits 3..=4),
/// `target` (bits 5..=7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WithholdExt {
    /// The withhold selector: a withheld block for 7 only.
    pub draw: u8,
    /// The view selector: view 1, a third, two thirds or all of the fault
    /// bound, at least 1.
    pub view: u8,
    /// The recipient selector: honest node `faults + target % correct`.
    pub target: u8,
}

impl WithholdExt {
    /// The block filter under `fault_rounds_bound` and `configuration`.
    pub fn resolve(
        &self,
        fault_rounds_bound: u64,
        configuration: Configuration,
    ) -> BlockFilterChoice {
        if self.draw & 0x07 != 7 {
            return BlockFilterChoice::None;
        }
        let views = [
            1,
            (fault_rounds_bound / 3).max(1),
            u64::try_from(u128::from(fault_rounds_bound) * 2 / 3)
                .expect("two thirds fit")
                .max(1),
            fault_rounds_bound.max(1),
        ];
        let target = configuration.faults + u32::from(self.target & 0x07) % configuration.correct;
        BlockFilterChoice::DropRecipient {
            view: View::new(views[usize::from(self.view & 0x03)]),
            target_idx: u8::try_from(target).expect("a node index fits a byte"),
        }
    }
}

impl ConfigExtension for WithholdExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = WITHHOLD_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            draw: bytes[0] & 0x07,
            view: (bytes[0] >> 3) & 0x03,
            target: bytes[0] >> 5,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.draw & 0x07) | (self.view & 0x03) << 3 | (self.target & 0x07) << 5;
    }

    fn fill(&self, draft: &mut Draft) {
        draft.withhold = *self;
    }
}

/// Rejected certification for the audit targets (1 byte): set when the byte
/// is 3 modulo 4. The high six bits are slack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RejectCertExt {
    /// Whether the audit rejects certification of a Byzantine-led view.
    pub reject_cert: bool,
}

impl ConfigExtension for RejectCertExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = REJECT_CERT_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            reject_cert: bytes[0] % 4 == 3,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = if self.reject_cert { 3 } else { 0 };
    }
}

/// The notarize-omission audit (1 byte): `victim` (bits 0..=1), `handoff`
/// (bits 2..=7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotarizeOmissionExt {
    /// The node that omits, one of four.
    pub victim: u8,
    /// The handoff selector: wait for 0..=21, stage for 22..=42, vote above.
    pub handoff: u8,
}

impl NotarizeOmissionExt {
    /// The handoff decision.
    pub fn handoff_decision(&self) -> Handoff<()> {
        match self.handoff & 0x3f {
            0..=21 => Handoff::Wait,
            22..=42 => Handoff::Stage(()),
            _ => Handoff::Vote(()),
        }
    }
}

impl ConfigExtension for NotarizeOmissionExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = NOTARIZE_OMISSION_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            victim: bytes[0] & 0x03,
            handoff: bytes[0] >> 2,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.victim & 0x03) | (self.handoff & 0x3f) << 2;
    }

    fn fill(&self, draft: &mut Draft) {
        draft.handoff = self.handoff_decision();
    }
}

/// The mid-run storage copy plan (1 byte): the byte modulo
/// [`STORAGE_COPY_PLANS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageCopyExt {
    /// The plan value, below [`STORAGE_COPY_PLANS`].
    pub plan: u8,
}

impl ConfigExtension for StorageCopyExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = STORAGE_COPY_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            plan: bytes[0] % STORAGE_COPY_PLANS,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = self.plan % STORAGE_COPY_PLANS;
    }
}

/// The twin's configuration plan (6 bytes), kept raw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TwinConfigExt {
    /// The six wire bytes.
    pub raw_slot: [u8; 6],
}

impl TwinConfigExt {
    /// The plan bytes: the raw slot with [`TWIN_CONFIG_SAME_AS_PRIMARY`] XORed
    /// into byte 0, so the all-zero slot keeps the primary's timers.
    pub fn plan_bytes(&self) -> [u8; 6] {
        let mut bytes = self.raw_slot;
        bytes[0] ^= TWIN_CONFIG_SAME_AS_PRIMARY;
        bytes
    }
}

impl ConfigExtension for TwinConfigExt {
    const LEN: usize = 6;
    const FALLBACK_TAG: u8 = TWIN_CONFIG_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        let mut raw_slot = [0; 6];
        raw_slot.copy_from_slice(bytes);
        Self { raw_slot }
    }

    fn encode(&self, out: &mut [u8]) {
        out.copy_from_slice(&self.raw_slot);
    }
}

/// The network of a ghost-cluster run (3 bytes).
///
/// Byte 0: `static_partition` (bit 0), `degraded` (bits 1..=3), `victim`
/// (bits 4..=6), bit 7 unused. Bytes 1..=2: `static_part_seed`
/// (little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GhostNetExt {
    /// A static partition; connected otherwise.
    pub static_partition: bool,
    /// The degraded links selector: degraded links for 7 only.
    pub degraded: u8,
    /// The degraded victim selector: honest node `faults + victim % correct`.
    pub victim: u8,
    /// The static partition seed: one of the 14 non-trivial partitions of four
    /// nodes.
    pub static_part_seed: u16,
}

impl ConfigExtension for GhostNetExt {
    const LEN: usize = 3;
    const FALLBACK_TAG: u8 = GHOST_NET_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            static_partition: bytes[0] & 0x01 != 0,
            degraded: (bytes[0] >> 1) & 0x07,
            victim: (bytes[0] >> 4) & 0x07,
            static_part_seed: u16::from_le_bytes([bytes[1], bytes[2]]),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = u8::from(self.static_partition)
            | (self.degraded & 0x07) << 1
            | (self.victim & 0x07) << 4;
        out[1..3].copy_from_slice(&self.static_part_seed.to_le_bytes());
    }

    fn fill(&self, draft: &mut Draft) {
        draft.partition = if self.static_partition {
            Partition::Static(n4_partition(self.static_part_seed))
        } else {
            Partition::Connected
        };
        draft.degraded_draw = self.degraded & 0x07 == 7;
        draft.victim = self.victim & 0x07;
    }
}

/// The ghost plan byte (1 byte), kept raw; zero is the mild plan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GhostExt {
    /// The plan byte.
    pub byte: u8,
}

impl ConfigExtension for GhostExt {
    const LEN: usize = 1;
    const FALLBACK_TAG: u8 = GHOST_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self { byte: bytes[0] }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = self.byte;
    }
}

/// The clog plan of a clogged target: [`ClogPlan::draw_some`] over the slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClogExt {
    /// The raw slot.
    pub slot: [u8; PLAN_SLOT_BYTES],
    /// The clogs.
    pub plan: ClogPlan,
}

impl PlanExtension for ClogExt {
    const FALLBACK_TAG: u8 = FAULT_PLAN_TAG;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            plan: ClogPlan::default(),
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        Self {
            slot: *slot,
            plan: ClogPlan::draw_some(slot),
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

/// The slow-link plan of a slowed target: [`SlowPlan::draw`] over the slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlowExt {
    /// The raw slot.
    pub slot: [u8; PLAN_SLOT_BYTES],
    /// The slow links of a four-node run ([`slow::NODES`]).
    pub plan: SlowPlan,
}

impl SlowExt {
    /// The slow links of a run of `n` validators: [`Self::plan`] for
    /// [`slow::NODES`] validators and for the empty baseline, which slows
    /// nothing; otherwise [`SlowPlan::draw_for`] over the slot.
    ///
    /// # Panics
    ///
    /// Panics if it draws and `n` is not a size [`SlowPlan::draw_for`] takes.
    pub fn plan_for(&self, n: usize) -> SlowPlan {
        if n == slow::NODES || self.plan == SlowPlan::default() {
            self.plan.clone()
        } else {
            SlowPlan::draw_for(n, &self.slot)
        }
    }
}

impl PlanExtension for SlowExt {
    const FALLBACK_TAG: u8 = FAULT_PLAN_TAG;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            plan: SlowPlan::default(),
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        Self {
            slot: *slot,
            plan: SlowPlan::draw(slot),
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

/// The compound plans of a compound target: [`Plans::from_slot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompoundExt {
    /// The raw slot.
    pub slot: [u8; PLAN_SLOT_BYTES],
    /// The plans of a four-node run ([`slow::NODES`]).
    pub plans: Plans,
}

impl CompoundExt {
    /// The plans of a run of `n` validators: [`Self::plans`] for
    /// [`slow::NODES`] validators and for the empty baseline, which arms no
    /// axis; otherwise [`Plans::from_slot_for`] over the slot.
    ///
    /// # Panics
    ///
    /// Panics if it draws, the slow bit is set and `n` is not a size
    /// [`SlowPlan::draw_for`] takes.
    pub fn plans_for(&self, n: usize) -> Plans {
        if n == slow::NODES || self.plans == Plans::default() {
            self.plans.clone()
        } else {
            Plans::from_slot_for(n, self.slot)
        }
    }
}

impl PlanExtension for CompoundExt {
    const FALLBACK_TAG: u8 = FAULT_PLAN_TAG;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            plans: Plans::default(),
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        Self {
            slot: *slot,
            plans: Plans::from_slot(*slot),
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::N4F3C1;
    use rand::Rng as _;
    use std::{collections::BTreeSet, fmt::Debug};

    /// Checks that `E` decodes all-zero bytes to its mild default and that
    /// decoding what `encode` writes gives the value back. A `lossless`
    /// extension also writes back the exact bytes it was decoded from.
    fn round_trips<E: ConfigExtension + PartialEq + Debug>(lossless: bool) {
        assert_eq!(E::decode(&vec![0; E::LEN]), E::mild_default());
        let mut rng = commonware_utils::test_rng();
        let samples: Vec<Vec<u8>> = if E::LEN == 1 {
            (0..=u8::MAX).map(|byte| vec![byte]).collect()
        } else {
            (0..4_096)
                .map(|_| {
                    let mut bytes = vec![0; E::LEN];
                    rng.fill_bytes(&mut bytes);
                    bytes
                })
                .collect()
        };
        for bytes in samples {
            let value = E::decode(&bytes);
            let mut encoded = vec![0; E::LEN];
            value.encode(&mut encoded);
            assert_eq!(E::decode(&encoded), value, "{bytes:?}");
            if lossless {
                assert_eq!(encoded, bytes);
            }
        }
    }

    #[test]
    fn every_config_extension_round_trips_and_maps_zero_to_its_mild_default() {
        round_trips::<BaseExt<StandardN4>>(true);
        round_trips::<BaseExt<StandardN7>>(true);
        round_trips::<BaseExt<FastN4>>(true);
        round_trips::<BaseExt<LowCapVrfN4>>(true);
        round_trips::<TermExt>(true);
        round_trips::<NetworkExt<StandardN4>>(true);
        round_trips::<NetworkExt<StandardN7>>(true);
        round_trips::<NetworkExt<LowCapVrfN4>>(true);
        round_trips::<StrategyExt>(true);
        round_trips::<WithholdExt>(true);
        round_trips::<NotarizeOmissionExt>(true);
        round_trips::<TwinConfigExt>(true);
        round_trips::<GhostExt>(true);
        // Slack bits: the high six bits of the rejected-certification byte,
        // the high three of the storage copy byte and bit 7 of the ghost
        // network.
        round_trips::<RejectCertExt>(false);
        round_trips::<StorageCopyExt>(false);
        round_trips::<GhostNetExt>(false);
    }

    /// Checks that `E` writes back the slot it decoded, and that the empty
    /// baseline is `empty`.
    fn writes_back_its_slot<E: PlanExtension + PartialEq + Debug>(empty: impl Fn(&E) -> bool) {
        assert!(empty(&E::empty_baseline()));
        let mut rng = commonware_utils::test_rng();
        for _ in 0..1_024 {
            let mut slot = [0u8; PLAN_SLOT_BYTES];
            rng.fill_bytes(&mut slot);
            let value = E::decode_slot(&slot);
            let mut encoded = [0u8; PLAN_SLOT_BYTES];
            value.encode_slot(&mut encoded);
            assert_eq!(encoded, slot);
            assert_eq!(E::decode_slot(&encoded), value);
        }
    }

    #[test]
    fn every_plan_extension_writes_back_its_slot() {
        writes_back_its_slot::<ClogExt>(|ext| ext.plan.is_empty());
        writes_back_its_slot::<SlowExt>(|ext| ext.plan == SlowPlan::default());
        writes_back_its_slot::<CompoundExt>(|ext| ext.plans == Plans::default());
    }

    /// The empty baseline slows nothing at every committee size, a four-node
    /// run keeps the decoded plans, and a larger one draws its own from the
    /// slot.
    #[test]
    fn plan_extensions_size_their_plans_to_the_committee() {
        assert_eq!(SlowExt::empty_baseline().plan_for(7), SlowPlan::default());
        assert_eq!(CompoundExt::empty_baseline().plans_for(7), Plans::default());
        // The all-zero slot of a decoded input is not the empty baseline.
        let zero = [0u8; PLAN_SLOT_BYTES];
        assert_eq!(
            SlowExt::decode_slot(&zero).plan_for(7),
            SlowPlan::draw_for(7, &zero)
        );
        assert_eq!(
            CompoundExt::decode_slot(&zero).plans_for(7),
            Plans::from_slot_for(7, zero)
        );
        let mut rng = commonware_utils::test_rng();
        for _ in 0..256 {
            let mut slot = [0u8; PLAN_SLOT_BYTES];
            rng.fill_bytes(&mut slot);
            let slowed = SlowExt::decode_slot(&slot);
            assert_eq!(slowed.plan_for(slow::NODES), slowed.plan);
            assert_eq!(slowed.plan_for(7), SlowPlan::draw_for(7, &slot));
            let compound = CompoundExt::decode_slot(&slot);
            assert_eq!(compound.plans_for(slow::NODES), compound.plans);
            assert_eq!(compound.plans_for(7), Plans::from_slot_for(7, slot));
            assert_eq!(compound.plans_for(7).axes, compound.plans.axes);
        }
    }

    /// The all-zero slot arms the clog and compound plans, and the slow plan
    /// draws as [`SlowPlan::draw`] does.
    #[test]
    fn the_all_zero_slot_is_exempt_from_the_mild_rule() {
        let zero = [0u8; PLAN_SLOT_BYTES];
        assert!(!ClogExt::decode_slot(&zero).plan.is_empty());
        assert_eq!(SlowExt::decode_slot(&zero).plan, SlowPlan::draw(&zero));
        let compound = CompoundExt::decode_slot(&zero).plans;
        assert_eq!(compound.axes.bits(), crate::fault_envelope::Axes::CLOG);
        assert!(!compound.clogs.is_empty());
    }

    #[test]
    fn the_profile_tables_cover_their_ranges() {
        let containers = |profile: fn(u8) -> u64, bits: u8| -> BTreeSet<u64> {
            (0..1u8 << bits).map(profile).collect()
        };
        assert_eq!(
            containers(StandardN4::required_containers, 5),
            (1..=30).collect()
        );
        assert_eq!(StandardN4::required_containers(30), 4);
        assert_eq!(StandardN4::required_containers(31), 8);
        assert_eq!(
            containers(StandardN7::required_containers, 5),
            (1..=16).collect()
        );
        assert_eq!(
            containers(FastN4::required_containers, 4),
            (1..=16).collect()
        );
        assert_eq!(
            containers(LowCapVrfN4::required_containers, 5),
            (1..=8).collect()
        );

        let quiet = |profile: fn(u8) -> (Configuration, bool)| -> Vec<u8> {
            (0..16).filter(|selector| profile(*selector).1).collect()
        };
        assert_eq!(quiet(StandardN4::configuration), [14]);
        assert_eq!(StandardN4::configuration(14).0, N4F0C4);
        assert_eq!(quiet(StandardN7::configuration), [13]);
        assert_eq!(StandardN7::configuration(13).0, N7F0C7);
        assert!(quiet(LowCapVrfN4::configuration).is_empty());
        let sizes = |profile: fn(u8) -> (Configuration, bool)| -> BTreeSet<(u32, u32)> {
            (0..16)
                .map(|selector| {
                    let configuration = profile(selector).0;
                    (configuration.n, configuration.faults)
                })
                .collect()
        };
        assert_eq!(
            sizes(StandardN4::configuration),
            BTreeSet::from([(4, 0), (4, 1), (5, 1), (6, 1)])
        );
        assert_eq!(
            sizes(StandardN7::configuration),
            BTreeSet::from([(5, 1), (6, 1), (7, 0), (7, 1), (7, 2), (7, 5)])
        );
        assert_eq!(
            sizes(LowCapVrfN4::configuration),
            BTreeSet::from([(4, 0), (4, 1)])
        );
        // Five and six nodes take one selector value each on both standard
        // profiles, and the zero selector keeps its mild configuration.
        for profile in [StandardN4::configuration, StandardN7::configuration] {
            for configuration in [N5F1C4, N6F1C5] {
                let selectors = (0..16).filter(|selector| profile(*selector).0 == configuration);
                assert_eq!(selectors.count(), 1, "{configuration:?}");
            }
        }
        assert_eq!(StandardN4::configuration(0), (N4F1C3, false));
        assert_eq!(StandardN7::configuration(0), (N7F2C5, false));

        // A four-node seed names `SetPartition::N4[1 + seed % 14]`: every seed
        // a non-trivial partition, and the seeds all 14 of them.
        let mut n4 = BTreeSet::new();
        for seed in 0..=0x3fffu16 {
            let partition = StandardN4::static_partition(4, seed);
            assert_eq!(partition, SetPartition::N4[1 + usize::from(seed % 14)]);
            assert!(partition.block_count() >= 2, "seed {seed}");
            n4.insert(partition.blocks().to_vec());
        }
        assert_eq!(n4.len(), 14);

        // A seed of five, six or seven nodes: its two little-endian bytes,
        // then six zero bytes (the seed widened to the `u64` the seven-node
        // decoder draws), feed the sampler. Every seed gives a non-trivial
        // partition of the nodes. The seeds reach every partition of the
        // sampler's five-node shapes (41) and six-node shapes (107), and more
        // seven-node partitions than one seed byte could (of 344).
        for (n, reached) in [(5, 41..=41), (6, 107..=107), (7, 257..=344)] {
            let mut partitions = BTreeSet::new();
            for seed in 0..=0x3fffu16 {
                let [low, high] = seed.to_le_bytes();
                let stream = vec![low, high, 0, 0, 0, 0, 0, 0];
                let expected = SetPartition::sample_nontrivial(n, &mut FuzzRng::new(stream));
                let partition = StandardN7::static_partition(n, seed);
                assert_eq!(partition, expected, "n = {n}, seed {seed}");
                assert_eq!(partition, StandardN4::static_partition(n, seed));
                assert_eq!(partition.nodes(), n);
                assert!(partition.block_count() >= 2, "n = {n}, seed {seed}");
                partitions.insert(partition.blocks().to_vec());
            }
            assert!(
                reached.contains(&partitions.len()),
                "n = {n}: {} partitions",
                partitions.len()
            );
        }

        // The network extension reads the static seed from its 14 bits.
        let network = NetworkExt::<StandardN7>::decode(&[1, 0, 0x34, 0xd2]);
        assert_eq!(network.static_part_seed, 0x1234);
        assert_eq!(
            network.partition(),
            Partition::Static(StandardN7::static_partition(7, 0x1234))
        );

        // A static partition covers the nodes of the configuration the
        // selector picks, on both standard profiles.
        for (four, seven, configuration) in [(12, 10, N5F1C4), (13, 11, N6F1C5)] {
            let n = configuration.n as usize;
            let expected = Partition::Static(StandardN4::static_partition(n, 0x1234));
            let network = NetworkExt::<StandardN4>::decode(&[1, four, 0x34, 0x12]);
            assert_eq!(network.configuration().0, configuration);
            assert_eq!(network.partition(), expected);
            let network = NetworkExt::<StandardN7>::decode(&[1, seven, 0x34, 0x12]);
            assert_eq!(network.configuration().0, configuration);
            assert_eq!(network.partition(), expected);
            assert!(
                matches!(&expected, Partition::Static(partition) if partition.nodes() == n),
                "{expected:?}"
            );
        }
    }

    #[test]
    fn the_selector_tables_reach_every_arm() {
        let forwarding: BTreeSet<_> = (0..4)
            .map(|forwarding| {
                let base = BaseExt::<StandardN4> {
                    forwarding,
                    ..BaseExt::mild_default()
                };
                format!("{:?}", base.forwarding_policy())
            })
            .collect();
        assert_eq!(forwarding.len(), 3);

        let mailboxes: BTreeSet<usize> = (0..16)
            .map(|selector| mailbox_size(selector).get())
            .collect();
        assert_eq!(mailboxes, BTreeSet::from([1, 2, 4, 512, 1024, 2048]));
        assert_eq!(mailbox_size(0), DEFAULT_MAILBOX_SIZE);

        let wirings: BTreeSet<_> = (0..16)
            .map(|selector| format!("{:?}", reporting(selector)))
            .collect();
        assert_eq!(wirings.len(), 9, "{wirings:?}");
        assert_eq!(reporting(0), ReporterWiring::Solo);

        let terms: BTreeSet<u64> = (0..16)
            .map(|term| {
                TermExt {
                    term,
                    ..TermExt::default()
                }
                .term_length()
                .get()
            })
            .collect();
        assert_eq!(terms, (1..=5).collect());

        let handoffs: BTreeSet<_> = (0..=u8::MAX)
            .map(|byte| format!("{:?}", handoff(byte)))
            .collect();
        assert_eq!(handoffs.len(), 3);
        let omission: BTreeSet<_> = (0..64)
            .map(|handoff| {
                let ext = NotarizeOmissionExt { victim: 0, handoff };
                format!("{:?}", ext.handoff_decision())
            })
            .collect();
        assert_eq!(omission.len(), 3);
        assert_eq!(
            NotarizeOmissionExt::default().handoff_decision(),
            Handoff::Wait
        );

        // The lookahead covers zero and every value up to `term_length + 2`.
        for term in 1..=5 {
            let term_length = TermLength::new(NZU32!(term));
            let views: BTreeSet<u64> = (0..16)
                .map(|selector| optimistic_views(selector, term_length))
                .collect();
            assert_eq!(views, (0..=u64::from(term) + 2).collect(), "term {term}");
        }

        // The certify modes apply without faults only.
        let modes: BTreeSet<_> = (0..4)
            .map(|mode| format!("{:?}", certify(N4F0C4, 5, mode)))
            .collect();
        assert_eq!(modes.len(), 3);
        assert_eq!(
            certify(N4F0C4, 5, 3),
            CertifyChoice::SingleCancel { target_idx: 1 }
        );
        for mode in 0..4 {
            assert_eq!(certify(N4F1C3, 0, mode), CertifyChoice::Always);
        }
    }

    #[test]
    fn the_strategy_stays_in_the_bounds_of_the_run() {
        let mut kinds = BTreeSet::new();
        for required in 1..=30 {
            for byte in 0..=u8::MAX {
                let ext = StrategyExt::decode(&[byte]);
                let (strategy, bound) = ext.resolve(required);
                assert!((1..=required).contains(&bound), "{required} {byte}");
                let min = MIN_NUMBER_OF_FAULTS.min(bound);
                let max = (bound / FAULT_INJECTION_RATIO).max(min);
                match strategy {
                    StrategyChoice::SmallScope {
                        fault_rounds,
                        fault_rounds_bound,
                    }
                    | StrategyChoice::FutureScope {
                        fault_rounds,
                        fault_rounds_bound,
                    } => {
                        assert_eq!(fault_rounds_bound, bound);
                        assert!((min..=max).contains(&fault_rounds));
                        let expected = match ext.fault_rounds {
                            0 => Some(min),
                            3 => Some(max),
                            _ => None,
                        };
                        if let Some(expected) = expected {
                            assert_eq!(fault_rounds, expected);
                        }
                    }
                    StrategyChoice::AnyScope => {}
                    other => panic!("{other:?}"),
                }
                kinds.insert(format!("{:?}", std::mem::discriminant(&strategy)));
            }
        }
        assert_eq!(kinds.len(), 3);
        // The whole run for the mild default, one round for the zero fraction.
        assert_eq!(StrategyExt::mild_default().resolve(30).1, 30);
        assert_eq!(StrategyExt::decode(&[7]).resolve(30).1, 1);

        // A direct caller's zero counts as one, and no count overflows.
        for byte in 0..=u8::MAX {
            let ext = StrategyExt::decode(&[byte]);
            assert_eq!(ext.resolve(0).1, 1);
            let (_, bound) = ext.resolve(u64::MAX);
            assert!((1..=u64::MAX).contains(&bound));
        }
        assert_eq!(
            StrategyExt::decode(&[2]).resolve(u64::MAX).1,
            u64::MAX / 4 * 3 + 2
        );
        let views = WithholdExt::decode(&[0x17]).resolve(u64::MAX, N4F1C3);
        assert!(
            matches!(views, BlockFilterChoice::DropRecipient { view, .. } if view.get() == u64::MAX / 3 * 2)
        );
    }

    #[test]
    fn a_withheld_block_goes_to_an_honest_node_within_the_fault_bound() {
        let mut fired = 0;
        for configuration in [
            N4F1C3, N4F0C4, N4F3C1, N5F1C4, N6F1C5, N7F2C5, N7F0C7, N7F5C2,
        ] {
            for bound in 1..=30 {
                for byte in 0..=u8::MAX {
                    match WithholdExt::decode(&[byte]).resolve(bound, configuration) {
                        BlockFilterChoice::None => assert_ne!(byte & 0x07, 7),
                        BlockFilterChoice::DropRecipient { view, target_idx } => {
                            fired += 1;
                            assert!((1..=bound).contains(&view.get()));
                            let target = u32::from(target_idx);
                            assert!((configuration.faults..configuration.n).contains(&target));
                        }
                    }
                }
            }
        }
        assert_eq!(fired, 8 * 30 * 32);
    }

    #[test]
    fn the_extension_values_reach_their_targets() {
        assert_eq!(
            TwinConfigExt::mild_default().plan_bytes(),
            [0xA8, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            TwinConfigExt {
                raw_slot: [0xA8, 1, 2, 3, 4, 5]
            }
            .plan_bytes(),
            [0, 1, 2, 3, 4, 5]
        );
        let plans: BTreeSet<u8> = (0..=u8::MAX)
            .map(|byte| StorageCopyExt::decode(&[byte]).plan)
            .collect();
        assert_eq!(plans, (0..STORAGE_COPY_PLANS).collect());
        let rejected = (0..=u8::MAX)
            .filter(|byte| RejectCertExt::decode(&[*byte]).reject_cert)
            .count();
        assert_eq!(rejected, 64);
        let victims: BTreeSet<u8> = (0..=u8::MAX)
            .map(|byte| NotarizeOmissionExt::decode(&[byte]).victim)
            .collect();
        assert_eq!(victims, (0..4).collect());

        // A ghost network keeps a connected or static partition.
        let mut draft = Draft::default();
        GhostNetExt {
            static_partition: true,
            degraded: 7,
            victim: 5,
            static_part_seed: 3,
        }
        .fill(&mut draft);
        assert_eq!(draft.partition, Partition::Static(SetPartition::n4(4)));
        assert!(draft.degraded_draw);
        assert_eq!(draft.victim, 5);
        assert_eq!(draft.configuration, N4F1C3);
    }
}

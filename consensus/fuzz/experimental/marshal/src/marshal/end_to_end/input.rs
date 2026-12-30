//! Libfuzzer-facing inputs of the framed marshal targets.
//!
//! Each input is a framed input ([`super::framing`]): bit-packed extensions at
//! fixed offsets from byte 0, then the runtime tape. They sample the axes the
//! marshal harness actually uses, without spending corpus bytes on unrelated
//! simplex modes.

use super::{
    MAX_REQUIRED,
    app::{ApplicationChoice, FaultTable},
    block_disrupter::HeightOffset,
    coding_stack::FaultScope,
    framing::{
        FORWARDING, FramedInput, MarshalConfigExt, SPLIT_TAPE_TAG, STATIC_PARTITIONS, extension,
        fault_rounds, fault_selectors, forwarding_selector, framed_input, tape_from,
    },
    modes,
    scenario::{
        DropRule, MAX_ACTIONS, MAX_ADVANCE_MILLIS, MAX_LATENCY_MILLIS, PreGstAction, Role,
        ScenarioTemplate,
    },
    twins::stack::MarshalChoice,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    Handoff,
    simplex::{ForwardPolicy, marshal::mocks::harness::NUM_VALIDATORS},
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    MAX_RAW_BYTES,
    framing::MIN_TAPE_LEN,
    mode_liveness::ElectorKind,
    network::ByzantinePolicy,
    simplex::Simplex,
    strategy::{HeaderMutation, StrategyChoice},
    utils::{Partition, SetPartition},
};
use commonware_utils::NZU32;
use std::fmt;

pub(super) const MAX_TWINS_ROUNDS: u8 = 6;
const MAX_TWINS_TRAILING_BLOCKS: u8 = 3;
/// Deepest ancestry walk an application performs past the parent.
pub(super) const MAX_ANCESTRY_DEPTH: u8 = 3;
/// Highest anchor height a floor-started honest node waits for before joining.
const MAX_FLOOR_HEIGHT: u8 = 6;

/// Mixed into a short input to complete a [`MarshalDisrupterExt`].
pub(crate) const MARSHAL_DISRUPTER_TAG: u8 = 0x45;

/// Mixed into a short input to complete a [`MarshalTwinsExt`].
pub(crate) const MARSHAL_TWINS_TAG: u8 = 0x47;

/// Mixed into a short input to complete a [`NotarizationSplitExt`].
pub(crate) const NOTARIZATION_SPLIT_TAG: u8 = 0x49;

/// Largest term length the marshal targets explore. Bounds how many consecutive
/// views a stable leader holds; the block-dissemination "views 1 and 2" case is
/// `term_length == 2`. A trusted continuation's term pin keeps to it.
const MAX_TERM_LENGTH: u32 = commonware_consensus_fuzz_core::continuation::MARSHAL_MAX_TERM_LENGTH;

// The two-bit term-length fields give exactly the explored term lengths.
const _: () = assert!(MAX_TERM_LENGTH == 4);

/// The degraded victim of a hand-built input: the last validator.
pub(crate) const LAST_VALIDATOR: usize = NUM_VALIDATORS as usize - 1;

/// The honest validators, the indices after the Byzantine one.
const HONEST_VALIDATORS: u8 = NUM_VALIDATORS as u8 - 1;

/// The handoff decision of a byte: `Wait`, `Stage` and `Vote` for about a
/// third of the values each.
const fn handoff(byte: u8) -> Handoff<()> {
    match byte {
        0..=85 => Handoff::Wait,
        86..=170 => Handoff::Stage(()),
        _ => Handoff::Vote(()),
    }
}

/// The term length of a two-bit field.
fn term_length(bits: u8) -> TermLength {
    TermLength::new(NZU32!(u32::from(bits & 0x03) + 1))
}

/// The optimistic lookahead of a four-bit field under `term_length`: none at
/// term length 1 or with bit 3 clear, else `1 + bits_0_2 % (term_length + 2)`.
fn lookahead(bits: u8, term_length: TermLength) -> ViewDelta {
    if term_length.get() == 1 || bits & 0x08 == 0 {
        return ViewDelta::zero();
    }
    ViewDelta::new(1 + u64::from(bits & 0x07) % (term_length.get() + 2))
}

/// The byte [`handoff`] maps to `decision`.
const fn handoff_byte(decision: Handoff<()>) -> u8 {
    match decision {
        Handoff::Wait => 0,
        Handoff::Stage(()) => 86,
        Handoff::Vote(()) => 171,
    }
}

/// The two-bit field [`term_length`] maps to `term_length`.
///
/// # Panics
///
/// Panics if `term_length` exceeds the explored term lengths.
fn term_bits(term_length: TermLength) -> u8 {
    assert!(
        term_length.get() <= u64::from(MAX_TERM_LENGTH),
        "term length {term_length:?}"
    );
    (term_length.get() - 1) as u8
}

/// The four-bit field [`lookahead`] maps to `views` under `term_length`.
///
/// # Panics
///
/// Panics if no field gives `views`.
fn lookahead_bits(views: ViewDelta, term_length: TermLength) -> u8 {
    if views.get() == 0 {
        return 0;
    }
    let bits = 0x08 | (views.get() - 1) as u8;
    assert!(
        views.get() <= 8 && lookahead(bits, term_length) == views,
        "lookahead {views:?} at term length {term_length:?}"
    );
    bits
}

/// The fault selectors of `strategy` over `limit` rounds: the strategy
/// selector `kind` when it has fault rounds, else the selector of the
/// unscoped strategy, and the bound and rounds selectors. `None` when no
/// selector gives it.
fn strategy_selectors(
    strategy: StrategyChoice,
    limit: u64,
    unscoped: u8,
    kind: impl Fn(&StrategyChoice) -> Option<u8>,
) -> Option<(u8, u8, u8)> {
    let (fault_rounds_, bound) = match strategy {
        StrategyChoice::AnyScope => return Some((unscoped, 0, 0)),
        StrategyChoice::SmallScope {
            fault_rounds,
            fault_rounds_bound,
        }
        | StrategyChoice::FutureScope {
            fault_rounds,
            fault_rounds_bound,
        }
        | StrategyChoice::HeaderScope {
            fault_rounds,
            fault_rounds_bound,
            ..
        }
        | StrategyChoice::SplitHeader {
            fault_rounds,
            fault_rounds_bound,
        } => (fault_rounds, fault_rounds_bound),
    };
    let selector = kind(&strategy)?;
    let (bound, rounds) = fault_selectors(fault_rounds_, bound, limit)?;
    Some((selector, bound, rounds))
}

/// The configuration extension of the disrupter targets (6 bytes). Each field
/// is its raw selector; the methods resolve them.
///
/// ```text
/// Byte 0: part_band (bits 0-2) | degraded_draw (3-5) | degraded_victim (6-7)
/// Byte 1: static_seed (0-3) | term (4-5) | forwarding (6-7)
/// Byte 2: containers (0-4) | height_offset (5-6) | application (7)
/// Byte 3: lookahead (0-3) | header_mutation (4-7)
/// Byte 4: strategy (0-3) | fault_bound (4-5) | fault_rounds (6-7)
/// Byte 5: handoff
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MarshalDisrupterExt {
    /// `0..=3` connected, `3` also a forged run, `4..=7` a static partition.
    pub part_band: u8,
    /// `7` draws degraded links on a connected run.
    pub degraded_draw: u8,
    /// Selects the honest validator a degraded network slows.
    pub degraded_victim: u8,
    /// Selects the static partition.
    pub static_seed: u8,
    /// The term length minus 1.
    pub term: u8,
    /// Selects the forwarding policy.
    pub forwarding: u8,
    /// Selects the required containers.
    pub containers: u8,
    /// Selects the height offset.
    pub height_offset: u8,
    /// Selects the application.
    pub application: u8,
    /// The lookahead field.
    pub lookahead: u8,
    /// Selects the header mutation of a header scope.
    pub header_mutation: u8,
    /// Selects the strategy.
    pub strategy: u8,
    /// Selects the fault-rounds bound.
    pub fault_bound: u8,
    /// Selects the fault rounds.
    pub fault_rounds: u8,
    /// The handoff byte.
    pub handoff: u8,
}

/// The partition band of a forged run, a connected band whose height offset
/// is [`HeightOffset::ForgedRun`]: a runner that forges heights runs it as a
/// connected, lossless run to the last height of the epoch whose Byzantine
/// leader forges block heights ([`MarshalDisrupterInput::forge`]); any other
/// runner runs it as the other connected bands.
const FORGED_RUN_BAND: u8 = 3;

impl MarshalDisrupterExt {
    /// Whether the input is a forged run.
    pub const fn forged_run(&self) -> bool {
        self.part_band == FORGED_RUN_BAND
    }

    /// The partition of the run.
    pub const fn partition(&self) -> Partition {
        match self.part_band {
            0..=FORGED_RUN_BAND => Partition::Connected,
            _ => Partition::Static(SetPartition::n4(
                1 + (self.static_seed % STATIC_PARTITIONS) as usize,
            )),
        }
    }

    /// The honest validator a degraded network slows: `3 - selector % 3`.
    pub const fn degraded_victim(&self) -> usize {
        (NUM_VALIDATORS as u8 - 1 - self.degraded_victim % HONEST_VALIDATORS) as usize
    }

    /// The containers the run requires, before a forging runner pins a forged
    /// run's.
    pub const fn required_containers(&self) -> u64 {
        1 + self.containers as u64 % MAX_REQUIRED
    }

    /// The height offset: [`HeightOffset::ForgedRun`] on a forged run.
    pub const fn height_offset(&self) -> HeightOffset {
        if self.forged_run() {
            return HeightOffset::ForgedRun;
        }
        match self.height_offset & 0x03 {
            1 => HeightOffset::One,
            2 => HeightOffset::Two,
            _ => HeightOffset::Zero,
        }
    }

    /// The application.
    pub const fn application(&self) -> ApplicationChoice {
        ApplicationChoice::from_selector(self.application)
    }

    /// The header mutation of a header scope.
    pub const fn header_mutation(&self) -> HeaderMutation {
        match self.header_mutation & 0x0f {
            0..=11 => HeaderMutation::PreviousParent,
            12..=13 => HeaderMutation::LastFinalizedParent,
            _ => HeaderMutation::BeforeLastNotarizedParent,
        }
    }

    /// The strategy over `required` containers.
    pub fn strategy(&self, required: u64) -> StrategyChoice {
        let (fault_rounds, fault_rounds_bound) =
            fault_rounds(self.fault_bound, self.fault_rounds, required);
        match self.strategy & 0x0f {
            0 => StrategyChoice::AnyScope,
            1 => StrategyChoice::FutureScope {
                fault_rounds,
                fault_rounds_bound,
            },
            2..=4 => StrategyChoice::HeaderScope {
                fault_rounds,
                fault_rounds_bound,
                mutation: self.header_mutation(),
            },
            _ => StrategyChoice::SmallScope {
                fault_rounds,
                fault_rounds_bound,
            },
        }
    }

    /// The disrupter input of this extension with the runtime tape `tape`.
    /// A forged run keeps its drawn fields here; a forging runner pins its
    /// own ([`MarshalDisrupterInput::forge`]).
    pub fn into_disrupter_input(self, tape: Vec<u8>) -> MarshalDisrupterInput {
        let required = self.required_containers();
        let term_length = term_length(self.term);
        let connected = self.part_band <= FORGED_RUN_BAND;
        MarshalDisrupterInput {
            raw_bytes: tape,
            required_containers: required,
            term_length,
            optimistic_views: lookahead(self.lookahead, term_length),
            handoff: handoff(self.handoff),
            height_offset: self.height_offset(),
            application: self.application(),
            degraded_network: connected && self.degraded_draw & 0x07 == 7,
            degraded_victim: self.degraded_victim(),
            partition: self.partition(),
            strategy: self.strategy(required),
            forwarding: FORWARDING[usize::from(self.forwarding & 0x03)],
        }
    }
}

impl MarshalDisrupterExt {
    /// The selector of each strategy kind.
    fn strategy_kind(strategy: &StrategyChoice) -> Option<u8> {
        match strategy {
            StrategyChoice::AnyScope => Some(0),
            StrategyChoice::FutureScope { .. } => Some(1),
            StrategyChoice::HeaderScope { .. } => Some(2),
            StrategyChoice::SmallScope { .. } => Some(5),
            StrategyChoice::SplitHeader { .. } => None,
        }
    }

    /// The canonical extension of `input`'s fields: the forged-run band
    /// exactly for [`HeightOffset::ForgedRun`]. With `free_containers` the run replaces
    /// the required containers, so the extension takes the first containers
    /// that give the strategy.
    ///
    /// # Panics
    ///
    /// Panics if no extension decodes to `input`'s fields.
    pub(crate) fn of(input: &MarshalDisrupterInput, free_containers: bool) -> Self {
        assert!(
            (1..NUM_VALIDATORS as usize).contains(&input.degraded_victim),
            "degraded victim {}",
            input.degraded_victim
        );
        assert!(
            !input.degraded_network || input.partition == Partition::Connected,
            "degraded links on {:?}",
            input.partition
        );
        let victim = NUM_VALIDATORS as usize - 1 - input.degraded_victim;
        let header_mutation = match input.strategy {
            StrategyChoice::HeaderScope { mutation, .. } => match mutation {
                HeaderMutation::PreviousParent => 0,
                HeaderMutation::LastFinalizedParent => 12,
                HeaderMutation::BeforeLastNotarizedParent => 14,
            },
            _ => 0,
        };
        let forged = input.height_offset == HeightOffset::ForgedRun;
        assert!(
            !forged || input.partition == Partition::Connected,
            "a forged run on {:?}",
            input.partition
        );
        let (part_band, static_seed) = match &input.partition {
            Partition::Connected if forged => (FORGED_RUN_BAND, 0),
            Partition::Connected => (0, 0),
            Partition::Static(partition) => {
                let index = (1..SetPartition::N4.len())
                    .find(|&index| SetPartition::n4(index) == *partition)
                    .expect("a non-trivial four-node partition");
                (4, (index - 1) as u8)
            }
            other => panic!("partition {other:?}"),
        };
        let mut ext = Self {
            part_band,
            degraded_draw: if input.degraded_network { 7 } else { 0 },
            degraded_victim: victim as u8,
            static_seed,
            term: term_bits(input.term_length),
            forwarding: forwarding_selector(input.forwarding),
            containers: 0,
            height_offset: match input.height_offset {
                HeightOffset::Zero | HeightOffset::ForgedRun => 0,
                HeightOffset::One => 1,
                HeightOffset::Two => 2,
            },
            application: match input.application {
                ApplicationChoice::AlwaysAccept => 0,
                ApplicationChoice::Faulty => 1,
            },
            lookahead: lookahead_bits(input.optimistic_views, input.term_length),
            header_mutation,
            strategy: 0,
            fault_bound: 0,
            fault_rounds: 0,
            handoff: handoff_byte(input.handoff),
        };
        let selectors =
            |required: u64| strategy_selectors(input.strategy, required, 0, Self::strategy_kind);
        let any_containers = || {
            (1..=MAX_REQUIRED)
                .find_map(|required| selectors(required).map(|found| ((required - 1) as u8, found)))
                .unwrap_or_else(|| panic!("strategy {:?}", input.strategy))
        };
        if !free_containers {
            assert!(
                (1..=MAX_REQUIRED).contains(&input.required_containers),
                "required containers {}",
                input.required_containers
            );
        }
        let (containers, (strategy, fault_bound, fault_rounds)) = if free_containers {
            any_containers()
        } else {
            let selectors = selectors(input.required_containers).unwrap_or_else(|| {
                panic!(
                    "strategy {:?} over {} containers",
                    input.strategy, input.required_containers
                )
            });
            ((input.required_containers - 1) as u8, selectors)
        };
        ext.containers = containers;
        ext.strategy = strategy;
        ext.fault_bound = fault_bound;
        ext.fault_rounds = fault_rounds;
        ext
    }
}

impl MarshalConfigExt for MarshalDisrupterExt {
    const LEN: usize = 6;
    const FALLBACK_TAG: u8 = MARSHAL_DISRUPTER_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            part_band: bytes[0] & 0x07,
            degraded_draw: (bytes[0] >> 3) & 0x07,
            degraded_victim: bytes[0] >> 6,
            static_seed: bytes[1] & 0x0f,
            term: (bytes[1] >> 4) & 0x03,
            forwarding: bytes[1] >> 6,
            containers: bytes[2] & 0x1f,
            height_offset: (bytes[2] >> 5) & 0x03,
            application: bytes[2] >> 7,
            lookahead: bytes[3] & 0x0f,
            header_mutation: bytes[3] >> 4,
            strategy: bytes[4] & 0x0f,
            fault_bound: (bytes[4] >> 4) & 0x03,
            fault_rounds: bytes[4] >> 6,
            handoff: bytes[5],
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.part_band & 0x07)
            | (self.degraded_draw & 0x07) << 3
            | (self.degraded_victim & 0x03) << 6;
        out[1] =
            (self.static_seed & 0x0f) | (self.term & 0x03) << 4 | (self.forwarding & 0x03) << 6;
        out[2] = (self.containers & 0x1f)
            | (self.height_offset & 0x03) << 5
            | (self.application & 0x01) << 7;
        out[3] = (self.lookahead & 0x0f) | (self.header_mutation & 0x0f) << 4;
        out[4] = (self.strategy & 0x0f)
            | (self.fault_bound & 0x03) << 4
            | (self.fault_rounds & 0x03) << 6;
        out[5] = self.handoff;
    }
}

#[derive(Debug, Clone)]
pub struct MarshalDisrupterInput {
    /// Runtime tape: empty for the empty input, at least eight bytes
    /// otherwise.
    pub raw_bytes: Vec<u8>,
    pub required_containers: u64,
    /// Leadership term length every engine runs. The block-dissemination
    /// target's byzantine-first-leader elector makes index 0 a stable leader of
    /// the whole first term (views `1..=term_length`).
    pub term_length: TermLength,
    /// Optimistic lookahead every honest engine's elector is built with; zero
    /// at term length 1 and for half the other inputs.
    pub optimistic_views: ViewDelta,
    /// Handoff decision every honest application returns for a term-start
    /// proposal whose parent is not yet certified.
    pub handoff: Handoff<()>,
    /// Height the byzantine leader of the block-dissemination and coding
    /// disrupter targets claims for its block, relative to the contiguous
    /// child height; the other targets ignore it. Those two runners pin a
    /// forged run's other fields (`Self::forge`).
    pub height_offset: HeightOffset,
    /// The honest application. Under `Faulty` the block-dissemination
    /// target's rejects the byzantine leader's first view, so the block that
    /// leader disseminates is one the application rejects, and the plain
    /// standard and coding disrupters' rejects the last view of every term in
    /// the fault window. A base that forces the always-accepting application
    /// ignores it.
    pub application: ApplicationChoice,
    pub degraded_network: bool,
    /// The honest validator whose links a degraded network makes lossy.
    pub degraded_victim: usize,
    pub partition: Partition,
    pub strategy: StrategyChoice,
    pub forwarding: ForwardPolicy,
}

impl MarshalDisrupterInput {
    /// The input a runner that forges heights runs: a forged run
    /// ([`HeightOffset::ForgedRun`]) becomes a connected, lossless run to the
    /// epoch's last height whose Byzantine leader forges two heights, and the
    /// strategy keeps the fault rounds of the drawn containers. Any other
    /// input is unchanged.
    pub(crate) fn forge(mut self) -> Self {
        if self.height_offset == HeightOffset::ForgedRun {
            self.required_containers = MAX_REQUIRED;
            self.height_offset = HeightOffset::Two;
            self.degraded_network = false;
            self.partition = Partition::Connected;
        }
        self
    }

    /// The input as the engines of `P` run it. An elector that cannot keep a
    /// leader for the drawn term length runs its effective one
    /// ([`Simplex::effective_term_length`]), with no lookahead, and an elector
    /// that derives each leader from the certificate that unlocks its view
    /// never pipelines a handoff, so its honest applications are never asked
    /// for one and run `Handoff::Wait`. Under every other scheme the input is
    /// unchanged.
    pub(crate) fn for_engines<P: Simplex>(mut self) -> Self {
        let term_length = P::effective_term_length(self.term_length);
        if term_length != self.term_length {
            self.term_length = term_length;
            self.optimistic_views = ViewDelta::zero();
        }
        if modes::elector_kind::<P>() == ElectorKind::Dynamic {
            self.handoff = Handoff::Wait;
        }
        self
    }
}

impl FramedInput for MarshalDisrupterInput {
    type Config = (MarshalDisrupterExt,);

    fn from_frame((ext,): Self::Config, tape: Vec<u8>, _raw: &[u8]) -> Self {
        ext.into_disrupter_input(tape)
    }

    fn to_frame(&self) -> (Self::Config, Vec<u8>) {
        (
            (MarshalDisrupterExt::of(self, false),),
            self.raw_bytes.clone(),
        )
    }
}

framed_input!(MarshalDisrupterInput);

/// The configuration extension of the notarization/block-split scenario
/// target (3 bytes).
///
/// ```text
/// Byte 0:     template (bits 0-3) | forwarding (4-7)
/// Bytes 1..3: four 3-bit omission lanes, little-endian, lane 0 lowest
/// ```
///
/// The split-notarization wedge is the target's primary quarry, so the
/// all-zero bytes select it with every omission armed and the most aggressive
/// forwarding policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NotarizationSplitExt {
    /// `0..=10` split notarization, `11..=13` connected, `14..=15` partitioned.
    pub template: u8,
    /// `0..=12` silent voters, `13..=14` silent leader, `15` disabled.
    pub forwarding: u8,
    /// The omission lanes; a lane other than 7 arms its omission.
    pub lanes: u16,
}

/// The lane value that disarms an omission.
const DISARMED_LANE: u16 = 7;

impl NotarizationSplitExt {
    /// The scenario template.
    pub const fn template(&self) -> ScenarioTemplate {
        match self.template & 0x0f {
            0..=10 => ScenarioTemplate::SplitNotarization,
            11..=13 => ScenarioTemplate::Connected,
            _ => ScenarioTemplate::Partitioned,
        }
    }

    /// The forwarding policy. The attack needs the most aggressive one to mean
    /// anything: every correct node that certifies the attack view pushes its
    /// block to the peers that did not vote for it, the victim included.
    pub const fn forwarding(&self) -> ForwardPolicy {
        match self.forwarding & 0x0f {
            0..=12 => ForwardPolicy::SilentVoters,
            13..=14 => ForwardPolicy::SilentLeader,
            _ => ForwardPolicy::Disabled,
        }
    }

    /// Whether lane `lane` arms its omission.
    const fn armed(&self, lane: u16) -> bool {
        (self.lanes >> (3 * lane)) & 0x07 != DISARMED_LANE
    }

    /// The byzantine omissions.
    pub const fn byzantine_policy(&self) -> ByzantinePolicy {
        ByzantinePolicy {
            omit_future_notarize_votes: self.armed(0),
            ignore_inbound_notarize_votes: self.armed(1),
            omit_certificate_announcements: self.armed(2),
            omit_notarized_responses: self.armed(3),
        }
    }

    /// The canonical extension of `template`, `forwarding` and `policy`.
    fn of(template: ScenarioTemplate, forwarding: ForwardPolicy, policy: ByzantinePolicy) -> Self {
        let lane = |armed: bool| if armed { 0 } else { DISARMED_LANE };
        Self {
            template: match template {
                ScenarioTemplate::SplitNotarization => 0,
                ScenarioTemplate::Connected => 11,
                ScenarioTemplate::Partitioned => 14,
            },
            forwarding: match forwarding {
                ForwardPolicy::SilentVoters => 0,
                ForwardPolicy::SilentLeader => 13,
                ForwardPolicy::Disabled => 15,
            },
            lanes: lane(policy.omit_future_notarize_votes)
                | lane(policy.ignore_inbound_notarize_votes) << 3
                | lane(policy.omit_certificate_announcements) << 6
                | lane(policy.omit_notarized_responses) << 9,
        }
    }
}

impl MarshalConfigExt for NotarizationSplitExt {
    const LEN: usize = 3;
    const FALLBACK_TAG: u8 = NOTARIZATION_SPLIT_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            template: bytes[0] & 0x0f,
            forwarding: bytes[0] >> 4,
            lanes: u16::from_le_bytes([bytes[1], bytes[2]]),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.template & 0x0f) | (self.forwarding & 0x0f) << 4;
        out[1..3].copy_from_slice(&self.lanes.to_le_bytes());
    }
}

/// The action kinds of a pre-GST action byte, `byte % ACTION_KINDS`.
const ACTION_KINDS: u8 = 100;

/// The role of a byte.
const fn role(byte: u8) -> Role {
    match byte % 4 {
        0 => Role::HolderA,
        1 => Role::Byzantine,
        2 => Role::HolderB,
        _ => Role::Victim,
    }
}

/// The byte of a role, the inverse of [`role`].
const fn role_byte(role: Role) -> u8 {
    match role {
        Role::HolderA => 0,
        Role::Byzantine => 1,
        Role::HolderB => 2,
        Role::Victim => 3,
    }
}

/// The drop rule of a byte.
const fn drop_rule(byte: u8) -> DropRule {
    if byte.is_multiple_of(2) {
        DropRule::HolderNotarizeSplit
    } else {
        DropRule::VictimNotarizationRebroadcast
    }
}

/// The byte of a drop rule, the inverse of [`drop_rule`].
const fn drop_rule_byte(rule: DropRule) -> u8 {
    match rule {
        DropRule::HolderNotarizeSplit => 0,
        DropRule::VictimNotarizationRebroadcast => 1,
    }
}

/// The little-endian `u16` at the start of `bytes`, modulo `max + 1`.
fn bounded_u16(bytes: &[u8], max: u16) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]]) % (max + 1)
}

/// The pre-GST action at the start of `bytes` and the bytes it takes: a kind
/// byte, then its fixed parameter bytes. `None` when they run out.
fn decode_action(bytes: &[u8]) -> Option<(PreGstAction, usize)> {
    let (&kind, params) = bytes.split_first()?;
    let (action, len) = match kind % ACTION_KINDS {
        0..=29 => (
            PreGstAction::AdvanceTime(bounded_u16(params.get(..2)?, MAX_ADVANCE_MILLIS)),
            2,
        ),
        30..=49 => {
            let params = params.get(..2)?;
            (
                PreGstAction::RemoveLink {
                    from: role(params[0]),
                    to: role(params[1]),
                },
                2,
            )
        }
        50..=74 => {
            let params = params.get(..4)?;
            (
                PreGstAction::SetLink {
                    from: role(params[0]),
                    to: role(params[1]),
                    latency_ms: bounded_u16(&params[2..], MAX_LATENCY_MILLIS),
                },
                4,
            )
        }
        75..=87 => (PreGstAction::EnableDrop(drop_rule(*params.first()?)), 1),
        _ => (PreGstAction::DisableDrop(drop_rule(*params.first()?)), 1),
    };
    Some((action, 1 + len))
}

/// Appends the canonical bytes of `action`, which [`decode_action`] reads
/// back to `action`.
///
/// # Panics
///
/// Panics if a duration is out of range.
fn encode_action(action: &PreGstAction, out: &mut Vec<u8>) {
    match *action {
        PreGstAction::AdvanceTime(millis) => {
            assert!(millis <= MAX_ADVANCE_MILLIS, "advance of {millis} ms");
            out.push(0);
            out.extend_from_slice(&millis.to_le_bytes());
        }
        PreGstAction::RemoveLink { from, to } => {
            out.extend_from_slice(&[30, role_byte(from), role_byte(to)]);
        }
        PreGstAction::SetLink {
            from,
            to,
            latency_ms,
        } => {
            assert!(
                latency_ms <= MAX_LATENCY_MILLIS,
                "latency of {latency_ms} ms"
            );
            out.extend_from_slice(&[50, role_byte(from), role_byte(to)]);
            out.extend_from_slice(&latency_ms.to_le_bytes());
        }
        PreGstAction::EnableDrop(rule) => out.extend_from_slice(&[75, drop_rule_byte(rule)]),
        PreGstAction::DisableDrop(rule) => out.extend_from_slice(&[88, drop_rule_byte(rule)]),
    }
}

/// Structured fuzz input for the Standard Marshal notarization/block-split
/// harness.
///
/// Its bytes are a three-byte header, then an action count byte
/// (`count % (MAX_ACTIONS + 1)`), then up to that many pre-GST actions, each
/// a kind byte and its fixed parameter bytes, then the runtime tape: the rest
/// of the input when it has at least eight bytes, else eight bytes padded
/// under its own tag. The actions stop where their parameter bytes run
/// out. The empty input has the mild header, no action and an empty tape, so
/// a minimal input selects the split notarization/block wedge with every
/// omission armed and no generated action; larger inputs reshape the pre-GST
/// topology, latency, drop rules, byzantine behaviour and attack timing
/// around it.
#[derive(Debug, Clone)]
pub struct NotarizationBlockSplitScenarioInput {
    /// Byte tape used by the deterministic runtime and the application's fault
    /// sampler.
    pub raw_bytes: Vec<u8>,
    /// The scripted scenario the pre-GST program starts from.
    pub template: ScenarioTemplate,
    /// Generated pre-GST steps, spliced into the template's stages.
    pub actions: Vec<PreGstAction>,
    /// Which of the byzantine node's omissions are armed.
    pub byzantine_policy: ByzantinePolicy,
    /// Simplex forwarding policy used by every engine.
    pub forwarding: ForwardPolicy,
}

impl NotarizationBlockSplitScenarioInput {
    /// Decodes `raw`: a 3-byte configuration extension, an action count,
    /// the actions and then the runtime tape.
    pub fn decode(raw: &[u8]) -> Self {
        let header = if raw.is_empty() {
            NotarizationSplitExt::mild_default()
        } else {
            extension::<NotarizationSplitExt>(raw, 0)
        };
        let mut cursor = NotarizationSplitExt::LEN;
        let mut actions = Vec::new();
        if let Some(&count) = raw.get(cursor) {
            cursor += 1;
            let count = usize::from(count) % (MAX_ACTIONS + 1);
            while actions.len() < count {
                let Some((action, len)) = decode_action(&raw[cursor..]) else {
                    break;
                };
                actions.push(action);
                cursor += len;
            }
        }
        Self {
            raw_bytes: tape_from(raw, cursor, SPLIT_TAPE_TAG),
            template: header.template(),
            actions,
            byzantine_policy: header.byzantine_policy(),
            forwarding: header.forwarding(),
        }
    }

    /// The bytes of this input, which [`Self::decode`] reads back to it:
    /// empty for the empty input, else the header, the action count, the
    /// actions and then the tape.
    ///
    /// # Panics
    ///
    /// Panics if no input decodes to this input's fields: more than
    /// `MAX_ACTIONS` actions, a duration out of range, an empty tape with a
    /// header other than the mild one or with actions, or a tape of one to
    /// seven or more than `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; NotarizationSplitExt::LEN];
        NotarizationSplitExt::of(self.template, self.forwarding, self.byzantine_policy)
            .encode(&mut out);
        if self.raw_bytes.is_empty() {
            let mut mild = vec![0u8; NotarizationSplitExt::LEN];
            NotarizationSplitExt::mild_default().encode(&mut mild);
            assert!(
                out == mild && self.actions.is_empty(),
                "only the empty input has an empty tape"
            );
            return Vec::new();
        }
        assert!(
            (MIN_TAPE_LEN..=MAX_RAW_BYTES).contains(&self.raw_bytes.len()),
            "no input has a tape of {} bytes",
            self.raw_bytes.len()
        );
        assert!(
            self.actions.len() <= MAX_ACTIONS,
            "{} actions",
            self.actions.len()
        );
        out.push(self.actions.len() as u8);
        for action in &self.actions {
            encode_action(action, &mut out);
        }
        out.extend_from_slice(&self.raw_bytes);
        out
    }
}

impl<'a> Arbitrary<'a> for NotarizationBlockSplitScenarioInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.bytes(u.len())?))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.take_rest()))
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (0, None)
    }
}

/// An honest node held back at startup and started from `Start::Floor` once
/// the cluster has finalized its anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorStart {
    /// Position among the honest nodes, in spawn order.
    pub slot: u8,
    /// Height of the floor anchor.
    pub height: u8,
}

/// The marshal stack a Twins run builds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MarshalMode {
    /// Standard marshal behind the deferred wrapper.
    StandardDeferred,
    /// Standard marshal behind the inline wrapper.
    StandardInline,
    /// Coding marshal.
    Coding,
}

impl MarshalMode {
    /// The standard marshal wrapper of this mode; `None` for coding.
    pub(crate) const fn standard(self) -> Option<MarshalChoice> {
        match self {
            Self::StandardDeferred => Some(MarshalChoice::Deferred),
            Self::StandardInline => Some(MarshalChoice::Inline),
            Self::Coding => None,
        }
    }
}

impl From<MarshalChoice> for MarshalMode {
    fn from(choice: MarshalChoice) -> Self {
        match choice {
            MarshalChoice::Deferred => Self::StandardDeferred,
            MarshalChoice::Inline => Self::StandardInline,
        }
    }
}

impl fmt::Display for MarshalMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.standard() {
            Some(choice) => choice.fmt(formatter),
            None => formatter.write_str("coding"),
        }
    }
}

/// The configuration extension of the Twins targets (6 bytes). Each field is
/// its raw selector; the methods resolve them.
///
/// ```text
/// Byte 0: marshal (bit 0) | rounds (1-3) | sustained (4) | trailing (5-6) | fault_table (7)
/// Byte 1: case_selector (0-5) | forwarding (6-7)
/// Byte 2: strategy (0-3) | fault_bound (4-5) | fault_rounds (6-7)
/// Byte 3: floor_on (0-1) | floor_slot (2-3) | floor_height (4-6) | fault_scope (7)
/// Byte 4: term (0-1) | lookahead (2-5) | header_mutation (6-7)
/// Byte 5: handoff
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MarshalTwinsExt {
    /// `0` the deferred wrapper, `1` the inline one.
    pub marshal: u8,
    /// Selects the Twins rounds.
    pub rounds: u8,
    /// Whether one partition pattern repeats across the prefix.
    pub sustained: u8,
    /// Selects the trailing blocks.
    pub trailing_blocks: u8,
    /// Selects the fault table.
    pub fault_table: u8,
    /// The case selector, `0..=63`.
    pub case_selector: u8,
    /// Selects the forwarding policy.
    pub forwarding: u8,
    /// Selects the strategy.
    pub strategy: u8,
    /// Selects the fault-rounds bound.
    pub fault_bound: u8,
    /// Selects the fault rounds.
    pub fault_rounds: u8,
    /// `3` starts one honest node from a floor.
    pub floor_on: u8,
    /// Selects the floor-started node.
    pub floor_slot: u8,
    /// Selects the floor height.
    pub floor_height: u8,
    /// Selects the fault scope.
    pub fault_scope: u8,
    /// The term length minus 1.
    pub term: u8,
    /// The lookahead field.
    pub lookahead: u8,
    /// Selects the header mutation of a header scope.
    pub header_mutation: u8,
    /// The handoff byte.
    pub handoff: u8,
}

impl MarshalTwinsExt {
    /// The marshal wrapper.
    pub const fn marshal(&self) -> MarshalMode {
        if self.marshal & 0x01 == 0 {
            MarshalMode::StandardDeferred
        } else {
            MarshalMode::StandardInline
        }
    }

    /// The Twins rounds, `1..=MAX_TWINS_ROUNDS`.
    pub const fn rounds(&self) -> u8 {
        1 + (self.rounds & 0x07) % MAX_TWINS_ROUNDS
    }

    /// The header mutation of a header scope.
    pub const fn header_mutation(&self) -> HeaderMutation {
        match self.header_mutation & 0x03 {
            0..=1 => HeaderMutation::PreviousParent,
            2 => HeaderMutation::LastFinalizedParent,
            _ => HeaderMutation::BeforeLastNotarizedParent,
        }
    }

    /// The strategy; header-scoped equivocation is the dominant one.
    pub fn strategy(&self) -> StrategyChoice {
        let (fault_rounds, fault_rounds_bound) =
            fault_rounds(self.fault_bound, self.fault_rounds, self.rounds().into());
        match self.strategy & 0x0f {
            0 => StrategyChoice::AnyScope,
            1 => StrategyChoice::FutureScope {
                fault_rounds,
                fault_rounds_bound,
            },
            2 => StrategyChoice::SmallScope {
                fault_rounds,
                fault_rounds_bound,
            },
            _ => StrategyChoice::HeaderScope {
                fault_rounds,
                fault_rounds_bound,
                mutation: self.header_mutation(),
            },
        }
    }

    /// The floor-started node, for a quarter of the selectors.
    pub const fn floor(&self) -> Option<FloorStart> {
        if self.floor_on & 0x03 != 3 {
            return None;
        }
        Some(FloorStart {
            slot: (self.floor_slot & 0x03) % HONEST_VALIDATORS,
            height: 1 + (self.floor_height & 0x07) % MAX_FLOOR_HEIGHT,
        })
    }

    /// The Twins input of this extension with the runtime tape `tape`.
    pub fn into_twins_input(self, tape: Vec<u8>) -> MarshalTwinsInput {
        let term_length = term_length(self.term);
        MarshalTwinsInput {
            marshal: self.marshal(),
            raw_bytes: tape,
            rounds: self.rounds(),
            case_selector: u16::from(self.case_selector & 0x3f),
            sustained: self.sustained & 0x01 != 0,
            strategy: self.strategy(),
            trailing_blocks: 1 + (self.trailing_blocks & 0x03) % MAX_TWINS_TRAILING_BLOCKS,
            forwarding: FORWARDING[usize::from(self.forwarding & 0x03)],
            floor: self.floor(),
            term_length,
            optimistic_views: lookahead(self.lookahead, term_length),
            handoff: handoff(self.handoff),
            fault_table: if self.fault_table & 0x01 == 0 {
                FaultTable::Sampled
            } else {
                FaultTable::RejectTermEnds
            },
            fault_scope: if self.fault_scope & 0x01 == 0 {
                FaultScope::Term
            } else {
                FaultScope::TermEnd
            },
        }
    }
}

impl MarshalTwinsExt {
    /// The selector of each strategy kind.
    fn strategy_kind(strategy: &StrategyChoice) -> Option<u8> {
        match strategy {
            StrategyChoice::AnyScope => Some(0),
            StrategyChoice::FutureScope { .. } => Some(1),
            StrategyChoice::SmallScope { .. } => Some(2),
            StrategyChoice::HeaderScope { .. } => Some(3),
            StrategyChoice::SplitHeader { .. } => None,
        }
    }

    /// The canonical extension of `input`'s fields.
    ///
    /// # Panics
    ///
    /// Panics if no extension decodes to `input`'s fields.
    fn of(input: &MarshalTwinsInput) -> Self {
        let marshal = match input.marshal {
            MarshalMode::StandardDeferred => 0,
            MarshalMode::StandardInline => 1,
            MarshalMode::Coding => panic!("decoding gives a standard mode"),
        };
        assert!(
            (1..=MAX_TWINS_ROUNDS).contains(&input.rounds),
            "rounds {}",
            input.rounds
        );
        assert!(
            (1..=MAX_TWINS_TRAILING_BLOCKS).contains(&input.trailing_blocks),
            "trailing blocks {}",
            input.trailing_blocks
        );
        let case_selector = u8::try_from(input.case_selector).expect("case selector") & 0x3f;
        assert_eq!(
            u16::from(case_selector),
            input.case_selector,
            "case selector"
        );
        let (strategy, fault_bound, fault_rounds) =
            strategy_selectors(input.strategy, input.rounds.into(), 0, Self::strategy_kind)
                .unwrap_or_else(|| panic!("strategy {:?}", input.strategy));
        let (floor_on, floor_slot, floor_height) = match input.floor {
            None => (0, 0, 0),
            Some(FloorStart { slot, height }) => {
                assert!(slot < HONEST_VALIDATORS, "floor slot {slot}");
                assert!(
                    (1..=MAX_FLOOR_HEIGHT).contains(&height),
                    "floor height {height}"
                );
                (3, slot, height - 1)
            }
        };
        Self {
            marshal,
            rounds: input.rounds - 1,
            sustained: u8::from(input.sustained),
            trailing_blocks: input.trailing_blocks - 1,
            fault_table: match input.fault_table {
                FaultTable::Sampled => 0,
                FaultTable::RejectTermEnds => 1,
            },
            case_selector,
            forwarding: forwarding_selector(input.forwarding),
            strategy,
            fault_bound,
            fault_rounds,
            floor_on,
            floor_slot,
            floor_height,
            fault_scope: match input.fault_scope {
                FaultScope::Term => 0,
                FaultScope::TermEnd => 1,
            },
            term: term_bits(input.term_length),
            lookahead: lookahead_bits(input.optimistic_views, input.term_length),
            header_mutation: match input.strategy {
                StrategyChoice::HeaderScope { mutation, .. } => match mutation {
                    HeaderMutation::PreviousParent => 0,
                    HeaderMutation::LastFinalizedParent => 2,
                    HeaderMutation::BeforeLastNotarizedParent => 3,
                },
                _ => 0,
            },
            handoff: handoff_byte(input.handoff),
        }
    }
}

impl MarshalConfigExt for MarshalTwinsExt {
    const LEN: usize = 6;
    const FALLBACK_TAG: u8 = MARSHAL_TWINS_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            marshal: bytes[0] & 0x01,
            rounds: (bytes[0] >> 1) & 0x07,
            sustained: (bytes[0] >> 4) & 0x01,
            trailing_blocks: (bytes[0] >> 5) & 0x03,
            fault_table: bytes[0] >> 7,
            case_selector: bytes[1] & 0x3f,
            forwarding: bytes[1] >> 6,
            strategy: bytes[2] & 0x0f,
            fault_bound: (bytes[2] >> 4) & 0x03,
            fault_rounds: bytes[2] >> 6,
            floor_on: bytes[3] & 0x03,
            floor_slot: (bytes[3] >> 2) & 0x03,
            floor_height: (bytes[3] >> 4) & 0x07,
            fault_scope: bytes[3] >> 7,
            term: bytes[4] & 0x03,
            lookahead: (bytes[4] >> 2) & 0x0f,
            header_mutation: bytes[4] >> 6,
            handoff: bytes[5],
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = (self.marshal & 0x01)
            | (self.rounds & 0x07) << 1
            | (self.sustained & 0x01) << 4
            | (self.trailing_blocks & 0x03) << 5
            | (self.fault_table & 0x01) << 7;
        out[1] = (self.case_selector & 0x3f) | (self.forwarding & 0x03) << 6;
        out[2] = (self.strategy & 0x0f)
            | (self.fault_bound & 0x03) << 4
            | (self.fault_rounds & 0x03) << 6;
        out[3] = (self.floor_on & 0x03)
            | (self.floor_slot & 0x03) << 2
            | (self.floor_height & 0x07) << 4
            | (self.fault_scope & 0x01) << 7;
        out[4] =
            (self.term & 0x03) | (self.lookahead & 0x0f) << 2 | (self.header_mutation & 0x03) << 6;
        out[5] = self.handoff;
    }
}

/// Input for the end-to-end marshal Twins mutators.
#[derive(Debug, Clone)]
pub struct MarshalTwinsInput {
    /// The marshal stack the run builds. Decoding gives a standard mode; the
    /// coding and split-header entries set their own mode before the run.
    pub marshal: MarshalMode,
    /// Byte tape used by the deterministic runtime and scenario sampler.
    ///
    /// The general standard and the coding Twins targets reserve the final
    /// byte as their stack selector. Focused regression targets use the
    /// complete tape.
    pub raw_bytes: Vec<u8>,
    /// Number of adversarial Twins rounds before the synchronous suffix.
    pub rounds: u8,
    /// Selects one case from the sampled Twins scenario set.
    pub case_selector: u16,
    /// Repeat one partition pattern across the adversarial prefix.
    pub sustained: bool,
    /// Byzantine message mutation strategy used by the secondary twin.
    pub strategy: StrategyChoice,
    /// Number of honest blocks required after the adversarial prefix.
    pub trailing_blocks: u8,
    /// Simplex forwarding policy used by every engine.
    pub forwarding: ForwardPolicy,
    /// Honest node that joins late from a floor instead of genesis. The general
    /// standard and coding Twins targets and the standard workload target
    /// honor it, without a continuation.
    pub floor: Option<FloorStart>,
    /// Leadership term length every engine runs; the scripted prefix spans
    /// `rounds * term_length` views.
    pub term_length: TermLength,
    /// Optimistic lookahead every engine's elector is built with; zero at term
    /// length 1 and for half the other inputs.
    pub optimistic_views: ViewDelta,
    /// Handoff decision every honest application returns for a term-start
    /// proposal whose parent is not yet certified.
    pub handoff: Handoff<()>,
    /// The verification faults of the faulty honest application, when the stack
    /// selector picks it.
    pub fault_table: FaultTable,
    /// Which blocks the coding Twins' compromised proposer corrupts, when the
    /// stack selector gives it a fault; the standard Twins ignore it.
    pub fault_scope: FaultScope,
}

impl FramedInput for MarshalTwinsInput {
    type Config = (MarshalTwinsExt,);

    fn from_frame((ext,): Self::Config, tape: Vec<u8>, _raw: &[u8]) -> Self {
        ext.into_twins_input(tape)
    }

    fn to_frame(&self) -> (Self::Config, Vec<u8>) {
        ((MarshalTwinsExt::of(self),), self.raw_bytes.clone())
    }
}

framed_input!(MarshalTwinsInput);

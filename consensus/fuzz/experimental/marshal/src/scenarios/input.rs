//! Libfuzzer-facing input for the scenario-based marshal target.
//!
//! The input is a framed input: a 5-byte configuration extension, then the
//! runtime tape. The empty input and all-zero bytes select the first scenario
//! in the adversarial `N4F1C3` config with a connected, reliable network;
//! other bytes pick the honest `N4F0C4` config and reshape the pre-GST
//! topology, byzantine strategy, and forwarding around it.

use crate::marshal::end_to_end::framing::{
    FORWARDING, FramedInput, MarshalConfigExt, STATIC_PARTITIONS, fault_rounds, fault_selectors,
    forwarding_selector, framed_input,
};
use arbitrary::Arbitrary;
use commonware_consensus::simplex::{
    ForwardPolicy,
    marshal::mocks::harness::{BLOCKS_PER_EPOCH, NUM_VALIDATORS},
};
use commonware_consensus_fuzz_core::{
    Configuration, N4F0C4, N4F1C3,
    utils::{Partition, SetPartition},
};

/// Highest fresh block height this single-epoch harness can require.
const MAX_REQUIRED: u64 = BLOCKS_PER_EPOCH.get() - 1;

/// Mixed into a short input to complete a [`MarshalScenarioPrefixExt`].
pub(crate) const MARSHAL_SCENARIO_PREFIX_TAG: u8 = 0x48;

/// The concrete scenario a run replays as its prefix. Each variant names an
/// authoritative `consensus/src/simplex/marshal` test it faithfully reproduces.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScenarioKind {
    /// `test_standard_certify_missing_candidate_fetches_by_round`, composed
    /// with the engines through certification recovery from a seeded voter
    /// journal (see `scenarios.rs`).
    StandardCertifyMissingCandidateFetchesByRound,
    /// `test_standard_certify_first_block_fetches_genesis_parent`: the
    /// verified height-1 candidate certifies against the genesis parent with
    /// no fetch, and the engines start bare from the genesis floor
    /// (see `scenarios.rs`).
    StandardCertifyFirstBlockFetchesGenesisParent,
    /// `test_standard_verify_height_lie_parent_fetch_is_round_bound`: the
    /// victim verifies a height-lying child whose parent fetch must be bound
    /// to the parent's round, never derived from the claimed height, and the
    /// engines start bare from the genesis floor with that fetch still
    /// outstanding (see `scenarios.rs`).
    StandardVerifyHeightLieParentFetchIsRoundBound,
    /// `test_standard_certify_bumps_notarized_fetch_for_pending_verify`: a
    /// `verify` still pending when `certify` arrives is taken as certify's
    /// gate, and certify bumps exactly one round-bound notarized fetch that
    /// resolves through the armed delivery; the engines recover the
    /// fabricated notarization from their seeded voter journals
    /// (see `scenarios.rs`).
    StandardCertifyBumpsNotarizedFetchForPendingVerify,
    /// `test_standard_verify_missing_candidate_waits_without_fetching`: a
    /// `verify` of an unknown digest waits locally and issues no fetch at
    /// all, and dropping the verify receiver cancels the wait without
    /// converting it into a fetch; the engines start bare from the genesis
    /// floor with the fetch multiset explicitly empty (see `scenarios.rs`).
    StandardVerifyMissingCandidateWaitsWithoutFetching,
    /// `test_standard_get_block_by_height_and_latest`: the victim finalizes
    /// three blocks through the proposed-then-finalized flow, each height and
    /// the latest query map to its block, and the engines start from the
    /// height-3 finalized floor with no fetch issued (see `scenarios.rs`).
    StandardGetBlockByHeightAndLatest,
}

/// How the byzantine leader disseminates its attack-view block on channels 2 + 3.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockFault {
    /// Announce a notarize but never gossip the block.
    Omit,
    /// Gossip the block to every honest node but one (which must fetch it).
    Partition,
    /// Gossip two conflicting blocks to disjoint honest sets.
    Equivocate,
}

/// How the byzantine node answers marshal backfill requests on channel 1.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackfillFault {
    /// Accept requests but never answer them.
    Withhold,
    /// Answer with a protocol error, forcing an immediate re-fetch.
    ServeError,
    /// Answer notarized-block requests with a well-formed quorum notarization over
    /// an unavailable payload paired with a mismatched block: verifies as a
    /// certificate but is rejected on the commitment check, and never finalizable.
    Poison,
}

/// The byzantine node's behavior on the consensus channels (vote 3, cert 4,
/// resolver 5): `Corrupt` runs the Simplex disrupter; `Silent` leaves the
/// channels dead (crash-silence), so inbound traffic is discarded and the node
/// emits nothing beyond the dissemination-layer leader announce.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsensusMutation {
    Corrupt,
    Silent,
}

/// Independently-enabled per-layer faults for the adversary: a
/// dissemination-layer disrupter on channels 1 + 2 (always run) and a
/// Simplex-layer Disrupter on channels 3/4/5, run only under
/// [`ConsensusMutation::Corrupt`] (a `SmallScope` whose density is set by the
/// run's `fault_rounds`/`fault_rounds_bound`); `Silent` leaves those channels
/// dead.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaultPlan {
    /// Block-dissemination fault on channels 2 + 3.
    pub block_fault: BlockFault,
    /// Backfill fault on channel 1.
    pub backfill: BackfillFault,
    /// Consensus mutation on channels 3/4/5.
    pub consensus: ConsensusMutation,
}

#[derive(Debug, Clone)]
pub struct MarshalScenarioPrefixInput {
    pub raw_bytes: Vec<u8>,
    pub scenario: ScenarioKind,
    /// The cluster configuration: `N4F0C4` (honest) or `N4F1C3` (node 0 byzantine).
    pub config: Configuration,
    pub fault_plan: FaultPlan,
    /// Fault-density parameters for the Simplex disrupter's `SmallScope` (wrapped
    /// by `LiveScope` so it faults live views above the floor).
    pub fault_rounds: u64,
    pub fault_rounds_bound: u64,
    pub required_containers: u64,
    pub degraded_network: bool,
    /// The honest validator whose links a degraded network makes lossy.
    pub degraded_victim: usize,
    pub partition: Partition,
    pub forwarding: ForwardPolicy,
}

impl ScenarioKind {
    /// Every scenario, in declaration order.
    const ALL: [Self; 6] = [
        Self::StandardCertifyMissingCandidateFetchesByRound,
        Self::StandardCertifyFirstBlockFetchesGenesisParent,
        Self::StandardVerifyHeightLieParentFetchIsRoundBound,
        Self::StandardCertifyBumpsNotarizedFetchForPendingVerify,
        Self::StandardVerifyMissingCandidateWaitsWithoutFetching,
        Self::StandardGetBlockByHeightAndLatest,
    ];
}

/// The block faults of each two-bit selector.
const BLOCK_FAULTS: [BlockFault; 4] = [
    BlockFault::Omit,
    BlockFault::Partition,
    BlockFault::Equivocate,
    BlockFault::Omit,
];

/// The backfill faults of each two-bit selector.
const BACKFILL_FAULTS: [BackfillFault; 4] = [
    BackfillFault::Withhold,
    BackfillFault::ServeError,
    BackfillFault::Poison,
    BackfillFault::Withhold,
];

/// The configuration extension of the scenario-prefix targets (5 bytes).
/// Each field is its raw selector; [`MarshalScenarioPrefixInput`] resolves
/// them.
///
/// ```text
/// Byte 0: scenario (b0 % 6)
/// Byte 1: honest (bit 0) | block_fault (1-2) | backfill (3-4) | silent (5) | forwarding (6-7)
/// Byte 2: partition_static (0) | static_seed (1-4) | degraded_draw (5-7)
/// Byte 3: containers (0-4) | degraded_victim (5-6) | unused (7)
/// Byte 4: fault_bound (0-1) | fault_rounds (2-3) | unused (4-7)
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MarshalScenarioPrefixExt {
    /// Selects the scenario.
    pub(crate) scenario: u8,
    /// `0` the adversarial `N4F1C3` configuration, `1` the honest `N4F0C4`.
    pub(crate) honest: u8,
    /// Selects the block fault.
    pub(crate) block_fault: u8,
    /// Selects the backfill fault.
    pub(crate) backfill: u8,
    /// `0` corrupts the consensus channels, `1` leaves them silent.
    pub(crate) silent: u8,
    /// Selects the forwarding policy.
    pub(crate) forwarding: u8,
    /// `1` selects a static partition.
    pub(crate) partition_static: u8,
    /// Selects the static partition.
    pub(crate) static_seed: u8,
    /// `7` draws degraded links on a connected run.
    pub(crate) degraded_draw: u8,
    /// Selects the required containers.
    pub(crate) containers: u8,
    /// Selects the validator a degraded network slows.
    pub(crate) degraded_victim: u8,
    /// Selects the fault-rounds bound.
    pub(crate) fault_bound: u8,
    /// Selects the fault rounds.
    pub(crate) fault_rounds: u8,
}

impl MarshalConfigExt for MarshalScenarioPrefixExt {
    const LEN: usize = 5;
    const FALLBACK_TAG: u8 = MARSHAL_SCENARIO_PREFIX_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            scenario: bytes[0],
            honest: bytes[1] & 0x01,
            block_fault: (bytes[1] >> 1) & 0x03,
            backfill: (bytes[1] >> 3) & 0x03,
            silent: (bytes[1] >> 5) & 0x01,
            forwarding: bytes[1] >> 6,
            partition_static: bytes[2] & 0x01,
            static_seed: (bytes[2] >> 1) & 0x0f,
            degraded_draw: bytes[2] >> 5,
            containers: bytes[3] & 0x1f,
            degraded_victim: (bytes[3] >> 5) & 0x03,
            fault_bound: bytes[4] & 0x03,
            fault_rounds: (bytes[4] >> 2) & 0x03,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = self.scenario;
        out[1] = (self.honest & 0x01)
            | (self.block_fault & 0x03) << 1
            | (self.backfill & 0x03) << 3
            | (self.silent & 0x01) << 5
            | (self.forwarding & 0x03) << 6;
        out[2] = (self.partition_static & 0x01)
            | (self.static_seed & 0x0f) << 1
            | (self.degraded_draw & 0x07) << 5;
        out[3] = (self.containers & 0x1f) | (self.degraded_victim & 0x03) << 5;
        out[4] = (self.fault_bound & 0x03) | (self.fault_rounds & 0x03) << 2;
    }
}

impl FramedInput for MarshalScenarioPrefixInput {
    type Config = (MarshalScenarioPrefixExt,);

    fn from_frame((ext,): Self::Config, tape: Vec<u8>, _raw: &[u8]) -> Self {
        let config = if ext.honest & 0x01 == 0 {
            N4F1C3
        } else {
            N4F0C4
        };
        let partition = if ext.partition_static & 0x01 == 0 {
            Partition::Connected
        } else {
            Partition::Static(SetPartition::n4(
                1 + usize::from((ext.static_seed & 0x0f) % STATIC_PARTITIONS),
            ))
        };
        let required_containers = 1 + u64::from(ext.containers & 0x1f) % MAX_REQUIRED;
        let (fault_rounds, fault_rounds_bound) =
            fault_rounds(ext.fault_bound, ext.fault_rounds, required_containers);
        // The victims are the honest validators: every validator but the
        // Byzantine one of `N4F1C3`, every validator of `N4F0C4`.
        let candidates = if config == N4F1C3 {
            NUM_VALIDATORS as u8 - 1
        } else {
            NUM_VALIDATORS as u8
        };
        Self {
            raw_bytes: tape,
            scenario: ScenarioKind::ALL[usize::from(ext.scenario) % ScenarioKind::ALL.len()],
            config,
            fault_plan: FaultPlan {
                block_fault: BLOCK_FAULTS[usize::from(ext.block_fault & 0x03)],
                backfill: BACKFILL_FAULTS[usize::from(ext.backfill & 0x03)],
                consensus: if ext.silent & 0x01 == 0 {
                    ConsensusMutation::Corrupt
                } else {
                    ConsensusMutation::Silent
                },
            },
            fault_rounds,
            fault_rounds_bound,
            required_containers,
            degraded_network: partition == Partition::Connected && ext.degraded_draw & 0x07 == 7,
            degraded_victim: usize::from(
                NUM_VALIDATORS as u8 - 1 - (ext.degraded_victim & 0x03) % candidates,
            ),
            partition,
            forwarding: FORWARDING[usize::from(ext.forwarding & 0x03)],
        }
    }

    fn to_frame(&self) -> (Self::Config, Vec<u8>) {
        let honest = if self.config == N4F1C3 {
            0
        } else {
            assert!(self.config == N4F0C4, "configuration {:?}", self.config);
            1
        };
        assert!(
            !self.degraded_network || self.partition == Partition::Connected,
            "degraded links on {:?}",
            self.partition
        );
        let (partition_static, static_seed) = match &self.partition {
            Partition::Connected => (0, 0),
            Partition::Static(partition) => {
                let index = (1..SetPartition::N4.len())
                    .find(|&index| SetPartition::n4(index) == *partition)
                    .expect("a non-trivial four-node partition");
                (1, (index - 1) as u8)
            }
            other => panic!("partition {other:?}"),
        };
        assert!(
            (1..=MAX_REQUIRED).contains(&self.required_containers),
            "required containers {}",
            self.required_containers
        );
        let (fault_bound, fault_rounds) = fault_selectors(
            self.fault_rounds,
            self.fault_rounds_bound,
            self.required_containers,
        )
        .unwrap_or_else(|| {
            panic!(
                "fault rounds {} of {}",
                self.fault_rounds, self.fault_rounds_bound
            )
        });
        let victim = (NUM_VALIDATORS as usize - 1)
            .checked_sub(self.degraded_victim)
            .expect("a validator");
        assert!(
            honest == 1 || victim < NUM_VALIDATORS as usize - 1,
            "victim {victim}"
        );
        let ext = MarshalScenarioPrefixExt {
            scenario: ScenarioKind::ALL
                .iter()
                .position(|kind| *kind == self.scenario)
                .expect("a scenario") as u8,
            honest,
            block_fault: BLOCK_FAULTS
                .iter()
                .position(|fault| *fault == self.fault_plan.block_fault)
                .expect("a block fault") as u8,
            backfill: BACKFILL_FAULTS
                .iter()
                .position(|fault| *fault == self.fault_plan.backfill)
                .expect("a backfill fault") as u8,
            silent: u8::from(self.fault_plan.consensus == ConsensusMutation::Silent),
            forwarding: forwarding_selector(self.forwarding),
            partition_static,
            static_seed,
            degraded_draw: if self.degraded_network { 7 } else { 0 },
            containers: (self.required_containers - 1) as u8,
            degraded_victim: victim as u8,
            fault_bound,
            fault_rounds,
        };
        ((ext,), self.raw_bytes.clone())
    }
}

framed_input!(MarshalScenarioPrefixInput);

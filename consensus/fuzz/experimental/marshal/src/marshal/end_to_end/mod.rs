//! Multi-node end-to-end marshal fuzzing model.
//!
//! This fuzzing harness runs three honest validators plus one byzantine validator,
//! reusing the shared fuzz infrastructure; the certificate-mock disrupter
//! targets also draw `N4F0C4`, `N5F1C4`, `N6F1C5` and `N7F2C5` committees
//! from their runtime tape (`committee`). The honest validators are
//! parametrized by the *marshal sink* instead of the reporter sink: marshal is
//! the consensus engine's reporter and delivers ordered finalized blocks to a
//! downstream application.
//!
//! Safety invariants are checked during execution and after the run completes.
//!
//! The liveness check injects byzantine faults, then asserts that honest nodes keep making progress:
//! every honest marshal delivers a target number of ordered finalized blocks
//! (sampled within a single-epoch bound). It runs under every handoff, term
//! length and lookahead, as the round-robin elector is cyclic; a faulty
//! application on the disrupter targets or a forged height makes the run
//! safety-only, and a forged workload operation does not (see
//! `invariants::Liveness` and the shared table `mode_liveness`). A node
//! at the epoch's last height counts as done; a check in which every node is
//! there before it measures anything is reported as unmeasured.
//!
//! The certificate-poison target adds one byzantine backfill answer: the
//! covering nullification one honest node fetches is replaced by a valid
//! notarization whose block no node holds. Marshal cannot certify that
//! proposal, so the node must re-fetch the view it is still missing or it can
//! never vote again.

//!
//! # Layout
//!
//! - `app` is the block-building automaton bridging the engine to marshal.
//! - `runner` sets up the cluster, drives the liveness window, and checks
//!   invariants.
//! - `scenario` replays a templated, fuzzer-extended pre-GST program, heals the
//!   network at a rigid GST boundary, and measures progress from there.
//! - `committee` draws and arms the committee of a disrupter run.
//! - `twins` runs the standard and coding marshal stacks under sampled Simplex
//!   Twins scenarios and checks post-prefix recovery.
//! - `invariants` holds the safety invariants and automaton assertions.
//! - `finalized_log` keeps what every marshal wrote to its finalized stores,
//!   for the delivery tie.
//! - `trace_oracle` fails a run that logged a Marshal `WARN` its profile
//!   forbids.

use commonware_consensus::simplex::marshal::mocks::harness::BLOCKS_PER_EPOCH;

pub mod app;
mod block_disrupter;
mod cache_pressure;
mod channel_cut;
mod coding_disrupter;
pub mod coding_stack;
pub mod committee;
mod compound;
pub(crate) mod congestion;
mod crash;
pub(crate) mod finalized_log;
pub(crate) mod framing;
#[cfg(test)]
mod golden;
pub mod gray;
mod hetero;
mod input;
pub(crate) mod invariants;
pub mod knobs;
mod modes;
pub mod multi_epoch;
pub mod poison_tape;
pub(crate) mod processed_tap;
pub mod reach_audit;
pub mod release;
mod ring;
pub mod rollback;
mod runner;
mod scenario;
#[cfg(any(feature = "mocks", test))]
pub mod seed_gen;
pub(crate) mod storage_io;
pub(crate) mod trace_oracle;
mod trusted;
pub mod twins;

pub use block_disrupter::HeightOffset;
pub use compound::{
    Report as CompoundReport, fuzz_marshal_coding_compound, fuzz_marshal_standard_compound,
    fuzz_marshal_standard_inline_compound,
};
pub use crash::{
    Crash, Crashed, MAX_ACK_DELAY, MAX_DOWN, MAX_ISOLATE, MAX_START, crashed_with_state,
};
pub use framing::{
    FramedCloggedDisrupter, FramedCloggedTwins, FramedCompoundDisrupter, FramedCrashedDisrupter,
    FramedMultiEpoch, FramedRingCloggedDisrupter, FramedRingCloggedTwins,
    FramedRingCompoundDisrupter, FramedSlowedDisrupter,
};
pub use gray::{fuzz_marshal_coding_gray_failure, fuzz_marshal_standard_gray_failure};
pub use hetero::{MARSHAL_HETERO_TAG, MARSHAL_VERIFY_DELAY_TAG, PhaseVerifyDelay, VerifyDelayPlan};
pub use input::{
    FloorStart, MarshalDisrupterInput, MarshalMode, MarshalTwinsInput,
    NotarizationBlockSplitScenarioInput,
};
pub use invariants::{
    CORRUPTED_PARENT_VOTE, PREPARE_REUSE, PREPARE_STAGE, PREPARE_VOTE, PREPARE_WAIT,
    REJECTED_PARENT_VOTE, REJECTED_VIEW_BUILD, REJECTED_VIEW_OFFER, SINGLE_CERTIFIER_QUORUM,
    SINGLE_CERTIFIER_TERM_START,
};
pub use multi_epoch::{
    MarshalMultiEpochInput, MultiEpochSimplex, Report as MultiEpochReport,
    fuzz_marshal_coding_multi_epoch, fuzz_marshal_standard_multi_epoch,
};
pub use ring::{
    RingDisrupterInput, RingTwinsInput, fuzz_marshal_coding_twins_ring,
    fuzz_marshal_coding_twins_ring_clog, fuzz_marshal_standard_block_dissemination_ring,
    fuzz_marshal_standard_block_dissemination_ring_clog, fuzz_marshal_standard_disrupter_ring,
    fuzz_marshal_standard_disrupter_ring_compound, fuzz_marshal_standard_inline_disrupter_ring,
    fuzz_marshal_standard_inline_disrupter_ring_compound, fuzz_marshal_standard_twins_ring,
    fuzz_marshal_standard_twins_ring_clog,
};
pub use rollback::{
    fuzz_marshal_coding_rollback, fuzz_marshal_standard_inline_rollback,
    fuzz_marshal_standard_rollback,
};
pub(crate) use runner::node_task;
pub use runner::{
    fuzz_marshal_coding_block_poison, fuzz_marshal_coding_disrupter,
    fuzz_marshal_standard_block_dissemination, fuzz_marshal_standard_certificate_poison,
    fuzz_marshal_standard_disrupter, fuzz_marshal_standard_inline_disrupter,
};
pub use scenario::{
    DropRule, PreGstAction, Role, ScenarioTemplate, fuzz_marshal_standard_scenarios,
};
pub use trusted::{
    fuzz_marshal_coding_block_poison_with_prefix, fuzz_marshal_coding_disrupter_with_prefix,
    fuzz_marshal_coding_twins_with_prefix, fuzz_marshal_standard_block_dissemination_with_prefix,
    fuzz_marshal_standard_certificate_poison_with_prefix,
    fuzz_marshal_standard_deferred_cert_mock_twins_split_header_with_prefix,
    fuzz_marshal_standard_disrupter_with_prefix,
    fuzz_marshal_standard_inline_cert_mock_twins_split_header_with_prefix,
    fuzz_marshal_standard_twins_with_prefix,
};
pub use twins::{
    fuzz_marshal_coding_twins, fuzz_marshal_standard_deferred_cert_mock_twins_split_header,
    fuzz_marshal_standard_inline_cert_mock_twins_split_header, fuzz_marshal_standard_twins,
};

/// Engine p2p channel ids, shared by the honest engines and Byzantine twins.
/// Marshal hardcodes backfill=1 and broadcast=2 in `setup_validator_with`, so
/// these sit above.
const ENGINE_VOTE: u64 = 3;
const ENGINE_CERTIFICATE: u64 = 4;
const ENGINE_RESOLVER: u64 = 5;

/// Highest fresh block height this single-epoch harness can require. With
/// `FixedEpocher::new(BLOCKS_PER_EPOCH)`, height `BLOCKS_PER_EPOCH - 1` is the
/// epoch-0 boundary block; after that the wrappers re-propose the boundary block
/// instead of producing height `BLOCKS_PER_EPOCH`.
const MAX_REQUIRED: u64 = BLOCKS_PER_EPOCH.get() - 1;

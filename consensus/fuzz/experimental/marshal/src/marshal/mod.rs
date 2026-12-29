//! Fuzz harnesses for the marshal mechanism.
//!
//! Each protocol driver is its own libFuzzer target. The general Twins driver
//! shares one corpus across its application and wrapper variants: the input's
//! `marshal` field names the wrapper, and the final byte of its raw entropy
//! tape selects the application and the other stack axes. The drivers:
//!
//! - [`ancestry_stream`]: walks the public ancestry stream, a clone of it,
//!   and its prefix and fixed-sequence helpers over a block provider the input
//!   scripts: parents ready at once, released later, never, missing, or of the
//!   wrong height or digest. Fast and reaches answers the real mailbox never
//!   gives, but runs no actor. Target: `exp_marshal_ancestry_stream`.
//! - [`end_to_end`]: runs end-to-end `N4F1C3` clusters wired to real Simplex
//!   consensus. The liveness targets use a Byzantine `Disrupter`; the standard
//!   Twins mutator splits one compromised identity between a full engine and a
//!   `Disrupter`.
//!   The poison target additionally answers one certificate backfill request of
//!   one honest node with a notarization whose block no node holds.
//!   The scenario target replays a templated pre-GST program the fuzzer
//!   extends, heals the network at a rigid GST boundary, and requires every
//!   correct node to finalize past the height it held there.
//!   The coding poison target instead has the Byzantine node answer block
//!   backfill requests with coded blocks that decode but mismatch; its tape
//!   variant runs the same cluster with the runtime tape decoded first. The
//!   standard certificate poison target also has a tape variant, which checks
//!   in every run that the poisoned node retries or settles the poisoned view
//!   within a bound.
//!   Targets: `exp_marshal_e2e_standard_deferred_cert_mock_disrupter`,
//!   `exp_marshal_e2e_standard_inline_cert_mock_disrupter`,
//!   `exp_marshal_e2e_standard_deferred_cert_mock_poison`,
//!   `exp_marshal_e2e_standard_deferred_cert_mock_poison_tape`,
//!   `exp_marshal_e2e_standard_deferred_cert_mock_scenarios`,
//!   `exp_marshal_e2e_coding_cert_mock_disrupter`,
//!   `exp_marshal_e2e_coding_cert_mock_poison`,
//!   `exp_marshal_e2e_coding_cert_mock_poison_tape`,
//!   `exp_marshal_e2e_standard_app_cert_mock_twins`,
//!   `exp_marshal_e2e_coding_app_cert_mock_twins`,
//!   `exp_marshal_e2e_standard_deferred_cert_mock_twins_split_header`,
//!   `exp_marshal_e2e_standard_inline_cert_mock_twins_split_header`.
//! - [`store`]: drives the marshal block/certificate store directly. Target:
//!   `exp_marshal_actor_standard_store_cert_mock`.
//!
//! # Goals, pros, and cons
//!
//! - [`end_to_end`] -- fuzz the end-to-end integration with one byzantine node.
//!   - Pro: real consensus plus shard dissemination/reconstruction/validation,
//!     cross-node agreement, and liveness check.
//!   - Con: heavier (fewer iterations) and only valid
//!     consensus orderings.

pub mod ancestry_stream;
pub mod end_to_end;
pub mod store;

pub use ancestry_stream::{AncestryStreamInput, fuzz_marshal_ancestry_stream};
pub use end_to_end::{
    CompoundReport, Crash, Crashed, DropRule, FloorStart, FramedCloggedDisrupter,
    FramedCloggedTwins, FramedCompoundDisrupter, FramedCrashedDisrupter, FramedMultiEpoch,
    FramedRingCloggedDisrupter, FramedRingCloggedTwins, FramedRingCompoundDisrupter,
    FramedSlowedDisrupter, MarshalDisrupterInput, MarshalMode, MarshalMultiEpochInput,
    MarshalTwinsInput, MultiEpochReport, MultiEpochSimplex, NotarizationBlockSplitScenarioInput,
    PreGstAction, RingDisrupterInput, RingTwinsInput, Role, ScenarioTemplate, VerifyDelayPlan,
    crashed_with_state, fuzz_marshal_coding_block_poison,
    fuzz_marshal_coding_block_poison_with_prefix, fuzz_marshal_coding_compound,
    fuzz_marshal_coding_disrupter, fuzz_marshal_coding_disrupter_with_prefix,
    fuzz_marshal_coding_gray_failure, fuzz_marshal_coding_multi_epoch,
    fuzz_marshal_coding_rollback, fuzz_marshal_coding_twins, fuzz_marshal_coding_twins_ring,
    fuzz_marshal_coding_twins_ring_clog, fuzz_marshal_coding_twins_with_prefix,
    fuzz_marshal_standard_block_dissemination, fuzz_marshal_standard_block_dissemination_ring,
    fuzz_marshal_standard_block_dissemination_ring_clog,
    fuzz_marshal_standard_block_dissemination_with_prefix,
    fuzz_marshal_standard_certificate_poison, fuzz_marshal_standard_certificate_poison_with_prefix,
    fuzz_marshal_standard_compound, fuzz_marshal_standard_deferred_cert_mock_twins_split_header,
    fuzz_marshal_standard_deferred_cert_mock_twins_split_header_with_prefix,
    fuzz_marshal_standard_disrupter, fuzz_marshal_standard_disrupter_ring,
    fuzz_marshal_standard_disrupter_ring_compound, fuzz_marshal_standard_disrupter_with_prefix,
    fuzz_marshal_standard_gray_failure, fuzz_marshal_standard_inline_cert_mock_twins_split_header,
    fuzz_marshal_standard_inline_cert_mock_twins_split_header_with_prefix,
    fuzz_marshal_standard_inline_compound, fuzz_marshal_standard_inline_disrupter,
    fuzz_marshal_standard_inline_disrupter_ring,
    fuzz_marshal_standard_inline_disrupter_ring_compound, fuzz_marshal_standard_inline_rollback,
    fuzz_marshal_standard_multi_epoch, fuzz_marshal_standard_rollback,
    fuzz_marshal_standard_scenarios, fuzz_marshal_standard_twins, fuzz_marshal_standard_twins_ring,
    fuzz_marshal_standard_twins_ring_clog, fuzz_marshal_standard_twins_with_prefix, poison_tape,
};
pub use store::{MarshalActorStoreInput, fuzz_marshal_actor_store};

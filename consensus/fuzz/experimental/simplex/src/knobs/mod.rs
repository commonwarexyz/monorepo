//! Knob randomization for the Standard Simplex harness: the module of the target
//! `exp_simplex_cert_mock_knobs`.
//!
//! Each run gets a plan: for each knob of the knob table, its default or its one
//! hand-written alternative. Every honest engine of the run gets the values of the
//! plan. The spec is in `specs/` next to this file; `specs/design/interface.md`
//! names what a test may set, call and read.

#![deny(missing_docs)]

pub(crate) mod input;
mod probe;
mod runner;
mod table;

pub use input::{
    ALTERNATIVE_ODDS, BASELINE_MAX_BYTES, FuzzInput, SCENARIO_BYTES, baseline_scenario, decode,
};
pub use probe::{
    Channel, Direction, EditRecords, EditStates, EngineRecord, EngineValues, Observation, Plant,
    Recorder, RetentionRecord, Transcript, TranscriptEntry, last_observation,
};
pub(crate) use runner::OldTargetEngines;
pub use runner::{
    TRIAGE_ENV, describe, fuzz, old_target_run, run_planted, run_reported, start_only,
};
pub use table::{
    EngineKnobs, KNOB_COUNT, Knob, KnobPlan, KnobValue, KnobValues, LEADER_ORDER_SEED, LeaderOrder,
    Skip,
};

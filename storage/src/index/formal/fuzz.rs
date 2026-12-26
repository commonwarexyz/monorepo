//! Runs the claims under a fuzzer, on production's `Cursor` and `Values`. Every chain is a chain
//! the index may hold, so the inputs need no shaping.

use super::{
    claims::{self, inputs},
    environment::harness::Metrics,
};
use commonware_runtime::telemetry::metrics::{Counter, Gauge, raw};
use std::hash::RandomState;

/// A claim about the chain of a translated key and the input it runs on.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug)]
pub enum Claim {
    /// The input of `chain_visits`.
    ChainVisits(inputs::Chain),
    /// The input of `update_replaces`.
    UpdateReplaces(inputs::UpdateReplaces),
    /// The input of `insert_follows`.
    InsertFollows(inputs::InsertFollows),
    /// The input of `delete_removes`.
    DeleteRemoves(inputs::DeleteRemoves),
}

/// Whether `claim` holds on its input.
pub fn check(claim: &Claim) -> bool {
    let metrics = Metrics {
        keys: Gauge::detached(raw::Gauge::default()),
        items: Gauge::detached(raw::Gauge::default()),
        pruned: Counter::detached(raw::Counter::default()),
    };
    match claim {
        Claim::ChainVisits(input) => claims::chain_visits::<RandomState>(&metrics, input),
        Claim::UpdateReplaces(input) => claims::update_replaces::<RandomState>(&metrics, input),
        Claim::InsertFollows(input) => claims::insert_follows::<RandomState>(&metrics, input),
        Claim::DeleteRemoves(input) => claims::delete_removes::<RandomState>(&metrics, input),
    }
}

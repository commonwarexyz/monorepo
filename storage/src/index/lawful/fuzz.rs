//! Runs the laws under a fuzzer, on production's `Cursor` and `Values`. Every chain is a chain
//! the index may hold, so the inputs need no shaping.

use super::{
    environment::harness::Metrics,
    laws::{self, inputs},
};
use commonware_runtime::telemetry::metrics::{Counter, Gauge, raw};
use std::hash::RandomState;

/// A law about the chain of a translated key and the input it runs on.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug)]
pub enum Law {
    /// The input of `chain_visits`.
    ChainVisits(inputs::Chain),
    /// The input of `update_replaces`.
    UpdateReplaces(inputs::UpdateReplaces),
    /// The input of `insert_follows`.
    InsertFollows(inputs::InsertFollows),
    /// The input of `delete_removes`.
    DeleteRemoves(inputs::DeleteRemoves),
}

/// Whether `law` holds on its input.
pub fn check(law: &Law) -> bool {
    let metrics = Metrics {
        keys: Gauge::detached(raw::Gauge::default()),
        items: Gauge::detached(raw::Gauge::default()),
        pruned: Counter::detached(raw::Counter::default()),
    };
    match law {
        Law::ChainVisits(input) => laws::chain_visits::<RandomState>(&metrics, input),
        Law::UpdateReplaces(input) => laws::update_replaces::<RandomState>(&metrics, input),
        Law::InsertFollows(input) => laws::insert_follows::<RandomState>(&metrics, input),
        Law::DeleteRemoves(input) => laws::delete_removes::<RandomState>(&metrics, input),
    }
}

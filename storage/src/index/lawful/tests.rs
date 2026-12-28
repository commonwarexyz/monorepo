//! Runs the laws on production's `Cursor` and `Values`.

use super::{
    environment::harness::Metrics,
    laws::{
        self,
        inputs::{Chain, DeleteRemoves, InsertFollows, UpdateReplaces},
    },
};
use alloc::vec::Vec;
use commonware_runtime::telemetry::metrics::{Counter, Gauge, raw};
use std::hash::RandomState;

/// The laws that Lean proves hold on every chain of up to five locations, every number of steps
/// and every new value.
#[test]
fn laws_hold_on_small_chains() {
    for len in 0..5usize {
        for start in 0..6u64 {
            let chain = || Chain {
                key: start,
                head: start,
                chain: (0..len as u64)
                    .map(|i| (start + i + 1) % 6)
                    .collect::<Vec<u64>>(),
            };
            let metrics = Metrics {
                keys: Gauge::detached(raw::Gauge::default()),
                items: Gauge::detached(raw::Gauge::default()),
                pruned: Counter::detached(raw::Counter::default()),
            };
            assert!(laws::chain_visits::<RandomState>(&metrics, &chain()));
            for steps in 0..len + 3 {
                let before = metrics.items.get();
                assert!(laws::delete_removes::<RandomState>(
                    &metrics,
                    &DeleteRemoves {
                        chain: chain(),
                        steps
                    }
                ));
                let deletes = i64::from((1..=len + 1).contains(&steps));
                assert_eq!(metrics.items.get(), before - deletes);
                for new in 0..7 {
                    let before = metrics.items.get();
                    assert!(laws::insert_follows::<RandomState>(
                        &metrics,
                        &InsertFollows {
                            chain: chain(),
                            steps,
                            new
                        }
                    ));
                    assert_eq!(metrics.items.get(), before + i64::from(steps != 0));
                    assert!(laws::update_replaces::<RandomState>(
                        &metrics,
                        &UpdateReplaces {
                            chain: chain(),
                            steps,
                            new
                        }
                    ));
                }
            }
        }
    }
}

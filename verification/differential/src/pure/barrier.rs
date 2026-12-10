//! Durability barrier scripts with completions the script resolves.
//!
//! A script line is `barrier <boundary>` followed by operations separated by `;`:
//!
//! ```text
//!  rec <boundary> <id>   record a sync of <boundary> whose completion is <id>
//!  res <id> ok|err       the sync behind completion <id> finishes
//!  bnd <value>           boundary() returned <value>
//!  mark <boundary>       mark_durable(<boundary>)
//!  set true|false        settled() returned the value
//! ```

use super::draw;
use crate::{SyncCompletion, durability::Barrier};
use commonware_runtime::Error;
use commonware_utils::{TestRng, channel::oneshot};
use futures::FutureExt as _;
use rand::RngExt as _;
use std::fmt::Write as _;

/// A boundary value: mostly small, so records and marks overlap, sometimes an edge value.
fn boundary(rng: &mut TestRng, edges: &[u64]) -> u64 {
    if rng.random_bool(0.8) {
        rng.random_range(0..40u64)
    } else {
        draw::u64_(rng, edges)
    }
}

/// Run one random script and return its line.
pub(super) fn script(rng: &mut TestRng, edges: &[u64]) -> String {
    let b0 = boundary(rng, edges);
    let mut barrier = Barrier::new(b0);
    let mut senders: Vec<Option<oneshot::Sender<Result<(), Error>>>> = Vec::new();
    let mut out = format!("barrier {b0}");
    let mut last = None;
    for _ in 0..rng.random_range(1..=12u32) {
        let open: Vec<usize> = (0..senders.len())
            .filter(|&i| senders[i].is_some())
            .collect();
        let roll = rng.random_range(0..100u32);
        if roll < 30 {
            let (tx, rx) = oneshot::channel::<Result<(), Error>>();
            let completion: SyncCompletion = async move { rx.await.unwrap_or(Err(Error::Closed)) }
                .boxed()
                .shared();
            let b = boundary(rng, edges);
            last = Some(b);
            barrier.record(b, completion);
            let _ = write!(out, " ; rec {b} {}", senders.len());
            senders.push(Some(tx));
        } else if roll < 50 && !open.is_empty() {
            let id = open[rng.random_range(0..open.len())];
            let ok = rng.random_bool(0.7);
            let tx = senders[id].take().expect("open completion");
            let _ = tx.send(if ok { Ok(()) } else { Err(Error::Closed) });
            let _ = write!(out, " ; res {id} {}", if ok { "ok" } else { "err" });
        } else if roll < 70 {
            let _ = write!(out, " ; bnd {}", barrier.boundary());
        } else if roll < 85 {
            // A mark at or next to the last recorded boundary meets the comparison with the
            // pending sync on both sides.
            let b = match (last, rng.random_range(0..4u32)) {
                (Some(l), 0) => l,
                (Some(l), 1) => l.saturating_sub(1),
                (Some(l), 2) => l.saturating_add(1),
                _ => boundary(rng, edges),
            };
            barrier.mark_durable(b);
            let _ = write!(out, " ; mark {b}");
        } else {
            let _ = write!(out, " ; set {}", barrier.settled());
        }
    }
    out
}

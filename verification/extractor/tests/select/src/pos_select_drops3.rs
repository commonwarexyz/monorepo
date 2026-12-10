// A select! of three branches whose drops each log and then panic. Polled once with every branch
// pending and then dropped, the select drops its tuple of futures as one value, one drop call
// per branch: the drop of branch 1 panics, the drop of branch 2 panics while that panic unwinds,
// and the process aborts before branch 3 drops. The log at the abort is 12, in Rust (lib.rs) and
// in the model (tests/lean/select_pos_select_drops3.lean).
use crate::common::{hold, Loud};
use core::future::Future;
use core::sync::atomic::AtomicUsize;

pub async fn f<A, B, C>(log: &AtomicUsize, a: A, b: B, c: C) -> usize
where
    A: Future<Output = ()>,
    B: Future<Output = ()>,
    C: Future<Output = ()>,
{
    commonware_macros::select! {
        x = hold(Loud { log, id: 1, boom: true }, a) => x,
        y = hold(Loud { log, id: 2, boom: true }, b) => y,
        z = hold(Loud { log, id: 3, boom: true }, c) => z,
    }
}

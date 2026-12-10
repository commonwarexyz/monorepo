// A select! of four branches: the drop of branch 1 logs, those of branches 2, 3 and 4 log and
// then panic. Polled once with every branch pending and then dropped, the select drops its tuple
// of futures as one value, one drop call per branch: branch 2 panics, branch 3 panics while that
// panic unwinds, and the process aborts before branch 4 drops. The log at the abort is 123, in
// Rust (lib.rs) and in the model (tests/lean/select_pos_select_drops4.lean).
use crate::common::{hold, Loud};
use core::future::Future;
use core::sync::atomic::AtomicUsize;

pub async fn f<A, B, C, D>(log: &AtomicUsize, a: A, b: B, c: C, d: D) -> usize
where
    A: Future<Output = ()>,
    B: Future<Output = ()>,
    C: Future<Output = ()>,
    D: Future<Output = ()>,
{
    commonware_macros::select! {
        w = hold(Loud { log, id: 1, boom: false }, a) => w,
        x = hold(Loud { log, id: 2, boom: true }, b) => x,
        y = hold(Loud { log, id: 3, boom: true }, c) => y,
        z = hold(Loud { log, id: 4, boom: true }, d) => z,
    }
}

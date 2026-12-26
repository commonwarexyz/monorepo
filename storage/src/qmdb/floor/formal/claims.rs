//! The claim about the floor walk. Every function here returns `true` on every input; Lean
//! proves it for each function of this module, and fails if one is missing.
//!
//! The claim runs a driver, [`drive`], that calls the methods of [`Walk`] as `any`'s batch does,
//! so it holds for every list of active updates, every stop point and every limit.
//! The public batch and store methods that drive the walk are async and read storage.
//! The driver supplies their decisions without assuming anything about storage.
//!
//! [`Walk`]: super::super::Walk

#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use super::{super::Walk, environment::harness::drive};
use crate::merkle::{Family, Location};
use terms::ascends;

/// **The floor never passes an active update that the walk did not decide.** (Safety.) A walk from
/// `floor` toward `tip`, driven over the active updates `active`, ascending and all at or above
/// `floor`, as [`drive`] does until it exhausts the walk, a policy stops at the update with index
/// `stop` or `reach` returns `false`, leaves the floor in `floor..=tip`, no higher than its end,
/// and at or below every active update that it did not decide: those from index `decided` on, of
/// which the one at `decided` is the lowest. None of the calls overflows. When every active update
/// lies below the walk's end, as the candidates `store::Db::walk` reads do, the walk decides
/// exactly the first `Walk::reachable` of them unless the policy stops it sooner. The walk
/// rewrites each decided update at the tip or deletes its key, so no active update lies below the
/// floor. Replay from the floor, pruning and sync rely on this: a floor past an active update that
/// was not rewritten would prune the only copy of a live value. `store::Db::walk` asserts that
/// `reach` succeeds on each update `reachable` counts and fails on the next. Its hypotheses hold
/// for every honest batch, and a `decide` that moved the floor past more than its update, limits
/// that wrapped instead of saturating in `Walk::new`, or a `reachable` that counted differently
/// from `reach` would break it.
/// Link to production: calls `<Location as Deref>::deref`, `Location::new`.
/// Depends 42% on formal code (statement 25%, assumptions 0%, plumbing 17%) of 133 lines.
pub(crate) fn walk_keeps_floor<F: Family>(input: &inputs::WalkKeepsFloor) -> bool {
    let floor = input.floor;
    let tip = input.tip;
    let active: &[u64] = &input.active;
    if floor > tip || !ascends(active, 0) || (!active.is_empty() && active[0] < floor) {
        return true;
    }
    let (walk, decided) = drive::<F>(floor, tip, input.entries, input.skips, active, input.stop);
    floor <= *walk.floor
        && *walk.floor <= *walk.end
        && *walk.end <= tip
        && decided <= active.len()
        && (decided == active.len() || active[decided] >= *walk.floor)
        && (!active.is_empty() && active[active.len() - 1] >= *walk.end || {
            let reachable = Walk::<F>::new(
                Location::new(floor),
                Location::new(tip),
                input.entries,
                input.skips,
            )
            .reachable(active);
            decided <= reachable && decided >= reachable.min(input.stop)
        })
}

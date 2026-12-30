//! Standard runs whose engine timers wake late (see
//! `commonware_consensus_fuzz_core::late_timers`).

use super::*;
use commonware_consensus_fuzz_core::late_timers::{
    self, Counters, LATE_TIMER_MAX_DELAY, LATE_TIMER_MIN_DELAY, LateTimerController, LateTimerPlan,
};
use commonware_utils::FuzzRng;
use std::sync::Arc;

/// The largest share of timers and the longest delays a drawn plan gives.
const LATEST: LateTimerPlan = LateTimerPlan::Sampled {
    rate_pct: 20,
    min_delay: LATE_TIMER_MIN_DELAY,
    max_delay: LATE_TIMER_MAX_DELAY,
};

/// [`audit_input`] under a 2|2 static cut healed at GST: views time out before the heal, so
/// the engines' timeouts fire.
fn cut_input() -> FuzzInput {
    FuzzInput {
        partition: Partition::Static(SetPartition::n4(5)),
        ..audit_input()
    }
}

/// The audit of one Standard run of `input` whose engines start inside a late-timer scope
/// with a fresh controller of `plan`, or outside any scope for `None`, and what the
/// controller did.
fn run(input: FuzzInput, plan: Option<LateTimerPlan>) -> (RunAudit, Option<Counters>) {
    let controller =
        plan.map(|plan| Arc::new(LateTimerController::new(plan, FuzzRng::new(vec![0x5a; 8]))));
    let _late = late_timers::scope(controller.clone());
    let audit =
        run_standard_once::<simplex::SimplexCertificateMock>(input, false, true, false, None, None)
            .expect("a valid run is audited");
    (audit, controller.map(|controller| controller.counters()))
}

#[test]
fn standard_runs_with_late_timers_replay_exactly() {
    assert_eq!(
        run(cut_input(), Some(LATEST)),
        run(cut_input(), Some(LATEST))
    );
}

#[test]
fn an_off_plan_runs_as_no_scope() {
    assert_eq!(
        run(audit_input(), Some(LateTimerPlan::Off)).0,
        run(audit_input(), None).0
    );
}

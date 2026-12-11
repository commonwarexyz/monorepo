//! The database-set target's report, read as a caller outside the crate reads it.
#![cfg(feature = "stateful-db-sync")]

use commonware_glue_fuzz::stateful::{
    DatabaseKind, DbSyncCrash, PeerControls, SetShape, StatefulDbSyncFuzzInput, SyncControls,
    TornCrash, run_stateful_db_sync,
};
use commonware_utils::NZU64;

/// A caller names the crash a report carries and the crash's plan.
#[test]
fn a_report_names_its_crash_and_its_plan() {
    let report = run_stateful_db_sync(StatefulDbSyncFuzzInput {
        shape: SetShape::Single(DatabaseKind::Any),
        served_heights: 4,
        extra_heights: 0,
        post_heights: 2,
        sync: SyncControls {
            fetch_batch_size: NZU64!(4),
            apply_batch_size: NZU64!(4),
            max_outstanding_requests: 2,
            update_channel_size: 2,
        },
        peer: PeerControls {
            divergent: 0,
            delayed: 0,
        },
        raw_bytes: vec![7; 64],
    });
    let crash: Option<DbSyncCrash> = report.crash;
    let Some(DbSyncCrash { at, plan, .. }) = crash else {
        panic!("two heights after the sync leave a height to crash at: {report}");
    };
    let TornCrash { retention, .. } = plan;
    assert!(at > report.converged, "{report}");
    assert!(retention <= 100, "{report}");
}

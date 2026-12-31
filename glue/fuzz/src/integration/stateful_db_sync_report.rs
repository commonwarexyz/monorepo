//! The database-set target's report, read as a caller outside the crate reads it.
#![cfg(feature = "stateful-db-sync")]

use crate::stateful::{
    DatabaseKind, DbSyncCrash, PeerControls, SetShape, StatefulDbSyncFuzzInput, SyncControls,
    TornCrash, run_stateful_db_sync,
};
use commonware_utils::NZU64;

/// A run repeats, and a caller names the crash its report carries and the
/// crash's plan.
#[test]
fn a_report_repeats_and_names_its_crash_and_its_plan() {
    let input = StatefulDbSyncFuzzInput {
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
    };
    let report = run_stateful_db_sync(input.clone());
    assert_eq!(report, run_stateful_db_sync(input), "{report}");
    let crash: Option<DbSyncCrash> = report.crash;
    if let Some(DbSyncCrash { at, plan, .. }) = crash {
        let TornCrash { retention, .. } = plan;
        println!("crash at height {at}, retention {retention}%");
    }
}

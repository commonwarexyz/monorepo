//! Restarts of a Glue cluster on the storage each committed release fixture
//! holds (`stateful::release`).

#![cfg(feature = "stateful-cert-mock-restarts-db-clog")]

use commonware_consensus_fuzz_core::storage_fixture::{Fixture, load_releases};
use commonware_glue_fuzz::stateful::release::{
    self, INVALID_FIXTURE, JOURNAL_DIVERGED, SCENARIOS, STATE_DIVERGED,
};
use std::{
    panic::{self, AssertUnwindSafe},
    path::Path,
};

/// The root of the committed release fixtures.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/restarting");

/// Every committed fixture of every scenario.
fn fixtures() -> Vec<Fixture> {
    SCENARIOS
        .iter()
        .flat_map(|(scenario, _)| {
            load_releases(Path::new(FIXTURES), scenario).expect("the release fixtures load")
        })
        .collect()
}

/// The last committed fixture of the `current` scenario.
fn fixture() -> Fixture {
    load_releases(Path::new(FIXTURES), SCENARIOS[1].0)
        .expect("the release fixtures load")
        .pop()
        .expect("a fixture")
}

/// The panic message of `run`, which must panic.
fn failure(run: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(run)).expect_err("the run must fail");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_string())
        })
        .unwrap_or_default()
}

/// Every committed fixture restarts: its journals hold its ledger, its
/// databases give its roots, its cluster applies past the captured heights
/// without a rollback, and the checks pass.
#[test]
fn every_release_fixture_restarts() {
    for fixture in fixtures() {
        let restarted = release::restart(&fixture);
        println!("{} {}: {restarted:?}", fixture.release, fixture.scenario);
    }
}

/// A restart of one fixture repeats.
#[test]
fn a_restart_repeats() {
    let fixture = fixture();
    assert_eq!(release::restart(&fixture), release::restart(&fixture));
}

/// A planted control: a changed byte in the middle of the first voter-journal
/// blob of a fixture fails the journal check.
#[test]
fn a_changed_journal_byte_fails_the_journal_check() {
    let mut fixture = fixture();
    let blob = fixture
        .blobs
        .iter_mut()
        .find(|blob| blob.partition.ends_with("-simplex") && !blob.bytes.is_empty())
        .expect("a voter-journal blob with bytes");
    let middle = blob.bytes.len() / 2;
    blob.bytes[middle] ^= 0x01;
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(JOURNAL_DIVERGED), "{message}");
}

/// A planted control: a root fact other than the one the restored database
/// gives fails the state check.
#[test]
fn a_changed_root_fails_the_state_check() {
    let mut fixture = fixture();
    fixture
        .facts
        .insert("node.0.root".to_string(), "00".repeat(32));
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(STATE_DIVERGED), "{message}");
}

/// A planted control: a processed height above the one the restarted
/// startup recovers fails the state check.
#[test]
fn a_raised_processed_height_fails_the_state_check() {
    let mut fixture = fixture();
    let key = "node.0.processed".to_string();
    let processed: u64 = fixture.facts[&key].parse().expect("a processed height");
    fixture.facts.insert(key, (processed + 1).to_string());
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(STATE_DIVERGED), "{message}");
}

/// A planted control: a record count for one node's journal other than the
/// number of records it replays fails the journal check.
#[test]
fn a_changed_record_count_fails_the_journal_check() {
    let mut fixture = fixture();
    let key = "node.0.content.records".to_string();
    let records: u64 = fixture.facts[&key].parse().expect("a count");
    fixture.facts.insert(key, (records + 1).to_string());
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(JOURNAL_DIVERGED), "{message}");
}

/// A planted control: a ledger that names more issued signatures than a
/// restart issues again is refused before any engine starts.
#[test]
fn an_unbounded_ledger_count_is_refused() {
    let mut fixture = fixture();
    fixture
        .facts
        .insert("ledger.signatures".to_string(), u64::MAX.to_string());
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

/// A planted control: a captured processed height with no room for the
/// fresh heights above it is refused before any engine starts.
#[test]
fn a_captured_height_without_room_is_refused() {
    let mut fixture = fixture();
    fixture
        .facts
        .insert("node.0.processed".to_string(), u64::MAX.to_string());
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

/// A planted control: every node's applied and processed facts lowered
/// below its carried applied history is refused before any engine starts,
/// so the fresh heights are always counted above what the capture applied.
#[test]
fn applied_facts_below_the_carried_history_are_refused() {
    let mut fixture = fixture();
    for index in 0..4 {
        for fact in ["records.max_applied", "processed"] {
            fixture
                .facts
                .insert(format!("node.{index}.{fact}"), "1".to_string());
        }
    }
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

/// The applied heights, every applied event's maximum, the maximum and the
/// processed height of every node lowered to 1, with the events' heights
/// kept, is a history recording could not have written.
#[test]
fn an_applied_history_above_its_maxima_is_refused() {
    let mut fixture = fixture();
    for index in 0..4 {
        let lowered = |name: &str, lower: fn(&str) -> String| {
            let key = format!("node.{index}.records.{name}");
            let value = fixture.facts[&key]
                .split(',')
                .map(lower)
                .collect::<Vec<_>>();
            (key, value.join(","))
        };
        let timeline = lowered("timeline", |event| {
            let mut fields: Vec<&str> = event.split(':').collect();
            if fields[0] == "A" {
                fields[2] = "1";
            }
            fields.join(":")
        });
        let applied = lowered("applied", |entry| {
            let (_, view) = entry.split_once(':').expect("height:view");
            format!("1:{view}")
        });
        for (key, value) in [timeline, applied] {
            fixture.facts.insert(key, value);
        }
        for fact in ["records.max_applied", "processed"] {
            fixture
                .facts
                .insert(format!("node.{index}.{fact}"), "1".to_string());
        }
    }
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
    assert!(message.contains("field timeline"), "{message}");
}

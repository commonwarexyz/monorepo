//! Restarts of a Simplex committee on the voter journals each committed
//! release fixture holds ([`release`]).

#![cfg(feature = "mocks")]

use commonware_consensus_fuzz_core::storage_fixture::{Fixture, load_releases};
use commonware_consensus_fuzz_simplex::release::{
    self, INVALID_FIXTURE, JOURNAL_DIVERGED, SCENARIO,
};
use std::{
    panic::{self, AssertUnwindSafe},
    path::Path,
};

/// The root of the committed release fixtures.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/restarting");

fn fixtures() -> Vec<Fixture> {
    load_releases(Path::new(FIXTURES), SCENARIO).expect("the release fixtures load")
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

/// Every committed fixture restarts: its journals replay to the content it
/// recorded, its committee finalizes past the frontier, and the safety
/// checks pass.
#[test]
fn every_release_fixture_restarts() {
    for fixture in fixtures() {
        let restarted = release::restart(&fixture);
        println!("{}: {restarted:?}", fixture.release);
    }
}

/// A restart of one fixture repeats.
#[test]
fn a_restart_repeats() {
    let fixture = fixtures().pop().expect("a fixture");
    assert_eq!(release::restart(&fixture), release::restart(&fixture));
}

/// A planted control: a changed byte in the middle of the first voter-journal
/// blob of a fixture fails the journal check.
#[test]
fn a_changed_journal_byte_fails_the_journal_check() {
    let mut fixture = fixtures().pop().expect("a fixture");
    let blob = fixture
        .blobs
        .iter_mut()
        .find(|blob| !blob.bytes.is_empty())
        .expect("a blob with bytes");
    let middle = blob.bytes.len() / 2;
    blob.bytes[middle] ^= 0x01;
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(JOURNAL_DIVERGED), "{message}");
}

/// A planted control: a fixture whose frontier fact is below the highest
/// finalization its journals hold is refused before any engine starts, so the
/// fresh views are always counted above what the journals replay.
#[test]
fn a_frontier_below_the_journals_fails_the_fixture_check() {
    let mut fixture = fixtures().pop().expect("a fixture");
    fixture
        .facts
        .insert("frontier".to_string(), "0".to_string());
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

/// A planted control: a fixture whose record count for one journal is not
/// the number of records that journal replays fails the content check before
/// any engine starts.
#[test]
fn a_changed_record_count_fails_the_journal_check() {
    let mut fixture = fixtures().pop().expect("a fixture");
    let key = "validator.0.content.records".to_string();
    let records: u64 = fixture.facts[&key].parse().expect("a count");
    fixture.facts.insert(key, (records + 1).to_string());
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(JOURNAL_DIVERGED), "{message}");
}

/// A planted control: a fixture that lacks one journal fact of a validator
/// is refused before any engine starts.
#[test]
fn a_missing_journal_fact_is_refused() {
    let mut fixture = fixtures().pop().expect("a fixture");
    fixture.facts.remove("validator.0.journal.floor");
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

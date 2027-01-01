//! Restarts of a Marshal cluster on the storage each committed release
//! fixture holds ([`release`]).

use crate::marshal::end_to_end::release::{
    self, INVALID_FIXTURE, JOURNAL_DIVERGED, SCENARIO, STATE_DIVERGED,
};
use commonware_consensus_fuzz_core::storage_fixture::{Fixture, load_releases};
use std::{
    panic::{self, AssertUnwindSafe},
    path::Path,
};

/// The root of the committed release fixtures.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/restarting");

/// The voter journal partition of the first validator.
const FIRST_JOURNAL: &str = "marshal-liveness-0";

/// The part of a partition name, after a validator's Marshal prefix, that
/// starts its finalized-block archive.
const BLOCK_ARCHIVE: &str = "-finalized-blocks-";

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
/// recorded, every marshal recovers inside its bracket and still serves what
/// it served, the cluster delivers past the frontier, and the safety checks
/// pass.
#[test]
fn every_release_fixture_restarts() {
    let fixtures = fixtures();
    assert!(!fixtures.is_empty(), "no committed fixture");
    for fixture in fixtures {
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
        .find(|blob| blob.partition == FIRST_JOURNAL && !blob.bytes.is_empty())
        .expect("a journal blob with bytes");
    let middle = blob.bytes.len() / 2;
    blob.bytes[middle] ^= 0x01;
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(JOURNAL_DIVERGED), "{message}");
}

/// A planted control: a fixture whose record count for one journal is not
/// the number of records that journal replays fails the content check before
/// any node starts.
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

/// A planted control: a fixture whose frontier is below the heights its
/// validators delivered is refused before any runtime starts.
#[test]
fn a_frontier_below_the_deliveries_is_refused() {
    let mut fixture = fixtures().pop().expect("a fixture");
    fixture
        .facts
        .insert("frontier".to_string(), "1".to_string());
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

/// A planted control: a fixture that lacks the recovery bracket of a
/// validator is refused before any runtime starts.
#[test]
fn a_missing_bracket_fact_is_refused() {
    let mut fixture = fixtures().pop().expect("a fixture");
    fixture.facts.remove("validator.0.durable");
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

/// A planted control: a fixture that names, for the first validator, a
/// finalization of another view than the one its marshal stored fails the
/// served-state check.
#[test]
fn a_changed_finalization_round_fails_the_state_check() {
    let mut fixture = fixtures().pop().expect("a fixture");
    let (key, value) = fixture
        .facts
        .iter()
        .find(|(key, _)| key.starts_with("validator.0.finalization."))
        .map(|(key, value)| (key.clone(), value.clone()))
        .expect("a finalization fact");
    let [epoch, view, block]: [&str; 3] = value
        .split(' ')
        .collect::<Vec<_>>()
        .try_into()
        .expect("three parts");
    let view: u64 = view.parse().expect("a view");
    fixture
        .facts
        .insert(key, format!("{epoch} {} {block}", view + 1));
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(STATE_DIVERGED), "{message}");
}

/// A planted control: a fixture in which every validator names, at height
/// zero, a block other than the genesis block of the restart fails the
/// served-state check.
#[test]
fn a_changed_genesis_digest_fails_the_state_check() {
    let mut fixture = fixtures().pop().expect("a fixture");
    let other = "ab".repeat(32);
    for (key, value) in fixture.facts.iter_mut() {
        if key.starts_with("validator.") && key.ends_with(".block.0") {
            *value = other.clone();
        }
    }
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(STATE_DIVERGED), "{message}");
}

/// A planted control: a fixture in which every validator names, at one
/// height, a block other than the one its marshal stored fails the
/// served-state check.
#[test]
fn a_changed_block_fails_the_state_check() {
    let mut fixture = fixtures().pop().expect("a fixture");
    let other = "ab".repeat(32);
    for (key, value) in fixture.facts.iter_mut() {
        if key.starts_with("validator.") && key.ends_with(".block.3") {
            *value = other.clone();
        } else if key.starts_with("validator.") && key.ends_with(".finalization.3") {
            let (round, _) = value.rsplit_once(' ').expect("a round and a block");
            *value = format!("{round} {other}");
        }
    }
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(STATE_DIVERGED), "{message}");
}

/// A planted control: a fixture that lacks the finalized-block archive of one
/// validator fails the served-state check.
#[test]
fn a_missing_block_archive_fails_the_state_check() {
    let mut fixture = fixtures().pop().expect("a fixture");
    let archive = fixture
        .blobs
        .iter()
        .find_map(|blob| {
            let (validator, _) = blob.partition.split_once(BLOCK_ARCHIVE)?;
            Some(format!("{validator}{BLOCK_ARCHIVE}"))
        })
        .expect("a finalized-block archive");
    fixture
        .blobs
        .retain(|blob| !blob.partition.starts_with(&archive));
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(STATE_DIVERGED), "{message}");
}

/// A planted control: a fixture that names no finalization of the first
/// validator is refused before any runtime starts.
#[test]
fn a_fixture_without_finalizations_is_refused() {
    let mut fixture = fixtures().pop().expect("a fixture");
    fixture
        .facts
        .retain(|key, _| !key.starts_with("validator.0.finalization."));
    let message = failure(|| {
        release::restart(&fixture);
    });
    assert!(message.starts_with(INVALID_FIXTURE), "{message}");
}

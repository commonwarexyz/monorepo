//! The auditor digests of the deterministic runtimes that one run of a Glue
//! target drives, kept on this thread while a capture is open.
//!
//! A runner runs its runtime through [`RecordedRunner::start_recorded`] or
//! [`RecordedRunner::orchestrate_recorded`], which record the digest after the
//! runtime ends, task teardown included;
//! a torn-crash run (`torn_crash::run`) records the digest of its last
//! checkpoint, after its last runtime ends, which chains across phases. While
//! a capture of `commonware_consensus_fuzz_core::run_digest` is open, which
//! the determinism check of `glue_minifuzz` reads, the registry
//! (`crate::seed_gen`) captures the digests of each run and passes them on.
//! The slot is this crate's own, so no stateful feature depends on the
//! consensus fuzzers (R16). Outside a capture a record reads one thread-local
//! slot and returns without calling its closure, so a libFuzzer run formats no
//! digest.

use commonware_runtime::deterministic;
use std::{cell::RefCell, future::Future};

thread_local! {
    static CAPTURED: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

/// Appends `digest()` to the capture open on this thread; does nothing, and
/// does not call `digest`, when none is open. `digest` runs outside the
/// slot's borrow, so it may record or capture too.
pub(crate) fn record(digest: impl FnOnce() -> String) {
    if !CAPTURED.with_borrow(Option::is_some) {
        return;
    }
    let digest = digest();
    CAPTURED.with_borrow_mut(|captured| {
        if let Some(digests) = captured {
            digests.push(digest);
        }
    });
}

/// Runs `run` with a capture open on this thread and returns its output and
/// the digests recorded during it, in order. A capture already open is set
/// aside for the call and restored after it, also when `run` panics.
pub(crate) fn capture<T>(run: impl FnOnce() -> T) -> (T, Vec<String>) {
    struct Restore(Option<Vec<String>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let outer = self.0.take();
            CAPTURED.with(|captured| {
                if let Ok(mut captured) = captured.try_borrow_mut() {
                    *captured = outer;
                }
            });
        }
    }
    let restore = Restore(CAPTURED.replace(Some(Vec::new())));
    let output = run();
    let digests = CAPTURED.with_borrow_mut(Option::take).unwrap_or_default();
    drop(restore);
    (output, digests)
}

/// A deterministic runtime that records the digest of its auditor after it
/// ends ([`record`]).
pub(crate) trait RecordedRunner {
    /// Runs `f` as `commonware_runtime::Runner::start` does, then records the
    /// digest.
    fn start_recorded<F, Fut>(self, f: F) -> Fut::Output
    where
        F: FnOnce(deterministic::Context) -> Fut,
        Fut: Future;

    /// Runs `f` as `deterministic::Runner::orchestrate` does, then records
    /// the digest. Every host of the world records into that one auditor.
    fn orchestrate_recorded<F, Fut>(self, f: F) -> Fut::Output
    where
        F: FnOnce(deterministic::World) -> Fut,
        Fut: Future;
}

impl RecordedRunner for deterministic::Runner {
    fn start_recorded<F, Fut>(self, f: F) -> Fut::Output
    where
        F: FnOnce(deterministic::Context) -> Fut,
        Fut: Future,
    {
        let (output, checkpoint) = self.start_and_recover(f);
        record(|| checkpoint.auditor().state());
        output
    }

    fn orchestrate_recorded<F, Fut>(self, f: F) -> Fut::Output
    where
        F: FnOnce(deterministic::World) -> Fut,
        Fut: Future,
    {
        let (output, checkpoint) = self.orchestrate_and_recover(f);
        record(|| checkpoint.auditor().state());
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Spawner as _, Supervisor as _};
    use std::{
        net::{IpAddr, Ipv4Addr},
        panic,
    };

    /// A record outside a capture calls nothing. A capture keeps its records
    /// in order, and an inner capture, also one that panics, gives the outer
    /// one back without its records.
    #[test]
    fn run_digests_are_kept_only_inside_a_capture() {
        record(|| unreachable!("no capture is open"));
        let ((), outer) = capture(|| {
            record(|| "a".to_string());
            let ((), inner) = capture(|| record(|| "b".to_string()));
            assert_eq!(inner, ["b"]);
            let panicked = panic::catch_unwind(|| {
                capture(|| {
                    record(|| "c".to_string());
                    panic!("planted failure inside a capture");
                })
            });
            assert!(panicked.is_err());
            record(|| "d".to_string());
        });
        assert_eq!(outer, ["a", "d"]);
        record(|| unreachable!("the capture is closed"));
    }

    /// A digest closure that records or captures itself runs outside the
    /// slot's borrow: its own records come first, then its digest.
    #[test]
    fn a_digest_may_record_while_it_is_formatted() {
        let ((), digests) = capture(|| {
            record(|| {
                record(|| "inner".to_string());
                let ((), nested) = capture(|| record(|| "nested".to_string()));
                assert_eq!(nested, ["nested"]);
                "outer".to_string()
            });
        });
        assert_eq!(digests, ["inner", "outer"]);
    }

    /// A runtime run through `start_recorded` or `orchestrate_recorded`
    /// records one digest: the same for two runs of one seed and program, and
    /// another for a run that spawns one more task, also on a second host of
    /// the world.
    #[test]
    fn a_runtime_run_records_its_auditor_digest() {
        let single = |tasks: usize| {
            capture(|| {
                deterministic::Runner::seeded(7).start_recorded(move |context| async move {
                    for _ in 0..tasks {
                        context.child("task").spawn(|_| async {}).await.unwrap();
                    }
                })
            })
            .1
        };
        assert_eq!(single(1).len(), 1);
        assert_eq!(single(1), single(1));
        assert_ne!(single(1), single(2));

        let hosts = |tasks: usize| {
            capture(|| {
                deterministic::Runner::seeded(7).orchestrate_recorded(move |world| async move {
                    let first = world.host(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).context();
                    first.child("task").spawn(|_| async {}).await.unwrap();
                    let second = world.host(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))).context();
                    for _ in 0..tasks {
                        second.child("task").spawn(|_| async {}).await.unwrap();
                    }
                })
            })
            .1
        };
        assert_eq!(hosts(1).len(), 1);
        assert_eq!(hosts(1), hosts(1));
        assert_ne!(hosts(1), hosts(2));
    }
}

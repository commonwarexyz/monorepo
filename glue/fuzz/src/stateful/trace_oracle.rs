//! I17: the tracing oracle of the all-honest cluster runs.
//!
//! The restart, database-adapter, clogged database-adapter, rollback, and
//! state-sync targets run four correct identities and no faulty application.
//! In those runs a few `WARN` events of the stateful processor can only come
//! from an application, an ancestry, or a database that disagrees with the
//! block it is asked to process, which no correct cluster produces. Each run
//! of those targets collects its `WARN` and `ERROR` events and fails under I17
//! if one of them is a [`FORBIDDEN_SITES`] entry. An event matches an entry
//! only when its level, target, and message all equal the entry's: no prefix,
//! substring, or field matching.
//!
//! The Twins and probe targets run a faulty application or adversarial peers
//! that may legitimately cause these events, so they install no oracle.

use commonware_runtime::telemetry::traces::collector::{
    CollectingLayer, RecordedEvent, TraceStorage,
};
use tracing::{Dispatch, Level, dispatcher, level_filters::LevelFilter};
use tracing_subscriber::{Layer as _, filter::filter_fn, layer::SubscriberExt as _};

/// A `WARN` or `ERROR` event an all-honest run never emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ForbiddenSite {
    pub(super) level: Level,
    pub(super) target: &'static str,
    pub(super) message: &'static str,
}

impl ForbiddenSite {
    /// Whether `event` is this site: level, target, and message all equal.
    fn matches(&self, event: &RecordedEvent) -> bool {
        event.level == self.level
            && event.target == self.target
            && event.metadata.content == self.message
    }
}

/// The module path the stateful processor's events carry as their target.
pub(super) const PROCESSOR: &str = "commonware_glue::stateful::actor::processor";

/// The sites I17 forbids. Each is reachable only when what a node is asked to
/// process disagrees with the correct application, which runs on every node
/// of these targets.
pub(super) const FORBIDDEN_SITES: &[ForbiddenSite] = &[
    // The application declined a candidate. The correct application declines
    // only a block whose commitment differs from executing it, and every
    // proposer runs the same deterministic execution.
    ForbiddenSite {
        level: Level::WARN,
        target: PROCESSOR,
        message: "application rejected block",
    },
    // Executing a candidate failed as invalid. The correct application raises
    // no such error itself; the databases raise it only for floor or location
    // misuse, which correct execution over a correctly linked parent avoids.
    ForbiddenSite {
        level: Level::WARN,
        target: PROCESSOR,
        message: "block execution is invalid",
    },
    // The application accepted a candidate whose state misses the block's sync
    // targets. The correct application accepts only on a matching commitment,
    // from which the sync targets are derived.
    ForbiddenSite {
        level: Level::WARN,
        target: PROCESSOR,
        message: "processed state must match block commitments",
    },
    // A replay walked to a parent that is not the one the child names. Marshal
    // fetches a parent by the digest its child commits to, and correct blocks
    // carry the height after their parent's.
    ForbiddenSite {
        level: Level::WARN,
        target: PROCESSOR,
        message: "received non-contiguous ancestry",
    },
];

/// A dispatcher that stores every `WARN` and `ERROR` event in `store`.
pub(super) fn oracle_dispatch(store: TraceStorage) -> Dispatch {
    let filter = filter_fn(|metadata| metadata.is_event() && *metadata.level() <= Level::WARN)
        .with_max_level_hint(LevelFilter::WARN);
    Dispatch::new(
        tracing_subscriber::registry().with(CollectingLayer::new(store).with_filter(filter)),
    )
}

/// Panics under I17 on the first of `events` that is one of `sites`.
pub(super) fn check_events(events: &[RecordedEvent], sites: &[ForbiddenSite]) {
    for event in events {
        if let Some(site) = sites.iter().find(|site| site.matches(event)) {
            panic!(
                "I17 violated: forbidden tracing event [{}] {}: {} (fields={:?})",
                site.level, site.target, site.message, event.metadata.fields
            );
        }
    }
}

/// Run `f` with the oracle collecting on this thread, handing it the store
/// the events land in.
///
/// The deterministic runtime polls every task on the thread that runs it, so
/// a runner started inside `f` reports every engine's events here.
pub(super) fn run_with_oracle<T>(f: impl FnOnce(TraceStorage) -> T) -> T {
    let store = TraceStorage::default();
    let dispatch = oracle_dispatch(store.clone());
    dispatcher::with_default(&dispatch, || f(store))
}

/// Panics under I17 if `store` holds an event at one of [`FORBIDDEN_SITES`].
pub(super) fn check(store: &TraceStorage) {
    check_events(&store.get_all(), FORBIDDEN_SITES);
}

/// Test-only faults in what the correct application hands its engine, which
/// make the processor emit a forbidden event in a live run.
#[cfg(test)]
pub(super) mod plant {
    use commonware_glue::stateful::Finality;
    use std::cell::Cell;

    /// A fault in the first candidate the correct application processes on
    /// this thread, on whichever node processes it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) enum Candidate {
        /// Executed with its bump one above the correct one, then accepted
        /// and recorded as accepted, so its state misses the block's sync
        /// targets.
        Unmatched,
        /// Declined and recorded as rejected, although its commitment
        /// matches.
        Declined,
    }

    thread_local! {
        static CANDIDATE: Cell<Option<Candidate>> = const { Cell::new(None) };
    }

    /// Plant `candidate` until the returned guard drops, which restores what
    /// was planted before, also when the test unwinds.
    pub(in super::super) fn arm(candidate: Candidate) -> Armed {
        Armed {
            previous: CANDIDATE.replace(Some(candidate)),
        }
    }

    /// Guard of [`arm`].
    #[must_use = "the plant is removed when the guard drops"]
    pub(in super::super) struct Armed {
        previous: Option<Candidate>,
    }

    impl Drop for Armed {
        fn drop(&mut self) {
            CANDIDATE.set(self.previous);
        }
    }

    /// The fault planted in a process at `finality`, if it processes a
    /// candidate; the plant is then spent.
    pub(in super::super) fn candidate(finality: Finality) -> Option<Candidate> {
        if finality == Finality::Candidate {
            CANDIDATE.take()
        } else {
            None
        }
    }

    /// The start of the I17 message for the processor's `WARN` site with
    /// `message`.
    pub(in super::super) fn violation(message: &str) -> String {
        format!(
            "I17 violated: forbidden tracing event [WARN] {}: {message}",
            super::PROCESSOR
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// The events `emit` produces under the oracle's dispatcher.
    fn collected(emit: impl FnOnce()) -> Vec<RecordedEvent> {
        run_with_oracle(|store| {
            emit();
            store.get_all().to_vec()
        })
    }

    /// The panic message of [`check_events`] over `events`, if it panics.
    fn violation(events: &[RecordedEvent]) -> Option<String> {
        catch_unwind(AssertUnwindSafe(|| check_events(events, FORBIDDEN_SITES)))
            .err()
            .map(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .expect("I17 panics with a formatted message")
            })
    }

    #[test]
    fn every_site_fires_on_an_exact_match() {
        for site in FORBIDDEN_SITES {
            let events = collected(|| match site.message {
                "application rejected block" => tracing::warn!(
                    target: "commonware_glue::stateful::actor::processor",
                    block = 7,
                    "application rejected block"
                ),
                "block execution is invalid" => tracing::warn!(
                    target: "commonware_glue::stateful::actor::processor",
                    reason = "floor",
                    "block execution is invalid"
                ),
                "processed state must match block commitments" => tracing::warn!(
                    target: "commonware_glue::stateful::actor::processor",
                    "processed state must match block commitments"
                ),
                "received non-contiguous ancestry" => tracing::warn!(
                    target: "commonware_glue::stateful::actor::processor",
                    "received non-contiguous ancestry"
                ),
                other => panic!("no emitter for site {other:?}"),
            });
            let message = violation(&events).expect("an exact match fires");
            assert!(
                message.starts_with(&format!(
                    "I17 violated: forbidden tracing event [WARN] {}: {}",
                    site.target, site.message
                )),
                "{message}"
            );
        }
    }

    #[test]
    fn near_misses_do_not_fire() {
        let events = collected(|| {
            // Same message, another target.
            tracing::warn!(
                target: "commonware_glue::stateful::actor::verifier",
                "application rejected block"
            );
            // Same target and message, a level the oracle does not forbid.
            tracing::error!(
                target: "commonware_glue::stateful::actor::processor",
                "application rejected block"
            );
            // Same target, a message that only extends or abbreviates a site.
            tracing::warn!(
                target: "commonware_glue::stateful::actor::processor",
                "application rejected block twice"
            );
            tracing::warn!(
                target: "commonware_glue::stateful::actor::processor",
                "block execution"
            );
            // Unlisted warnings an honest run may emit.
            tracing::warn!(
                target: "commonware_glue::stateful::actor::processor",
                "stopped mid-finalization"
            );
            tracing::warn!(
                target: "commonware_glue::stateful::actor::verifier",
                "candidate processing failed"
            );
        });
        assert_eq!(events.len(), 6, "every WARN and ERROR event is collected");
        assert_eq!(violation(&events), None);
    }

    #[test]
    fn info_and_debug_events_are_not_collected() {
        let events = collected(|| {
            tracing::info!(
                target: "commonware_glue::stateful::actor::processor",
                "application rejected block"
            );
            tracing::debug!(
                target: "commonware_glue::stateful::actor::processor",
                "block execution is invalid"
            );
            let _span = tracing::warn_span!(
                target: "commonware_glue::stateful::actor::processor",
                "glue.stateful.processor"
            )
            .entered();
        });
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn no_events_pass() {
        assert_eq!(violation(&[]), None);
    }
}

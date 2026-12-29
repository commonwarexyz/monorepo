//! The tracing oracle of the Marshal end-to-end and scenario runs.
//!
//! Marshal logs a few `WARN` events where its own state, or what its own node
//! hands it, breaks an invariant, and then goes on. Each end-to-end, multi-epoch,
//! Twins and scenario run collects its `WARN` and `ERROR` events and fails if one
//! of them is a forbidden site of the run's [`TraceProfile`]:
//!
//! - [`ALWAYS_FORBIDDEN`] in every run: a run reaches them only when the
//!   node's own proposal, committee or verifier provider is wrong, or when the
//!   harness asks marshal to prune above its processed floor;
//! - [`ALL_HONEST_FORBIDDEN`] in runs with no Byzantine participant: a proposal
//!   whose commitment carries another coding configuration or context than the
//!   verifying node's, which only a Byzantine proposer builds;
//! - [`SINGLE_EPOCH_FORBIDDEN`] in runs that stay in one epoch: a commitment
//!   observed under two epochs.
//!
//! An event matches a site only when its level, target, and message all equal
//! the site's: no prefix, substring, or field matching. Marshal's other `WARN`
//! sites stay off the lists, as honest recovery reaches them:
//! `ignoring stale anchor` (a configured anchor below the persisted one),
//! `floor not updated, covered by existing round floor` and
//! `floor not updated, at or below existing` (a replayed or superseded floor
//! update), all under the target `commonware_consensus::simplex::marshal::core::actor`.

use commonware_consensus_fuzz_core::run_digest::RecordedRunner as _;
use commonware_runtime::{
    deterministic,
    telemetry::traces::collector::{CollectingLayer, RecordedEvent, TraceStorage},
};
use tracing::{Dispatch, Level, dispatcher, level_filters::LevelFilter};
use tracing_subscriber::{Layer as _, filter::filter_fn, layer::SubscriberExt as _};

/// A `WARN` or `ERROR` event a run of some profile never emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForbiddenSite {
    pub(crate) level: Level,
    pub(crate) target: &'static str,
    pub(crate) message: &'static str,
}

impl ForbiddenSite {
    /// Whether `event` is this site: level, target, and message all equal.
    fn matches(&self, event: &RecordedEvent) -> bool {
        event.level == self.level
            && event.target == self.target
            && event.metadata.content == self.message
    }
}

/// The module path the coding shard engine's events carry as their target.
const SHARDS_ENGINE: &str = "commonware_consensus::simplex::marshal::coding::shards::engine";

/// The module path the marshal actor's events carry as their target.
const CORE_ACTOR: &str = "commonware_consensus::simplex::marshal::core::actor";

/// The module path the coding marshaled wrapper's events carry as their target.
const CODING_MARSHALED: &str = "commonware_consensus::simplex::marshal::coding::marshaled";

/// The sites every run forbids.
pub(crate) const ALWAYS_FORBIDDEN: &[ForbiddenSite] = &[
    // A commitment consensus observed in an epoch the node holds no verifier
    // for. Consensus observes only rounds of the epoch its engine runs, and
    // the node's provider holds that epoch's verifier.
    ForbiddenSite {
        level: Level::WARN,
        target: SHARDS_ENGINE,
        message: "no verifier for epoch, ignoring gather call",
    },
    // The node's own proposal under another epoch than its commitment's
    // record. A commitment covers the proposal's context, epoch included.
    ForbiddenSite {
        level: Level::WARN,
        target: SHARDS_ENGINE,
        message: "local proposal has conflicting epoch, ignoring",
    },
    // The node proposed in an epoch it holds no verifier for.
    ForbiddenSite {
        level: Level::WARN,
        target: SHARDS_ENGINE,
        message: "no verifier available, cannot disperse shards",
    },
    // The node proposed in an epoch whose committee does not hold it.
    ForbiddenSite {
        level: Level::WARN,
        target: SHARDS_ENGINE,
        message: "cannot disperse shards: local proposer is not a participant",
    },
    // The node's own coded block has another shard count than the committee
    // has members, although the coding configuration follows the committee.
    ForbiddenSite {
        level: Level::WARN,
        target: SHARDS_ENGINE,
        message: "cannot disperse shards: participant/shard count mismatch",
    },
    // The node's own coded block lacks the shard of a committee member.
    ForbiddenSite {
        level: Level::WARN,
        target: SHARDS_ENGINE,
        message: "cannot disperse shards: missing shard for participant index",
    },
    // A prune request above the processed floor. A harness asks marshal to
    // prune only at a height marshal reported as processed.
    ForbiddenSite {
        level: Level::WARN,
        target: CORE_ACTOR,
        message: "prune height above floor, ignoring",
    },
];

/// The sites a run with no Byzantine participant forbids.
pub(crate) const ALL_HONEST_FORBIDDEN: &[ForbiddenSite] = &[
    // An honest proposer codes its block with the configuration of the
    // epoch's committee, which every node derives alike.
    ForbiddenSite {
        level: Level::WARN,
        target: CODING_MARSHALED,
        message: "rejected proposal with unexpected coding configuration",
    },
    // An honest proposer's commitment carries the digest of the context it
    // proposed in, which the verifier's context repeats.
    ForbiddenSite {
        level: Level::WARN,
        target: CODING_MARSHALED,
        message: "rejected proposal with mismatched context digest",
    },
];

/// The sites a run that stays in one epoch forbids.
pub(crate) const SINGLE_EPOCH_FORBIDDEN: &[ForbiddenSite] = &[
    // A commitment observed under two epochs needs a second epoch.
    ForbiddenSite {
        level: Level::WARN,
        target: SHARDS_ENGINE,
        message: "commitment observation has conflicting epoch, ignoring",
    },
];

/// What a run is, which decides the sites it forbids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TraceProfile {
    /// No participant is Byzantine: [`ALL_HONEST_FORBIDDEN`] applies.
    pub(crate) all_honest: bool,
    /// Every engine stays in one epoch: [`SINGLE_EPOCH_FORBIDDEN`] applies.
    pub(crate) single_epoch: bool,
}

impl TraceProfile {
    /// The sites this profile forbids.
    fn sites(self) -> impl Iterator<Item = &'static ForbiddenSite> {
        [
            (ALWAYS_FORBIDDEN, true),
            (ALL_HONEST_FORBIDDEN, self.all_honest),
            (SINGLE_EPOCH_FORBIDDEN, self.single_epoch),
        ]
        .into_iter()
        .filter(|(_, applies)| *applies)
        .flat_map(|(sites, _)| sites.iter())
    }
}

/// A dispatcher that stores every `WARN` and `ERROR` event in `store`.
pub(crate) fn oracle_dispatch(store: TraceStorage) -> Dispatch {
    let filter = filter_fn(|metadata| metadata.is_event() && *metadata.level() <= Level::WARN)
        .with_max_level_hint(LevelFilter::WARN);
    Dispatch::new(
        tracing_subscriber::registry().with(CollectingLayer::new(store).with_filter(filter)),
    )
}

/// Panics on the first of `events` that is a site `profile` forbids.
pub(crate) fn check_events(events: &[RecordedEvent], profile: TraceProfile) {
    for event in events {
        if let Some(site) = profile.sites().find(|site| site.matches(event)) {
            panic!(
                "MARSHAL-TRACING-ORACLE violated: forbidden tracing event [{}] {}: {} \
                 (fields={:?})",
                site.level, site.target, site.message, event.metadata.fields
            );
        }
    }
}

/// Runs `run` with the oracle collecting on this thread, then checks what it
/// emitted against `profile`.
///
/// The deterministic runtime polls every task on the thread that runs it, so
/// a runtime started inside `run` reports every engine's events here. The
/// check runs after `run` returns, so a run that fails its own invariants
/// fails with their message first.
pub(crate) fn run_checked<T>(profile: TraceProfile, run: impl FnOnce() -> T) -> T {
    let store = TraceStorage::default();
    let dispatch = oracle_dispatch(store.clone());
    let output = dispatcher::with_default(&dispatch, run);
    check_events(&store.get_all(), profile);
    output
}

/// Starts `executor` on `f` under [`run_checked`] and records the run's
/// digest (`commonware_consensus_fuzz_core::run_digest`).
pub(crate) fn start<F, Fut>(
    profile: TraceProfile,
    executor: deterministic::Runner,
    f: F,
) -> Fut::Output
where
    F: FnOnce(deterministic::Context) -> Fut,
    Fut: Future,
{
    run_checked(profile, || executor.start_recorded(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const ALL_HONEST: TraceProfile = TraceProfile {
        all_honest: true,
        single_epoch: false,
    };
    const SINGLE_EPOCH: TraceProfile = TraceProfile {
        all_honest: false,
        single_epoch: true,
    };
    const NEITHER: TraceProfile = TraceProfile {
        all_honest: false,
        single_epoch: false,
    };
    const BOTH: TraceProfile = TraceProfile {
        all_honest: true,
        single_epoch: true,
    };

    /// The events `emit` produces under the oracle's dispatcher.
    fn collected(emit: impl FnOnce()) -> Vec<RecordedEvent> {
        let store = TraceStorage::default();
        let dispatch = oracle_dispatch(store.clone());
        dispatcher::with_default(&dispatch, emit);
        store.get_all().to_vec()
    }

    /// The panic message of [`check_events`] over `events`, if it panics.
    fn violation(events: &[RecordedEvent], profile: TraceProfile) -> Option<String> {
        catch_unwind(AssertUnwindSafe(|| check_events(events, profile)))
            .err()
            .map(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .expect("the oracle panics with a formatted message")
            })
    }

    /// The forbidden site with `message`.
    fn site(message: &str) -> &'static ForbiddenSite {
        BOTH.sites()
            .find(|site| site.message == message)
            .expect("a forbidden site has this message")
    }

    /// The start of the oracle's message for `site`.
    fn prefix(site: &ForbiddenSite) -> String {
        format!(
            "MARSHAL-TRACING-ORACLE violated: forbidden tracing event [WARN] {}: {}",
            site.target, site.message
        )
    }

    /// The event a production `warn!` at `site` emits, with the fields the
    /// production call logs. `tracing` needs literal targets and messages, so
    /// each site has its own call.
    fn emit(site: &ForbiddenSite) {
        match (site.target, site.message) {
            (
                "commonware_consensus::simplex::marshal::coding::shards::engine",
                "no verifier for epoch, ignoring gather call",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                commitment = "c",
                "no verifier for epoch, ignoring gather call"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::shards::engine",
                "local proposal has conflicting epoch, ignoring",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                commitment = "c",
                existing_epoch = 0,
                observed_epoch = 1,
                "local proposal has conflicting epoch, ignoring"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::shards::engine",
                "no verifier available, cannot disperse shards",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                commitment = "c",
                "no verifier available, cannot disperse shards"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::shards::engine",
                "cannot disperse shards: local proposer is not a participant",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                commitment = "c",
                "cannot disperse shards: local proposer is not a participant"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::shards::engine",
                "cannot disperse shards: participant/shard count mismatch",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                commitment = "c",
                shard_count = 3,
                participants = 4,
                "cannot disperse shards: participant/shard count mismatch"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::shards::engine",
                "cannot disperse shards: missing shard for participant index",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                commitment = "c",
                index = 2,
                "cannot disperse shards: missing shard for participant index"
            ),
            (
                "commonware_consensus::simplex::marshal::core::actor",
                "prune height above floor, ignoring",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                height = 9,
                floor = 4,
                "prune height above floor, ignoring"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::marshaled",
                "rejected proposal with unexpected coding configuration",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::marshaled",
                round = 3,
                "rejected proposal with unexpected coding configuration"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::marshaled",
                "rejected proposal with mismatched context digest",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::marshaled",
                round = 3,
                "rejected proposal with mismatched context digest"
            ),
            (
                "commonware_consensus::simplex::marshal::coding::shards::engine",
                "commitment observation has conflicting epoch, ignoring",
            ) => tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                commitment = "c",
                existing_epoch = 0,
                observed_epoch = 1,
                "commitment observation has conflicting epoch, ignoring"
            ),
            (target, message) => panic!("no emitter for site {target}: {message}"),
        }
    }

    #[test]
    fn the_tiers_hold_ten_distinct_sites() {
        let mut sites: Vec<_> = BOTH.sites().collect();
        assert_eq!(sites.len(), 10);
        sites.sort_by_key(|site| (site.target, site.message));
        sites.dedup();
        assert_eq!(sites.len(), 10, "a site sits in two tiers");
        assert!(sites.iter().all(|site| site.level == Level::WARN));
    }

    #[test]
    fn every_always_forbidden_site_fires_in_every_profile() {
        for site in ALWAYS_FORBIDDEN {
            let events = collected(|| emit(site));
            assert_eq!(events.len(), 1, "{site:?}");
            for profile in [NEITHER, ALL_HONEST, SINGLE_EPOCH, BOTH] {
                let message = violation(&events, profile).expect("an exact match fires");
                assert!(message.starts_with(&prefix(site)), "{profile:?}: {message}");
            }
        }
    }

    #[test]
    fn all_honest_sites_fire_only_in_all_honest_runs() {
        for site in ALL_HONEST_FORBIDDEN {
            let events = collected(|| emit(site));
            assert_eq!(events.len(), 1, "{site:?}");
            for profile in [ALL_HONEST, BOTH] {
                let message = violation(&events, profile).expect("an exact match fires");
                assert!(message.starts_with(&prefix(site)), "{profile:?}: {message}");
            }
            for profile in [NEITHER, SINGLE_EPOCH] {
                assert_eq!(violation(&events, profile), None, "{profile:?}: {site:?}");
            }
        }
    }

    #[test]
    fn single_epoch_sites_fire_only_in_single_epoch_runs() {
        for site in SINGLE_EPOCH_FORBIDDEN {
            let events = collected(|| emit(site));
            assert_eq!(events.len(), 1, "{site:?}");
            for profile in [SINGLE_EPOCH, BOTH] {
                let message = violation(&events, profile).expect("an exact match fires");
                assert!(message.starts_with(&prefix(site)), "{profile:?}: {message}");
            }
            for profile in [NEITHER, ALL_HONEST] {
                assert_eq!(violation(&events, profile), None, "{profile:?}: {site:?}");
            }
        }
    }

    #[test]
    fn the_message_names_the_fields() {
        let events = collected(|| emit(site("prune height above floor, ignoring")));
        let message = violation(&events, NEITHER).expect("an exact match fires");
        assert!(message.contains("height"), "{message}");
        assert!(message.contains("floor"), "{message}");
    }

    #[test]
    fn near_misses_do_not_fire() {
        let events = collected(|| {
            // Same message, another target.
            tracing::warn!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                "no verifier for epoch, ignoring gather call"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::marshal::standard::marshaled",
                "rejected proposal with mismatched context digest"
            );
            // Same target and message, a level the oracle does not forbid.
            tracing::error!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                "prune height above floor, ignoring"
            );
            // Same target, a message that only extends or abbreviates a site.
            tracing::warn!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                "prune height above floor"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                "cannot disperse shards: missing shard for participant index 2"
            );
            // The allowed recovery sites.
            tracing::warn!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                height = 4,
                existing = 6,
                "ignoring stale anchor"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                round = 7,
                floor = 8,
                "floor not updated, covered by existing round floor"
            );
            tracing::warn!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                height = 4,
                existing = 6,
                "floor not updated, at or below existing"
            );
        });
        assert_eq!(events.len(), 8, "every WARN and ERROR event is collected");
        for profile in [NEITHER, ALL_HONEST, SINGLE_EPOCH, BOTH] {
            assert_eq!(violation(&events, profile), None, "{profile:?}");
        }
    }

    #[test]
    fn info_and_debug_events_and_spans_are_not_collected() {
        let events = collected(|| {
            tracing::info!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                "prune height above floor, ignoring"
            );
            tracing::debug!(
                target: "commonware_consensus::simplex::marshal::coding::shards::engine",
                "no verifier for epoch, ignoring gather call"
            );
            let _span = tracing::warn_span!(
                target: "commonware_consensus::simplex::marshal::core::actor",
                "marshal.core.actor"
            )
            .entered();
        });
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn no_events_pass() {
        for profile in [NEITHER, ALL_HONEST, SINGLE_EPOCH, BOTH] {
            assert_eq!(violation(&[], profile), None, "{profile:?}");
        }
    }

    #[test]
    fn run_checked_checks_what_the_run_emitted() {
        let prune = site("prune height above floor, ignoring");
        let message = catch_unwind(AssertUnwindSafe(|| run_checked(NEITHER, || emit(prune))))
            .expect_err("a forbidden event fails the run")
            .downcast_ref::<String>()
            .cloned()
            .expect("the oracle panics with a formatted message");
        assert!(message.starts_with(&prefix(prune)), "{message}");
        // A site the profile does not forbid passes.
        run_checked(SINGLE_EPOCH, || {
            emit(site("rejected proposal with mismatched context digest"));
        });
    }

    #[test]
    fn a_failing_run_panics_with_its_own_message() {
        let message = catch_unwind(AssertUnwindSafe(|| {
            run_checked(NEITHER, || {
                emit(site("prune height above floor, ignoring"));
                panic!("Invariant violation: the run's own check");
            })
        }))
        .expect_err("the run panics")
        .downcast_ref::<&str>()
        .copied()
        .expect("the run's own panic");
        assert_eq!(message, "Invariant violation: the run's own check");
    }
}

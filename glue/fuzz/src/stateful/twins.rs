//! The twins driver: five engines over four identities, no crashes.
//!
//! The compromised identity runs two full node stacks sharing one signing key,
//! its channels split per view by the selected twins scenario, with the correct
//! application on the primary half and the faulty one on the secondary. The
//! input draws the adversarial prefix: the scenario scripts the first 1 to 16
//! leader terms and a synchronous suffix follows, or it scripts every term and
//! the run has no suffix. Crashes belong to the restart driver, which runs a
//! cluster of four correct nodes.
//!
//! The driver runs once over the standard marshal and, as a separate target,
//! once over the coding marshal, where blocks reach marshal as erasure-coded
//! shards and the stateful actor is driven through `Marshaled` rather than
//! `Deferred`. Two more targets run the standard and the coding marshal over a
//! database adapter class the input selects. The scenario, the applications,
//! and the invariants are the same.

#[cfg(any(
    feature = "stateful-cert-mock-twins-db",
    feature = "stateful-cert-mock-twins-coding-db"
))]
use super::input::StatefulTwinsDbFuzzInput;
use super::{
    NUM_IDENTITIES, RUN_TIMEOUT,
    app::{Block, CorrectApp, FaultSchedule, FaultyApp},
    backend::{Any, Backend},
    input::StatefulTwinsFuzzInput,
    invariants::EngineObservations,
    liveness::{LivenessOutcome, LivenessSkip},
    marshal::Marshal,
    network::{
        Scripted, TwinsScript, backfill_forwarder, backfill_router, broadcast_forwarder,
        broadcast_router, certificate_forwarder, certificate_router, resolver_forwarder,
        resolver_router, shared_router, vote_forwarder, vote_router,
    },
    runner::{self, CorrectEngine, NodeConfig, Outcome, RunReport},
    stack::{
        EngineChannels, EngineConfig, PipelineConfig, SYNC_CONFIG, register_channels, round_robin,
        spawn_engine,
    },
};
use commonware_consensus::simplex::marshal::{
    ancestry::BlockProvider, core::Mailbox as MarshalMailbox,
};
use commonware_macros::select;
use commonware_runtime::{Clock, Runner as _, Supervisor as _, deterministic};
use commonware_utils::FuzzRng;
use futures::future::join_all;

/// Label the standard-marshal driver reports under.
#[cfg(feature = "stateful-cert-mock-twins")]
const TARGET: &str = "glue-stateful-twins";

/// Label the coding-marshal driver reports under.
#[cfg(feature = "stateful-cert-mock-twins-coding")]
const CODING_TARGET: &str = "glue-stateful-twins-coding";

/// Label the database-adapter driver reports under.
#[cfg(feature = "stateful-cert-mock-twins-db")]
const DB_TARGET: &str = "glue-stateful-twins-db";

/// Label the coding-marshal database-adapter driver reports under.
#[cfg(feature = "stateful-cert-mock-twins-coding-db")]
const CODING_DB_TARGET: &str = "glue-stateful-twins-coding-db";

/// The engine index of the compromised identity's secondary half.
const SECONDARY_ENGINE: usize = NUM_IDENTITIES as usize;

/// Engines in the cluster: one per identity plus the compromised half.
const NUM_ENGINES: usize = SECONDARY_ENGINE + 1;

/// libFuzzer entry point over the standard marshal.
#[cfg(feature = "stateful-cert-mock-twins")]
pub fn fuzz_stateful_cert_mock_twins(input: StatefulTwinsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!("{input:?} {}", input.pipeline());
    runner::report_input(&controls, &raw_bytes, || run_stateful_twins(input));
}

/// Run one twins scenario over the standard marshal and return what it
/// measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins")]
pub fn run_stateful_twins(input: StatefulTwinsFuzzInput) -> RunReport {
    execute::<Any, super::marshal::Standard>(TARGET, input)
}

/// libFuzzer entry point over the coding marshal.
#[cfg(feature = "stateful-cert-mock-twins-coding")]
pub fn fuzz_stateful_cert_mock_twins_coding(input: StatefulTwinsFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    let controls = format!("{input:?} {}", input.pipeline());
    runner::report_input(&controls, &raw_bytes, || run_stateful_twins_coding(input));
}

/// Run one twins scenario over the coding marshal and return what it
/// measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins-coding")]
pub fn run_stateful_twins_coding(input: StatefulTwinsFuzzInput) -> RunReport {
    execute::<Any, super::marshal::Coding>(CODING_TARGET, input)
}

/// libFuzzer entry point over the standard marshal and an adapter class the
/// input selects.
#[cfg(feature = "stateful-cert-mock-twins-db")]
pub fn fuzz_stateful_cert_mock_twins_db(input: StatefulTwinsDbFuzzInput) {
    let raw_bytes = input.twins.raw_bytes.clone();
    let controls = format!("{input:?} {}", input.pipeline());
    runner::report_input(&controls, &raw_bytes, || run_stateful_twins_db(input));
}

/// Run one twins scenario over the standard marshal and the selected
/// database backend, and return what it measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins-db")]
pub fn run_stateful_twins_db(input: StatefulTwinsDbFuzzInput) -> RunReport {
    execute_db::<super::marshal::Standard>(DB_TARGET, input)
}

/// libFuzzer entry point over the coding marshal and an adapter class the
/// input selects.
#[cfg(feature = "stateful-cert-mock-twins-coding-db")]
pub fn fuzz_stateful_cert_mock_twins_coding_db(input: StatefulTwinsDbFuzzInput) {
    let raw_bytes = input.twins.raw_bytes.clone();
    let controls = format!("{input:?} {}", input.pipeline());
    runner::report_input(&controls, &raw_bytes, || {
        run_stateful_twins_coding_db(input)
    });
}

/// Run one twins scenario over the coding marshal and the selected database
/// backend, and return what it measured.
///
/// A run is fully determined by its input bytes.
#[cfg(feature = "stateful-cert-mock-twins-coding-db")]
pub fn run_stateful_twins_coding_db(input: StatefulTwinsDbFuzzInput) -> RunReport {
    execute_db::<super::marshal::Coding>(CODING_DB_TARGET, input)
}

/// Run one twins scenario over marshal `M` and the selected database backend.
/// The selection is dispatched statically, as the database-adapter restart
/// driver does.
#[cfg(any(
    feature = "stateful-cert-mock-twins-db",
    feature = "stateful-cert-mock-twins-coding-db"
))]
fn execute_db<M>(target: &'static str, input: StatefulTwinsDbFuzzInput) -> RunReport
where
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    use super::{
        backend::{Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard},
        input::DatabaseKind,
    };
    let twins = input.twins;
    match input.database {
        DatabaseKind::Any => execute::<Any, M>(target, twins),
        DatabaseKind::Current => execute::<Current, M>(target, twins),
        DatabaseKind::ImmutableStandard => execute::<ImmutableStandard, M>(target, twins),
        DatabaseKind::ImmutableCompact => execute::<ImmutableCompact, M>(target, twins),
        DatabaseKind::KeylessStandard => execute::<KeylessStandard, M>(target, twins),
        DatabaseKind::KeylessCompact => execute::<KeylessCompact, M>(target, twins),
    }
}

/// Run one twins scenario over the five-engine cluster. A run is fully
/// determined by its input bytes.
fn execute<B, M>(target: &'static str, input: StatefulTwinsFuzzInput) -> RunReport
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    let pipeline = input.pipeline();
    execute_with_pipeline::<B, M>(target, input, pipeline)
}

fn execute_with_pipeline<B, M>(
    target: &'static str,
    input: StatefulTwinsFuzzInput,
    pipeline: PipelineConfig,
) -> RunReport
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    let entropy = input.raw_bytes.clone();
    let config = deterministic::Config::new().with_rng(FuzzRng::new(entropy.clone()));
    let _sizes = super::sizes::arm(&entropy);
    deterministic::Runner::new(config)
        .start(|context| run::<B, M>(context, target, input, entropy, pipeline))
}

async fn run<B, M>(
    mut context: deterministic::Context,
    target: &'static str,
    input: StatefulTwinsFuzzInput,
    entropy: Vec<u8>,
    pipeline: PipelineConfig,
) -> RunReport
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<super::Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
{
    let cluster = runner::setup::<B, M>(&mut context).await;
    let participants = cluster.participants.clone();

    // Draw the twins script from the tape.
    let Some((compromised, scenario)) = TwinsScript::select(
        entropy.clone(),
        participants.len(),
        input.prefix,
        input.sustained,
        input.case_selector,
    ) else {
        return RunReport::skipped(
            target,
            B::NAME,
            M::NAME,
            pipeline,
            B::READS_BACK,
            Outcome::NoCase,
            LivenessOutcome::Skipped(LivenessSkip::SkippedRun),
        );
    };
    let term_length = input.term_length;
    let elector = Scripted::new(
        round_robin(term_length, pipeline.optimistic_views),
        scenario.clone(),
    );

    let observations: Vec<EngineObservations> = (0..NUM_ENGINES)
        .map(|_| EngineObservations::new())
        .collect();

    // Correct identities.
    let mut correct = Vec::with_capacity(participants.len() - 1);
    for (index, node) in observations.iter().enumerate().take(participants.len()) {
        if index == compromised {
            continue;
        }
        correct.push(
            CorrectEngine::<B, M, _>::start(
                &context,
                &cluster,
                index,
                NodeConfig::new(elector.clone(), None, pipeline),
                node.clone(),
            )
            .await,
        );
    }

    // The compromised identity. Its channels are split in two, and its two
    // halves run the correct and the faulty application respectively.
    let identity = participants[compromised].clone();
    let scheme = cluster.schemes[compromised].clone();
    let raw = register_channels(&context, &cluster.oracle, &identity).await;
    let node_context = context
        .child("compromised")
        .with_attribute("index", compromised);

    let (vote_primary, vote_secondary) = raw.vote.0.split_with(vote_forwarder::<M>(
        participants.clone(),
        scenario.clone(),
        term_length,
    ));
    let (vote_rx_primary, vote_rx_secondary) = raw.vote.1.split_with(
        node_context.child("vote_split"),
        vote_router::<M>(participants.clone(), scenario.clone(), term_length),
    );
    let (certificate_primary, certificate_secondary) =
        raw.certificate.0.split_with(certificate_forwarder::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ));
    let (certificate_rx_primary, certificate_rx_secondary) = raw.certificate.1.split_with(
        node_context.child("certificate_split"),
        certificate_router::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ),
    );
    let (resolver_primary, resolver_secondary) =
        raw.simplex_resolver.0.split_with(resolver_forwarder::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ));
    let (resolver_rx_primary, resolver_rx_secondary) = raw.simplex_resolver.1.split_with(
        node_context.child("resolver_split"),
        resolver_router::<M>(
            participants.clone(),
            scenario.clone(),
            term_length,
            scheme.clone(),
        ),
    );
    let (backfill_primary, backfill_secondary) = raw.backfill.0.split_with(backfill_forwarder(
        participants.clone(),
        scenario.clone(),
        term_length,
    ));
    let (backfill_rx_primary, backfill_rx_secondary) = raw.backfill.1.split_with(
        node_context.child("backfill_split"),
        backfill_router(participants.clone(), scenario.clone(), term_length),
    );
    let (broadcast_primary, broadcast_secondary) = raw.broadcast.0.split_with(
        broadcast_forwarder::<M>(participants.clone(), scenario.clone(), term_length),
    );
    let (broadcast_rx_primary, broadcast_rx_secondary) = raw.broadcast.1.split_with(
        node_context.child("broadcast_split"),
        broadcast_router::<M>(participants.clone(), scenario.clone(), term_length),
    );
    let (database_rx_primary, database_rx_secondary) = raw
        .database
        .1
        .split_with(node_context.child("database_split"), shared_router());

    // No node discovers or serves a floor in this driver, so the compromised
    // identity's probe channel goes unused rather than split.
    let primary_channels = EngineChannels {
        vote: (vote_primary, vote_rx_primary),
        certificate: (certificate_primary, certificate_rx_primary),
        simplex_resolver: (resolver_primary, resolver_rx_primary),
        backfill: (backfill_primary, backfill_rx_primary),
        broadcast: (broadcast_primary, broadcast_rx_primary),
        database: (raw.database.0.clone(), database_rx_primary),
        probe: None,
    };
    let secondary_channels = EngineChannels {
        vote: (vote_secondary, vote_rx_secondary),
        certificate: (certificate_secondary, certificate_rx_secondary),
        simplex_resolver: (resolver_secondary, resolver_rx_secondary),
        backfill: (backfill_secondary, backfill_rx_secondary),
        broadcast: (broadcast_secondary, broadcast_rx_secondary),
        database: (raw.database.0, database_rx_secondary),
        probe: None,
    };

    drop(spawn_engine::<B, M, _, _, _, _, _, _, _>(
        node_context.child("primary"),
        cluster.oracle.clone(),
        EngineConfig {
            identity: identity.clone(),
            scheme: scheme.clone(),
            elector: elector.clone(),
            genesis: cluster.genesis.clone(),
            partition_prefix: format!("engine-{compromised}-primary"),
            application: CorrectApp::<B, M>::new(
                cluster.genesis.clone(),
                observations[compromised].clone(),
                pipeline.handoff,
                pipeline.branch_key,
            ),
            observations: observations[compromised].clone(),
            prune: None,
            sync: super::sizes::sync_config(SYNC_CONFIG),
            state_sync: false,
            #[cfg(feature = "stateful-cert-mock-multi-epoch")]
            epochs: None,
        },
        primary_channels,
    ));

    let mut fault_rng = FuzzRng::new(entropy);
    let schedule = FaultSchedule::new(&mut fault_rng, input.faults);
    drop(spawn_engine::<B, M, _, _, _, _, _, _, _>(
        node_context.child("secondary"),
        cluster.oracle.clone(),
        EngineConfig {
            identity,
            scheme,
            elector,
            genesis: cluster.genesis.clone(),
            partition_prefix: format!("engine-{compromised}-secondary"),
            application: FaultyApp::new(
                CorrectApp::<B, M>::new(
                    cluster.genesis.clone(),
                    observations[SECONDARY_ENGINE].clone(),
                    pipeline.handoff,
                    pipeline.branch_key,
                ),
                schedule,
            ),
            observations: observations[SECONDARY_ENGINE].clone(),
            prune: None,
            sync: super::sizes::sync_config(SYNC_CONFIG),
            state_sync: false,
            #[cfg(feature = "stateful-cert-mock-multi-epoch")]
            epochs: None,
        },
        secondary_channels,
    ));

    // The script prescribes a partition for each of its rounds. A script with
    // a prefix prescribes none afterwards, at which point both halves address
    // every identity; one without starts over. Counting only heights past the
    // script's last round keeps a run from finishing before every scripted
    // round has been traversed.
    let scripted_through = scenario.scripted_through(term_length);
    let waiters = runner::waiters(
        &context,
        &correct,
        usize::from(input.required_heights),
        scripted_through,
    );
    let outcome = select! {
        _ = context.sleep(RUN_TIMEOUT) => Outcome::Timeout,
        _ = join_all(waiters) => Outcome::Suffix,
    };

    // Measurement point. Both halves of the compromised identity are excluded.
    runner::measure(
        target,
        pipeline,
        outcome,
        LivenessOutcome::Skipped(LivenessSkip::SafetyOnlyTarget),
        &correct,
        &observations,
        &cluster.genesis,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{MAX_REQUIRED_HEIGHTS, MAX_TERM_LENGTH, app::FaultArming};
    use commonware_consensus::types::TermLength;
    use commonware_utils::NZU32;

    /// Every deviation the faulty application may take.
    const ALL_FAULTS: FaultArming = FaultArming {
        reject_verification: true,
        abstain_verification: true,
        divergent_proposal: true,
        decline_proposal: true,
    };

    /// The adversarial prefix of a fixed input: the first three rounds.
    const PREFIX: Option<u8> = Some(3);

    /// The compromised identity deviates only at the message layer.
    const NO_FAULTS: FaultArming = FaultArming {
        reject_verification: false,
        abstain_verification: false,
        divergent_proposal: false,
        decline_proposal: false,
    };

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(
        case_selector: u16,
        sustained: bool,
        faults: FaultArming,
        required_heights: u8,
        term_length: u32,
        seed: u8,
    ) -> StatefulTwinsFuzzInput {
        StatefulTwinsFuzzInput {
            case_selector,
            sustained,
            prefix: PREFIX,
            faults,
            required_heights,
            term_length: TermLength::new(NZU32!(term_length)),
            raw_bytes: tape(seed),
        }
    }

    /// The driver's test suite, run once per marshal variant the crate is
    /// built with.
    macro_rules! twins_suite {
        ($name:ident, $run:path, $target:ident, $marshal:ty, $feature:literal) => {
            #[cfg(feature = $feature)]
            mod $name {
                use super::*;

                /// Runs one fixed input and asserts the checks were not vacuous.
                fn measured(input: StatefulTwinsFuzzInput) -> RunReport {
                    let report = $run(input);
                    println!("{report}");
                    assert!(
                        report.measured(),
                        "run measured nothing and must not be counted as passing: {report}"
                    );
                    report
                }

                #[test]
                fn sampled_partitions_hold_invariants() {
                    measured(input(0, false, ALL_FAULTS, 1, 1, 0));
                }

                #[test]
                fn sustained_partitions_hold_invariants() {
                    measured(input(0, true, ALL_FAULTS, 2, 1, 0));
                }

                #[test]
                fn disarmed_adversary_holds_invariants() {
                    measured(input(0, false, NO_FAULTS, 1, 1, 0));
                }

                #[test]
                fn long_terms_hold_invariants() {
                    measured(input(3, true, ALL_FAULTS, 2, 4, 7));
                }

                /// Early handoff (`Stage` and `Vote`) and maximum sampled
                /// optimistic lookahead (`MAX_TERM_LENGTH + LOOKAHEAD_OVERHANG`)
                /// hold invariants under both standard and coding marshal.
                #[test]
                fn early_handoff_and_max_lookahead_smoke() {
                    use crate::stateful::stack::LOOKAHEAD_OVERHANG;
                    use commonware_consensus::{Handoff, types::ViewDelta};

                    let max_lookahead =
                        ViewDelta::new(u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG);
                    for handoff in [Handoff::Stage(()), Handoff::Vote(())] {
                        let pipeline = PipelineConfig {
                            handoff,
                            optimistic_views: max_lookahead,
                            branch_key: true,
                        };
                        let report = execute_with_pipeline::<Any, $marshal>(
                            $target,
                            input(3, true, ALL_FAULTS, 2, MAX_TERM_LENGTH, 7),
                            pipeline,
                        );
                        assert!(report.measured(), "{report}");
                    }
                }

                /// The scenario may script any number of leading rounds, or
                /// every round.
                #[test]
                fn every_length_of_prefix_runs() {
                    for (prefix, sustained, term_length) in [
                        (Some(1), false, 1),
                        (Some(16), false, 1),
                        (Some(9), true, 2),
                        (None, false, 1),
                        (None, true, 2),
                    ] {
                        let report = $run(StatefulTwinsFuzzInput {
                            prefix,
                            ..input(1, sustained, ALL_FAULTS, 1, term_length, 3)
                        });
                        println!("{prefix:?} sustained={sustained}: {report}");
                        assert!(
                            report.counts.correct_nodes > 0,
                            "prefix {prefix:?} observed no correct node: {report}"
                        );
                    }
                }

                /// The target explores a scenario per case selector; every one
                /// of them is a regression case.
                #[test]
                fn selected_cases_hold_invariants() {
                    for case_selector in 0..8u16 {
                        let report = $run(input(
                            case_selector,
                            case_selector % 2 == 1,
                            ALL_FAULTS,
                            u8::try_from(case_selector % u16::from(MAX_REQUIRED_HEIGHTS))
                                .expect("fits")
                                + 1,
                            u32::from(case_selector % MAX_TERM_LENGTH as u16) + 1,
                            u8::try_from(case_selector).expect("fits"),
                        ));
                        println!("case {case_selector}: {report}");
                        assert!(
                            report.counts.correct_nodes > 0,
                            "case {case_selector} observed no correct node: {report}"
                        );
                    }
                }

                /// The twins driver never crashes a node.
                #[test]
                fn no_restarts_occur() {
                    assert_eq!(
                        measured(input(1, false, ALL_FAULTS, 2, 2, 3))
                            .counts
                            .restarts,
                        0
                    );
                }

                /// I6: a replayed input fails, or passes, identically.
                #[test]
                fn replay_is_reproducible() {
                    let first = $run(input(2, false, ALL_FAULTS, 2, 3, 11));
                    let second = $run(input(2, false, ALL_FAULTS, 2, 3, 11));
                    assert_eq!(first, second, "replaying an input changed what it measured");
                }
            }
        };
    }

    twins_suite!(
        standard,
        run_stateful_twins,
        TARGET,
        crate::stateful::marshal::Standard,
        "stateful-cert-mock-twins"
    );
    twins_suite!(
        coding,
        run_stateful_twins_coding,
        CODING_TARGET,
        crate::stateful::marshal::Coding,
        "stateful-cert-mock-twins-coding"
    );

    /// The correct nodes read their applied state back (I14) at every
    /// application, under either marshal. `any` and `current` record the oldest retained
    /// location at every application, so I9 checks each application of a
    /// correct node once: as many read-backs as I9 checks means every
    /// application was read back.
    #[test]
    fn the_applied_state_is_read_back() {
        let mut reports = Vec::new();
        #[cfg(feature = "stateful-cert-mock-twins")]
        reports.push(run_stateful_twins(input(0, false, ALL_FAULTS, 1, 1, 0)));
        #[cfg(feature = "stateful-cert-mock-twins-coding")]
        reports.push(run_stateful_twins_coding(input(
            0, false, ALL_FAULTS, 1, 1, 0,
        )));
        for report in reports {
            assert!(report.measured(), "{report}");
            let checks = report.counts.fold_checks.expect("any keeps keyed state");
            assert_eq!(checks, report.counts.retention_checks, "{report}");
            assert!(report.counts.fold_keys >= 9 * checks, "{report}");
        }
    }

    /// Every adapter class runs the twins scenario to its end.
    #[cfg(feature = "stateful-cert-mock-twins-db")]
    #[test]
    fn every_adapter_twins_smoke() {
        use crate::stateful::input::DatabaseKind;
        for database in DatabaseKind::ALL {
            run_stateful_twins_db(StatefulTwinsDbFuzzInput {
                database,
                twins: input(0, false, ALL_FAULTS, 2, 2, 5),
            });
        }
    }

    /// Every adapter class runs the twins scenario to its end over the coding
    /// marshal.
    #[cfg(feature = "stateful-cert-mock-twins-coding-db")]
    #[test]
    fn every_adapter_twins_coding_smoke() {
        use crate::stateful::input::DatabaseKind;
        for database in DatabaseKind::ALL {
            run_stateful_twins_coding_db(StatefulTwinsDbFuzzInput {
                database,
                twins: input(0, false, ALL_FAULTS, 2, 2, 5),
            });
        }
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(0, false, ALL_FAULTS, 1, 1, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }
}

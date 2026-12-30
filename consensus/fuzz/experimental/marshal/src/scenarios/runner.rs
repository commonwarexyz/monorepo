//! Three-phase driver: setup, scripted prefix, and fuzzing.
//!
//! Setup builds four validators on the deterministic runtime, optionally seeding
//! a node's archives before its marshal actor starts, and wraps each node's
//! resolver in an observing adapter. The prefix drives the honest core into a
//! source-defined state through the [`FuzzScenarioStandardHarness`] and verifies
//! the [`ScenarioHandoff`](super::environment::ScenarioHandoff) before any engine
//! starts. The fuzzing phase starts the engines from the handoff floor (honestly,
//! or with node 0 replaced by the full-channel adversary), heals the network at a
//! GST boundary, and checks recovery liveness and the marshal-layer safety
//! invariants selected by the handoff.

use super::{
    adversary,
    elector::ByzantineLeaderAtView,
    environment::Node,
    harness::{App, BufferSend, FuzzScenarioStandardHarness, HarnessNode, RecordingBuffer},
    input::{ConsensusMutation, MarshalScenarioPrefixInput},
    recording_resolver::{RecordingResolver, init_injectable},
    scenarios,
};
use crate::marshal::end_to_end::{
    app::{
        AlwaysAcceptBlockBuilderApp, ApplicationChoice, BlockContextRegistry, DeliveryReporter,
        FaultyConfig, NodeRole, ProgressHandle,
    },
    finalized_log::FinalizedLog,
    invariants::{self, CertificationAgreementInvariant, HeaderMismatchInvariant},
    trace_oracle::{self, TraceProfile},
    twins::{
        B, Ctx, ObservedMarshal, PublicKeyOf, SchemeOf,
        stack::{
            DEFAULT_MAX_PENDING_ACKS, DeferredMarshal, InlineMarshal, MarshalChoice,
            TwinsBlockBuilder, TwinsMarshal, genesis_block, register_engine_networks,
            setup_network, setup_validator, stall_state, start_engine_with_floor,
        },
    },
};
use commonware_consensus::{
    Handoff,
    simplex::{
        elector::RoundRobin,
        marshal::{
            Start,
            mocks::{
                application::Application,
                block::ready,
                harness::{BLOCKS_PER_EPOCH, LINK, NUM_VALIDATORS, PAGE_CACHE_SIZE, PAGE_SIZE},
            },
        },
        types::Artifact,
    },
    types::{TermLength, View},
};
use commonware_consensus_fuzz_core::{
    NetworkChannels, VIEWS_PER_SECTION,
    knobs::reject_override,
    progress::{self, HealMode, Phase, TargetPolicy},
    reach,
    simplex::Simplex,
    state_bounds,
    utils::{BaselineTopology, apply_partition, set_link},
};
use commonware_cryptography::{
    Digestible, Sha256, certificate::Verifier as _, sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{
    Clock, ReadOptions, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::journal::segmented::variable::{Config as JConfig, Journal};
use commonware_utils::{FuzzRng, NZUsize, probability};
use futures::future::{join_all, select_all};
use std::{
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

/// The scenario harness generic over the marshal wrapper `M`.
type Harness<P, M> = FuzzScenarioStandardHarness<P, M>;

/// Per-node marshal handles produced by setup, for the `M` marshal variant.
struct MarshalNode<P: Simplex, M: TwinsMarshal<P, App<P>>> {
    mailbox: super::environment::Mb<P>,
    application: Application<B<P>>,
    progress: ProgressHandle,
    builder: M::Wrapper,
    resolver: RecordingResolver<P>,
    sends: Arc<commonware_utils::sync::Mutex<Vec<BufferSend<P>>>>,
    subscriptions: Arc<AtomicUsize>,
    forwarding: Arc<std::sync::atomic::AtomicBool>,
}

/// Pre-GST fault window: an upper bound for how long faults act before the heal.
const FAULT_PHASE: Duration = Duration::from_secs(12);
/// Minimum pre-GST fault window: a lower bound so the heal never fires before the
/// adversary has had time to emit (the dissemination announce runs after a
/// sub-second delay, and the Simplex disrupter faults the first live views). This
/// keeps an adversarial run's fault phase non-empty even when honest progress
/// reaches the phase-1 ceiling immediately.
const MIN_FAULT_PHASE: Duration = Duration::from_secs(4);
/// Post-GST recovery budget.
const LIVENESS_WINDOW: Duration = Duration::from_secs(360);
/// Live views past the attack view the disrupter may fault.
const LIVE_FAULT_MARGIN: u64 = 5;
/// Single-epoch delivery ceiling (epoch-0 boundary).
const MAX_REQUIRED: u64 = BLOCKS_PER_EPOCH.get() - 1;

/// Degrade participant `victim_idx`'s links, mirroring the disrupter runner.
async fn apply_degraded_network<P: Simplex>(
    oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    victim_idx: usize,
) {
    let victim = &participants[victim_idx];
    let degraded = Link {
        latency: Duration::from_millis(50),
        jitter: Duration::from_millis(50),
        success_rate: probability!(0.6),
    };
    for (_, peer) in participants
        .iter()
        .enumerate()
        .filter(|(peer_idx, _)| *peer_idx != victim_idx)
    {
        set_link(oracle, victim.clone(), peer.clone(), degraded.clone())
            .await
            .unwrap();
        set_link(oracle, peer.clone(), victim.clone(), degraded.clone())
            .await
            .unwrap();
    }
}

/// Deferred-variant entry point.
pub fn fuzz_marshal_scenario_prefix_deferred<P: Simplex>(input: MarshalScenarioPrefixInput) {
    reject_override("fuzz_marshal_scenario_prefix_deferred");
    run::<P, DeferredMarshal>(input, MarshalChoice::Deferred);
}

/// Inline-variant entry point.
pub fn fuzz_marshal_scenario_prefix_inline<P: Simplex>(input: MarshalScenarioPrefixInput) {
    reject_override("fuzz_marshal_scenario_prefix_inline");
    run::<P, InlineMarshal>(input, MarshalChoice::Inline);
}

/// Run one scenario prefix and its fuzzing phase under the `M` marshal variant.
fn run<P: Simplex, M>(input: MarshalScenarioPrefixInput, marshal: MarshalChoice)
where
    M: TwinsMarshal<P, App<P>>,
{
    let rng = FuzzRng::new(input.raw_bytes.clone());
    let config = deterministic::Config::new().with_rng(rng);
    let _sizes = commonware_consensus_fuzz_core::sizes::arm(&input.raw_bytes);
    let byzantine = input.config.faults > 0;
    let trace_profile = TraceProfile {
        all_honest: !byzantine,
        single_epoch: true,
    };
    let executor = deterministic::Runner::new(config);

    trace_oracle::start(trace_profile, executor, |mut context| async move {
        // === SETUP ===
        let (participants, schemes) = P::setup(
            &mut context,
            commonware_consensus_fuzz_core::NAMESPACE,
            NUM_VALIDATORS,
        );
        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;

        let genesis = genesis_block::<P>(participants[0].clone());
        let genesis_commitment = genesis.digest();
        let block_contexts = BlockContextRegistry::<Ctx<P>>::default();
        block_contexts.record(genesis_commitment, genesis.context.clone());
        let stack_label: Arc<str> = "scenario".into();

        // Every honest marshal records its finalized-store writes here.
        let log = FinalizedLog::default();

        let mut nodes: Vec<Option<MarshalNode<P, M>>> = Vec::with_capacity(NUM_VALIDATORS as usize);
        let mut engine_channels: Vec<Option<NetworkChannels<PublicKeyOf<P>>>> =
            Vec::with_capacity(NUM_VALIDATORS as usize);
        for (idx, validator) in participants.iter().enumerate() {
            let validator_ctx = context.child("validator").with_attribute("index", idx);
            engine_channels.push(Some(
                register_engine_networks::<P>(&context, &oracle, validator.clone()).await,
            ));
            if byzantine && idx == Node::A.idx() {
                nodes.push(None);
                continue;
            }
            // The victim's P2P resolver is built around a handler pair the
            // runner holds, so the prefix can inject the source's armed
            // delivery while the real fetch, deliver, and serve paths stay
            // live for the fuzzing phase.
            let (resolver_override, injection_handler) = if idx == Node::B.idx() {
                let injectable_ctx = validator_ctx.child("injectable");
                let (pair, handler) =
                    init_injectable::<P>(&injectable_ctx, &oracle, validator.clone()).await;
                (Some(pair), Some(handler))
            } else {
                (None, None)
            };
            let mut validator_state = setup_validator::<P>(
                validator_ctx.child("marshal"),
                &mut oracle,
                validator.clone(),
                commonware_cryptography::certificate::ConstantProvider::new(schemes[idx].clone()),
                Start::Genesis(ready(genesis.clone())),
                resolver_override,
                DEFAULT_MAX_PENDING_ACKS,
                None,
                &log,
            )
            .await;
            let progress = ProgressHandle::new();
            let application = AlwaysAcceptBlockBuilderApp::<Ctx<P>, SchemeOf<P>>::new(
                NodeRole::Honest,
                Handoff::Wait,
                None,
            )
            .with_block_contexts(block_contexts.clone())
            .with_reporter(
                DeliveryReporter::new(
                    idx,
                    validator_state.application.clone(),
                    None,
                    stack_label.clone(),
                )
                .with_progress(progress.clone()),
            );
            let builder = <M as TwinsMarshal<P, _>>::create(
                marshal,
                &validator_ctx,
                application.clone(),
                validator_state.mailbox.clone(),
            );
            // Wrap the real resolver so the prefix can observe exact fetches
            // (and inject deliveries on the victim), and the real broadcast
            // buffer so it can observe dispatched blocks and local waits.
            let (resolver_rx, real_resolver) = validator_state.take_resolver();
            let resolver = match injection_handler {
                Some(handler) => RecordingResolver::<P>::injectable(handler, real_resolver),
                None => RecordingResolver::<P>::observing(real_resolver),
            };
            let sends = Arc::new(commonware_utils::sync::Mutex::new(Vec::new()));
            let subscriptions = Arc::new(AtomicUsize::new(0));
            // Recording-only during the prefix; the runner enables forwarding
            // before the engines start.
            let forwarding = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let buffer = RecordingBuffer::<P>::new(
                validator_state.buffer.clone(),
                sends.clone(),
                forwarding.clone(),
                subscriptions.clone(),
            );
            validator_state.start_with_buffer(application, (resolver_rx, resolver.clone()), buffer);
            nodes.push(Some(MarshalNode {
                mailbox: validator_state.mailbox.clone(),
                application: validator_state.application.clone(),
                progress,
                builder,
                resolver,
                sends,
                subscriptions,
                forwarding,
            }));
        }

        // === PREFIX ===
        let harness_nodes: Vec<Option<HarnessNode<P, M>>> = nodes
            .iter()
            .map(|node| {
                node.as_ref().map(|node| HarnessNode {
                    mailbox: node.mailbox.clone(),
                    wrapper: node.builder.clone(),
                    resolver: node.resolver.clone(),
                    application: node.application.clone(),
                    sends: node.sends.clone(),
                    subscriptions: node.subscriptions.clone(),
                })
            })
            .collect();
        let mut harness = Harness::<P, M>::new(
            context.child("prefix"),
            participants.clone(),
            schemes.clone(),
            genesis,
            harness_nodes,
            marshal,
        );
        let handoff = scenarios::drive::<P, M>(input.scenario, &mut harness).await;
        harness.finish(&handoff).await;

        // The prefix is validated; enable broadcast forwarding so the fuzzing
        // phase disseminates blocks normally (the prefix buffer was recording-only).
        for node in nodes.iter().flatten() {
            node.forwarding
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }

        // Seed the recovered-journal artifacts into every honest engine's voter
        // journal (partition `scenario-{idx}`) before `Engine::new`: startup
        // replay installs the recovered proposal ahead of the live loop and
        // re-drives its certification, the Simplex recovery path this feature
        // composes with.
        if !handoff.engine_journal.is_empty() {
            for idx in 0..NUM_VALIDATORS as usize {
                if nodes[idx].is_none() {
                    continue;
                }
                let mut replay = Journal::<_, Artifact<SchemeOf<P>, Sha256Digest>>::init(
                    context.child("journal_seed").with_attribute("index", idx),
                    JConfig {
                        partition: format!("scenario-{idx}"),
                        compression: None,
                        codec_config: schemes[idx].certificate_codec_config(),
                        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                        write_buffer: NZUsize!(1024 * 1024),
                        replay_buffer: NZUsize!(1024 * 1024),
                    },
                    ReadOptions::DONT_CACHE,
                )
                .await
                .expect("failed to initialize seeded voter journal");
                while let Some(artifact) = replay.next().await {
                    artifact.expect("failed to replay seeded voter journal");
                }
                let mut journal = replay
                    .finish()
                    .expect("failed to replay seeded voter journal");
                for notarization in &handoff.engine_journal {
                    let view = notarization.round().view();
                    // The engines read this journal with the run's section size.
                    let section = view.get()
                        / commonware_consensus_fuzz_core::sizes::views_per_section(
                            VIEWS_PER_SECTION,
                        );
                    let artifact = Artifact::Notarization(notarization.clone());
                    (journal, _, _) = journal
                        .append(section, &artifact)
                        .await
                        .expect("failed to append seeded voter artifact");
                    journal = journal
                        .sync(section)
                        .await
                        .expect("failed to sync seeded voter journal");
                }
                let _ = journal;
            }
        }

        let floor = handoff.engine_floor.clone();
        // The adversary extends the recovered state: its attack block's parent
        // is the anchor digest at the view and height directly below the attack
        // (the engine floor when nothing is recovered above it; the handoff
        // assertions pin this correspondence).
        let anchor_parent_digest = handoff.attack_anchor.digest;
        let anchor_parent_view = View::new(handoff.attack_anchor.view.get().saturating_sub(1));
        let anchor_parent_height = handoff.attack_anchor.height.get().saturating_sub(1);
        let attack_view = handoff.attack_anchor.view;
        let attack_height = handoff.attack_anchor.height;

        // === FUZZING PHASE ===
        // Install the complete pre-heal topology before releasing any engine or
        // disrupter, so none can emit into a partially-installed network. The
        // marshals (already running since setup) may backfill over the new links;
        // that is the intended post-handoff fuzzing behaviour, and the handoff
        // assertions above already validated the engine-free prefix state.
        apply_partition(
            &oracle,
            &participants,
            input.partition.set_partition(),
            &LINK,
        )
        .await;
        if input.degraded_network {
            apply_degraded_network::<P>(&oracle, &participants, input.degraded_victim).await;
        }

        // Every engine below is an honest node's: the adversary runs none.
        let finalized = invariants::HonestFinalizations::default();
        let certification_agreement =
            CertificationAgreementInvariant::new(stack_label.clone(), marshal, TermLength::ONE);
        // Every honest application accepts every block.
        let accepting = FaultyConfig::new(&mut FuzzRng::new(Vec::new()), 0, TermLength::ONE);
        let probe_input: Arc<str> = format!("{input:?}").into();
        // The header check of every honest node.
        let mut header_mismatches = Vec::new();
        for (idx, validator) in participants.iter().enumerate() {
            let channels = engine_channels[idx].take().expect("engine channels");
            if byzantine && idx == Node::A.idx() {
                let (vote, certificate, resolver) = channels;
                let dissemination_ctx = context.child("adversary").child("dissemination");
                adversary::start_dissemination_disrupter::<P>(
                    &dissemination_ctx,
                    &oracle,
                    validator.clone(),
                    schemes[idx].clone(),
                    schemes.clone(),
                    participants.clone(),
                    anchor_parent_digest,
                    anchor_parent_view,
                    attack_view,
                    attack_height,
                    vote.0.clone(),
                    input.fault_plan,
                )
                .await;
                if matches!(input.fault_plan.consensus, ConsensusMutation::Corrupt) {
                    let span = input.required_containers.max(1);
                    adversary::start_simplex_disrupter::<P>(
                        context.child("adversary").child("disrupter"),
                        schemes[idx].clone(),
                        input.fault_rounds,
                        input.fault_rounds_bound,
                        attack_view.get() + 1,
                        attack_view.get() + span + LIVE_FAULT_MARGIN,
                        input.required_containers,
                        vote,
                        certificate,
                        resolver,
                    );
                }
                continue;
            }
            let node = nodes[idx].as_ref().expect("honest node has a marshal");
            let (vote, certificate, resolver) = channels;
            let validator_ctx = context.child("validator").with_attribute("index", idx);
            let partition = format!("scenario-{idx}");
            let header_mismatch = HeaderMismatchInvariant::<P, FaultyConfig>::new(
                ApplicationChoice::AlwaysAccept,
                accepting,
                <App<P> as TwinsBlockBuilder<P>>::rejects,
                block_contexts.clone(),
                marshal,
                stack_label.clone(),
            );
            header_mismatches.push(header_mismatch.clone());
            let observed = ObservedMarshal {
                validator: idx,
                probe_input: probe_input.clone(),
                context: Arc::new(commonware_utils::sync::Mutex::new(
                    validator_ctx.child("automaton_invariants"),
                )),
                inner: node.builder.clone(),
                certification_agreement: certification_agreement.clone(),
                header_mismatch,
                verified: None,
                refused_blocks: None,
            };
            if byzantine {
                start_engine_with_floor::<P, _, _, _>(
                    validator_ctx,
                    &oracle,
                    validator.clone(),
                    schemes[idx].clone(),
                    ByzantineLeaderAtView { attack_view },
                    observed,
                    node.builder.clone(),
                    invariants::FinalizationTap::new(node.builder.clone(), finalized.clone()),
                    floor.clone(),
                    partition,
                    input.forwarding,
                    vote,
                    certificate,
                    resolver,
                );
            } else {
                start_engine_with_floor::<P, _, _, _>(
                    validator_ctx,
                    &oracle,
                    validator.clone(),
                    schemes[idx].clone(),
                    RoundRobin::<Sha256>::default(),
                    observed,
                    node.builder.clone(),
                    invariants::FinalizationTap::new(node.builder.clone(), finalized.clone()),
                    floor.clone(),
                    partition,
                    input.forwarding,
                    vote,
                    certificate,
                    resolver,
                );
            }
        }

        let honest_apps: Vec<(usize, Application<B<P>>)> = nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, node)| node.as_ref().map(|node| (idx, node.application.clone())))
            .collect();
        let honest_progress: Vec<(usize, ProgressHandle)> = nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, node)| node.as_ref().map(|node| (idx, node.progress.clone())))
            .collect();

        // Liveness phase 1: let pre-GST faults act until the fastest honest node
        // advances the requested run depth past the floor, or the window elapses.
        let phase1_ceiling =
            (anchor_parent_height + input.required_containers).min(MAX_REQUIRED.saturating_sub(1));
        let phase1_watchers: Vec<_> = honest_progress
            .iter()
            .map(|(_, progress)| {
                let (mut latest, mut updates) = progress.subscribe();
                Box::pin(async move {
                    while latest < phase1_ceiling {
                        match updates.recv().await {
                            Some(height) => latest = height,
                            None => break,
                        }
                    }
                })
            })
            .collect();
        // The heal must not fire before the adversary has had time to act. When
        // the honest nodes already sit at (or race to) the phase-1 ceiling before
        // the adversary emits (for example a restart scenario whose floor already
        // sits at the ceiling, or a disrupter whose faults land a few views ahead),
        // the ceiling watchers alone would heal a zero-length fault phase. Requiring
        // a minimum pre-heal window ensures the dissemination announce and the
        // Simplex disrupter's live-view faults are exercised before the heal.
        let min_fault_phase = if byzantine {
            MIN_FAULT_PHASE
        } else {
            Duration::ZERO
        };
        select! {
            _ = async {
                futures::future::join(
                    select_all(phase1_watchers),
                    context.sleep(min_fault_phase),
                )
                .await;
            } => {},
            _ = context.sleep(FAULT_PHASE) => {},
        }

        // Heal unconditionally (no slow links here), then capture each honest
        // node's baseline.
        let baseline = BaselineTopology::full_mesh(participants.len(), &LINK);
        progress::heal(&oracle, &participants, &baseline, HealMode::Progress).await;
        let baselines: Vec<(usize, u64, _)> = honest_progress
            .iter()
            .map(|(idx, progress)| {
                let (baseline, updates) = progress.subscribe();
                (*idx, baseline, updates)
            })
            .collect();

        // Liveness phase 2: every honest node with epoch headroom must make fresh
        // post-GST progress; nodes already at the epoch ceiling are excluded.
        let (measurable, at_ceiling): (Vec<_>, Vec<_>) = baselines
            .into_iter()
            .partition(|(_, baseline, _)| *baseline < MAX_REQUIRED);
        if measurable.is_empty() {
            // The check is skipped, never silently: count the run as
            // unmeasured and report the reason on stderr so an ordinary
            // `#[test]` run surfaces it.
            reach::record(reach::labels::oracle::LIVENESS_UNMEASURED);
            let skipped: Vec<(usize, u64)> = at_ceiling
                .iter()
                .map(|(idx, baseline, _)| (*idx, *baseline))
                .collect();
            if cfg!(not(fuzzing)) {
                eprintln!(
                    "scenario liveness skipped: scenario={:?} marshal={marshal} \
                     byzantine={byzantine} skipped={skipped:?} reason=\"every honest node \
                     already at the single-epoch delivery ceiling ({MAX_REQUIRED})\"",
                    input.scenario,
                );
            }
        } else {
            let (nodes, heights): (Vec<usize>, Vec<u64>) = measurable
                .iter()
                .map(|(idx, baseline, _)| (*idx, *baseline))
                .unzip();
            #[allow(unused_mut, reason = "a test seam raises targets")]
            let mut watches = progress::watch(
                &nodes,
                &heights,
                TargetPolicy::AdvanceAtLeast {
                    required: 0,
                    cap: Some(MAX_REQUIRED),
                },
            );
            #[cfg(test)]
            if tests::STALL.get() {
                for watch in &mut watches {
                    watch.target = u64::MAX;
                }
            }
            let failure = format!(
                "scenario {:?} made no fresh post-GST progress",
                input.scenario
            );
            let phase = Phase {
                failure: &failure,
                name: "post-gst",
                since: context.current(),
                window: LIVENESS_WINDOW,
                mode: HealMode::Progress,
            };
            let watchers: Vec<_> = measurable
                .into_iter()
                .map(|(_, baseline, mut updates)| {
                    let target = baseline + 1;
                    Box::pin(async move {
                        #[cfg(test)]
                        if tests::STALL.get() {
                            std::future::pending::<()>().await;
                        }
                        let mut latest = baseline;
                        while latest < target {
                            match updates.recv().await {
                                Some(height) => latest = height,
                                None => return false,
                            }
                        }
                        true
                    })
                })
                .collect();
            let reached = select! {
                results = join_all(watchers) => results.iter().all(|reached| *reached),
                _ = context.sleep(LIVENESS_WINDOW) => false,
            };
            let passed = progress::conclude(
                &phase,
                &watches,
                reached,
                |node| {
                    honest_progress
                        .iter()
                        .find(|(idx, _)| *idx == node)
                        .map_or(0, |(_, progress)| progress.latest())
                },
                |_| {
                    Some(stall_state(
                        &context,
                        &honest_apps,
                        state_bounds::Node::index,
                        &stack_label,
                    ))
                },
            );
            if passed {
                reach::record(reach::labels::oracle::LIVENESS_CHECKED);
            }
        }

        // === SAFETY (marshal-layer invariants; last observation point) ===
        // I6: after the unconditional heal restores every link losslessly, no
        // honest node may blocklist an honest peer. Pairs touching the byzantine
        // node (index 0, adversarial mode only) are exempt, since blocklisting a
        // poison-serving adversary is correct.
        let byzantine_key = byzantine.then(|| participants[Node::A.idx()].clone());
        let blocked = oracle.blocked().await.expect("blocklist query failed");
        for (blocker, blocked_peer) in &blocked {
            let touches_byzantine = byzantine_key
                .as_ref()
                .is_some_and(|adversary| blocker == adversary || blocked_peer == adversary);
            assert!(
                touches_byzantine,
                "I6 violated: honest node blocklisted an honest peer at the measurement point: \
                 {blocker} -> {blocked_peer}; scenario={:?}",
                input.scenario,
            );
        }

        let floor_height = handoff
            .expectation
            .all_floor_rooted
            .unwrap_or(commonware_consensus::types::Height::zero());
        invariants::check_all_blocks(
            &honest_apps,
            genesis_commitment,
            floor_height,
            &[],
            &|_| false,
            Some(&stack_label),
        );
        invariants::check_finalized_delivery(&honest_apps, &finalized, &log, &stack_label);
        if !byzantine {
            invariants::check_block_contexts_registered(&header_mismatches);
        }

        // The checks are not vacuous: report how many nodes were checked and
        // how many blocks were delivered at the measurement point, and require
        // both counts to be nonzero. The report goes to stderr so an ordinary
        // `#[test]` run surfaces it, and names the marshal variant so it is
        // identifiable per configuration; fuzz runs stay silent.
        let nodes_checked = honest_apps.len();
        let blocks_delivered: usize = honest_apps
            .iter()
            .map(|(_, app)| app.delivered().len())
            .sum();
        if cfg!(not(fuzzing)) {
            eprintln!(
                "scenario measurement point: scenario={:?} marshal={marshal} \
                 byzantine={byzantine} nodes_checked={nodes_checked} \
                 blocks_delivered={blocks_delivered}",
                input.scenario,
            );
        }
        assert!(
            nodes_checked > 0,
            "measurement vacuous: no honest node was checked; scenario={:?}",
            input.scenario,
        );
        assert!(
            blocks_delivered > 0,
            "measurement vacuous: no block was delivered at the measurement point; \
             scenario={:?} nodes_checked={nodes_checked}",
            input.scenario,
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        assert_adversary_acted, assert_adversary_silent,
        scenarios::input::{BackfillFault, BlockFault, ConsensusMutation, FaultPlan, ScenarioKind},
    };
    use commonware_consensus::simplex::ForwardPolicy;
    use commonware_consensus_fuzz_core::{
        Configuration, N4F0C4, N4F1C3, SimplexCertificateMock,
        clog::{self, Clog, ClogPlan, Clogged, Dir},
        utils::Partition,
    };
    use commonware_macros::test_group;

    thread_local! {
        /// Whether the post-GST targets of a run on this thread are unreachable:
        /// its watchers never end and every watched target is `u64::MAX`.
        pub(super) static STALL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn input(scenario: ScenarioKind, config: Configuration) -> MarshalScenarioPrefixInput {
        MarshalScenarioPrefixInput {
            raw_bytes: vec![1u8; 64],
            scenario,
            config,
            fault_plan: FaultPlan {
                block_fault: BlockFault::Partition,
                backfill: BackfillFault::Poison,
                consensus: ConsensusMutation::Corrupt,
            },
            // A schedule the fuzzer produces: the input decoder allows at most
            // `fault_rounds_bound / FAULT_INJECTION_RATIO` (six) fault rounds for
            // this bound. The disrupter acts only while its observed view is one
            // of its faulty views, sampled from the live window of
            // `required_containers + LIVE_FAULT_MARGIN` views above the attack
            // view. Six faulty views among those 35 put at least one in the 30
            // the run reaches, whatever the runtime's random stream draws.
            fault_rounds: 6,
            fault_rounds_bound: 30,
            required_containers: 30,
            degraded_network: false,
            degraded_victim: NUM_VALIDATORS as usize - 1,
            partition: Partition::Connected,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    /// Run one scenario configuration under one Standard variant. In the
    /// adversarial configuration the Simplex disrupter must act and the
    /// dissemination disrupter must both announce and gossip; nothing may act
    /// in the honest one. The run records its post-GST measurement once, as
    /// checked or as unmeasured.
    fn run_one(scenario: ScenarioKind, config: Configuration, marshal: MarshalChoice) {
        let input = input(scenario, config);
        reach::reset();
        let run = || match marshal {
            MarshalChoice::Deferred => {
                fuzz_marshal_scenario_prefix_deferred::<SimplexCertificateMock>(input)
            }
            MarshalChoice::Inline => {
                fuzz_marshal_scenario_prefix_inline::<SimplexCertificateMock>(input)
            }
        };
        if config.faults > 0 {
            assert_adversary_acted(
                &[
                    commonware_consensus_fuzz_core::disrupter::ACTOR,
                    adversary::ANNOUNCE_ACTOR,
                    adversary::GOSSIP_ACTOR,
                ],
                run,
            );
        } else {
            assert_adversary_silent(run);
        }
        assert_eq!(
            reach::count(reach::labels::oracle::LIVENESS_CHECKED)
                + reach::count(reach::labels::oracle::LIVENESS_UNMEASURED),
            1,
            "{:?}",
            reach::snapshot()
        );
    }

    // One `#[test]` per configuration (scenario x mode x variant), so a failure
    // in one variant cannot mask the other variant's result.
    macro_rules! scenario_smoke {
        ($module:ident, $kind:ident) => {
            mod $module {
                use super::*;

                #[test]
                fn honest_deferred() {
                    run_one(ScenarioKind::$kind, N4F0C4, MarshalChoice::Deferred);
                }
                #[test]
                fn honest_inline() {
                    run_one(ScenarioKind::$kind, N4F0C4, MarshalChoice::Inline);
                }
                #[test]
                fn adversarial_deferred() {
                    run_one(ScenarioKind::$kind, N4F1C3, MarshalChoice::Deferred);
                }
                #[test]
                fn adversarial_inline() {
                    run_one(ScenarioKind::$kind, N4F1C3, MarshalChoice::Inline);
                }
            }
        };
    }

    /// The height-lie scenario binds its verify verdict to the marshal
    /// variant the harness reports. Planted: each wrapper runs under the other
    /// variant's name, and the prefix fails with that variant's assertion.
    #[test]
    fn the_height_lie_verdicts_bind_the_marshal_variant() {
        let failure = |run: fn(MarshalScenarioPrefixInput)| {
            let input = input(
                ScenarioKind::StandardVerifyHeightLieParentFetchIsRoundBound,
                N4F0C4,
            );
            let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(input)))
                .expect_err("a wrapper under the other variant's name fails the prefix");
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|text| (*text).to_string())
                })
                .unwrap_or_default()
        };
        let message = failure(|input| {
            run::<SimplexCertificateMock, DeferredMarshal>(input, MarshalChoice::Inline);
        });
        assert!(
            message.contains("inline verify must reject non-contiguous ancestry"),
            "{message}"
        );
        let message = failure(|input| {
            run::<SimplexCertificateMock, InlineMarshal>(input, MarshalChoice::Deferred);
        });
        assert!(
            message.contains("deferred verify must pass optimistically"),
            "{message}"
        );
    }

    /// The adversarial missing-candidate scenario with honest node D clogged in both
    /// directions from 1 s to the end of the clog window, through the prefix: the
    /// run passes, and the release at the heal ends the hold before the clog's end.
    #[test]
    fn clogged_scenario_run_passes() {
        const END: Duration = Duration::from_secs(30);
        let clogged = Clogged {
            inner: input(
                ScenarioKind::StandardCertifyMissingCandidateFetchesByRound,
                N4F1C3,
            ),
            plan: ClogPlan::new(vec![Clog {
                node: 3,
                dir: Dir::Both,
                start: Duration::from_secs(1),
                length: END - Duration::from_secs(1),
            }]),
        };
        clogged.run(|input| {
            fuzz_marshal_scenario_prefix_deferred::<SimplexCertificateMock>(input);
            assert!(clog::clogged_run());
        });
        let log = clog::log();
        let calls: Vec<_> = log
            .iter()
            .map(|(_, node, send, receive)| (*node, *send, *receive))
            .collect();
        assert_eq!(calls, vec![(3, true, true), (3, false, false)]);
        assert!(clog::held_messages() > 0);
        assert!(log[1].0 < END, "lifted at the clog's end: {log:?}");
    }

    /// A scenario run whose honest nodes make no fresh post-GST progress fails
    /// with the named failure: each watched node, the heights it has not
    /// acknowledged, and its voter's current view, read from the engine's index
    /// label.
    #[test_group("slow")]
    #[test]
    fn a_post_gst_stall_names_each_node_and_its_view() {
        let mut input = input(
            ScenarioKind::StandardCertifyMissingCandidateFetchesByRound,
            N4F0C4,
        );
        input.required_containers = 5;
        STALL.set(true);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fuzz_marshal_scenario_prefix_deferred::<SimplexCertificateMock>(input)
        }));
        STALL.set(false);
        let payload = result.expect_err("a scenario without post-GST progress must panic");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with(
                "scenario StandardCertifyMissingCandidateFetchesByRound made no fresh \
                 post-GST progress within "
            ),
            "{message}"
        );
        assert!(message.contains(": phase=post-gst;"), "{message}");
        for node in 0..4 {
            assert!(
                message.contains(&format!(" node{node}={{baseline=")),
                "{message}"
            );
        }
        assert!(
            message.contains(" target=18446744073709551615 current="),
            "{message}"
        );
        assert!(message.contains(" pending_acks={node0="), "{message}");
        assert!(message.contains(" current_view={node0="), "{message}");
        assert!(!message.contains("=?"), "{message}");
        assert!(message.contains(" stack={"), "{message}");
    }

    /// Planted-fault control of the honest-profile block-context check on the
    /// scenario runner: a refused certification whose block has no registered
    /// context fails an honest run.
    #[test]
    fn an_unregistered_refused_block_fails_the_honest_run() {
        let input = input(
            ScenarioKind::StandardCertifyFirstBlockFetchesGenesisParent,
            N4F0C4,
        );
        let _planted = crate::marshal::end_to_end::invariants::seams::plant_unregistered_refusal();
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fuzz_marshal_scenario_prefix_deferred::<SimplexCertificateMock>(input)
        }))
        .expect_err("the planted refusal fails the run");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message
                .starts_with(crate::marshal::end_to_end::invariants::UNREGISTERED_BLOCK_CONTEXTS),
            "{message}"
        );
    }

    scenario_smoke!(
        missing_candidate,
        StandardCertifyMissingCandidateFetchesByRound
    );
    scenario_smoke!(
        first_block_genesis_parent,
        StandardCertifyFirstBlockFetchesGenesisParent
    );
    scenario_smoke!(
        height_lie_parent_fetch,
        StandardVerifyHeightLieParentFetchIsRoundBound
    );
    scenario_smoke!(
        certify_bumps_notarized_fetch,
        StandardCertifyBumpsNotarizedFetchForPendingVerify
    );
    scenario_smoke!(
        verify_missing_candidate_waits,
        StandardVerifyMissingCandidateWaitsWithoutFetching
    );
    scenario_smoke!(
        get_block_by_height_and_latest,
        StandardGetBlockByHeightAndLatest
    );
}

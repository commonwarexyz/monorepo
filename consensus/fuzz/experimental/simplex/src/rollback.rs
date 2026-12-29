//! Rollback runs of four to seven honest Simplex validators
//! (`exp_simplex_cert_mock_rollback`).
//!
//! Four to seven honest validators run on a connected, loss-free network. The
//! armed [`RollbackPlan`] names the leader `L` of a target view `v`, a peer `P`
//! and the others, every validator but `L` and `P` ([`rollback`]), and the run
//! goes:
//!
//! 1. When a node reaches `v - 2` (a certificate for it or a later view, or a
//!    nullification that covers it: [`rollback::reached`]), `L`'s messages to
//!    the others are held or cut, and with the plan `P` and the others are kept
//!    apart ([`Controller::stage`]).
//! 2. When `L` has voted for its proposal for `v`, or [`STAGE_DEADLINE`] passes,
//!    and after the plan's stage delay, `L` crashes or is kept apart from every
//!    peer, and `P` meets the others again ([`Controller::supersede`]).
//! 3. Phase `rollback-supersede`: `P` and the others must finalize a view above
//!    `v` within the post-GST window (`post_gst_window`).
//! 4. After the plan's downtime, a crashed `L` restarts on its storage, its
//!    journal judged as in every durable restart, and every pair opens
//!    ([`Controller::rejoin`]): the others receive what `L` sent them.
//! 5. Phase `rollback-rejoin`: all validators must finalize one above the
//!    highest view any of them had finalized ([`TargetPolicy::AdvanceGlobalMax`])
//!    within the same window.
//!
//! A phase that misses its window panics with each watched node's state and the
//! plan. The run then checks the Chaos safety suite over all engines and
//! that no validator blocked another, and records in [`rollback::report`] what
//! the nodes saw of `L`'s proposal before the rejoin.

use crate::{
    NO_PROGRESS,
    chaos::{
        runner::{
            CHAOS_FINISH_SETTLE, ChaosReporter, ChaosValidator, check_safety, restart_durable,
        },
        watch::Checker,
    },
    join_finalizers,
    mallory::lifecycle,
    post_gst_window, spawn_finalizers, with_fault_summary,
};
use arbitrary::{Arbitrary as _, Unstructured};
use commonware_consensus::{
    simplex::{ForwardPolicy, mocks::relay},
    types::{Epoch, TermLength, View},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, EPOCH, FUZZ_LOG_ENV, FuzzInput, MAX_TERM_LENGTH, Mode,
    PublicKeyOf, ReporterWiring, build_validator_with_reporter, default_link,
    draw_lookahead_and_handoff, fault_log, fuzz_mailbox_size,
    knobs::reject_override,
    print_fuzz_input,
    progress::{self, HealMode, Phase, TargetPolicy},
    rollback::{self, Controller, Roles, RollbackInput, RollbackPlan, Sighting},
    run_digest::RecordedRunner as _,
    setup_network,
    simplex::Simplex,
    utils::Partition,
    yielding_sync,
};
use commonware_runtime::{Clock as _, Supervisor as _, deterministic};
use commonware_utils::FuzzRng;
use rand::RngExt as _;
use std::{
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Engine leader timeout; the value the durable restart uses.
pub const LEADER_TIMEOUT: Duration = Duration::from_secs(1);
/// Engine certification timeout; the value the durable restart uses.
pub const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the run waits for `L`'s vote for its proposal once the stage
/// starts. A run whose `L` has not voted by then goes on, and is vacuous.
pub const STAGE_DEADLINE: Duration = Duration::from_secs(10);
/// How often the run reads the reporters while it waits for the trigger or for
/// `L`'s vote.
const POLL: Duration = Duration::from_millis(1);

/// The Chaos runner's input ([`FuzzInput`]) and the plan of a rollback input.
///
/// The base stream gives the term length, the forwarding policy, the mailbox
/// size, the reporter wiring, the seed of the runtime's tape, the lookahead
/// and handoff ([`draw_lookahead_and_handoff`]) and last the committee
/// (`draw_committee`): four honest validators
/// ([`N4F0C4`](commonware_consensus_fuzz_core::N4F0C4)) for the
/// empty input, otherwise four to seven. The rest is fixed: a connected network
/// without degraded links, every validator certifies and no block is withheld.
/// The rollback stream gives the plan, of the committee's size.
pub fn decode(input: &RollbackInput) -> (FuzzInput, RollbackPlan) {
    let mut base = input.base();
    let mut run =
        FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).expect("the empty input decodes");
    run.partition = Partition::Connected;
    run.degraded_network = false;
    run.certify = CertifyChoice::Always;
    run.block_filter = BlockFilterChoice::None;
    run.slow_certifiers = false;
    run.term_length = TermLength::new(
        NonZeroU32::new(base.random_range(1..=MAX_TERM_LENGTH)).expect("at least one view"),
    );
    run.forwarding = match base.random_range(0..3u8) {
        0 => ForwardPolicy::Disabled,
        1 => ForwardPolicy::SilentVoters,
        _ => ForwardPolicy::SilentLeader,
    };
    let knobs = base.random_range(0..=u64::MAX).to_le_bytes();
    run.mailbox_size =
        fuzz_mailbox_size(&mut Unstructured::new(&knobs[..4])).expect("a short input decodes");
    run.reporting = ReporterWiring::arbitrary(&mut Unstructured::new(&knobs[4..]))
        .expect("a short input decodes");
    run.raw_bytes = base.random_range(0..=u64::MAX).to_le_bytes().to_vec();
    (run.optimistic_views, run.handoff) = draw_lookahead_and_handoff(&mut base, run.term_length);
    run.configuration = crate::draw_committee(input.bytes(), &mut base);
    let nodes = run.configuration.n as usize;
    // This decoder draws neither the size gate nor a degraded victim: every
    // run may arm the fuzzed sizes, and the victim is the last node.
    run.sizes_enable = true;
    run.degraded_victim = nodes - 1;
    let plan = RollbackPlan::draw_for(&mut input.rollback(), nodes);
    (run, plan)
}

/// Fuzz entry of `exp_simplex_cert_mock_rollback`: runs the input of [`decode`]
/// with its plan armed and the fault summary armed (printed on a panic). With
/// `CONSENSUS_FUZZ_LOG` set it prints the input and the plan first.
pub fn fuzz<P: Simplex>(input: RollbackInput) {
    reject_override("rollback::fuzz");
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let (run, plan) = decode(&input);
    print_fuzz_input::<P>(Mode::Chaos, &run);
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("rollback plan: {plan}");
    }
    rollback::run(plan, || {
        with_fault_summary(|| {
            run_once::<P>(run);
        });
    });
}

/// Whether `reporter` holds a notarize vote of `signer` for `view`.
pub(crate) fn voted<P: Simplex>(
    reporter: &ChaosReporter<P>,
    view: View,
    signer: &PublicKeyOf<P>,
) -> bool {
    reporter
        .inner()
        .notarizes
        .lock()
        .get(&view)
        .is_some_and(|payloads| payloads.values().any(|signers| signers.contains(signer)))
}

/// Whether `reporter` has reached `trigger` in terms of `term_length`
/// ([`rollback::reached`]).
pub(crate) fn reached<P: Simplex>(
    reporter: &ChaosReporter<P>,
    trigger: View,
    term_length: TermLength,
) -> bool {
    let reporter = reporter.inner();
    let notarizations = reporter.notarizations.lock();
    let finalizations = reporter.finalizations.lock();
    let nullifications = reporter.nullifications.lock();
    rollback::reached(
        trigger,
        term_length,
        notarizations.keys().chain(finalizations.keys()).copied(),
        nullifications.keys().copied(),
    )
}

/// The highest view `reporter` reported a finalization for; 0 for none.
pub(crate) fn finalized<P: Simplex>(reporter: &ChaosReporter<P>) -> u64 {
    reporter
        .inner()
        .finalizations
        .lock()
        .keys()
        .max()
        .map_or(0, |view| view.get())
}

/// What the nodes of `roles` saw of `L`'s proposal for `view`.
pub(crate) fn sighting<P: Simplex>(
    reporters: &[ChaosReporter<P>],
    participants: &[PublicKeyOf<P>],
    view: View,
    roles: &Roles,
) -> Sighting {
    let leader = &participants[roles.leader];
    Sighting {
        proposed: voted::<P>(&reporters[roles.leader], view, leader),
        peer_saw: voted::<P>(&reporters[roles.peer], view, leader),
        others_saw: roles
            .others()
            .iter()
            .any(|other| voted::<P>(&reporters[*other], view, leader)),
        notarized: reporters
            .iter()
            .any(|reporter| reporter.inner().notarizations.lock().contains_key(&view)),
        nullified: roles.others().iter().any(|other| {
            reporters[*other]
                .inner()
                .nullifications
                .lock()
                .contains_key(&view)
        }),
    }
}

/// Waits until `done` holds, reading it every [`POLL`], and returns whether it
/// held by `deadline`.
pub(crate) async fn poll_until(
    context: &deterministic::Context,
    deadline: SystemTime,
    mut done: impl FnMut() -> bool,
) -> bool {
    loop {
        if done() {
            return true;
        }
        if context.current() >= deadline {
            return false;
        }
        context.sleep(POLL).await;
    }
}

/// Runs `input` with the armed plan (see the module docs) and returns the
/// runtime's auditor state at the end.
///
/// The runtime times out [`progress::DEADLINE_MARGIN`] after the longest a
/// passing run takes: the trigger wait and both phases, each at most the
/// window, the stage deadline, the plan's stage delay and downtime, and the
/// settle before the checks. A phase that misses its window fails first.
///
/// # Panics
///
/// Panics without an armed plan, when a phase misses its window, when the
/// safety suite fails, or when a validator blocked another.
pub(crate) fn run_once<P: Simplex>(input: FuzzInput) -> String {
    let plan = rollback::armed().expect("a rollback plan is armed");
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let term_length = P::effective_term_length(input.term_length);
    let lookahead = input.optimistic_views;
    let window = post_gst_window(rollback::target_view(&plan, term_length, lookahead).get() + 1);
    let budget = window * 3 + STAGE_DEADLINE + plan.stage_delay + plan.down + CHAOS_FINISH_SETTLE;
    let _sizes = commonware_consensus_fuzz_core::sizes::arm(input.runtime_tape());
    // The engines take a stall timeout drawn per input for their stable terms.
    let _stall = commonware_consensus_fuzz_core::simplex::arm_stall_timeout(
        input.runtime_tape(),
        CERTIFICATION_TIMEOUT,
    );
    let executor = deterministic::Runner::new(
        deterministic::Config::new()
            .with_rng(FuzzRng::new(input.runtime_tape().to_vec()))
            .with_timeout(Some(budget + progress::DEADLINE_MARGIN)),
    );
    executor.start_recorded(|mut context| async move {
        let (mut oracle, participants, schemes, mut registrations) =
            setup_network::<P>(&mut context, &input).await;
        let relay = Arc::new(relay::Relay::new());

        let mut managed: Vec<ChaosValidator<P>> = Vec::with_capacity(participants.len());
        for (i, validator) in participants.iter().enumerate() {
            let (pending, recovered, resolver) = registrations
                .remove(validator)
                .expect("rollback harness: participant was not registered");
            managed.push(build_validator_with_reporter::<P, _, _, _, _, _, _, _, _>(
                None,
                context
                    .child("validator")
                    .with_attribute("public_key", validator),
                &oracle,
                &participants,
                schemes[i].clone(),
                validator.clone(),
                P::elector(term_length, lookahead),
                relay.clone(),
                LEADER_TIMEOUT,
                CERTIFICATION_TIMEOUT,
                input.mailbox_size,
                input.forwarding,
                validator.to_string(),
                pending,
                recovered,
                resolver,
                input.certify,
                input.handoff,
                input.reporting,
            ));
        }
        let reporters: Vec<ChaosReporter<P>> = managed.iter().map(|mv| mv.reporter()).collect();
        let mut watched: Vec<_> = participants
            .iter()
            .cloned()
            .zip(reporters.iter().cloned())
            .collect();

        let leaders =
            rollback::leaders::<P>(&participants, term_length, lookahead, Epoch::new(EPOCH));
        let (view, roles) = rollback::target(&plan, term_length, lookahead, &leaders);
        let mut controller =
            Controller::new(view, roles, &oracle, &participants, &default_link());

        // The stage starts when a node reaches the trigger view.
        let trigger = rollback::trigger(view, lookahead);
        #[cfg(test)]
        let cut = tests::skip_trigger(&oracle, &participants, trigger, term_length, &leaders).await;
        let since = context.current();
        if !poll_until(&context, since + window, || {
            reporters
                .iter()
                .any(|reporter| reached::<P>(reporter, trigger, term_length))
        })
        .await
        {
            panic!(
                "{NO_PROGRESS} within {window:?}: phase=rollback-trigger; trigger={trigger} rollback={}",
                rollback::describe().unwrap_or_default()
            );
        }
        #[cfg(test)]
        tests::reconnect::<P>(&oracle, &participants, cut, &reporters, trigger).await;
        controller.stage(&context, plan.isolate_peer).await;

        // `L` proposes `v` to `P` only; the supersede step follows its vote.
        let leader = participants[roles.leader].clone();
        poll_until(&context, context.current() + STAGE_DEADLINE, || {
            voted::<P>(&reporters[roles.leader], view, &leader)
        })
        .await;
        context.sleep(plan.stage_delay).await;
        if plan.crash {
            lifecycle::crash_stop(&mut managed[roles.leader]).await;
        }
        controller.supersede(&context, !plan.crash).await;

        // Phase A: `P` and the others finalize past `v` without `L`.
        let (finalizers, watches) = spawn_finalizers(
            &context,
            &participants,
            &mut watched,
            view.get() + 1,
            Some(&leader),
            None,
        )
        .await;
        let phase = Phase {
            failure: NO_PROGRESS,
            name: "rollback-supersede",
            since: context.current(),
            window,
            mode: HealMode::Progress,
        };
        join_finalizers(
            &context,
            &phase,
            finalizers,
            &watches,
            &participants,
            &mut watched,
        )
        .await;
        rollback::record_phase("rollback-supersede", &watches, fault_log::now(&context));

        // `L` rejoins after its downtime.
        context.sleep(plan.down).await;
        rollback::record_sighting(sighting::<P>(&reporters, &participants, view, &roles));
        if plan.crash {
            restart_durable::<P>(
                &mut managed[roles.leader],
                &context,
                &mut oracle,
                &participants,
                &relay,
                &input,
                Duration::ZERO,
                None,
            )
            .await;
        }
        controller.rejoin(&context).await;

        // Phase B: all validators finalize one above the highest view.
        // The latest finalization a reporter got can be older than one it got
        // before (a journal replay, a held message), so the baseline is the
        // highest.
        let baselines: Vec<u64> = watched
            .iter()
            .map(|(_, reporter)| finalized::<P>(reporter))
            .collect();
        let caught_up = TargetPolicy::AdvanceGlobalMax { cap: None }
            .targets(&baselines)
            .first()
            .copied()
            .expect("the run has reporters");
        let (finalizers, watches) = spawn_finalizers(
            &context,
            &participants,
            &mut watched,
            caught_up,
            None,
            Some(&baselines),
        )
        .await;
        let phase = Phase {
            failure: NO_PROGRESS,
            name: "rollback-rejoin",
            since: context.current(),
            window,
            mode: HealMode::Progress,
        };
        join_finalizers(
            &context,
            &phase,
            finalizers,
            &watches,
            &participants,
            &mut watched,
        )
        .await;
        rollback::record_phase("rollback-rejoin", &watches, fault_log::now(&context));

        context.sleep(CHAOS_FINISH_SETTLE).await;
        check_safety::<P>(
            input.configuration,
            &mut Checker::new(),
            &reporters,
            term_length,
            lookahead,
            input.handoff,
        );
        crate::check_managed_engines(managed.iter_mut());
        #[cfg(test)]
        {
            use crate::chaos::runner::seams::{self, Plant};
            if let Some(Plant::Block { by, of }) =
                seams::take(|plant| matches!(plant, Plant::Block { .. }))
            {
                let mut control = oracle.control(participants[by].clone());
                #[allow(clippy::disallowed_methods, reason = "a planted fault")]
                let _ = commonware_p2p::Blocker::block(&mut control, participants[of].clone());
            }
        }
        let blocked = oracle.blocked().await.expect("the network runs");
        assert!(
            blocked.is_empty(),
            "simplex rollback: a validator blocked another: {blocked:?} rollback={}",
            rollback::describe().unwrap_or_default()
        );
        #[cfg(test)]
        tests::record_elections::<P>(&reporters, &participants, &leaders);
        context.auditor().state()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DRAWN_COMMITTEES, SimplexCertificateMock};
    use commonware_consensus::{Handoff, types::ViewDelta};
    use commonware_consensus_fuzz_core::{
        Configuration, N4F0C4, N7F0C7,
        rollback::{DOWN_STEP, Event, MAX_DOWN_STEPS, STAGE_DELAYS_MS},
        simplex_audit::{self, AutomatonEvent},
    };
    use commonware_p2p::simulated::Oracle;
    use commonware_utils::Array;
    use std::{
        cell::{Cell, RefCell},
        collections::{BTreeMap, BTreeSet},
    };

    type P = SimplexCertificateMock;

    thread_local! {
        /// Whether the next run on this thread cuts the leader of its trigger
        /// view's term from every peer from the start, so that the first view
        /// of that term is nullified and the trigger is skipped.
        static SKIP_TRIGGER: Cell<bool> = const { Cell::new(false) };
        /// Whether a node held a certificate for the trigger view when the
        /// last run that skipped it staged.
        static TRIGGER_CERTIFIED: Cell<Option<bool>> = const { Cell::new(None) };
        /// The [`Elections`] of the last run on this thread.
        static ELECTIONS: RefCell<Option<Elections>> = const { RefCell::new(None) };
    }

    /// What the engines of a run elected, as participant indices.
    #[derive(Default)]
    struct Elections {
        /// For each view, the leaders the engines named in their requests to
        /// propose or to verify.
        named: BTreeMap<View, BTreeSet<usize>>,
        /// For each view of `named`, the leader the run's lookup gives.
        looked_up: BTreeMap<View, usize>,
        /// The views some node finalized.
        finalized: BTreeSet<View>,
    }

    /// Records in [`ELECTIONS`] the leader each request to propose or verify in
    /// the audits of `reporters` names, the leader `leaders`, the run's lookup,
    /// gives for its view, and the views the reporters finalized.
    pub(super) fn record_elections<P: Simplex>(
        reporters: &[ChaosReporter<P>],
        participants: &[PublicKeyOf<P>],
        leaders: impl Fn(View) -> usize,
    ) {
        let mut elections = Elections::default();
        for reporter in reporters {
            for recorded in reporter.audit().events() {
                let simplex_audit::Event::Automaton(
                    AutomatonEvent::ProposeRequested { context }
                    | AutomatonEvent::VerifyRequested { context, .. },
                ) = &recorded.event
                else {
                    continue;
                };
                let leader = participants
                    .iter()
                    .position(|participant| *participant == context.leader)
                    .expect("the leader is a participant");
                elections
                    .named
                    .entry(context.round.view())
                    .or_default()
                    .insert(leader);
            }
            elections
                .finalized
                .extend(reporter.inner().finalizations.lock().keys().copied());
        }
        elections.looked_up = elections
            .named
            .keys()
            .map(|view| (*view, leaders(*view)))
            .collect();
        ELECTIONS.set(Some(elections));
    }

    /// Every directed pair of `node` with the other nodes of `nodes`.
    fn pairs(nodes: usize, node: usize) -> impl Iterator<Item = (usize, usize)> {
        (0..nodes)
            .filter(move |other| *other != node)
            .flat_map(move |other| [(node, other), (other, node)])
    }

    /// With [`SKIP_TRIGGER`] set, cuts every link of the leader of `trigger`'s
    /// term, which must not start at `trigger`, and returns that node.
    pub(super) async fn skip_trigger<K: Array>(
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
        trigger: View,
        term_length: TermLength,
        leaders: impl Fn(View) -> usize,
    ) -> Option<usize> {
        if !SKIP_TRIGGER.take() {
            return None;
        }
        let start = trigger.term_start(term_length);
        assert!(start < trigger, "the trigger starts its term");
        let node = leaders(start);
        for (sender, receiver) in pairs(participants.len(), node) {
            oracle
                .remove_link(participants[sender].clone(), participants[receiver].clone())
                .await
                .expect("the pair is linked");
        }
        Some(node)
    }

    /// Links `cut` back, as [`skip_trigger`] found it, and records in
    /// [`TRIGGER_CERTIFIED`] whether any of `reporters` holds a certificate
    /// for `trigger`.
    pub(super) async fn reconnect<P: Simplex>(
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        cut: Option<usize>,
        reporters: &[ChaosReporter<P>],
        trigger: View,
    ) {
        let Some(node) = cut else {
            return;
        };
        let certified = reporters.iter().any(|reporter| {
            let reporter = reporter.inner();
            reporter.notarizations.lock().contains_key(&trigger)
                || reporter.nullifications.lock().contains_key(&trigger)
                || reporter.finalizations.lock().contains_key(&trigger)
        });
        TRIGGER_CERTIFIED.set(Some(certified));
        for (sender, receiver) in pairs(participants.len(), node) {
            oracle
                .add_link(
                    participants[sender].clone(),
                    participants[receiver].clone(),
                    default_link(),
                )
                .await
                .expect("the pair was cut");
        }
    }

    /// Sets the committee of `run` to `nodes` honest validators, the victim the
    /// last, as the decoder does.
    fn set_committee(run: &mut FuzzInput, nodes: usize) {
        let n = u32::try_from(nodes).expect("a small committee");
        run.configuration = Configuration::new(n, 0, n);
        run.degraded_victim = nodes - 1;
    }

    /// The run of `input`'s decoding on the committee of `plan`, with `plan`
    /// armed in place of its own.
    fn rollback_run(input: &RollbackInput, plan: RollbackPlan) -> String {
        let (mut run, _) = decode(input);
        set_committee(&mut run, plan.nodes);
        rollback::run(plan, || run_once::<P>(run))
    }

    /// Checks the report of a passing run: the three steps in order, both
    /// phases passed, `L` left out of the first, and `L`'s proposal reached
    /// only `P` before the others nullified the target view.
    fn check_report(plan: RollbackPlan) -> rollback::Report {
        let report = rollback::report();
        assert_eq!(report.plan, Some(plan));
        let (view, roles) = report.target.expect("the run chose a target");
        let times: Vec<Duration> = report
            .events
            .iter()
            .map(|event| match event {
                Event::Stage { at } | Event::Supersede { at } | Event::Rejoin { at } => *at,
            })
            .collect();
        assert!(
            matches!(
                report.events.as_slice(),
                [
                    Event::Stage { .. },
                    Event::Supersede { .. },
                    Event::Rejoin { .. }
                ]
            ),
            "{report:?}"
        );
        assert!(times.is_sorted(), "{report:?}");
        assert_eq!(report.phases.len(), 2, "{report:?}");
        let (name, supersede, _) = &report.phases[0];
        assert_eq!(*name, "rollback-supersede");
        assert_eq!(supersede.len(), plan.nodes - 1, "{report:?}");
        assert!(supersede.iter().all(|watch| watch.node != roles.leader));
        assert!(supersede.iter().all(|watch| watch.target == view.get() + 1));
        assert_eq!(report.phases[1].0, "rollback-rejoin");
        assert_eq!(report.phases[1].1.len(), plan.nodes);
        assert!(report.superseded(), "{report:?}");
        if !plan.cut {
            assert!(report.held > 0, "{report:?}");
        }
        report
    }

    #[test]
    fn decoding_keeps_the_run_honest_and_connected() {
        assert_eq!(
            decode(&RollbackInput::new(Vec::new())).0.configuration,
            N4F0C4
        );
        let mut sizes = BTreeSet::new();
        for seed in 0u16..200 {
            let (run, plan) = decode(&RollbackInput::new(seed.to_le_bytes().to_vec()));
            assert!(DRAWN_COMMITTEES.contains(&run.configuration));
            assert_eq!(run.configuration.faults, 0);
            assert_eq!(plan.nodes, run.configuration.n as usize);
            assert!(usize::from(plan.peer) < plan.nodes - 1);
            assert_eq!(run.degraded_victim, plan.nodes - 1);
            sizes.insert(plan.nodes);
            assert!(run.partition.is_connected());
            assert!(!run.degraded_network);
            assert!(run.optimistic_views.get() <= run.term_length.get() + 2);
            assert!((1..=u64::from(MAX_TERM_LENGTH)).contains(&run.term_length.get()));
            assert_eq!(run.raw_bytes.len(), 8);
        }
        assert_eq!(sizes, BTreeSet::from([4, 5, 6, 7]));
    }

    #[test]
    fn the_empty_input_stages_and_supersedes() {
        let input = RollbackInput::new(Vec::new());
        let (_, plan) = decode(&input);
        fuzz::<P>(input);
        check_report(plan);
    }

    /// Every value of every plan dimension, each in a run that stages and
    /// supersedes.
    #[test]
    fn every_plan_dimension_stages_and_supersedes() {
        let plans = [
            RollbackPlan {
                nodes: rollback::NODES,
                term_offset: 1,
                peer: 0,
                cut: true,
                isolate_peer: false,
                crash: true,
                stage_delay: Duration::ZERO,
                down: Duration::ZERO,
            },
            RollbackPlan {
                nodes: rollback::NODES,
                term_offset: 2,
                peer: 1,
                cut: false,
                isolate_peer: true,
                crash: false,
                stage_delay: Duration::from_millis(STAGE_DELAYS_MS[3]),
                down: DOWN_STEP,
            },
            RollbackPlan {
                nodes: rollback::NODES,
                term_offset: 3,
                peer: 2,
                cut: true,
                isolate_peer: true,
                crash: false,
                stage_delay: Duration::from_millis(STAGE_DELAYS_MS[5]),
                down: DOWN_STEP * u32::from(MAX_DOWN_STEPS),
            },
        ];
        for (seed, plan) in plans.into_iter().enumerate() {
            rollback_run(&RollbackInput::new(vec![seed as u8; 8]), plan);
            check_report(plan);
        }
    }

    /// A nullified earlier view of the trigger's term skips the trigger, which
    /// then never gets a certificate: the stage still starts, at that
    /// nullification.
    #[test]
    fn a_skipped_trigger_still_stages() {
        let (mut run, _) = decode(&RollbackInput::new(vec![0; 8]));
        set_committee(&mut run, rollback::NODES);
        run.term_length = TermLength::new(NonZeroU32::new(3).unwrap());
        run.optimistic_views = ViewDelta::zero();
        run.handoff = Handoff::Wait;
        // Terms of three views without lookahead: the target is 7, the trigger
        // 5, and the leader of view 4 is cut until a node reaches 5.
        let plan = RollbackPlan {
            nodes: rollback::NODES,
            term_offset: 2,
            peer: 0,
            cut: false,
            isolate_peer: false,
            crash: true,
            stage_delay: Duration::ZERO,
            down: Duration::ZERO,
        };
        SKIP_TRIGGER.set(true);
        rollback::run(plan, || run_once::<P>(run));
        let report = rollback::report();
        assert_eq!(report.target.map(|(view, _)| view.get()), Some(7));
        assert_eq!(TRIGGER_CERTIFIED.take(), Some(false), "{report:?}");
        assert!(
            matches!(
                report.events.as_slice(),
                [
                    Event::Stage { .. },
                    Event::Supersede { .. },
                    Event::Rejoin { .. }
                ]
            ),
            "{report:?}"
        );
        assert_eq!(report.phases.len(), 2, "{report:?}");
    }

    /// Seven validators run a held crash and a cut with `P` kept apart without
    /// a failed check.
    #[test]
    fn seven_validators_run_both_fault_modes() {
        let held = RollbackPlan {
            nodes: N7F0C7.n as usize,
            peer: 4,
            cut: false,
            ..CRASHING
        };
        let apart = RollbackPlan {
            nodes: N7F0C7.n as usize,
            term_offset: 2,
            peer: 1,
            cut: true,
            isolate_peer: true,
            crash: false,
            stage_delay: Duration::from_millis(STAGE_DELAYS_MS[3]),
            down: DOWN_STEP,
        };
        for (seed, plan) in [(0u8, held), (1, apart)] {
            rollback_run(&RollbackInput::new(vec![seed; 8]), plan);
        }
    }

    /// Seven validators of an attributable scheme run a held crash without a
    /// failed check: the safety checks read signer sets of the run's committee.
    #[test]
    fn seven_attributable_validators_run_a_rollback() {
        let plan = RollbackPlan {
            nodes: N7F0C7.n as usize,
            peer: 3,
            cut: false,
            ..CRASHING
        };
        let (mut run, _) = decode(&RollbackInput::new(vec![3; 8]));
        set_committee(&mut run, plan.nodes);
        rollback::run(plan, || {
            run_once::<crate::SimplexCertificateMockAttributable>(run)
        });
    }

    #[test]
    fn replaying_a_seven_validator_run_gives_the_same_run() {
        let plan = RollbackPlan {
            nodes: N7F0C7.n as usize,
            peer: 5,
            cut: false,
            ..CRASHING
        };
        let input = RollbackInput::new(vec![2; 8]);
        let first = rollback_run(&input, plan);
        let report = rollback::report();
        let second = rollback_run(&input, plan);
        assert_eq!(first, second);
        assert_eq!(report, rollback::report());
    }

    #[test]
    fn replaying_an_input_gives_the_same_run() {
        let input = RollbackInput::new((0u8..64).collect());
        let (_, plan) = decode(&input);
        let first = rollback_run(&input, plan);
        let report = rollback::report();
        let second = rollback_run(&input, plan);
        assert_eq!(first, second);
        assert_eq!(report, rollback::report());
    }

    /// The first plan of [`every_plan_dimension_stages_and_supersedes`]: it
    /// crashes and restarts `L`, and passes on an input of zeros.
    const CRASHING: RollbackPlan = RollbackPlan {
        nodes: rollback::NODES,
        term_offset: 1,
        peer: 0,
        cut: true,
        isolate_peer: false,
        crash: true,
        stage_delay: Duration::ZERO,
        down: Duration::ZERO,
    };

    /// The message the run of zeros under [`CRASHING`] fails with while
    /// `plant` is planted.
    fn planted_failure(plant: crate::chaos::runner::seams::Plant) -> String {
        let _planted = crate::chaos::runner::seams::plant(plant);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rollback_run(&RollbackInput::new(vec![0; 8]), CRASHING)
        }))
        .expect_err("the planted run must fail");
        payload
            .downcast_ref::<String>()
            .cloned()
            .expect("a check fails with a formatted message")
    }

    /// A live control of the check that no validator blocked another: one
    /// validator blocks another after the rejoin.
    #[test]
    fn a_blocked_peer_fails_the_rollback() {
        let message = planted_failure(crate::chaos::runner::seams::Plant::Block { by: 0, of: 1 });
        assert!(
            message.starts_with("simplex rollback: a validator blocked another: "),
            "{message}"
        );
    }

    /// A live control of the durability check of `L`'s restart: its
    /// reporter holds an own nullify its journal never held.
    #[test]
    fn an_undurable_vote_fails_the_restart_of_the_leader() {
        let message = planted_failure(crate::chaos::runner::seams::Plant::UndurableVote);
        assert!(
            message.starts_with("Invariant violation: validator ")
                && message.contains(" reported its own nullify vote in view ")
                && message.contains(" before it was durable (journal floor "),
            "{message}"
        );
    }
}

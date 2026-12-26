//! Runs complete nodes beside faulty validators that stay active to the end.
//!
//! Each honest node runs an engine and its Marshal. The largest faulty minority the committee
//! tolerates follows a [`Policy`] each and never stops, so nothing here relies on a quiet network.
//! Honest nodes must agree, keep raising their finality floor, keep delivering, block no honest
//! peer, and stop growing.

use super::{
    delivery::{body, built},
    harness::*,
    live::check_limits,
};
use crate::{
    Reporter,
    multimmit::{
        Inspection,
        fuzz::ByteSchedule,
        mocks::{
            Mock,
            cluster::{Cluster, ClusterOptions, LaunchSpec},
            faulty::{Faulty, Policy},
            suite::Ledger,
        },
        twins::randomized::{ActivityReporter, Agreement},
        types::{Activity, PathLimits},
    },
    types::{Participant, View, ViewDelta},
};
use commonware_actor::Feedback;
use commonware_cryptography::Digestible as _;
use commonware_p2p::simulated::Link;
use commonware_runtime::{
    Clock as _, Metrics as _, Runner as _, Supervisor as _, deterministic,
    telemetry::metrics::metric_samples,
};
use commonware_utils::{NZUsize, probability, sync::Mutex};
use std::{collections::BTreeMap, num::NonZeroUsize, sync::Arc, time::Duration};

/// Rounds that warm a committee up. Twice as many must then hold no more than those did.
const ROUNDS: usize = 2;

/// Longest wait for every honest node to pass one round.
const PATIENCE: Duration = Duration::from_secs(60);

/// Longest time one honest node stays behind.
const OUTAGE: Duration = Duration::from_secs(10);

/// Link latency between honest nodes.
const LATENCY: Duration = Duration::from_millis(10);

/// Link latency that brings every proposal after the view's timeout.
const LATE: Duration = Duration::from_secs(2);

/// How long an application stalls, and the most L-QCs its Marshal may store meanwhile. Marshal asks
/// its peers for a proof every other second.
const STALL: Duration = Duration::from_secs(40);
const STALLED_PROOFS: u64 = 8;

/// Outputs an application may leave unacknowledged.
const PENDING_ACKS: NonZeroUsize = NZUsize!(4);

/// How often a run samples its nodes.
const POLL: Duration = Duration::from_millis(20);

/// Samples between two blocks of one producer.
const PRODUCTION: usize = 10;

/// How the last honest node falls behind the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outage {
    /// The other honest nodes cannot reach it. Faulty validators still can.
    Cut,
    /// Its engine and Marshal stop, then restart from their stores.
    Stop,
    /// Its engine stops, so its Marshal follows its peers alone, one history record at a time.
    Engine,
    /// The others cannot reach it, and hear each proposal too late. Nullifications alone carry them
    /// past it, until one proposal arrives in time to take all their votes.
    Nullified,
    /// Its application acknowledges no boundary, so its Marshal can deliver nothing more, and then
    /// its engine stops. The stall lasts as long as [`STALL`], whatever the others do.
    Stalled,
}

/// One committee and what its faulty members do.
#[derive(Clone, Debug)]
struct Case {
    seed: u64,
    /// One policy per faulty validator. The committee is the smallest that tolerates them.
    policies: Vec<Policy>,
    /// The committee positions, faulty validators first and producers next.
    placement: Vec<usize>,
    /// Views every engine retains below its current one.
    retention: u64,
    /// How the last honest node falls behind, and how many views the others open meanwhile.
    outage: Option<(Outage, u64)>,
    jitter: Duration,
}

/// Records what an engine proves, checks it against the other nodes and feeds its Marshal.
#[derive(Clone)]
struct Observer {
    agreement: ActivityReporter<Mock>,
    proven: Arc<Mutex<View>>,
    mailbox: TestMailbox<Mock>,
}

impl Reporter for Observer {
    type Activity = Activity<Mock, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Activity::Proven { fact, .. } = &activity {
            let mut proven = self.proven.lock();
            *proven = (*proven).max(fact.round().view());
        }
        self.agreement.report(activity.clone());
        self.mailbox.report(activity)
    }
}

/// What must keep rising on a node, by name.
type Vitals = [(&'static str, u64); 4];

/// Returns what an engine holds, by name. None of it may grow without bound.
fn retained(inspection: &Inspection<D>) -> Vec<(&'static str, usize)> {
    vec![
        ("cached artifacts", inspection.cached_artifacts()),
        ("pending artifacts", inspection.pending_artifacts()),
        ("waiting artifacts", inspection.waiting_artifacts()),
        ("future artifacts", inspection.future_artifacts()),
        (
            "durable references",
            inspection.retained_artifact_references(),
        ),
        ("local artifacts", inspection.local_artifacts()),
        ("verification jobs", inspection.verification_jobs_len()),
        ("resolution jobs", inspection.resolution_jobs()),
        ("outbox entries", inspection.outbox_len()),
        ("vote pools", inspection.pools().len()),
        ("finality facts", inspection.finality().len()),
        (
            "nullified suffix",
            inspection.nullification_suffix() as usize,
        ),
        ("view records", inspection.view_records()),
    ]
}

struct Run {
    context: deterministic::Context,
    case: Case,
    cluster: Cluster<Mock>,
    harness: Harness<Mock>,
    honest: Vec<usize>,
    /// Honest nodes whose engine runs.
    live: Vec<usize>,
    agreement: Arc<Mutex<Agreement<Mock>>>,
    /// The highest view each node proved final.
    proven: BTreeMap<usize, Arc<Mutex<View>>>,
    /// Blocks of each producer handed to Marshal.
    published: [usize; CHAINS],
    /// The most each node held of anything since the peaks were last taken.
    peaks: BTreeMap<(usize, &'static str), usize>,
}

impl Run {
    /// Starts every node of `case`, faulty validators included.
    async fn start(context: deterministic::Context, case: Case) -> Self {
        let faults = case.policies.len();
        let participants = case.placement.len();
        assert_eq!(participants, 5 * faults + 1);
        let (faulty, honest) = case.placement.split_at(faults);
        let honest = honest.to_vec();
        let producers = honest[..CHAINS]
            .iter()
            .map(|&index| Participant::from_usize(index))
            .collect();
        let options = ClusterOptions {
            view_retention: ViewDelta::new(case.retention),
            latency: LATENCY,
            jitter: case.jitter,
            limits: PathLimits::new(2, 1),
            ..ClusterOptions::new(case.seed, participants as u32)
        };
        let consensus = context.child("consensus");
        let mut cluster = Cluster::<Mock>::new_with_producers(&consensus, options, producers).await;
        cluster.produce_every(PRODUCTION);
        let committee = cluster.fixture();
        let mut harness = Harness::on_network(
            context.child("delivery"),
            Script::from_committee(committee.clone()),
            cluster.oracle().clone(),
            committee.identities.clone(),
        );

        harness.limits.max_pending_acks = PENDING_ACKS;

        // A faulty validator hears every message first, as one that waits at the hub can.
        for _ in 0..participants {
            cluster.reserve_slot("");
        }
        for &producer in &honest[..CHAINS] {
            cluster.app(producer).log().lock().body = Some(|context| body(context).digest());
        }
        for (&index, &policy) in faulty.iter().zip(&case.policies) {
            let signer = Mock::randomized(&committee.signers[index]);
            let context = context.child("faulty").with_attribute("index", index);
            Faulty::start(context, &cluster, index, signer, policy).await;
        }
        let mut run = Self {
            context,
            case,
            cluster,
            harness,
            live: Vec::new(),
            agreement: Arc::default(),
            proven: honest.iter().map(|node| (*node, Arc::default())).collect(),
            honest,
            published: [0; CHAINS],
            peaks: BTreeMap::new(),
        };
        for node in run.honest.clone() {
            run.harness.start(node).await;
            run.launch(node).await;
        }
        run.hasten().await;
        run
    }

    /// Starts the engine of `node`, which reports to the Marshal running there.
    async fn launch(&mut self, node: usize) {
        let codec = self.cluster.fixture().codec();
        let observer = Observer {
            agreement: ActivityReporter::new(node, Arc::clone(&self.agreement), codec),
            proven: Arc::clone(&self.proven[&node]),
            mailbox: self.harness.mailbox(node),
        };
        let spec = LaunchSpec::new(node).reporter(observer);
        self.cluster.launch(spec).await;
        self.cluster.await_ready(&[node]).await;
        self.live.push(node);
    }

    /// Stops the engine of `node`.
    async fn stop(&mut self, node: usize) {
        self.live.retain(|live| *live != node);
        self.cluster.crash_observing(node, Some(&self.live)).await;
    }

    /// Gives every faulty validator links faster than any between honest nodes.
    async fn hasten(&self) {
        let link = Link {
            latency: Duration::from_millis(1),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        for &faulty in &self.case.placement[..self.case.policies.len()] {
            for peer in (0..self.case.placement.len()).filter(|peer| *peer != faulty) {
                self.cluster.set_link(faulty, peer, link.clone()).await;
                self.cluster.set_link(peer, faulty, link.clone()).await;
            }
        }
    }

    /// Sets the latency of every link among `nodes`.
    async fn delay(&self, nodes: &[usize], latency: Duration) {
        let link = Link {
            latency,
            jitter: self.case.jitter,
            success_rate: probability!(1.0),
        };
        for &from in nodes {
            for &to in nodes.iter().filter(|to| **to != from) {
                self.cluster.set_link(from, to, link.clone()).await;
            }
        }
    }

    /// Runs until `node` has opened `views` more views, for at most `limit`.
    async fn open(&mut self, node: usize, views: u64, limit: Duration) {
        let start = self.cluster.inspect(node).await.unwrap().view().get();
        let deadline = self.context.current() + limit;
        while self.context.current() < deadline
            && self.cluster.inspect(node).await.unwrap().view().get() <= start + views
        {
            self.step().await;
        }
    }

    /// Returns the sum of a metric over every Marshal that ran on `node`.
    fn marshal_metric(&self, node: usize, name: &str) -> u64 {
        let label = format!("index=\"{node}\"");
        metric_samples(&self.context.encode(), name)
            .filter(|(labels, _)| labels.contains(&label))
            .map(|(_, value)| value.parse::<u64>().unwrap())
            .sum()
    }

    /// Lets the nodes run for one sample, publishing new blocks and recording what each holds.
    async fn step(&mut self) {
        self.cluster.refresh();
        self.context.sleep(POLL).await;
        for chain in 0..CHAINS {
            let producer = self.honest[chain];
            let builds = self.cluster.app(producer).log().lock().builds.len();
            for position in self.published[chain]..builds {
                let block = built(&self.cluster, producer, position);
                let mailbox = self.harness.mailbox(producer);
                mailbox.put_block(Arc::clone(&block)).await.unwrap();
                self.harness.broadcast(producer, &block);
            }
            self.published[chain] = builds;
        }
        for &node in &self.live {
            let inspection = self.cluster.inspect(node).await.unwrap();
            for (name, held) in retained(&inspection) {
                let peak = self.peaks.entry((node, name)).or_default();
                *peak = held.max(*peak);
            }
        }
    }

    async fn vitals(&self, node: usize) -> Vitals {
        let inspection = self.cluster.inspect(node).await.unwrap();
        [
            ("view", inspection.view().get()),
            ("finality floor", inspection.finality_floor().get()),
            ("proven view", self.proven[&node].lock().get()),
            ("delivered blocks", self.delivered(node)),
        ]
    }

    /// Returns the index of the last block `node` delivered.
    fn delivered(&self, node: usize) -> u64 {
        let delivered = self.harness.applications[node].delivered();
        delivered.last().map_or(0, |update| update.index.get())
    }

    /// Waits until every honest node has raised all its vitals, its view by the retained window.
    async fn advance(&mut self, stage: &str) {
        let mut start = BTreeMap::new();
        for &node in &self.live {
            start.insert(node, self.vitals(node).await);
        }
        let deadline = self.context.current() + PATIENCE;
        for (node, start) in start {
            loop {
                let now = self.vitals(node).await;
                let stuck = now.iter().zip(&start).find(|((name, now), (_, start))| {
                    *now <= *start
                        + if *name == "view" {
                            self.case.retention
                        } else {
                            0
                        }
                });
                let Some(((name, now), (_, start))) = stuck else {
                    break;
                };
                assert!(
                    self.context.current() < deadline,
                    "{stage}: node {node} must raise its {name} from {start}, reached {now}, in {:?}",
                    self.case
                );
                self.step().await;
            }
        }
    }

    /// Keeps the last honest node behind until the others have opened `views` views without it.
    ///
    /// The others are one short of a quorum then, so views only open while the faulty validators
    /// help. Otherwise the outage ends after [`OUTAGE`].
    async fn suffer(&mut self, outage: Outage, views: u64) {
        let (victim, others) = self.honest.split_last().unwrap();
        let (victim, others) = (*victim, others.to_vec());
        let reference = others[0];
        match outage {
            Outage::Cut => {
                self.cluster.partition(&others, &[victim]).await;
                self.open(reference, views, OUTAGE).await;
                self.heal().await;
            }
            Outage::Stop => {
                self.stop(victim).await;
                self.harness.crash(victim).await;
                self.open(reference, views, OUTAGE).await;
                self.harness.start(victim).await;
                self.launch(victim).await;
            }
            Outage::Engine => {
                self.stop(victim).await;
                self.open(reference, views, OUTAGE).await;
                let target = self.delivered(reference).min(self.delivered(victim) + 1);
                self.deliver(&[victim], target).await;
                self.launch(victim).await;
            }
            Outage::Nullified => {
                // The cut waits until every node times out in step.
                self.delay(&self.honest, LATE).await;
                self.open(reference, 2, OUTAGE).await;
                self.cluster.partition(&others, &[victim]).await;
                self.open(reference, views, 4 * OUTAGE).await;

                // Proposals arrive in time again, so the others all vote and wait for one more.
                self.delay(&others, LATENCY).await;
                self.open(reference, 2 * self.case.retention, OUTAGE / 5)
                    .await;
                self.heal().await;
            }
            Outage::Stalled => self.stall(victim).await,
        }
    }

    /// Restores every link.
    async fn heal(&mut self) {
        self.cluster.heal().await;
        self.delay(&self.honest, LATENCY).await;
        self.hasten().await;
    }

    /// Stops the application and then the engine of `victim`, and later lets both go on.
    ///
    /// Once every boundary its Marshal may queue is waiting, no proof moves the order, so Marshal
    /// may not keep storing what peers send.
    async fn stall(&mut self, victim: usize) {
        self.drain().await;
        let application = self.harness.applications[victim].clone();
        application.hold_boundaries(true);
        let deadline = self.context.current() + PATIENCE;
        while self.marshal_metric(victim, "ledger_queued_boundaries")
            < self.marshal_metric(victim, "ledger_queued_boundaries_capacity")
        {
            assert!(
                self.context.current() < deadline,
                "node {victim} must queue every boundary it may, in {:?}",
                self.case
            );
            self.step().await;
        }
        self.stop(victim).await;
        self.open(self.honest[0], self.case.retention, OUTAGE).await;
        self.delay(&self.honest, LATE).await;
        let before = self.marshal_metric(victim, "ledger_lqcs_total");
        let deadline = self.context.current() + STALL;
        while self.context.current() < deadline {
            self.step().await;
        }
        let stored = self.marshal_metric(victim, "ledger_lqcs_total") - before;
        assert!(
            stored <= STALLED_PROOFS,
            "node {victim} stored {stored} proofs while its application stalled, in {:?}",
            self.case
        );
        self.heal().await;
        application.hold_boundaries(false);
        while application.release_boundary() {}
        self.cluster.produce_every(PRODUCTION);
        self.launch(victim).await;
    }

    /// Waits until each of `nodes` has delivered every block through index `target`.
    async fn deliver(&mut self, nodes: &[usize], target: u64) {
        let deadline = self.context.current() + PATIENCE;
        for &node in nodes {
            while self.delivered(node) < target {
                assert!(
                    self.context.current() < deadline,
                    "node {node} must deliver all {target} blocks, delivered {}, in {:?}",
                    self.delivered(node),
                    self.case
                );
                self.step().await;
            }
        }
    }

    /// Stops the producers and waits until every honest node has delivered every block they built.
    async fn drain(&mut self) {
        self.cluster.stop_producing();
        self.step().await;
        let built = self.published.iter().sum::<usize>() as u64;
        self.deliver(&self.honest.clone(), built).await;
    }

    /// Checks what must hold at every moment.
    async fn check(&self) {
        // A node may deliver a block again after a restart, but every index names one block.
        let mut order = BTreeMap::new();
        for &node in &self.honest {
            for (index, block) in stream(&self.harness.applications[node].delivered()) {
                assert_eq!(
                    *order.entry(index).or_insert(block),
                    block,
                    "node {node} must deliver the common stream"
                );
            }
        }

        // Every Marshal stayed within its limits.
        check_limits(&self.harness);

        // Only faulty validators are blocked.
        let honest = |identity| {
            self.honest
                .iter()
                .find(|&&node| self.cluster.identity(node) == identity)
        };
        for (observer, target) in self.cluster.blocked_peers().await {
            if let (Some(observer), Some(target)) = (honest(observer), honest(target)) {
                panic!(
                    "honest node {observer} must not block honest node {target} in {:?}",
                    self.case
                );
            }
        }
    }
}

/// Runs `case` and checks every honest node throughout.
fn run(case: Case) {
    Ledger::forget_dealt();
    let config = deterministic::Config::new()
        .with_seed(case.seed)
        .with_timeout(Some(Duration::from_secs(1_200)));
    deterministic::Runner::new(config).start(|context| async move {
        let mut run = Run::start(context, case).await;
        run.advance("start").await;
        if let Some((outage, views)) = run.case.outage {
            run.suffer(outage, views).await;
            run.advance("after the outage").await;
        }

        // What the nodes hold must stop growing: a second stretch as long as the first may not
        // hold much more than it.
        run.peaks.clear();
        for _ in 0..ROUNDS {
            run.advance("warm-up").await;
        }
        let warm = std::mem::take(&mut run.peaks);
        for _ in 0..2 * ROUNDS {
            run.advance("steady state").await;
        }
        let slack = 4 * run.case.placement.len();
        for ((node, name), held) in &run.peaks {
            let before = warm[&(*node, *name)];
            assert!(
                *held <= before + before / 2 + slack,
                "node {node} must stop growing: {name} rose from {before} to {held} in {:?}",
                run.case
            );
        }
        run.drain().await;
        run.check().await;
        run.agreement.lock().assert_complete_histories();
    });
}

/// Runs the committee, placement and policies that `input` draws.
pub(crate) fn exercise(input: &[u8]) {
    // Faulty validators name the next epoch, so there must be one.
    let seed = u64::from_le_bytes(ByteSchedule::padded(input).take()).min(u64::MAX - 1);
    let mut schedule = ByteSchedule::cycling(input);
    let flags = schedule.byte();

    // A quarter of the inputs run the committee with two faulty validators.
    let faults = if flags >= 192 { 2 } else { 1 };
    let mut placement = (0..5 * faults + 1).collect::<Vec<_>>();
    schedule.shuffle(&mut placement);
    let jitter = Duration::from_millis(u64::from(schedule.byte() % 6));
    let outages = [
        Outage::Cut,
        Outage::Stop,
        Outage::Engine,
        Outage::Nullified,
        Outage::Stalled,
    ];
    let outage = outages
        .get(usize::from(flags % 6))
        .map(|&outage| (outage, u64::from(schedule.byte() % 64)));
    run(Case {
        seed,
        policies: (0..faults).map(|_| Policy::draw(&mut schedule)).collect(),
        placement,
        retention: 4 << (schedule.byte() % 3),
        outage,
        jitter,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimmit::mocks::faulty::{Answer, Ballot};
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_macros::test_group;

    /// Runs one faulty validator per policy at the front of the committee.
    fn check(policies: &[Policy], outage: Option<(Outage, u64)>) {
        run(Case {
            seed: 0,
            policies: policies.to_vec(),
            placement: (0..5 * policies.len() + 1).collect(),
            retention: 8,
            outage,
            jitter: Duration::from_millis(2),
        });
    }

    /// A validator that casts no ballot and sends nothing unasked.
    const SILENT: Policy = Policy {
        ballot: Ballot::Silent,
        answer: Answer::Nothing,
        resign: false,
        replay: false,
        relabel: false,
        forge: false,
    };

    /// A validator that votes for every proposal and does nothing else.
    const VOTER: Policy = Policy {
        ballot: Ballot::Vote,
        ..SILENT
    };

    #[test]
    fn a_silent_validator_stops_nothing() {
        check(&[SILENT], Some((Outage::Stop, 24)));
    }

    #[test]
    fn copies_of_one_statement_stop_no_view() {
        let policy = Policy {
            resign: true,
            ..SILENT
        };
        check(&[policy], Some((Outage::Cut, 24)));
    }

    #[test]
    fn a_vote_shown_only_in_v_qcs_stops_no_finality() {
        let policy = Policy {
            ballot: Ballot::Withheld,
            ..SILENT
        };
        check(&[policy], None);
    }

    #[test]
    fn a_prompt_deviating_voter_stops_no_finality_or_delivery() {
        let policy = Policy {
            ballot: Ballot::Deviate,
            resign: true,
            ..VOTER
        };
        check(&[policy], None);
    }

    #[test]
    fn an_abstaining_validator_lets_a_stranded_node_return() {
        let policy = Policy {
            ballot: Ballot::Abstain,
            ..SILENT
        };
        check(&[policy], Some((Outage::Cut, 40)));
    }

    #[test]
    fn a_node_stranded_below_nullifications_returns() {
        for ballot in [Ballot::Silent, Ballot::Abstain] {
            let policy = Policy { ballot, ..SILENT };
            check(&[policy], Some((Outage::Nullified, 11)));
        }
    }

    #[test]
    fn votes_for_unknown_leaders_and_replays_stop_no_view() {
        let policy = Policy {
            ballot: Ballot::Unknown,
            replay: true,
            ..SILENT
        };
        check(&[policy], Some((Outage::Cut, 24)));
    }

    #[test]
    fn relabelled_blocks_stop_no_delivery() {
        let policy = Policy {
            relabel: true,
            answer: Answer::OtherEpoch,
            ..VOTER
        };
        check(&[policy], None);
    }

    #[test]
    fn forged_answers_let_a_restarted_node_return() {
        let policy = Policy {
            answer: Answer::Forged,
            forge: true,
            ..VOTER
        };
        check(&[policy], Some((Outage::Stop, 40)));
    }

    #[test]
    fn stale_answers_let_a_marshal_follow_without_its_engine() {
        let policy = Policy {
            answer: Answer::Stale,
            ..VOTER
        };
        check(&[policy], Some((Outage::Engine, 24)));
    }

    #[test]
    fn fresh_proofs_do_not_accumulate_while_an_application_stalls() {
        let policy = Policy {
            answer: Answer::Fresh,
            ..VOTER
        };
        check(&[policy], Some((Outage::Stalled, 40)));
    }

    #[test]
    fn two_faulty_validators_stop_nothing_together() {
        let abstainer = Policy {
            ballot: Ballot::Abstain,
            answer: Answer::Forged,
            replay: true,
            forge: true,
            ..SILENT
        };
        let withholder = Policy {
            ballot: Ballot::Withheld,
            answer: Answer::Stale,
            resign: true,
            relabel: true,
            ..SILENT
        };
        check(&[abstainer, withholder], Some((Outage::Cut, 40)));
    }

    /// Runs a few of the inputs the fuzz target would draw.
    #[test_group("slow")]
    #[test]
    fn drawn_policies_stop_nothing() {
        for seed in 0..4u8 {
            exercise(Sha256::hash(&[b"faulty", &[seed]]).as_ref());
        }

        // The largest seed names the last epochs.
        exercise(&[0xff; 8]);
    }
}

//! End-to-end and actor binding-rule tests for signature-free Simplex.

use crate::{
    Automaton, CertifiableAutomaton, Epochable as _, IndexSubscription, Monitor,
    Relay as RelayTrait, Reporter as ReporterTrait, Viewable,
    simplex::{
        Plan,
        elector::{Config as _, Elector as _, RoundRobin, RoundRobinElector},
        mocks,
        types::{Activity, Context, Finalization, Notarization, Nullification, Proposal},
        unsigned::{
            Batch, Candidate, Certificate, Config, Engine, Finalizer, Floor, MAX_BATCH_SIZE,
            MAX_SUMMARY_BATCHES_PER_TICK, Message, Record, Scheme, Signature, Signed, Statement,
            Unsigned, Vote, max_payload_size,
            scheme::{ed25519 as u_ed25519, fixture, signed_ed25519_fixture},
        },
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{
    Digest, Hasher as _, PublicKey as PublicKeyTrait, Sha256, Signer as _,
    certificate::{Scheme as _, Verifier as _},
    ed25519::{PrivateKey, PublicKey},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_math::algebra::Random;
use commonware_p2p::{
    BlockedSubscription, Blocker, CheckedSender, LimitedSender, Receiver as P2pReceiver,
    Recipients, Sender as P2pSender, max_message_size,
    simulated::{Config as SimConfig, Link, Network, Oracle, Receiver, Sender},
};
use commonware_runtime::{
    Clock, ContextCell, Handle, IoBufs, Metrics as _, Quota, ReadOptions, Runner, Spawner,
    Supervisor as _, buffer::paged::CacheRef, deterministic, spawn_cell,
};
use commonware_storage::journal::segmented::variable::{Config as JConfig, Journal};
use commonware_utils::{
    Faults as _, N3f1, NZU16, NZU32, NZUsize,
    channel::{fallible::OneshotExt as _, oneshot, ring},
    ordered::Quorum as _,
    probability,
    sync::Mutex,
    test_rng,
};
use futures::future::join_all;
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    num::{NonZeroU16, NonZeroUsize},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

const PAGE_SIZE: NonZeroU16 = NZU16!(4096);
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(1024);
const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1000));
const TEST_EPOCH: Epoch = Epoch::new(333);

/// Mock reporter for unsigned and signed-finalize Simplex that validates structure, codec
/// round-trips, and (when `F::TRANSFER.finalizations()` is true) cryptographic verification of
/// every reported `Activity::Finalization`.
type NotarizationMap<P, D, F = Unsigned> =
    Arc<Mutex<BTreeMap<View, Vec<Notarization<Scheme<P, F>, D>>>>>;
type NullificationMap<P, F = Unsigned> = Arc<Mutex<BTreeMap<View, Nullification<Scheme<P, F>>>>>;
type FinalizationMap<P, D, F = Unsigned> =
    Arc<Mutex<BTreeMap<View, (Finalization<Scheme<P, F>, D>, usize)>>>;
type ReporterGenerations<F = Unsigned> =
    Arc<Mutex<Vec<Vec<UnsignedReporter<PublicKey, Sha256Digest, F>>>>>;
type SentLog = Arc<Mutex<Vec<(Vec<Statement<Sha256Digest>>, bool)>>>;

#[derive(Clone)]
struct UnsignedReporter<P: PublicKeyTrait, D: Digest, F: Finalizer = Unsigned> {
    scheme: Scheme<P, F>,
    notarizations: NotarizationMap<P, D, F>,
    certifications: NotarizationMap<P, D, F>,
    nullifications: NullificationMap<P, F>,
    finalizations: FinalizationMap<P, D, F>,
    latest: Arc<Mutex<View>>,
    subscribers: Arc<Mutex<Vec<ring::Sender<View>>>>,
    log: Option<Arc<Mutex<Vec<String>>>>,
}

impl<P: PublicKeyTrait, D: Digest, F: Finalizer> UnsignedReporter<P, D, F> {
    fn new(scheme: Scheme<P, F>) -> Self {
        Self {
            scheme,
            notarizations: Arc::new(Mutex::new(BTreeMap::new())),
            certifications: Arc::new(Mutex::new(BTreeMap::new())),
            nullifications: Arc::new(Mutex::new(BTreeMap::new())),
            finalizations: Arc::new(Mutex::new(BTreeMap::new())),
            latest: Arc::new(Mutex::new(View::zero())),
            subscribers: Arc::new(Mutex::new(Vec::new())),
            log: None,
        }
    }

    fn with_log(mut self, log: Arc<Mutex<Vec<String>>>) -> Self {
        self.log = Some(log);
        self
    }

    fn finalized_map(&self) -> BTreeMap<View, Proposal<D>> {
        self.finalizations
            .lock()
            .iter()
            .map(|(v, (f, _))| (*v, f.proposal.clone()))
            .collect()
    }

    fn finalization_count(&self, view: View) -> usize {
        self.finalizations
            .lock()
            .get(&view)
            .map_or(0, |(_, count)| *count)
    }

    fn assert_local_safety(&self) {
        let finalizations = self.finalizations.lock();
        let nullifications = self.nullifications.lock();
        let notarizations = self.notarizations.lock();

        for (view, (fin, _)) in finalizations.iter() {
            assert!(
                !nullifications.contains_key(view),
                "view {view} reported both Finalization and Nullification"
            );
            if let Some(nots) = notarizations.get(view) {
                for not in nots {
                    assert_eq!(
                        not.proposal, fin.proposal,
                        "view {view} reported conflicting Notarization and Finalization"
                    );
                }
            }
        }
    }
}

impl<P: PublicKeyTrait, D: Digest, F: Finalizer> ReporterTrait for UnsignedReporter<P, D, F> {
    type Activity = Activity<Scheme<P, F>, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let n = self.scheme.participants().len();
        let quorum = N3f1::quorum(n) as usize;
        let weak = N3f1::max_faults(n) as usize + 1;
        let cfg = self.scheme.certificate_codec_config();

        match activity {
            Activity::Notarization(not) => {
                let encoded = not.encode();
                let decoded = Notarization::<Scheme<P, F>, D>::decode_cfg(encoded, &cfg)
                    .expect("notarization codec round-trip");
                assert_eq!(decoded, not);
                let signers = not
                    .certificate
                    .receipt_signers()
                    .expect("notarization carries receipt signers");
                assert_eq!(signers.len(), n);
                assert!(signers.count() >= quorum);
                if let Some(log) = &self.log {
                    log.lock()
                        .push(format!("report:notarization:{}", not.view()));
                }
                self.notarizations
                    .lock()
                    .entry(not.view())
                    .or_default()
                    .push(not);
            }
            Activity::Certification(c) => {
                let encoded = c.encode();
                let decoded = Notarization::<Scheme<P, F>, D>::decode_cfg(encoded, &cfg)
                    .expect("certification codec round-trip");
                assert_eq!(decoded, c);
                let signers = c
                    .certificate
                    .receipt_signers()
                    .expect("certification carries receipt signers");
                assert_eq!(signers.len(), n);
                assert!(signers.count() >= quorum);
                if let Some(log) = &self.log {
                    log.lock()
                        .push(format!("report:certification:{}", c.view()));
                }
                self.certifications
                    .lock()
                    .entry(c.view())
                    .or_default()
                    .push(c);
            }
            Activity::Nullification(null) => {
                let encoded = null.encode();
                let decoded = Nullification::<Scheme<P, F>>::decode_cfg(encoded, &cfg)
                    .expect("nullification codec round-trip");
                assert_eq!(decoded, null);
                let signers = null
                    .certificate
                    .receipt_signers()
                    .expect("nullification carries receipt signers");
                assert_eq!(signers.len(), n);
                assert!(signers.count() >= quorum);
                if let Some(log) = &self.log {
                    log.lock()
                        .push(format!("report:nullification:{}", null.view()));
                }
                self.nullifications.lock().insert(null.view(), null);
            }
            Activity::Finalization(fin) => {
                let encoded = fin.encode();
                let decoded = Finalization::<Scheme<P, F>, D>::decode_cfg(encoded, &cfg)
                    .expect("finalization codec round-trip");
                assert_eq!(decoded, fin);
                if F::TRANSFER.finalizations() {
                    assert!(
                        fin.certificate.is_finalization(),
                        "signed-finalize reporter must never receive Receipt finalization"
                    );
                    let mut vrng = test_rng();
                    assert!(
                        fin.verify(&mut vrng, &self.scheme, &commonware_parallel::Sequential),
                        "signed-finalize reported finalization must verify"
                    );
                } else {
                    let signers = fin
                        .certificate
                        .receipt_signers()
                        .expect("pure unsigned finalization carries receipt signers");
                    assert_eq!(signers.len(), n);
                    // Finalization comes from |FV(c)| >= Q (Finalize votes and Finalized
                    // statements) or |F(c)| >= W.
                    assert!(
                        signers.count() >= weak,
                        "finalization must carry at least W={weak} distinct in-range signers, got {}",
                        signers.count()
                    );
                }
                let view = fin.view();
                if let Some(log) = &self.log {
                    log.lock().push(format!("report:finalization:{view}"));
                }
                {
                    let mut map = self.finalizations.lock();
                    let entry = map.entry(view).or_insert_with(|| (fin.clone(), 0));
                    assert_eq!(
                        entry.0.proposal, fin.proposal,
                        "conflicting finalization reported locally for view {view}"
                    );
                    entry.1 += 1;
                }
                let mut latest = self.latest.lock();
                if view > *latest {
                    *latest = view;
                }
                let cur = *latest;
                drop(latest);
                self.subscribers.lock().retain(|sub| sub.send_lossy(cur));
            }
            _ => {}
        }
        Feedback::Ok
    }
}

impl<P: PublicKeyTrait, D: Digest, F: Finalizer> Monitor for UnsignedReporter<P, D, F> {
    type Index = View;

    async fn subscribe(&mut self) -> (Self::Index, IndexSubscription<Self::Index>) {
        let (tx, rx) = ring::channel(NZUsize!(1));
        self.subscribers.lock().push(tx);
        let latest = *self.latest.lock();
        (latest, rx)
    }
}

/// Verifies cross-node safety across all honest reporters and checks blocked peers.
async fn assert_cluster_safety<F: Finalizer>(
    reporters: &[UnsignedReporter<PublicKey, Sha256Digest, F>],
    oracle: &mut Oracle<PublicKey, deterministic::Context>,
    allowed_blocked: &HashSet<PublicKey>,
    require_any_blocked: bool,
) {
    let mut agreed: BTreeMap<View, Proposal<Sha256Digest>> = BTreeMap::new();
    for reporter in reporters {
        reporter.assert_local_safety();
        for (view, proposal) in reporter.finalized_map() {
            if let Some(existing) = agreed.get(&view) {
                assert_eq!(
                    *existing, proposal,
                    "honest nodes disagreed on finalization for view {view}"
                );
            } else {
                agreed.insert(view, proposal);
            }
        }
    }
    let mut all_nullified: BTreeSet<View> = BTreeSet::new();
    let mut all_notarized: BTreeMap<View, Vec<Proposal<Sha256Digest>>> = BTreeMap::new();
    for reporter in reporters {
        let nulls = reporter.nullifications.lock();
        let nots = reporter.notarizations.lock();
        all_nullified.extend(nulls.keys().copied());
        for (&v, list) in nots.iter() {
            let entry = all_notarized.entry(v).or_default();
            for not in list {
                if !entry.contains(&not.proposal) {
                    entry.push(not.proposal.clone());
                }
            }
        }
        for (view, proposal) in &agreed {
            assert!(
                !nulls.contains_key(view),
                "view {view} was finalized at one honest node and nullified at another"
            );
            if let Some(list) = nots.get(view) {
                for not in list {
                    assert_eq!(
                        not.proposal, *proposal,
                        "view {view} had conflicting notarization at another honest node"
                    );
                }
            }
        }
    }
    // Verify all finalized proposals lie on one parent-linked chain and every skipped view
    // between a finalized view and its parent was nullified.
    let chain: Vec<(View, Proposal<Sha256Digest>)> = agreed.into_iter().collect();
    for (view, proposal) in &chain {
        assert!(
            proposal.parent < *view,
            "finalized view {view} has parent {} >= view",
            proposal.parent
        );
    }
    for pair in chain.windows(2) {
        let (v_lo, _) = &pair[0];
        let (v_hi, p_hi) = &pair[1];
        assert!(
            p_hi.parent >= *v_lo,
            "finalized view {v_hi} skips over finalized view {v_lo} (parent is {})",
            p_hi.parent
        );
        let mut cur_v = *v_hi;
        let mut cur_parent = p_hi.parent;
        loop {
            for y in (cur_parent.get() + 1)..cur_v.get() {
                let yv = View::new(y);
                assert!(
                    all_nullified.contains(&yv),
                    "skipped view {yv} between parent {cur_parent} and {cur_v} was not nullified"
                );
            }
            if cur_parent == *v_lo {
                break;
            }
            // Intermediate non-finalized parent may be reported notarized or an unreported
            // fast-only certified parent (fast exits emit no Activity::Notarization). This
            // reporter-only walkback stops at the first unreported fast-only parent, while
            // state-level simulations check full record-level ancestry.
            let Some(parents) = all_notarized.get(&cur_parent) else {
                break;
            };
            let next_p = parents
                .iter()
                .find(|p| p.parent >= *v_lo && p.parent < cur_parent)
                .unwrap_or_else(|| {
                    panic!("no notarized ancestor at {cur_parent} links back to {v_lo}")
                });
            cur_v = cur_parent;
            cur_parent = next_p.parent;
        }
    }

    let blocked = oracle.blocked().await.unwrap();
    if require_any_blocked {
        assert!(!blocked.is_empty(), "expected Byzantine peer to be blocked");
    }
    for (blocker, blocked_peer) in &blocked {
        assert!(
            allowed_blocked.contains(blocked_peer),
            "honest peer {blocked_peer:?} was unexpectedly blocked by {blocker:?}"
        );
    }
}

async fn start_unsigned_network(
    context: deterministic::Context,
    peers: Vec<PublicKey>,
    disconnect_on_block: bool,
) -> Oracle<PublicKey, deterministic::Context> {
    start_unsigned_network_for::<Unsigned>(context, peers, disconnect_on_block).await
}

async fn start_unsigned_network_for<F: Finalizer>(
    context: deterministic::Context,
    peers: Vec<PublicKey>,
    disconnect_on_block: bool,
) -> Oracle<PublicKey, deterministic::Context> {
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        SimConfig {
            max_size: max_message_size([max_payload_size::<Sha256Digest, F>(peers.len() as u32)]),
            max_peers_per_set: NZUsize!(peers.len() + 1),
            disconnect_on_block,
            tracked_peer_sets: NZUsize!(1),
        },
        peers,
    )
    .await;
    network.start();
    oracle
}

type Channel = (
    Sender<PublicKey, deterministic::Context>,
    Receiver<PublicKey>,
);

async fn register_validators(
    oracle: &mut Oracle<PublicKey, deterministic::Context>,
    validators: &[PublicKey],
) -> HashMap<PublicKey, Channel> {
    let mut map = HashMap::new();
    for pk in validators {
        let ch = oracle
            .control(pk.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        map.insert(pk.clone(), ch);
    }
    map
}

async fn link_validators(
    oracle: &mut Oracle<PublicKey, deterministic::Context>,
    validators: &[PublicKey],
    link: &Link,
    restrict_to: Option<fn(usize, usize, usize) -> bool>,
) {
    for (i1, v1) in validators.iter().enumerate() {
        for (i2, v2) in validators.iter().enumerate() {
            if v1 == v2 {
                continue;
            }
            if let Some(f) = restrict_to
                && !f(validators.len(), i1, i2)
            {
                continue;
            }
            oracle
                .add_link(v1.clone(), v2.clone(), link.clone())
                .await
                .unwrap();
        }
    }
}

fn count_nonzero_metric_lines(encoded: &str, patterns: &[&str]) -> u32 {
    encoded
        .lines()
        .filter(|line| patterns.iter().all(|p| line.contains(p)))
        .filter(|line| {
            line.split_whitespace()
                .last()
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|n| n > 0)
        })
        .count() as u32
}

#[allow(clippy::too_many_arguments)]
fn spawn_honest_validator<F: Finalizer>(
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKey, deterministic::Context>,
    relay: &Arc<mocks::relay::Relay<Sha256Digest, PublicKey>>,
    scheme: Scheme<PublicKey, F>,
    validator: &PublicKey,
    channel: Channel,
    leader_timeout: Duration,
    certification_timeout: Duration,
    summary_interval: Duration,
) -> (UnsignedReporter<PublicKey, Sha256Digest, F>, Handle<()>) {
    let vctx = context
        .child("validator")
        .with_attribute("public_key", validator);
    let reporter = UnsignedReporter::new(scheme.clone());
    let app_cfg = mocks::application::Config::<Sha256, _> {
        relay: relay.clone(),
        me: validator.clone(),
        propose_latency: (10.0, 5.0),
        verify_latency: (10.0, 5.0),
        certify_latency: (10.0, 5.0),
        should_certify: mocks::application::Certifier::Always,
    };
    let (app_actor, application) =
        mocks::application::Application::new(vctx.child("application"), app_cfg);
    app_actor.start();
    let blocker = oracle.control(validator.clone());
    let cfg = Config {
        scheme,
        elector: RoundRobin::<Sha256>::default(),
        blocker,
        automaton: application.clone(),
        relay: application,
        reporter: reporter.clone(),
        partition: validator.to_string(),
        epoch: TEST_EPOCH,
        floor: Floor::Genesis(mocks::application::genesis::<Sha256>(TEST_EPOCH)),
        replay_buffer: NZUsize!(1024 * 1024),
        write_buffer: NZUsize!(1024 * 1024),
        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        leader_timeout,
        certification_timeout,
        summary_interval,
    };
    let engine = Engine::new(vctx.child("engine"), cfg);
    let handle = engine.start(channel);
    (reporter, handle)
}

async fn wait_for_finalization<F: Finalizer>(
    context: &deterministic::Context,
    reporters: &mut [UnsignedReporter<PublicKey, Sha256Digest, F>],
    target: View,
) {
    let mut waiters = Vec::with_capacity(reporters.len());
    for reporter in reporters.iter_mut() {
        let (mut latest, mut monitor) = reporter.subscribe().await;
        waiters.push(context.child("finalizer").spawn(move |_| async move {
            while latest < target {
                latest = monitor.recv().await.expect("monitor closed early");
            }
        }));
    }
    join_all(waiters).await;
}

// ---------------------------------------------------------------------------
// End-to-end cluster tests
// ---------------------------------------------------------------------------

#[test]
fn test_all_online() {
    let n = 5;
    let target = View::new(50);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(200),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(1),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        for rep in &reporters {
            assert!(!rep.finalized_map().is_empty());
        }
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;

        let metrics = context.encode();
        assert!(count_nonzero_metric_lines(&metrics, &["current_view"]) >= n);
        assert!(count_nonzero_metric_lines(&metrics, &["finalized_view"]) >= n);
        assert!(count_nonzero_metric_lines(&metrics, &["tracked_window"]) >= n);
        assert!(count_nonzero_metric_lines(&metrics, &["summaries_sent"]) >= n);
    });
}

#[test]
fn test_one_offline() {
    let n = 5;
    let target = View::new(50);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        link_validators(
            &mut oracle,
            &fx.participants,
            &link,
            Some(|_, i, j| i != 0 && j != 0),
        )
        .await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().skip(1) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;

        // Offline leader must trigger timeouts on all n - 1 online nodes.
        let metrics = context.encode();
        assert!(count_nonzero_metric_lines(&metrics, &["timeouts_total"]) >= n - 1);
    });
}

fn run_slow_and_lossy(seed: u64) -> String {
    let n = 5;
    let target = View::new(35);
    let cfg = deterministic::Config::new()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(2_000)));
    let runner = deterministic::Runner::new(cfg);
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(200),
            jitter: Duration::from_millis(150),
            success_rate: probability!(0.5),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(3),
                Duration::from_secs(5),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
        context.auditor().state()
    })
}

#[test]
fn test_slow_and_lossy_links() {
    let _ = run_slow_and_lossy(6);
}

#[test]
fn test_determinism() {
    let state1 = run_slow_and_lossy(11);
    let state2 = run_slow_and_lossy(11);
    assert_eq!(state1, state2);
}

#[test]
fn test_partition_then_heal() {
    let n = 10;
    let target = View::new(30);
    let runner = deterministic::Runner::timed(Duration::from_secs(600));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(30),
            jitter: Duration::from_millis(20),
            success_rate: probability!(0.9),
        };
        // Partition into 6|4 (6 = Q - 1 for n = 10, Q = 7) so lowering quorum by 1 fails.
        let same_half: fn(usize, usize, usize) -> bool = |_total, i, j| {
            let split = 6;
            (i < split && j < split) || (i >= split && j >= split)
        };
        let cross_half: fn(usize, usize, usize) -> bool = |_total, i, j| {
            let split = 6;
            (i < split && j >= split) || (i >= split && j < split)
        };
        link_validators(&mut oracle, &fx.participants, &link, Some(same_half)).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        // No finalization may occur while partitioned.
        context.sleep(Duration::from_secs(20)).await;
        for rep in &reporters {
            assert!(
                rep.finalized_map().is_empty(),
                "finalization happened during partition"
            );
        }

        // Heal the partition and wait for all 10 validators to finalize.
        link_validators(&mut oracle, &fx.participants, &link, Some(cross_half)).await;
        wait_for_finalization(&context, &mut reporters, target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

#[test]
fn test_unclean_shutdown() {
    let n = 5;
    let target = View::new(40);
    let mut rng = test_rng();
    let fx = fixture(&mut rng, n);
    let all_generations: ReporterGenerations = Arc::new(Mutex::new(Vec::new()));
    let mut prev_checkpoint = None;

    loop {
        let participants = fx.participants.clone();
        let schemes = fx.schemes.clone();
        let all_generations = all_generations.clone();

        let f = |mut context: deterministic::Context| async move {
            let mut oracle =
                start_unsigned_network(context.child("network"), participants.clone(), true).await;
            let mut channels = register_validators(&mut oracle, &participants).await;
            let link = Link {
                latency: Duration::from_millis(30),
                jitter: Duration::from_millis(20),
                success_rate: probability!(1.0),
            };
            link_validators(&mut oracle, &participants, &link, None).await;

            let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
            let mut reporters = Vec::new();
            let mut _handles = Vec::new();
            for (idx, pk) in participants.iter().enumerate() {
                let ch = channels.remove(pk).unwrap();
                let (rep, h) = spawn_honest_validator(
                    &context,
                    &mut oracle,
                    &relay,
                    schemes[idx].clone(),
                    pk,
                    ch,
                    Duration::from_secs(1),
                    Duration::from_secs(2),
                    Duration::from_millis(300),
                );
                reporters.push(rep);
                _handles.push(h);
            }

            let mut waiters = Vec::new();
            for rep in reporters.iter_mut() {
                let (mut latest, mut monitor) = rep.subscribe().await;
                waiters.push(context.child("finalizer").spawn(move |_| async move {
                    while latest < target {
                        latest = monitor.recv().await.expect("monitor closed");
                    }
                }));
            }

            let wait =
                context.random_range(Duration::from_millis(300)..Duration::from_millis(3000));
            let done = select! {
                _ = context.sleep(wait) => {
                    all_generations.lock().push(reporters.clone());
                    false
                },
                _ = join_all(waiters) => {
                    all_generations.lock().push(reporters.clone());
                    true
                },
            };

            assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
            done
        };

        let (complete, checkpoint) = prev_checkpoint
            .map_or_else(
                || deterministic::Runner::timed(Duration::from_secs(300)),
                deterministic::Runner::from,
            )
            .start_and_recover(f);

        if complete {
            break;
        }
        prev_checkpoint = Some(checkpoint);
    }

    // Cross-generation agreement: no two generations or validators ever disagreed on a view.
    let gens = all_generations.lock();
    assert!(gens.len() >= 2, "expected at least one unclean shutdown");
    let mut global_agreed: BTreeMap<View, Proposal<Sha256Digest>> = BTreeMap::new();
    for generation in gens.iter() {
        for rep in generation {
            rep.assert_local_safety();
            for (view, proposal) in rep.finalized_map() {
                if let Some(prev) = global_agreed.get(&view) {
                    assert_eq!(*prev, proposal, "cross-restart disagreement in view {view}");
                } else {
                    global_agreed.insert(view, proposal);
                }
            }
        }
    }
    assert!(!global_agreed.is_empty());
}

/// Byzantine leader that sends different valid proposals to different peers when it leads,
/// and also sends two conflicting Notarize votes to one peer on a later view to trigger blocking.
struct EquivocatingLeader {
    context: ContextCell<deterministic::Context>,
    scheme: Scheme<PublicKey>,
    elector: crate::simplex::elector::RoundRobinElector<Scheme<PublicKey>>,
    relay: Arc<mocks::relay::Relay<Sha256Digest, PublicKey>>,
    epoch: Epoch,
    genesis: Candidate<Sha256Digest>,
}

impl EquivocatingLeader {
    fn start(mut self, channel: Channel) -> Handle<()> {
        spawn_cell!(self.context, self.run(channel))
    }

    async fn run(mut self, channel: Channel) {
        let (mut sender, mut receiver) = channel;
        let me = self.scheme.me().and_then(|m| m.signer()).unwrap();
        let me_pk = self.scheme.participants().key(me).unwrap().clone();
        let others: Vec<PublicKey> = self
            .scheme
            .participants()
            .iter()
            .filter(|pk| *pk != &me_pk)
            .cloned()
            .collect();
        let mut seen_candidates: BTreeMap<View, Candidate<Sha256Digest>> = BTreeMap::new();
        seen_candidates.insert(View::zero(), self.genesis.clone());
        let mut attacked_views: HashSet<View> = HashSet::new();
        let mut split_attacks = 0usize;

        while let Ok((_peer, bytes)) = receiver.recv().await {
            let Ok(batch) = Batch::<Sha256Digest>::decode_cfg(bytes, &MAX_BATCH_SIZE) else {
                continue;
            };
            for stmt in batch.into_statements() {
                let cand = match stmt {
                    Statement::Notarize(c)
                    | Statement::Notarized(c)
                    | Statement::Finalize(c, _)
                    | Statement::Finalized(c) => c,
                    _ => continue,
                };
                if cand.epoch() != self.epoch {
                    continue;
                }
                seen_candidates
                    .entry(cand.view())
                    .or_insert_with(|| cand.clone());

                let next_view = cand.view().next();
                let next_round = Round::new(self.epoch, next_view);
                if self.elector.elect(next_round, ()) != me || !attacked_views.insert(next_view) {
                    continue;
                }

                let raw_a = (next_round, cand.payload, self.context.random::<u64>()).encode();
                let raw_b = (next_round, cand.payload, self.context.random::<u64>()).encode();
                let dig_a = Sha256::hash(&[&raw_a]);
                let dig_b = Sha256::hash(&[&raw_b]);
                self.relay
                    .broadcast(&me_pk, Recipients::All, (dig_a, raw_a));
                self.relay
                    .broadcast(&me_pk, Recipients::All, (dig_b, raw_b));

                let cand_a = Candidate::new(next_round, cand.view(), cand.id(), dig_a);
                let cand_b = Candidate::new(next_round, cand.view(), cand.id(), dig_b);
                let batch_a = Batch::<Sha256Digest>::new(vec![Statement::Notarize(cand_a)])
                    .unwrap()
                    .encode();
                let batch_b = Batch::<Sha256Digest>::new(vec![Statement::Notarize(cand_b)])
                    .unwrap()
                    .encode();

                // Split peers across two conflicting proposals.
                let mid = others.len() / 2;
                sender.send(Recipients::Some(others[..mid].to_vec()), batch_a, true);
                sender.send(
                    Recipients::Some(others[mid..].to_vec()),
                    batch_b.clone(),
                    true,
                );
                split_attacks += 1;

                // After exercising split-proposal equivocation, also send a direct double-Notarize
                // to one peer so local equivocation blocking is exercised as well.
                if split_attacks >= 2 {
                    sender.send(Recipients::One(others[0].clone()), batch_b, true);
                }
            }
        }
    }
}

#[test]
fn test_byzantine_equivocating_leader() {
    let n = 5;
    let target = View::new(35);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let genesis = Candidate::genesis(
            TEST_EPOCH,
            mocks::application::genesis::<Sha256>(TEST_EPOCH),
        );
        let byz_pk = fx.participants[0].clone();
        let byz_ch = channels.remove(&byz_pk).unwrap();
        let byz = EquivocatingLeader {
            context: ContextCell::new(context.child("equivocator")),
            scheme: fx.schemes[0].clone(),
            elector: RoundRobin::<Sha256>::default().build(fx.schemes[0].participants()),
            relay: relay.clone(),
            epoch: TEST_EPOCH,
            genesis,
        };
        let _byz_handle = byz.start(byz_ch);

        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().skip(1) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        let allowed = HashSet::from([byz_pk]);
        assert_cluster_safety(&reporters, &mut oracle, &allowed, true).await;
    });
}

/// Byzantine peer that sends both Nullify and Finalize for the same view.
#[test]
fn test_byzantine_nullify_and_finalize() {
    let n = 5;
    let target = View::new(30);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let byz_pk = fx.participants[0].clone();
        let (mut byz_tx, mut byz_rx) = channels.remove(&byz_pk).unwrap();
        let _byz_handle = context.child("nuller").spawn(move |_| async move {
            let mut sent_views = HashSet::new();
            while let Ok((_peer, bytes)) = byz_rx.recv().await {
                let Ok(batch) = Batch::<Sha256Digest>::decode_cfg(bytes, &MAX_BATCH_SIZE) else {
                    continue;
                };
                for stmt in batch.into_statements() {
                    if let Statement::Notarize(cand) = stmt
                        && sent_views.insert(cand.view())
                    {
                        let attack = Batch::<Sha256Digest>::new(vec![
                            Statement::Nullify(cand.round),
                            Statement::Finalize(cand, Signature),
                        ])
                        .unwrap()
                        .encode();
                        byz_tx.send(Recipients::All, attack, true);
                    }
                }
            }
        });

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().skip(1) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        let allowed = HashSet::from([byz_pk]);
        assert_cluster_safety(&reporters, &mut oracle, &allowed, true).await;
    });
}

/// Sender wrapper that votes normally to everyone except stripping Finalize and Finalized
/// statements on messages sent to `victim`.
#[derive(Clone)]
struct WithholdingSender {
    inner: Sender<PublicKey, deterministic::Context>,
    participants: Vec<PublicKey>,
    me: PublicKey,
    victim: PublicKey,
}

struct WithholdingChecked<'a> {
    inner: &'a mut Sender<PublicKey, deterministic::Context>,
    participants: &'a [PublicKey],
    me: &'a PublicKey,
    victim: &'a PublicKey,
}

impl CheckedSender for WithholdingChecked<'_> {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.participants
            .iter()
            .filter(|pk| *pk != self.me)
            .cloned()
            .collect()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        let Ok(batch) = Batch::<Sha256Digest>::decode_cfg(bytes.clone(), &MAX_BATCH_SIZE) else {
            let _ = self.inner.send(Recipients::All, bytes, priority);
            return Unreliable::new(Feedback::Ok);
        };
        let filtered: Vec<_> = batch
            .into_statements()
            .into_iter()
            .filter(|s| !matches!(s, Statement::Finalize(_, _) | Statement::Finalized(_)))
            .collect();

        let non_victim: Vec<PublicKey> = self
            .participants
            .iter()
            .filter(|pk| *pk != self.me && *pk != self.victim)
            .cloned()
            .collect();
        let _ = self
            .inner
            .send(Recipients::Some(non_victim), bytes, priority);
        if let Some(victim_batch) = Batch::new(filtered) {
            let _ = self.inner.send(
                Recipients::One(self.victim.clone()),
                victim_batch.encode(),
                priority,
            );
        }
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for WithholdingSender {
    type PublicKey = PublicKey;
    type Checked<'a> = WithholdingChecked<'a>;

    fn check(
        &mut self,
        _recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(WithholdingChecked {
            inner: &mut self.inner,
            participants: &self.participants,
            me: &self.me,
            victim: &self.victim,
        })
    }
}

/// A peer votes normally everywhere except withholding Finalize and Finalized from one victim.
#[test]
fn test_withhold_finalize_from_victim() {
    let n = 4;
    let target = View::new(30);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let victim = fx.participants[3].clone();

        // Node 0 uses a normal engine wrapped with WithholdingSender targeting node 3.
        let withholder_pk = fx.participants[0].clone();
        let (w_tx, w_rx) = channels.remove(&withholder_pk).unwrap();
        let w_sender = WithholdingSender {
            inner: w_tx,
            participants: fx.participants.clone(),
            me: withholder_pk.clone(),
            victim,
        };
        let w_ctx = context
            .child("validator")
            .with_attribute("public_key", &withholder_pk);
        let w_rep = UnsignedReporter::new(fx.schemes[0].clone());
        let (w_app_actor, w_app) = mocks::application::Application::new(
            w_ctx.child("application"),
            mocks::application::Config::<Sha256, _> {
                relay: relay.clone(),
                me: withholder_pk.clone(),
                propose_latency: (10.0, 5.0),
                verify_latency: (10.0, 5.0),
                certify_latency: (10.0, 5.0),
                should_certify: mocks::application::Certifier::Always,
            },
        );
        w_app_actor.start();
        let w_engine = Engine::new(
            w_ctx.child("engine"),
            Config {
                scheme: fx.schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: oracle.control(withholder_pk.clone()),
                automaton: w_app.clone(),
                relay: w_app,
                reporter: w_rep,
                partition: withholder_pk.to_string(),
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(mocks::application::genesis::<Sha256>(TEST_EPOCH)),
                replay_buffer: NZUsize!(1024 * 1024),
                write_buffer: NZUsize!(1024 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                summary_interval: Duration::from_millis(500),
            },
        );
        let _w_handle = w_engine.start((w_sender, w_rx));

        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().skip(1) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

/// A node stays offline while the cluster finalizes many views, then boots and joins.
/// It must learn finality from peers' Finalized statements and finalize new views.
#[test]
fn test_offline_node_returns_and_learns_finality() {
    let n = 5;
    let offline_advance = View::new(25);
    let final_target = View::new(45);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(30),
            jitter: Duration::from_millis(20),
            success_rate: probability!(0.9),
        };
        // Node 0 starts unlinked and stopped.
        link_validators(
            &mut oracle,
            &fx.participants,
            &link,
            Some(|_, i, j| i != 0 && j != 0),
        )
        .await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().skip(1) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        // Let nodes 1..5 finalize well past view 25 while node 0 is completely offline.
        wait_for_finalization(&context, &mut reporters, offline_advance).await;

        // Bring node 0 online and connect its links.
        let pk0 = fx.participants[0].clone();
        let ch0 = channels.remove(&pk0).unwrap();
        let (rep0, h0) = spawn_honest_validator(
            &context,
            &mut oracle,
            &relay,
            fx.schemes[0].clone(),
            &pk0,
            ch0,
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_millis(500),
        );
        _handles.push(h0);
        reporters.insert(0, rep0);
        link_validators(
            &mut oracle,
            &fx.participants,
            &link,
            Some(|_, i, j| i == 0 || j == 0),
        )
        .await;

        // Every node including returning node 0 must reach final_target.
        wait_for_finalization(&context, &mut reporters, final_target).await;
        assert!(
            reporters[0]
                .finalized_map()
                .keys()
                .any(|v| *v >= offline_advance),
            "returning node did not learn finality at or above offline_advance"
        );
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

// ---------------------------------------------------------------------------
// Actor binding-rule tests
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RecordingBlocker {
    blocked: Arc<Mutex<Vec<PublicKey>>>,
}

impl RecordingBlocker {
    fn new() -> Self {
        Self {
            blocked: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn blocked(&self) -> Vec<PublicKey> {
        self.blocked.lock().clone()
    }
}

impl Blocker for RecordingBlocker {
    type PublicKey = PublicKey;

    fn block(&mut self, peer: Self::PublicKey) -> Feedback {
        self.blocked.lock().push(peer);
        Feedback::Ok
    }

    fn blocked(&mut self) -> BlockedSubscription<Self::PublicKey> {
        let (_tx, rx) = ring::channel(NZUsize!(1));
        rx
    }
}

/// In-memory single-node channel for deterministic actor binding-rule tests.
#[derive(Clone)]
struct FakeSender {
    sent: SentLog,
    log: Option<Arc<Mutex<Vec<String>>>>,
}

impl FakeSender {
    fn new(log: Option<Arc<Mutex<Vec<String>>>>) -> Self {
        Self {
            sent: Arc::new(Mutex::new(Vec::new())),
            log,
        }
    }

    fn sent_statements(&self) -> Vec<(Vec<Statement<Sha256Digest>>, bool)> {
        self.sent.lock().clone()
    }
}

struct FakeChecked {
    sent: SentLog,
    log: Option<Arc<Mutex<Vec<String>>>>,
}

impl CheckedSender for FakeChecked {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        Vec::new()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        let batch = Batch::<Sha256Digest>::decode_cfg(bytes, &MAX_BATCH_SIZE)
            .expect("actor emitted valid batch");
        if let Some(log) = &self.log {
            log.lock()
                .push(format!("send:prio={priority}:len={}", batch.len()));
        }
        self.sent.lock().push((batch.into_statements(), priority));
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for FakeSender {
    type PublicKey = PublicKey;
    type Checked<'a> = FakeChecked;

    fn check(
        &mut self,
        _recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(FakeChecked {
            sent: self.sent.clone(),
            log: self.log.clone(),
        })
    }
}

#[derive(Debug)]
struct FakeReceiver {
    rx: commonware_utils::channel::mpsc::UnboundedReceiver<(PublicKey, commonware_runtime::IoBuf)>,
}

impl P2pReceiver for FakeReceiver {
    type Error = std::io::Error;
    type PublicKey = PublicKey;

    async fn recv(&mut self) -> Result<(Self::PublicKey, commonware_runtime::IoBuf), Self::Error> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))
    }

    fn capacity(&self) -> NonZeroUsize {
        NZUsize!(1024)
    }
}

#[derive(Clone, Copy)]
enum AppMode {
    AcceptAll,
    DropPropose,
    DropVerify,
    DropCertify,
}

#[derive(Clone)]
struct ScriptedApp {
    mode: AppMode,
    propose_calls: Arc<AtomicUsize>,
    verify_calls: Arc<AtomicUsize>,
    certify_calls: Arc<AtomicUsize>,
    log: Option<Arc<Mutex<Vec<String>>>>,
}

impl ScriptedApp {
    fn new(mode: AppMode, log: Option<Arc<Mutex<Vec<String>>>>) -> Self {
        Self {
            mode,
            propose_calls: Arc::new(AtomicUsize::new(0)),
            verify_calls: Arc::new(AtomicUsize::new(0)),
            certify_calls: Arc::new(AtomicUsize::new(0)),
            log,
        }
    }
}

impl Automaton for ScriptedApp {
    type Context = Context<Sha256Digest, PublicKey>;
    type Digest = Sha256Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        self.propose_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(log) = &self.log {
            log.lock()
                .push(format!("app:propose:{}", context.round.view()));
        }
        let (tx, rx) = oneshot::channel();
        if !matches!(self.mode, AppMode::DropPropose) {
            let payload = Sha256::hash(&[&context.round.view().get().to_be_bytes()]);
            tx.send_lossy(payload);
        }
        rx
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        _payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(log) = &self.log {
            log.lock()
                .push(format!("app:verify:{}", context.round.view()));
        }
        let (tx, rx) = oneshot::channel();
        if !matches!(self.mode, AppMode::DropVerify) {
            tx.send_lossy(true);
        }
        rx
    }
}

impl CertifiableAutomaton for ScriptedApp {
    async fn certify(&mut self, round: Round, _payload: Self::Digest) -> oneshot::Receiver<bool> {
        self.certify_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(log) = &self.log {
            log.lock().push(format!("app:certify:{}", round.view()));
        }
        let (tx, rx) = oneshot::channel();
        if !matches!(self.mode, AppMode::DropCertify) {
            tx.send_lossy(true);
        }
        rx
    }
}

impl RelayTrait for ScriptedApp {
    type Digest = Sha256Digest;
    type PublicKey = PublicKey;
    type Plan = Plan<PublicKey>;

    fn broadcast(&mut self, _payload: Self::Digest, plan: Self::Plan) -> Feedback {
        if let Some(log) = &self.log
            && let Plan::Propose { round } = plan
        {
            log.lock().push(format!("relay:{}", round.view()));
        }
        Feedback::Ok
    }
}

/// Verifies blocking rules: non-participants, malformed bytes, and State faults block,
/// wrong-epoch messages and excess Echo/Notarized statements are silently dropped.
#[test]
fn test_sender_blocking_and_wrong_epoch() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let outsider = PrivateKey::random(&mut context).public_key();
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));

        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let blocker = RecordingBlocker::new();
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let reporter = UnsignedReporter::new(fx.schemes[0].clone());

        let engine = Engine::new(
            context.child("engine"),
            Config {
                scheme: fx.schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: blocker.clone(),
                automaton: app.clone(),
                relay: app,
                reporter,
                partition: "blocking_test".to_string(),
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(5),
                certification_timeout: Duration::from_secs(10),
                summary_interval: Duration::from_secs(1),
            },
        );
        let _handle = engine.start((fake_tx, FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(10)).await;

        // 1. Non-participant is blocked.
        let c1 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(1)),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([1u8; 32]),
        );
        let valid_batch = Batch::<Sha256Digest>::new(vec![Statement::Notarize(c1.clone())])
            .unwrap()
            .encode();
        let _ = in_tx.send((outsider.clone(), valid_batch.into()));
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(blocker.blocked(), vec![outsider]);

        // 2. Wrong epoch from honest participant is silently dropped (never blocked).
        let wrong_epoch_cand = Candidate::new(
            Round::new(Epoch::new(TEST_EPOCH.get() + 1), View::new(1)),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([2u8; 32]),
        );
        let wrong_epoch_batch =
            Batch::<Sha256Digest>::new(vec![Statement::Notarize(wrong_epoch_cand)])
                .unwrap()
                .encode();
        let _ = in_tx.send((fx.participants[1].clone(), wrong_epoch_batch.into()));
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(blocker.blocked().len(), 1);

        // 3. Malformed bytes from participant 1 block participant 1.
        let _ = in_tx.send((
            fx.participants[1].clone(),
            commonware_runtime::IoBuf::from(vec![0xFFu8]),
        ));
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(blocker.blocked().len(), 2);
        assert_eq!(blocker.blocked()[1], fx.participants[1]);

        // 4. Conflicting Notarize from participant 2 blocks participant 2.
        let c1_alt = Candidate::new(
            Round::new(TEST_EPOCH, View::new(1)),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([9u8; 32]),
        );
        let conflict_batch = Batch::<Sha256Digest>::new(vec![
            Statement::Notarize(c1.clone()),
            Statement::Notarize(c1_alt),
        ])
        .unwrap()
        .encode();
        let _ = in_tx.send((fx.participants[2].clone(), conflict_batch.into()));
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(blocker.blocked().len(), 3);
        assert_eq!(blocker.blocked()[2], fx.participants[2]);

        // 5. Nullify + Finalize from participant 3 blocks participant 3.
        let nf_batch = Batch::<Sha256Digest>::new(vec![
            Statement::Nullify(c1.round),
            Statement::Finalize(c1, Signature),
        ])
        .unwrap()
        .encode();
        let _ = in_tx.send((fx.participants[3].clone(), nf_batch.into()));
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(blocker.blocked().len(), 4);
        assert_eq!(blocker.blocked()[3], fx.participants[3]);
        let metrics = context.encode();
        assert!(count_nonzero_metric_lines(&metrics, &["blocked_peers_total"]) >= 4);
    });
}

/// Verifies that t_a is never cancelled by a proposal or Q1, that t_s ticks forever,
/// and that sends that unblock peers go out before awaiting the application.
#[test]
fn test_timers_ta_never_cancelled_and_sends_before_app_await() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let elector: RoundRobinElector<Scheme<PublicKey>> =
            RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        // Pick a participant that is NOT the leader of view 1.
        let leader1 = elector.elect(Round::new(TEST_EPOCH, View::new(1)), ());
        let me_idx = (0..4usize)
            .find(|&i| Participant::from_usize(i) != leader1)
            .unwrap();
        let leader_idx = leader1.get() as usize;

        let log = Arc::new(Mutex::new(Vec::new()));
        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(Some(log.clone()));
        let blocker = RecordingBlocker::new();
        // DropCertify keeps the node in view 1 after Q1 so t_l and t_a can be observed in view 1.
        let app = ScriptedApp::new(AppMode::DropCertify, Some(log.clone()));
        let reporter = UnsignedReporter::new(fx.schemes[me_idx].clone()).with_log(log.clone());

        let engine = Engine::new(
            context.child("engine"),
            Config {
                scheme: fx.schemes[me_idx].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: blocker.clone(),
                automaton: app.clone(),
                relay: app,
                reporter,
                partition: "timers_test".to_string(),
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                // Valid timer ordering (t_s < t_l < t_a) with separated deadlines so t_l (3s),
                // t_a (5s), and subsequent t_s ticks (every 2s) can each be observed distinctly.
                leader_timeout: Duration::from_secs(3),
                certification_timeout: Duration::from_secs(5),
                summary_interval: Duration::from_secs(2),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(10)).await;

        // Deliver Q = 3 Notarize votes (leader + 2 peers) so Q1 forms and fast(c1) latches while
        // certification stays pending, keeping the node in view 1.
        let c1 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(1)),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([7u8; 32]),
        );
        let b = Batch::<Sha256Digest>::new(vec![Statement::Notarize(c1.clone())])
            .unwrap()
            .encode();
        let _ = in_tx.send((fx.participants[leader_idx].clone(), b.clone().into()));
        for (idx, pk) in fx.participants.iter().enumerate() {
            if idx != me_idx && idx != leader_idx {
                let _ = in_tx.send((pk.clone(), b.clone().into()));
            }
        }
        context.sleep(Duration::from_millis(50)).await;

        // Verify Notarized(c1) was sent and live sends happened before app:certify.
        let sent_before_ta = fake_tx.sent_statements();
        assert!(
            sent_before_ta.iter().any(|(stmts, prio)| {
                *prio
                    && stmts
                        .iter()
                        .any(|s| matches!(s, Statement::Notarized(c) if c == &c1))
            }),
            "expected priority Notarized vote after Q1"
        );
        {
            let events = log.lock();
            let first_send = events.iter().position(|e| e.starts_with("send:prio=true"));
            let first_certify = events.iter().position(|e| e == "app:certify:1");
            assert!(first_send.is_some() && first_certify.is_some());
            assert!(
                first_send.unwrap() < first_certify.unwrap(),
                "live vote send must precede await on automaton.certify: {events:?}"
            );
        }

        // Advance to t = 4.5s (past t_l = 3s, before t_a = 5s, after t_l reset t_s to 5s).
        // Because the leader's proposal was received, t_l must not send Nullify(1).
        context.sleep(Duration::from_millis(4440)).await;
        let sent_at_4_5s = fake_tx.sent_statements();
        assert!(
            !sent_at_4_5s
                .iter()
                .any(|(stmts, _)| stmts.iter().any(|s| matches!(s, Statement::Nullify(_)))),
            "t_l must not send Nullify once a leader proposal is held"
        );
        let count_before_ta = sent_at_4_5s.len();
        // Advance across t_a = 5s: t_a is never cancelled by a proposal or Q1, so it fires,
        // sends Nullify(1), and emits a non-priority summary carrying own Notarized(c1).
        context.sleep(Duration::from_secs(1)).await;
        let sent_after_ta = fake_tx.sent_statements();
        assert!(
            sent_after_ta.len() > count_before_ta,
            "t_a must fire and send summary"
        );
        assert!(
            sent_after_ta[count_before_ta..]
                .iter()
                .any(|(stmts, _)| stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Nullify(r) if r.view() == View::new(1)))),
            "t_a must still fire and send Nullify(1) when certification does not finish"
        );
        assert!(
            sent_after_ta[count_before_ta..]
                .iter()
                .any(|(stmts, prio)| !*prio
                    && stmts
                        .iter()
                        .any(|s| matches!(s, Statement::Notarized(c) if c == &c1))),
            "t_a summary must include own Notarized(c1)"
        );

        // Advance past two t_s intervals (5s): summaries must continue ticking forever.
        let count_before_ts = fake_tx.sent_statements().len();
        context.sleep(Duration::from_secs(5)).await;
        assert!(
            fake_tx.sent_statements().len() >= count_before_ts + 2,
            "t_s summary timer must keep ticking forever"
        );
        assert!(blocker.blocked().is_empty());
    });
}

/// Verifies dropped propose/verify/certify responses and that certify is never retried.
#[test]
fn test_dropped_app_responses_and_certify_never_retried() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let elector: RoundRobinElector<Scheme<PublicKey>> =
            RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        let leader1 = elector
            .elect(Round::new(TEST_EPOCH, View::new(1)), ())
            .get() as usize;
        let follower1 = (0..4usize).find(|&i| i != leader1).unwrap();

        // 1. Dropped propose triggers Nullify(1).
        {
            let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let app = ScriptedApp::new(AppMode::DropPropose, None);
            let engine = Engine::new(
                context.child("drop_propose"),
                Config {
                    scheme: fx.schemes[leader1].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx.schemes[leader1].clone()),
                    partition: "drop_propose".to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(20),
                    summary_interval: Duration::from_secs(1),
                },
            );
            let handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(20)).await;
            assert!(fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Nullify(r) if r.view() == View::new(1)))
            }));
            handle.abort();
        }

        // 2. Dropped verify triggers Nullify(1).
        {
            let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let app = ScriptedApp::new(AppMode::DropVerify, None);
            let engine = Engine::new(
                context.child("drop_verify"),
                Config {
                    scheme: fx.schemes[follower1].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx.schemes[follower1].clone()),
                    partition: "drop_verify".to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(20),
                    summary_interval: Duration::from_secs(1),
                },
            );
            let handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(10)).await;
            let c1 = Candidate::new(
                Round::new(TEST_EPOCH, View::new(1)),
                View::zero(),
                genesis.id(),
                Sha256Digest::from([3u8; 32]),
            );
            let _ = in_tx.send((
                fx.participants[leader1].clone(),
                Batch::<Sha256Digest>::new(vec![Statement::Notarize(c1)])
                    .unwrap()
                    .encode()
                    .into(),
            ));
            context.sleep(Duration::from_millis(20)).await;
            assert!(fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Nullify(r) if r.view() == View::new(1)))
            }));
            handle.abort();
        }

        // 3. Dropped certify does NOT nullify and is NEVER retried.
        {
            let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let app = ScriptedApp::new(AppMode::DropCertify, None);
            let certify_calls = app.certify_calls.clone();
            let engine = Engine::new(
                context.child("drop_certify"),
                Config {
                    scheme: fx.schemes[follower1].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx.schemes[follower1].clone()),
                    partition: "drop_certify".to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(20),
                    summary_interval: Duration::from_secs(1),
                },
            );
            let handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(10)).await;
            let c1 = Candidate::new(
                Round::new(TEST_EPOCH, View::new(1)),
                View::zero(),
                genesis.id(),
                Sha256Digest::from([4u8; 32]),
            );
            let notarize_b = Batch::<Sha256Digest>::new(vec![Statement::Notarize(c1.clone())])
                .unwrap()
                .encode();
            let notarized_b = Batch::<Sha256Digest>::new(vec![Statement::Notarized(c1)])
                .unwrap()
                .encode();
            for (idx, pk) in fx.participants.iter().enumerate() {
                if idx != follower1 {
                    let _ = in_tx.send((pk.clone(), notarize_b.clone().into()));
                    let _ = in_tx.send((pk.clone(), notarized_b.clone().into()));
                }
            }
            context.sleep(Duration::from_millis(50)).await;
            assert_eq!(
                certify_calls.load(Ordering::SeqCst),
                1,
                "certify called once and never retried"
            );
            assert!(
                !fake_tx
                    .sent_statements()
                    .iter()
                    .any(|(stmts, _)| { stmts.iter().any(|s| matches!(s, Statement::Nullify(_))) }),
                "dropped certify must not trigger Nullify"
            );
            handle.abort();
        }
    });
}

/// Verifies journal replay re-reports durable finalizations above the floor, sends nothing
/// before end_replay, and prunes journal sections strictly below the durable finalization view.
#[test]
fn test_journal_replay_re_reports_and_pruning() {
    let partition = "replay_prune_test".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let c1 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([11u8; 32]),
    );
    let c2 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(2)),
        View::new(1),
        c1.id(),
        Sha256Digest::from([22u8; 32]),
    );

    // Phase 1: run engine, finalize view 1 and view 2 so section 1 is pruned and section 2 stays.
    let fx1 = fx.clone();
    let c1_a = c1;
    let c2_a = c2.clone();
    let part1 = partition.clone();
    let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(30)).start_and_recover(
        |context| async move {
            let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let app = ScriptedApp::new(AppMode::AcceptAll, None);
            let reporter = UnsignedReporter::new(fx1.schemes[0].clone());
            let engine = Engine::new(
                context.child("engine"),
                Config {
                    scheme: fx1.schemes[0].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: reporter.clone(),
                    partition: part1.clone(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(20),
                    summary_interval: Duration::from_secs(1),
                },
            );
            let _handle = engine.start((fake_tx, FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(10)).await;

            // Feed Q = 3 Finalize votes for view 1 and view 2.
            let fin1 = Batch::<Sha256Digest>::new(vec![Statement::Finalize(c1_a, Signature)])
                .unwrap()
                .encode();
            let fin2 = Batch::<Sha256Digest>::new(vec![Statement::Finalize(c2_a, Signature)])
                .unwrap()
                .encode();
            for pk in fx1.participants.iter().skip(1) {
                let _ = in_tx.send((pk.clone(), fin1.clone().into()));
            }
            context.sleep(Duration::from_millis(20)).await;
            for pk in fx1.participants.iter().skip(1) {
                let _ = in_tx.send((pk.clone(), fin2.clone().into()));
            }
            context.sleep(Duration::from_millis(30)).await;
            assert_eq!(reporter.finalization_count(View::new(1)), 1);
            assert_eq!(reporter.finalization_count(View::new(2)), 1);
        },
    );

    // Phase 2: restart over the checkpointed storage.
    // Confirm section 1 was pruned on disk, section 2 holds Finalized(c2), and restart re-reports c2.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        // Inspect journal directly before restarting engine.
        {
            let mut replay = Journal::<_, Record<Sha256Digest>>::init(
                context.child("inspect"),
                JConfig {
                    partition: partition.clone(),
                    compression: None,
                    codec_config: (4, ()),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(64 * 1024),
                    replay_buffer: NZUsize!(64 * 1024),
                },
                ReadOptions::DONT_CACHE,
            )
            .await
            .unwrap();
            let mut sections = BTreeSet::new();
            let mut saw_fin2 = false;
            while let Some(item) = replay.next().await {
                let (section, _, _, rec) = item.unwrap();
                sections.insert(section);
                if matches!(rec, Record::Finalized { ref candidate, .. } if candidate == &c2) {
                    saw_fin2 = true;
                }
            }
            let _ = replay.finish().unwrap();
            assert!(!sections.contains(&1), "section 1 should have been pruned");
            assert!(sections.contains(&2), "section 2 must remain on disk");
            assert!(saw_fin2, "Finalized(c2) must be durable on disk");
        }

        // Now boot the engine and verify Finalized(c2) is re-reported on end_replay.
        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let reporter = UnsignedReporter::new(fx.schemes[0].clone());
        let engine = Engine::new(
            context.child("engine_restart"),
            Config {
                scheme: fx.schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: reporter.clone(),
                partition,
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(10),
                certification_timeout: Duration::from_secs(20),
                summary_interval: Duration::from_secs(1),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(20)).await;
        assert_eq!(
            reporter.finalization_count(View::new(2)),
            1,
            "restart must re-report durable finalization above configured floor"
        );
        // Restart is not a timeout: no Nullify sent before t_l.
        assert!(
            !fake_tx
                .sent_statements()
                .iter()
                .any(|(stmts, _)| { stmts.iter().any(|s| matches!(s, Statement::Nullify(_))) }),
            "restart must arm fresh timers and not nullify immediately"
        );
    });
}

/// Verifies the actor drops inbound batches whose sender is the node itself without counting or
/// blocking itself.
#[test]
fn test_actor_drops_self_sent_batches() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let blocker = RecordingBlocker::new();
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let reporter = UnsignedReporter::new(fx.schemes[0].clone());

        let engine = Engine::new(
            context.child("engine"),
            Config {
                scheme: fx.schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: blocker.clone(),
                automaton: app.clone(),
                relay: app,
                reporter,
                partition: "self_drop_test".to_string(),
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(10),
                certification_timeout: Duration::from_secs(20),
                summary_interval: Duration::from_secs(1),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(10)).await;

        // Send a conflicting pair of Notarize votes attributed to self: must be dropped silently
        // (neither counted nor blocking self).
        let c1 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(1)),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([1u8; 32]),
        );
        let c2 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(1)),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([2u8; 32]),
        );
        let conflict =
            Batch::<Sha256Digest>::new(vec![Statement::Notarize(c1), Statement::Notarize(c2)])
                .unwrap()
                .encode();
        let _ = in_tx.send((fx.participants[0].clone(), conflict.into()));
        context.sleep(Duration::from_millis(50)).await;

        assert!(
            blocker.blocked().is_empty(),
            "actor must drop self-sent statements rather than processing or blocking self"
        );
    });
}

/// Verifies a configured floor survives a restart with a lower floor and is never reported as
/// an ordinary Activity::Finalization.
#[test]
fn test_actor_configured_floor_lower_restart_reports_nothing() {
    let partition = "floor_lower_restart_test".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let c5 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(5)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([55u8; 32]),
    );

    // Phase 1: boot with Floor::Finalized(c5) on an empty journal.
    let fx1 = fx.clone();
    let c5_a = c5.clone();
    let part1 = partition.clone();
    let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(30)).start_and_recover(
        |context| async move {
            let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let app = ScriptedApp::new(AppMode::AcceptAll, None);
            let reporter = UnsignedReporter::new(fx1.schemes[0].clone());
            let engine = Engine::new(
                context.child("engine_floor"),
                Config {
                    scheme: fx1.schemes[0].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: reporter.clone(),
                    partition: part1,
                    epoch: TEST_EPOCH,
                    floor: Floor::Finalized(c5_a),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    summary_interval: Duration::from_millis(200),
                },
            );
            let _handle = engine.start((fake_tx, FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(50)).await;
            assert_eq!(reporter.finalization_count(View::new(5)), 0);
        },
    );

    // Phase 2: restart over the same journal with a lower configured floor (Genesis).
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let reporter = UnsignedReporter::new(fx.schemes[0].clone());
        let engine = Engine::new(
            context.child("engine_lower_restart"),
            Config {
                scheme: fx.schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: reporter.clone(),
                partition,
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                summary_interval: Duration::from_millis(200),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(300)).await;

        assert_eq!(
            reporter.finalization_count(View::new(5)),
            0,
            "configured floor must never be reported as Activity::Finalization"
        );
        assert!(
            fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Finalized(c) if c == &c5))
            }),
            "restarted node must preserve configured floor c5 and advertise Finalized(c5)"
        );
    });
}

#[test]
#[should_panic(expected = "leader timeout must be greater than summary interval")]
fn test_config_rejects_summary_interval_ge_leader_timeout() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let app = ScriptedApp::new(AppMode::AcceptAll, None);
    let cfg = Config {
        scheme: fx.schemes[0].clone(),
        elector: RoundRobin::<Sha256>::default(),
        blocker: RecordingBlocker::new(),
        automaton: app.clone(),
        relay: app,
        reporter: UnsignedReporter::new(fx.schemes[0].clone()),
        partition: "cfg_timer_check".to_string(),
        epoch: TEST_EPOCH,
        floor: Floor::Genesis(genesis.payload),
        replay_buffer: NZUsize!(64 * 1024),
        write_buffer: NZUsize!(64 * 1024),
        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        leader_timeout: Duration::from_secs(1),
        certification_timeout: Duration::from_secs(2),
        summary_interval: Duration::from_secs(1),
    };
    cfg.assert();
}

/// Verifies coincident leader/advance and summary deadlines emit at most B summary batches.
#[test]
fn test_coincident_timers_respect_summary_batch_bound() {
    let partition = "coincident_timers_test".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let elector: RoundRobinElector<Scheme<PublicKey>> =
        RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
    let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
    let leader301 = elector.elect(Round::new(TEST_EPOCH, View::new(301)), ());
    let me_idx = (0..4usize)
        .find(|&i| Participant::from_usize(i) != leader301)
        .unwrap();

    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        // Pre-populate journal with 300 nullified views carrying own Notarized votes so a
        // full summary emits MAX_SUMMARY_BATCHES_PER_TICK (4) batches.
        {
            let replay = Journal::<_, Record<Sha256Digest>>::init(
                context.child("seed_journal"),
                JConfig {
                    partition: partition.clone(),
                    compression: None,
                    codec_config: (4, ()),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(64 * 1024),
                    replay_buffer: NZUsize!(64 * 1024),
                },
                ReadOptions::DONT_CACHE,
            )
            .await
            .unwrap();
            let mut journal = replay.finish().unwrap();
            let mut sections = BTreeSet::new();
            for v in 1..=300u64 {
                let r = Round::new(TEST_EPOCH, View::new(v));
                let mut p = [0u8; 32];
                p[..8].copy_from_slice(&v.to_be_bytes());
                let c = Candidate::new(r, View::zero(), genesis.id(), Sha256Digest::from(p));
                let (j, _, _) = journal.append(v, &Record::Vote(Vote::Notarized(c))).await.unwrap();
                let (j, _, _) = j
                    .append(
                        v,
                        &Record::Nullified {
                            round: r,
                            signers: cert.clone(),
                        },
                    )
                    .await
                    .unwrap();
                journal = j;
                sections.insert(v);
            }
            let _ = journal.sync(sections).await.unwrap();
        }

        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("engine_coincident"),
            Config {
                scheme: fx.schemes[me_idx].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(fx.schemes[me_idx].clone()),
                partition,
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(2),
                certification_timeout: Duration::from_secs(4),
                summary_interval: Duration::from_secs(1),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));

        // Let the t = 1s summary tick finish.
        context.sleep(Duration::from_millis(1500)).await;
        let summaries_before = fake_tx
            .sent_statements()
            .iter()
            .filter(|(_, prio)| !*prio)
            .count();

        // Advance across t = 2s where leader_deadline == summary_deadline == 2s.
        context.sleep(Duration::from_millis(1000)).await;
        let summaries_after = fake_tx
            .sent_statements()
            .iter()
            .filter(|(_, prio)| !*prio)
            .count();
        let emitted_at_2s = summaries_after - summaries_before;
        assert!(
            emitted_at_2s <= MAX_SUMMARY_BATCHES_PER_TICK,
            "coincident leader and summary timers emitted {emitted_at_2s} summary batches (max {MAX_SUMMARY_BATCHES_PER_TICK})"
        );
    });
}

/// Sender that drops every priority live vote while recording non-priority summaries.
#[derive(Clone)]
struct DroppingLiveSender {
    summaries: Arc<Mutex<Vec<Vec<Statement<Sha256Digest>>>>>,
    dropped_live: Arc<AtomicUsize>,
}

struct DroppingLiveChecked {
    summaries: Arc<Mutex<Vec<Vec<Statement<Sha256Digest>>>>>,
    dropped_live: Arc<AtomicUsize>,
}

impl CheckedSender for DroppingLiveChecked {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        Vec::new()
    }

    fn send(self, message: impl Into<IoBufs>, priority: bool) -> Unreliable<Feedback> {
        if priority {
            self.dropped_live.fetch_add(1, Ordering::SeqCst);
            return Unreliable::new(Feedback::Ok);
        }
        let bytes = message.into().coalesce();
        let batch = Batch::<Sha256Digest>::decode_cfg(bytes, &MAX_BATCH_SIZE)
            .expect("actor emitted valid summary batch");
        self.summaries.lock().push(batch.into_statements());
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for DroppingLiveSender {
    type PublicKey = PublicKey;
    type Checked<'a> = DroppingLiveChecked;

    fn check(
        &mut self,
        _recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(DroppingLiveChecked {
            summaries: self.summaries.clone(),
            dropped_live: self.dropped_live.clone(),
        })
    }
}

/// Verifies that a dropped live vote is delivered by the next periodic summary.
#[test]
fn test_actor_dropped_live_vote_recovered_by_summary() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let elector: RoundRobinElector<Scheme<PublicKey>> =
            RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        let leader1 = elector
            .elect(Round::new(TEST_EPOCH, View::new(1)), ())
            .get() as usize;

        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let summaries = Arc::new(Mutex::new(Vec::new()));
        let dropped_live = Arc::new(AtomicUsize::new(0));
        let drop_tx = DroppingLiveSender {
            summaries: summaries.clone(),
            dropped_live: dropped_live.clone(),
        };
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("engine_t2"),
            Config {
                scheme: fx.schemes[leader1].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(fx.schemes[leader1].clone()),
                partition: "t2_drop_live".to_string(),
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                summary_interval: Duration::from_millis(300),
            },
        );
        let _handle = engine.start((drop_tx, FakeReceiver { rx: in_rx }));

        // Leader proposes in view 1. Its live Notarize is dropped by DroppingLiveSender.
        context.sleep(Duration::from_millis(50)).await;
        assert!(
            dropped_live.load(Ordering::SeqCst) >= 1,
            "live Notarize should have been dropped"
        );

        // Advance past t_l = 1s: leader timer marks cv stuck and emits summary with Notarize(c1).
        context.sleep(Duration::from_millis(1100)).await;
        let c1_from_summary = summaries.lock().iter().flatten().find_map(|s| match s {
            Statement::Notarize(c) if c.view() == View::new(1) => Some(c.clone()),
            _ => None,
        });
        let c1 = c1_from_summary.expect("t_l summary must carry dropped live Notarize(c1)");

        // Feed W = 2 peer Notarized(c1) votes so actor casts live Notarized(c1) (dropped).
        let not_batch = Batch::<Sha256Digest>::new(vec![Statement::Notarized(c1.clone())])
            .unwrap()
            .encode();
        let mut sent_peers = 0usize;
        for (idx, pk) in fx.participants.iter().enumerate() {
            if idx != leader1 && sent_peers < 2 {
                let _ = in_tx.send((pk.clone(), not_batch.clone().into()));
                sent_peers += 1;
            }
        }
        context.sleep(Duration::from_millis(50)).await;
        let summary_len_before = summaries.lock().len();
        // Advance across two t_s ticks so the dropped live Notarized(c1) goes out in a summary.
        context.sleep(Duration::from_millis(700)).await;
        assert!(
            summaries.lock()[summary_len_before..]
                .iter()
                .flatten()
                .any(|s| matches!(s, Statement::Notarized(c) if c == &c1)),
            "periodic summary must carry dropped live Notarized(c1)"
        );
    });
}

/// Sender that intercepts the first outbound send (immediately after Phase 1 journal sync)
/// without delivering it and signals a crash hook.
#[derive(Clone)]
struct CrashOnFirstSendSender {
    triggered: Arc<AtomicBool>,
    crash_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

struct CrashOnFirstSendChecked {
    triggered: Arc<AtomicBool>,
    crash_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl CheckedSender for CrashOnFirstSendChecked {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        Vec::new()
    }

    fn send(self, _message: impl Into<IoBufs>, _priority: bool) -> Unreliable<Feedback> {
        if !self.triggered.swap(true, Ordering::SeqCst)
            && let Some(tx) = self.crash_tx.lock().take()
        {
            tx.send_lossy(());
        }
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for CrashOnFirstSendSender {
    type PublicKey = PublicKey;
    type Checked<'a> = CrashOnFirstSendChecked;

    fn check(
        &mut self,
        _recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(CrashOnFirstSendChecked {
            triggered: self.triggered.clone(),
            crash_tx: self.crash_tx.clone(),
        })
    }
}

/// Crashes the actor between journal sync and the first
/// network send, then restarts with DropPropose so the unsent vote can only come from disk.
#[test]
fn test_actor_crash_between_sync_and_send() {
    let partition = "crash_sync_send_test".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let elector: RoundRobinElector<Scheme<PublicKey>> =
        RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
    let leader1 = elector
        .elect(Round::new(TEST_EPOCH, View::new(1)), ())
        .get() as usize;
    let expected_payload = Sha256::hash(&[&1u64.to_be_bytes()]);

    // Phase 1: leader proposes, syncs Record::Vote(Notarize(c1)), and crashes before send.
    let fx1 = fx.clone();
    let part1 = partition.clone();
    let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(30)).start_and_recover(
        |context| async move {
            let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let (crash_tx, crash_rx) = oneshot::channel();
            let crash_sender = CrashOnFirstSendSender {
                triggered: Arc::new(AtomicBool::new(false)),
                crash_tx: Arc::new(Mutex::new(Some(crash_tx))),
            };
            let app = ScriptedApp::new(AppMode::AcceptAll, None);
            let engine = Engine::new(
                context.child("engine_crash"),
                Config {
                    scheme: fx1.schemes[leader1].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx1.schemes[leader1].clone()),
                    partition: part1,
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    summary_interval: Duration::from_millis(200),
                },
            );
            let handle = engine.start((crash_sender, FakeReceiver { rx: in_rx }));
            crash_rx
                .await
                .expect("actor must attempt first send after sync");
            handle.abort();
        },
    );

    // Phase 2: restart over checkpoint with DropPropose so Notarize(c1) MUST come from journal.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::DropPropose, None);
        let engine = Engine::new(
            context.child("engine_recover"),
            Config {
                scheme: fx.schemes[leader1].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(fx.schemes[leader1].clone()),
                partition,
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(2),
                certification_timeout: Duration::from_secs(4),
                summary_interval: Duration::from_millis(200),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        // Wait past the first summary tick (200ms) but well before t_l (2s).
        context.sleep(Duration::from_millis(350)).await;
        assert!(
            fake_tx.sent_statements().iter().any(|(stmts, prio)| {
                !*prio
                    && stmts.iter().any(|s| {
                        matches!(s, Statement::Notarize(c) if c.view() == View::new(1) && c.payload == expected_payload)
                    })
            }),
            "restarted actor must broadcast journaled-but-unsent Notarize(c1) in its first summary"
        );
    });
}

/// Verifies that end_replay arms fresh t_l and t_a timers and both fire on expiry.
#[test]
fn test_actor_end_replay_arms_tl_and_ta_timers() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let elector: RoundRobinElector<Scheme<PublicKey>> =
        RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
    let leader2 = elector
        .elect(Round::new(TEST_EPOCH, View::new(2)), ())
        .get() as usize;
    let follower2 = (0..4usize).find(|&i| i != leader2).unwrap();
    let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
    let c1 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([1u8; 32]),
    );

    // Subtest A: after replaying Finalized(c1), t_l fires at 1s and broadcasts Nullify(2).
    let fx_a = fx.clone();
    let c1_a = c1.clone();
    let cert_a = cert.clone();
    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        let partition = "t4_tl".to_string();
        {
            let replay = Journal::<_, Record<Sha256Digest>>::init(
                context.child("seed_tl"),
                JConfig {
                    partition: partition.clone(),
                    compression: None,
                    codec_config: (4, ()),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(64 * 1024),
                    replay_buffer: NZUsize!(64 * 1024),
                },
                ReadOptions::DONT_CACHE,
            )
            .await
            .unwrap();
            let j = replay.finish().unwrap();
            let (j, _, _) = j
                .append(
                    1,
                    &Record::Finalized {
                        candidate: c1_a,
                        signers: cert_a,
                    },
                )
                .await
                .unwrap();
            let _ = j.sync([1u64]).await.unwrap();
        }
        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("eng_tl"),
            Config {
                scheme: fx_a.schemes[follower2].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(fx_a.schemes[follower2].clone()),
                partition,
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(3),
                summary_interval: Duration::from_millis(300),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(500)).await;
        assert!(
            !fake_tx
                .sent_statements()
                .iter()
                .any(|(stmts, _)| { stmts.iter().any(|s| matches!(s, Statement::Nullify(_))) }),
            "Nullify must not fire before t_l"
        );
        context.sleep(Duration::from_millis(700)).await;
        assert!(
            fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Nullify(r) if r.view() == View::new(2)))
            }),
            "t_l armed by end_replay must fire and broadcast Nullify(2)"
        );
    });

    // Subtest B: leader proposal arrives before t_l, then t_a fires at 3s and broadcasts Nullify(2).
    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        let partition = "t4_ta".to_string();
        {
            let replay = Journal::<_, Record<Sha256Digest>>::init(
                context.child("seed_ta"),
                JConfig {
                    partition: partition.clone(),
                    compression: None,
                    codec_config: (4, ()),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(64 * 1024),
                    replay_buffer: NZUsize!(64 * 1024),
                },
                ReadOptions::DONT_CACHE,
            )
            .await
            .unwrap();
            let j = replay.finish().unwrap();
            let (j, _, _) = j
                .append(
                    1,
                    &Record::Finalized {
                        candidate: c1.clone(),
                        signers: cert,
                    },
                )
                .await
                .unwrap();
            let _ = j.sync([1u64]).await.unwrap();
        }
        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("eng_ta"),
            Config {
                scheme: fx.schemes[follower2].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(fx.schemes[follower2].clone()),
                partition,
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(3),
                summary_interval: Duration::from_millis(300),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(50)).await;
        let c2 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(2)),
            View::new(1),
            c1.id(),
            Sha256Digest::from([2u8; 32]),
        );
        let _ = in_tx.send((
            fx.participants[leader2].clone(),
            Batch::<Sha256Digest>::new(vec![Statement::Notarize(c2)])
                .unwrap()
                .encode()
                .into(),
        ));
        // Past t_l (1s) but before t_a (3s): leader proposal held so t_l must NOT nullify.
        context.sleep(Duration::from_millis(1500)).await;
        assert!(
            !fake_tx
                .sent_statements()
                .iter()
                .any(|(stmts, _)| { stmts.iter().any(|s| matches!(s, Statement::Nullify(_))) }),
            "t_l must not nullify when leader proposal is held"
        );
        // Past t_a (3s): unlocked node must nullify.
        context.sleep(Duration::from_millis(1700)).await;
        assert!(
            fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Nullify(r) if r.view() == View::new(2)))
            }),
            "t_a armed by end_replay must fire and broadcast Nullify(2)"
        );
    });
}

/// Automaton whose propose, verify, and certify each block on a test-controlled gate.
#[derive(Clone)]
struct BlockingApp {
    propose_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    verify_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    certify_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
}

impl Automaton for BlockingApp {
    type Context = Context<Sha256Digest, PublicKey>;
    type Digest = Sha256Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let gate = self.propose_gate.lock().take();
        if let Some(rx) = gate {
            let _ = rx.await;
        }
        let (tx, rx) = oneshot::channel();
        tx.send_lossy(Sha256::hash(&[&context.round.view().get().to_be_bytes()]));
        rx
    }

    async fn verify(
        &mut self,
        _context: Self::Context,
        _payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let gate = self.verify_gate.lock().take();
        if let Some(rx) = gate {
            let _ = rx.await;
        }
        let (tx, rx) = oneshot::channel();
        tx.send_lossy(true);
        rx
    }
}

impl CertifiableAutomaton for BlockingApp {
    async fn certify(&mut self, _round: Round, _payload: Self::Digest) -> oneshot::Receiver<bool> {
        let gate = self.certify_gate.lock().take();
        if let Some(rx) = gate {
            let _ = rx.await;
        }
        let (tx, rx) = oneshot::channel();
        tx.send_lossy(true);
        rx
    }
}

impl RelayTrait for BlockingApp {
    type Digest = Sha256Digest;
    type PublicKey = PublicKey;
    type Plan = Plan<PublicKey>;

    fn broadcast(&mut self, _payload: Self::Digest, _plan: Self::Plan) -> Feedback {
        Feedback::Ok
    }
}

/// Exercises an application whose propose, verify, and certify futures pend before completing.
#[test]
fn test_actor_blocking_app_propose_verify_certify() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let elector: RoundRobinElector<Scheme<PublicKey>> =
            RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        let leader1 = elector
            .elect(Round::new(TEST_EPOCH, View::new(1)), ())
            .get() as usize;
        let follower1 = (0..4usize).find(|&i| i != leader1).unwrap();

        // 1. Blocking propose on leader of view 1.
        {
            let (p_tx, p_rx) = oneshot::channel();
            let app = BlockingApp {
                propose_gate: Arc::new(Mutex::new(Some(p_rx))),
                verify_gate: Arc::new(Mutex::new(None)),
                certify_gate: Arc::new(Mutex::new(None)),
            };
            let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let engine = Engine::new(
                context.child("block_propose"),
                Config {
                    scheme: fx.schemes[leader1].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx.schemes[leader1].clone()),
                    partition: "t5_propose".to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(5),
                    certification_timeout: Duration::from_secs(10),
                    summary_interval: Duration::from_secs(1),
                },
            );
            let handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(50)).await;
            assert!(
                fake_tx.sent_statements().is_empty(),
                "no vote while propose is blocked"
            );
            p_tx.send_lossy(());
            context.sleep(Duration::from_millis(50)).await;
            assert!(fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Notarize(c) if c.view() == View::new(1)))
            }));
            handle.abort();
        }

        // 2. Blocking verify and blocking certify on follower of view 1.
        {
            let (v_tx, v_rx) = oneshot::channel();
            let (c_tx, c_rx) = oneshot::channel();
            let app = BlockingApp {
                propose_gate: Arc::new(Mutex::new(None)),
                verify_gate: Arc::new(Mutex::new(Some(v_rx))),
                certify_gate: Arc::new(Mutex::new(Some(c_rx))),
            };
            let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let engine = Engine::new(
                context.child("block_verify_certify"),
                Config {
                    scheme: fx.schemes[follower1].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx.schemes[follower1].clone()),
                    partition: "t5_verify_certify".to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(5),
                    certification_timeout: Duration::from_secs(10),
                    summary_interval: Duration::from_secs(1),
                },
            );
            let handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(10)).await;
            let c1 = Candidate::new(
                Round::new(TEST_EPOCH, View::new(1)),
                View::zero(),
                genesis.id(),
                Sha256Digest::from([42u8; 32]),
            );
            let nb = Batch::<Sha256Digest>::new(vec![Statement::Notarize(c1.clone())])
                .unwrap()
                .encode();
            let _ = in_tx.send((fx.participants[leader1].clone(), nb.clone().into()));
            context.sleep(Duration::from_millis(50)).await;
            assert!(
                fake_tx.sent_statements().is_empty(),
                "no Notarize while verify is blocked"
            );
            // Feed a second peer Notarize so Q1 forms right when verify unblocks.
            let peer_extra = (0..4usize)
                .find(|&i| i != leader1 && i != follower1)
                .unwrap();
            let _ = in_tx.send((fx.participants[peer_extra].clone(), nb.into()));
            v_tx.send_lossy(());
            context.sleep(Duration::from_millis(50)).await;
            // Live Notarize(c1) must have gone out before certify blocked, and no Finalize yet.
            assert!(fake_tx.sent_statements().iter().any(|(stmts, prio)| {
                *prio
                    && stmts
                        .iter()
                        .any(|s| matches!(s, Statement::Notarize(c) if c == &c1))
            }));
            assert!(!fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts.iter().any(|s| matches!(s, Statement::Finalize(_, _)))
            }));
            // Release certify gate -> Finalize(c1) is broadcast.
            c_tx.send_lossy(());
            context.sleep(Duration::from_millis(50)).await;
            assert!(fake_tx.sent_statements().iter().any(|(stmts, prio)| {
                *prio
                    && stmts
                        .iter()
                        .any(|s| matches!(s, Statement::Finalize(c, _) if c == &c1))
            }));
            handle.abort();
        }
    });
}

/// Actor-level check that R3 respects the Finalize lock and refuses to Echo a conflicting
/// candidate even when W non-conflicting Notarize votes arrive after a restart.
#[test]
fn test_actor_r3_lock_prevents_echo_for_other_candidate() {
    let partition = "r3_lock_actor_test".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let c1 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([10u8; 32]),
    );
    let c2 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([20u8; 32]),
    );

    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        // Seed journal with own Finalize(c1) lock in view 1 (no exit yet, so cv stays 1).
        {
            let replay = Journal::<_, Record<Sha256Digest>>::init(
                context.child("seed_lock"),
                JConfig {
                    partition: partition.clone(),
                    compression: None,
                    codec_config: (4, ()),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(64 * 1024),
                    replay_buffer: NZUsize!(64 * 1024),
                },
                ReadOptions::DONT_CACHE,
            )
            .await
            .unwrap();
            let j = replay.finish().unwrap();
            let (j, _, _) = j
                .append(1, &Record::Vote(Vote::Finalize(c1, Signature)))
                .await
                .unwrap();
            let _ = j.sync([1u64]).await.unwrap();
        }

        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("engine_r3_lock"),
            Config {
                scheme: fx.schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(fx.schemes[0].clone()),
                partition,
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(5),
                certification_timeout: Duration::from_secs(10),
                summary_interval: Duration::from_secs(1),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(20)).await;

        // Feed W = 2 non-conflicting Notarize(c2) votes in cv = 1: locked node must NOT Echo(c2).
        let b2 = Batch::<Sha256Digest>::new(vec![Statement::Notarize(c2.clone())])
            .unwrap()
            .encode();
        let _ = in_tx.send((fx.participants[1].clone(), b2.clone().into()));
        let _ = in_tx.send((fx.participants[2].clone(), b2.into()));
        context.sleep(Duration::from_millis(50)).await;

        assert!(
            !fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Echo(c) if c == &c2))
            }),
            "node locked on Finalize(c1) must never send Echo(c2)"
        );
    });
}

/// E2E: certify=false nullifies affected views and certify=pending recovers via t_a.
#[test]
fn test_e2e_certify_false_and_pending() {
    // Part 1: certify returns false on views 2 and 5 -> those views are nullified, cluster
    // finalizes past view 10.
    deterministic::Runner::timed(Duration::from_secs(120)).start(|mut context| async move {
        let n = 4u32;
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("net_false"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(10),
            success_rate: probability!(0.95),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;
        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let vctx = context.child("val").with_attribute("pk", pk);
            let rep = UnsignedReporter::new(fx.schemes[idx].clone());
            let (app_actor, app) = mocks::application::Application::new(
                vctx.child("app"),
                mocks::application::Config::<Sha256, _> {
                    relay: relay.clone(),
                    me: pk.clone(),
                    propose_latency: (5.0, 2.0),
                    verify_latency: (5.0, 2.0),
                    certify_latency: (5.0, 2.0),
                    should_certify: mocks::application::Certifier::Custom(Box::new(|r, _| {
                        r.view() != View::new(2) && r.view() != View::new(5)
                    })),
                },
            );
            app_actor.start();
            let eng = Engine::new(
                vctx.child("eng"),
                Config {
                    scheme: fx.schemes[idx].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: oracle.control(pk.clone()),
                    automaton: app.clone(),
                    relay: app,
                    reporter: rep.clone(),
                    partition: format!("cert_false_{idx}"),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(mocks::application::genesis::<Sha256>(TEST_EPOCH)),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    summary_interval: Duration::from_millis(300),
                },
            );
            let h = eng.start(channels.remove(pk).unwrap());
            reporters.push(rep);
            _handles.push(h);
        }
        wait_for_finalization(&context, &mut reporters, View::new(10)).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
        for rep in &reporters {
            assert!(!rep.finalized_map().contains_key(&View::new(2)));
            assert!(!rep.finalized_map().contains_key(&View::new(5)));
        }
    });

    // Part 2: certify hangs forever on view 2 -> t_a fires, nullifies view 2, cluster reaches v8.
    deterministic::Runner::timed(Duration::from_secs(120)).start(|mut context| async move {
        let n = 4u32;
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("net_pend"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(10),
            success_rate: probability!(0.95),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;
        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let held: Arc<Mutex<Vec<oneshot::Sender<bool>>>> = Arc::new(Mutex::new(Vec::new()));
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let vctx = context.child("val").with_attribute("pk", pk);
            let rep = UnsignedReporter::new(fx.schemes[idx].clone());
            let held_c = held.clone();
            let (app_actor, app) = mocks::application::Application::new(
                vctx.child("app"),
                mocks::application::Config::<Sha256, _> {
                    relay: relay.clone(),
                    me: pk.clone(),
                    propose_latency: (5.0, 2.0),
                    verify_latency: (5.0, 2.0),
                    certify_latency: (5.0, 2.0),
                    should_certify: mocks::application::Certifier::Controlled(Box::new(
                        move |r, _, tx| {
                            if r.view() == View::new(2) {
                                held_c.lock().push(tx);
                            } else {
                                tx.send_lossy(true);
                            }
                        },
                    )),
                },
            );
            app_actor.start();
            let eng = Engine::new(
                vctx.child("eng"),
                Config {
                    scheme: fx.schemes[idx].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: oracle.control(pk.clone()),
                    automaton: app.clone(),
                    relay: app,
                    reporter: rep.clone(),
                    partition: format!("cert_pend_{idx}"),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(mocks::application::genesis::<Sha256>(TEST_EPOCH)),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    summary_interval: Duration::from_millis(300),
                },
            );
            let h = eng.start(channels.remove(pk).unwrap());
            reporters.push(rep);
            _handles.push(h);
        }
        wait_for_finalization(&context, &mut reporters, View::new(8)).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
        for rep in &reporters {
            assert!(!rep.finalized_map().contains_key(&View::new(2)));
        }
    });
}

/// Sender wrapper that strips all Finalize and Finalized statements to all peers.
#[derive(Clone)]
struct NoFinalizeSender<S: P2pSender<PublicKey = PublicKey>> {
    inner: S,
}

struct NoFinalizeChecked<'a, C: CheckedSender<PublicKey = PublicKey>> {
    inner: C,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a, C: CheckedSender<PublicKey = PublicKey>> CheckedSender for NoFinalizeChecked<'a, C> {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs>, priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        let Ok(batch) = Batch::<Sha256Digest>::decode_cfg(bytes.clone(), &MAX_BATCH_SIZE) else {
            return self.inner.send(bytes, priority);
        };
        let filtered: Vec<Statement<Sha256Digest>> = batch
            .into_statements()
            .into_iter()
            .filter(|s| !matches!(s, Statement::Finalize(_, _) | Statement::Finalized(_)))
            .collect();
        if let Some(new_batch) = Batch::new(filtered) {
            self.inner.send(new_batch.encode(), priority)
        } else {
            Unreliable::new(Feedback::Ok)
        }
    }
}

impl<S: P2pSender<PublicKey = PublicKey>> LimitedSender for NoFinalizeSender<S> {
    type PublicKey = PublicKey;
    type Checked<'a>
        = NoFinalizeChecked<'a, S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        self.inner.check(recipients).map(|inner| NoFinalizeChecked {
            inner,
            _marker: std::marker::PhantomData,
        })
    }
}

/// E2E: slow leader-to-voter link paired with a Byzantine peer that never sends Finalize.
/// Honest follower casts Finalize via notarized(c) and certification without having cast Notarize(c).
#[test]
fn test_e2e_slow_leader_link_and_no_finalize_byzantine() {
    deterministic::Runner::timed(Duration::from_secs(180)).start(|mut context| async move {
        let n = 4u32;
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("net_d12"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let fast = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        let slow = Link {
            latency: Duration::from_millis(600),
            jitter: Duration::from_millis(10),
            success_rate: probability!(1.0),
        };
        for (i, v1) in fx.participants.iter().enumerate() {
            for (j, v2) in fx.participants.iter().enumerate() {
                if i == j {
                    continue;
                }
                let link = if (i == 0 && j == 2) || (i == 2 && j == 0) {
                    &slow
                } else {
                    &fast
                };
                oracle
                    .add_link(v1.clone(), v2.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut honest_reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let (tx, rx) = channels.remove(pk).unwrap();
            if idx == 3 {
                // Byzantine node 3 never sends Finalize or Finalized.
                let vctx = context.child("byz").with_attribute("pk", pk);
                let rep = UnsignedReporter::new(fx.schemes[idx].clone());
                let (app_actor, app) = mocks::application::Application::new(
                    vctx.child("app"),
                    mocks::application::Config::<Sha256, _> {
                        relay: relay.clone(),
                        me: pk.clone(),
                        propose_latency: (5.0, 2.0),
                        verify_latency: (5.0, 2.0),
                        certify_latency: (5.0, 2.0),
                        should_certify: mocks::application::Certifier::Always,
                    },
                );
                app_actor.start();
                let eng = Engine::new(
                    vctx.child("eng"),
                    Config {
                        scheme: fx.schemes[idx].clone(),
                        elector: RoundRobin::<Sha256>::default(),
                        blocker: oracle.control(pk.clone()),
                        automaton: app.clone(),
                        relay: app,
                        reporter: rep,
                        partition: format!("d12_{idx}"),
                        epoch: TEST_EPOCH,
                        floor: Floor::Genesis(mocks::application::genesis::<Sha256>(TEST_EPOCH)),
                        replay_buffer: NZUsize!(64 * 1024),
                        write_buffer: NZUsize!(64 * 1024),
                        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                        leader_timeout: Duration::from_secs(2),
                        certification_timeout: Duration::from_secs(4),
                        summary_interval: Duration::from_millis(500),
                    },
                );
                _handles.push(eng.start((NoFinalizeSender { inner: tx }, rx)));
            } else {
                let (rep, h) = spawn_honest_validator(
                    &context,
                    &mut oracle,
                    &relay,
                    fx.schemes[idx].clone(),
                    pk,
                    (tx, rx),
                    Duration::from_secs(2),
                    Duration::from_secs(4),
                    Duration::from_millis(500),
                );
                honest_reporters.push(rep);
                _handles.push(h);
            }
        }
        wait_for_finalization(&context, &mut honest_reporters, View::new(12)).await;
        assert_cluster_safety(&honest_reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

/// E2E: returning node whose peers hold DIFFERENT highest finalized candidates on the same
/// chain (c3 vs c5 where c3 <- c4 <- c5) must adopt c3 via transitive parent_id statement support.
#[test]
fn test_e2e_returning_node_transitive_finality() {
    deterministic::Runner::timed(Duration::from_secs(60)).start(|mut context| async move {
        let n = 4u32;
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("net_trans"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(10),
            success_rate: probability!(0.9),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let genesis_digest = mocks::application::genesis::<Sha256>(TEST_EPOCH);
        let genesis = Candidate::genesis(TEST_EPOCH, genesis_digest);
        let c3 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(3)),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([3u8; 32]),
        );
        let c4 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(4)),
            View::new(3),
            c3.id(),
            Sha256Digest::from([4u8; 32]),
        );
        let c5 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(5)),
            View::new(4),
            c4.id(),
            Sha256Digest::from([5u8; 32]),
        );

        // Start returning node 0 as a real Engine.
        let pk0 = fx.participants[0].clone();
        let ch0 = channels.remove(&pk0).unwrap();
        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let (rep0, _h0) = spawn_honest_validator(
            &context,
            &mut oracle,
            &relay,
            fx.schemes[0].clone(),
            &pk0,
            ch0,
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_millis(500),
        );

        // Peer 1 holds highest_finalized = c3 and sends only Finalized(c3).
        // Peer 2 holds highest_finalized = c5 and sends Notarized(c4) + Finalized(c5).
        // Neither peer sends Finalize(c3), so c3 has only 1 direct Finalized sender and requires
        // transitive parent_id support from peer 2's Finalized(c5) through c4.
        let (mut tx1, _rx1) = channels.remove(&fx.participants[1]).unwrap();
        let (mut tx2, _rx2) = channels.remove(&fx.participants[2]).unwrap();
        let b1 = Batch::<Sha256Digest>::new(vec![Statement::Finalized(c3.clone())])
            .unwrap()
            .encode();
        let b2 =
            Batch::<Sha256Digest>::new(vec![Statement::Notarized(c4), Statement::Finalized(c5)])
                .unwrap()
                .encode();
        for _ in 0..8 {
            tx1.send(Recipients::One(pk0.clone()), b1.clone(), false);
            tx2.send(Recipients::One(pk0.clone()), b2.clone(), false);
            context.sleep(Duration::from_millis(150)).await;
            if rep0.finalization_count(View::new(3)) > 0 {
                break;
            }
        }
        assert_eq!(
            rep0.finalization_count(View::new(3)),
            1,
            "returning node must finalize c3 transitively when peers hold different finalized tips"
        );
        assert!(oracle.blocked().await.unwrap().is_empty());
    });
}

/// E2E: realistic p2p quota sized per Config docs (B / summary_interval + live votes/s).
#[test]
fn test_e2e_realistic_p2p_quota() {
    deterministic::Runner::timed(Duration::from_secs(180)).start(|mut context| async move {
        let n = 4u32;
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("net_quota"), fx.participants.clone(), true).await;
        // With summary_interval = 500ms (B/t_s = 8/s) and steady-state live votes (~12/s),
        // size per-peer quota at 24/s (instead of 1000/s).
        let realistic_quota = Quota::per_second(NZU32!(24));
        let mut channels = HashMap::new();
        for pk in &fx.participants {
            let ch = oracle
                .control(pk.clone())
                .register(0, realistic_quota)
                .await
                .unwrap();
            channels.insert(pk.clone(), ch);
        }
        let link = Link {
            latency: Duration::from_millis(30),
            jitter: Duration::from_millis(20),
            success_rate: probability!(0.85),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;
        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }
        wait_for_finalization(&context, &mut reporters, View::new(15)).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

/// E2E: n = 7 (f = 2, Q = 5, W = 3) with two Byzantine peers creating two distinct notarized
/// payloads in view 1. Cluster exits view 1 and finalizes one single chain safely.
#[test]
fn test_e2e_dual_notarized_view() {
    deterministic::Runner::timed(Duration::from_secs(180)).start(|mut context| async move {
        let n = 7u32;
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("net_dual"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;
        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());

        let elector: RoundRobinElector<Scheme<PublicKey>> =
            RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        let z0_idx = elector
            .elect(Round::new(TEST_EPOCH, View::new(1)), ())
            .get() as usize;
        let z1_idx = (z0_idx + 1) % (n as usize);
        let honest_indices: Vec<usize> = (0..n as usize)
            .filter(|&i| i != z0_idx && i != z1_idx)
            .collect();

        // Honest nodes use slightly delayed certify (120ms) so both Echo(A) and Echo(B) run
        // before anyone locks Finalize in view 1.
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for &idx in &honest_indices {
            let pk = &fx.participants[idx];
            let vctx = context.child("val").with_attribute("pk", pk);
            let rep = UnsignedReporter::new(fx.schemes[idx].clone());
            let (app_actor, app) = mocks::application::Application::new(
                vctx.child("app"),
                mocks::application::Config::<Sha256, _> {
                    relay: relay.clone(),
                    me: pk.clone(),
                    propose_latency: (5.0, 2.0),
                    verify_latency: (5.0, 2.0),
                    certify_latency: (120.0, 5.0),
                    should_certify: mocks::application::Certifier::Always,
                },
            );
            app_actor.start();
            let eng = Engine::new(
                vctx.child("eng"),
                Config {
                    scheme: fx.schemes[idx].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: oracle.control(pk.clone()),
                    automaton: app.clone(),
                    relay: app,
                    reporter: rep.clone(),
                    partition: format!("dual_{idx}"),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(mocks::application::genesis::<Sha256>(TEST_EPOCH)),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(2),
                    certification_timeout: Duration::from_secs(4),
                    summary_interval: Duration::from_millis(500),
                },
            );
            _handles.push(eng.start(channels.remove(pk).unwrap()));
            reporters.push(rep);
        }

        // Byzantine leader z0 splits honest peers in view 1 (A to 3 honest, B to 2 honest),
        // while Byzantine z1 sends Notarize(B) to the first 3 honest so both A and B reach
        // W = 3 Notarize -> Q2 = 5 -> both A and B become notarized in view 1!
        let (mut z0_tx, _z0_rx) = channels.remove(&fx.participants[z0_idx]).unwrap();
        let (mut z1_tx, _z1_rx) = channels.remove(&fx.participants[z1_idx]).unwrap();
        let genesis_digest = mocks::application::genesis::<Sha256>(TEST_EPOCH);
        let genesis = Candidate::genesis(TEST_EPOCH, genesis_digest);
        let r1 = Round::new(TEST_EPOCH, View::new(1));
        let raw_a = (r1, genesis_digest, 1u64).encode();
        let raw_b = (r1, genesis_digest, 2u64).encode();
        let dig_a = Sha256::hash(&[&raw_a]);
        let dig_b = Sha256::hash(&[&raw_b]);
        relay.broadcast(&fx.participants[z0_idx], Recipients::All, (dig_a, raw_a));
        relay.broadcast(&fx.participants[z0_idx], Recipients::All, (dig_b, raw_b));
        let cand_a = Candidate::new(r1, View::zero(), genesis.id(), dig_a);
        let cand_b = Candidate::new(r1, View::zero(), genesis.id(), dig_b);
        let group_a: Vec<PublicKey> = honest_indices[0..3]
            .iter()
            .map(|&i| fx.participants[i].clone())
            .collect();
        let group_b: Vec<PublicKey> = honest_indices[3..5]
            .iter()
            .map(|&i| fx.participants[i].clone())
            .collect();
        let batch_a = Batch::<Sha256Digest>::new(vec![Statement::Notarize(cand_a)])
            .unwrap()
            .encode();
        let batch_b = Batch::<Sha256Digest>::new(vec![Statement::Notarize(cand_b)])
            .unwrap()
            .encode();
        context.sleep(Duration::from_millis(10)).await;
        z0_tx.send(Recipients::Some(group_a.clone()), batch_a, true);
        z0_tx.send(Recipients::Some(group_b), batch_b.clone(), true);
        z1_tx.send(Recipients::Some(group_a), batch_b, true);

        wait_for_finalization(&context, &mut reporters, View::new(10)).await;
        let saw_two_notarized_in_v1 = reporters.iter().any(|rep| {
            rep.notarizations
                .lock()
                .get(&View::new(1))
                .is_some_and(|list| list.len() >= 2)
        });
        assert!(
            saw_two_notarized_in_v1,
            "expected view 1 to produce two distinct notarized payloads"
        );
        let allowed = HashSet::from([
            fx.participants[z0_idx].clone(),
            fx.participants[z1_idx].clone(),
        ]);
        assert_cluster_safety(&reporters, &mut oracle, &allowed, false).await;
    });
}

// ---------------------------------------------------------------------------
// Signed-finalize end-to-end cluster tests
// ---------------------------------------------------------------------------

const SIGNED_E2E_NS: &[u8] = b"unsigned_simplex_e2e_signed_finalize";
type SignedEd = Signed<u_ed25519::Scheme>;

#[test]
fn test_signed_all_online() {
    let n = 5;
    let target = View::new(30);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SIGNED_E2E_NS, n);
        let mut oracle = start_unsigned_network_for::<SignedEd>(
            context.child("network"),
            fx.participants.clone(),
            true,
        )
        .await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(100),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(1),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        for rep in &reporters {
            assert!(!rep.finalized_map().is_empty());
        }
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

#[test]
fn test_signed_slow_and_lossy_links() {
    let n = 5;
    let target = View::new(25);
    let cfg = deterministic::Config::new()
        .with_seed(17)
        .with_timeout(Some(Duration::from_secs(2_000)));
    let runner = deterministic::Runner::new(cfg);
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SIGNED_E2E_NS, n);
        let mut oracle = start_unsigned_network_for::<SignedEd>(
            context.child("network"),
            fx.participants.clone(),
            true,
        )
        .await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(200),
            jitter: Duration::from_millis(150),
            success_rate: probability!(0.5),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(3),
                Duration::from_secs(5),
                Duration::from_millis(500),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

#[test]
fn test_signed_unclean_shutdown() {
    let n = 5;
    let target = View::new(25);
    let mut rng = test_rng();
    let fx = signed_ed25519_fixture(&mut rng, SIGNED_E2E_NS, n);
    let all_generations: ReporterGenerations<SignedEd> = Arc::new(Mutex::new(Vec::new()));
    let mut prev_checkpoint = None;

    loop {
        let participants = fx.participants.clone();
        let schemes = fx.schemes.clone();
        let all_generations = all_generations.clone();

        let f = |mut context: deterministic::Context| async move {
            let mut oracle = start_unsigned_network_for::<SignedEd>(
                context.child("network"),
                participants.clone(),
                true,
            )
            .await;
            let mut channels = register_validators(&mut oracle, &participants).await;
            let link = Link {
                latency: Duration::from_millis(30),
                jitter: Duration::from_millis(20),
                success_rate: probability!(1.0),
            };
            link_validators(&mut oracle, &participants, &link, None).await;

            let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
            let mut reporters = Vec::new();
            let mut _handles = Vec::new();
            for (idx, pk) in participants.iter().enumerate() {
                let ch = channels.remove(pk).unwrap();
                let (rep, h) = spawn_honest_validator(
                    &context,
                    &mut oracle,
                    &relay,
                    schemes[idx].clone(),
                    pk,
                    ch,
                    Duration::from_secs(1),
                    Duration::from_secs(2),
                    Duration::from_millis(300),
                );
                reporters.push(rep);
                _handles.push(h);
            }

            let mut waiters = Vec::new();
            for rep in reporters.iter_mut() {
                let (mut latest, mut monitor) = rep.subscribe().await;
                waiters.push(context.child("finalizer").spawn(move |_| async move {
                    while latest < target {
                        latest = monitor.recv().await.expect("monitor closed");
                    }
                }));
            }

            let wait =
                context.random_range(Duration::from_millis(300)..Duration::from_millis(2500));
            let done = select! {
                _ = context.sleep(wait) => {
                    all_generations.lock().push(reporters.clone());
                    false
                },
                _ = join_all(waiters) => {
                    all_generations.lock().push(reporters.clone());
                    true
                },
            };

            assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
            done
        };

        let (complete, checkpoint) = prev_checkpoint
            .map_or_else(
                || deterministic::Runner::timed(Duration::from_secs(300)),
                deterministic::Runner::from,
            )
            .start_and_recover(f);

        if complete {
            break;
        }
        prev_checkpoint = Some(checkpoint);
    }

    let gens = all_generations.lock();
    assert!(gens.len() >= 2, "expected at least one unclean shutdown");
    let mut global_agreed: BTreeMap<View, Proposal<Sha256Digest>> = BTreeMap::new();
    for generation in gens.iter() {
        for rep in generation {
            rep.assert_local_safety();
            for (view, proposal) in rep.finalized_map() {
                if let Some(prev) = global_agreed.get(&view) {
                    assert_eq!(*prev, proposal, "cross-restart disagreement in view {view}");
                } else {
                    global_agreed.insert(view, proposal);
                }
            }
        }
    }
    assert!(!global_agreed.is_empty());
}

/// Byzantine peer sends invalid Finalize signatures to all honest peers. Honest peers block
/// only the Byzantine peer and continue finalizing safely.
#[test]
fn test_signed_byzantine_invalid_finalize_signature() {
    let n = 4;
    let target = View::new(18);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SIGNED_E2E_NS, n);
        let mut oracle = start_unsigned_network_for::<SignedEd>(
            context.child("network"),
            fx.participants.clone(),
            true,
        )
        .await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let byz_idx = (n - 1) as usize;
        let byz_pk = fx.participants[byz_idx].clone();
        let byz_scheme = fx.schemes[byz_idx].clone();
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().take(byz_idx) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(400),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        // Byzantine peer watches incoming batches and replies with a corrupted Finalize signature.
        let (mut byz_tx, mut byz_rx) = channels.remove(&byz_pk).unwrap();
        let honest_pks: Vec<PublicKey> = fx.participants[..byz_idx].to_vec();
        let _byz_handle = context.child("byzantine").spawn(move |_| async move {
            let mut sent = 0usize;
            let msg_cfg = (MAX_BATCH_SIZE, byz_scheme.certificate_codec_config());
            while let Ok((_peer, bytes)) = byz_rx.recv().await {
                let Ok(Message::Batch(batch)) =
                    Message::<PublicKey, Sha256Digest, SignedEd>::decode_cfg(bytes, &msg_cfg)
                else {
                    continue;
                };
                for stmt in batch.into_statements() {
                    let Statement::Notarize(cand) = stmt else {
                        continue;
                    };
                    let good = byz_scheme.finalizer().sign(&cand.id()).unwrap();
                    let mut raw = good.encode().to_vec();
                    raw[0] ^= 0xFF;
                    let bad = commonware_cryptography::ed25519::Signature::decode_cfg(
                        bytes::Bytes::from(raw),
                        &(),
                    )
                    .unwrap();
                    // Alternate single-vote and multi-statement summary-style batches.
                    let stmts = if sent.is_multiple_of(2) {
                        vec![Statement::Finalize(cand, bad)]
                    } else {
                        vec![
                            Statement::Notarized(cand.clone()),
                            Statement::Finalize(cand, bad),
                        ]
                    };
                    let msg = Message::<PublicKey, Sha256Digest, SignedEd>::Batch(
                        Batch::new(stmts).unwrap(),
                    )
                    .encode();
                    byz_tx.send(Recipients::Some(honest_pks.clone()), msg, true);
                    sent += 1;
                    if sent >= 3 {
                        return;
                    }
                }
            }
        });

        wait_for_finalization(&context, &mut reporters, target).await;
        let allowed = HashSet::from([byz_pk.clone()]);
        assert_cluster_safety(&reporters, &mut oracle, &allowed, true).await;
        let blocked = oracle.blocked().await.unwrap();
        assert!(
            blocked.iter().all(|(_, p)| p == &byz_pk) && blocked.len() == byz_idx,
            "every honest peer must block only the Byzantine peer: {blocked:?}"
        );
    });
}

/// Under signed-finalize, a node returning after many views follows consensus finality through
/// statements, participates in later views, and its reporter emits finalizations ONLY when
/// real certificates are assembled (never for views jumped by statements).
#[test]
fn test_signed_returning_node_statements_vs_certificates() {
    let n = 4;
    let gap_target = View::new(16);
    let final_target = View::new(26);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SIGNED_E2E_NS, n);
        let mut oracle =
            start_unsigned_network_for::<SignedEd>(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        // Start with validator 0 disconnected.
        link_validators(
            &mut oracle,
            &fx.participants,
            &link,
            Some(|_, i, j| i != 0 && j != 0),
        )
        .await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        // Validators 1..4 finalize past gap_target while validator 0 is cut off.
        wait_for_finalization(&context, &mut reporters[1..], gap_target).await;
        assert!(
            reporters[0].finalized_map().is_empty(),
            "disconnected node 0 must not have reported any finalization"
        );

        // Reconnect validator 0. Consensus catches up via Finalized statements without reporting
        // skipped views, then validator 0 assembles real certificates on new views.
        let returning = fx.participants[0].clone();
        for peer in &fx.participants[1..] {
            oracle
                .add_link(returning.clone(), peer.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(peer.clone(), returning.clone(), link.clone())
                .await
                .unwrap();
        }

        wait_for_finalization(&context, &mut reporters, final_target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;

        let node0_fins = reporters[0].finalized_map();
        assert!(!node0_fins.is_empty());
        let first_node0_view = *node0_fins.keys().next().unwrap();
        assert!(
            first_node0_view >= gap_target,
            "returning node 0 must not report statement-derived jumped views below {gap_target}, got first report at {first_node0_view}"
        );
        for (fin, _) in reporters[0].finalizations.lock().values() {
            assert!(fin.certificate.is_finalization());
            assert!(fin.verify(&mut context, &fx.verifier, &commonware_parallel::Sequential));
        }
    });
}

#[derive(Clone)]
struct SignedWithholdingFinalizeSender {
    inner: Sender<PublicKey, deterministic::Context>,
    participants: Vec<PublicKey>,
    me: PublicKey,
    victim: PublicKey,
    stripped: Arc<AtomicUsize>,
}

struct SignedWithholdingFinalizeChecked<'a> {
    inner: &'a mut Sender<PublicKey, deterministic::Context>,
    recipients: Recipients<PublicKey>,
    participants: &'a [PublicKey],
    me: &'a PublicKey,
    victim: &'a PublicKey,
    stripped: &'a Arc<AtomicUsize>,
}

impl CheckedSender for SignedWithholdingFinalizeChecked<'_> {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.participants
            .iter()
            .filter(|pk| *pk != self.me)
            .cloned()
            .collect()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        let cfg = (
            MAX_BATCH_SIZE,
            (self.participants.len(), self.participants.len()),
        );
        let Ok(Message::Batch(batch)) =
            Message::<PublicKey, Sha256Digest, SignedEd>::decode_cfg(bytes.clone(), &cfg)
        else {
            let _ = self.inner.send(self.recipients, bytes, priority);
            return Unreliable::new(Feedback::Ok);
        };
        let mut kept = Vec::new();
        for stmt in batch.into_statements() {
            if matches!(stmt, Statement::Finalize(_, _)) {
                self.stripped.fetch_add(1, Ordering::SeqCst);
            } else {
                kept.push(stmt);
            }
        }
        let non_victim: Vec<PublicKey> = self
            .participants
            .iter()
            .filter(|pk| *pk != self.me && *pk != self.victim)
            .cloned()
            .collect();
        let _ = self
            .inner
            .send(Recipients::Some(non_victim), bytes, priority);
        if let Some(victim_batch) = Batch::new(kept) {
            let _ = self.inner.send(
                Recipients::One(self.victim.clone()),
                Message::<PublicKey, Sha256Digest, SignedEd>::Batch(victim_batch).encode(),
                priority,
            );
        }
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for SignedWithholdingFinalizeSender {
    type PublicKey = PublicKey;
    type Checked<'a> = SignedWithholdingFinalizeChecked<'a>;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(SignedWithholdingFinalizeChecked {
            inner: &mut self.inner,
            recipients,
            participants: &self.participants,
            me: &self.me,
            victim: &self.victim,
            stripped: &self.stripped,
        })
    }
}

/// Under signed-finalize, a returning node whose Byzantine peer withholds every Finalize vote
/// catches up past the target view and reports verified Finalization certificates while cluster
/// safety holds.
#[test]
fn test_signed_returning_node_withheld_finalize_e2e() {
    let n = 4;
    let gap_target = View::new(12);
    let final_target = View::new(22);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SIGNED_E2E_NS, n);
        let mut oracle = start_unsigned_network_for::<SignedEd>(
            context.child("network"),
            fx.participants.clone(),
            true,
        )
        .await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;

        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        // Start with validator 0 disconnected while validators 1, 2, 3 advance.
        link_validators(
            &mut oracle,
            &fx.participants,
            &link,
            Some(|_, i, j| i != 0 && j != 0),
        )
        .await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().take(3) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        // Validator 3 withholds all Finalize votes (live and summary) from validator 0.
        let byz_pk = fx.participants[3].clone();
        let (byz_tx, byz_rx) = channels.remove(&byz_pk).unwrap();
        let stripped = Arc::new(AtomicUsize::new(0));
        let wrapped_tx = SignedWithholdingFinalizeSender {
            inner: byz_tx,
            participants: fx.participants.clone(),
            me: byz_pk.clone(),
            victim: fx.participants[0].clone(),
            stripped: stripped.clone(),
        };
        let vctx = context
            .child("validator")
            .with_attribute("public_key", &byz_pk);
        let byz_rep = UnsignedReporter::new(fx.schemes[3].clone());
        let app_cfg = mocks::application::Config::<Sha256, _> {
            relay: relay.clone(),
            me: byz_pk.clone(),
            propose_latency: (10.0, 5.0),
            verify_latency: (10.0, 5.0),
            certify_latency: (10.0, 5.0),
            should_certify: mocks::application::Certifier::Always,
        };
        let (app_actor, application) =
            mocks::application::Application::new(vctx.child("application"), app_cfg);
        app_actor.start();
        let blocker = oracle.control(byz_pk.clone());
        let byz_cfg = Config {
            scheme: fx.schemes[3].clone(),
            elector: RoundRobin::<Sha256>::default(),
            blocker,
            automaton: application.clone(),
            relay: application,
            reporter: byz_rep.clone(),
            partition: byz_pk.to_string(),
            epoch: TEST_EPOCH,
            floor: Floor::Genesis(mocks::application::genesis::<Sha256>(TEST_EPOCH)),
            replay_buffer: NZUsize!(1024 * 1024),
            write_buffer: NZUsize!(1024 * 1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_secs(2),
            summary_interval: Duration::from_millis(300),
        };
        let byz_handle = Engine::new(vctx.child("engine"), byz_cfg).start((wrapped_tx, byz_rx));
        reporters.push(byz_rep);
        _handles.push(byz_handle);

        // Validators 1, 2, 3 advance past gap_target while node 0 is cut off.
        wait_for_finalization(&context, &mut reporters[1..], gap_target).await;
        assert!(reporters[0].finalized_map().is_empty());

        // Reconnect node 0 while peer 3 continues withholding every Finalize vote from it.
        let returning = fx.participants[0].clone();
        for peer in &fx.participants[1..] {
            oracle
                .add_link(returning.clone(), peer.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(peer.clone(), returning.clone(), link.clone())
                .await
                .unwrap();
        }

        wait_for_finalization(&context, &mut reporters, final_target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
        assert!(
            stripped.load(Ordering::SeqCst) > 0,
            "withholding peer must have stripped Finalize votes from returning node 0"
        );
        let node0_fins = reporters[0].finalized_map();
        assert!(!node0_fins.is_empty());
        for (fin, _) in reporters[0].finalizations.lock().values() {
            assert!(fin.certificate.is_finalization());
            assert!(fin.verify(&mut context, &fx.verifier, &commonware_parallel::Sequential));
        }
    });
}

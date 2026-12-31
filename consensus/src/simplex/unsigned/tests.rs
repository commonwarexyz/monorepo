//! End-to-end and actor binding-rule tests for signature-free Simplex.

use crate::{
    Automaton, CertifiableAutomaton, Epochable as _, IndexSubscription, Monitor,
    Relay as RelayTrait, Reporter as ReporterTrait, Viewable,
    simplex::{
        Plan,
        elector::{Config as _, Elector as _, RoundRobin, RoundRobinElector},
        mocks,
        types::{
            CertificateActivity, Context, Finalization, Notarization, Nullification, Proposal,
        },
        unsigned::{
            Batch, Candidate, Certificate, Config, Engine, Floor, Id, MAX_BATCH_SIZE,
            MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap, Statement, Verifier, Vote,
            max_payload_size,
            types::{Message, Record},
            verifier::{Finalizer, Signature, Unsigned, fixture},
        },
    },
    types::{Epoch, Participant, Round, TermLength, View, ViewDelta},
};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{Decode, Encode, Read};
use commonware_cryptography::{
    Digest, Hasher as _, PublicKey as PublicKeyTrait, Sha256, Signer as _,
    certificate::{Roster as _, ScopeCfg, Verifier as _},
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
    Blob as _, Clock, ContextCell, Handle, IoBufs, Metrics, Quota, ReadOptions, Runner, Spawner,
    Storage, Supervisor as _, WriteOptions,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{DelayedSyncContext, PendingSyncs, next_pending_sync},
    spawn_cell,
};
use commonware_storage::journal::segmented::variable::{Config as JConfig, Journal};
use commonware_utils::{
    N3f1, NZDuration, NZU16, NZU32, NZUsize,
    channel::{fallible::OneshotExt as _, oneshot, ring},
    ordered::Quorum as _,
    probability,
    sync::Mutex,
    test_rng,
};
use futures::{FutureExt as _, future::join_all};
use rand::RngExt as _;
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    num::{NonZeroU16, NonZeroUsize},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

mod signed;

const PAGE_SIZE: NonZeroU16 = NZU16!(4096);
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(1024);
const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1000));
const TEST_EPOCH: Epoch = Epoch::new(333);

type NotarizationMap<P, D, F> = Arc<Mutex<BTreeMap<View, Vec<Notarization<Verifier<P, F>, D>>>>>;
type NullificationMap<P, F> = Arc<Mutex<BTreeMap<View, Nullification<Verifier<P, F>>>>>;
type FinalizationMap<P, D, F> =
    Arc<Mutex<BTreeMap<View, (Finalization<Verifier<P, F>, D>, usize)>>>;
type ReporterGenerations<F = Unsigned> =
    Arc<Mutex<Vec<Vec<UnsignedReporter<PublicKey, Sha256Digest, F>>>>>;
type SentLog = Arc<Mutex<Vec<(Vec<Statement<Sha256Digest>>, bool)>>>;

/// The finalized proposal and, for a finalization certificate, its parent id. A pure receipt
/// carries no parent id. Two proofs agree if their keys are equal.
type FinalizedKey<D> = (Proposal<D>, Option<Id>);

/// Returns the [`FinalizedKey`] of a reported finalization.
fn finalized_key<P: PublicKeyTrait, D: Digest, F: Finalizer>(
    fin: &Finalization<Verifier<P, F>, D>,
) -> FinalizedKey<D> {
    let parent_id = match &fin.certificate {
        Certificate::Finalization { parent_id, .. } => Some(*parent_id),
        Certificate::Receipt(_) => None,
    };
    (fin.proposal.clone(), parent_id)
}

/// Mock reporter for signature-free Simplex. Every reported notarization, certification,
/// nullification and finalization must survive a codec round trip. Every notarization,
/// certification and nullification must be a signer receipt with one bit for each committee member
/// and at least `Q` signers, and a pure finalization must be one with at least `W` signers. A
/// finalization that is reported again for a view must have the same [`FinalizedKey`].
/// Under signed finalize, every reported finalization must be a finalization certificate that
/// verifies.
#[derive(Clone)]
pub(super) struct UnsignedReporter<P: PublicKeyTrait, D: Digest, F: Finalizer = Unsigned> {
    verifier: Verifier<P, F>,
    notarizations: NotarizationMap<P, D, F>,
    certifications: NotarizationMap<P, D, F>,
    nullifications: NullificationMap<P, F>,
    finalizations: FinalizationMap<P, D, F>,
    latest: Arc<Mutex<View>>,
    subscribers: Arc<Mutex<Vec<ring::Sender<View>>>>,
    log: Option<Arc<Mutex<Vec<String>>>>,
}

impl<P: PublicKeyTrait, D: Digest, F: Finalizer> UnsignedReporter<P, D, F> {
    pub(super) fn new(verifier: Verifier<P, F>) -> Self {
        Self {
            verifier,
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

    pub(super) fn finalized_map(&self) -> BTreeMap<View, FinalizedKey<D>> {
        self.finalizations
            .lock()
            .iter()
            .map(|(v, (f, _))| (*v, finalized_key(f)))
            .collect()
    }

    fn nullification_reported(&self, view: View) -> bool {
        self.nullifications.lock().contains_key(&view)
    }

    fn finalization_count(&self, view: View) -> usize {
        self.finalizations
            .lock()
            .get(&view)
            .map_or(0, |(_, count)| *count)
    }
}

impl<P: PublicKeyTrait, D: Digest, F: Finalizer> ReporterTrait for UnsignedReporter<P, D, F>
where
    F::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
{
    type Activity = CertificateActivity<Verifier<P, F>, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let participants = self.verifier.participants();
        let n = participants.len();
        let quorum = participants.quorum::<N3f1>() as usize;
        let weak = participants.max_faults::<N3f1>() as usize + 1;
        let cfg = self.verifier.certificate_codec_config();

        match activity {
            CertificateActivity::Notarization(not) => {
                let encoded = not.encode();
                let decoded = Notarization::<Verifier<P, F>, D>::decode_cfg(encoded, &cfg)
                    .expect("notarization codec round-trip");
                assert_eq!(decoded, not);
                let signers = not
                    .certificate
                    .receipt_signers()
                    .expect("a local quorum carries a signer receipt");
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
            CertificateActivity::Certification(c) => {
                let encoded = c.encode();
                let decoded = Notarization::<Verifier<P, F>, D>::decode_cfg(encoded, &cfg)
                    .expect("certification codec round-trip");
                assert_eq!(decoded, c);
                let signers = c
                    .certificate
                    .receipt_signers()
                    .expect("a local quorum carries a signer receipt");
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
            CertificateActivity::Nullification(null) => {
                let encoded = null.encode();
                let decoded = Nullification::<Verifier<P, F>>::decode_cfg(encoded, &cfg)
                    .expect("nullification codec round-trip");
                assert_eq!(decoded, null);
                let signers = null
                    .certificate
                    .receipt_signers()
                    .expect("a local quorum carries a signer receipt");
                assert_eq!(signers.len(), n);
                assert!(signers.count() >= quorum);
                if let Some(log) = &self.log {
                    log.lock()
                        .push(format!("report:nullification:{}", null.view()));
                }
                self.nullifications.lock().insert(null.view(), null);
            }
            CertificateActivity::Finalization(fin) => {
                let encoded = fin.encode();
                let decoded = Finalization::<Verifier<P, F>, D>::decode_cfg(encoded, &cfg)
                    .expect("finalization codec round-trip");
                assert_eq!(decoded, fin);
                if F::TRANSFER.finalizations() {
                    // Under signed finalize votes every reported finalization is a certificate.
                    assert!(fin.certificate.is_finalization());
                    assert!(
                        fin.verify(
                            &mut test_rng(),
                            &self.verifier,
                            &commonware_parallel::Sequential
                        ),
                        "reported finalization must verify"
                    );
                } else {
                    let signers = fin
                        .certificate
                        .receipt_signers()
                        .expect("pure finalization carries a signer receipt");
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
                        finalized_key(&entry.0),
                        finalized_key(&fin),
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
    // Read the reports after the last await, so the check covers every report made before the
    // caller returns.
    assert_reports_safe(reporters, None);
}

/// Verifies that the honest reporters agree on each finalized view and that the finalized
/// proposals lie on one chain of parent views.
///
/// `reporters` must hold every report of the honest nodes since their common starting floor,
/// across all restarts. A reporter created at a restart holds only the facts at or above the
/// restored floor. A node can adopt a configured floor through statements even if no reporter
/// observed the skipped views.
///
/// Under the pure variant, `Finalized` statements can decide an ancestor in a view that some
/// node, the deciding node included, reported nullified or notarized for another proposal. So the
/// pure reports exclude neither from the view of a finalization.
/// Under signed finalize, every reported finalization is a certificate, and the reports exclude
/// both, at each reporter and across reporters.
/// For each candidate with `Q - f` honest `Finalize` votes, the simulation rejects nullification
/// of its view and notarization of another candidate there.
///
/// `start_floor` is the view of a trusted floor above genesis at which every node started, if
/// any. The views that its finalization skips lie before the run, so the gap check does not
/// require them to be nullified. The check covers every other edge.
pub(super) fn assert_reports_safe<F: Finalizer>(
    reporters: &[UnsignedReporter<PublicKey, Sha256Digest, F>],
    start_floor: Option<View>,
) {
    let mut agreed: BTreeMap<View, FinalizedKey<Sha256Digest>> = BTreeMap::new();
    for reporter in reporters {
        for (view, key) in reporter.finalized_map() {
            if let Some(existing) = agreed.get(&view) {
                assert_eq!(
                    *existing, key,
                    "honest nodes disagreed on finalization for view {view}"
                );
            } else {
                agreed.insert(view, key);
            }
        }
    }
    let mut all_nullified: BTreeSet<View> = BTreeSet::new();
    for reporter in reporters {
        let nulls = reporter.nullifications.lock();
        all_nullified.extend(nulls.keys().copied());
        // A certificate proves that at least Q - f honest voters locked this view. They
        // cannot also support a nullification or a rival notarization.
        if !F::TRANSFER.finalizations() {
            continue;
        }
        let nots = reporter.notarizations.lock();
        for (view, (proposal, _)) in &agreed {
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
    // Check that the finalized proposals lie on one chain of parent views and that every view that
    // a finalized proposal skips was nullified. `Proposal` has no parent id, and a proposal that a
    // node reported notarized in a parent view can be a rival on another branch. So the check
    // covers only the parent edge of each finalized proposal. The simulation checks the id chain.
    let chain: Vec<(View, Proposal<Sha256Digest>)> = agreed
        .into_iter()
        .map(|(view, (proposal, _))| (view, proposal))
        .collect();
    for (view, proposal) in &chain {
        assert!(
            proposal.parent < *view,
            "finalized view {view} has parent {} >= view",
            proposal.parent
        );
        if start_floor == Some(*view) {
            continue;
        }
        for y in (proposal.parent.get() + 1)..view.get() {
            let yv = View::new(y);
            assert!(
                all_nullified.contains(&yv),
                "skipped view {yv} between parent {} and {view} was not nullified",
                proposal.parent
            );
        }
    }
    for pair in chain.windows(2) {
        let (v_lo, _) = &pair[0];
        let (v_hi, p_hi) = &pair[1];
        assert!(
            p_hi.parent >= *v_lo,
            "finalized view {v_hi} skips over finalized view {v_lo} (parent is {})",
            p_hi.parent
        );
    }
}

/// The gap check needs the reports of every restart. With n = 5 (Q = 4), every node decides view 1,
/// four nodes nullify view 2 and decide view 3 on view 1, and all five restart. Replay reports
/// again only the facts at or above the restored floor, so the fresh reporters hold the
/// decisions of views 1 and 3 and no nullification of view 2.
#[test]
fn test_reports_safe_takes_gap_witnesses_from_every_generation() {
    let n = 5u32;
    let fx = fixture(&mut test_rng(), n);
    let receipt = |k: u32| Certificate::new(n, (0..k).map(Participant::new)).unwrap();
    let proposal = |view: u64, parent: u64, byte: u8| {
        Proposal::new(
            Round::new(TEST_EPOCH, View::new(view)),
            View::new(parent),
            Sha256Digest::from([byte; 32]),
        )
    };
    let (p1, p3) = (proposal(1, 0, 1), proposal(3, 1, 3));
    let finalization = |p: &Proposal<Sha256Digest>| {
        CertificateActivity::Finalization(Finalization {
            proposal: p.clone(),
            certificate: receipt(4),
        })
    };
    let nullification_2 = CertificateActivity::Nullification(Nullification {
        round: Round::new(TEST_EPOCH, View::new(2)),
        certificate: receipt(4),
    });
    let reporter =
        |i: usize, activities: Vec<CertificateActivity<Verifier<PublicKey>, Sha256Digest>>| {
            let mut reporter = UnsignedReporter::new(fx.schemes[i].clone());
            for activity in activities {
                let _ = reporter.report(activity);
            }
            reporter
        };

    // Before the restart, node 0 decides view 1, and nodes 1 to 4 also nullify view 2 and decide
    // view 3. After it, node 0 reports view 1 again and adopts view 3 from statements, and nodes
    // 1 to 4 report view 3 again.
    let mut reporters: Vec<_> = (0..5)
        .map(|i| match i {
            0 => reporter(i, vec![finalization(&p1)]),
            _ => reporter(
                i,
                vec![
                    finalization(&p1),
                    nullification_2.clone(),
                    finalization(&p3),
                ],
            ),
        })
        .collect();
    let fresh: Vec<_> = (0..5)
        .map(|i| match i {
            0 => reporter(i, vec![finalization(&p1), finalization(&p3)]),
            _ => reporter(i, vec![finalization(&p3)]),
        })
        .collect();

    let fresh_only = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_reports_safe(&fresh, None);
    }))
    .expect_err("the fresh reporters hold no witness for view 2");
    let message = fresh_only
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    assert!(
        message.contains("skipped view 2 between parent 1 and 3 was not nullified"),
        "{message}"
    );
    reporters.extend(fresh);
    assert_reports_safe(&reporters, None);
}

async fn start_unsigned_network(
    context: deterministic::Context,
    peers: Vec<PublicKey>,
    disconnect_on_block: bool,
) -> Oracle<PublicKey, deterministic::Context> {
    start_network(
        context,
        peers,
        disconnect_on_block,
        max_payload_size::<Sha256Digest>(),
    )
    .await
}

async fn start_network(
    context: deterministic::Context,
    peers: Vec<PublicKey>,
    disconnect_on_block: bool,
    payload_size: usize,
) -> Oracle<PublicKey, deterministic::Context> {
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        SimConfig {
            max_size: max_message_size([payload_size]),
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
fn spawn_honest_validator<F: Finalizer, S: P2pSender<Name = PublicKey>>(
    context: &deterministic::Context,
    oracle: &mut Oracle<PublicKey, deterministic::Context>,
    relay: &Arc<mocks::relay::Relay<Sha256Digest, PublicKey>>,
    verifier: Verifier<PublicKey, F>,
    validator: &PublicKey,
    channel: (S, Receiver<PublicKey>),
    leader_timeout: Duration,
    certification_timeout: Duration,
    summary_interval: Duration,
) -> (UnsignedReporter<PublicKey, Sha256Digest, F>, Handle<()>)
where
    F::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
{
    let vctx = context
        .child("validator")
        .with_attribute("public_key", validator);
    let reporter = UnsignedReporter::new(verifier.clone());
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
        verifier,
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

/// Returns the sum of the values of every metric line whose name contains each of `patterns`.
fn metric_total(encoded: &str, patterns: &[&str]) -> u64 {
    encoded
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter(|line| patterns.iter().all(|p| line.contains(p)))
        .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
        .sum()
}

/// Reads the deterministic runtime's counts of storage syncs, journal
/// section syncs, and journal sections created (retained plus pruned).
fn journal_costs(encoded: &str) -> (u64, u64, u64) {
    let storage_syncs = metric_total(encoded, &["storage_syncs"]);
    let section_syncs = metric_total(encoded, &["journal_synced"]);
    let created =
        metric_total(encoded, &["journal_tracked"]) + metric_total(encoded, &["journal_pruned"]);
    (storage_syncs, section_syncs, created)
}

/// Four validators reach view 200. Each must create one section, and the run must average fewer
/// than 4.5 section syncs per node-view.
#[test]
fn test_journal_costs_of_a_normal_run() {
    let n = 4;
    let target = View::new(200);
    let runner = deterministic::Runner::timed(Duration::from_secs(600));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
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
        let encoded = context.encode();
        let views = metric_total(&encoded, &["current_view"]);
        let (storage_syncs, section_syncs, created) = journal_costs(&encoded);
        eprintln!(
            "NORMAL views={views} storage_syncs={storage_syncs} section_syncs={section_syncs} created={created}"
        );
        assert!(views < super::actor::VIEWS_PER_SECTION * n as u64);
        assert_eq!(created, n as u64);
        assert!(2 * section_syncs < 9 * views);
    });
}

/// Two Nullified bitmaps for views 1 to 4,096 reach a node in view 5,000. In one turn it journals
/// an own vote and a receipt for each view in ascending order. It syncs sections 0 through 4 once
/// each. Section 4 already holds view 4,999. The node sends its votes in four batches of 16-view
/// bitmaps. A receiver in view 1 holds peer 1's votes for views 2 to 17 and peer 2's votes for
/// views 18 to 33. It must nullify views 2 to 33 from the batches as it does from separate votes.
#[test]
fn test_costs_of_a_nullified_bitmap_burst() {
    let partition = "bitmap_burst".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let cert = Certificate::new(4, [1, 2, 3].map(Participant::new)).unwrap();
    let tip = Candidate::new(
        Round::new(TEST_EPOCH, View::new(4_999)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([9u8; 32]),
    );
    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        // A notarized and certified candidate at view 4,999 on genesis puts the node in view
        // 5,000 with the floor at genesis.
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
            let section = super::actor::section(tip.view());
            let (journal, _, _) = replay
                .finish()
                .unwrap()
                .append(
                    section,
                    &Record::Notarized {
                        candidate: tip.clone(),
                        signers: cert,
                    },
                )
                .await
                .unwrap();
            let (journal, _, _) = journal
                .append(
                    section,
                    &Record::Certified {
                        round: tip.round,
                        payload: tip.payload,
                        success: true,
                    },
                )
                .await
                .unwrap();
            let _ = journal.sync(section).await.unwrap();
        }

        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("engine_burst"),
            Config {
                verifier: fx.schemes[0].clone(),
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
                leader_timeout: Duration::from_secs(10),
                certification_timeout: Duration::from_secs(20),
                summary_interval: Duration::from_secs(5),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(10)).await;

        // Peers 1 and 2 state Nullified for views 1 to 4,096. The second bitmap makes W, so the
        // node casts its own Nullified vote in each view, which completes Q, all in one turn.
        let bitmap = NullifiedBitmap::new(
            TEST_EPOCH,
            View::new(1),
            commonware_utils::bitmap::BitMap::ones(4_096),
        )
        .unwrap();
        let batch = Batch::<Sha256Digest>::new(vec![Statement::NullifiedBitmap(bitmap)]).unwrap();
        let _ = in_tx.send((fx.participants[1].clone(), batch.clone().encode().into()));
        context.sleep(Duration::from_millis(10)).await;
        let before = journal_costs(&context.encode());
        let sent_before = fake_tx.sent_statements().len();
        let _ = in_tx.send((fx.participants[2].clone(), batch.encode().into()));
        context.sleep(Duration::from_millis(10)).await;
        let after = journal_costs(&context.encode());
        let (storage_syncs, section_syncs, created) =
            (after.0 - before.0, after.1 - before.1, after.2 - before.2);
        eprintln!(
            "BURST storage_syncs={storage_syncs} section_syncs={section_syncs} created={created}"
        );
        assert_eq!(section_syncs, 5);
        assert_eq!(storage_syncs, 5);
        assert_eq!(created, 4);

        let nullified = |v: u64| Statement::Nullified(Round::new(TEST_EPOCH, View::new(v)));
        let receive = |batches: Vec<Vec<Statement<Sha256Digest>>>| {
            let elector = RoundRobin::<Sha256>::default().build(fx.schemes[3].participants());
            let mut node = super::state::State::new(
                TEST_EPOCH,
                fx.schemes[3].clone(),
                elector,
                genesis.clone(),
            );
            let _ = node.end_replay();
            let _ = node.batch(
                Participant::new(1),
                Batch::new((2..=17).map(nullified).collect()).unwrap(),
            );
            let _ = node.batch(
                Participant::new(2),
                Batch::new((18..=33).map(nullified).collect()).unwrap(),
            );
            for batch in batches {
                let _ = node.batch(Participant::new(0), Batch::new(batch).unwrap());
            }
            node
        };
        let live: Vec<_> = fake_tx.sent_statements()[sent_before..]
            .iter()
            .filter(|(_, priority)| *priority)
            .map(|(stmts, _)| stmts.clone())
            .collect();
        let separate: Vec<_> = (1..=4_096)
            .map(nullified)
            .collect::<Vec<_>>()
            .chunks(MAX_BATCH_SIZE)
            .map(<[_]>::to_vec)
            .collect();
        for node in [receive(live.clone()), receive(separate)] {
            assert_eq!(node.current_view(), View::new(34));
            assert!((2..=33).all(|v| node.is_nullified(View::new(v))));
        }
        assert_eq!(live.len(), 4);
        let views: Vec<u64> = live
            .iter()
            .flatten()
            .flat_map(|stmt| {
                let Statement::NullifiedBitmap(bm) = stmt else {
                    panic!("live vote is not a bitmap: {stmt:?}");
                };
                assert_eq!(bm.bits().len(), 16);
                bm.views().map(View::get)
            })
            .collect();
        assert_eq!(views, (1..=4_096).collect::<Vec<_>>());
    });
}

/// One turn casts own `Nullified` votes for views 1 to 17, 19 and 20 (n = 4, X in view 22 after
/// view 21 is nullified). The actor sends a bitmap of views 1 to 16, `Nullified(17)`, and a bitmap
/// of views 19 and 20. Fails if a group takes a view that does not follow it.
#[test]
fn test_actor_splits_live_nullified_votes_into_groups() {
    let fx = fixture(&mut test_rng(), 4);
    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        let (in_tx, sent, _, _handle) = start_engine(
            &context,
            &fx.schemes[0],
            Floor::Genesis(Sha256Digest::from([0u8; 32])),
            ScriptedApp::new(AppMode::AcceptAll, None),
            "live_groups",
            (Duration::from_secs(10), Duration::from_secs(5)),
        );
        context.sleep(Duration::from_millis(10)).await;
        let round = |v: u64| Round::new(TEST_EPOCH, View::new(v));
        for peer in [1, 2] {
            send_batch(&in_tx, &fx, peer, vec![Statement::Nullified(round(21))]);
        }
        context.sleep(Duration::from_millis(10)).await;
        let sent_before = sent.sent_statements().len();

        // Peers 1 and 2 state Nullified for views 1 to 20 except 18.
        let mut bits = commonware_utils::bitmap::BitMap::ones(20);
        bits.set(17, false);
        let bitmap = NullifiedBitmap::new(TEST_EPOCH, View::new(1), bits).unwrap();
        for peer in [1, 2] {
            send_batch(
                &in_tx,
                &fx,
                peer,
                vec![Statement::NullifiedBitmap(bitmap.clone())],
            );
        }
        context.sleep(Duration::from_millis(10)).await;
        let group = |base: u64, len: u64| {
            let bits = commonware_utils::bitmap::BitMap::ones(len);
            Statement::NullifiedBitmap(
                NullifiedBitmap::new(TEST_EPOCH, View::new(base), bits).unwrap(),
            )
        };
        let live: Vec<_> = sent.sent_statements()[sent_before..]
            .iter()
            .filter(|(_, priority)| *priority)
            .map(|(stmts, _)| stmts.clone())
            .collect();
        assert_eq!(
            live,
            [vec![
                group(1, 16),
                Statement::Nullified(round(17)),
                group(19, 2)
            ]]
        );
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

        let metrics = context.encode();
        let leader = format!("leader=\"{}\"", fx.participants[0]);
        for pk in &fx.participants[1..] {
            let validator = format!("public_key=\"{pk}\"");
            assert!(
                count_nonzero_metric_lines(&metrics, &["timeouts_total", &leader, &validator]) > 0,
                "validator {pk} must time out on the offline leader"
            );
        }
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

            // The reporters of this run hold only the facts at or above each restored floor, so
            // the checks take the reports of every run.
            let history: Vec<_> = all_generations.lock().iter().flatten().cloned().collect();
            assert_cluster_safety(&history, &mut oracle, &HashSet::new(), false).await;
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

    // The last run checked the reports of every run, so no two runs or validators disagreed on a
    // view.
    let gens = all_generations.lock();
    assert!(gens.len() >= 2, "expected at least one unclean shutdown");
    assert!(
        gens.iter()
            .flatten()
            .any(|rep| !rep.finalized_map().is_empty())
    );
}

/// Byzantine leader that sends different valid proposals to different peers when it leads,
/// and also sends two conflicting Notarize votes to one peer on a later view to trigger blocking.
struct EquivocatingLeader {
    context: ContextCell<deterministic::Context>,
    verifier: Verifier<PublicKey>,
    elector: crate::simplex::elector::RoundRobinElector<Verifier<PublicKey>>,
    relay: Arc<mocks::relay::Relay<Sha256Digest, PublicKey>>,
    epoch: Epoch,
}

impl EquivocatingLeader {
    fn start(mut self, channel: Channel) -> Handle<()> {
        spawn_cell!(self.context, self.run(channel))
    }

    async fn run(mut self, channel: Channel) {
        let (mut sender, mut receiver) = channel;
        let me = self.verifier.me().and_then(|m| m.signer()).unwrap();
        let me_pk = self.verifier.participants().key(me).unwrap().clone();
        let others: Vec<PublicKey> = self
            .verifier
            .participants()
            .iter()
            .filter(|pk| *pk != &me_pk)
            .cloned()
            .collect();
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
        let byz_pk = fx.participants[0].clone();
        let byz_ch = channels.remove(&byz_pk).unwrap();
        let byz = EquivocatingLeader {
            context: ContextCell::new(context.child("equivocator")),
            verifier: fx.schemes[0].clone(),
            elector: RoundRobin::<Sha256>::default().build(fx.schemes[0].participants()),
            relay: relay.clone(),
            epoch: TEST_EPOCH,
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
                        let attack = Batch::new(vec![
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
/// statements on batches sent to `victim`. Other messages keep their recipients.
#[derive(Clone)]
struct WithholdingSender<F: Finalizer> {
    inner: Sender<PublicKey, deterministic::Context>,
    participants: Vec<PublicKey>,
    me: PublicKey,
    victim: PublicKey,
    cfg: <Message<Sha256Digest, F> as Read>::Cfg,
    /// Whether the sender withheld each kind of finality statement from the victim.
    stripped: Arc<Mutex<(bool, bool)>>,
}

impl<F: Finalizer> WithholdingSender<F> {
    fn new(
        inner: Sender<PublicKey, deterministic::Context>,
        participants: Vec<PublicKey>,
        verifier: &Verifier<PublicKey, F>,
        victim: PublicKey,
    ) -> Self {
        let me = participants[usize::from(verifier.me().expect("participant").index())].clone();
        Self {
            inner,
            participants,
            me,
            victim,
            cfg: (MAX_BATCH_SIZE, verifier.certificate_codec_config()),
            stripped: Arc::default(),
        }
    }
}

struct WithholdingChecked<'a, F: Finalizer> {
    inner: &'a mut Sender<PublicKey, deterministic::Context>,
    recipients: Recipients<PublicKey>,
    participants: &'a [PublicKey],
    me: &'a PublicKey,
    victim: &'a PublicKey,
    cfg: &'a <Message<Sha256Digest, F> as Read>::Cfg,
    stripped: &'a Mutex<(bool, bool)>,
}

impl<F: Finalizer> CheckedSender for WithholdingChecked<'_, F> {
    type Name = PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
        let excluded = match &self.recipients {
            Recipients::All => None,
            Recipients::AllBut(peer) => Some(peer),
            Recipients::Some(peers) => return peers.clone(),
            Recipients::One(peer) => return vec![peer.clone()],
        };
        self.participants
            .iter()
            .filter(|pk| *pk != self.me && Some(*pk) != excluded)
            .cloned()
            .collect()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        let Ok(Message::Batch(batch)) =
            Message::<Sha256Digest, F>::decode_cfg(bytes.clone(), self.cfg)
        else {
            let _ = self.inner.send(self.recipients, bytes, priority);
            return Unreliable::new(Feedback::Ok);
        };
        let mut non_victim = self.recipients();
        if !non_victim.contains(self.victim) {
            let _ = self.inner.send(self.recipients, bytes, priority);
            return Unreliable::new(Feedback::Ok);
        }
        non_victim.retain(|pk| pk != self.victim);
        let mut filtered = batch.into_statements();
        let mut stripped = self.stripped.lock();
        filtered.retain(|statement| {
            match statement {
                Statement::Finalize(..) => stripped.0 = true,
                Statement::Finalized(_) => stripped.1 = true,
                _ => return true,
            }
            false
        });
        drop(stripped);
        let _ = self
            .inner
            .send(Recipients::Some(non_victim), bytes, priority);
        if let Some(victim_batch) = Batch::new(filtered) {
            let _ = self.inner.send(
                Recipients::One(self.victim.clone()),
                Message::<Sha256Digest, F>::Batch(victim_batch).encode(),
                priority,
            );
        }
        Unreliable::new(Feedback::Ok)
    }
}

impl<F: Finalizer> LimitedSender for WithholdingSender<F> {
    type Name = PublicKey;
    type Checked<'a> = WithholdingChecked<'a, F>;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(WithholdingChecked {
            inner: &mut self.inner,
            recipients,
            participants: &self.participants,
            me: &self.me,
            victim: &self.victim,
            cfg: &self.cfg,
            stripped: &self.stripped,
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
        let w_sender =
            WithholdingSender::new(w_tx, fx.participants.clone(), &fx.schemes[0], victim);
        let stripped = w_sender.stripped.clone();
        let (_w_rep, _w_handle) = spawn_honest_validator(
            &context,
            &mut oracle,
            &relay,
            fx.schemes[0].clone(),
            &withholder_pk,
            (w_sender, w_rx),
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_millis(500),
        );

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
        assert_eq!(
            *stripped.lock(),
            (true, true),
            "must withhold both kinds of statement"
        );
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
    type Name = PublicKey;

    fn block(&mut self, peer: Self::Name) -> Feedback {
        self.blocked.lock().push(peer);
        Feedback::Ok
    }

    fn blocked(&mut self) -> BlockedSubscription<Self::Name> {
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
    type Name = PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
        Vec::new()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        let batch = Batch::<Sha256Digest>::decode_cfg(bytes, &MAX_BATCH_SIZE)
            .expect("actor emitted valid batch");
        if priority && let Some(log) = &self.log {
            for stmt in batch.statements() {
                if let Statement::Notarized(c) = stmt {
                    log.lock().push(format!("notarized:{:?}", c.id()));
                }
            }
        }
        self.sent.lock().push((batch.into_statements(), priority));
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for FakeSender {
    type Name = PublicKey;
    type Checked<'a> = FakeChecked;

    fn check(
        &mut self,
        _recipients: Recipients<Self::Name>,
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
    type Name = PublicKey;

    async fn recv(&mut self) -> Result<(Self::Name, commonware_runtime::IoBuf), Self::Error> {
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
    /// Keeps every propose request open and answers verify and certify with `true`.
    HoldPropose,
}

#[derive(Clone)]
struct ScriptedApp {
    mode: AppMode,
    propose_calls: Arc<AtomicUsize>,
    verify_calls: Arc<AtomicUsize>,
    certify_calls: Arc<AtomicUsize>,
    held_proposals: Arc<Mutex<Vec<oneshot::Sender<Sha256Digest>>>>,
    log: Option<Arc<Mutex<Vec<String>>>>,
}

impl ScriptedApp {
    fn new(mode: AppMode, log: Option<Arc<Mutex<Vec<String>>>>) -> Self {
        Self {
            mode,
            propose_calls: Arc::new(AtomicUsize::new(0)),
            verify_calls: Arc::new(AtomicUsize::new(0)),
            certify_calls: Arc::new(AtomicUsize::new(0)),
            held_proposals: Arc::new(Mutex::new(Vec::new())),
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
        match self.mode {
            AppMode::DropPropose => {}
            AppMode::HoldPropose => self.held_proposals.lock().push(tx),
            _ => {
                let payload = Sha256::hash(&[&context.round.view().get().to_be_bytes()]);
                tx.send_lossy(payload);
            }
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
    type Name = PublicKey;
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

/// The actor blocks non-participants and peers that send malformed or conflicting messages. It
/// ignores wrong-epoch messages and excess Echo or Notarized statements.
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
                verifier: fx.schemes[0].clone(),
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
        let nf_batch = Batch::new(vec![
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

/// Sender of the peers' messages to an engine on an in-memory channel.
type PeerSender =
    commonware_utils::channel::mpsc::UnboundedSender<(PublicKey, commonware_runtime::IoBuf)>;

/// Starts one engine with `verifier` and `app` on an in-memory channel, with leader timeout `t_l`,
/// certification timeout `2 * t_l` and summary interval `t_s`. Returns the sender of the peers'
/// messages, the record of the engine's sends, its reporter and its handle.
fn start_engine(
    context: &(impl Clock + CryptoRng + Spawner + Storage + Metrics),
    verifier: &Verifier<PublicKey>,
    floor: Floor<Sha256Digest>,
    app: ScriptedApp,
    partition: &str,
    (t_l, t_s): (Duration, Duration),
) -> (
    PeerSender,
    FakeSender,
    UnsignedReporter<PublicKey, Sha256Digest>,
    Handle<()>,
) {
    let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
    let fake_tx = FakeSender::new(None);
    let reporter = UnsignedReporter::new(verifier.clone());
    let engine = Engine::new(
        context.child("engine"),
        Config {
            verifier: verifier.clone(),
            elector: RoundRobin::<Sha256>::default(),
            blocker: RecordingBlocker::new(),
            automaton: app.clone(),
            relay: app,
            reporter: reporter.clone(),
            partition: partition.to_string(),
            epoch: TEST_EPOCH,
            floor,
            replay_buffer: NZUsize!(64 * 1024),
            write_buffer: NZUsize!(64 * 1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            leader_timeout: t_l,
            certification_timeout: 2 * t_l,
            summary_interval: t_s,
        },
    );
    let handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
    (in_tx, fake_tx, reporter, handle)
}

/// Returns the leader of `view` under the engine's elector.
fn scripted_leader(fx: &TestFixture, view: u64) -> usize {
    let elector: RoundRobinElector<Verifier<PublicKey>> =
        RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
    elector
        .elect(Round::new(TEST_EPOCH, View::new(view)), ())
        .get() as usize
}

/// Sends one batch of `statements` from participant `from`.
fn send_batch(
    in_tx: &commonware_utils::channel::mpsc::UnboundedSender<(
        PublicKey,
        commonware_runtime::IoBuf,
    )>,
    fx: &TestFixture,
    from: usize,
    statements: Vec<Statement<Sha256Digest>>,
) {
    let bytes = Batch::new(statements).unwrap().encode();
    let _ = in_tx.send((fx.participants[from].clone(), bytes.into()));
}

/// The actor skips deferred proposal and verification requests outside the current view. It
/// skips certification requests at or below the finalized floor (n = 4, X under test and three
/// scripted peers):
/// 1. The last `Nullified` votes of views 1 and 2 arrive in one batch. X enters view 2, which it
///    leads, and leaves it in the same turn, so it does not ask for a proposal of view 2.
/// 2. The leader of view 3 sends its proposal and its `Nullified(3)` in one batch. X does not
///    ask to verify the proposal of view 3.
/// 3. One batch notarizes and decides c4. X does not request certification of c4.
#[test]
fn test_actor_skips_stale_deferred_requests() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let x = scripted_leader(&fx, 2);
        let peers: Vec<usize> = (0..4).filter(|&i| i != x).collect();
        let (a, b) = (peers[0], peers[1]);
        let round = |v: u64| Round::new(TEST_EPOCH, View::new(v));
        let log = Arc::new(Mutex::new(Vec::new()));
        let app = ScriptedApp::new(AppMode::AcceptAll, Some(log.clone()));
        let (in_tx, fake_tx, _, handle) = start_engine(
            &context,
            &fx.schemes[x],
            Floor::Genesis(genesis.payload),
            app,
            "skips_stale_deferred_requests",
            (Duration::from_secs(5), Duration::from_secs(1)),
        );
        context.sleep(Duration::from_millis(10)).await;
        let sent_nullified = |view: u64| {
            fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts.iter().any(|s| match s {
                    Statement::Nullified(r) => *r == round(view),
                    Statement::NullifiedBitmap(bm) => bm.views().any(|v| v == View::new(view)),
                    _ => false,
                })
            })
        };

        // 1. X enters view 2 and leaves it in the turn of B's batch.
        let nullified = |views: &[u64]| -> Vec<Statement<Sha256Digest>> {
            views
                .iter()
                .map(|&v| Statement::Nullified(round(v)))
                .collect()
        };
        send_batch(&in_tx, &fx, a, nullified(&[1, 2]));
        context.sleep(Duration::from_millis(10)).await;
        send_batch(&in_tx, &fx, b, nullified(&[1, 2]));
        context.sleep(Duration::from_millis(10)).await;
        assert!(sent_nullified(2), "X must leave view 2");
        assert!(!log.lock().iter().any(|e| e == "app:propose:2"));

        // 2. The leader of view 3 proposes on genesis and nullifies view 3 in one batch.
        let l3 = scripted_leader(&fx, 3);
        let p = (0..4).find(|&i| i != x && i != l3).unwrap();
        send_batch(&in_tx, &fx, p, nullified(&[3]));
        context.sleep(Duration::from_millis(10)).await;
        let c3 = Candidate::new(
            round(3),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([3u8; 32]),
        );
        send_batch(
            &in_tx,
            &fx,
            l3,
            vec![Statement::Notarize(c3), Statement::Nullified(round(3))],
        );
        context.sleep(Duration::from_millis(10)).await;
        assert!(sent_nullified(3), "X must leave view 3");
        assert!(!log.lock().iter().any(|e| e == "app:verify:3"));

        // 3. A's statement and B's batch notarize and decide c4 in view 4.
        let c4 = Candidate::new(
            round(4),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([4u8; 32]),
        );
        send_batch(&in_tx, &fx, a, vec![Statement::Finalized(c4.clone())]);
        context.sleep(Duration::from_millis(10)).await;
        send_batch(
            &in_tx,
            &fx,
            b,
            vec![
                Statement::Notarized(c4.clone()),
                Statement::Finalized(c4.clone()),
            ],
        );
        context.sleep(Duration::from_millis(10)).await;
        assert!(
            fake_tx.sent_statements().iter().any(|(stmts, _)| {
                stmts
                    .iter()
                    .any(|s| matches!(s, Statement::Finalized(c) if *c == c4))
            }),
            "X must decide c4"
        );
        assert!(!log.lock().iter().any(|e| e == "app:certify:4"));
        handle.abort();
    });
}

/// The leader's open proposal request closes when it leaves view 1 (n = 4, X leads view 1).
#[test]
fn test_actor_drops_an_open_proposal_when_it_enters_a_later_view() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let x = scripted_leader(&fx, 1);
        let peers: Vec<usize> = (0..4).filter(|&i| i != x).collect();
        let round = |v: u64| Round::new(TEST_EPOCH, View::new(v));
        let app = ScriptedApp::new(AppMode::HoldPropose, None);
        let held = app.held_proposals.clone();
        let (in_tx, _fake_tx, _, handle) = start_engine(
            &context,
            &fx.schemes[x],
            Floor::Genesis(Sha256Digest::from([0u8; 32])),
            app,
            "drops_an_open_proposal",
            (Duration::from_secs(5), Duration::from_secs(1)),
        );
        context.sleep(Duration::from_millis(10)).await;

        // X asks for a proposal of view 1 at startup.
        assert_eq!(held.lock().len(), 1);
        assert!(!held.lock()[0].is_closed());

        // View 1 is nullified before the application answers. X enters view 2 and drops the
        // request.
        for &from in &peers[..2] {
            send_batch(&in_tx, &fx, from, vec![Statement::Nullified(round(1))]);
            context.sleep(Duration::from_millis(10)).await;
        }
        assert!(held.lock()[0].is_closed());
        handle.abort();
    });
}

/// Verifies that t_a is never cancelled by a proposal or Finalize, that t_s ticks forever,
/// and that sends that unblock peers go out before awaiting the application.
#[test]
fn test_timers_ta_never_cancelled_and_sends_before_app_await() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let elector: RoundRobinElector<Verifier<PublicKey>> =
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
        let app = ScriptedApp::new(AppMode::AcceptAll, Some(log.clone()));
        let reporter = UnsignedReporter::new(fx.schemes[me_idx].clone()).with_log(log.clone());

        let engine = Engine::new(
            context.child("engine"),
            Config {
                verifier: fx.schemes[me_idx].clone(),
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
                // The leader timeout at 3 s moves the next periodic summary to 5 s.
                // Only the certification timeout can send a summary at 4 s.
                leader_timeout: Duration::from_secs(3),
                certification_timeout: Duration::from_secs(4),
                summary_interval: Duration::from_secs(2),
            },
        );
        let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(10)).await;

        // Deliver Q = 3 Notarize votes (leader + 2 peers) so Q1 forms, node certifies and locks
        // Finalize(c1), while staying in view 1 (no Q Notarized and no Q Finalize yet).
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

        // Verify Finalize(c1) was sent and sends happened before app:certify.
        let sent_before_ta = fake_tx.sent_statements();
        assert!(
            sent_before_ta.iter().any(|(stmts, prio)| {
                *prio
                    && stmts
                        .iter()
                        .any(|s| matches!(s, Statement::Finalize(c, _) if c == &c1))
            }),
            "expected priority Finalize vote after Q1 + certify"
        );
        {
            let events = log.lock();
            let vote = format!("notarized:{:?}", c1.id());
            let first_send = events.iter().position(|e| e == &vote);
            let first_certify = events.iter().position(|e| e == "app:certify:1");
            assert!(first_send.is_some() && first_certify.is_some());
            assert!(
                first_send.unwrap() < first_certify.unwrap(),
                "live vote send must precede await on automaton.certify: {events:?}"
            );
        }

        // Sample from 3.5 s to 4.5 s, after the leader timeout and before the next tick.
        context.sleep(Duration::from_millis(3440)).await;
        let count_before_ta = fake_tx.sent_statements().len();
        context.sleep(Duration::from_secs(1)).await;
        let sent_after_ta = fake_tx.sent_statements();
        assert!(
            sent_after_ta.len() > count_before_ta,
            "t_a must fire and send summary"
        );
        assert!(
            sent_after_ta[count_before_ta..]
                .iter()
                .any(|(stmts, prio)| !*prio
                    && stmts
                        .iter()
                        .any(|s| matches!(s, Statement::Finalize(c, _) if c == &c1))),
            "t_a summary must include own Finalize(c1)"
        );
        assert!(
            !sent_after_ta
                .iter()
                .any(|(stmts, _)| stmts.iter().any(|s| matches!(s, Statement::Nullify(_)))),
            "locked node must never send Nullify when t_a fires"
        );

        // Periodic summaries must continue after the certification timeout.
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
        let elector: RoundRobinElector<Verifier<PublicKey>> =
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
                    verifier: fx.schemes[leader1].clone(),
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
                    verifier: fx.schemes[follower1].clone(),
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
                    verifier: fx.schemes[follower1].clone(),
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

/// Verifies journal replay re-reports the durable floor, sends nothing before end_replay, and
/// prunes the journal sections below the section of the durable floor. The records of lower views
/// in the floor's section stay on disk and are not reported.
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
    // c2 and c3 lie in the next journal section.
    let c2 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(super::actor::VIEWS_PER_SECTION + 1)),
        View::new(1),
        c1.id(),
        Sha256Digest::from([22u8; 32]),
    );
    let c3 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(super::actor::VIEWS_PER_SECTION + 2)),
        c2.view(),
        c2.id(),
        Sha256Digest::from([33u8; 32]),
    );
    let (section1, section2) = (
        super::actor::section(c1.view()),
        super::actor::section(c2.view()),
    );
    assert_eq!(section1 + 1, section2);
    assert_eq!(super::actor::section(c3.view()), section2);

    // Phase 1: run engine, finalize c1, c2 and c3 so the section of c1 is pruned and the section
    // of c2 and c3 stays.
    let fx1 = fx.clone();
    let c1_a = c1;
    let c2_a = c2.clone();
    let c3_a = c3.clone();
    let c2_a_view = c2.view();
    let c3_a_view = c3.view();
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
                    verifier: fx1.schemes[0].clone(),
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

            // Feed Q = 3 Finalize votes for each candidate in turn.
            for candidate in [c1_a, c2_a, c3_a] {
                let fin = Batch::new(vec![Statement::Finalize(candidate, Signature)])
                    .unwrap()
                    .encode();
                for pk in fx1.participants.iter().skip(1) {
                    let _ = in_tx.send((pk.clone(), fin.clone().into()));
                }
                context.sleep(Duration::from_millis(20)).await;
            }
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(reporter.finalization_count(View::new(1)), 1);
            assert_eq!(reporter.finalization_count(c2_a_view), 1);
            assert_eq!(reporter.finalization_count(c3_a_view), 1);
        },
    );

    // Phase 2: restart over the checkpointed storage. Confirm the section of c1 was pruned on
    // disk, the section of c2 and c3 holds both Finalized records, and the restart re-reports c3
    // only.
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
            let (mut saw_fin2, mut saw_fin3) = (false, false);
            while let Some(item) = replay.next().await {
                let (section, _, _, rec) = item.unwrap();
                sections.insert(section);
                if let Record::Finalized { ref candidate, .. } = rec {
                    saw_fin2 |= candidate == &c2;
                    saw_fin3 |= candidate == &c3;
                }
            }
            let _ = replay.finish().unwrap();
            assert!(
                !sections.contains(&section1),
                "the section of c1 must be pruned"
            );
            assert!(
                sections.contains(&section2),
                "the section of c2 must remain on disk"
            );
            assert!(saw_fin2, "Finalized(c2) must stay in the floor's section");
            assert!(saw_fin3, "Finalized(c3) must be durable on disk");
        }

        // Restart the engine and check that it reports only the finalization of c3.
        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let reporter = UnsignedReporter::new(fx.schemes[0].clone());
        let engine = Engine::new(
            context.child("engine_restart"),
            Config {
                verifier: fx.schemes[0].clone(),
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
            reporter.finalization_count(c3.view()),
            1,
            "restart must re-report the durable floor above the configured floor"
        );
        assert_eq!(
            reporter.finalization_count(c2.view()),
            0,
            "restart must not report a record below the durable floor"
        );
        // Restart must not trigger Nullify before t_l.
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
                verifier: fx.schemes[0].clone(),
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

        // The actor must silently drop conflicting Notarize votes attributed to itself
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
/// an ordinary CertificateActivity::Finalization.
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
                    verifier: fx1.schemes[0].clone(),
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
                verifier: fx.schemes[0].clone(),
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
            "configured floor must never be reported as CertificateActivity::Finalization"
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
        verifier: fx.schemes[0].clone(),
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
    cfg.assert(&mut rng);
}

#[test]
#[should_panic(expected = "term length 1")]
fn test_config_rejects_multi_view_terms() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let app = ScriptedApp::new(AppMode::AcceptAll, None);
    let cfg = Config {
        verifier: fx.schemes[0].clone(),
        elector: RoundRobin::<Sha256>::default().with_term(
            TermLength::new(NZU32!(2)),
            NZDuration!(Duration::from_secs(10)),
            ViewDelta::zero(),
        ),
        blocker: RecordingBlocker::new(),
        automaton: app.clone(),
        relay: app,
        reporter: UnsignedReporter::new(fx.schemes[0].clone()),
        partition: "cfg_term_check".to_string(),
        epoch: TEST_EPOCH,
        floor: Floor::Genesis(genesis.payload),
        replay_buffer: NZUsize!(64 * 1024),
        write_buffer: NZUsize!(64 * 1024),
        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        leader_timeout: Duration::from_secs(1),
        certification_timeout: Duration::from_secs(2),
        summary_interval: Duration::from_millis(500),
    };
    cfg.assert(&mut rng);
}

/// A pure engine draws nothing from the generator of its runtime.
#[test]
fn test_pure_engine_draws_nothing_from_the_runtime() {
    /// Returns the first draw of a runtime seeded with 1, after building a pure engine in it if
    /// `with_engine`.
    fn first_draw(with_engine: bool) -> u64 {
        deterministic::Runner::seeded(1).start(|mut context| async move {
            if with_engine {
                let fx = fixture(&mut test_rng(), 4);
                let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
                let app = ScriptedApp::new(AppMode::AcceptAll, None);
                let cfg = Config {
                    verifier: fx.schemes[0].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx.schemes[0].clone()),
                    partition: "pure_engine_generator".to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    summary_interval: Duration::from_millis(500),
                };
                let _engine = Engine::new(context.child("engine"), cfg);
            }
            context.random::<u64>()
        })
    }

    assert_eq!(first_draw(true), first_draw(false));

    // A draw through a child context moves the next draw of the parent, so the comparison above
    // sees an engine that draws from the context it receives.
    let after_child_draw = deterministic::Runner::seeded(1).start(|mut context| async move {
        let _ = context.child("engine").random::<u64>();
        context.random::<u64>()
    });
    assert_ne!(after_child_draw, first_draw(false));
}

/// Verifies that the first summary tick emits B summary batches, and that a leader deadline that
/// coincides with the next summary deadline casts Nullify and emits B more, not 2 * B.
#[test]
fn test_coincident_timers_respect_summary_batch_bound() {
    let partition = "coincident_timers_test".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let elector: RoundRobinElector<Verifier<PublicKey>> =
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
                let (j, _, _) = journal
                    .append(
                        super::actor::section(View::new(v)),
                        &Record::Vote(Vote::Notarized(c)),
                    )
                    .await
                    .unwrap();
                let (j, _, _) = j
                    .append(
                        super::actor::section(View::new(v)),
                        &Record::Nullified {
                            round: r,
                            signers: cert.clone(),
                        },
                    )
                    .await
                    .unwrap();
                journal = j;
                sections.insert(super::actor::section(View::new(v)));
            }
            let _ = journal.sync(sections).await.unwrap();
        }

        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("engine_coincident"),
            Config {
                verifier: fx.schemes[me_idx].clone(),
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
        let sent_before = fake_tx.sent_statements();
        let summaries_before = sent_before.iter().filter(|(_, prio)| !*prio).count();
        assert_eq!(summaries_before, MAX_SUMMARY_BATCHES_PER_TICK);

        // Advance across t = 2s where leader_deadline == summary_deadline == 2s. The leader
        // timer casts Nullify(301), which the periodic tick cannot do.
        context.sleep(Duration::from_millis(1000)).await;
        let sent_after = fake_tx.sent_statements();
        let summaries_after = sent_after.iter().filter(|(_, prio)| !*prio).count();
        let emitted_at_2s = summaries_after - summaries_before;
        assert_eq!(
            emitted_at_2s, MAX_SUMMARY_BATCHES_PER_TICK,
            "coincident leader and summary timers emitted {emitted_at_2s} summary batches"
        );
        let nullify = Statement::Nullify(Round::new(TEST_EPOCH, View::new(301)));
        assert!(
            sent_after[sent_before.len()..]
                .iter()
                .any(|(stmts, prio)| *prio && stmts.contains(&nullify))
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
    type Name = PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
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
    type Name = PublicKey;
    type Checked<'a> = DroppingLiveChecked;

    fn check(
        &mut self,
        _recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(DroppingLiveChecked {
            summaries: self.summaries.clone(),
            dropped_live: self.dropped_live.clone(),
        })
    }
}

/// The leader timeout repeats the dropped `Notarize` vote. A later periodic summary repeats
/// the dropped `Notarized` vote.
#[test]
fn test_actor_dropped_live_vote_recovered_by_summary() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, 4);
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let elector: RoundRobinElector<Verifier<PublicKey>> =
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
                verifier: fx.schemes[leader1].clone(),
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

        // At t_l = 1 s the leader timer marks cv stuck and emits summary with Notarize(c1).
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
    type Name = PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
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
    type Name = PublicKey;
    type Checked<'a> = CrashOnFirstSendChecked;

    fn check(
        &mut self,
        _recipients: Recipients<Self::Name>,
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
    let elector: RoundRobinElector<Verifier<PublicKey>> =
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
                    verifier: fx1.schemes[leader1].clone(),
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
                verifier: fx.schemes[leader1].clone(),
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

/// Crashes the actor in a turn whose records span two journal sections. The turn exits view
/// 1,023 and echoes a candidate of view 1,024. The crash falls after the sync of the first
/// section and before the second section holds the Echo (opening a new blob fails). The restart
/// must find the exit of view 1,023 and no Echo. Fails if the actor syncs the sections of a turn
/// together, or appends to a second section before it syncs the first.
#[test]
fn test_actor_crash_between_two_section_syncs_keeps_a_prefix() {
    let partition = "crash_between_sections".to_string();
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let floor = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_022)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([5u8; 32]),
    );
    let c1024 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_024)),
        floor.view(),
        floor.id(),
        Sha256Digest::from([6u8; 32]),
    );
    let v1023 = Round::new(TEST_EPOCH, View::new(1_023));

    // Phase 1: enter view 1,023 at the configured floor, then take the exit turn with opens
    // failing, which ends the actor.
    let fx1 = fx.clone();
    let part1 = partition.clone();
    let (floor1, c1) = (floor, c1024.clone());
    let cfg = deterministic::Config::default()
        .with_catch_panics(true)
        .with_timeout(Some(Duration::from_secs(30)));
    let (_, checkpoint) = deterministic::Runner::new(cfg).start_and_recover(|context| async move {
        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("engine_crash"),
            Config {
                verifier: fx1.schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(fx1.schemes[0].clone()),
                partition: part1,
                epoch: TEST_EPOCH,
                floor: Floor::Finalized(floor1),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(10),
                certification_timeout: Duration::from_secs(20),
                summary_interval: Duration::from_secs(5),
            },
        );
        let _handle = engine.start((FakeSender::new(None), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(10)).await;

        // Peers 1 and 2 notarize c1024 in the future view, and peer 1 states Nullified(1023).
        let send = |peer: usize, stmt: Statement<Sha256Digest>| {
            let batch = Batch::new(vec![stmt]).unwrap();
            let _ = in_tx.send((fx1.participants[peer].clone(), batch.encode().into()));
        };
        send(1, Statement::Notarize(c1.clone()));
        send(2, Statement::Notarize(c1.clone()));
        send(1, Statement::Nullified(v1023));
        context.sleep(Duration::from_millis(10)).await;

        // Peer 2's Nullified(1023) makes W, so the node casts its own, completes Q, enters view
        // 1,024, and echoes c1024. Opening the blob of a new section fails.
        context.storage().set_open_rate(Some(probability!(1.0)));
        send(2, Statement::Nullified(v1023));
        context.sleep(Duration::from_millis(10)).await;
        context.storage().set_open_rate(None);
    });

    // Phase 2: read the journal that survived the crash and replay it.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let mut replay = Journal::<_, Record<Sha256Digest>>::init(
            context.child("read_journal"),
            JConfig {
                partition,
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
        let mut records = Vec::new();
        while let Some(item) = replay.next().await {
            records.push(item.unwrap().3);
        }
        assert!(
            records
                .iter()
                .any(|r| matches!(r, Record::Nullified { round, .. } if *round == v1023)),
            "the exit of view 1,023 must be durable: {records:?}"
        );
        assert!(
            !records.iter().any(|r| matches!(r, Record::Echo { .. })),
            "the Echo of the unsynced section must be lost: {records:?}"
        );
        let elector = RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        let mut state =
            super::state::State::new(TEST_EPOCH, fx.schemes[0].clone(), elector, genesis);
        for record in records {
            state.replay(record).unwrap();
        }
        let _ = state.end_replay();
        assert_eq!(state.current_view(), c1024.view());
    });
}

/// Test fixture of four or seven validators.
type TestFixture = commonware_cryptography::certificate::mocks::Fixture<Verifier<PublicKey>>;

/// The return-turn tests start at a view 1,020 candidate on genesis.
fn return_turn_floor() -> Candidate<Sha256Digest> {
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_020)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([5u8; 32]),
    )
}

/// The return turn receives `Nullified` in views 1,022, 1,030 and 1,023.
fn return_turn_batch() -> Batch<Sha256Digest> {
    Batch::new(
        [1_022, 1_030, 1_023]
            .map(|v| Statement::Nullified(Round::new(TEST_EPOCH, View::new(v))))
            .to_vec(),
    )
    .unwrap()
}

/// Run the return turn at node 0 with seed `seed` on `partition`. Peer 1 sends the batch alone,
/// so the node journals nothing. Peer 2 sends it again and completes the turn. The two
/// percentages in `faults` control sync failure and write retention. A failed sync stops the
/// actor. A crash keeps a byte prefix of the unsynced writes. Returns the sync calls of the turn,
/// whether the node broadcast its last vote, and the checkpoint after the crash.
fn run_return_turn(
    fx: &TestFixture,
    seed: u64,
    partition: &str,
    faults: Option<(u64, u64)>,
) -> (u64, bool, deterministic::Checkpoint) {
    let fx = fx.clone();
    let partition = partition.to_string();
    let cfg = deterministic::Config::default()
        .with_seed(seed)
        .with_catch_panics(true)
        .with_timeout(Some(Duration::from_secs(30)));
    let ((sync_calls, broadcast), checkpoint) =
        deterministic::Runner::new(cfg).start_and_recover(|context| async move {
            let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let fake_tx = FakeSender::new(None);
            let app = ScriptedApp::new(AppMode::AcceptAll, None);
            let engine = Engine::new(
                context.child("engine_crash"),
                Config {
                    verifier: fx.schemes[0].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: RecordingBlocker::new(),
                    automaton: app.clone(),
                    relay: app,
                    reporter: UnsignedReporter::new(fx.schemes[0].clone()),
                    partition,
                    epoch: TEST_EPOCH,
                    floor: Floor::Finalized(return_turn_floor()),
                    replay_buffer: NZUsize!(64 * 1024),
                    write_buffer: NZUsize!(64 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(10),
                    certification_timeout: Duration::from_secs(20),
                    summary_interval: Duration::from_secs(5),
                },
            );
            let _handle = engine.start((fake_tx.clone(), FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_millis(10)).await;
            let send = |peer: usize| {
                let message = return_turn_batch().encode();
                let _ = in_tx.send((fx.participants[peer].clone(), message.into()));
            };
            send(1);
            context.sleep(Duration::from_millis(10)).await;

            let calls_before = metric_total(&context.encode(), &["storage_syncs"]);
            if let Some((sync, retention)) = faults {
                let storage = context.storage();
                let mut faults = storage.config();
                faults.sync_rate = Some(commonware_utils::Probability::new(sync, 100).unwrap());
                faults.write_rate = Some(deterministic::WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: commonware_utils::Probability::new(retention, 100).unwrap(),
                    mode: deterministic::PartialWriteMode::Prefix,
                });
                storage.set_config(faults);
            }
            send(2);
            context.sleep(Duration::from_millis(10)).await;
            let sync_calls = metric_total(&context.encode(), &["storage_syncs"]) - calls_before;
            let last_vote = Statement::Nullified(Round::new(TEST_EPOCH, View::new(1_023)));
            let broadcast = fake_tx
                .sent_statements()
                .iter()
                .any(|(stmts, _)| stmts.contains(&last_vote));
            (sync_calls, broadcast)
        });
    (sync_calls, broadcast, checkpoint)
}

/// Returns every record of the journal of the actor tests in `partition`, decoded as the actor of
/// `verifier` decodes it, with its section, in replay order. Storage faults end before the read.
async fn read_test_journal<F: Finalizer>(
    context: &deterministic::Context,
    partition: &str,
    verifier: &Verifier<PublicKey, F>,
) -> Vec<(u64, Record<Sha256Digest, F::WireSignature, F::Certificate>)> {
    context
        .storage()
        .set_config(deterministic::FaultConfig::default());
    let mut replay = Journal::<_, Record<Sha256Digest, F::WireSignature, F::Certificate>>::init(
        context.child("read_journal"),
        JConfig {
            partition: partition.to_string(),
            compression: None,
            codec_config: verifier.certificate_codec_config(),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            write_buffer: NZUsize!(64 * 1024),
            replay_buffer: NZUsize!(64 * 1024),
        },
        ReadOptions::DONT_CACHE,
    )
    .await
    .unwrap();
    let mut records = Vec::new();
    while let Some(item) = replay.next().await {
        let (section, _, _, record) = item.unwrap();
        records.push((section, record));
    }
    let _ = replay.finish().unwrap();
    records
}

/// Returns the raw bytes of the blob of journal `section` in `partition`. Storage faults end
/// before the read.
async fn read_section(context: &deterministic::Context, partition: &str, section: u64) -> Vec<u8> {
    context
        .storage()
        .set_config(deterministic::FaultConfig::default());
    let (blob, len) = context
        .open(partition, &section.to_be_bytes())
        .await
        .unwrap();
    let len = usize::try_from(len).unwrap();
    blob.read_at(0, len, ReadOptions::default())
        .await
        .unwrap()
        .coalesce()
        .as_ref()
        .to_vec()
}

/// Returns the records of the return turn in append order, from the state machine alone.
fn return_turn_records(fx: &TestFixture) -> Vec<Record<Sha256Digest>> {
    let elector = RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
    let mut node = super::state::State::new(
        TEST_EPOCH,
        fx.schemes[0].clone(),
        elector,
        return_turn_floor(),
    );
    let _ = node.end_replay();
    let _ = node.batch(Participant::new(1), return_turn_batch());
    node.batch(Participant::new(2), return_turn_batch())
        .into_iter()
        .filter_map(|o| match o {
            super::state::Output::Record(record) => Some(record),
            _ => None,
        })
        .collect()
}

/// Crashes the actor in a turn whose records go to journal sections A, B and A again (the return
/// turn). The seeds fail the sync before the first switch, after it, after the return to A, or
/// none, and the crash keeps a byte prefix of the unsynced writes, from none to all of them. The
/// records of the turn that survive must be a prefix of the append order that holds the records of
/// each completed sync, the restart must restore them, and the node broadcasts its votes only
/// after all of them are durable. Fails if the actor does not sync B before it returns to A, or
/// syncs the sections of a turn together.
#[test]
fn test_actor_crash_in_a_turn_that_returns_to_a_section_keeps_a_prefix() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let floor = return_turn_floor();
    let expected = return_turn_records(&fx);
    let sections: Vec<u64> = expected
        .iter()
        .map(|r| super::actor::section(r.view()))
        .collect();
    assert_eq!(sections, [0, 0, 1, 1, 0, 0]);
    let elector = RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());

    // (sync calls of the turn, whether the node broadcast its votes, records kept)
    let mut outcomes = BTreeSet::new();
    let verifier = &fx.schemes[0];
    for seed in 0..80u64 {
        let partition = format!("return_to_section_{seed}");
        let retention = [0, 50, 90, 99, 100][(seed % 5) as usize];
        let (sync_calls, broadcast, checkpoint) =
            run_return_turn(&fx, seed, &partition, Some((40, retention)));

        // Read the journal that survived and restart from it.
        let records: Vec<_> = deterministic::Runner::from(checkpoint)
            .start(|context| async move { read_test_journal(&context, &partition, verifier).await })
            .into_iter()
            .map(|(_, record)| record)
            .collect();
        let turn: Vec<_> = records
            .iter()
            .filter(|r| !matches!(r, Record::Floor(_)))
            .cloned()
            .collect();
        let kept = turn.len();
        assert!(
            kept <= expected.len() && expected[..kept].iter().all(|r| turn.contains(r)),
            "seed {seed}: the records {turn:?} are not a prefix of {expected:?}"
        );
        if broadcast {
            assert_eq!(
                kept,
                expected.len(),
                "seed {seed}: votes sent before durable"
            );
        } else {
            // The last sync call failed, and each completed one covers two more records.
            assert!(
                sync_calls >= 1 && kept as u64 >= 2 * (sync_calls - 1),
                "seed {seed}: {kept} records after {sync_calls} sync calls"
            );
        }
        let mut restarted = super::state::State::new(
            TEST_EPOCH,
            fx.schemes[0].clone(),
            elector.clone(),
            floor.clone(),
        );
        for record in records {
            restarted.replay(record).unwrap();
        }
        let _ = restarted.end_replay();
        for record in &turn {
            match record {
                Record::Vote(vote) => assert!(restarted.own_votes(vote.view()).contains(vote)),
                Record::Nullified { round, .. } => assert!(restarted.is_nullified(round.view())),
                _ => panic!("seed {seed}: unexpected record {record:?}"),
            }
        }
        outcomes.insert((sync_calls, broadcast, kept));
    }

    // The seeds cut before the first switch, after it, after the return to A with records of
    // the last section lost, and not at all.
    assert!(
        outcomes.iter().any(|&(s, b, _)| s == 1 && !b),
        "{outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|&(s, b, _)| s == 2 && !b),
        "{outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|&(s, b, k)| s == 3 && !b && k < 6),
        "{outcomes:?}"
    );
    assert!(outcomes.iter().any(|&(_, b, _)| b), "{outcomes:?}");
}

/// Cuts the last sync of the return turn inside its last record. A seed whose third sync fails
/// and keeps none of its bytes gives the durable state of section A after the first sync. The
/// test writes over it the bytes of a complete run up to a cut inside the frame of the sixth
/// record, as a torn write of the third sync leaves them. The page checksum of that write is not
/// durable. The bytes of the fifth record are on disk, but the recovery keeps the records of the
/// two completed syncs only. Fails if the journal returns a record whose page checksum is not
/// durable, or loses a record of a completed sync.
#[test]
fn test_actor_cut_inside_the_last_record_of_a_turn_keeps_the_completed_syncs() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let expected = return_turn_records(&fx);

    // The raw bytes of section A after a complete turn.
    let (_, broadcast, checkpoint) = run_return_turn(&fx, 0, "cut_complete", None);
    assert!(broadcast);
    let complete = deterministic::Runner::from(checkpoint)
        .start(|context| async move { read_section(&context, "cut_complete", 0).await });

    // A seed whose third sync fails with no retained byte.
    let (partition, checkpoint) = (0..64u64)
        .find_map(|seed| {
            let partition = format!("cut_{seed}");
            let (calls, broadcast, checkpoint) =
                run_return_turn(&fx, seed, &partition, Some((40, 0)));
            (calls == 3 && !broadcast).then_some((partition, checkpoint))
        })
        .expect("a seed fails the third sync");

    // The frames of the fifth and sixth records each contain a one-byte length, then
    // the record.
    let frame = |record: &Record<Sha256Digest>| {
        let bytes = record.encode();
        let at = complete
            .windows(bytes.len())
            .position(|w| w == bytes.as_ref())
            .expect("the record is in section A");
        (at - 1, at + bytes.len())
    };
    let (fifth_start, fifth_end) = frame(&expected[4]);
    let (sixth_start, sixth_end) = frame(&expected[5]);
    assert_eq!(fifth_end, sixth_start);
    let cut = sixth_start + (sixth_end - sixth_start) / 2;
    assert!(sixth_start < cut && cut < sixth_end);

    let records = deterministic::Runner::from(checkpoint).start(|context| async move {
        let durable = read_section(&context, &partition, 0).await;
        assert_eq!(durable.len(), complete.len());
        // Neither the fifth nor the sixth record is durable.
        assert!(durable[fifth_start..sixth_end].iter().all(|b| *b == 0));
        let mut torn = complete[..cut].to_vec();
        torn.extend_from_slice(&durable[cut..]);
        {
            let (blob, _) = context.open(&partition, &0u64.to_be_bytes()).await.unwrap();
            blob.write_at(0, torn, WriteOptions::SYNC).await.unwrap();
        }
        assert_eq!(
            read_section(&context, &partition, 0).await[fifth_start..fifth_end],
            complete[fifth_start..fifth_end]
        );
        read_test_journal(&context, &partition, &fx.schemes[0]).await
    });
    let kept: Vec<(u64, Record<Sha256Digest>)> = records
        .into_iter()
        .filter(|(_, r)| !matches!(r, Record::Floor(_)))
        .collect();
    let mut completed: Vec<(u64, Record<Sha256Digest>)> = expected[..4]
        .iter()
        .map(|r| (super::actor::section(r.view()), r.clone()))
        .collect();
    completed.sort_by_key(|(section, _)| *section);
    assert_eq!(kept, completed);
}

/// Crashes the actor in a turn with two open sections. An earlier record of a
/// future view opened section 1. n = 7, floor at view 1,022, and three peers' `Nullified(1030)`
/// make the node cast its own in view 1,030 (section 1). Each case uses its own seeds.
/// - Ascending: three peers' `Notarize(c1024)` and `Nullified(1023)` arrive and the node casts
///   its own `Nullified(1023)`. A fourth peer's `Nullified(1023)` completes `Q`, so the turn
///   journals the receipt of view 1,023 in section 0, enters view 1,024 and journals
///   `Echo(c1024)` in section 1.
/// - Descending: two peers send `Nullified(1031)` and `Nullified(1023)` in one batch. The same
///   batch from a third peer makes the node cast its own `Nullified(1031)` (section 1) and then
///   its own `Nullified(1023)` (section 0).
///
/// Syncs fail at random from that turn on, and a crash keeps no unsynced byte. Each turn must
/// keep a prefix of its records. No `Echo(c1024)` without the exit of view 1,023, and no own
/// `Nullified(1023)` without the own `Nullified(1031)`. Fails if the actor syncs both open
/// sections together, or appends to the second section before the first one is durable.
#[test]
fn test_actor_crash_with_both_sections_open_keeps_a_prefix() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 7);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let floor = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_022)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([5u8; 32]),
    );
    let c1024 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_024)),
        floor.view(),
        floor.id(),
        Sha256Digest::from([6u8; 32]),
    );
    let round = |v: u64| Round::new(TEST_EPOCH, View::new(v));

    // (ascending turn, prefix length) of each seed.
    let mut outcomes = BTreeSet::new();
    let verifier = &fx.schemes[0];
    for seed in 0..64u64 {
        let ascending = seed % 2 == 0;
        let partition = format!("both_sections_open_{seed}");
        let fx1 = fx.clone();
        let part1 = partition.clone();
        let (floor1, c1) = (floor.clone(), c1024.clone());
        let cfg = deterministic::Config::default()
            .with_seed(seed)
            .with_catch_panics(true)
            .with_timeout(Some(Duration::from_secs(30)));
        let (_, checkpoint) =
            deterministic::Runner::new(cfg).start_and_recover(|context| async move {
                let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
                let app = ScriptedApp::new(AppMode::AcceptAll, None);
                let engine = Engine::new(
                    context.child("engine_crash"),
                    Config {
                        verifier: fx1.schemes[0].clone(),
                        elector: RoundRobin::<Sha256>::default(),
                        blocker: RecordingBlocker::new(),
                        automaton: app.clone(),
                        relay: app,
                        reporter: UnsignedReporter::new(fx1.schemes[0].clone()),
                        partition: part1,
                        epoch: TEST_EPOCH,
                        floor: Floor::Finalized(floor1),
                        replay_buffer: NZUsize!(64 * 1024),
                        write_buffer: NZUsize!(64 * 1024),
                        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                        leader_timeout: Duration::from_secs(10),
                        certification_timeout: Duration::from_secs(20),
                        summary_interval: Duration::from_secs(5),
                    },
                );
                let _handle = engine.start((FakeSender::new(None), FakeReceiver { rx: in_rx }));
                context.sleep(Duration::from_millis(10)).await;
                let send = |peer: usize, stmts: Vec<Statement<Sha256Digest>>| {
                    let batch = Batch::new(stmts).unwrap();
                    let _ = in_tx.send((fx1.participants[peer].clone(), batch.encode().into()));
                };
                let mut before = vec![vec![Statement::Nullified(round(1_030))]];
                let (last_peer, turn) = if ascending {
                    before.push(vec![Statement::Notarize(c1.clone())]);
                    before.push(vec![Statement::Nullified(round(1_023))]);
                    (4, vec![Statement::Nullified(round(1_023))])
                } else {
                    let both = vec![
                        Statement::Nullified(round(1_031)),
                        Statement::Nullified(round(1_023)),
                    ];
                    for peer in 1..=2 {
                        send(peer, both.clone());
                    }
                    (3, both)
                };
                for stmts in before {
                    for peer in 1..=3 {
                        send(peer, stmts.clone());
                    }
                    context.sleep(Duration::from_millis(10)).await;
                }

                {
                    let storage = context.storage();
                    let mut faults = storage.config();
                    faults.sync_rate = Some(probability!(0.5));
                    faults.write_rate = Some(deterministic::WriteConfig {
                        failure_rate: probability!(0.0),
                        retention_rate: probability!(0.0),
                        mode: deterministic::PartialWriteMode::Prefix,
                    });
                    storage.set_config(faults);
                }
                send(last_peer, turn);
                context.sleep(Duration::from_millis(10)).await;
            });

        let records = deterministic::Runner::from(checkpoint).start(|context| async move {
            read_test_journal(&context, &partition, verifier).await
        });
        let has = |section: u64, matches: &dyn Fn(&Record<Sha256Digest>) -> bool| {
            records.iter().any(|(s, r)| *s == section && matches(r))
        };
        let own_nullified = |v: u64| Record::Vote(Vote::Nullified(round(v)));
        // The record of the earlier turn is durable.
        assert!(has(1, &|r| *r == own_nullified(1_030)));
        // The records of the crashed turn, in append order.
        let turn = if ascending {
            assert!(has(0, &|r| *r == own_nullified(1_023)));
            [
                has(
                    0,
                    &|r| matches!(r, Record::Nullified { round: r, .. } if *r == round(1_023)),
                ),
                has(
                    1,
                    &|r| matches!(r, Record::Echo { candidate, .. } if *candidate == c1024),
                ),
            ]
        } else {
            [
                has(1, &|r| *r == own_nullified(1_031)),
                has(0, &|r| *r == own_nullified(1_023)),
            ]
        };
        assert!(
            turn[0] || !turn[1],
            "seed {seed}: the second record of the turn survived without the first: {records:?}"
        );
        outcomes.insert((ascending, turn.iter().filter(|kept| **kept).count()));
    }

    // Both turns crash before the first sync and between the two syncs.
    for ascending in [true, false] {
        for kept in [0, 1] {
            assert!(outcomes.contains(&(ascending, kept)), "{outcomes:?}");
        }
    }
}

/// Crashes the actor after the sync of a floor record in section 1 and before the prune of
/// section 0 when removal of the first blob fails. n = 4, configured floor at view 1,020 (its
/// record and the receipt of nullified view 1,021 are in section 0), then three `Finalize` votes
/// decide c1025. The restart with a lower configured floor (genesis) restores the floor at view
/// 1,025, reports its finalization and not the stale nullification, and removes section 0. Fails
/// if the restart takes the configured floor, reports a record below the restored floor, or keeps
/// the stale section.
#[test]
fn test_actor_crash_before_the_prune_of_a_section_restores_the_floor() {
    let partition = "crash_before_prune";
    let fx = fixture(&mut test_rng(), 4);
    let verifier = &fx.schemes[0];
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let c1020 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_020)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([5u8; 32]),
    );
    let c1025 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_025)),
        c1020.view(),
        c1020.id(),
        Sha256Digest::from([6u8; 32]),
    );
    let v1021 = Round::new(TEST_EPOCH, View::new(1_021));
    let config = |floor, reporter: UnsignedReporter<PublicKey, Sha256Digest>| {
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        Config {
            verifier: fx.schemes[0].clone(),
            elector: RoundRobin::<Sha256>::default(),
            blocker: RecordingBlocker::new(),
            automaton: app.clone(),
            relay: app,
            reporter,
            partition: partition.to_string(),
            epoch: TEST_EPOCH,
            floor,
            replay_buffer: NZUsize!(64 * 1024),
            write_buffer: NZUsize!(64 * 1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            leader_timeout: Duration::from_secs(10),
            certification_timeout: Duration::from_secs(20),
            summary_interval: Duration::from_secs(1),
        }
    };

    // Phase 1: nullify view 1,021, then decide c1025 while blob removals fail.
    let reporter = UnsignedReporter::new(fx.schemes[0].clone());
    let cfg1 = config(Floor::Finalized(c1020.clone()), reporter.clone());
    let (fx1, c1) = (fx.clone(), c1025.clone());
    let cfg = deterministic::Config::default()
        .with_catch_panics(true)
        .with_timeout(Some(Duration::from_secs(30)));
    let (_, checkpoint) = deterministic::Runner::new(cfg).start_and_recover(|context| async move {
        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let engine = Engine::new(context.child("engine"), cfg1);
        let _handle = engine.start((FakeSender::new(None), FakeReceiver { rx: in_rx }));
        context.sleep(Duration::from_millis(10)).await;
        let send = |stmt: Statement<Sha256Digest>| {
            let batch = Batch::new(vec![stmt]).unwrap();
            for peer in &fx1.participants[1..=3] {
                let message = batch.clone().encode();
                let _ = in_tx.send((peer.clone(), message.into()));
            }
        };
        send(Statement::Nullified(v1021));
        context.sleep(Duration::from_millis(10)).await;
        assert!(reporter.nullification_reported(v1021.view()));
        context.storage().set_remove_rate(Some(probability!(1.0)));
        send(Statement::Finalize(c1.clone(), Signature));
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(reporter.finalization_count(c1.view()), 1);
    });

    // Phase 2: the stale section is on disk beside the floor record.
    let (records, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
            read_test_journal(&context, partition, verifier).await
        });
    assert!(records.contains(&(0, Record::Floor(c1020))));
    assert!(
        records.iter().any(
            |(s, r)| *s == 0 && matches!(r, Record::Nullified { round, .. } if *round == v1021)
        )
    );
    assert!(
        records.iter().any(|(s, r)| *s == 1
            && matches!(r, Record::Finalized { candidate, .. } if *candidate == c1025))
    );

    // Phase 3: restart with a lower configured floor.
    let reporter = UnsignedReporter::new(fx.schemes[0].clone());
    let cfg3 = config(Floor::Genesis(genesis.payload), reporter.clone());
    let fake_tx = FakeSender::new(None);
    let (sender, c3) = (fake_tx.clone(), c1025.clone());
    let (_, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
            let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
            let engine = Engine::new(context.child("engine_restart"), cfg3);
            let _handle = engine.start((sender, FakeReceiver { rx: in_rx }));
            context.sleep(Duration::from_secs(2)).await;
            assert_eq!(reporter.finalization_count(c3.view()), 1);
            assert!(!reporter.nullification_reported(v1021.view()));
        });
    // A summary starts with the restored floor.
    assert!(
        fake_tx
            .sent_statements()
            .iter()
            .any(|(stmts, _)| stmts.first() == Some(&Statement::Finalized(c1025.clone())))
    );

    // Phase 4: the restart removed the stale section.
    let records = deterministic::Runner::from(checkpoint)
        .start(|context| async move { read_test_journal(&context, partition, verifier).await });
    assert!(records.iter().all(|(s, _)| *s == 1), "{records:?}");
    assert!(
        records
            .iter()
            .any(|(_, r)| matches!(r, Record::Finalized { candidate, .. } if *candidate == c1025))
    );
}

/// Crashes the actor around a turn that appends only a receipt (n = 7, Q = 5, W = 3, floor at view
/// 1,022, X under test). Three peers' `Nullified(1023)` make X cast its own, which syncs. A fourth
/// peer's vote completes `Q`, so X journals the receipt of view 1,023 without a sync and enters
/// view 1,024. Three peers' `Notarize(c1024)` then make X echo c1024 in section 1, and five
/// peers' `Finalize(c1024)` decide it. The crash point determines what survives.
///
/// 1. After the receipt, X loses it and restarts in view 1,023 with its own vote. It enters
///    view 1,024 and reports the nullification when four peers resend their votes.
/// 2. If section 1 fails to open in the Echo turn, X keeps only the receipt.
/// 3. After the Echo, X keeps both records.
/// 4. After the decision, X keeps it in section 1, prunes section 0 and reports it on restart.
///
/// Fails if a receipt-only turn syncs, if a vote turn does not sync the receipt before it appends
/// to the next section, or if a decision is not durable.
#[test]
fn test_actor_crash_around_a_receipt_only_turn() {
    let fx = fixture(&mut test_rng(), 7);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let floor = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_022)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([5u8; 32]),
    );
    let c1024 = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_024)),
        floor.view(),
        floor.id(),
        Sha256Digest::from([6u8; 32]),
    );
    let v1023 = Round::new(TEST_EPOCH, View::new(1_023));
    // X does not lead view 1,024, and the peers that notarize c1024 do not either.
    let leader = scripted_leader(&fx, 1_024);
    let x = (leader + 1) % 7;
    let peers: Vec<usize> = (0..7).filter(|&i| i != x && i != leader).collect();
    let timers = (Duration::from_secs(10), Duration::from_secs(5));
    let current_view =
        |context: &deterministic::Context| metric_total(&context.encode(), &["current_view"]);
    for crash in 1..=4usize {
        let partition = format!("receipt_only_{crash}");
        let (fx1, floor1, c1, part1, peers1) = (
            fx.clone(),
            floor.clone(),
            c1024.clone(),
            partition.clone(),
            peers.clone(),
        );
        let cfg = deterministic::Config::default()
            .with_catch_panics(true)
            .with_timeout(Some(Duration::from_secs(30)));
        let (_, checkpoint) =
            deterministic::Runner::new(cfg).start_and_recover(|context| async move {
                let (in_tx, _, _, _handle) = start_engine(
                    &context,
                    &fx1.schemes[x],
                    Floor::Finalized(floor1),
                    ScriptedApp::new(AppMode::AcceptAll, None),
                    &part1,
                    timers,
                );
                context.sleep(Duration::from_millis(10)).await;
                let steps = [
                    (&peers1[..3], Statement::Nullified(v1023)),
                    (&peers1[3..4], Statement::Nullified(v1023)),
                    (&peers1[..3], Statement::Notarize(c1.clone())),
                    (&peers1[..5], Statement::Finalize(c1.clone(), Signature)),
                ];
                for (step, (from, stmt)) in
                    steps.into_iter().enumerate().take([2, 3, 3, 4][crash - 1])
                {
                    if crash == 2 && step == 2 {
                        context.storage().set_open_rate(Some(probability!(1.0)));
                    }
                    for &peer in from {
                        send_batch(&in_tx, &fx1, peer, vec![stmt.clone()]);
                    }
                    context.sleep(Duration::from_millis(10)).await;
                }
                context.storage().set_open_rate(None);
            });

        let verifier = &fx.schemes[x];
        let part2 = partition.clone();
        let (records, checkpoint) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                read_test_journal(&context, &part2, verifier).await
            });
        let has =
            |found: &dyn Fn(&Record<Sha256Digest>) -> bool| records.iter().any(|(_, r)| found(r));
        // The decision prunes section 0.
        assert_eq!(
            has(&|r| *r == Record::Vote(Vote::Nullified(v1023))),
            crash < 4,
            "crash {crash}: {records:?}"
        );
        let kept = (
            has(&|r| matches!(r, Record::Nullified { round, .. } if *round == v1023)),
            has(&|r| matches!(r, Record::Echo { candidate, .. } if *candidate == c1024)),
            has(&|r| matches!(r, Record::Finalized { candidate, .. } if *candidate == c1024)),
        );
        let expected = [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (false, true, true),
        ];
        assert_eq!(kept, expected[crash - 1], "crash {crash}: {records:?}");

        let (fx2, floor2, peers2) = (fx.clone(), floor.clone(), peers.clone());
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let (in_tx, _, reporter, _handle) = start_engine(
                &context,
                verifier,
                Floor::Finalized(floor2),
                ScriptedApp::new(AppMode::AcceptAll, None),
                &partition,
                timers,
            );
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(
                current_view(&context),
                [1_023, 1_024, 1_024, 1_025][crash - 1]
            );
            // A restart reports no fact below the decided floor.
            assert_eq!(
                reporter.nullification_reported(v1023.view()),
                crash == 2 || crash == 3
            );
            assert_eq!(
                reporter.finalization_count(View::new(1_024)),
                usize::from(crash == 4)
            );
            if crash == 1 {
                for &peer in &peers2[..4] {
                    send_batch(&in_tx, &fx2, peer, vec![Statement::Nullified(v1023)]);
                }
                context.sleep(Duration::from_millis(10)).await;
                assert_eq!(current_view(&context), 1_024);
                assert!(reporter.nullification_reported(v1023.view()));
            }
        });
    }
}

/// n = 7, Q = 5, W = 3, X under test in view 1. Three peers' `Nullified` votes for views 1,022
/// and 1,023 make X cast and sync its own votes in section 0. A fourth peer's vote for view 1,023
/// completes `Q`, and X enters view 1,024 on an unsynced receipt. A summary tick syncs it. The
/// fourth peer's late vote for view 1,022 leaves a new receipt in section 0 unsynced just before
/// the leader timeout of view 1,024. That turn syncs section 0 before it appends `Nullify(1024)`
/// to section 1, and syncs section 1 before the broadcast for a total of two syncs. Fails if the timer turn
/// syncs once, or if the late receipt is lost in a crash after the broadcast.
#[test]
fn test_actor_vote_in_the_next_section_syncs_a_late_receipt_first() {
    let fx = fixture(&mut test_rng(), 7);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let round = |v: u64| Round::new(TEST_EPOCH, View::new(v));
    let x = (0..7)
        .find(|&i| i != scripted_leader(&fx, 1) && i != scripted_leader(&fx, 1_024))
        .unwrap();
    let peers: Vec<usize> = (0..7).filter(|&i| i != x).collect();
    let partition = "late_receipt";
    let fx1 = fx.clone();
    let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(30)).start_and_recover(
        |context| async move {
            let (in_tx, sent, _, _handle) = start_engine(
                &context,
                &fx1.schemes[x],
                Floor::Genesis(genesis.payload),
                ScriptedApp::new(AppMode::AcceptAll, None),
                partition,
                (Duration::from_secs(4), Duration::from_secs(3)),
            );
            context.sleep(Duration::from_millis(10)).await;
            let both = vec![
                Statement::Nullified(round(1_022)),
                Statement::Nullified(round(1_023)),
            ];
            for &peer in &peers[..3] {
                send_batch(&in_tx, &fx1, peer, both.clone());
            }
            context.sleep(Duration::from_millis(10)).await;
            send_batch(
                &in_tx,
                &fx1,
                peers[3],
                vec![Statement::Nullified(round(1_023))],
            );
            context.sleep(Duration::from_millis(3_500)).await;
            send_batch(
                &in_tx,
                &fx1,
                peers[3],
                vec![Statement::Nullified(round(1_022))],
            );
            context.sleep(Duration::from_millis(10)).await;
            let syncs = metric_total(&context.encode(), &["journal_synced"]);
            context.sleep(Duration::from_millis(1_000)).await;
            assert_eq!(
                metric_total(&context.encode(), &["journal_synced"]) - syncs,
                2
            );
            assert!(
                sent.sent_statements()
                    .iter()
                    .any(|(stmts, _)| stmts.contains(&Statement::Nullify(round(1_024))))
            );
        },
    );
    let records = deterministic::Runner::from(checkpoint).start(|context| async move {
        read_test_journal(&context, partition, &fx.schemes[x]).await
    });
    assert!(
        records.iter().any(|(s, r)| *s == 0
            && matches!(r, Record::Nullified { round: r, .. } if *r == round(1_022)))
    );
    assert!(records.contains(&(1, Record::Vote(Vote::Nullify(round(1_024))))));
}

/// The voter sends its timeout vote only if the journal sync succeeds during shutdown.
#[test]
fn test_shutdown_during_vote_sync() {
    for result in [
        Ok(()),
        Err(commonware_runtime::Error::Closed),
        Err(commonware_runtime::Error::Aborted),
    ] {
        shutdown_during_vote_sync(result);
    }
}

#[test]
#[should_panic(expected = "unsigned journal failed")]
fn test_write_failure_during_shutdown_panics() {
    shutdown_during_vote_sync(Err(commonware_runtime::Error::WriteFailed));
}

fn shutdown_during_vote_sync(result: Result<(), commonware_runtime::Error>) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let fx = fixture(&mut test_rng(), 4);
        let follower = (scripted_leader(&fx, 1) + 1) % 4;
        let pending = PendingSyncs::default();
        let (_in_tx, sent, _, handle) = start_engine(
            &DelayedSyncContext {
                inner: context.child("voter"),
                pending: pending.clone(),
            },
            &fx.schemes[follower],
            Floor::Genesis(Sha256Digest::from([0; 32])),
            ScriptedApp::new(AppMode::AcceptAll, None),
            "shutdown_vote",
            (Duration::from_secs(2), Duration::from_secs(1)),
        );
        pending.arm();
        let sync = next_pending_sync(&pending);
        sync.blocked.await.unwrap();
        let _ = context.child("stop").stop(0, None).now_or_never();
        let durable = result.is_ok();
        sync.release.send(result).unwrap();
        handle.await.unwrap();
        let vote = Statement::Nullify(Round::new(TEST_EPOCH, View::new(1)));
        assert_eq!(
            sent.sent_statements()
                .iter()
                .any(|(batch, _)| batch.contains(&vote)),
            durable
        );
    });
}

/// The observer exits without a panic if storage closes while it syncs a pending receipt.
#[test]
fn test_shutdown_during_exit_sync() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let fx = fixture(&mut test_rng(), 4);
        let pending = PendingSyncs::default();
        let (in_tx, _, reporter, handle) = start_engine(
            &DelayedSyncContext {
                inner: context.child("observer"),
                pending: pending.clone(),
            },
            &fx.verifier,
            Floor::Genesis(Sha256Digest::from([0; 32])),
            ScriptedApp::new(AppMode::AcceptAll, None),
            "shutdown_exit",
            (Duration::from_secs(4), Duration::from_secs(3)),
        );
        let round = Round::new(TEST_EPOCH, View::new(1));
        for peer in 1..=3 {
            send_batch(&in_tx, &fx, peer, vec![Statement::Nullified(round)]);
        }
        context.sleep(Duration::from_millis(10)).await;
        assert!(reporter.nullification_reported(round.view()));
        pending.arm();
        let sync = next_pending_sync(&pending);
        let _ = context.child("stop").stop(0, None).now_or_never();
        sync.blocked.await.unwrap();
        sync.release
            .send(Err(commonware_runtime::Error::Closed))
            .unwrap();
        handle.await.unwrap();
    });
}

/// An observer journals the receipt of nullified view 1 without a sync, and its next summary
/// tick, which has no output, syncs it. Fails if a receipt-only turn syncs, or if a timer turn
/// without output leaves the section unsynced.
#[test]
fn test_actor_timer_turn_without_output_syncs_a_receipt() {
    let fx = fixture(&mut test_rng(), 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        let (in_tx, sent, reporter, _handle) = start_engine(
            &context,
            &fx.verifier,
            Floor::Genesis(genesis.payload),
            ScriptedApp::new(AppMode::AcceptAll, None),
            "timer_sync",
            (Duration::from_secs(4), Duration::from_secs(3)),
        );
        context.sleep(Duration::from_millis(10)).await;
        let syncs = || metric_total(&context.encode(), &["journal_synced"]);
        let before = syncs();
        for peer in 1..=3 {
            let round = Round::new(TEST_EPOCH, View::new(1));
            send_batch(&in_tx, &fx, peer, vec![Statement::Nullified(round)]);
        }
        context.sleep(Duration::from_millis(10)).await;
        assert!(reporter.nullification_reported(View::new(1)));
        assert_eq!(syncs(), before);
        context.sleep(Duration::from_secs(3)).await;
        assert_eq!(syncs(), before + 1);
        assert!(sent.sent_statements().is_empty());
    });
}

/// An observer journals the receipt of nullified view 1 without a sync, and the runtime stops
/// cleanly before any timer fires. The engine waits for the actor's exit sync, so the storage
/// holds the receipt when it reopens. Fails if the engine returns on the stop signal before the
/// actor syncs. The order of the two tasks depends on the seed, so the test runs several seeds.
#[test]
fn test_actor_clean_stop_syncs_a_receipt() {
    let fx = fixture(&mut test_rng(), 4);
    let round = Round::new(TEST_EPOCH, View::new(1));
    let verifier = &fx.verifier;
    for seed in 0..16 {
        let fx1 = fx.clone();
        let partition = format!("clean_stop_{seed}");
        let part1 = partition.clone();
        let cfg = deterministic::Config::default()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(30)));
        let (_, checkpoint) =
            deterministic::Runner::new(cfg).start_and_recover(|context| async move {
                let (in_tx, _, reporter, _handle) = start_engine(
                    &context,
                    &fx1.verifier,
                    Floor::Genesis(Sha256Digest::from([0u8; 32])),
                    ScriptedApp::new(AppMode::AcceptAll, None),
                    &part1,
                    (Duration::from_secs(4), Duration::from_secs(3)),
                );
                context.sleep(Duration::from_millis(10)).await;
                for peer in 1..=3 {
                    send_batch(&in_tx, &fx1, peer, vec![Statement::Nullified(round)]);
                }
                context.sleep(Duration::from_millis(10)).await;
                assert!(reporter.nullification_reported(round.view()));
                context.stop(0, None).await.unwrap();
            });
        let records = deterministic::Runner::from(checkpoint).start(|context| async move {
            read_test_journal(&context, &partition, verifier).await
        });
        assert!(
            records
                .iter()
                .any(|(_, r)| matches!(r, Record::Nullified { round: r, .. } if *r == round)),
            "seed {seed}: {records:?}"
        );
    }
}

/// Verifies that end_replay arms fresh t_l and t_a timers and both fire on expiry.
#[test]
fn test_actor_end_replay_arms_tl_and_ta_timers() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let elector: RoundRobinElector<Verifier<PublicKey>> =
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
                    super::actor::section(View::new(1)),
                    &Record::Finalized {
                        candidate: c1_a,
                        signers: cert_a,
                    },
                )
                .await
                .unwrap();
            let _ = j.sync(super::actor::section(View::new(1))).await.unwrap();
        }
        let (_in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("eng_tl"),
            Config {
                verifier: fx_a.schemes[follower2].clone(),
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
                    super::actor::section(View::new(1)),
                    &Record::Finalized {
                        candidate: c1.clone(),
                        signers: cert,
                    },
                )
                .await
                .unwrap();
            let _ = j.sync(super::actor::section(View::new(1))).await.unwrap();
        }
        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("eng_ta"),
            Config {
                verifier: fx.schemes[follower2].clone(),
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
        // The node holds the proposal, so the leader timeout at 1 s must not nullify.
        context.sleep(Duration::from_millis(1500)).await;
        assert!(
            !fake_tx
                .sent_statements()
                .iter()
                .any(|(stmts, _)| { stmts.iter().any(|s| matches!(s, Statement::Nullify(_))) }),
            "t_l must not nullify when leader proposal is held"
        );
        // The unlocked node must nullify at the certification timeout (3 s).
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
    type Name = PublicKey;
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
        let elector: RoundRobinElector<Verifier<PublicKey>> =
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
                    verifier: fx.schemes[leader1].clone(),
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
                    verifier: fx.schemes[follower1].clone(),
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
            assert!(
                !fake_tx.sent_statements().iter().any(|(stmts, _)| {
                    stmts.iter().any(|s| matches!(s, Statement::Finalize(..)))
                })
            );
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
                .append(
                    super::actor::section(View::new(1)),
                    &Record::Vote(Vote::Finalize(c1, Signature)),
                )
                .await
                .unwrap();
            let _ = j.sync(super::actor::section(View::new(1))).await.unwrap();
        }

        let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let fake_tx = FakeSender::new(None);
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let engine = Engine::new(
            context.child("engine_r3_lock"),
            Config {
                verifier: fx.schemes[0].clone(),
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

        // Even with two fresh Notarize(c2) votes, the locked node must not Echo(c2).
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

/// The cluster nullifies views when certification fails or remains pending until t_a.
#[test]
fn test_e2e_certify_false_and_pending() {
    // Certification fails in views 2 and 5. The cluster must still reach view 10.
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
        let rejected = Arc::new(Mutex::new(BTreeSet::new()));
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let rejected = rejected.clone();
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
                    should_certify: mocks::application::Certifier::Custom(Box::new(move |r, _| {
                        if matches!(r.view().get(), 2 | 5) {
                            rejected.lock().insert(r.view());
                            return false;
                        }
                        true
                    })),
                },
            );
            app_actor.start();
            let eng = Engine::new(
                vctx.child("eng"),
                Config {
                    verifier: fx.schemes[idx].clone(),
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
        for view in [View::new(2), View::new(5)] {
            assert!(rejected.lock().contains(&view));
            assert!(reporters.iter().any(|rep| rep.nullification_reported(view)));
            for rep in &reporters {
                assert!(!rep.finalized_map().contains_key(&view));
            }
        }
    });

    // Certification stays pending in view 2. The timeout must let the cluster reach view 8.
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
                    verifier: fx.schemes[idx].clone(),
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
        assert!(!held.lock().is_empty());
        assert!(
            reporters
                .iter()
                .any(|rep| rep.nullification_reported(View::new(2)))
        );
        for rep in &reporters {
            assert!(!rep.finalized_map().contains_key(&View::new(2)));
        }
    });
}

/// Sender wrapper that strips all Finalize and Finalized statements to all peers.
#[derive(Clone)]
struct NoFinalizeSender<S: P2pSender<Name = PublicKey>> {
    inner: S,
}

struct NoFinalizeChecked<'a, C: CheckedSender<Name = PublicKey>> {
    inner: C,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a, C: CheckedSender<Name = PublicKey>> CheckedSender for NoFinalizeChecked<'a, C> {
    type Name = PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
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
            .filter(|s| !matches!(s, Statement::Finalize(..) | Statement::Finalized(_)))
            .collect();
        if let Some(new_batch) = Batch::new(filtered) {
            self.inner.send(new_batch.encode(), priority)
        } else {
            Unreliable::new(Feedback::Ok)
        }
    }
}

impl<S: P2pSender<Name = PublicKey>> LimitedSender for NoFinalizeSender<S> {
    type Name = PublicKey;
    type Checked<'a>
        = NoFinalizeChecked<'a, S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        self.inner.check(recipients).map(|inner| NoFinalizeChecked {
            inner,
            _marker: std::marker::PhantomData,
        })
    }
}

/// A slow link connects two honest validators. A Byzantine peer withholds `Finalize` and
/// `Finalized`. The honest validators reach at least view 12 in their finalization reports and
/// agree on the chain.
#[test]
fn test_e2e_slow_leader_link_and_no_finalize_byzantine() {
    deterministic::Runner::timed(Duration::from_secs(180)).start(|mut context| async move {
        let n = 4u32;
        let fx = fixture(&mut context, n);
        let mut oracle = start_unsigned_network(
            context.child("net_slow_leader"),
            fx.participants.clone(),
            true,
        )
        .await;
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
                        verifier: fx.schemes[idx].clone(),
                        elector: RoundRobin::<Sha256>::default(),
                        blocker: oracle.control(pk.clone()),
                        automaton: app.clone(),
                        relay: app,
                        reporter: rep,
                        partition: format!("slow_leader_{idx}"),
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

/// A returning node whose peers hold DIFFERENT highest finalized candidates on the same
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

/// Uses the p2p quota from the Config documentation (B / summary_interval + live messages/s).
#[test]
fn test_e2e_realistic_p2p_quota() {
    deterministic::Runner::timed(Duration::from_secs(180)).start(|mut context| async move {
        let n = 4u32;
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("net_quota"), fx.participants.clone(), true).await;
        // With summary_interval = 500ms (B/t_s = 8/s) and steady-state live messages (4 per view,
        // ~16/s), size per-peer quota at 28/s (instead of 1000/s).
        let realistic_quota = Quota::per_second(NZU32!(28));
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

/// With n = 7 (f = 2, Q = 5, W = 3), two Byzantine peers create two distinct notarized
/// payloads in view 1. The honest validators must leave view 1 and finalize a single chain.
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

        let elector: RoundRobinElector<Verifier<PublicKey>> =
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
                    verifier: fx.schemes[idx].clone(),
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
                .is_some_and(|list| {
                    [dig_a, dig_b]
                        .iter()
                        .all(|digest| list.iter().any(|n| n.proposal.payload == *digest))
                })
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

//! Resolver actor tests: response priority, retained proof state, control overflow, and codec
//! worker failures.

use super::{
    Actor, CertificateRequest, Config, Mailbox, Message, ResolveRequest, ResolverKey,
    actor::{CodecCompletion, State, decode_delivery},
    mailbox::ControlOverflow,
};
use crate::{
    Epochable as _,
    multimmit::{
        actors::{
            util::Tether,
            voter::{Inbox, Mailbox as VoterMailbox, Message as VoterMessage},
        },
        machine::{CertificateJob, Generation, Refusal, ResolutionJob, ViewRequirement},
        mocks::{
            Committee, FnDsa, Mock, RecordingBlocker,
            cluster::{BOUNDED_QUOTA, QUOTA, link_all, start_network},
        },
        testing::{SpanRecorder, expect_before, expect_within, metric_total},
        types::{ChainId, DaCertificate, TransactionBlockHeader, ViewProof},
    },
    types::{Epoch, Height, Round, View},
    wots_c::tests::cold,
};
use bytes::{Bytes, BytesMut};
use commonware_actor::{
    Feedback, Unreliable,
    mailbox::{Overflow as _, Policy},
};
use commonware_codec::{
    Copying, Decode as _, Encode as _, RangeCfg, Read as _, ReadExt as _, Write as _,
};
use commonware_cryptography::{
    Hasher as _, Sha256, ed25519::PublicKey as Ed25519PublicKey, sha256::Digest,
};
use commonware_macros::select;
use commonware_p2p::{CheckedSender, LimitedSender, Receiver as _, Recipients, Sender as _};
use commonware_parallel::{Rayon, Sequential, Strategy, mocks, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Clock as _, IoBufs, Metrics as _, Runner as _, Supervisor as _, deterministic::Runner,
};
use commonware_utils::{
    NZDuration,
    channel::oneshot,
    sync::{Condvar, Mutex},
};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::Span;
use tracing_subscriber::prelude::*;

#[derive(Default)]
struct CodecGateState {
    started: usize,
    finished: usize,
    released: bool,
}

/// Blocks codec-pool workers until released, counting the workers that started and finished.
#[derive(Default)]
struct CodecGate {
    state: Mutex<CodecGateState>,
    changed: Condvar,
}

impl CodecGate {
    fn block(&self) {
        let mut state = self.state.lock();
        state.started += 1;
        self.changed.notify_all();
        while !state.released {
            self.changed.wait(&mut state);
        }
        state.finished += 1;
        self.changed.notify_all();
    }

    fn wait_started(&self, count: usize) {
        let mut state = self.state.lock();
        while state.started < count {
            self.changed.wait(&mut state);
        }
    }

    fn release(&self) {
        let mut state = self.state.lock();
        state.released = true;
        self.changed.notify_all();
    }

    fn wait_finished(&self, count: usize) {
        let mut state = self.state.lock();
        while state.finished < count {
            self.changed.wait(&mut state);
        }
    }
}

fn committee() -> Committee<FnDsa> {
    Committee::builder(7, 6).build()
}

/// Answers a resolver request for `requested` with `proof`, checking the request.
fn resolver_response(
    request: impl AsRef<[u8]>,
    requested: View,
    proof: ViewProof<FnDsa, Digest>,
) -> Bytes {
    let mut request = Copying(request.as_ref());
    let id = u64::read(&mut request).expect("a resolver request must carry an id");
    assert_eq!(
        u8::read(&mut request).expect("a resolver request must carry a tag"),
        0
    );
    assert_eq!(
        ResolverKey::read(&mut request).expect("a resolver request must carry a key"),
        ResolverKey::View(requested)
    );
    assert!(request.0.is_empty());

    let mut response = BytesMut::new();
    id.write(&mut response);
    1u8.write(&mut response);
    proof.encode().write(&mut response);
    response.freeze()
}

/// Records the priority of every message the wrapped sender sends.
#[derive(Clone)]
struct PrioritySender<S> {
    inner: S,
    priorities: Arc<Mutex<Vec<bool>>>,
}

struct PriorityCheckedSender<C> {
    inner: C,
    priorities: Arc<Mutex<Vec<bool>>>,
}

impl<C: CheckedSender> CheckedSender for PriorityCheckedSender<C> {
    type Name = C::Name;

    fn recipients(&self) -> Vec<Self::Name> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        self.priorities.lock().push(priority);
        self.inner.send(message, priority)
    }
}

impl<S: LimitedSender> LimitedSender for PrioritySender<S> {
    type Name = S::Name;
    type Checked<'a>
        = PriorityCheckedSender<S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        self.inner
            .check(recipients)
            .map(|inner| PriorityCheckedSender {
                inner,
                priorities: Arc::clone(&self.priorities),
            })
    }
}

#[test]
fn resolver_responses_are_prioritized() {
    Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = committee();
        let local = committee.identities[0].clone();
        let peer = committee.identities[1].clone();
        let oracle = start_network(&context, committee.identities.clone(), 2 * 1024 * 1024).await;
        link_all(&oracle, &[local.clone(), peer.clone()]).await;
        let (local_sender, local_receiver) = oracle
            .control(local.clone())
            .register(3, QUOTA)
            .await
            .expect("the local resolver network must register");
        let (mut peer_sender, mut peer_receiver) = oracle
            .control(peer.clone())
            .register(3, QUOTA)
            .await
            .expect("the peer resolver network must register");
        let priorities = Arc::new(Mutex::new(Vec::new()));
        let local_sender = PrioritySender {
            inner: local_sender,
            priorities: Arc::clone(&priorities),
        };
        let (actor, _endpoints): (Actor<_, Sha256, _, FnDsa, _, _>, _) = Actor::new(
            context.child("resolver"),
            Config {
                scheme: committee.signers[0].clone(),
                blocker: RecordingBlocker::default(),
                strategy: Sequential,
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                mailbox_size: NonZeroUsize::new(8).unwrap(),
                tether: Tether::default(),
            },
        );
        let voter_context = context.child("voter");
        let (voter, _inbox) = VoterMailbox::<Ed25519PublicKey, FnDsa, Digest>::new(
            &voter_context,
            &context,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        );
        let task = actor.start(
            voter.into_endpoints().resolutions,
            (local_sender, local_receiver),
        );

        // The resolver answers a request it cannot serve, and sends the answer with priority.
        let mut request = BytesMut::new();
        0u64.write(&mut request);
        0u8.write(&mut request);
        ResolverKey::View(View::new(3)).write(&mut request);
        assert_eq!(
            peer_sender.send(Recipients::One(local), request.freeze(), false),
            vec![committee.identities[0].clone()]
        );
        let (sender, _response) = peer_receiver
            .recv()
            .await
            .expect("the peer must receive a response");
        assert_eq!(sender, committee.identities[0]);
        assert_eq!(*priorities.lock(), vec![true]);

        task.abort();
        let _ = task.await;
    });
}

#[test]
fn serve_overflow_does_not_retain_queries() {
    Runner::default().start(|context| async move {
        let (control, _controls) =
            commonware_actor::mailbox::new(context.child("serve_control"), NonZeroUsize::MIN);
        let (queries, mut queued) = commonware_actor::mailbox::new_unreliable(
            context.child("serve_queries"),
            NonZeroUsize::MIN,
        );
        let server = Mailbox::<FnDsa, Digest>::new(control, queries).server();
        let mut first = server.serve(View::zero());
        let overflow = server.serve(View::zero());
        assert!(
            overflow.await.is_err(),
            "a rejected query must close its receiver"
        );

        // The first query stays queued with its responder open.
        assert!(matches!(
            first.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        let retained = queued.try_recv().expect("the first query must stay queued");
        assert_eq!(retained.view, View::zero());
    });
}

#[test]
fn state_prefers_covering_lqc() {
    let committee = committee();
    let mut state = State::new();
    state.retain(ViewProof::Vqc(Box::new(committee.vqc(View::new(2)))));
    let floor = committee.lqc(View::new(4));
    state.retain(ViewProof::Lqc(Box::new(floor.clone())));

    assert_eq!(
        state.proof(View::new(2)).as_deref(),
        Some(&ViewProof::Lqc(Box::new(floor)))
    );
    assert!(state.proof(View::new(5)).is_none());
}

#[test]
fn state_prefers_vqc_to_nullification() {
    let committee = committee();
    let mut state = State::new();
    let nullification = committee.nullification(View::new(2));
    let vqc = committee.vqc(View::new(2));

    state.retain(ViewProof::Nullification(Box::new(nullification)));
    state.retain(ViewProof::Vqc(Box::new(vqc.clone())));
    state.retain(ViewProof::Nullification(Box::new(
        committee.nullification(View::new(2)),
    )));

    assert_eq!(
        state.proof(View::new(2)).as_deref(),
        Some(&ViewProof::Vqc(Box::new(vqc)))
    );
}

#[test]
fn state_prunes_exact_exits_but_keeps_floor() {
    let committee = committee();
    let mut state = State::new();
    let floor = committee.lqc(View::new(2));
    state.retain(ViewProof::Lqc(Box::new(floor.clone())));
    state.retain(ViewProof::Vqc(Box::new(committee.vqc(View::new(3)))));
    state.prune(View::new(3));

    assert_eq!(
        state.proof(View::new(1)).as_deref(),
        Some(&ViewProof::Lqc(Box::new(floor)))
    );
    assert!(state.proof(View::new(3)).is_none());

    // A later exit at the prune point is refused.
    state.retain(ViewProof::Nullification(Box::new(
        committee.nullification(View::new(3)),
    )));
    assert!(state.proof(View::new(3)).is_none());
}

#[test]
fn local_cache_materialization_keeps_request_trace_parent_and_root_until_cancel() {
    let spans = SpanRecorder::default();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(spans.clone()), || {
        Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let committee = committee();
            let local = committee.identities[0].clone();
            let peer = committee.identities[1].clone();
            let oracle =
                start_network(&context, committee.identities.clone(), 2 * 1024 * 1024).await;
            link_all(&oracle, &[local.clone(), peer.clone()]).await;
            let network = oracle
                .control(local.clone())
                .register(3, QUOTA)
                .await
                .expect("the resolver network must register");
            let (actor, endpoints): (Actor<_, Sha256, _, FnDsa, _, _>, _) = Actor::new(
                context.child("resolver"),
                Config {
                    scheme: committee.signers[0].clone(),
                    blocker: RecordingBlocker::default(),
                    strategy: Sequential,
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    mailbox_size: NonZeroUsize::new(8).unwrap(),
                    tether: Tether::default(),
                },
            );
            let voter_context = context.child("voter");
            let (
                voter,
                Inbox {
                    resolutions: mut voter_receiver,
                    ..
                },
            ) = VoterMailbox::<Ed25519PublicKey, FnDsa, Digest>::new(
                &voter_context,
                &context,
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(8).unwrap(),
            );
            let task = actor.start(voter.into_endpoints().resolutions, network);

            // A retained proof completes the job without a fetch.
            let view = View::new(3);
            let proof = ViewProof::Vqc(Box::new(committee.vqc(view)));
            assert!(endpoints.retain(proof).accepted());
            let request = tracing::info_span!(parent: None, "test.resolver.request");
            let root = tracing::info_span!(parent: None, "test.resolver.root");
            let root_id = root.id().expect("the root span must be enabled");
            let job = ResolutionJob::issue(7, Generation::new(11), view);
            assert!(
                endpoints
                    .resolve(ResolveRequest {
                        root,
                        span: request,
                        round: Round::new(committee.config.epoch(), view),
                        job,
                    })
                    .accepted()
            );
            let completion = voter_receiver
                .recv()
                .await
                .expect("the cached proof must complete the job");
            let VoterMessage::Resolution { root, .. } = &completion else {
                panic!("the completion must carry a view proof");
            };
            assert_eq!(root.id(), Some(root_id));

            // The process, materialize, and completion spans chain from the request span.
            let request = spans
                .last("test.resolver.request")
                .expect("the request span must be recorded");
            let process = spans
                .last("multimmit.resolver.resolve.process")
                .expect("the process span must be recorded");
            let materialize = spans
                .last("multimmit.resolver.resolve.materialize")
                .expect("the materialize span must be recorded");
            let complete = spans
                .last("multimmit.resolver.resolve.complete")
                .expect("the completion span must be recorded");
            assert_eq!(process.parent, Some(request.id));
            assert_eq!(materialize.parent, Some(process.id));
            assert_eq!(complete.parent, Some(materialize.id));

            // The root span stays open until the machine cancels the job.
            drop(completion);
            let root_closed = || spans.last("test.resolver.root").unwrap().closed();
            assert!(!root_closed());
            assert!(endpoints.cancel(job).accepted());
            while !root_closed() {
                context.sleep(Duration::from_millis(1)).await;
            }

            task.abort();
            let _ = task.await;
        });
    });
}

/// Checks the response to request `id`, rescheduling so the deterministic executor stays
/// runnable while a Rayon worker finishes an encode.
async fn check_peer_response(
    receiver: &mut impl commonware_p2p::Receiver,
    id: u64,
    expected: Option<Bytes>,
) {
    let mut receive = std::pin::pin!(receiver.recv());
    let bytes = loop {
        if let std::task::Poll::Ready(result) = futures::poll!(&mut receive) {
            break result.unwrap().1;
        }
        commonware_runtime::utils::reschedule().await;
    };
    let mut response = Copying(bytes.as_ref());
    assert_eq!(u64::read(&mut response).unwrap(), id);
    assert_eq!(
        u8::read(&mut response).unwrap(),
        if expected.is_some() { 1 } else { 2 }
    );
    if let Some(value) = expected {
        assert_eq!(
            Bytes::read_cfg(&mut response, &RangeCfg::from(..)).unwrap(),
            value
        );
    }
    assert!(response.0.is_empty());
}

#[test]
fn uncached_peer_encodes_share_a_bound_without_blocking_cached_service() {
    for certificate_first in [false, true] {
        Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let committee = committee();
            let local = committee.identities[0].clone();
            let peer = committee.identities[1].clone();
            let oracle =
                start_network(&context, committee.identities.clone(), 2 * 1024 * 1024).await;
            link_all(&oracle, &[local.clone(), peer.clone()]).await;
            let network = oracle
                .control(local.clone())
                .register(3, QUOTA)
                .await
                .unwrap();
            let (mut sender, mut receiver) = oracle.control(peer).register(3, QUOTA).await.unwrap();
            let strategy = mocks::Explorer::parallel(
                &Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap())).unwrap(),
            );
            let (actor, endpoints): (Actor<_, Sha256, _, FnDsa, _, _>, _) = Actor::new(
                context.child("resolver"),
                Config {
                    scheme: committee.signers[0].clone(),
                    blocker: RecordingBlocker::default(),
                    strategy: strategy.clone(),
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    mailbox_size: NonZeroUsize::MIN,
                    tether: Tether::default(),
                },
            );
            let voter_context = context.child("voter");
            let (voter, _inbox) = VoterMailbox::<Ed25519PublicKey, FnDsa, Digest>::new(
                &voter_context,
                &context,
                NonZeroUsize::MIN,
                NonZeroUsize::MIN,
            );
            let task = actor.start(voter.into_endpoints().resolutions, network);
            let warm = View::new(2);
            let cached = ViewProof::Vqc(Box::new(committee.vqc(warm)));
            let view = View::new(3);
            let proof = ViewProof::Vqc(Box::new(committee.vqc(view)));
            let chain = ChainId::new(1);
            let certificate = committee.da_certificate(header_at(&committee, chain, 4));
            let mut ask = |id: u64, key: ResolverKey| {
                let mut request = BytesMut::new();
                id.write(&mut request);
                0u8.write(&mut request);
                key.write(&mut request);
                assert_eq!(
                    sender.send(Recipients::One(local.clone()), request.freeze(), false),
                    vec![local.clone()]
                );
            };

            // Warm the cached encoding of one proof.
            assert!(endpoints.retain(cached.clone()).accepted());
            ask(0, ResolverKey::View(warm));
            check_peer_response(&mut receiver, 0, Some(cached.encode())).await;
            assert!(endpoints.retain(proof.clone()).accepted());
            assert!(endpoints.retain_certificate(certificate.clone()).accepted());
            let mut requests = [
                (ResolverKey::View(view), proof.encode()),
                (
                    ResolverKey::Certificate {
                        chain,
                        after: Height::zero(),
                    },
                    certificate.encode(),
                ),
            ];
            if certificate_first {
                requests.reverse();
            }
            let [(first, encoded), (extra, retry)] = requests;

            // Queue the only allowed encode behind both pool workers.
            let gate = Arc::new(CodecGate::default());
            let blockers = [(); 2].map(|_| {
                let gate = Arc::clone(&gate);
                strategy.spawn(1, move |_| gate.block())
            });
            gate.wait_started(2);
            ask(1, first);
            while metric_total(&context.encode(), "resolver_serving") == 0 {
                context.sleep(Duration::from_millis(1)).await;
            }

            // A second uncached request finds the encode bound taken and gets an error, while
            // cached and local queries still answer.
            ask(2, extra);
            check_peer_response(&mut receiver, 2, None).await;
            ask(3, ResolverKey::View(warm));
            check_peer_response(&mut receiver, 3, Some(cached.encode())).await;
            let local_reply = endpoints.server().serve(view).await.unwrap();
            let saturated = context.encode();

            // Releasing the workers finishes the held encode, and the refused request succeeds on
            // retry.
            gate.release();
            gate.wait_finished(2);
            drop(blockers);
            assert_eq!(local_reply.as_deref(), Some(&proof));
            assert_eq!(metric_total(&saturated, "resolver_serving"), 1);
            assert_eq!(metric_total(&saturated, "resolver_serve_busy_total"), 1);
            check_peer_response(&mut receiver, 1, Some(encoded)).await;
            ask(4, extra);
            check_peer_response(&mut receiver, 4, Some(retry)).await;
            let finished = context.encode();
            assert_eq!(metric_total(&finished, "resolver_serving"), 0);
            assert_eq!(metric_total(&finished, "resolver_serving_peak"), 1);
            assert_eq!(metric_total(&finished, "resolver_serve_busy_total"), 1);
            task.abort();
            let _ = task.await;
        });
    }
}

#[test]
fn stalled_codec_worker_keeps_control_and_queries_live() {
    Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = committee();
        let local = committee.identities[0].clone();
        let peer = committee.identities[1].clone();
        let oracle = start_network(&context, committee.identities.clone(), 2 * 1024 * 1024).await;
        link_all(&oracle, &[local.clone(), peer.clone()]).await;
        let network = oracle
            .control(local.clone())
            .register(3, QUOTA)
            .await
            .expect("the resolver network must register");

        // Every job is handed to the pool, so codec work queues behind the blocked workers.
        let strategy = mocks::Explorer::parallel(
            &Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap()))
                .expect("the codec pool must start"),
        );
        let gate = Arc::new(CodecGate::default());
        let first_blocker = {
            let gate = Arc::clone(&gate);
            strategy.spawn(1, move |_| gate.block())
        };
        let second_blocker = {
            let gate = Arc::clone(&gate);
            strategy.spawn(1, move |_| gate.block())
        };
        gate.wait_started(2);
        let blocker = RecordingBlocker::default();
        let (actor, endpoints): (Actor<_, Sha256, _, FnDsa, _, _>, _) = Actor::new(
            context.child("resolver"),
            Config {
                scheme: committee.signers[0].clone(),
                blocker,
                strategy: strategy.clone(),
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                mailbox_size: NonZeroUsize::new(8).unwrap(),
                tether: Tether::default(),
            },
        );
        let voter_context = context.child("voter");
        let (
            voter,
            Inbox {
                resolutions: mut voter_receiver,
                ..
            },
        ) = VoterMailbox::<Ed25519PublicKey, FnDsa, Digest>::new(
            &voter_context,
            &context,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        );
        let task = actor.start(voter.into_endpoints().resolutions, network);

        // Two jobs wait to copy a retained proof behind the blocked workers.
        let view = View::new(3);
        let proof = ViewProof::Vqc(Box::new(committee.vqc(view)));
        assert!(endpoints.retain(proof.clone()).accepted());
        let jobs = [
            ResolutionJob::issue(7, Generation::new(11), view),
            ResolutionJob::issue(8, Generation::new(12), view),
        ];
        for job in jobs {
            assert!(
                endpoints
                    .resolve(ResolveRequest {
                        root: Span::none(),
                        span: Span::none(),
                        round: Round::new(committee.config.epoch(), view),
                        job,
                    })
                    .accepted()
            );
        }

        // A local query still answers.
        let response = endpoints.server().serve(view);
        let served = expect_within(
            &context,
            Duration::from_secs(1),
            response,
            "a query must not stall behind codec work",
        )
        .await
        .expect("the query must get a response");
        assert_eq!(served.as_deref(), Some(&proof));

        // Cancellation and pruning still apply, so the proof stops being served.
        for job in jobs {
            assert!(endpoints.cancel(job).accepted());
        }
        assert!(endpoints.prune(view).accepted());
        let deadline = context.current() + Duration::from_secs(2);
        loop {
            let response = endpoints.server().serve(view);
            let served = expect_before(
                &context,
                deadline,
                response,
                "control must not stall behind codec work",
            )
            .await
            .expect("the query must get a response");
            if served.is_none() {
                break;
            }
        }

        // Once the workers finish, the cancelled jobs never complete.
        gate.release();
        gate.wait_finished(2);
        drop((first_blocker, second_blocker));
        select! {
            _ = voter_receiver.recv() => panic!("a cancelled job must not complete"),
            () = context.sleep(Duration::from_millis(50)) => {},
        }
        task.abort();
        let _ = task.await;
    });
}

#[test]
fn wrong_view_response_is_rejected_without_blocking_its_peer() {
    check_peer_retry(ViewRequirement::Exit);
}

#[test]
fn floor_probe_bypasses_local_exits_and_fetches_a_covering_lqc() {
    check_peer_retry(ViewRequirement::FloorProbe);
}

/// Checks that a wrong-view response is counted without blocking its peer, and that a correct
/// peer's answer to the retry completes a `requirement` job.
fn check_peer_retry(requirement: ViewRequirement) {
    Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = committee();
        let local = committee.identities[0].clone();
        let malicious = committee.identities[1].clone();
        let correct = committee.identities[2].clone();
        let oracle = start_network(&context, committee.identities.clone(), 2 * 1024 * 1024).await;
        link_all(&oracle, &[local.clone(), malicious.clone()]).await;
        let local_network = oracle
            .control(local.clone())
            .register(3, QUOTA)
            .await
            .expect("the local resolver network must register");
        let (mut malicious_sender, mut malicious_receiver) = oracle
            .control(malicious.clone())
            .register(3, QUOTA)
            .await
            .expect("the malicious resolver network must register");
        let (mut correct_sender, mut correct_receiver) = oracle
            .control(correct.clone())
            .register(3, QUOTA)
            .await
            .expect("the correct resolver network must register");
        let blocker = RecordingBlocker::default();
        let (actor, endpoints): (Actor<_, Sha256, _, FnDsa, _, _>, _) = Actor::new(
            context.child("resolver"),
            Config {
                scheme: committee.signers[0].clone(),
                blocker: blocker.clone(),
                strategy: Sequential,
                fetch_timeout: NZDuration!(Duration::from_millis(100)),
                mailbox_size: NonZeroUsize::new(8).unwrap(),
                tether: Tether::default(),
            },
        );
        let voter_context = context.child("voter");
        let (
            voter,
            Inbox {
                resolutions: mut voter_receiver,
                ..
            },
        ) = VoterMailbox::<Ed25519PublicKey, FnDsa, Digest>::new(
            &voter_context,
            &context,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        );
        let task = actor.start(voter.into_endpoints().resolutions, local_network);

        // A floor probe must look past the retained local exits of the requested view.
        let requested = View::new(4);
        let mut job = ResolutionJob::issue(9, Generation::new(13), requested);
        job.requirement = requirement;
        if requirement == ViewRequirement::FloorProbe {
            assert!(
                endpoints
                    .retain(ViewProof::Vqc(Box::new(committee.vqc(requested))))
                    .accepted()
            );
            assert!(
                endpoints
                    .retain(ViewProof::Nullification(Box::new(
                        committee.nullification(requested)
                    )))
                    .accepted()
            );
        }
        assert!(
            endpoints
                .resolve(ResolveRequest {
                    root: Span::none(),
                    span: Span::none(),
                    round: Round::new(committee.config.epoch(), requested),
                    job,
                })
                .accepted()
        );

        // The malicious peer answers with a nullification of the wrong view.
        let (sender, request) = malicious_receiver
            .recv()
            .await
            .expect("the malicious peer must receive the request");
        assert_eq!(sender, local);
        let wrong: ViewProof<FnDsa, Digest> =
            ViewProof::Nullification(Box::new(committee.nullification(requested.next())));
        let _ = malicious_sender.send(
            Recipients::One(local.clone()),
            resolver_response(request, requested, wrong),
            true,
        );

        // The response is counted as mismatched, and no peer is blocked.
        context.sleep(Duration::from_millis(10)).await;
        assert!(blocker.blocked().is_empty());
        let metrics = context.encode();
        assert!(
            metrics.contains("resolver_mismatched_total 1\n"),
            "an unusable peer response must be counted as mismatched: {metrics}"
        );
        assert!(metrics.contains("resolver_rejected_total 0\n"), "{metrics}");

        // The fetcher retries with a correct peer, and its proof completes the job.
        link_all(&oracle, &[local.clone(), correct.clone()]).await;
        let (sender, request) = correct_receiver
            .recv()
            .await
            .expect("the correct peer must receive the retry");
        assert_eq!(sender, local);
        let expected = if requirement == ViewRequirement::FloorProbe {
            ViewProof::Lqc(Box::new(committee.lqc(requested.next())))
        } else {
            ViewProof::Vqc(Box::new(committee.vqc(requested)))
        };
        let _ = correct_sender.send(
            Recipients::One(local.clone()),
            resolver_response(request, requested, expected.clone()),
            true,
        );
        let Some(VoterMessage::Resolution { completion, .. }) = voter_receiver.recv().await else {
            panic!("the correct proof must complete the job");
        };
        assert_eq!(completion.job(), job);
        assert_eq!(completion.value(), &expected);

        // A proof the machine refuses leaves the job open, so the fetcher asks again and another
        // answer completes the same job.
        for refusal in [Refusal::Invalid, Refusal::Unusable] {
            assert!(endpoints.reject(job, refusal).accepted());
            let completion = loop {
                let (sender, request) = select! {
                    message = voter_receiver.recv() => {
                        let Some(VoterMessage::Resolution { completion, .. }) = message else {
                            panic!("another proof must complete the job");
                        };
                        break completion;
                    },
                    request = malicious_receiver.recv() => (&mut malicious_sender, request),
                    request = correct_receiver.recv() => (&mut correct_sender, request),
                };
                let (_, request) = request.expect("a peer must receive the retry");
                let _ = sender.send(
                    Recipients::One(local.clone()),
                    resolver_response(request, requested, expected.clone()),
                    true,
                );
            };
            assert_eq!(completion.job(), job);
        }

        // A refusal is counted apart from unusable responses.
        let metrics = context.encode();
        assert!(metrics.contains("resolver_rejected_total 2\n"), "{metrics}");
        assert!(
            metrics.contains("resolver_mismatched_total 1\n"),
            "{metrics}"
        );
        assert!(blocker.blocked().is_empty());

        // The node's own store answers without a fetch. Once the machine refuses that proof, the
        // job goes to a peer.
        assert!(endpoints.cancel(job).accepted());
        let stored = requested.next();
        let proof: ViewProof<FnDsa, Digest> = ViewProof::Vqc(Box::new(committee.vqc(stored)));
        assert!(endpoints.retain(proof).accepted());
        let job = ResolutionJob::issue(10, Generation::new(13), stored);
        assert!(
            endpoints
                .resolve(ResolveRequest {
                    root: Span::none(),
                    span: Span::none(),
                    round: Round::new(committee.config.epoch(), stored),
                    job,
                })
                .accepted()
        );
        let Some(VoterMessage::Resolution { completion, .. }) = voter_receiver.recv().await else {
            panic!("the stored proof must complete the job");
        };
        assert_eq!(completion.job(), job);
        assert!(endpoints.reject(job, Refusal::Unusable).accepted());
        loop {
            let (_, request) = select! {
                request = malicious_receiver.recv() => request,
                request = correct_receiver.recv() => request,
            }
            .expect("a peer must receive the request");
            let mut request = Copying(request.as_ref());
            let _ = u64::read(&mut request).unwrap();
            let _ = u8::read(&mut request).unwrap();
            if ResolverKey::read(&mut request).unwrap() == ResolverKey::View(stored) {
                break;
            }
        }
        task.abort();
        let _ = task.await;
    });
}

#[test]
fn control_overflow_keeps_live_jobs_and_the_final_retention() {
    // The mock scheme keeps the thousands of certificates this queue test retains cheap to build.
    let committee = Committee::<Mock>::builder(7, 6).build();
    let mut expected = State::new();
    let mut overflow = ControlOverflow::default();

    for index in 0..1_024 {
        let view = 8 + index % 3;
        let proof = if index % 2 == 0 {
            ViewProof::Nullification(Box::new(committee.nullification(View::new(view))))
        } else {
            ViewProof::Vqc(Box::new(committee.vqc(View::new(view))))
        };
        expected.retain(proof.clone());
        Message::handle(&mut overflow, Message::Retain { proof });
        if index % 16 == 0 {
            expected.prune(View::new(7));
            Message::handle(
                &mut overflow,
                Message::Prune {
                    through: View::new(7),
                },
            );
        }
    }

    // Requests that change while the resolver is stalled leave nothing behind.
    let generation = Generation::new(3);
    let chain = ChainId::new(0);
    for sequence in 0..1_024 {
        let job = ResolutionJob::issue(sequence, generation, View::new(9));
        let resolve = Message::Resolve(ResolveRequest {
            root: Span::none(),
            span: Span::none(),
            round: Round::new(Epoch::new(4), View::new(9)),
            job,
        });
        Message::handle(&mut overflow, resolve);
        let certificate = CertificateJob::issue(sequence, generation, chain, Height::new(sequence));
        let resolve = Message::ResolveCertificate(CertificateRequest {
            root: Span::none(),
            span: Span::none(),
            job: certificate,
        });
        Message::handle(&mut overflow, resolve);
        Message::handle(&mut overflow, Message::Cancel { job });
        Message::handle(
            &mut overflow,
            Message::CancelCertificate { job: certificate },
        );
        assert!(overflow.jobs.is_empty());
    }

    // The resolver already knows the first job, so it must hear the cancellation.
    let first = ResolutionJob::issue(1_024, generation, View::new(9));
    let floor = ViewProof::Lqc(Box::new(committee.lqc(View::new(12))));
    expected.retain(floor.clone());
    Message::handle(&mut overflow, Message::Retain { proof: floor });
    expected.prune(View::new(13));
    Message::handle(
        &mut overflow,
        Message::Prune {
            through: View::new(13),
        },
    );
    Message::handle(&mut overflow, Message::Cancel { job: first });

    let second = ResolutionJob::issue(1_025, generation, View::new(14));
    for index in 0..1_024 {
        let proof = ViewProof::Vqc(Box::new(committee.vqc(View::new(14 + index % 2))));
        expected.retain(proof.clone());
        Message::handle(&mut overflow, Message::Retain { proof });
    }
    let refusal = Refusal::Invalid;
    Message::handle(
        &mut overflow,
        Message::Reject {
            job: second,
            refusal,
        },
    );

    // Draining keeps the job order and reproduces the retained state.
    let mut drained = Vec::new();
    overflow.drain(|message| {
        drained.push(message);
        None
    });
    assert!(overflow.is_empty());

    let mut observed = State::new();
    let mut controls = Vec::new();
    for message in drained {
        match message {
            Message::Cancel { job } => controls.push((1, job)),
            Message::Reject { job, .. } => controls.push((2, job)),
            Message::Retain { proof } => {
                observed.retain(proof);
            }
            Message::Prune { through } => observed.prune(through),
            Message::Resolve(_)
            | Message::ResolveCertificate(_)
            | Message::CancelCertificate { .. }
            | Message::RejectCertificate { .. }
            | Message::RetainCertificate { .. } => {
                unreachable!("the overflow must hold no other control")
            }
        }
    }
    assert_eq!(controls, vec![(1, first), (2, second)]);
    for view in 0..=16 {
        let view = View::new(view);
        assert_eq!(
            observed.proof(view).as_deref(),
            expected.proof(view).as_deref()
        );
    }
}

#[test]
fn control_overflow_resumes_after_backpressure() {
    let committee = committee();
    let mut overflow = ControlOverflow::default();
    let job = ResolutionJob::issue(1, Generation::new(3), View::new(9));
    let early = ViewProof::Vqc(Box::new(committee.vqc(View::new(8))));
    let late = ViewProof::Vqc(Box::new(committee.vqc(View::new(10))));
    let floor = ViewProof::Lqc(Box::new(committee.lqc(View::new(9))));

    // Queue retains and a prune around a cancel. The floor and the prune drop the first retain.
    Message::handle(&mut overflow, Message::Retain { proof: early });
    Message::handle(&mut overflow, Message::Cancel { job });
    Message::handle(
        &mut overflow,
        Message::Retain {
            proof: late.clone(),
        },
    );
    Message::handle(
        &mut overflow,
        Message::Prune {
            through: View::new(9),
        },
    );
    Message::handle(
        &mut overflow,
        Message::Retain {
            proof: floor.clone(),
        },
    );

    // Only the highest certificate of each chain survives.
    let first_chain = ChainId::new(0);
    let second_chain = ChainId::new(1);
    for (chain, height) in [
        (first_chain, 3),
        (second_chain, 4),
        (first_chain, 5),
        (first_chain, 4),
    ] {
        Message::handle(
            &mut overflow,
            Message::RetainCertificate {
                certificate: committee.da_certificate(header_at(&committee, chain, height)),
            },
        );
    }
    assert!(!overflow.is_empty());

    // Accept one message per drain, so every part resumes where the last drain stopped.
    let mut drained = Vec::new();
    while !overflow.is_empty() {
        let mut accepted = false;
        overflow.drain(|message| {
            if accepted {
                return Some(message);
            }
            accepted = true;
            drained.push(message);
            None
        });
        assert!(accepted, "a non-empty overflow must make progress");
    }
    assert!(matches!(
        drained.as_slice(),
        [
            Message::Prune { through },
            Message::Retain { proof: retained_floor },
            Message::Retain { proof: exit },
            Message::Cancel { job: cancelled },
            Message::RetainCertificate { certificate: a },
            Message::RetainCertificate { certificate: b },
        ] if *through == View::new(9)
            && *retained_floor == floor
            && *exit == late
            && *cancelled == job
            && *a.header() == header_at(&committee, first_chain, 5)
            && *b.header() == header_at(&committee, second_chain, 4)
    ));
}

#[test]
fn panicked_decode_is_an_invalid_response() {
    let strategies = [
        mocks::inline(NonZeroUsize::MIN),
        Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap()))
            .expect("compute pool must start"),
    ];
    for strategy in strategies {
        let (response, _verdict) = oneshot::channel();
        let (_, completion) = futures::executor::block_on(decode_delivery::<_, FnDsa, Digest>(
            Tether::default(),
            strategy,
            Span::none(),
            response,
            || panic!("malformed proof"),
        ));
        assert!(
            matches!(completion, CodecCompletion::Decoded { proofs: None, .. }),
            "a panicked decode must complete without proofs"
        );
    }
}

/// Answers a resolver request for `key` with `value`, checking the request.
fn resolver_value_response(request: impl AsRef<[u8]>, key: ResolverKey, value: Bytes) -> Bytes {
    let mut request = Copying(request.as_ref());
    let id = u64::read(&mut request).expect("a resolver request must carry an id");
    assert_eq!(
        u8::read(&mut request).expect("a resolver request must carry a tag"),
        0
    );
    assert_eq!(
        ResolverKey::read(&mut request).expect("a resolver request must carry a key"),
        key
    );
    assert!(request.0.is_empty());
    let mut response = BytesMut::new();
    id.write(&mut response);
    1u8.write(&mut response);
    value.write(&mut response);
    response.freeze()
}

/// Returns a height-`height` header on `chain`. DA certificates do not check parent links.
fn header_at(
    committee: &Committee<FnDsa>,
    chain: ChainId,
    height: u64,
) -> TransactionBlockHeader<Digest> {
    TransactionBlockHeader::new(
        committee.config.epoch(),
        chain,
        Height::new(height),
        Sha256::hash(&[&height.to_be_bytes()]),
        Sha256::hash(&[b"body", &height.to_be_bytes()]),
    )
    .unwrap()
}

#[test]
fn a_fetched_certificate_must_lie_above_the_requested_height() {
    Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = committee();
        let local = committee.identities[0].clone();
        let stale = committee.identities[1].clone();
        let correct = committee.identities[2].clone();
        let oracle = start_network(&context, committee.identities.clone(), 2 * 1024 * 1024).await;
        link_all(&oracle, &[local.clone(), stale.clone()]).await;
        let local_network = oracle
            .control(local.clone())
            .register(3, QUOTA)
            .await
            .expect("the local resolver network must register");
        let (mut stale_sender, mut stale_receiver) = oracle
            .control(stale.clone())
            .register(3, QUOTA)
            .await
            .expect("the stale resolver network must register");
        let (mut correct_sender, mut correct_receiver) = oracle
            .control(correct.clone())
            .register(3, QUOTA)
            .await
            .expect("the correct resolver network must register");
        let blocker = RecordingBlocker::default();
        let (actor, endpoints): (Actor<_, Sha256, _, FnDsa, _, _>, _) = Actor::new(
            context.child("resolver"),
            Config {
                scheme: committee.signers[0].clone(),
                blocker: blocker.clone(),
                strategy: Sequential,
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                mailbox_size: NonZeroUsize::new(8).unwrap(),
                tether: Tether::default(),
            },
        );
        let voter_context = context.child("voter");
        let (
            voter,
            Inbox {
                resolutions: mut voter_receiver,
                ..
            },
        ) = VoterMailbox::<Ed25519PublicKey, FnDsa, Digest>::new(
            &voter_context,
            &context,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        );
        let task = actor.start(voter.into_endpoints().resolutions, local_network);

        let chain = ChainId::new(2);
        let job = CertificateJob::issue(5, Generation::new(1), chain, Height::new(3));
        let key = ResolverKey::Certificate {
            chain,
            after: Height::new(3),
        };
        assert!(
            endpoints
                .resolve_certificate(CertificateRequest {
                    root: Span::none(),
                    span: Span::none(),
                    job,
                })
                .accepted()
        );

        // A certificate at the requested height is counted as mismatched, and its peer stays
        // unblocked.
        let (_, request) = stale_receiver
            .recv()
            .await
            .expect("the stale peer must be asked");
        let stale_certificate = committee.da_certificate(header_at(&committee, chain, 3));
        let _ = stale_sender.send(
            Recipients::One(local.clone()),
            resolver_value_response(request, key, stale_certificate.encode()),
            true,
        );
        context.sleep(Duration::from_millis(10)).await;
        assert!(blocker.blocked().is_empty());
        assert!(context.encode().contains("resolver_mismatched_total 1\n"));

        // A certificate above it reaches the voter.
        link_all(&oracle, &[local.clone(), correct.clone()]).await;
        let (_, request) = correct_receiver
            .recv()
            .await
            .expect("the correct peer must be asked");
        let expected = committee.da_certificate(header_at(&committee, chain, 4));
        let _ = correct_sender.send(
            Recipients::One(local),
            resolver_value_response(request, key, expected.encode()),
            true,
        );
        let Some(VoterMessage::Certificate { completion, .. }) = voter_receiver.recv().await else {
            panic!("the certificate must complete the job");
        };
        assert_eq!(completion.job(), job);
        assert_eq!(completion.value(), &expected);

        task.abort();
        let _ = task.await;
    });
}

#[test]
fn a_retained_certificate_is_served_only_above_the_requested_height() {
    Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = committee();
        let local = committee.identities[0].clone();
        let peer = committee.identities[1].clone();
        let oracle = start_network(&context, committee.identities.clone(), 2 * 1024 * 1024).await;
        link_all(&oracle, &[local.clone(), peer.clone()]).await;
        let local_network = oracle
            .control(local.clone())
            .register(3, QUOTA)
            .await
            .expect("the local resolver network must register");
        let (mut peer_sender, mut peer_receiver) = oracle
            .control(peer.clone())
            .register(3, QUOTA)
            .await
            .expect("the peer resolver network must register");
        let (actor, endpoints): (Actor<_, Sha256, _, FnDsa, _, _>, _) = Actor::new(
            context.child("resolver"),
            Config {
                scheme: committee.signers[0].clone(),
                blocker: RecordingBlocker::default(),
                strategy: Sequential,
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                mailbox_size: NonZeroUsize::new(8).unwrap(),
                tether: Tether::default(),
            },
        );
        let voter_context = context.child("voter");
        let (voter, _inbox) = VoterMailbox::<Ed25519PublicKey, FnDsa, Digest>::new(
            &voter_context,
            &context,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        );
        let task = actor.start(voter.into_endpoints().resolutions, local_network);

        let chain = ChainId::new(1);
        let lower = committee.da_certificate(header_at(&committee, chain, 4));
        let retained = committee.da_certificate(header_at(&committee, chain, 5));
        assert!(endpoints.retain_certificate(retained.clone()).accepted());

        // A lower certificate never replaces a higher one.
        assert!(endpoints.retain_certificate(lower).accepted());

        let ask = |sender: &mut _, id: u64, after: u64| {
            let mut request = BytesMut::new();
            id.write(&mut request);
            0u8.write(&mut request);
            ResolverKey::Certificate {
                chain,
                after: Height::new(after),
            }
            .write(&mut request);
            let _ = commonware_p2p::Sender::send(
                sender,
                Recipients::One(local.clone()),
                request.freeze(),
                false,
            );
        };

        // A request above the retained height gets an error response.
        ask(&mut peer_sender, 1, 5);
        let (_, response) = peer_receiver
            .recv()
            .await
            .expect("the peer must receive an error response");
        let mut response = Copying(response.as_ref());
        assert_eq!(u64::read(&mut response).unwrap(), 1);
        assert_eq!(u8::read(&mut response).unwrap(), 2);

        // A request below it gets the retained certificate.
        ask(&mut peer_sender, 2, 4);
        let (_, response) = peer_receiver
            .recv()
            .await
            .expect("the peer must receive the certificate");
        let mut response = Copying(response.as_ref());
        assert_eq!(u64::read(&mut response).unwrap(), 2);
        assert_eq!(u8::read(&mut response).unwrap(), 1);
        let value = Bytes::read_cfg(&mut response, &RangeCfg::from(..)).unwrap();
        assert_eq!(
            DaCertificate::<FnDsa, Digest>::decode_cfg(value, &committee.codec()).unwrap(),
            retained
        );

        task.abort();
        let _ = task.await;
    });
}

#[test]
fn cold_da_certificate_repairs_before_delivery_to_the_voter() {
    Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let cold::Payment {
            verifier,
            certificate,
            network,
            source,
            observer,
            reader,
            ..
        } = cold::payment(context.child("forests")).await;
        let control = network.control(observer.clone());
        let channel = control.register(4, BOUNDED_QUOTA).await.unwrap();
        let (_, check) = verifier.repairs::<Sha256>(&reader);
        let (mut peer, mut requests) = network
            .control(source)
            .register(4, BOUNDED_QUOTA)
            .await
            .unwrap();
        let (mut actor, mailbox) = Actor::<_, Sha256, _, _, _, _>::new(
            context.child("resolver"),
            Config {
                scheme: verifier.clone(),
                blocker: control,
                strategy: Sequential,
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                mailbox_size: NonZeroUsize::new(8).unwrap(),
                tether: Tether::default(),
            },
        );
        actor.preflight = Some(check);
        let voter_context = context.child("voter");
        let (voter, mut inbox) = VoterMailbox::<Ed25519PublicKey, _, _>::new(
            &voter_context,
            &context,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(8).unwrap(),
        );
        actor.start(voter.into_endpoints().resolutions, channel);
        let chain = certificate.header().chain();
        let after = Height::zero();
        let job = CertificateJob::issue(1, Generation::new(0), chain, after);
        assert!(
            mailbox
                .resolve_certificate(CertificateRequest {
                    root: Span::none(),
                    span: Span::none(),
                    job,
                })
                .accepted()
        );
        let (_, request) = requests.recv().await.unwrap();
        let key = ResolverKey::Certificate { chain, after };
        peer.send(
            Recipients::One(observer),
            resolver_value_response(request, key, certificate.encode()),
            true,
        );
        let Some(VoterMessage::Certificate { completion, .. }) = inbox.resolutions.recv().await
        else {
            panic!("expected the requested certificate");
        };
        assert_eq!(completion.job(), job);
        assert_eq!(completion.value(), &certificate);
        assert!(verifier.verify_receipt(&mut context, completion.value(), &Sequential));
        assert!(network.blocked().await.unwrap().is_empty());
    });
}

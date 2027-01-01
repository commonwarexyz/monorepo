//! End-to-end marshal scenarios over a scripted consensus.

use super::harness::*;
use crate::{
    Epochable as _, Reporter,
    multimmit::{
        marshal::{
            Config, Error, Limits, LqcVerifier, OutputIndex, SchemeVerifier, ServiceHandle, Update,
            epochs::Epochs, open,
        },
        mocks::cluster::{BOUNDED_QUOTA, link_all, start_network},
        testing::metric_total,
        types::{Activity, BlockRef, DigestedLeader, Extension, Position, VoteBody},
    },
    types::Height,
};
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::Encode;
use commonware_cryptography::{Hasher as _, Sha256, ed25519};
use commonware_p2p::simulated;
use commonware_parallel::Sequential;
use commonware_resolver::p2p;
use commonware_runtime::{
    Clock as _, Handle, Metrics as _, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{DelayedSyncContext, PendingSyncs, next_pending_sync},
};
use commonware_utils::{
    Acknowledgement as _, NZDuration, NZU16, NZU64, NZUsize, acknowledgement::Exact, sync::Mutex,
    test_rng,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[test]
fn a_node_delivers_its_staged_blocks_in_proven_order() {
    runner(1).start(|context| async move {
        let mut harness = Harness::new(context, 1, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 3]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.stage(&mailbox, 1).await;

        // Nothing is delivered without a proof.
        harness.settle(Duration::from_millis(200)).await;
        assert!(harness.applications[0].delivered().is_empty());

        // Proofs deliver every block in order, and each output is acknowledged.
        harness.script.prove(&mailbox, 0);
        harness.script.prove(&mailbox, 1);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        let progress = harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;
        assert_eq!(progress.delivered.get(), expected.len() as u64);
    });
}

#[test]
fn a_progress_subscription_waits_for_progress() {
    runner(42).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 42, 1).await;
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        harness.script.certify([2, 1]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.settle(Duration::from_millis(50)).await;
        let initial = mailbox.progress().await.unwrap();

        // Nothing changes, so the subscription stays pending.
        let answered = Arc::new(AtomicBool::new(false));
        let subscription = context.child("subscriber").spawn({
            let mailbox = mailbox.clone();
            let answered = Arc::clone(&answered);
            move |_| async move {
                let progress = mailbox.subscribe_progress(initial).await;
                answered.store(true, Ordering::SeqCst);
                progress
            }
        });
        harness.settle(Duration::from_millis(300)).await;
        assert!(!answered.load(Ordering::SeqCst));

        // A proof advances progress and answers it.
        harness.script.prove(&mailbox, 0);
        let progress = subscription.await.unwrap().unwrap();
        assert_ne!(progress, initial);
        assert!(progress.proven > initial.proven || progress.delivered > initial.delivered);

        // The empty opening can close between two reads without a block acknowledgement.
        // Wait for that last change before comparing the stale subscription.
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        let history = harness.script.views[0].history.commitment::<Sha256>();
        let current = harness
            .wait_progress(0, |p| p.closed_history == Some(history))
            .await;
        assert_ne!(current.closed_history, initial.closed_history);
        assert_eq!(mailbox.subscribe_progress(initial).await.unwrap(), current);

        // Only an acknowledgement advances the acknowledged output.
        let mut progress = current;
        assert_eq!(progress.acknowledged.get(), 0);
        harness.applications[0].acknowledge_next();
        while progress.acknowledged.get() == 0 {
            progress = mailbox.subscribe_progress(progress).await.unwrap();
        }
        assert_eq!(progress.acknowledged.get(), 1);
    });
}

#[test]
fn a_node_fetches_every_body_from_a_peer() {
    runner(2).start(|context| async move {
        let mut harness = Harness::new(context, 2, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([3, 2]);
        harness.script.certify([2, 2]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;
        harness.script.stage(&holder, 1).await;
        let follower = harness.mailbox(1);
        harness.script.prove(&follower, 0);
        harness.script.prove(&follower, 1);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

#[test]
fn indexed_certificates_survive_peer_fetch_and_cold_reopen() {
    runner(781).start(|context| async move {
        let mut harness = Harness::new(context, 781, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;
        harness.script.prove(&holder, 0);
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 2)
            .await;

        // An archive connected to the follower fetches the certificate from the holder and
        // verifies it.
        let committee = &harness.script.committee;
        let epoch = committee.config.epoch();
        let proof = harness.script.views[0].lqc.clone();
        let id = proof.id::<Sha256>();
        let mut archive = Epochs::<Sha256>::default();
        archive
            .register(committee.config.clone(), committee.verifier.clone())
            .unwrap();
        archive.connect(epoch, harness.mailbox(1)).unwrap();
        assert!(archive.get_certificate(epoch, id).await.unwrap().is_none());
        let wire = archive.fetch_certificate(epoch, id).await.unwrap();
        assert_eq!(wire, proof.encode());
        archive
            .verify(epoch, id, wire.clone(), &mut test_rng(), &Sequential)
            .unwrap();

        // Persist the proof under the native codec before dropping the service.
        let follower = harness.mailbox(1);
        harness.script.prove(&follower, 0);
        harness
            .wait_progress(1, |p| p.acknowledged.get() == 2)
            .await;
        harness.crash(1).await;
        harness.start(1).await;
        archive.connect(epoch, harness.mailbox(1)).unwrap();
        assert_eq!(
            archive.get_certificate(epoch, id).await.unwrap(),
            Some(wire)
        );

        // A segment refuses an epoch whose ordering it does not share.
        let other = Script::new(782).committee;
        let other_epoch = other.config.epoch();
        archive.register(other.config, other.verifier).unwrap();
        assert!(archive.connect(other_epoch, harness.mailbox(1)).is_err());
    });
}

#[test]
fn a_restart_redelivers_only_after_the_durable_acknowledgement() {
    runner(3).start(|context| async move {
        let mut harness = Harness::new(context, 3, 1).await;
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        harness.script.certify([2, 2]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;

        // Acknowledge the first two outputs and wait until that is durable.
        harness.applications[0].acknowledge_next();
        harness.applications[0].acknowledge_next();
        harness
            .wait_progress(0, |progress| progress.acknowledged == OutputIndex::new(2))
            .await;
        harness.crash(0).await;
        harness.applications[0].clear();
        harness.applications[0].set_auto(true);

        // A restart redelivers only the unacknowledged outputs.
        harness.start(0).await;
        let delivered = harness.wait_delivered(0, expected.len() - 2).await;
        assert_eq!(stream(&delivered), numbered(3, &expected[2..]));
    });
}

#[test]
fn a_direct_finality_fact_alone_delivers_nothing() {
    runner(4).start(|context| async move {
        let mut harness = Harness::new(context, 4, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 2]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;

        // A placement with direct finality evidence authenticates nothing to deliver.
        let mut reporter = mailbox.clone();
        let _ = crate::Reporter::report(
            &mut reporter,
            crate::multimmit::types::Activity::Placed {
                view: crate::types::View::new(1),
                evidence: crate::multimmit::types::FinalityId::Direct(
                    <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                        b"pool",
                    ]),
                ),
                history: harness.script.views[0]
                    .history
                    .commitment::<commonware_cryptography::Sha256>(),
                placed: Vec::new(),
            },
        );
        harness.settle(Duration::from_millis(300)).await;
        assert!(harness.applications[0].delivered().is_empty());
        let _ = Error::Closed;
    });
}

#[test]
fn a_proof_without_records_walks_the_history_from_peers() {
    runner(5).start(|context| async move {
        let mut harness = Harness::new(context, 5, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        for counts in [[1, 1], [2, 0], [0, 2], [1, 1]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;

        // The follower hears only the newest proof, with no record. It walks the records back
        // from the proof's history to genesis, then fetches every body.
        let follower = harness.mailbox(1);
        harness.script.prove_bare(&follower, 3);
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

#[test]
fn views_that_emit_nothing_still_advance_the_history() {
    runner(6).start(|context| async move {
        let mut harness = Harness::new(context, 6, 1).await;
        harness.start(0).await;
        for counts in [[1, 0], [0, 0], [0, 0], [0, 1]] {
            harness.script.certify(counts);
        }
        let mailbox = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        assert_eq!(expected.len(), 2);
        let delivered = harness.wait_delivered(0, 2).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

#[test]
fn a_fresh_node_resumes_from_a_served_floor() {
    runner(7).start(|context| async move {
        let mut harness = Harness::new(context, 7, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [1, 2], [2, 2]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let first = harness.script.views[0].ordered().len() as u64;
        let both = first + harness.script.views[1].ordered().len() as u64;
        harness.wait_delivered(0, both as usize).await;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == both)
            .await;

        // The holder serves the floor its first proof anchors.
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), first);
        assert_eq!(
            floor.emitted(),
            harness.script.tips[1].as_slice(),
            "the floor's boundary must be the first view's tips"
        );

        // A fresh node installs it and delivers only what follows, at the same indices.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor.clone()).await.unwrap();
        let progress = follower.progress().await.unwrap();
        assert_eq!(progress.acknowledged.get(), first);

        // Installing the same floor again is rejected as stale.
        assert!(matches!(
            follower.install_floor(floor).await,
            Err(Error::Rejected(_))
        ));
        harness.script.stage(&holder, 2).await;
        harness.script.prove(&holder, 2);
        harness.script.prove(&follower, 1);
        harness.script.prove(&follower, 2);
        let expected = harness.script.ordered();
        let delivered = harness
            .wait_delivered(1, expected.len() - first as usize)
            .await;
        assert_eq!(
            stream(&delivered),
            numbered(first + 1, &expected[first as usize..])
        );
    });
}

#[test]
fn a_floor_with_a_forged_boundary_is_rejected() {
    runner(8).start(|context| async move {
        let mut harness = Harness::new(context, 8, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        harness
            .wait_delivered(0, harness.script.ordered().len())
            .await;

        let follower = harness.mailbox(1);
        let certified = harness.script.views[0].clone();

        // Locally constructed floors bypass the wire decoder. Reject malformed
        // frontiers before asking the verifier to authenticate the anchor.
        let tips = &harness.script.tips[1];
        let mut extra = tips.clone();
        extra.push(tips[0]);
        let mut reversed = tips.clone();
        reversed.reverse();
        let mut overflow = tips.clone();
        overflow[0] = BlockRef::new(tips[0].chain(), Height::new(u64::MAX), tips[0].digest());
        let verifier = &harness.nodes[1].as_ref().unwrap().verifier;
        let started = verifier.started();
        for boundary in [tips[..1].to_vec(), extra, reversed, overflow] {
            assert!(matches!(
                follower.install_floor(certified.floor(boundary)).await,
                Err(Error::Rejected(_))
            ));
        }
        assert_eq!(verifier.started(), started);

        // A boundary above the certificate's sweep.
        let mut high = harness.script.tips[1].clone();
        high[0] = harness.script.tips[2][0];
        assert!(matches!(
            follower.install_floor(certified.floor(high)).await,
            Err(Error::Rejected(_))
        ));

        // A boundary at the right heights but on another branch.
        let mut forged = harness.script.tips[1].clone();
        forged[1] = BlockRef::new(
            forged[1].chain(),
            forged[1].height(),
            <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                b"forged",
            ]),
        );
        assert!(matches!(
            follower.install_floor(certified.floor(forged)).await,
            Err(Error::Rejected(_))
        ));

        // No rejected floor changed progress, and the genuine floor installs.
        let progress = follower.progress().await.unwrap();
        assert_eq!(progress.acknowledged.get(), 0);
        assert_eq!(progress.floor, None);
        follower
            .install_floor(certified.floor(harness.script.tips[1].clone()))
            .await
            .unwrap();
    });
}

#[test]
fn a_floor_whose_chain_emitted_nothing_installs() {
    runner(19).start(|context| async move {
        let mut harness = Harness::new(context, 19, 2).await;
        harness.start(0).await;

        // The second chain emits nothing by the first floor, so its boundary is its genesis tip.
        harness.script.certify([2, 0]);
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let total = harness.script.ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == total)
            .await;
        let first = harness.script.views[0].ordered().len() as u64;
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), first);
        assert!(floor.emitted()[1].height().is_zero());

        // A fresh node installs the floor and delivers the rest.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor).await.unwrap();
        harness.script.prove(&follower, 1);
        let expected = harness.script.ordered();
        let delivered = harness
            .wait_delivered(1, expected.len() - first as usize)
            .await;
        assert_eq!(
            stream(&delivered),
            numbered(first + 1, &expected[first as usize..])
        );
    });
}

#[test]
fn a_floor_overtaken_during_verification_cannot_rewind_delivery() {
    runner(20).start(|context| async move {
        let mut harness = Harness::new(context, 20, 1).await;
        harness.start(0).await;
        let first = harness.script.certify([2, 1]).clone();
        harness.script.certify([1, 1]);
        let node = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&node, view).await;
        }

        // The floor through index three is fresh when verification starts.
        let gate = harness.nodes[0].as_ref().unwrap().verifier.clone();
        let release = gate.pause();
        let floor = first.floor(harness.script.tips[1].clone());
        let mut install = Box::pin(node.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        while gate.started() == 0 {
            harness.settle(Duration::from_millis(5)).await;
        }

        // Normal delivery can advance until the install fences progress.
        for view in 0..2 {
            harness.script.prove(&node, view);
        }
        let through = OutputIndex::new(5);
        harness
            .wait_progress(0, |progress| progress.acknowledged == through)
            .await;
        release.send(Ok(())).unwrap();
        assert!(matches!(
            install.await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        assert_eq!(node.progress().await.unwrap().acknowledged, through);

        // A restart keeps the acknowledged output and no floor.
        harness.crash(0).await;
        harness.start(0).await;
        let progress = harness.mailbox(0).progress().await.unwrap();
        assert_eq!(progress.acknowledged, through);
        assert_eq!(progress.floor, None);
    });
}

const PUBLIC_RESOLVER_CHANNEL: u64 = 4;
const PUBLIC_BROADCAST_CHANNEL: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamUpdate {
    Block(OutputIndex),
    Boundary(OutputIndex, D),
}

struct StreamState {
    blocks: Vec<OutputIndex>,
    boundaries: Vec<(OutputIndex, D)>,
    pending: VecDeque<(StreamUpdate, Exact)>,
}

/// Records every block and boundary update in delivery order and holds every `Exact` handle in a
/// single FIFO queue when `auto` is disabled.
#[derive(Clone)]
struct StreamApp {
    state: Arc<Mutex<StreamState>>,
    auto: Arc<Mutex<bool>>,
}

impl StreamApp {
    fn new(auto: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(StreamState {
                blocks: Vec::new(),
                boundaries: Vec::new(),
                pending: VecDeque::new(),
            })),
            auto: Arc::new(Mutex::new(auto)),
        }
    }

    fn blocks(&self) -> Vec<u64> {
        self.state
            .lock()
            .blocks
            .iter()
            .map(|index| index.get())
            .collect()
    }

    fn boundaries(&self) -> Vec<(u64, D)> {
        self.state
            .lock()
            .boundaries
            .iter()
            .map(|(through, record)| (through.get(), *record))
            .collect()
    }

    fn pending_len(&self) -> usize {
        self.state.lock().pending.len()
    }

    fn ack_next(&self) -> Option<StreamUpdate> {
        let (update, ack) = self.state.lock().pending.pop_front()?;
        ack.acknowledge();
        Some(update)
    }

    fn ack_all(&self) -> Vec<StreamUpdate> {
        let mut acked = Vec::new();
        while let Some(update) = self.ack_next() {
            acked.push(update);
        }
        acked
    }

    fn drop_pending(&self) {
        self.state.lock().pending.clear();
    }

    fn drop_pending_front(&self, count: usize) {
        let mut state = self.state.lock();
        for _ in 0..count {
            state.pending.pop_front();
        }
    }

    fn clear(&self) {
        let mut state = self.state.lock();
        state.blocks.clear();
        state.boundaries.clear();
    }
}

impl Reporter for StreamApp {
    type Activity = Update<TestBlock>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        let auto = *self.auto.lock();
        let (item, ack) = match update {
            Update::Block {
                index,
                acknowledgement,
                ..
            } => (StreamUpdate::Block(index), acknowledgement),
            Update::Boundary {
                through,
                record,
                acknowledgement,
            } => (StreamUpdate::Boundary(through, record), acknowledgement),
        };
        let mut state = self.state.lock();
        match item {
            StreamUpdate::Block(index) => state.blocks.push(index),
            StreamUpdate::Boundary(through, record) => state.boundaries.push((through, record)),
        }
        if auto {
            drop(state);
            ack.acknowledge();
        } else {
            state.pending.push_back((item, ack));
        }
        Feedback::Ok
    }
}

struct PublicNode {
    mailbox: TestMailbox,
    marshal: ServiceHandle,
    resolver: Handle<()>,
    broadcast: Handle<()>,
}

impl PublicNode {
    async fn stop(mut self, app: &StreamApp) {
        self.marshal.abort();
        let _ = self.marshal.join().await;
        self.resolver.abort();
        self.broadcast.abort();
        let _ = self.resolver.await;
        let _ = self.broadcast.await;
        app.drop_pending();
    }
}

fn public_test_limits() -> Limits {
    let mut limits = Limits::for_block_bytes(NZUsize!(64 * 1024));
    limits.blocks_per_segment = NZU64!(8);
    limits.proofs_per_segment = NZU64!(8);
    limits.write_buffer = NZUsize!(4096);
    limits.replay_buffer = NZUsize!(4096);
    limits
}

struct PublicEnv<'a> {
    context: &'a deterministic::Context,
    oracle: &'a simulated::Oracle<ed25519::PublicKey, deterministic::Context>,
    script: &'a Script,
    identity: ed25519::PublicKey,
}

impl PublicEnv<'_> {
    /// Starts a single marshal node through the public API with the supplied storage context and
    /// verifier.
    async fn start_with<M, V>(
        &self,
        limits: Limits,
        app: StreamApp,
        launch: usize,
        storage: impl FnOnce(deterministic::Context) -> M,
        verifier: impl FnOnce(&deterministic::Context) -> V,
    ) -> PublicNode
    where
        M: commonware_storage::Context + commonware_runtime::Spawner,
        V: LqcVerifier<Sha256, S> + Clone,
    {
        let node_ctx = self
            .context
            .child("node")
            .with_attribute("index", 0)
            .with_attribute("launch", launch);
        let control = self.oracle.control(self.identity.clone());
        let resolver_net = control
            .register(PUBLIC_RESOLVER_CHANNEL, BOUNDED_QUOTA)
            .await
            .unwrap();
        let broadcast_net = control
            .register(PUBLIC_BROADCAST_CHANNEL, BOUNDED_QUOTA)
            .await
            .unwrap();
        let (broadcast_engine, buffer) = buffered::Engine::new(
            node_ctx.child("broadcast"),
            buffered::Config {
                name: self.identity.clone(),
                mailbox_size: NZUsize!(64),
                deque_size: 16,
                priority: false,
                codec_config: (),
                peer_provider: self.oracle.manager(),
                blocker: control.clone(),
                strategy: Sequential,
            },
        );
        let protocol = self.script.committee.config.clone();
        let config = Config::new(
            &protocol,
            format!("public_node_{}", protocol.epoch().get()),
            CacheRef::new(NZU16!(1024), NZUsize!(8)),
            (),
        )
        .with_limits(limits);
        let (service, bridge) = open::<_, Sha256, S, TestBody, ed25519::PublicKey>(
            storage(node_ctx.child("marshal")),
            config,
            buffer.clone(),
        )
        .await
        .unwrap();
        let broadcast = broadcast_engine.start(broadcast_net);
        let (resolver_engine, resolver) = p2p::Engine::new(
            node_ctx.child("resolver"),
            p2p::Config {
                peer_provider: self.oracle.manager(),
                blocker: control,
                consumer: bridge.clone(),
                producer: bridge,
                mailbox_size: NZUsize!(256),
                me: Some(self.identity.clone()),
                fetch_timeout: NZDuration!(Duration::from_millis(100)),
                fetch_retry_delay: Duration::from_millis(20),
                priority_requests: false,
                priority_responses: false,
            },
        );
        let resolver_handle = resolver_engine.start(resolver_net);
        let verifier = verifier(&node_ctx);
        let (mailbox, marshal) = service.start(resolver, verifier, app);
        PublicNode {
            mailbox,
            marshal,
            resolver: resolver_handle,
            broadcast,
        }
    }
}

async fn start_public_node(
    context: &deterministic::Context,
    oracle: &simulated::Oracle<ed25519::PublicKey, deterministic::Context>,
    script: &Script,
    identity: ed25519::PublicKey,
    limits: Limits,
    app: StreamApp,
    launch: usize,
) -> PublicNode {
    PublicEnv {
        context,
        oracle,
        script,
        identity,
    }
    .start_with(
        limits,
        app,
        launch,
        |c| c,
        |node_ctx| {
            SchemeVerifier::new(
                node_ctx.child("verifier"),
                script.committee.verifier.clone(),
                Sequential,
            )
        },
    )
    .await
}

async fn start_sync_gated_node(
    context: &deterministic::Context,
    oracle: &simulated::Oracle<ed25519::PublicKey, deterministic::Context>,
    script: &Script,
    limits: Limits,
    app: StreamApp,
    syncs: PendingSyncs,
    launch: usize,
) -> PublicNode {
    PublicEnv {
        context,
        oracle,
        script,
        identity: script.committee.identities[0].clone(),
    }
    .start_with(
        limits,
        app,
        launch,
        |inner| DelayedSyncContext {
            inner,
            pending: syncs,
        },
        |node_ctx| {
            SchemeVerifier::new(
                node_ctx.child("verifier"),
                script.committee.verifier.clone(),
                Sequential,
            )
        },
    )
    .await
}

async fn wait_stream_blocks(context: &deterministic::Context, app: &StreamApp, count: usize) {
    for _ in 0..4_000 {
        if app.blocks().len() >= count {
            return;
        }
        context.sleep(Duration::from_millis(5)).await;
    }
    panic!("expected {count} delivered blocks, got {:?}", app.blocks());
}

async fn wait_stream_boundaries(context: &deterministic::Context, app: &StreamApp, count: usize) {
    for _ in 0..4_000 {
        if app.boundaries().len() >= count {
            return;
        }
        context.sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "expected {count} delivered boundaries, got {:?}",
        app.boundaries()
    );
}

async fn wait_public_ack(
    context: &deterministic::Context,
    mailbox: &TestMailbox,
    expected: OutputIndex,
) {
    for _ in 0..4_000 {
        if mailbox.progress().await.unwrap().acknowledged == expected {
            return;
        }
        context.sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "expected acknowledged output {expected}, got {:?}",
        mailbox.progress().await
    );
}

#[test]
fn a_floor_behind_unacknowledged_delivery_is_rejected_without_rewinding() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 0).await;

        for view in 0..2 {
            script.stage(&node.mailbox, view).await;
        }
        script.prove(&node.mailbox, 0);
        script.prove(&node.mailbox, 1);
        wait_stream_blocks(&context, &app, 5).await;

        // Outputs above the floor are already delivered without any acknowledgement.
        let floor = first.floor(script.tips[1].clone());
        assert!(matches!(
            node.mailbox.install_floor(floor).await,
            Err(Error::Rejected(_))
        ));
        let after_install = node.mailbox.progress().await.unwrap();
        assert_eq!(after_install.acknowledged, OutputIndex::zero());
        assert_eq!(after_install.floor, None);

        // Delivery neither rewinds nor repeats blocks or boundaries.
        context.sleep(Duration::from_millis(500)).await;
        let after_settle = node.mailbox.progress().await.unwrap();
        assert_eq!(after_settle.acknowledged, OutputIndex::zero());
        assert_eq!(after_settle.delivered, OutputIndex::new(5));
        assert_eq!(after_settle.floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);

        // Unchanged marshal still persists all pending acknowledgements afterwards.
        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);
        node.stop(&app).await;
    });
}

#[test]
fn a_floor_behind_a_dispatched_boundary_at_the_same_index_is_rejected() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([0, 0]).clone();
        let third = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let h2 = third.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 0).await;

        for view in 0..3 {
            script.stage(&node.mailbox, view).await;
        }
        // View 1 emits no blocks, so delivery reaches index 3 and dispatches Boundary(3, h1)
        // without dispatching any block above index 3.
        script.prove(&node.mailbox, 0);
        script.prove(&node.mailbox, 1);
        wait_stream_blocks(&context, &app, 3).await;
        wait_stream_boundaries(&context, &app, 2).await;

        // A floor through view 0 shares index 3, but delivery has already passed it with
        // Boundary(3, h1).
        let floor = first.floor(script.tips[1].clone());
        assert!(matches!(
            node.mailbox.install_floor(floor).await,
            Err(Error::Rejected(_))
        ));
        context.sleep(Duration::from_millis(500)).await;
        let progress = node.mailbox.progress().await.unwrap();
        assert_eq!(progress.acknowledged, OutputIndex::zero());
        assert_eq!(progress.delivered, OutputIndex::new(3));
        assert_eq!(progress.floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);

        // Later views continue cleanly without repeating any boundary.
        script.prove(&node.mailbox, 2);
        wait_stream_blocks(&context, &app, 5).await;
        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1), (3, h2)]);
        node.stop(&app).await;
    });
}

#[test]
fn a_floor_overtaken_by_unacknowledged_delivery_during_verification_is_rejected() {
    runner(20).start(|context| async move {
        let mut harness = Harness::new(context, 20, 1).await;
        harness.start(0).await;
        let first = harness.script.certify([2, 1]).clone();
        harness.script.certify([1, 1]);
        let node = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&node, view).await;
        }
        let app = harness.applications[0].clone();
        app.set_auto(false);

        let id = first.lqc.id::<Sha256>();
        let gate = harness.nodes[0].as_ref().unwrap().verifier.clone();
        let release = gate.pause_for(id);
        let floor = first.floor(harness.script.tips[1].clone());
        let mut install = Box::pin(node.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        while gate.started_for(&id) == 0 {
            harness.settle(Duration::from_millis(5)).await;
        }

        // Unacknowledged delivery passes the floor while verification is in flight.
        harness.script.prove(&node, 0);
        harness.script.prove(&node, 1);
        harness.wait_delivered(0, 5).await;

        release.send(Ok(())).unwrap();
        assert!(matches!(install.await, Err(Error::Rejected(_))));
        harness.settle(Duration::from_millis(500)).await;
        let progress = node.progress().await.unwrap();
        assert_eq!(progress.acknowledged, OutputIndex::zero());
        assert_eq!(progress.delivered, OutputIndex::new(5));
        assert_eq!(progress.floor, None);
        let indices: Vec<u64> = app.delivered().iter().map(|d| d.index.get()).collect();
        assert_eq!(indices, vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), closes(&harness, 0..2));

        // All delivered outputs still acknowledge normally afterwards.
        app.set_auto(true);
        harness
            .wait_progress(0, |p| p.acknowledged == OutputIndex::new(5))
            .await;
    });
}

#[test]
fn a_floor_racing_acknowledgements_cannot_lose_them_or_rewind_delivery() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(
            &context,
            &oracle,
            &script,
            id0.clone(),
            limits,
            app.clone(),
            0,
        )
        .await;

        for view in 0..2 {
            script.stage(&node.mailbox, view).await;
        }
        script.prove(&node.mailbox, 0);
        script.prove(&node.mailbox, 1);
        wait_stream_blocks(&context, &app, 5).await;

        // Start installing the stale floor, then acknowledge all delivered updates while it runs.
        let floor = first.floor(script.tips[1].clone());
        let mut install = Box::pin(node.mailbox.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        context.sleep(Duration::from_millis(10)).await;
        app.ack_all();
        assert!(matches!(install.await, Err(Error::Rejected(_))));
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        context.sleep(Duration::from_millis(500)).await;

        let live_progress = node.mailbox.progress().await.unwrap();
        assert_eq!(live_progress.acknowledged, OutputIndex::new(5));
        assert_eq!(live_progress.delivered, OutputIndex::new(5));
        assert_eq!(live_progress.floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);

        // A restart keeps acknowledged output 5 and redelivers nothing.
        node.stop(&app).await;
        app.clear();
        let node2 =
            start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 1).await;
        let reopen_progress = node2.mailbox.progress().await.unwrap();
        assert_eq!(reopen_progress.acknowledged, OutputIndex::new(5));
        assert_eq!(reopen_progress.floor, None);
        context.sleep(Duration::from_millis(500)).await;
        assert!(app.blocks().is_empty());
        assert!(app.boundaries().is_empty());
        node2.stop(&app).await;
    });
}

#[test]
fn a_floor_with_single_pending_ack_cannot_discard_drained_acknowledgements() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let mut limits = public_test_limits();
        limits.max_pending_acks = NZUsize!(1);
        let syncs = PendingSyncs::default();
        syncs.unblock();
        let node = start_sync_gated_node(
            &context,
            &oracle,
            &script,
            limits,
            app.clone(),
            syncs.clone(),
            0,
        )
        .await;

        for view in 0..2 {
            script.stage(&node.mailbox, view).await;
        }
        script.prove(&node.mailbox, 0);
        script.prove(&node.mailbox, 1);

        // Acknowledge Boundary(0) so Block(1) arrives in the single-slot window.
        for _ in 0..4_000 {
            if app.pending_len() > 0 {
                break;
            }
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Boundary(OutputIndex::zero(), h0))
        );
        wait_stream_blocks(&context, &app, 1).await;
        context.sleep(Duration::from_millis(30)).await;

        // Hold the Meta sync for Block(1) in flight while blocks 2..=5 stream and acknowledge.
        syncs.arm();
        let gate = next_pending_sync(&syncs);
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Block(OutputIndex::new(1)))
        );
        gate.blocked.await.unwrap();

        while app.blocks().len() < 5 || app.pending_len() > 0 {
            app.ack_all();
            if app.blocks().len() >= 5 && app.pending_len() == 0 {
                break;
            }
            context.sleep(Duration::from_millis(5)).await;
        }
        context.sleep(Duration::from_millis(20)).await;

        // Request floor 3 while Meta still holds ack 0 and Writer::Ack(1) is in flight.
        let floor = first.floor(script.tips[1].clone());
        let mut install = Box::pin(node.mailbox.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        context.sleep(Duration::from_millis(50)).await;

        gate.release.send(Ok(())).unwrap();
        assert!(matches!(
            install.await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        context.sleep(Duration::from_millis(500)).await;

        let live_progress = node.mailbox.progress().await.unwrap();
        assert_eq!(live_progress.acknowledged, OutputIndex::new(5));
        assert_eq!(live_progress.floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);

        // A restart keeps acknowledged output 5 and redelivers nothing.
        node.stop(&app).await;
        app.clear();
        let node2 =
            start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 1).await;
        let reopen_progress = node2.mailbox.progress().await.unwrap();
        assert_eq!(reopen_progress.acknowledged, OutputIndex::new(5));
        assert_eq!(reopen_progress.floor, None);
        context.sleep(Duration::from_millis(500)).await;
        assert!(app.blocks().is_empty());
        assert!(app.boundaries().is_empty());
        node2.stop(&app).await;
    });
}

#[test]
fn a_floor_at_drained_acknowledgements_is_rejected_while_meta_write_is_in_flight() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let syncs = PendingSyncs::default();
        syncs.unblock();
        let node = start_sync_gated_node(
            &context,
            &oracle,
            &script,
            limits,
            app.clone(),
            syncs.clone(),
            0,
        )
        .await;

        // Only view 0 is proven, so delivery stands exactly at the floor (index 3) with no
        // post-floor output or boundary dispatched.
        script.stage(&node.mailbox, 0).await;
        script.prove(&node.mailbox, 0);
        wait_stream_blocks(&context, &app, 3).await;
        while node
            .mailbox
            .floor_at(OutputIndex::new(3))
            .await
            .unwrap()
            .is_none()
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Boundary(OutputIndex::zero(), h0))
        );
        context.sleep(Duration::from_millis(30)).await;

        // Hold Writer::Ack(1) in flight while blocks 2 and 3 drain into delivery.acknowledged().
        syncs.arm();
        let gate = next_pending_sync(&syncs);
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Block(OutputIndex::new(1)))
        );
        gate.blocked.await.unwrap();
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Block(OutputIndex::new(2)))
        );
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Block(OutputIndex::new(3)))
        );
        context.sleep(Duration::from_millis(20)).await;

        // Delivery has not passed floor 3, but drained acknowledgements already reached it.
        let floor = first.floor(script.tips[1].clone());
        let mut install = Box::pin(node.mailbox.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        context.sleep(Duration::from_millis(50)).await;
        gate.release.send(Ok(())).unwrap();
        assert!(matches!(
            install.await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(3)).await;
        let progress = node.mailbox.progress().await.unwrap();
        assert_eq!(progress.acknowledged, OutputIndex::new(3));
        assert_eq!(progress.floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3]);
        assert_eq!(app.boundaries(), vec![(0, h0)]);

        node.stop(&app).await;
        app.clear();
        let node2 =
            start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 1).await;
        let reopen_progress = node2.mailbox.progress().await.unwrap();
        assert_eq!(reopen_progress.acknowledged, OutputIndex::new(3));
        assert_eq!(reopen_progress.floor, None);
        context.sleep(Duration::from_millis(200)).await;
        assert!(app.blocks().is_empty());
        assert!(app.boundaries().is_empty());
        node2.stop(&app).await;
    });
}

#[test]
fn acknowledgements_during_fenced_install_stages_reach_meta_on_success() {
    #[derive(Clone, Copy)]
    enum FencedStage {
        Fencing,
        Storing,
        Publishing,
    }

    for stage in [
        FencedStage::Fencing,
        FencedStage::Storing,
        FencedStage::Publishing,
    ] {
        runner(20).start(move |context| async move {
            let mut script = Script::new(20);
            let first = script.certify([2, 1]).clone();
            let second = script.certify([1, 1]).clone();
            let h0 = first.history.commitment::<Sha256>();
            let h1 = second.history.commitment::<Sha256>();
            let id0 = script.committee.identities[0].clone();
            let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
            link_all(&oracle, std::slice::from_ref(&id0)).await;
            let app = StreamApp::new(false);
            let mut limits = public_test_limits();
            if matches!(stage, FencedStage::Storing) {
                // Keep Boundary(3, h1) undispatched while view 1's opening delivers blocks 1..=3.
                limits.max_pending_acks = NZUsize!(3);
            }
            let syncs = PendingSyncs::default();
            syncs.unblock();
            let node = start_sync_gated_node(
                &context,
                &oracle,
                &script,
                limits,
                app.clone(),
                syncs.clone(),
                0,
            )
            .await;

            script.stage(&node.mailbox, 0).await;
            match stage {
                FencedStage::Fencing | FencedStage::Publishing => {
                    script.prove(&node.mailbox, 0);
                    wait_stream_blocks(&context, &app, 3).await;
                    while node
                        .mailbox
                        .floor_at(OutputIndex::new(3))
                        .await
                        .unwrap()
                        .is_none()
                    {
                        context.sleep(Duration::from_millis(5)).await;
                    }
                    assert_eq!(
                        app.ack_next(),
                        Some(StreamUpdate::Boundary(OutputIndex::zero(), h0))
                    );
                    context.sleep(Duration::from_millis(50)).await;
                }
                FencedStage::Storing => {
                    // Report only view 1 with both records so blocks 1..=3 deliver without making
                    // view 0's L-QC or cut entry durable before Stage::Storing.
                    let mut reporter = node.mailbox.clone();
                    assert_eq!(
                        reporter.report(second.proven(
                            script.codec(),
                            vec![Arc::clone(&first.history), Arc::clone(&second.history)]
                        )),
                        Feedback::Ok
                    );
                    wait_stream_boundaries(&context, &app, 1).await;
                    assert_eq!(
                        app.ack_next(),
                        Some(StreamUpdate::Boundary(OutputIndex::zero(), h0))
                    );
                    wait_stream_blocks(&context, &app, 3).await;
                    context.sleep(Duration::from_millis(100)).await;
                    assert!(
                        node.mailbox
                            .floor_at(OutputIndex::new(3))
                            .await
                            .unwrap()
                            .is_none()
                    );
                    assert_eq!(app.boundaries(), vec![(0, h0)]);
                }
            }

            let floor = first.floor(script.tips[1].clone());
            match stage {
                FencedStage::Fencing => {
                    // Hold Writer::Ack(1) in flight so install_floor pauses in Stage::Fencing.
                    syncs.arm();
                    let gate = next_pending_sync(&syncs);
                    assert_eq!(
                        app.ack_next(),
                        Some(StreamUpdate::Block(OutputIndex::new(1)))
                    );
                    gate.blocked.await.unwrap();

                    let mut install = Box::pin(node.mailbox.install_floor(floor));
                    assert!(futures::poll!(&mut install).is_pending());
                    context.sleep(Duration::from_millis(50)).await;
                    // Drive two turns past verification and boundary checks so the install sits in
                    // Stage::Fencing waiting on Writer::Ack(1).
                    assert_eq!(
                        node.mailbox.progress().await.unwrap().acknowledged,
                        OutputIndex::zero()
                    );
                    assert_eq!(
                        node.mailbox.progress().await.unwrap().acknowledged,
                        OutputIndex::zero()
                    );
                    assert!(futures::poll!(&mut install).is_pending());

                    // Acknowledge blocks 2..=3 while fenced in Stage::Fencing.
                    assert_eq!(
                        app.ack_all(),
                        vec![
                            StreamUpdate::Block(OutputIndex::new(2)),
                            StreamUpdate::Block(OutputIndex::new(3)),
                        ]
                    );
                    context.sleep(Duration::from_millis(50)).await;
                    assert!(futures::poll!(&mut install).is_pending());
                    gate.release.send(Ok(())).unwrap();
                    install.await.unwrap();
                }
                FencedStage::Storing | FencedStage::Publishing => {
                    // Gate the Proofs cut sync (Storing) or Writer::Install Meta sync (Publishing).
                    syncs.arm();
                    let gate = next_pending_sync(&syncs);
                    let mut install = Box::pin(node.mailbox.install_floor(floor));
                    assert!(futures::poll!(&mut install).is_pending());
                    gate.blocked.await.unwrap();

                    // Acknowledge blocks 1..=3 while fenced in Storing or Publishing.
                    assert_eq!(
                        app.ack_all(),
                        vec![
                            StreamUpdate::Block(OutputIndex::new(1)),
                            StreamUpdate::Block(OutputIndex::new(2)),
                            StreamUpdate::Block(OutputIndex::new(3)),
                        ]
                    );
                    context.sleep(Duration::from_millis(50)).await;
                    gate.release.send(Ok(())).unwrap();
                    install.await.unwrap();
                }
            }

            let after_install = node.mailbox.progress().await.unwrap();
            assert_eq!(after_install.acknowledged, OutputIndex::new(3));
            assert_eq!(after_install.floor, Some(first.lqc.id::<Sha256>()));
            assert_eq!(app.blocks(), vec![1, 2, 3]);

            // Restart confirms Meta durably covers all pre-floor acknowledgements and resumes
            // strictly after the floor without duplicates.
            node.stop(&app).await;
            app.clear();
            let node2 = start_public_node(
                &context,
                &oracle,
                &script,
                id0,
                public_test_limits(),
                app.clone(),
                1,
            )
            .await;
            let reopen = node2.mailbox.progress().await.unwrap();
            assert_eq!(reopen.acknowledged, OutputIndex::new(3));
            assert_eq!(reopen.floor, Some(first.lqc.id::<Sha256>()));

            script.stage(&node2.mailbox, 1).await;
            script.prove(&node2.mailbox, 1);
            wait_stream_blocks(&context, &app, 2).await;
            wait_stream_boundaries(&context, &app, 1).await;
            app.ack_all();
            wait_public_ack(&context, &node2.mailbox, OutputIndex::new(5)).await;
            assert_eq!(app.blocks(), vec![4, 5]);
            assert_eq!(app.boundaries(), vec![(3, h1)]);
            node2.stop(&app).await;
        });
    }
}

#[test]
fn acknowledgements_during_fencing_behind_meta_write_reach_meta_when_rejected() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let syncs = PendingSyncs::default();
        syncs.unblock();

        let verifier_gate = VerificationGate::default();
        let node = PublicEnv {
            context: &context,
            oracle: &oracle,
            script: &script,
            identity: id0.clone(),
        }
        .start_with(
            limits,
            app.clone(),
            0,
            |inner| DelayedSyncContext {
                inner,
                pending: syncs.clone(),
            },
            |_| Verifier(script.committee.verifier.clone(), verifier_gate.clone()),
        )
        .await;

        for view in 0..2 {
            script.stage(&node.mailbox, view).await;
        }
        // Start install_floor(3) while empty and pause it in Stage::Verifying.
        let id = first.lqc.id::<Sha256>();
        let release_verify = verifier_gate.pause_for(id);
        let floor = first.floor(script.tips[1].clone());
        let mut install = Box::pin(node.mailbox.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        while verifier_gate.started_for(&id) == 0 {
            context.sleep(Duration::from_millis(5)).await;
        }

        // Deliver 1..=5 while verifying, wait for durable cuts, and ack Boundary(0).
        script.prove(&node.mailbox, 0);
        script.prove(&node.mailbox, 1);
        wait_stream_blocks(&context, &app, 5).await;
        while node
            .mailbox
            .floor_at(OutputIndex::new(3))
            .await
            .unwrap()
            .is_none()
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Boundary(OutputIndex::zero(), h0))
        );
        context.sleep(Duration::from_millis(50)).await;

        // Hold Writer::Ack(1) in flight, then let install_floor advance into Stage::Fencing.
        syncs.arm();
        let sync_gate = next_pending_sync(&syncs);
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Block(OutputIndex::new(1)))
        );
        sync_gate.blocked.await.unwrap();
        release_verify.send(Ok(())).unwrap();
        context.sleep(Duration::from_millis(50)).await;
        // Drive two turns past verification and boundary checks so the install sits in
        // Stage::Fencing waiting on Writer::Ack(1).
        assert_eq!(
            node.mailbox.progress().await.unwrap().acknowledged,
            OutputIndex::zero()
        );
        assert_eq!(
            node.mailbox.progress().await.unwrap().acknowledged,
            OutputIndex::zero()
        );
        assert!(futures::poll!(&mut install).is_pending());

        // Acknowledge blocks 2..=5 and Boundary(3, h1) while Stage::Fencing waits on Writer::Ack(1).
        assert_eq!(
            app.ack_all(),
            vec![
                StreamUpdate::Block(OutputIndex::new(2)),
                StreamUpdate::Block(OutputIndex::new(3)),
                StreamUpdate::Boundary(OutputIndex::new(3), h1),
                StreamUpdate::Block(OutputIndex::new(4)),
                StreamUpdate::Block(OutputIndex::new(5)),
            ]
        );
        context.sleep(Duration::from_millis(50)).await;
        assert!(futures::poll!(&mut install).is_pending());

        // Releasing Writer::Ack(1) rejects the stale floor, unfences ack draining, and persists
        // all acknowledgements through 5 to Meta.
        sync_gate.release.send(Ok(())).unwrap();
        assert!(matches!(install.await, Err(Error::Rejected(_))));
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        context.sleep(Duration::from_millis(200)).await;

        let live = node.mailbox.progress().await.unwrap();
        assert_eq!(live.acknowledged, OutputIndex::new(5));
        assert_eq!(live.floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);

        node.stop(&app).await;
        app.clear();
        let node2 =
            start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 1).await;
        let reopen = node2.mailbox.progress().await.unwrap();
        assert_eq!(reopen.acknowledged, OutputIndex::new(5));
        assert_eq!(reopen.floor, None);
        context.sleep(Duration::from_millis(200)).await;
        assert!(app.blocks().is_empty());
        assert!(app.boundaries().is_empty());
        node2.stop(&app).await;
    });
}

#[test]
fn a_floor_ahead_of_unacknowledged_delivery_installs_without_duplicates() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 1]).clone();
        let third = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h2 = third.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 0).await;

        for view in 0..3 {
            script.stage(&node.mailbox, view).await;
        }
        // Only view 0 (blocks 1..=3) is delivered and left unacknowledged.
        script.prove(&node.mailbox, 0);
        wait_stream_blocks(&context, &app, 3).await;
        let pre_floor = app.pending_len();

        // A floor at index 5 is ahead of delivered output 3 and installs cleanly.
        let floor = second.floor(script.tips[2].clone());
        node.mailbox.install_floor(floor).await.unwrap();
        let after_install = node.mailbox.progress().await.unwrap();
        assert_eq!(after_install.acknowledged, OutputIndex::new(5));
        assert_eq!(after_install.floor, Some(second.lqc.id::<Sha256>()));

        // Pre-floor handles are retired once installation returns Ok(()).
        app.drop_pending_front(pre_floor);

        // Later outputs resume strictly after the floor with no duplicate blocks or boundaries.
        script.prove(&node.mailbox, 2);
        wait_stream_blocks(&context, &app, 5).await;
        context.sleep(Duration::from_millis(200)).await;
        assert_eq!(app.blocks(), vec![1, 2, 3, 6, 7]);
        assert_eq!(app.boundaries(), vec![(0, h0), (5, h2)]);
        node.stop(&app).await;
    });
}

#[test]
fn a_floor_behind_durable_acknowledgements_is_rejected_without_changing_state() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(
            &context,
            &oracle,
            &script,
            id0.clone(),
            limits,
            app.clone(),
            0,
        )
        .await;

        for view in 0..2 {
            script.stage(&node.mailbox, view).await;
        }
        script.prove(&node.mailbox, 0);
        script.prove(&node.mailbox, 1);
        wait_stream_blocks(&context, &app, 5).await;

        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;

        let floor = first.floor(script.tips[1].clone());
        assert!(matches!(
            node.mailbox.install_floor(floor).await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        context.sleep(Duration::from_millis(500)).await;
        let live_progress = node.mailbox.progress().await.unwrap();
        assert_eq!(live_progress.acknowledged, OutputIndex::new(5));
        assert_eq!(live_progress.floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);

        node.stop(&app).await;
        app.clear();
        let node2 =
            start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 1).await;
        context.sleep(Duration::from_millis(500)).await;
        let restart_progress = node2.mailbox.progress().await.unwrap();
        assert_eq!(restart_progress.acknowledged, OutputIndex::new(5));
        assert_eq!(restart_progress.floor, None);
        assert!(app.blocks().is_empty());
        assert!(app.boundaries().is_empty());
        node2.stop(&app).await;
    });
}

#[test]
fn a_floor_at_the_delivered_index_respects_open_and_closed_boundaries() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([0, 0]).clone();
        let third = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let h2 = third.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 0).await;

        for view in 0..3 {
            script.stage(&node.mailbox, view).await;
        }
        // Report only view 1 with both records so view 1's opening emits blocks 1..=3 and leaves
        // h1 open until Boundary(3, h1) is acknowledged.
        let mut reporter = node.mailbox.clone();
        assert_eq!(
            reporter.report(second.proven(
                script.codec(),
                vec![Arc::clone(&first.history), Arc::clone(&second.history)]
            )),
            Feedback::Ok
        );
        wait_stream_blocks(&context, &app, 3).await;
        wait_stream_boundaries(&context, &app, 2).await;

        // Acknowledge Boundary(0, h0) and blocks 1..=3, leaving Boundary(3, h1) pending.
        for expected in [
            StreamUpdate::Boundary(OutputIndex::zero(), h0),
            StreamUpdate::Block(OutputIndex::new(1)),
            StreamUpdate::Block(OutputIndex::new(2)),
            StreamUpdate::Block(OutputIndex::new(3)),
        ] {
            assert_eq!(app.ack_next(), Some(expected));
        }
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(3)).await;
        assert_eq!(node.mailbox.progress().await.unwrap().closed_history, None);

        // View 0's floor does not advance past the already-acknowledged blocks 1..=3.
        assert!(matches!(
            node.mailbox
                .install_floor(first.floor(script.tips[1].clone()))
                .await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));

        // View 1's floor covers the owed Boundary(3, h1) while delivery stands at it, so it
        // installs cleanly and retires the pending boundary handle.
        let pre_floor = app.pending_len();
        assert_eq!(pre_floor, 1);
        node.mailbox
            .install_floor(second.floor(script.tips[2].clone()))
            .await
            .unwrap();
        let after_install = node.mailbox.progress().await.unwrap();
        assert_eq!(after_install.acknowledged, OutputIndex::new(3));
        assert_eq!(after_install.closed_history, Some(h1));
        assert_eq!(after_install.floor, Some(second.lqc.id::<Sha256>()));
        app.drop_pending_front(pre_floor);

        // View 2 delivers only Boundary(3, h2) and blocks 4..=5 with no repeated Boundary(3, h1).
        script.prove(&node.mailbox, 2);
        wait_stream_blocks(&context, &app, 5).await;
        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1), (3, h2)]);
        node.stop(&app).await;
    });
}

#[test]
fn a_floor_before_an_undispatched_boundary_at_the_same_index_installs() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let mut limits = public_test_limits();
        limits.max_pending_acks = NZUsize!(3);
        let node = start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 0).await;

        for view in 0..2 {
            script.stage(&node.mailbox, view).await;
        }
        // Report only view 1 with both records so view 1's opening delivers blocks 1..=3 with
        // delivered.history == h1 and delivered.closed == false while max_pending_acks == 3 holds
        // Boundary(3, h1) back.
        let mut reporter = node.mailbox.clone();
        assert_eq!(
            reporter.report(second.proven(
                script.codec(),
                vec![Arc::clone(&first.history), Arc::clone(&second.history)]
            )),
            Feedback::Ok
        );
        wait_stream_boundaries(&context, &app, 1).await;
        assert_eq!(
            app.ack_next(),
            Some(StreamUpdate::Boundary(OutputIndex::zero(), h0))
        );
        wait_stream_blocks(&context, &app, 3).await;
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(app.boundaries(), vec![(0, h0)]);
        let pre_floor = app.pending_len();
        assert_eq!(pre_floor, 3);

        // Because Boundary(3, h1) has not been dispatched yet, view 0's floor at index 3 still
        // installs without duplicating any block or boundary.
        node.mailbox
            .install_floor(first.floor(script.tips[1].clone()))
            .await
            .unwrap();
        let after_install = node.mailbox.progress().await.unwrap();
        assert_eq!(after_install.acknowledged, OutputIndex::new(3));
        assert_eq!(after_install.floor, Some(first.lqc.id::<Sha256>()));
        app.drop_pending_front(pre_floor);

        wait_stream_blocks(&context, &app, 5).await;
        wait_stream_boundaries(&context, &app, 2).await;
        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);
        node.stop(&app).await;
    });
}

#[test]
fn a_floor_with_a_behind_or_conflicting_frontier_is_rejected() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([1, 2]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 0).await;

        for view in 0..2 {
            script.stage(&node.mailbox, view).await;
        }
        // Deliver view 0 (heights [2, 1], index 3) without acknowledging it so floor frontiers
        // at or ahead of index 3 advance past ack (0) and reach the delivered frontier check.
        script.prove(&node.mailbox, 0);
        wait_stream_blocks(&context, &app, 3).await;
        let before_reject = node.mailbox.progress().await.unwrap();
        assert_eq!(before_reject.acknowledged, OutputIndex::zero());
        assert_eq!(before_reject.delivered, OutputIndex::new(3));
        assert_eq!(before_reject.floor, None);

        // Behind delivered chain 0 (height 1 < 2), at the delivered index (1 + 2 = 3) and ahead
        // of it (1 + 3 = 4).
        let behind_at_index = vec![
            first.blocks[0][0].reference(),
            second.blocks[1][0].reference(),
        ];
        let behind_ahead = vec![
            first.blocks[0][0].reference(),
            second.blocks[1][1].reference(),
        ];

        // Conflicts with delivered chain 1 at height 1, at the delivered index (2 + 1 = 3) and
        // ahead of it (3 + 1 = 4).
        let delivered_chain1 = script.tips[1][1];
        let conflicting_chain1 = BlockRef::new(
            delivered_chain1.chain(),
            delivered_chain1.height(),
            Sha256::hash(&[b"conflicting"]),
        );
        let conflict_at_index = vec![script.tips[1][0], conflicting_chain1];
        let conflict_ahead = vec![second.blocks[0][0].reference(), conflicting_chain1];

        for boundary in [
            behind_at_index,
            behind_ahead,
            conflict_at_index,
            conflict_ahead,
        ] {
            assert!(matches!(
                node.mailbox.install_floor(second.floor(boundary)).await,
                Err(Error::Rejected(
                    "the floor conflicts with or is behind delivered blocks"
                ))
            ));
        }

        // Rejected floors leave marshal unchanged and delivery completes normally.
        assert_eq!(node.mailbox.progress().await.unwrap(), before_reject);

        script.prove(&node.mailbox, 1);
        wait_stream_blocks(&context, &app, 6).await;
        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(6)).await;
        assert_eq!(node.mailbox.progress().await.unwrap().floor, None);
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1)]);
        node.stop(&app).await;
    });
}

#[test]
fn a_floor_at_the_acknowledged_index_advances_only_with_matching_connected_history() {
    runner(20).start(|context| async move {
        let mut script = Script::new(20);
        let first = script.certify([2, 1]).clone();
        let second = script.certify([0, 0]).clone();
        let third = script.certify([1, 1]).clone();
        let h0 = first.history.commitment::<Sha256>();
        let h1 = second.history.commitment::<Sha256>();
        let h2 = third.history.commitment::<Sha256>();
        let id0 = script.committee.identities[0].clone();
        let oracle = start_network(&context, vec![id0.clone()], 4 * 1024 * 1024).await;
        link_all(&oracle, std::slice::from_ref(&id0)).await;
        let app = StreamApp::new(false);
        let limits = public_test_limits();
        let node = start_public_node(&context, &oracle, &script, id0, limits, app.clone(), 0).await;

        for view in 0..3 {
            script.stage(&node.mailbox, view).await;
        }
        script.prove(&node.mailbox, 0);
        wait_stream_blocks(&context, &app, 3).await;
        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(3)).await;
        let acked = node.mailbox.progress().await.unwrap();
        assert_eq!(acked.closed_history, Some(h0));
        assert_eq!(acked.floor, None);

        // View 1 emits nothing, so its floor shares index 3 and the acknowledged frontier, but
        // its history is not connected yet and must be rejected.
        assert!(matches!(
            node.mailbox
                .install_floor(second.floor(script.tips[2].clone()))
                .await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        assert_eq!(node.mailbox.progress().await.unwrap(), acked);

        // Connect view 1's history while leaving Boundary(3, h1) unacknowledged so ack stays
        // closed at h0 (index 3) and h1 is a connected descendant.
        script.prove(&node.mailbox, 1);
        wait_stream_boundaries(&context, &app, 2).await;
        assert_eq!(app.pending_len(), 1);

        // A floor at the acknowledged index whose frontier differs from ack.emitted is rejected
        // even when its history descends from ack.history.
        let mismatched = vec![
            first.blocks[0][0].reference(),
            third.blocks[1][0].reference(),
        ];
        assert!(matches!(
            node.mailbox.install_floor(second.floor(mismatched)).await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        assert_eq!(node.mailbox.progress().await.unwrap(), acked);

        // Once h1 is connected and the frontier matches, the equal-index floor advances the
        // closed history from h0 to h1 and retires the pending Boundary(3, h1) handle.
        let pre_floor = app.pending_len();
        node.mailbox
            .install_floor(second.floor(script.tips[2].clone()))
            .await
            .unwrap();
        let after_install = node.mailbox.progress().await.unwrap();
        assert_eq!(after_install.acknowledged, OutputIndex::new(3));
        assert_eq!(after_install.closed_history, Some(h1));
        assert_eq!(after_install.floor, Some(second.lqc.id::<Sha256>()));
        app.drop_pending_front(pre_floor);

        // View 2 resumes cleanly after the floor without repeating Boundary(3, h1).
        script.prove(&node.mailbox, 2);
        wait_stream_blocks(&context, &app, 5).await;
        app.ack_all();
        wait_public_ack(&context, &node.mailbox, OutputIndex::new(5)).await;
        assert_eq!(app.blocks(), vec![1, 2, 3, 4, 5]);
        assert_eq!(app.boundaries(), vec![(0, h0), (3, h1), (3, h2)]);
        node.stop(&app).await;
    });
}

#[test]
fn an_unverifiable_floor_is_rejected_and_durable_progress_continues() {
    runner(20).start(|context| async move {
        let mut harness = Harness::new(context, 20, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 1]);
        let node = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&node, view).await;
        }
        harness.script.prove(&node, 0);
        let first = harness.script.views[0].ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == first)
            .await;

        // A floor whose certificate fails to verify.
        let forged = harness.script.forged(1);
        assert!(matches!(
            node.install_floor(forged.floor(harness.script.tips[2].clone()))
                .await,
            Err(Error::Rejected(_))
        ));

        // Acknowledgements keep becoming durable.
        harness.script.prove(&node, 1);
        let total = harness.script.ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == total)
            .await;
    });
}

#[test]
fn a_node_without_a_consensus_feed_catches_up_through_peer_proofs() {
    runner(21).start(|context| async move {
        let mut harness = Harness::new(context, 21, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [1, 2], [2, 2], [1, 1]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let total = harness.script.ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == total)
            .await;
        let first = harness.script.views[0].ordered().len() as u64;
        let (_, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };

        // The follower hears nothing from consensus, so it asks peers for each later proof.
        harness.start(1).await;
        harness.mailbox(1).install_floor(floor).await.unwrap();
        harness
            .wait_progress(1, |progress| progress.delivered.get() == total)
            .await;
        let expected = harness.script.ordered();
        assert_eq!(
            stream(&harness.applications[1].delivered()),
            numbered(first + 1, &expected[first as usize..])
        );
    });
}

#[test]
fn pruning_overtakes_cold_local_reads_without_starting_peer_fetches() {
    runner(63).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 63, 1).await;
        harness.limits.blocks_per_segment = NZU64!(1);
        harness.limits.proofs_per_segment = NZU64!(1);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..3 {
            harness.script.certify([1, 1]);
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 6)
            .await;
        assert_eq!(wait_floor(&mut harness, &mailbox, 4).await, 4);

        // After a restart, every tip is released, so a prune can drop the first view.
        harness.crash(0).await;
        drop(mailbox);
        harness.start(0).await;
        let mut mailbox = harness.mailbox(0);
        for tip in &harness.script.tips[3] {
            let _ = mailbox.report(Activity::CertificateRecorded {
                certified: *tip,
                released: tip.height(),
            });
        }
        harness.settle(Duration::from_millis(20)).await;
        let opens = harness.nodes[0].as_ref().unwrap().opens.clone();
        let cut = OutputIndex::new(4);

        // Cancel while reading the cut, before a progress write can own the prune.
        let gate = opens.arm();
        let mut canceled = Box::pin(mailbox.prune(cut));
        assert!(futures::poll!(&mut canceled).is_pending());
        gate.blocked.await.unwrap();
        drop(canceled);
        gate.release.send(()).unwrap();
        harness.settle(Duration::from_millis(20)).await;
        assert!(mailbox.progress().await.unwrap().floor.is_none());

        // Stall a cold block read, a block fetch and a certificate read of the first view.
        let first = &harness.script.views[0];
        let block = first.blocks[0][0].reference();
        let id = first.lqc.id::<Sha256>();
        let before = metric_total(&context.encode(), "ledger_fetches_total");
        let body = opens.arm();
        let mut get = Box::pin(mailbox.get_block(block));
        assert!(futures::poll!(&mut get).is_pending());
        body.blocked.await.unwrap();
        let mut fetch = Box::pin(mailbox.fetch_block(block));
        assert!(futures::poll!(&mut fetch).is_pending());
        let proof = opens.arm();
        let mut certificate = Box::pin(mailbox.get_certificate(id));
        assert!(futures::poll!(&mut certificate).is_pending());
        proof.blocked.await.unwrap();

        // Keep a new proof queued for append across the older prune. Its local
        // lookup must still succeed before the proof has an index entry.
        let fresh = Arc::clone(&harness.script.certify([1, 1]).lqc);
        let append = opens.arm();
        harness.script.prove(&mailbox, 3);
        append.blocked.await.unwrap();
        mailbox.prune(cut).await.unwrap();
        assert_eq!(get.await.unwrap(), None);
        assert!(matches!(fetch.await, Err(Error::Rejected(_))));
        assert_eq!(certificate.await.unwrap(), None);
        assert_eq!(
            mailbox.get_certificate(fresh.id::<Sha256>()).await.unwrap(),
            Some(fresh)
        );
        assert_eq!(
            metric_total(&context.encode(), "ledger_fetches_total"),
            before
        );
        assert_eq!(metric_total(&context.encode(), "resolver_fetch_pending"), 0);
        assert_eq!(metric_total(&context.encode(), "resolver_fetch_active"), 0);

        // Once storage resumes, the pruned block and certificate stay gone.
        body.release.send(()).unwrap();
        proof.release.send(()).unwrap();
        append.release.send(()).unwrap();
        harness.settle(Duration::from_millis(20)).await;
        assert!(mailbox.get_block(block).await.unwrap().is_none());
        assert!(mailbox.get_certificate(id).await.unwrap().is_none());
    });
}

#[test]
fn pruning_drops_old_blocks_but_keeps_the_floor_servable() {
    runner(9).start(|context| async move {
        let mut harness = Harness::new(context, 9, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [1, 2], [1, 1]] {
            harness.script.certify(counts);
        }
        let mailbox = harness.mailbox(0);
        for view in 0..3 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;
        let second = (harness.script.views[0].ordered().len()
            + harness.script.views[1].ordered().len()) as u64;

        // Wait until the second view's cut entry is durable, then prune to it.
        loop {
            if let Some((index, _)) = mailbox.floor_at(OutputIndex::new(second)).await.unwrap()
                && index.get() == second
            {
                break;
            }
            harness.settle(Duration::from_millis(10)).await;
        }

        // Publish the floor before custody releases authorize deletion.
        mailbox.prune(OutputIndex::new(second)).await.unwrap();
        let old = harness.script.views[0].blocks[0][0].reference();
        assert!(mailbox.get_block(old).await.unwrap().is_some());

        // Release every tip, since the engine verifies nothing below the newest tips.
        let mut reporter = mailbox.clone();
        for tip in harness.script.tips.last().unwrap() {
            let _ = crate::Reporter::report(
                &mut reporter,
                crate::multimmit::types::Activity::CertificateRecorded {
                    certified: *tip,
                    released: tip.height(),
                },
            );
        }

        // Wait for a missing block at a height that the prune will make unreachable.
        let mut other = Script::new(123);
        let missing = other.certify([1, 0]).blocks[0][0].reference();
        let mut subscription = Box::pin(mailbox.subscribe_block(missing));
        let mut fetch = Box::pin(mailbox.fetch_block(missing));
        assert!(futures::poll!(&mut subscription).is_pending());
        assert!(futures::poll!(&mut fetch).is_pending());
        mailbox.progress().await.unwrap();

        mailbox.prune(OutputIndex::new(second)).await.unwrap();
        assert!(matches!(subscription.await, Err(Error::Rejected(_))));
        assert!(matches!(fetch.await, Err(Error::Rejected(_))));
        let progress = mailbox.progress().await.unwrap();
        assert!(progress.floor.is_some());

        // Blocks below the floor's boundary are gone, and the boundary blocks stay.
        let first = harness.script.views[0].blocks[0][0].reference();
        assert!(mailbox.get_block(first).await.unwrap().is_none());
        assert!(matches!(
            mailbox.fetch_block(first).await,
            Err(Error::Rejected(_))
        ));
        assert!(matches!(
            mailbox.subscribe_block(first).await,
            Err(Error::Rejected(_))
        ));
        for tip in &harness.script.tips[2] {
            assert!(mailbox.get_block(*tip).await.unwrap().is_some());
        }

        // The floor stays servable, and nothing below it is.
        let (index, _) = mailbox
            .floor_at(OutputIndex::new(second))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(index.get(), second);
        assert!(
            mailbox
                .floor_at(OutputIndex::new(second - 1))
                .await
                .unwrap()
                .is_none()
        );

        // A restart keeps the prune and continues.
        harness.crash(0).await;
        harness.applications[0].clear();
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        assert!(mailbox.get_block(first).await.unwrap().is_none());

        // The retained floor stays servable after the restart, and a fresh node installs it.
        let (index, floor) = mailbox
            .floor_at(OutputIndex::new(second))
            .await
            .unwrap()
            .expect("the retained floor must stay servable after a restart");
        assert_eq!(index.get(), second);
        harness.start(1).await;
        harness.mailbox(1).install_floor(floor).await.unwrap();
        harness.script.certify([1, 0]);
        harness.script.stage(&mailbox, 3).await;
        harness.script.prove(&mailbox, 3);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, 1).await;
        assert_eq!(
            stream(&delivered),
            numbered(expected.len() as u64, &expected[expected.len() - 1..])
        );
    });
}

#[test]
fn a_stronger_same_view_certificate_extends_the_installed_prefix() {
    for install in [false, true] {
        runner(903).start(move |context| async move {
            let mut harness = Harness::new(context, 903, 1).await;
            harness.start(0).await;
            harness.script.certify([2, 0]);
            let node = harness.mailbox(0);
            harness.script.stage(&node, 0).await;
            let certified = &harness.script.views[0];
            let leader = certified.lqc.leader().clone();

            // Both L-QCs draw from the same six signatures. Only the stronger
            // quorum includes four endorsements of the second position.
            let votes = (0..6)
                .map(|i| {
                    let body = VoteBody::for_leader(
                        DigestedLeader::new::<Sha256>(&leader),
                        vec![Position::new(if i < 4 { 2 } else { 1 }), Position::new(0)],
                        vec![Extension::empty(); CHAINS],
                        harness.script.codec(),
                    )
                    .unwrap();
                    harness.script.committee.signers[i].sign_vote(body).unwrap()
                })
                .collect::<Vec<_>>();
            let make = |ids: [usize; 5]| {
                let selected = ids.map(|i| votes[i].clone());
                let proof = harness
                    .script
                    .committee
                    .verifier
                    .assemble_lqc::<_, Sha256, _>(
                        &mut test_rng(),
                        leader.clone(),
                        &selected,
                        &Sequential,
                    )
                    .unwrap();
                assert!(
                    harness
                        .script
                        .committee
                        .verifier
                        .verify_lqc::<_, Sha256, _>(&mut test_rng(), &proof, &Sequential)
                        .is_some()
                );
                Certified {
                    lqc: Arc::new(proof),
                    history: certified.history.clone(),
                    blocks: certified.blocks.clone(),
                    payment: certified.payment.clone(),
                }
            };
            let weak = make([0, 1, 2, 4, 5]);
            let strong = make([0, 1, 2, 3, 4]);
            if install {
                let mut boundary = harness.script.tips[0].clone();
                boundary[0] = certified.blocks[0][0].reference();
                node.install_floor(weak.floor(boundary)).await.unwrap();
            } else {
                harness.script.prove_certified(&node, &weak);
            }
            harness
                .wait_progress(0, |p| p.acknowledged.get() == 1)
                .await;
            harness.script.prove_certified(&node, &strong);
            harness
                .wait_progress(0, |p| p.acknowledged.get() == 2)
                .await;
            harness.script.prove_certified(&node, &weak);
            harness.script.prove_certified(&node, &strong);
            harness.settle(Duration::from_millis(100)).await;
            let expected = harness.script.ordered();
            let first = usize::from(install);
            assert_eq!(
                stream(&harness.applications[0].delivered()),
                numbered(1 + first as u64, &expected[first..])
            );
        });
    }
}

#[test]
fn a_stronger_proof_of_the_same_leader_continues_a_shorter_sweep() {
    for strong_first in [false, true] {
        runner(10).start(|context| async move {
            let mut harness = Harness::new(context, 10, 1).await;
            harness.start(0).await;
            harness.script.certify([3, 3]);
            let mailbox = harness.mailbox(0);
            harness.script.stage(&mailbox, 0).await;
            let weak = harness.script.weaker(0, [1, 2]);
            let expected = harness.script.ordered();
            if strong_first {
                harness.script.prove(&mailbox, 0);
                harness.wait_delivered(0, expected.len()).await;

                // A dominated proof arriving later changes nothing.
                harness.script.prove_certified(&mailbox, &weak);
                harness.settle(Duration::from_millis(200)).await;
                assert_eq!(
                    stream(&harness.applications[0].delivered()),
                    numbered(1, &expected)
                );
                return;
            }
            harness.script.prove_certified(&mailbox, &weak);

            // The weak proof finalizes a prefix of each chain's proposal, so delivery stops
            // where its sweep ends.
            harness.settle(Duration::from_millis(300)).await;
            let partial = harness.applications[0].delivered();
            assert!(!partial.is_empty() && partial.len() < expected.len());
            assert_eq!(stream(&partial), numbered(1, &expected[..partial.len()]));

            // The stronger proof continues the sweep to its end.
            harness.script.prove(&mailbox, 0);
            let delivered = harness.wait_delivered(0, expected.len()).await;
            assert_eq!(stream(&delivered), numbered(1, &expected));

            // The stronger proof arrived after its history was opened, so its end is a floor too.
            let end = expected.len() as u64;
            assert_eq!(wait_floor(&mut harness, &mailbox, end).await, end);
        });
    }
}

/// Waits until the newest floor at or below `index` ends at it, returning where the newest one
/// ends if that never happens.
async fn wait_floor(harness: &mut Harness, mailbox: &TestMailbox, index: u64) -> u64 {
    let mut newest = 0;
    for _ in 0..100 {
        if let Some((at, _)) = mailbox.floor_at(OutputIndex::new(index)).await.unwrap() {
            newest = at.get();
            if newest == index {
                break;
            }
        }
        harness.settle(Duration::from_millis(10)).await;
    }
    newest
}

#[test]
fn a_late_weaker_proof_never_becomes_a_floor_at_a_later_restart_position() {
    runner(13).start(|context| async move {
        let mut harness = Harness::new(context, 13, 1).await;
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        harness.script.certify([3, 3]);
        let weak = harness.script.weaker(0, [1, 2]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        for _ in 0..4 {
            harness.applications[0].acknowledge_next();
        }
        harness
            .wait_progress(0, |progress| progress.acknowledged == OutputIndex::new(4))
            .await;

        // A weaker proof of the same leader arrives after delivery passed where it ends (2).
        harness.script.prove_certified(&mailbox, &weak);
        harness.settle(Duration::from_millis(200)).await;
        harness.crash(0).await;

        // The restarted order stands at output 4, past the weaker proof's end. That end does not
        // close at the current position, so no floor exists at or below it.
        harness.applications[0].clear();
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        harness.settle(Duration::from_millis(200)).await;
        assert!(
            mailbox
                .floor_at(OutputIndex::new(4))
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn every_end_proven_before_a_restart_becomes_a_floor_after_it() {
    // Build a sequence of proof endpoints that recovery must reconstruct.
    const VIEWS: usize = 12;

    runner(12).start(|context| async move {
        let mut harness = Harness::new(context, 12, 1).await;
        harness.start(0).await;
        for _ in 0..VIEWS {
            harness.script.certify([3, 3]);
        }

        // Two weaker proofs of the first history, proven between later views so they share a
        // segment that holds neither that history's record nor the target, and that no read
        // has opened when the history is.
        let weak = [[1, 2], [2, 3]].map(|positions| harness.script.weaker(0, positions));

        // Prove everything before any body is held, so no end is reached before the restart.
        let mailbox = harness.mailbox(0);
        for view in 0..8 {
            harness.script.prove(&mailbox, view);
        }
        for certified in &weak {
            harness.script.prove_certified(&mailbox, certified);
        }
        for view in 8..VIEWS {
            harness.script.prove(&mailbox, view);
        }
        harness.settle(Duration::from_millis(300)).await;
        assert!(harness.applications[0].delivered().is_empty());
        harness.crash(0).await;

        // After the restart every proof is read back from storage while delivery runs.
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..VIEWS {
            harness.script.stage(&mailbox, view).await;
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        let mut end = 0;
        for view in 0..VIEWS {
            let start = end;
            end += harness.script.views[view].ordered().len() as u64;
            assert_eq!(
                wait_floor(&mut harness, &mailbox, end).await,
                end,
                "view {view}'s end must become a floor"
            );
            if view == 0 {
                // The weaker proofs end two and four outputs into the view's sweep.
                for weak in [start + 2, start + 4] {
                    assert_eq!(wait_floor(&mut harness, &mailbox, weak).await, weak);
                }
            }
        }
    });
}

#[test]
fn crashes_during_catch_up_never_change_the_stream() {
    for seed in 0..4u64 {
        runner(100 + seed).start(|context| async move {
            let mut harness = Harness::new(context, 11, 2).await;
            harness.start(0).await;
            harness.start(1).await;
            for counts in [[2, 1], [1, 2], [0, 3], [2, 2], [1, 0]] {
                harness.script.certify(counts);
            }
            let holder = harness.mailbox(0);
            for view in 0..5 {
                harness.script.stage(&holder, view).await;
                harness.script.prove(&holder, view);
            }
            let expected = harness.script.ordered();
            harness.wait_delivered(0, expected.len()).await;

            // The follower hears only the newest proof and crashes three times while catching up.
            let follower = harness.mailbox(1);
            harness.script.prove_bare(&follower, 4);
            let mut seen = Vec::new();
            for crash in 0..3u64 {
                harness
                    .settle(Duration::from_millis(5 + 7 * ((seed + crash) % 5)))
                    .await;
                seen.extend(harness.applications[1].delivered());
                harness.applications[1].clear();
                harness.crash(1).await;
                harness.start(1).await;

                // A restarted engine reports the newest proof again.
                harness.script.prove_bare(&harness.mailbox(1), 4);
            }
            let rest = harness
                .wait_progress(1, |progress| {
                    progress.acknowledged.get() == expected.len() as u64
                })
                .await;
            assert_eq!(rest.delivered.get(), expected.len() as u64);
            seen.extend(harness.applications[1].delivered());

            // Every update ever delivered names the canonical block at its index, and every
            // index is delivered.
            for update in &seen {
                let index = update.index.get() as usize;
                assert_eq!(update.block.reference(), expected[index - 1].reference());
            }
            let mut indices = seen
                .iter()
                .map(|update| update.index.get())
                .collect::<Vec<_>>();
            indices.sort_unstable();
            indices.dedup();
            assert_eq!(indices, (1..=expected.len() as u64).collect::<Vec<_>>());
        });
    }
}

/// One step of a randomized follower schedule.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// Report a view's L-QC with the records consensus placed for it.
    Prove(usize),
    /// Report a view's L-QC alone, so its records are walked from the peer.
    ProveBare(usize),
    /// Report a weaker L-QC of a view's leader.
    ProveWeaker(usize),
    /// Let time pass.
    Settle(u64),
    /// Crash and restart the follower. A restarted engine reports the newest proof again.
    Restart,
    /// Prune below the newest floor at or below an index.
    Prune(u64),
}

#[test]
fn randomized_schedules_deliver_the_reference_stream() {
    use rand::RngExt as _;

    // Keep the reference stream fixed while varying the delivery schedule.
    const VIEWS: usize = 8;

    for seed in 0..8u64 {
        runner(300 + seed).start(|context| async move {
            let mut rng = commonware_utils::TestRng::new(seed);
            let mut harness = Harness::new(context, 300 + seed, 2).await;
            harness.start(0).await;
            harness.start(1).await;
            let mut counts = Vec::new();
            for _ in 0..VIEWS {
                let view = [rng.random_range(0..4), rng.random_range(0..4)];
                harness.script.certify(view);
                counts.push(view);
            }
            let holder = harness.mailbox(0);
            for view in 0..VIEWS {
                harness.script.stage(&holder, view).await;
                harness.script.prove(&holder, view);
            }
            let expected = harness.script.ordered();
            let total = expected.len() as u64;
            harness.wait_delivered(0, expected.len()).await;

            // A weaker proof of each leader finalizes at most one block of every chain.
            let weaker = counts
                .iter()
                .enumerate()
                .map(|(view, counts)| {
                    harness
                        .script
                        .weaker(view, counts.map(|count| count.min(1) as u32))
                })
                .collect::<Vec<_>>();

            // Draw a schedule of follower steps.
            let steps = (0..24)
                .map(|_| match rng.random_range(0..10) {
                    0..=2 => Step::Prove(rng.random_range(0..VIEWS)),
                    3..=4 => Step::ProveBare(rng.random_range(0..VIEWS)),
                    5 => Step::ProveWeaker(rng.random_range(0..VIEWS)),
                    6..=7 => Step::Settle(rng.random_range(1..40)),
                    8 => Step::Restart,
                    _ => Step::Prune(rng.random_range(0..=total)),
                })
                .collect::<Vec<_>>();

            // Run the schedule on the follower, recording each incarnation's deliveries.
            let mut seen = Vec::new();
            let mut runs = Vec::new();
            let mut newest = None;
            for step in steps {
                let follower = harness.mailbox(1);
                match step {
                    Step::Prove(view) => {
                        harness.script.prove(&follower, view);
                        newest = newest.max(Some(view));
                    }
                    Step::ProveBare(view) => {
                        harness.script.prove_bare(&follower, view);
                        newest = newest.max(Some(view));
                    }
                    Step::ProveWeaker(view) => {
                        harness.script.prove_certified(&follower, &weaker[view]);
                    }
                    Step::Settle(ms) => harness.settle(Duration::from_millis(ms)).await,
                    Step::Restart => {
                        let delivered = harness.applications[1].delivered();
                        seen.extend(delivered.clone());
                        runs.push((delivered, harness.applications[1].boundaries()));
                        harness.applications[1].clear();
                        harness.crash(1).await;
                        harness.start(1).await;
                        if let Some(view) = newest {
                            harness.script.prove_bare(&harness.mailbox(1), view);
                        }
                    }
                    Step::Prune(index) => {
                        if let Some((at, _)) =
                            follower.floor_at(OutputIndex::new(index)).await.unwrap()
                        {
                            follower.prune(at).await.unwrap();
                        }
                    }
                }
            }

            // The newest proof alone lets the follower finish.
            harness.script.prove_bare(&harness.mailbox(1), VIEWS - 1);
            harness
                .wait_progress(1, |progress| progress.acknowledged.get() == total)
                .await;
            harness.settle(Duration::from_millis(50)).await;
            let delivered = harness.applications[1].delivered();
            seen.extend(delivered.clone());
            runs.push((delivered, harness.applications[1].boundaries()));

            // Every boundary ever delivered is one of the holder's, right after the block at its
            // index, and every one of the holder's is delivered at least once.
            let reference = closes(&harness, 0..VIEWS);
            assert_eq!(
                harness.applications[0].boundaries(),
                reference,
                "seed {seed}: the holder must close every record at its tips"
            );
            let mut closed = Vec::new();
            for (delivered, boundaries) in &runs {
                for boundary in boundaries {
                    assert!(
                        reference.iter().any(|expected| {
                            (expected.through, expected.record)
                                == (boundary.through, boundary.record)
                        }),
                        "seed {seed}: boundary must be one of the holder's: {boundary:?}"
                    );
                    if boundary.after > 0 {
                        assert_eq!(
                            delivered[boundary.after - 1].index,
                            boundary.through,
                            "seed {seed}: boundary must follow the block at its index: {boundary:?}"
                        );
                    }
                    if let Some(next) = delivered.get(boundary.after) {
                        assert!(
                            next.index > boundary.through,
                            "seed {seed}: boundary must precede later blocks: {boundary:?}"
                        );
                    }
                    closed.push(boundary.record);
                }
            }
            for expected in &reference {
                assert!(
                    closed.contains(&expected.record),
                    "seed {seed}: every holder boundary must be delivered: {expected:?}"
                );
            }

            // Every update ever delivered names the canonical block at its index, and every index
            // is delivered at least once.
            for update in &seen {
                let index = update.index.get() as usize;
                assert_eq!(
                    update.block.reference(),
                    expected[index - 1].reference(),
                    "seed {seed}: index {index} must name its canonical block"
                );
            }
            let mut indices = seen
                .iter()
                .map(|update| update.index.get())
                .collect::<Vec<_>>();
            indices.sort_unstable();
            indices.dedup();
            assert_eq!(
                indices,
                (1..=total).collect::<Vec<_>>(),
                "seed {seed}: every index must be delivered"
            );

            // Every floor the follower serves ends where a view's or a weaker proof's order ends.
            // When the stream emitted anything, the newest floor is its end.
            let mut ends = Vec::new();
            let mut end = 0u64;
            for (view, counts) in counts.iter().enumerate() {
                let weaker = counts.iter().map(|count| count.min(&1)).sum::<usize>() as u64;
                ends.push(end + weaker);
                end += harness.script.views[view].ordered().len() as u64;
                ends.push(end);
            }
            let follower = harness.mailbox(1);
            for index in 0..=total {
                if let Some((at, _)) = follower.floor_at(OutputIndex::new(index)).await.unwrap() {
                    assert!(
                        at.get() <= index && ends.contains(&at.get()),
                        "seed {seed}: every served floor must end a proof's order"
                    );
                }
            }
            if total > 0 {
                let mut newest = 0;
                for _ in 0..100 {
                    if let Some((at, _)) = follower.floor_at(OutputIndex::new(total)).await.unwrap()
                    {
                        newest = at.get();
                        if newest == total {
                            break;
                        }
                    }
                    harness.settle(Duration::from_millis(10)).await;
                }
                assert_eq!(
                    newest, total,
                    "seed {seed}: the newest floor must end the stream"
                );
            }
        });
    }
}

#[test]
fn a_subscription_is_satisfied_by_the_broadcast_buffer() {
    runner(12).start(|context| async move {
        let mut harness = Harness::new(context, 12, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([1, 0]);
        let block = harness.script.views[0].blocks[0][0].clone();
        let subscriber = harness.mailbox(1);
        let subscription = {
            let subscriber = subscriber.clone();
            let reference = block.reference();
            harness
                .context
                .child("subscriber")
                .spawn(move |_| async move { subscriber.subscribe_block(reference).await })
        };

        // A peer broadcasts the block, and the subscriber never asks peers for it.
        harness.settle(Duration::from_millis(50)).await;
        harness.broadcast(0, &block);
        let received = subscription.await.unwrap().unwrap();
        assert_eq!(received, block);

        // The block is held durably.
        assert_eq!(
            subscriber.get_block(block.reference()).await.unwrap(),
            Some(block)
        );
    });
}

#[test]
fn a_corrupting_peer_is_blocked_and_never_changes_the_stream() {
    runner(13).start(|context| async move {
        let mut harness = Harness::new(context, 13, 3).await;
        harness.corrupt(1);
        for index in 0..3 {
            harness.start(index).await;
        }
        for counts in [[2, 1], [1, 3], [2, 2]] {
            harness.script.certify(counts);
        }
        let expected = harness.script.ordered();
        for holder in 0..2 {
            let mailbox = harness.mailbox(holder);
            for view in 0..3 {
                harness.script.stage(&mailbox, view).await;
                harness.script.prove(&mailbox, view);
            }
            harness.wait_delivered(holder, expected.len()).await;
        }

        // The follower holds only the last proof. While the honest server is down, only the
        // corrupting server answers its history and body requests.
        harness.crash(0).await;
        harness.script.prove_bare(&harness.mailbox(2), 2);
        let corrupting = (harness.identity(2), harness.identity(1));
        let mut blocked = Vec::new();
        for _ in 0..400 {
            blocked = harness.blocked().await;
            if blocked.contains(&corrupting) {
                break;
            }
            harness.settle(Duration::from_millis(5)).await;
        }
        assert!(
            blocked.contains(&corrupting),
            "the corrupting server must be blocked: {blocked:?}"
        );
        assert!(
            harness.applications[2].delivered().is_empty(),
            "the follower must deliver nothing from a corrupting server"
        );

        // Once the honest server is back, the follower delivers exactly the proven stream.
        harness.start(0).await;
        let delivered = harness.wait_delivered(2, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        harness.settle(Duration::from_millis(100)).await;
        assert_eq!(harness.applications[2].delivered().len(), expected.len());
        let blocked = harness.blocked().await;
        assert!(
            !blocked.iter().any(|(_, peer)| *peer == harness.identity(0)),
            "the honest server must never be blocked: {blocked:?}"
        );
    });
}

#[test]
fn a_full_fetch_budget_defers_requests_instead_of_losing_them() {
    runner(17).start(|context| async move {
        let mut harness = Harness::new(context, 17, 2).await;

        // Responses of one block, and one response in flight at a time, so every other request
        // waits for the budget.
        let one = std::num::NonZeroUsize::new(harness.limits.max_block_bytes.get() + 9).unwrap();
        harness.limits.max_response_bytes = one;
        harness.limits.max_fetch_bytes = one;
        harness.start(0).await;
        harness.start(1).await;
        for counts in [[3, 2], [2, 3], [1, 2], [2, 1]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&holder, view).await;
        }
        let follower = harness.mailbox(1);
        for view in 0..4 {
            harness.script.prove(&follower, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

#[test]
fn a_pending_subscription_never_blocks_fetching_a_proven_block() {
    runner(18).start(|context| async move {
        let mut harness = Harness::new(context, 18, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([2, 1]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;

        // The follower subscribes to the chain's tip, and no broadcast will bring it. The tip's
        // position resolves by reference alone, so only its own fetch brings it.
        let follower = harness.mailbox(1);
        let wanted = harness.script.views[0].blocks[0][1].reference();
        let subscription = {
            let follower = follower.clone();
            harness
                .context
                .child("subscription")
                .spawn(move |_| async move { follower.subscribe_block(wanted).await })
        };
        harness.settle(Duration::from_millis(20)).await;

        // Once a proof needs the block, the follower fetches it from the holder.
        harness.script.prove(&follower, 0);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        let block = subscription.await.unwrap().unwrap();
        assert_eq!(block.reference(), wanted);
    });
}

/// Returns the chain and height of every delivered block.
fn coordinates(delivered: &[Delivered]) -> Vec<(u32, u64)> {
    delivered
        .iter()
        .map(|update| {
            let block = update.block.reference();
            (block.chain().get(), block.height().get())
        })
        .collect()
}

#[test]
fn payment_chains_are_delivered_first_in_every_sweep() {
    runner(21).start(|context| async move {
        let mut harness = Harness::with_payments(context, 21, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 3]);
        let mailbox = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));

        // Chain 1 is the payment chain, so each sweep places all of its blocks before chain 0's.
        assert_eq!(
            coordinates(&delivered),
            vec![(1, 1), (0, 1), (0, 2), (1, 2), (1, 3), (1, 4), (0, 3)]
        );
    });
}

#[test]
fn a_floor_after_a_payment_pass_installs_only_where_payments_are_ordered_first() {
    runner(22).start(|context| async move {
        let mut harness = Harness::with_payments(context, 22, 3).await;
        harness.start(0).await;
        harness.script.certify([3, 3]);
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;

        // Chain 0 finalizes one block of the three it proposed, and the payment chain's anchor
        // jumped three heights. The sweep places all three payment blocks, then halts at chain
        // 0's second offset.
        let weak = harness.script.weaker(0, [1, 0]);
        harness.script.prove_certified(&holder, &weak);
        let delivered = harness.wait_delivered(0, 4).await;
        assert_eq!(
            coordinates(&delivered),
            vec![(1, 1), (1, 2), (1, 3), (0, 1)]
        );
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 4)
            .await;
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(4)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), 4);
        assert_eq!(
            floor
                .emitted()
                .iter()
                .map(|block| block.height().get())
                .collect::<Vec<_>>(),
            vec![1, 3]
        );

        // A node ordering without the payment chains ends the certificate's sweep elsewhere.
        harness.order_without_payments(2);
        harness.start(2).await;
        assert!(matches!(
            harness.mailbox(2).install_floor(floor.clone()).await,
            Err(Error::Rejected(reason))
                if reason == "the boundary is not where the certificate's sweep ends"
        ));

        // A node ordering them first installs it and delivers only what follows.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor).await.unwrap();
        harness.script.stage(&holder, 1).await;
        for view in 0..2 {
            harness.script.prove(&holder, view);
            harness.script.prove(&follower, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len() - 4).await;
        assert_eq!(stream(&delivered), numbered(5, &expected[4..]));
        assert_eq!(
            coordinates(&delivered),
            vec![(0, 2), (0, 3), (1, 4), (0, 4)]
        );
    });
}

/// Returns where the record of each view in `views` closes, as the holder delivers it.
fn closes(harness: &Harness, views: std::ops::Range<usize>) -> Vec<Closed> {
    views
        .map(|view| {
            let through = harness.script.tips[view]
                .iter()
                .map(|tip| tip.height().get())
                .sum::<u64>();
            Closed {
                through: OutputIndex::new(through),
                record: harness.script.views[view]
                    .history
                    .commitment::<commonware_cryptography::Sha256>(),
                after: through as usize,
            }
        })
        .collect()
}

#[test]
fn every_record_closes_at_its_tips_even_when_it_places_nothing() {
    runner(31).start(|context| async move {
        let mut harness = Harness::new(context, 31, 1).await;
        harness.start(0).await;
        for counts in [[2, 1], [0, 0], [1, 2], [0, 0]] {
            harness.script.certify(counts);
        }
        let mailbox = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;
        harness.settle(Duration::from_millis(50)).await;

        // Every view's record closes once, in order, where its tips end. The empty views'
        // records share the index of the record before them.
        let boundaries = harness.applications[0].boundaries();
        assert_eq!(boundaries, closes(&harness, 0..4));
        assert_eq!(boundaries[1].through, boundaries[2].through);
        assert_eq!(boundaries[3].through, OutputIndex::new(6));
    });
}

#[test]
fn a_boundary_owed_at_a_crash_is_delivered_again() {
    runner(32).start(|context| async move {
        let mut harness = Harness::new(context, 32, 1).await;
        harness.applications[0].hold_boundaries(true);
        harness.start(0).await;
        harness.script.certify([1, 0]);
        harness.script.certify([1, 0]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.stage(&mailbox, 1).await;

        // Only the second view is proven, so its record's opening places the first view's
        // block before the record closes.
        let histories = harness
            .script
            .views
            .iter()
            .map(|view| Arc::clone(&view.history))
            .collect();
        let mut reporter = mailbox.clone();
        let proven = harness.script.views[1].proven(harness.script.codec(), histories);
        assert_eq!(
            crate::Reporter::report(&mut reporter, proven),
            commonware_actor::Feedback::Ok
        );
        harness.wait_delivered(0, 2).await;
        for _ in 0..400 {
            if harness.applications[0].boundaries().len() == 2 {
                break;
            }
            harness.settle(Duration::from_millis(5)).await;
        }
        assert_eq!(harness.applications[0].boundaries(), closes(&harness, 0..2));

        // Acknowledge the first boundary and the block after it, but not the second boundary.
        assert!(harness.applications[0].release_boundary());
        harness
            .wait_progress(0, |progress| progress.acknowledged == OutputIndex::new(1))
            .await;
        harness.settle(Duration::from_millis(50)).await;
        harness.crash(0).await;
        harness.applications[0].clear();
        harness.applications[0].hold_boundaries(false);

        // The owed boundary comes first, then the rest of the stream.
        harness.start(0).await;
        let delivered = harness.wait_delivered(0, 1).await;
        assert_eq!(
            stream(&delivered),
            numbered(2, &harness.script.ordered()[1..])
        );
        let mut owed = closes(&harness, 1..2);
        owed[0].after = 0;
        assert_eq!(harness.applications[0].boundaries(), owed);
    });
}

#[test]
fn a_floor_resumes_boundaries_after_the_records_it_covers() {
    runner(33).start(|context| async move {
        let mut harness = Harness::new(context, 33, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [0, 0], [1, 2]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..3 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;
        let first = harness.script.views[0].ordered().len() as u64;
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), first);

        // The floor covers the first view's record. The follower reports every later record's
        // boundary at the same index as the holder.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor).await.unwrap();
        for view in 1..3 {
            harness.script.prove(&follower, view);
        }
        harness
            .wait_delivered(1, expected.len() - first as usize)
            .await;
        harness.settle(Duration::from_millis(50)).await;
        let held = harness.applications[0].boundaries();
        assert_eq!(held, closes(&harness, 0..3));
        let resumed = harness.applications[1].boundaries();
        let mut later = held[1..].to_vec();
        for closed in &mut later {
            closed.after -= first as usize;
        }
        assert_eq!(resumed, later);
    });
}

#[test]
fn payment_stream_matches_across_nodes_and_rejects_changed_order_on_restart() {
    runner(394).start(|context| async move {
        let mut harness = Harness::with_payments(context, 394, 2).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 2]);
        let expected = numbered(1, &harness.script.ordered());
        for index in 0..2 {
            harness.start(index).await;
            let mailbox = harness.mailbox(index);
            for view in 0..2 {
                harness.script.stage(&mailbox, view).await;
                harness.script.prove(&mailbox, view);
            }
            let delivered = harness.wait_delivered(index, expected.len()).await;
            assert_eq!(stream(&delivered), expected);
            harness
                .wait_progress(index, |p| p.acknowledged.get() == expected.len() as u64)
                .await;
        }

        // A node restarted with a different chain order refuses to open its stores.
        harness.crash(1).await;
        harness.order_without_payments(1);
        assert!(matches!(
            harness.try_start(1).await,
            Err(crate::multimmit::marshal::OpenError::Ordering)
        ));
    });
}

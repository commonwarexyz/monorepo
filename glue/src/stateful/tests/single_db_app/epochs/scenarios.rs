use super::{
    super::LEADER_TIMEOUT, Block, Committee, EPOCH_SIZE, Ed, EpochProvider, NAMESPACE, Node,
    SingleDbEngine,
};
use crate::simulate::{
    engine::EngineDefinition,
    processed::ProcessedHeight as _,
    team::Team,
    tracker::{FinalizationUpdate, ProgressTracker},
};
use commonware_codec::{Encode, EncodeSize};
use commonware_consensus::{
    simplex::{
        marshal::{Identifier, core::Mailbox, standard::Standard},
        types::Finalization,
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Digestible, certificate::Membership, ed25519::PublicKey, sha256::Digest,
};
use commonware_macros::{test_group, test_traced};
use commonware_p2p::simulated::{self, Link, Network, Oracle};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Spawner as _, Supervisor as _,
    deterministic::{self, Context},
};
use commonware_utils::{
    N3f1, NZUsize, TestRng, TryCollect,
    channel::mpsc,
    ordered::{BiMap, Quorum},
    probability,
};
use rand::seq::SliceRandom;
use rstest::rstest;
use std::{collections::BTreeSet, time::Duration};

type Proof = Finalization<Ed, Digest>;
type Marshal = Mailbox<Ed, Standard<Block>>;

struct Simulation {
    context: Context,
    oracle: Oracle<PublicKey, Context>,
    team: Team<SingleDbEngine<EpochProvider>>,
    monitor: mpsc::UnboundedSender<FinalizationUpdate<PublicKey>>,
    nodes: Vec<Node<Ed>>,
    names: Vec<PublicKey>,
    committees: Vec<Committee>,
}

fn run(
    seed: u64,
    total: usize,
    rosters: Vec<Vec<usize>>,
    delayed: Option<usize>,
    lossy: bool,
    scenario: impl AsyncFnOnce(&mut Simulation),
) -> String {
    let config = deterministic::Config::new()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(1800)));
    deterministic::Runner::new(config).start(|context| async move {
        // Rebuild all observations and expected signing positions for each seed.
        let engine = SingleDbEngine::committees(total, &rosters);
        let names = engine.participants();
        let committees = rosters
            .iter()
            .map(|indices| {
                indices
                    .iter()
                    .map(|&i| names[i].clone())
                    .try_collect()
                    .unwrap()
            })
            .collect();
        let (network, oracle) = Network::new(
            context.child("network"),
            simulated::Config {
                max_size: engine.max_message_size(),
                max_peers_per_set: NZUsize!(total),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
        );
        network.start();
        let (monitor, mut updates) = mpsc::unbounded_channel();
        context.child("tracker").spawn(move |_| async move {
            let mut tracker = ProgressTracker::default();
            while let Some(update) = updates.recv().await {
                tracker.observe(update).unwrap();
            }
        });

        // Team keeps the same identity and partitions across every restart.
        let nodes = engine.epochs.clone().unwrap();
        let mut team = Team::new(engine, names.clone());
        let delayed = delayed.into_iter().map(|i| names[i].clone()).collect();
        let link = if lossy {
            Link {
                latency: Duration::from_millis(100),
                jitter: Duration::from_millis(50),
                success_rate: probability!(0.7),
            }
        } else {
            Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(5),
                success_rate: probability!(1.0),
            }
        };
        team.start(&context, &oracle, link, monitor.clone(), &delayed)
            .await;
        let mut sim = Simulation {
            context,
            oracle,
            team,
            monitor,
            nodes,
            names,
            committees,
        };
        scenario(&mut sim).await;
        sim.context.auditor().state()
    })
}

impl Simulation {
    fn marshal(&self, i: usize) -> &Marshal {
        &self
            .team
            .active_state(&self.names[i])
            .expect("node is down")
            .marshal
    }

    fn crash(&mut self, i: usize) {
        assert!(self.team.crash(&self.names[i]));
    }

    async fn start(&mut self, i: usize, sync: bool) {
        self.team
            .start_one(
                &self.context,
                &self.oracle,
                self.names[i].clone(),
                self.monitor.clone(),
                sync,
            )
            .await;
    }

    async fn wait(&self, indices: &[usize], height: u64) {
        let deadline = self.context.current() + Duration::from_secs(900);
        for &i in indices {
            let state = self.team.active_state(&self.names[i]).unwrap();
            loop {
                let processed = state.processed_height().await;
                if processed >= height {
                    break;
                }
                assert!(
                    self.context.current() < deadline,
                    "node {i} at {processed}, waiting for {height}"
                );
                self.context.sleep(Duration::from_millis(25)).await;
            }
        }
    }

    async fn block(&self, i: usize, height: u64) -> Block {
        self.marshal(i)
            .get_block(Identifier::Height(Height::new(height)))
            .await
            .unwrap_or_else(|| panic!("node {i} missing block {height}"))
            .inner()
            .clone()
    }

    async fn agree(&self, indices: &[usize], height: u64) {
        let expected: BTreeSet<_> = indices.iter().map(|&i| self.names[i].clone()).collect();
        assert_eq!(
            self.team
                .active_names()
                .into_iter()
                .collect::<BTreeSet<_>>(),
            expected
        );
        self.wait(indices, height).await;
        let reference = self.block(indices[0], height).await;
        for &i in indices {
            // The finalized callback checks the live QMDB root and range against this block.
            assert!(
                self.nodes[i]
                    .observations
                    .lock()
                    .applied
                    .contains(&Height::new(height)),
                "node {i} did not apply {height}"
            );
            assert_eq!(self.block(i, height).await, reference);
        }
    }

    fn roles(&self, i: usize, epoch: usize) -> usize {
        let roster = &self.committees[epoch];
        let role = roster.index(&self.names[i]).map(Membership::Signer);
        let entries = self.nodes[i].entries.lock();
        let mut count = 0;
        for (e, installed, me) in entries.iter() {
            if e.get() == epoch as u64 {
                assert_eq!(installed, roster);
                assert_eq!(*me, role, "node {i}, epoch {epoch}");
                count += 1;
            }
        }
        assert!(count > 0, "node {i} never entered epoch {epoch}");
        count
    }

    fn verify_proof(&self, height: u64, digest: Digest, proof: &Proof) {
        // Bind the certificate to the expected block and epoch.
        assert_eq!(proof.proposal.payload, digest);
        let epoch = height / EPOCH_SIZE;
        assert_eq!(proof.round().epoch(), Epoch::new(epoch));

        // Verify independently of the provider installed in this node.
        let roster = &self.committees[epoch as usize];
        let verifier = Ed::verifier(NAMESPACE, BiMap::from(roster.clone()));
        assert!(proof.verify(&mut TestRng::new(0), &verifier, &Sequential));
        let signers = proof.certificate.signers();
        assert_eq!(signers.len(), roster.len());
        assert!(signers.count() >= roster.quorum::<N3f1>() as usize);
    }

    async fn proof(&self, i: usize, height: u64) -> Proof {
        let proof = self
            .marshal(i)
            .get_finalization(Height::new(height))
            .await
            .unwrap_or_else(|| panic!("node {i} missing finalization at {height}"));
        self.verify_proof(height, self.block(i, height).await.digest(), &proof);
        proof
    }

    async fn handoff(&self, i: usize, epoch: usize) {
        // Marshal needs a proof at or above the boundary to deliver it.
        // The next engine starts only after delivery, so that proof must
        // be for the boundary itself.
        let first = epoch as u64 * EPOCH_SIZE.get();
        let mut parent = self.proof(i, first - 1).await.proposal.payload;

        // Gap repair can deliver the first child without its own certificate. Wait for
        // each block until we reach the first proof this node has from the new committee.
        for height in first..first + EPOCH_SIZE.get() {
            self.wait(&[i], height).await;
            let block = self.block(i, height).await;
            assert_eq!(block.parent, parent, "node {i} broke the chain at {height}");
            parent = block.digest();
            if let Some(proof) = self.marshal(i).get_finalization(Height::new(height)).await {
                self.verify_proof(height, parent, &proof);
                return;
            }
        }
        panic!("node {i} missing finalization in epoch {epoch}");
    }

    async fn vote(&self, i: usize, epoch: usize, through: u64) {
        // The signer's index can change when the committee rotates.
        self.roles(i, epoch);
        let roster = &self.committees[epoch];
        let index = roster.index(&self.names[i]).unwrap();

        // Find a certificate that includes this signer.
        for h in (epoch as u64 * EPOCH_SIZE.get()..=through).rev() {
            if let Some(proof) = self.marshal(i).get_finalization(Height::new(h)).await
                && proof.certificate.signers().iter().any(|s| s == index)
            {
                self.verify_proof(h, self.block(i, h).await.digest(), &proof);
                return;
            }
        }
        panic!("no finalization includes node {i} in epoch {epoch}");
    }

    async fn join(&mut self, i: usize, source: usize, height: u64) -> Digest {
        let proof = self.proof(source, height).await;
        self.nodes[i].observations.lock().reply = Some(proof.encode().into());
        self.start(i, true).await;
        let mut seen = self.nodes[i].observations.lock();
        seen.reply = None;
        assert_eq!(
            seen.syncs,
            [(proof.proposal.payload, proof.proposal.payload)]
        );
        proof.proposal.payload
    }
}

fn rotation(total: usize, sizes: &[usize]) -> Vec<Vec<usize>> {
    sizes
        .iter()
        .enumerate()
        .map(|(e, &size)| (e..e + size).map(|i| i % total).collect())
        .collect()
}

/// Each new committee finalizes a chain extending the previous committee's boundary.
/// A returning signer votes after catching up.
#[rstest]
#[case::replacement(5, &[4, 4], false)]
#[case::rotating(5, &[4; 6], false)]
#[case::sparse(7, &[4; 6], false)]
#[case::resize(8, &[4, 5, 6, 7, 4, 4], false)]
#[case::loss(5, &[4; 6], true)]
#[test_group("slow")]
#[test_traced("WARN")]
fn epoch_committee_changes(
    #[case] total: usize,
    #[case] sizes: &[usize],
    #[values(0, 5)] seed: u64,
    #[case] lossy: bool,
) {
    // Rotate the roster at each epoch boundary.
    let simulate = || {
        run(
            seed,
            total,
            rotation(total, sizes),
            None,
            lossy,
            async |sim| {
                // Keep node 0 offline across an epoch boundary in the sparse rotation.
                let all: Vec<_> = (0..total).collect();
                if total == 7 {
                    sim.wait(&all, 35).await;
                    sim.crash(0);
                    sim.wait(&all[1..], 77).await;
                    sim.start(0, false).await;
                    sim.wait(&[0], 100).await;
                }

                // Check agreement, each node's role and the chain across every handoff.
                let last = sizes.len() - 1;
                sim.agree(&all, last as u64 * EPOCH_SIZE.get() + 12).await;
                for epoch in 0..=last {
                    for &i in &all {
                        sim.roles(i, epoch);
                    }
                    if epoch > 0 {
                        sim.handoff(1, epoch).await;
                    }
                }

                // The returning signer contributes a vote after catching up.
                if total == 7 {
                    sim.vote(0, 4, 155).await;
                }
            },
        )
    };

    // Repeat the two-epoch scenario to check determinism.
    let audit = simulate();
    if sizes.len() == 2 {
        assert_eq!(audit, simulate());
    }
}

#[rstest]
#[case::one(1)]
#[case::lost_quorum(3)]
#[case::shutdown(5)]
#[test_group("slow")]
#[test_traced("WARN")]
fn epoch_crash_recovery(#[case] count: usize, #[values(0, 1)] seed: u64) {
    // Surviving nodes advance with quorum, stall without it and agree after both restarts.
    run(seed, 5, rotation(5, &[4; 6]), None, false, async |sim| {
        let mut rng = TestRng::new(seed);
        let mut boots = [1; 5];

        // All victims must be inside the same processed-height window before any stop.
        for (low, high) in [(37, 46), (82, 92)] {
            sim.wait(&[0, 1, 2, 3, 4], low).await;
            let mut victims = [0, 1, 2, 3, 4];
            victims.shuffle(&mut rng);
            let (down, survivors) = victims.split_at(count);
            let mut highest = low;
            for &i in down {
                let state = sim.team.active_state(&sim.names[i]).unwrap();
                highest = highest.max(state.processed_height().await);
            }
            assert!(highest <= high);
            for &i in down {
                sim.crash(i);
            }
            assert_eq!(sim.team.active_names().len(), survivors.len());

            // A lone victim must miss blocks. Without quorum, let in-flight certificates
            // drain before comparing the same survivors over two leader timeouts.
            if count == 1 {
                sim.wait(survivors, highest + 5).await;
            } else {
                sim.context.sleep(LEADER_TIMEOUT).await;
                let mut stalled = Vec::new();
                for state in sim.team.active_states() {
                    stalled.push((state, state.processed_height().await));
                }
                sim.context.sleep(LEADER_TIMEOUT * 2).await;
                for (state, height) in stalled {
                    let after = state.processed_height().await;
                    assert_eq!(after, height, "survivor advanced without quorum");
                }
            }

            // Restart only after observing the outage.
            for &i in down {
                sim.start(i, false).await;
                boots[i] += 1;
            }
        }

        // Check the handoff as soon as node 0 processes the boundary. The first
        // block of the new epoch may still be in flight.
        sim.wait(&[0], 159).await;
        sim.handoff(0, 5).await;

        // Reopen counts include the original boot.
        sim.agree(&[0, 1, 2, 3, 4], 165).await;
        for (i, expected) in boots.into_iter().enumerate() {
            assert_eq!(sim.nodes[i].observations.lock().boots.len(), expected);
            sim.roles(i, 5);
            sim.proof(i, 159).await;
        }
    });
}

#[rstest]
#[case::local(None, 46, true)]
#[case::early(Some(32), 46, true)]
#[case::late(Some(32), 50, true)]
#[case::interior(Some(49), 56, true)]
#[case::retained(Some(32), 49, false)]
#[test_group("slow")]
#[test_traced("WARN")]
fn epoch_restart_after_pruning(
    #[values(0, 10)] seed: u64,
    #[case] floor: Option<u64>,
    #[case] cut: u64,
    #[case] prune: bool,
) {
    // Reopen restores the signer without refetching the observed pruned or retained anchors.
    let a = vec![0, 1, 2, 3];
    run(
        seed,
        5,
        vec![a.clone(), a, vec![1, 2, 3, 4]],
        Some(3),
        false,
        async |sim| {
            sim.nodes[3].observations.lock().prune = prune;
            if let Some(h) = floor {
                sim.wait(&[0, 1, 2], h + 2).await;
                sim.join(3, 0, h).await;
            } else {
                sim.start(3, false).await;
            }

            // Sync can cover the cut before the application has filled its pruning window.
            sim.wait(&[3], cut).await;
            let state = sim.team.active_state(&sim.names[3]).unwrap();
            let anchor = Height::new(floor.unwrap_or(31));
            while prune && state.marshal.get_block(anchor).await.is_some() {
                assert!(
                    state.processed_height().await < 63,
                    "anchor {anchor} still present at rollover"
                );
                sim.context.sleep(Duration::from_millis(25)).await;
            }
            let processed = state.processed_height().await;
            assert!((cut..63).contains(&processed));
            sim.crash(3);

            // Watch the network for the exact encodings even if a refetched block is soon pruned.
            for h in [Some(31), floor].into_iter().flatten() {
                let block = sim.block(0, h).await;
                let mut seen = sim.nodes[3].observations.lock();
                seen.archive.insert(h, false);
                seen.watch.insert(block.digest(), block.encode_size());
            }
            sim.start(3, floor.is_some()).await;
            sim.agree(&[0, 1, 2, 3, 4], 76).await;
            assert_eq!(sim.roles(3, 1), 2);
            sim.vote(3, 2, 76).await;
            let seen = sim.nodes[3].observations.lock();
            assert_eq!(seen.boots.len(), 2);
            let (reopened, completed) = seen.boots[1];
            assert!(reopened.unwrap().get() >= processed && reopened.unwrap().get() < 63);
            assert!(completed.is_some());
            assert_eq!(seen.syncs.len(), usize::from(floor.is_some()));
            assert_eq!(seen.archive[&31], !prune && floor.is_none());
            if let Some(h) = floor {
                assert_eq!(seen.archive[&h], !prune);
            }
            assert!(seen.fetched.is_empty());
        },
    );
}

#[rstest]
#[case::genesis(16, 1, false)]
#[case::first(32, 2, false)]
#[case::reopen(32, 2, true)]
#[case::deferred(32, 3, false)]
#[test_group("slow")]
#[test_traced("WARN")]
fn state_sync_joins_committee(
    #[case] floor: u64,
    #[case] admission: usize,
    #[case] restart: bool,
    #[values(0, 1)] seed: u64,
) {
    // The observer has no signing index until admission and then appears in a verified quorum.
    let mut rosters = vec![vec![0, 1, 2, 3]; admission];
    rosters.extend(vec![vec![1, 2, 3, 4]; 5 - admission]);
    run(seed, 5, rosters, Some(4), false, async |sim| {
        sim.wait(&[0, 1, 2, 3], floor + 5).await;
        let digest = sim.join(4, 0, floor).await;
        if restart {
            sim.wait(&[4], 48).await;
            sim.crash(4);
            sim.start(4, true).await;
        }
        sim.agree(&[0, 1, 2, 3, 4], 103).await;
        for e in floor as usize / 32..admission {
            assert_eq!(sim.roles(4, e), 1 + usize::from(restart));
        }
        sim.vote(4, admission, 32 * admission as u64 + 7).await;
        let seen = sim.nodes[4].observations.lock();
        assert_eq!(seen.syncs, [(digest, digest)]);
        assert_eq!(seen.boots.len(), 1 + usize::from(restart));
        if restart {
            let (processed, completed) = seen.boots[1];
            assert!((48..63).contains(&processed.unwrap().get()));
            assert!(completed.is_some());
        }
    });
}

#[rstest]
#[test_group("slow")]
#[test_traced("WARN")]
fn state_sync_restart_with_stale_replies(#[values(0, 1)] seed: u64) {
    // Without a new sync request the probe must skip stale replies and advance the floor.
    run(
        seed,
        6,
        vec![
            vec![0, 1, 2, 3],
            vec![1, 2, 3, 4],
            vec![2, 3, 4, 5],
            vec![2, 3, 4, 5],
        ],
        Some(5),
        false,
        async |sim| {
            sim.wait(&[0, 1, 2, 3, 4], 39).await;
            let stale = sim.proof(0, 16).await;
            sim.nodes[5].observations.lock().hold_sync = true;
            let first = sim.join(5, 1, 36).await;
            while sim.nodes[5].observations.lock().held == 0 {
                sim.context.sleep(Duration::from_millis(10)).await;
            }
            sim.crash(5);
            {
                let mut seen = sim.nodes[5].observations.lock();
                assert!(seen.applied.is_empty());
                seen.hold_sync = false;
                seen.reply = Some(stale.encode().into());
                seen.stale = true;
            }

            // Reopening solicits the persisted floor's committee.
            sim.start(5, false).await;
            assert!(
                sim.team
                    .active_state(&sim.names[5])
                    .unwrap()
                    .state_sync_resumed()
            );
            sim.agree(&[0, 1, 2, 3, 4, 5], 102).await;
            assert!(sim.oracle.blocked().await.unwrap().is_empty());
            let second = {
                let seen = sim.nodes[5].observations.lock();
                assert_eq!(seen.boots.len(), 2);
                assert_eq!(seen.syncs.len(), 2);
                assert_eq!(seen.syncs[0], (first, first));
                assert!(seen.swapped.len() >= 2);
                assert!(
                    seen.swapped
                        .iter()
                        .all(|name| sim.committees[1].position(name).is_some())
                );
                let (selected, persisted) = seen.syncs[1];
                assert_eq!(selected, persisted, "the probe selected a stale reply");
                assert_ne!(selected, first);
                selected
            };
            let (height, _) = sim
                .marshal(1)
                .get_info(Identifier::Digest(second))
                .await
                .unwrap();
            assert!(height.get() >= 39);
            sim.proof(1, height.get()).await;
        },
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("WARN")]
fn state_sync_spans_epoch_change(#[values(0, 2)] seed: u64) {
    // The joiner enters both epochs from one pinned floor and votes after admission.
    run(
        seed,
        6,
        vec![
            vec![0, 1, 2, 3],
            vec![1, 2, 3, 4],
            vec![0, 2, 3, 4],
            vec![0, 2, 3, 4],
            vec![2, 3, 4, 5],
        ],
        Some(5),
        false,
        async |sim| {
            sim.wait(&[1, 2, 3, 4], 46).await;
            let sources = (1..=4).map(|i| sim.marshal(i).clone()).collect();
            *sim.nodes[5].wait_for.lock() = sources;
            let digest = sim.join(5, 1, 44).await;
            sim.agree(&[0, 1, 2, 3, 4, 5], 142).await;
            assert_eq!(sim.roles(5, 1), 1);
            assert_eq!(sim.roles(5, 2), 1);
            sim.handoff(5, 2).await;
            sim.vote(5, 4, 142).await;
            let seen = sim.nodes[5].observations.lock();
            assert_eq!(seen.syncs, [(digest, digest)]);
        },
    );
}

#[rstest]
#[case::restart(false)]
#[case::sync(true)]
#[test_group("slow")]
#[test_traced("WARN")]
fn boundary_requires_recovered_vote(#[case] sync: bool, #[values(0, 1)] seed: u64) {
    // Exactly the three survivors, including the returnee, sign the last block.
    let a = vec![0, 1, 2, 3];
    run(
        seed,
        4,
        vec![a.clone(), a.clone(), a],
        sync.then_some(3),
        false,
        async |sim| {
            sim.wait(&[0, 1, 2], 38).await;
            if sync {
                sim.join(3, 0, 34).await;
            } else {
                sim.wait(&[3], 36).await;
                sim.crash(3);
            }
            sim.wait(&[0, 1, 2], 58).await;
            assert!(
                sim.marshal(2)
                    .get_finalization(Height::new(63))
                    .await
                    .is_none()
            );
            sim.crash(2);
            if !sync {
                sim.start(3, false).await;
            }
            sim.agree(&[0, 1, 3], 66).await;
            let expected: BTreeSet<_> = [0, 1, 3].map(|i| sim.names[i].clone()).into();
            for i in [0, 1, 3] {
                let proof = sim.proof(i, 63).await;
                let signers: BTreeSet<_> = proof
                    .certificate
                    .signers()
                    .iter()
                    .map(|s| sim.committees[1].key(s).unwrap().clone())
                    .collect();
                assert_eq!(signers, expected);
                assert!(
                    sim.nodes[i]
                        .observations
                        .lock()
                        .applied
                        .contains(&Height::new(63))
                );
            }
            sim.roles(3, 1);
            assert_eq!(
                sim.nodes[3].observations.lock().boots.len(),
                if sync { 1 } else { 2 }
            );
        },
    );
}

#[rstest]
#[test_group("slow")]
#[test_traced("WARN")]
fn full_rotation_backfills_from_successors(#[values(0, 1)] seed: u64) {
    // With every old signer offline, a successor supplies the missed boundary certified by A.
    let a = vec![0, 1, 2, 3];
    let b = vec![4, 5, 6, 7];
    run(
        seed,
        8,
        vec![a.clone(), a, b.clone(), b.clone(), b],
        None,
        false,
        async |sim| {
            sim.wait(&[4], 45).await;
            assert!(
                sim.marshal(4)
                    .get_finalization(Height::new(63))
                    .await
                    .is_none()
            );
            sim.crash(4);

            // The successors hold the boundary before the old signers depart.
            sim.wait(&[5, 6, 7], 64).await;
            let boundary = sim.block(5, 63).await;
            for i in 0..4 {
                sim.crash(i);
            }
            assert!(
                sim.team
                    .active_names()
                    .iter()
                    .all(|name| sim.committees[2].position(name).is_some())
            );
            {
                let mut seen = sim.nodes[4].observations.lock();
                seen.watch.insert(boundary.digest(), boundary.encode_size());
                seen.archive.insert(63, false);
            }

            // Verify the fetched block against the departed committee alone.
            sim.start(4, false).await;
            sim.agree(&[4, 5, 6, 7], 127).await;
            sim.handoff(4, 2).await;
            let proof = sim.proof(4, 63).await;
            let wrong = Ed::verifier(NAMESPACE, BiMap::from(sim.committees[2].clone()));
            assert!(!proof.verify(&mut TestRng::new(0), &wrong, &Sequential));
            let seen = sim.nodes[4].observations.lock();
            assert!(!seen.archive[&63]);
            assert!(
                seen.fetched
                    .iter()
                    .any(|(peer, digest)| sim.committees[2].position(peer).is_some()
                        && *digest == proof.proposal.payload)
            );
            assert!(seen.syncs.is_empty());
        },
    );
}

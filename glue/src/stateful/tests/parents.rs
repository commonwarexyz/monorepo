//! Parent selection, publication and recovery with a full and a compact QMDB.

use super::*;
use crate::stateful::{
    Mailbox,
    db::{Reader, SnapshotsOf},
};
use commonware_codec::Encode;
use commonware_consensus::simplex::marshal::core::{Mailbox as MarshalMailbox, Processed};
use commonware_cryptography::certificate::mocks::Fixture;
use commonware_runtime::Handle;
use commonware_storage::qmdb::{ProofExt as _, sync::Response};

type Ctx = deterministic::Context;
type Databases = MultiDatabaseSet<Ctx>;
type AppMailbox = Mailbox<Ctx, GatedMultiApp>;

/// Execute and persist one block at a time to get the expected state of each fork.
async fn serial_chain(
    context: &Ctx,
    mut app: GatedMultiApp,
    prefix: &'static str,
    views: [u64; 4],
) -> [MultiBlock; 4] {
    // Each branch starts in its own partitions at genesis.
    let mut databases = Databases::init(
        context.child(prefix),
        multi_qmdb_config(prefix, CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE)),
        None,
    )
    .await
    .unwrap();
    let mut parent = multi_genesis();
    let mut chain = Vec::with_capacity(views.len());

    for view in views {
        // Build on the applied databases with the same input as the actor.
        let round = build_context((parent.context.round.view(), parent.digest()), view);
        let proposed = app
            .propose(
                (context.child("propose"), round),
                ancestry::from_iter([digested(parent)]),
                Databases::new_batches(&databases.readers()).await.unwrap(),
                Input {
                    upstream: (),
                    provider: (),
                },
            )
            .await
            .unwrap()
            .unwrap();

        // Persist the checkpoint before the next block can read it.
        let applied = Box::pin(databases.apply(proposed.merkleized))
            .await
            .unwrap();
        let (next, _, barrier) = applied.finalize().await.unwrap();
        assert!(barrier.durable().await);
        databases = next;
        parent = proposed.block;
        chain.push(parent.clone());
    }
    chain.try_into().unwrap()
}

async fn verify(
    context: &Ctx,
    mailbox: &mut AppMailbox,
    block: &MultiBlock,
    parent: &MultiBlock,
) -> bool {
    mailbox
        .verify(
            (context.child("verify"), block.context.clone()),
            ancestry::from_iter([digested(block.clone()), digested(parent.clone())]),
        )
        .await
}

async fn propose(
    context: &Ctx,
    mailbox: &mut AppMailbox,
    parent: &MultiBlock,
    view: u64,
) -> Option<MultiBlock> {
    let round = build_context((parent.context.round.view(), parent.digest()), view);
    mailbox
        .propose(
            (context.child("propose"), round),
            ancestry::from_iter([digested(parent.clone())]),
            (),
        )
        .await
        .map(|block| block.inner().clone())
}

/// A child is eligible only on its own parent, even when both parents commit to identical state.
///
/// ```text
///             +-- A (view 2) -- proposal (view 4)
/// genesis -- 1
///             +-- B (view 3) -- verification (view 5)
/// ```
#[rstest]
#[case::same_roots(0, 0)]
#[case::different_full(1, 0)]
#[case::different_compact(0, 1)]
#[case::different_both(1, 1)]
fn children_follow_the_finalized_parent(
    #[case] full: u64,
    #[case] compact: u64,
    #[values(true, false)] a_wins: bool,
    #[values(
        BuildStep::Read,
        BuildStep::MerkleizeKeyed,
        BuildStep::MerkleizeCompact,
        BuildStep::Return
    )]
    step: BuildStep,
) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        // Vary the values while keeping both journal ranges fixed.
        let genesis = multi_genesis();
        let mut app = gated_multi_app(genesis.clone());
        app.writes.insert(View::new(2), (0, 0));
        app.writes.insert(View::new(3), (full, compact));
        let [one, a, child_a, next_a] =
            serial_chain(&context, app.clone(), "left", [1, 2, 4, 6]).await;
        let [other, b, child_b, next_b] =
            serial_chain(&context, app.clone(), "right", [1, 3, 5, 6]).await;
        assert_eq!(one, other);
        assert_ne!(a.digest(), b.digest());
        assert_eq!(a.range_a, b.range_a);
        assert_eq!(a.range_b, b.range_b);
        assert_eq!(a.root_a != b.root_a, full != 0);
        assert_eq!(a.root_b != b.root_b, compact != 0);

        // Keep the common ancestor and both parents speculative.
        let build = app.build.clone();
        let processing = app.process_gates.clone();
        let (_marshal, _store, _stateful, mut mailbox, _guards) = start_qmdb_node!(
            context,
            "forks",
            b"_COMMONWARE_GLUE_PARENT_FORKS",
            MultiBlock,
            genesis.clone(),
            NoopMultiMarshalApplication,
            app,
            multi_qmdb_config,
            (NoopQmdbResolver, NoopCompactQmdbResolver),
            None,
        );
        let readers = mailbox.subscribe_databases().await.unwrap();
        assert!(verify(&context, &mut mailbox, &one, &genesis).await);
        assert!(verify(&context, &mut mailbox, &a, &one).await);
        assert!(verify(&context, &mut mailbox, &b, &one).await);

        // Both children must have forked before either parent wins.
        let (parked, resume_build) = build.pause_before(step);
        let (gate, started, resume_verify) = application_gate();
        processing.lock().push_back(gate);
        let mut proposer = mailbox.clone();
        let mut verifier = mailbox.clone();
        let mut proposal = Box::pin(propose(&context, &mut proposer, &a, 4));
        let mut verification = Box::pin(verify(&context, &mut verifier, &child_b, &b));
        assert!(futures::poll!(&mut proposal).is_pending());
        assert!(futures::poll!(&mut verification).is_pending());
        parked.await.unwrap();
        started.await.unwrap();

        // Neither child can be ruled out by its view, even when the later parent wins.
        let (winner, child, next) = if a_wins {
            (&a, &child_a, &next_a)
        } else {
            (&b, &child_b, &next_b)
        };
        finalize_durably(&mut mailbox, &one).await;
        finalize_durably(&mut mailbox, winner).await;
        resume_build.send(()).unwrap();
        resume_verify.send(()).unwrap();
        assert_eq!(proposal.await.as_ref(), a_wins.then_some(&child_a));
        assert_eq!(verification.await, !a_wins);

        // Storage can only detect a conflict in a database the proposal still needs.
        let conflict = match step {
            BuildStep::Read | BuildStep::MerkleizeKeyed => {
                a.root_a != b.root_a || a.root_b != b.root_b
            }
            BuildStep::MerkleizeCompact => a.root_b != b.root_b,
            BuildStep::Return => false,
        };
        assert_eq!(build.stale.load(Ordering::SeqCst), !a_wins && conflict);

        // The winning child's cached state must support its own successor.
        finalize_durably(&mut mailbox, child).await;
        assert_eq!(
            propose(&context, &mut mailbox, child, 6).await.as_ref(),
            Some(next)
        );
        finalize_durably(&mut mailbox, next).await;
        assert_eq!(build.reconstructions.load(Ordering::SeqCst), 0);
        assert_eq!(
            committed_multi_targets(&readers).await,
            <MultiApp as Application<Ctx>>::sync_targets(next)
        );
    });
}

/// Each root and range must match execution before a candidate can enter the cache.
#[test]
fn verification_checks_both_databases() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        // A prior checkpoint supplies well-formed but incorrect values for each field.
        let (genesis, blocks) = build_multi_chain(&context, 2).await;
        let (parent, child) = (&blocks[0], &blocks[1]);
        let app = gated_multi_app(genesis.clone());
        let (_marshal, _store, _stateful, mut mailbox, _guards) = start_qmdb_node!(
            context,
            "commitments",
            b"_COMMONWARE_GLUE_CHILD_COMMITMENTS",
            MultiBlock,
            genesis,
            NoopMultiMarshalApplication,
            app,
            multi_qmdb_config,
            (NoopQmdbResolver, NoopCompactQmdbResolver),
            None,
        );
        finalize_durably(&mut mailbox, parent).await;

        // Change one commitment at a time, then verify the unmodified child.
        for wrong in [
            MultiBlock {
                root_a: parent.root_a,
                ..child.clone()
            },
            MultiBlock {
                root_b: parent.root_b,
                ..child.clone()
            },
            MultiBlock {
                range_a: parent.range_a.clone(),
                ..child.clone()
            },
            MultiBlock {
                range_b: parent.range_b.clone(),
                ..child.clone()
            },
        ] {
            assert_ne!(wrong.digest(), child.digest());
            assert!(!verify(&context, &mut mailbox, &wrong, parent).await);
        }
        assert!(verify(&context, &mut mailbox, child, parent).await);
    });
}

type Marshal = MarshalMailbox<mocks::TestScheme, Standard<MultiBlock>>;
type Snapshots = SnapshotsOf<Databases, Ctx>;

/// Check the proof a peer receives for the last commit in each database.
async fn check_snapshot(snapshots: &Snapshots, block: &MultiBlock) {
    async fn check<S>(source: &S, size: mmr::Location, root: sha256::Digest)
    where
        S: QmdbSource<Family = mmr::Family, Digest = sha256::Digest, Op: Encode>,
    {
        let start = size - 1;
        let (response, _) = source
            .serve(Request::Boundary { size, start })
            .await
            .unwrap();
        let Response::Boundary {
            proof,
            op,
            pinned_nodes,
        } = response
        else {
            panic!("expected a boundary proof");
        };
        assert_eq!(proof.leaves, size);
        assert!(proof.verify_with_pinned_nodes::<Sha256, _>(start, [&op], &pinned_nodes, &root));
    }

    check(&snapshots.0, block.range_a.end(), block.root_a).await;
    check(&snapshots.1, block.range_b.end(), block.root_b).await;
}

/// A newer snapshot can still prove the previous commit. Check that neither member
/// can serve the parent yet.
async fn check_before_parent(snapshots: &Snapshots, previous: &MultiBlock, parent: &MultiBlock) {
    check_snapshot(snapshots, previous).await;
    let boundary = |size| Request::Boundary {
        size,
        start: size - 1,
    };
    assert!(
        snapshots
            .0
            .serve(boundary(parent.range_a.end()))
            .await
            .is_err()
    );
    assert!(
        snapshots
            .1
            .serve(boundary(parent.range_b.end()))
            .await
            .is_err()
    );
}

/// Model a single storage call that keeps its guard until the runtime crashes.
async fn hold_read<T: Send + Sync + 'static>(context: &Ctx, reader: Reader<T>) -> Handle<()> {
    let (started, held) = oneshot::channel();
    let task = context.child("held_read").spawn(move |_| async move {
        let _guard = reader.read().await.unwrap();
        started.send(()).unwrap();
        std::future::pending().await
    });
    held.await.unwrap();
    task
}

async fn deliver(marshal: &mut Marshal, fixture: &Fixture<mocks::TestScheme>, block: &MultiBlock) {
    assert!(
        marshal
            .verified(block.context.round, digested(block.clone()))
            .await
    );
    assert!(
        marshal
            .report(Activity::Finalization(fixtures::finalization(
                fixture,
                block.context.round.view().get(),
                block.digest(),
            )))
            .accepted()
    );
}

async fn wait_processed(marshal: &Marshal, block: &MultiBlock) {
    loop {
        if let Some((processed, anchor)) = marshal.get_anchor().await {
            if processed == Processed::Block(block.height) {
                assert_eq!(anchor.inner(), block);
                return;
            }
            assert!(processed.height() < block.height);
        }
        reschedule().await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    FullApplied,
    CompactApplied,
    Published,
    Acknowledged,
}

/// Readers see both members at one height. Recovery follows Marshal's durable position.
///
/// ```text
///                       full   compact   published   processed
/// only full applied       2       1          1           1
/// only compact applied    1       2          1           1
/// finalized hook held     2       2          2           1
/// acknowledged            2       2          2           2
/// ```
#[rstest]
#[case::full_first(Cut::FullApplied)]
#[case::compact_first(Cut::CompactApplied)]
#[case::before_ack(Cut::Published)]
#[case::after_ack(Cut::Acknowledged)]
fn recover_parent_during_child_build(#[case] cut: Cut) {
    let runner = deterministic::Runner::timed(Duration::from_secs(20));
    let ((genesis, blocks, fixture), checkpoint) = runner.start_and_recover(|context| async move {
        // Use the same chain and signing keys on both boots.
        let (genesis, blocks) = build_multi_chain(&context, 4).await;
        let (one, parent) = (&blocks[0], &blocks[1]);
        let mut signing_context = context.child("signing");
        let fixture = scheme_mocks::fixture(
            &mut signing_context,
            b"_COMMONWARE_GLUE_PARENT_RECOVERY",
            1,
        );
        let app = gated_multi_app(genesis.clone());
        let build = app.build.clone();
        let hook = app.finalize_gate.clone();
        let (_actor, mut marshal, _stateful, mut mailbox, (_resolver, snapshots)) =
            start_qmdb_node!(
                @start context, "recover-parent", fixture, MultiBlock, genesis.clone(),
                std::convert::identity, app, multi_qmdb_config,
                (NoopQmdbResolver, NoopCompactQmdbResolver), None,
            );
        let readers = mailbox.subscribe_databases().await.unwrap();
        wait_processed(&marshal, &genesis).await;
        deliver(&mut marshal, &fixture, one).await;
        wait_processed(&marshal, one).await;

        // Park the child after reading from its cached parent.
        assert!(verify(&context, &mut mailbox, parent, one).await);
        let (parked, resume_build) = build.pause_before(BuildStep::Read);
        let mut proposal = Box::pin(propose(&context, &mut mailbox, parent, 3));
        assert!(futures::poll!(&mut proposal).is_pending());
        parked.await.unwrap();

        // A read delays one apply. The finalized hook delays acknowledgement after publication.
        let (gate, reached, release_hook) = application_gate();
        let _held_read = match cut {
            Cut::FullApplied => Some(hold_read(&context, readers.1.clone()).await),
            Cut::CompactApplied => Some(hold_read(&context, readers.0.clone()).await),
            Cut::Published => {
                hook.lock().replace(gate);
                None
            }
            Cut::Acknowledged => None,
        };

        // Wait for the selected write or publication before crashing the runtime.
        let before = snapshots.latest().unwrap();
        deliver(&mut marshal, &fixture, parent).await;
        match cut {
            Cut::FullApplied | Cut::CompactApplied => {
                let target = <MultiApp as Application<Ctx>>::sync_targets(parent);
                loop {
                    let applied = if cut == Cut::FullApplied {
                        ManagedDb::sync_target(&*readers.0.read().await.unwrap()) == target.0
                    } else {
                        ManagedDb::sync_target(&*readers.1.read().await.unwrap()) == target.1
                    };
                    if applied {
                        break;
                    }
                    reschedule().await;
                }
                check_before_parent(&snapshots.latest().unwrap(), one, parent).await;
            }
            Cut::Published => {
                reached.await.unwrap();
                check_snapshot(&snapshots.latest().unwrap(), parent).await;
                assert!(!release_hook.is_closed());
            }
            Cut::Acknowledged => wait_processed(&marshal, parent).await,
        }

        // The snapshot acquired before apply must still describe the preceding block.
        check_before_parent(&before, one, parent).await;
        let saved = if cut == Cut::Acknowledged { parent } else { one };
        assert_eq!(marshal.get_processed().await, Some(Processed::Block(saved.height)));
        assert!(futures::poll!(&mut proposal).is_pending());
        assert!(!resume_build.is_closed());
        drop(proposal);
        (genesis, blocks, fixture)
    });

    deterministic::Runner::from(checkpoint).start(|context| async move {
        // Pause redelivery before execution so replay cannot hide an incorrect recovery.
        let [one, parent, child, next] = blocks.as_slice() else { unreachable!() };
        let app = gated_multi_app(genesis.clone());
        let build = app.build.clone();
        let replay = cut != Cut::Acknowledged;
        let (gate, reconstructing, resume) = application_gate();
        if replay {
            app.process_gates.lock().push_back(gate);
        }
        let (_actor, mut marshal, _stateful, mut mailbox, (_resolver, snapshots)) =
            start_qmdb_node!(
                @start context, "recover-parent", fixture, MultiBlock, genesis,
                std::convert::identity, app, multi_qmdb_config,
                (NoopQmdbResolver, NoopCompactQmdbResolver), None,
            );

        // Only the unacknowledged parent needs to be reconstructed.
        if replay {
            reconstructing.await.unwrap();
            wait_processed(&marshal, one).await;
            check_before_parent(&snapshots.latest().unwrap(), one, parent).await;
            resume.send(()).unwrap();
        }
        let readers = mailbox.subscribe_databases().await.unwrap();
        wait_processed(&marshal, parent).await;
        check_snapshot(&snapshots.latest().unwrap(), parent).await;
        assert_eq!(build.reconstructions.load(Ordering::SeqCst), usize::from(replay));

        // Building on the recovered parent must reproduce two successive blocks.
        for (base, expected) in [(parent, child), (child, next)] {
            let view = expected.context.round.view().get();
            let built = propose(&context, &mut mailbox, base, view).await.unwrap();
            assert_eq!(&built, expected);
            deliver(&mut marshal, &fixture, &built).await;
            wait_processed(&marshal, expected).await;
        }
        assert_eq!(committed_multi_targets(&readers).await,
            <MultiApp as Application<Ctx>>::sync_targets(next));
    });
}

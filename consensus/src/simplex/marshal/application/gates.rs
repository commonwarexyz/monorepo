use crate::{simplex::marshal::core::durability::Durable as _, types::Round};
use commonware_cryptography::Digest;
use commonware_macros::select;
use commonware_runtime::Handle;
use commonware_utils::{
    channel::{fallible::OneshotExt, oneshot},
    sync::Mutex,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tracing::debug;

/// A proposal staged for its relay broadcast.
pub(crate) struct Staged<B> {
    /// The block, shared with the relay send and the eventual persist.
    pub(crate) block: B,
    /// Delivers the durable-sync handle once marshal persists the block.
    pub(crate) ack: oneshot::Sender<Handle<()>>,
}

/// Result of an in-flight certification gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateOutcome {
    /// The gate produced a verdict that applies to the notarized proposal.
    Ready(bool),
    /// The gate's result does not apply to the notarized proposal.
    Recover,
}

/// A coded verifier that has checked the proposal context can store the candidate
/// as soon as reconstruction finishes. Staged proposals and boundary re-proposals
/// must wait for their own checks.
struct Gate {
    task: oneshot::Receiver<GateOutcome>,
    store_on_delivery: bool,
}

/// The registries behind [`Gates`], sharing one lock. They are ordered by round so that
/// pruning releases entries, and wakes the tasks parked on them, in a deterministic order.
struct Inner<D: Digest, B> {
    /// In-flight certification gate tasks, consumed by certification.
    certifications: BTreeMap<(Round, D), Gate>,
    /// Proposals staged for their relay broadcast, consumed by the lock-in
    /// broadcast (or by certification when it arrives first).
    proposals: BTreeMap<(Round, D), Staged<B>>,
    /// Proposals that must not be sent again. A sent proposal stays marked after its staged
    /// entry is taken, so a block staged again for its round is not sent a second time.
    sent: BTreeSet<(Round, D)>,
    /// The highest round used to prune these gates.
    ///
    /// Pruning discards the sent marks at or below it, and the same block can be staged again
    /// for its round afterwards, for example by a build that completes late. A block staged at
    /// or below this cutoff is marked sent, so such a block cannot go out twice.
    decided: Option<Round>,
    /// The local proposal locked in at the highest round above the decided cutoff.
    latest: Option<(Round, D, B)>,
}

/// A shared, thread-safe registry of in-flight certification gate tasks and
/// staged proposals.
///
/// Each entry is keyed by `(Round, D)` where `D` is a commitment or digest
/// identifying the block. The gate task's [`oneshot::Receiver`] is consumed by
/// certification. [`GateOutcome::Ready`] carries a verdict that applies to the
/// notarized proposal. [`GateOutcome::Recover`] means the completed work does
/// not apply, so certification must use its recovery path. A dropped sender
/// also triggers recovery because the task did not complete.
/// Storage sync failures are fatal to the local marshal state and must panic
/// before resolving the task.
///
/// Tasks are inserted when a block enters proposal or verification handling and
/// taken (consumed) when certification is ready to act on the result. A staged
/// proposal holds the block itself until consensus locks it in with a propose
/// broadcast via [`crate::Relay::broadcast`] (or certification demands
/// durability first), keeping marshal's mailbox free of any propose-time
/// handshake.
///
/// The lock-in broadcast keeps the selected block in [`latest`](Self::latest) so the next
/// proposal can build on it while marshal is still storing it.
///
/// [`claim_with`](Self::claim_with) drops sibling gates when `unique_notarization_per_view` is
/// true, and [`retain_after`](Self::retain_after) drops a gate once consensus finalizes its
/// round or a later one.
#[derive(Clone)]
pub(crate) struct Gates<D: Digest, B> {
    inner: Arc<Mutex<Inner<D, B>>>,
}

impl<D: Digest, B: Clone> Default for Gates<D, B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: Digest, B: Clone> Gates<D, B> {
    /// Creates an empty registry.
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                certifications: BTreeMap::new(),
                proposals: BTreeMap::new(),
                sent: BTreeSet::new(),
                decided: None,
                latest: None,
            })),
        }
    }

    /// Registers a certification gate task for the block identified by `(round, digest)`.
    pub(crate) fn insert(&self, round: Round, digest: D, task: oneshot::Receiver<GateOutcome>) {
        self.inner.lock().certifications.insert(
            (round, digest),
            Gate {
                task,
                store_on_delivery: false,
            },
        );
    }

    /// Registers a verification that can store the candidate as soon as the block arrives.
    pub(crate) fn insert_verification(
        &self,
        round: Round,
        digest: D,
        task: oneshot::Receiver<GateOutcome>,
    ) {
        self.inner.lock().certifications.insert(
            (round, digest),
            Gate {
                task,
                store_on_delivery: true,
            },
        );
    }

    /// Only an exact match can share a write. The leader may have equivocated.
    pub(crate) fn store_on_delivery(&self, round: Round, digest: D) -> bool {
        self.inner
            .lock()
            .certifications
            .get(&(round, digest))
            .is_some_and(|gate| gate.store_on_delivery)
    }

    /// Removes and returns the certification gate task for `(round, digest)`, if present.
    #[cfg(test)]
    pub(crate) fn take(&self, round: Round, digest: D) -> Option<oneshot::Receiver<GateOutcome>> {
        self.inner
            .lock()
            .certifications
            .remove(&(round, digest))
            .map(|gate| gate.task)
    }

    /// Takes the staged block and ack for `(round, digest)` at lock-in. The block becomes
    /// the cached parent if its round is above the decided cutoff and at least as high as
    /// the cached round.
    ///
    /// The flag tells the relay to skip sending a block already sent or staged at or below
    /// the cutoff. Taking the proposal marks `(round, digest)` as sent.
    ///
    /// Lock-in and [`claim_with`](Self::claim_with) consume the same entry. In Simplex the leader
    /// locks in its proposal before publishing the vote peers need to notarize it, so
    /// certification follows lock-in.
    pub(crate) fn take_staged(&self, round: Round, digest: D) -> Option<(Staged<B>, bool)> {
        let mut inner = self.inner.lock();
        let staged = inner.proposals.remove(&(round, digest))?;

        // Consensus locks in the parent before requesting its child. An abandoned prepare
        // can finish staging later in the same round.
        if inner.decided.is_none_or(|decided| round > decided)
            && inner
                .latest
                .as_ref()
                .is_none_or(|(latest, _, _)| round >= *latest)
        {
            inner.latest = Some((round, digest, staged.block.clone()));
        }

        // The mark outlives the entry: a build that completes late or an epoch boundary
        // re-proposal can stage the same block for this round again after the lock-in or
        // certification consumed the entry, and it must not go out a second time.
        let sent = !inner.sent.insert((round, digest));
        Some((staged, sent))
    }

    /// Returns the staged proposal for `(round, digest)` for a send that does not
    /// persist it, and marks it sent so the lock-in broadcast only persists it.
    ///
    /// Returns `None` when no proposal is staged, the proposal was already sent, or it was
    /// staged at or below the decided cutoff, so each block goes out at most once for its round.
    ///
    /// The entry stays staged: a held candidate may still be abandoned, so it is stored only by the
    /// lock-in broadcast or by certification.
    pub(crate) fn send_staged(&self, round: Round, digest: D) -> Option<B> {
        let mut inner = self.inner.lock();
        let block = inner.proposals.get(&(round, digest))?.block.clone();
        inner.sent.insert((round, digest)).then_some(block)
    }

    /// Returns the latest locked-in proposal if `digest` identifies it.
    ///
    /// The digest binds the block's contents, so this is the block marshal would deliver for
    /// the same digest.
    pub(crate) fn latest(&self, digest: D) -> Option<B> {
        let inner = self.inner.lock();
        let (_, latest, block) = inner.latest.as_ref()?;
        (*latest == digest).then(|| block.clone())
    }

    /// Removes and returns the certification gate task for `(round, digest)`, if present, and
    /// hands the staged proposal it waits on to `persist` without broadcasting it.
    ///
    /// A staged proposal that was never locked in by a propose broadcast cannot
    /// resolve its certification gate. Certification demands durability, so
    /// `persist` stores the block and delivers the durable-sync handle through the
    /// staged ack. Nothing is persisted when no proposal is staged (the lock-in
    /// broadcast already took it).
    ///
    /// A stage of the same block can run concurrently with certification, for example from a
    /// prepare build that completed as consensus abandoned it. The gate and the staged
    /// proposal are therefore removed under one lock, so the returned gate waits on an ack
    /// that `persist` receives here or that the lock-in broadcast already took. A later stage
    /// of the same block only leaves entries that pruning discards.
    ///
    /// When `unique_notarization_per_view` is true (consensus permits at most one notarized
    /// block per view), gates registered for other blocks of `round` are dropped immediately so
    /// their tasks can stop. When `unique_notarization_per_view` is false (consensus can
    /// notarize and certify multiple payloads in one view), sibling gates remain until claimed
    /// or pruned by [`retain_after`](Self::retain_after).
    pub(crate) fn claim_with(
        &self,
        round: Round,
        digest: D,
        unique_notarization_per_view: bool,
        persist: impl FnOnce(B, oneshot::Sender<Handle<()>>),
    ) -> Option<oneshot::Receiver<GateOutcome>> {
        let (gate, staged) = {
            let mut inner = self.inner.lock();

            // Certification consumes the staged entry but is not a send, so the block's sent
            // mark, if any, stays for a later stage of the same block.
            let claimed = (
                inner
                    .certifications
                    .remove(&(round, digest))
                    .map(|gate| gate.task),
                inner.proposals.remove(&(round, digest)),
            );

            if unique_notarization_per_view {
                // No certification can claim the round's other gates.
                inner
                    .certifications
                    .retain(|(gate_round, _), _| *gate_round != round);
            }
            claimed
        };
        if let Some(Staged { block, ack }) = staged {
            persist(block, ack);
        }
        gate
    }

    /// Discards all entries, sent marks, and the cached parent whose round is at or
    /// before `finalized_round` and raises the decided cutoff to it.
    ///
    /// A discarded staged proposal drops its ack, which abandons the propose
    /// durability handshake for that (already decided) round.
    pub(crate) fn retain_after(&self, finalized_round: Round) {
        let mut inner = self.inner.lock();
        inner.decided = inner.decided.max(Some(finalized_round));
        inner
            .certifications
            .retain(|(round, _), _| *round > finalized_round);
        inner
            .proposals
            .retain(|(round, _), _| *round > finalized_round);
        inner.sent.retain(|(round, _)| *round > finalized_round);
        inner
            .latest
            .take_if(|(round, _, _)| *round <= finalized_round);
    }

    /// Stages `block` for its relay broadcast and completes the propose
    /// durability handshake for `(round, digest)`.
    ///
    /// Registers a certification gate and the staged block, publishes `digest` to
    /// consensus through `publish`, then awaits the durable-sync handle so
    /// [`certify`](crate::CertifiableAutomaton::certify) can require durability
    /// before the finalize vote. Both registrations happen before `digest` is
    /// published so the relay broadcast and `certify` always find them.
    ///
    /// The handle arrives once marshal persists the staged block, which happens
    /// when consensus locks it in with a propose broadcast, or at certification
    /// if that arrives first, so this await can outlive the round. A real
    /// sync failure panics here (the fatal policy, annotated with `name`). A
    /// dropped ack means the marshal actor is gone, the staged entry was pruned
    /// without ever being taken, or the same block was staged again for the
    /// round. The first two leave the gate unresolved, so `certify` falls back
    /// to its recovery fetch. Staging again also replaces the gate, so `certify`
    /// awaits the later stage's gate instead.
    pub(crate) async fn stage(
        &self,
        round: Round,
        digest: D,
        block: B,
        publish: impl FnOnce(D),
        name: &'static str,
    ) {
        let (durable_tx, durable_rx) = oneshot::channel();
        let (ack, persist) = oneshot::channel();
        {
            let mut inner = self.inner.lock();
            inner.certifications.insert(
                (round, digest),
                Gate {
                    task: durable_rx,
                    store_on_delivery: false,
                },
            );

            // Pruning discarded the sent marks at or below the decided cutoff, so a block
            // staged there is marked sent and cannot go out a second time.
            if inner.decided.is_some_and(|decided| round <= decided) {
                inner.sent.insert((round, digest));
            }
            inner
                .proposals
                .insert((round, digest), Staged { block, ack });
        }
        publish(digest);
        let Ok(handle) = persist.await else {
            return;
        };
        if !handle.durable(round, name).await {
            return;
        }
        durable_tx.send_lossy(GateOutcome::Ready(true));
        debug!(?round, ?digest, name, "block durable");
    }
}

/// Resolves a deferred verification's certification gate from the joined `(verdict, durable)`
/// result of running application verification concurrently with the candidate store.
///
/// `verdict` is the application validity (`None` when verification stopped early). A false verdict
/// is a live rejection that needs no durability. A true verdict requires the store to be durable;
/// `durable` is false only when the marshal actor is gone at shutdown (a real sync failure panics
/// at its source), so a true-but-not-durable result abandons the gate. Returns the verdict to
/// publish, or `None` to leave the gate unresolved.
pub(crate) const fn resolve(verdict: Option<bool>, durable: bool) -> Option<bool> {
    match verdict {
        Some(true) if !durable => None,
        other => other,
    }
}

/// Forwards `input` while `output` still has a receiver.
///
/// If the output receiver closes first, the input operation is canceled.
pub(crate) async fn forward<T, U>(
    mut output: oneshot::Sender<T>,
    input: oneshot::Receiver<U>,
    map: impl FnOnce(U) -> Option<T>,
) {
    let result = select! {
        _ = output.closed() => return,
        result = input => result,
    };
    if let Ok(value) = result
        && let Some(value) = map(value)
    {
        output.send_lossy(value);
    }
}

/// Drives a certification gate `task` to a certify verdict, recovering through `fallback` when the
/// gate cannot speak for the notarized proposal.
///
/// A ready verdict is published on `tx`. [`GateOutcome::Recover`] or a dropped sender triggers
/// `fallback`, whose receiver is awaited and published instead. A consensus-dropped receiver
/// (`tx.closed()`) abandons the work.
pub(crate) async fn drive<D, F>(
    mut tx: oneshot::Sender<bool>,
    task: oneshot::Receiver<GateOutcome>,
    round: Round,
    digest: D,
    fallback: F,
) where
    D: Digest,
    F: FnOnce() -> oneshot::Receiver<bool>,
{
    let result = select! {
        _ = tx.closed() => {
            debug!(
                reason = "consensus dropped receiver",
                "skipping certification"
            );
            return;
        },
        result = task => result,
    };
    match result {
        Ok(GateOutcome::Ready(result)) => {
            tx.send_lossy(result);
        }
        Ok(GateOutcome::Recover) | Err(_) => {
            debug!(
                ?round,
                ?digest,
                "certification gate requires recovery, falling back to embedded context"
            );
            let fallback = fallback();
            let result = select! {
                _ = tx.closed() => {
                    debug!(
                        reason = "consensus dropped receiver",
                        "skipping certification"
                    );
                    return;
                },
                result = fallback => result,
            };
            if let Ok(result) = result {
                tx.send_lossy(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Epoch, View};
    use commonware_cryptography::{Hasher, Sha256, sha256::Digest as Sha256Digest};
    use commonware_runtime::{Runner, Spawner, Supervisor, deterministic};
    use futures::FutureExt as _;
    use rstest::rstest;

    type D = Sha256Digest;
    type TestGates = Gates<D, u64>;

    fn round(view: u64) -> Round {
        Round::new(Epoch::zero(), View::new(view))
    }

    /// Pruning releases entries, and wakes the tasks parked on them, in round order, so runs
    /// with the same seed stay repeatable.
    #[test]
    fn test_retain_after_releases_in_deterministic_order() {
        fn run(seed: u64) -> String {
            deterministic::Runner::seeded(seed).start(|context| async move {
                let gates = TestGates::new();
                let digest = Sha256::hash(&[b"candidate"]);
                let mut tasks = Vec::new();
                for view in 1..=16 {
                    let (tx, rx) = oneshot::channel();
                    let gates = gates.clone();
                    tasks.push(context.child("stage").spawn(move |_| async move {
                        gates
                            .stage(
                                round(view),
                                digest,
                                view,
                                |digest| {
                                    tx.send_lossy(digest);
                                },
                                "test",
                            )
                            .await;
                    }));
                    rx.await.expect("digest published");
                }

                // Every stage task is parked on its ack, and pruning drops the acks together.
                gates.retain_after(round(16));
                for task in tasks {
                    task.await.expect("stage task completes");
                }
                context.auditor().state()
            })
        }

        for seed in 0..8 {
            assert_eq!(run(seed), run(seed), "seed {seed}");
        }
    }

    fn pending_task() -> oneshot::Receiver<GateOutcome> {
        let (_tx, rx) = oneshot::channel();
        rx
    }

    fn no_fallback() -> oneshot::Receiver<bool> {
        unreachable!("certification must not fall back")
    }

    #[test]
    fn test_insert_and_take_returns_task() {
        let tasks = TestGates::new();
        let digest = Sha256::hash(&[b"block"]);
        tasks.insert(round(1), digest, pending_task());

        assert!(tasks.take(round(1), digest).is_some());
        assert!(
            tasks.take(round(1), digest).is_none(),
            "taking twice should yield None"
        );
    }

    #[test]
    fn test_only_the_matching_verification_can_share_a_write() {
        // The same block may be proposed again in another round.
        let gates = TestGates::new();
        let digest = Sha256::hash(&[b"block"]);
        let (_tx, rx) = oneshot::channel();
        gates.insert_verification(round(1), digest, rx);
        assert!(gates.store_on_delivery(round(1), digest));
        assert!(!gates.store_on_delivery(round(2), digest));
        assert!(!gates.store_on_delivery(Round::new(Epoch::new(1), View::new(1)), digest));

        // A boundary re-proposal still needs its own check.
        gates.insert(round(1), digest, pending_task());
        assert!(!gates.store_on_delivery(round(1), digest));
    }

    #[test]
    fn test_take_absent_key_is_none() {
        let tasks = TestGates::new();
        assert!(tasks.take(round(1), Sha256::hash(&[b"missing"])).is_none());
    }

    #[test]
    fn test_take_distinguishes_rounds_and_digests() {
        let tasks = TestGates::new();
        let digest_a = Sha256::hash(&[b"a"]);
        let digest_b = Sha256::hash(&[b"b"]);
        tasks.insert(round(1), digest_a, pending_task());
        tasks.insert(round(2), digest_a, pending_task());
        tasks.insert(round(1), digest_b, pending_task());

        assert!(tasks.take(round(1), digest_a).is_some());
        assert!(tasks.take(round(2), digest_a).is_some());
        assert!(tasks.take(round(1), digest_b).is_some());
    }

    #[test]
    fn test_retain_after_drops_at_and_below_boundary() {
        let tasks = TestGates::new();
        let digest = Sha256::hash(&[b"block"]);
        tasks.insert(round(1), digest, pending_task());
        tasks.insert(round(2), digest, pending_task());
        tasks.insert(round(3), digest, pending_task());

        tasks.retain_after(round(2));

        assert!(
            tasks.take(round(1), digest).is_none(),
            "tasks strictly below boundary should be dropped"
        );
        assert!(
            tasks.take(round(2), digest).is_none(),
            "tasks at boundary should be dropped"
        );
        assert!(
            tasks.take(round(3), digest).is_some(),
            "tasks strictly above boundary should be retained"
        );
    }

    #[test]
    fn test_retain_after_spans_epochs() {
        let tasks = TestGates::new();
        let digest = Sha256::hash(&[b"block"]);
        let early = Round::new(Epoch::zero(), View::new(100));
        let late = Round::new(Epoch::new(1), View::zero());
        tasks.insert(early, digest, pending_task());
        tasks.insert(late, digest, pending_task());

        tasks.retain_after(early);

        assert!(
            tasks.take(early, digest).is_none(),
            "task at boundary must be dropped"
        );
        assert!(
            tasks.take(late, digest).is_some(),
            "task in later epoch must outlive an earlier boundary"
        );
    }

    #[test]
    fn test_retain_after_empty_map_is_noop() {
        let tasks = TestGates::new();
        tasks.retain_after(round(5));
        assert!(tasks.take(round(5), Sha256::hash(&[b"x"])).is_none());
    }

    #[test]
    fn test_default_matches_new() {
        let default = <TestGates as Default>::default();
        let digest = Sha256::hash(&[b"block"]);
        default.insert(round(1), digest, pending_task());
        assert!(default.take(round(1), digest).is_some());
    }

    #[test]
    fn test_resolve() {
        // Verification stopped early: nothing to publish regardless of durability.
        assert_eq!(resolve(None, true), None);
        assert_eq!(resolve(None, false), None);
        // A false app verdict is a live rejection that needs no durability.
        assert_eq!(resolve(Some(false), false), Some(false));
        assert_eq!(resolve(Some(false), true), Some(false));
        // A true verdict publishes only once the store is durable.
        assert_eq!(resolve(Some(true), true), Some(true));
        assert_eq!(resolve(Some(true), false), None);
    }

    #[test]
    fn test_forward_cancels_input_when_output_closes() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            let (input_tx, input_rx) = oneshot::channel::<bool>();
            let (output_tx, output_rx) = oneshot::channel::<bool>();
            drop(output_rx);

            forward(output_tx, input_rx, Some).await;

            assert!(input_tx.is_closed());
        });
    }

    #[test]
    fn test_forward_cancels_in_flight_input_when_output_closes() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (input_tx, input_rx) = oneshot::channel::<bool>();
            let (output_tx, output_rx) = oneshot::channel::<bool>();
            let (started_tx, started_rx) = oneshot::channel();
            let forwarder = context.child("forwarder").spawn(|_| async move {
                started_tx.send_lossy(());
                forward(output_tx, input_rx, Some).await;
            });

            started_rx.await.expect("forwarder should start");
            assert!(!input_tx.is_closed());
            drop(output_rx);
            forwarder.await.expect("forwarder should stop");
            assert!(input_tx.is_closed());
        });
    }

    #[test]
    fn test_drive_adopts_ready_verdict_without_fallback() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            for verdict in [true, false] {
                let digest = Sha256::hash(&[b"block"]);
                let (task_tx, task_rx) = oneshot::channel();
                let (tx, rx) = oneshot::channel();
                task_tx.send_lossy(GateOutcome::Ready(verdict));
                drive(tx, task_rx, round(1), digest, no_fallback).await;
                assert_eq!(rx.await.expect("verdict published"), verdict);
            }
        });
    }

    #[test]
    fn test_drive_recover_publishes_fallback_verdict() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            let digest = Sha256::hash(&[b"block"]);
            let (task_tx, task_rx) = oneshot::channel();
            let (tx, rx) = oneshot::channel();
            task_tx.send_lossy(GateOutcome::Recover);
            let (fallback_tx, fallback_rx) = oneshot::channel();
            fallback_tx.send_lossy(true);
            drive(tx, task_rx, round(1), digest, || fallback_rx).await;
            assert!(rx.await.expect("fallback verdict published"));
        });
    }

    #[test]
    fn test_drive_dropped_sender_publishes_fallback_verdict() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            let digest = Sha256::hash(&[b"block"]);
            let (task_tx, task_rx) = oneshot::channel();
            let (tx, rx) = oneshot::channel();
            drop(task_tx);
            let (fallback_tx, fallback_rx) = oneshot::channel();
            fallback_tx.send_lossy(false);
            drive(tx, task_rx, round(1), digest, || fallback_rx).await;
            assert!(!rx.await.expect("fallback verdict published"));
        });
    }

    #[test]
    fn test_drive_abandons_when_consensus_receiver_dropped() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            let digest = Sha256::hash(&[b"block"]);
            let (_task_tx, task_rx) = oneshot::channel();
            let (tx, rx) = oneshot::channel();
            drop(rx);
            drive(tx, task_rx, round(1), digest, no_fallback).await;
        });
    }

    #[test]
    fn test_stage_handshake() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let gates = TestGates::new();
            let digest = Sha256::hash(&[b"block"]);
            let (tx, rx) = oneshot::channel();

            context.spawn({
                let gates = gates.clone();
                move |_| async move {
                    gates
                        .stage(
                            round(1),
                            digest,
                            7,
                            |digest| {
                                tx.send_lossy(digest);
                            },
                            "test",
                        )
                        .await;
                }
            });

            // The digest is published only after the gate and staged block are registered.
            assert_eq!(rx.await.expect("digest published"), digest);
            assert!(!gates.store_on_delivery(round(1), digest));
            let gate = gates.take(round(1), digest).expect("gate registered");
            let (Staged { block, ack }, sent) =
                gates.take_staged(round(1), digest).expect("block staged");
            assert_eq!(block, 7);
            assert!(!sent, "a staged block starts unsent");
            assert!(
                gates.take_staged(round(1), digest).is_none(),
                "taking twice should yield None"
            );

            // Delivering a durable handle resolves the gate.
            ack.send_lossy(Handle::ready(Ok(())));
            assert_eq!(gate.await.expect("gate resolved"), GateOutcome::Ready(true));
        });
    }

    /// Certification claims a gate together with the staged proposal it waits on. Staging the
    /// same block again while the claimed proposal is persisted must not leave the claimed gate
    /// waiting on the later stage's ack, which nothing persists.
    #[test]
    fn test_claim_takes_gate_with_staged_proposal() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let gates = TestGates::new();
            let digest = Sha256::hash(&[b"block"]);
            let (tx, rx) = oneshot::channel();
            let stage = context.child("stage").spawn({
                let gates = gates.clone();
                move |_| async move {
                    gates
                        .stage(
                            round(1),
                            digest,
                            7,
                            |digest| {
                                tx.send_lossy(digest);
                            },
                            "test",
                        )
                        .await;
                }
            });
            assert_eq!(rx.await.expect("digest published"), digest);

            // The second stage registers while the claimed proposal is persisted and then
            // stays pending, so only the first stage can resolve a gate.
            let mut restage = Box::pin(gates.stage(round(1), digest, 7, |_| {}, "test"));
            let gate = gates
                .claim_with(round(1), digest, true, |block, ack| {
                    assert_eq!(block, 7);
                    assert!((&mut restage).now_or_never().is_none());
                    ack.send_lossy(Handle::ready(Ok(())));
                })
                .expect("gate registered");

            // The first stage finishes once its proposal is durable, so the claimed gate must
            // already hold its outcome.
            stage.await.expect("first stage completes");
            assert_eq!(
                gate.now_or_never()
                    .map(|outcome| outcome.expect("gate resolved")),
                Some(GateOutcome::Ready(true)),
                "the claimed gate must belong to the persisted proposal",
            );
        });
    }

    /// Certification claims its round. The gates registered for the round's other blocks are
    /// dropped, whether or not the certified block registered a gate, and earlier and later
    /// rounds keep theirs.
    #[rstest]
    // This validator was asked to verify the certified block before certification, so the
    // block has a gate.
    #[case::certified_with_gate(true)]
    // Certification is the first request for the certified block, so it has no gate.
    #[case::certified_without_gate(false)]
    fn test_claim_releases_other_gates_of_round(#[case] certified_has_gate: bool) {
        // Two blocks compete in round 2. Each sender stands for the verification task that
        // holds it, and closes when its gate is dropped.
        let gates = TestGates::new();
        let certified = Sha256::hash(&[b"certified"]);
        let conflicting = Sha256::hash(&[b"conflicting"]);
        let (_certified_tx, certified_rx) = oneshot::channel();
        let (conflicting_tx, conflicting_rx) = oneshot::channel();
        let (earlier_tx, earlier_rx) = oneshot::channel();
        let (later_tx, later_rx) = oneshot::channel();

        // Register the certified block's gate when the case has one.
        if certified_has_gate {
            gates.insert(round(2), certified, certified_rx);
        }

        // The conflicting block has a gate in round 2, and rounds 1 and 3 each hold a gate.
        gates.insert(round(2), conflicting, conflicting_rx);
        gates.insert(round(1), conflicting, earlier_rx);
        gates.insert(round(3), conflicting, later_rx);

        // Certification claims round 2 for the certified block. No proposal is staged, so the
        // persist closure must not run.
        let gate = gates.claim_with(round(2), certified, true, |_, _| {
            unreachable!("a claim must not persist a proposal that was never staged")
        });

        // The claim returns the certified block's gate exactly when one was registered.
        assert_eq!(gate.is_some(), certified_has_gate);

        // Dropping the conflicting gate of round 2 closes its sender.
        assert!(
            conflicting_tx.is_closed(),
            "a gate for another block of the certified round must be dropped"
        );

        // The senders of rounds 1 and 3 stay open, so their gates are still registered.
        assert!(
            !earlier_tx.is_closed() && !later_tx.is_closed(),
            "the gates of earlier and later rounds must be kept"
        );
    }

    /// Sending a staged block keeps it staged and marks it sent. Staging the same block for the
    /// same round again, as when a re-proposed epoch boundary block is proposed again after its
    /// handoff parent is replaced, keeps that mark, so the lock-in broadcast does not send the
    /// block a second time and a repeated prepare relay does not send it either.
    #[test]
    fn test_send_staged_marks_sent_and_keeps_entry() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let gates = TestGates::new();
            let digest = Sha256::hash(&[b"block"]);
            for send in [true, false] {
                let (tx, rx) = oneshot::channel();
                context.child("stage").spawn({
                    let gates = gates.clone();
                    move |_| async move {
                        gates
                            .stage(
                                round(1),
                                digest,
                                7,
                                |digest| {
                                    tx.send_lossy(digest);
                                },
                                "test",
                            )
                            .await;
                    }
                });
                assert_eq!(rx.await.expect("digest published"), digest);
                if send {
                    assert!(
                        gates
                            .send_staged(round(1), Sha256::hash(&[b"other"]))
                            .is_none()
                    );
                    let block = gates.send_staged(round(1), digest).expect("block staged");
                    assert_eq!(block, 7);
                }
            }

            // A sent block is not handed out for another send.
            assert!(
                gates.send_staged(round(1), digest).is_none(),
                "a sent block must not be sent again"
            );

            // The entry survives the send and the second staging, so the lock-in
            // broadcast only persists it.
            let (_, sent) = gates.take_staged(round(1), digest).expect("still staged");
            assert!(sent, "a sent block must stay marked sent when staged again");
        });
    }

    /// The lock-in broadcast sends a block that was not sent, and certification can claim a
    /// block after a prepare broadcast sent it. Staging the same block for its round again
    /// afterwards must not let either broadcast send it a second time.
    #[test]
    fn test_restage_after_take_or_claim_stays_sent() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let gates = TestGates::new();
            let digest = Sha256::hash(&[b"block"]);
            let stage = |view: u64| {
                let gates = gates.clone();
                let (tx, rx) = oneshot::channel();
                context.child("stage").spawn(move |_| async move {
                    gates
                        .stage(
                            round(view),
                            digest,
                            7,
                            |digest| {
                                tx.send_lossy(digest);
                            },
                            "test",
                        )
                        .await;
                });
                rx
            };

            // The lock-in broadcast takes an unsent block and sends it.
            assert_eq!(stage(1).await.expect("digest published"), digest);
            let (_, sent) = gates.take_staged(round(1), digest).expect("staged");
            assert!(!sent);
            assert_eq!(stage(1).await.expect("digest published"), digest);
            assert!(
                gates.send_staged(round(1), digest).is_none(),
                "a block sent at lock-in must not be sent again"
            );
            let (_, sent) = gates.take_staged(round(1), digest).expect("staged again");
            assert!(sent, "a block sent at lock-in must be taken as sent");

            // Certification claims a block that a prepare broadcast sent.
            assert_eq!(stage(2).await.expect("digest published"), digest);
            assert!(gates.send_staged(round(2), digest).is_some());
            gates.claim_with(round(2), digest, true, |_, ack| {
                ack.send_lossy(Handle::ready(Ok(())));
            });
            assert_eq!(stage(2).await.expect("digest published"), digest);
            assert!(
                gates.send_staged(round(2), digest).is_none(),
                "a claimed block sent early must not be sent again"
            );
            let (_, sent) = gates.take_staged(round(2), digest).expect("staged again");
            assert!(sent, "a claimed block sent early must be taken as sent");
        });
    }

    /// Pruning discards a staged block's sent mark, so the highest pruned round becomes a
    /// cutoff that a later, lower prune cannot lower. A block staged again at or below the
    /// cutoff is never handed out for a send and is taken as sent, so the lock-in broadcast
    /// only persists it. A block staged above the cutoff is sent as usual.
    #[test]
    fn test_retain_after_cutoff_suppresses_sends() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let gates = TestGates::new();
            let digest = Sha256::hash(&[b"block"]);
            gates.retain_after(round(2));
            gates.retain_after(round(1));
            for view in [2, 3] {
                let (tx, rx) = oneshot::channel();
                context.child("stage").spawn({
                    let gates = gates.clone();
                    move |_| async move {
                        gates
                            .stage(
                                round(view),
                                digest,
                                7,
                                |digest| {
                                    tx.send_lossy(digest);
                                },
                                "test",
                            )
                            .await;
                    }
                });
                assert_eq!(rx.await.expect("digest published"), digest);
            }

            assert!(
                gates.send_staged(round(2), digest).is_none(),
                "a block staged at or below the cutoff must not be sent"
            );
            let (_, sent) = gates.take_staged(round(2), digest).expect("staged");
            assert!(
                sent,
                "a block staged at or below the cutoff must be taken as sent"
            );

            assert!(gates.send_staged(round(3), digest).is_some());
        });
    }

    #[test]
    fn test_retain_after_drops_staged_and_abandons_handshake() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let gates = TestGates::new();
            let digest = Sha256::hash(&[b"block"]);
            let (tx, rx) = oneshot::channel();

            context.spawn({
                let gates = gates.clone();
                move |_| async move {
                    gates
                        .stage(
                            round(1),
                            digest,
                            7,
                            |digest| {
                                tx.send_lossy(digest);
                            },
                            "test",
                        )
                        .await;
                }
            });
            assert_eq!(rx.await.expect("digest published"), digest);

            // Pruning drops the staged ack, leaving the gate unresolved.
            let gate = gates.take(round(1), digest).expect("gate registered");
            assert!(gates.send_staged(round(1), digest).is_some());
            gates.retain_after(round(1));
            assert!(gates.take_staged(round(1), digest).is_none());
            assert!(
                gates.inner.lock().sent.is_empty(),
                "pruning must discard sent marks"
            );
            assert!(gate.await.is_err(), "gate must be abandoned, not resolved");
        });
    }

    /// A prepared block becomes a cached parent at lock-in and leaves the cache at finalization.
    #[test]
    fn test_latest_from_lock_in_until_finalization() {
        // A prepare broadcast sends the candidate while consensus can still abandon it.
        let gates = TestGates::new();
        let digest = Sha256::hash(&[b"block"]);
        let mut stage = Box::pin(gates.stage(round(2), digest, 7, |_| {}, "test"));
        assert!((&mut stage).now_or_never().is_none());
        assert_eq!(gates.send_staged(round(2), digest), Some(7));
        assert_eq!(gates.latest(digest), None);

        // Lock-in keeps the block even when the prepare broadcast already sent it.
        assert!(gates.take_staged(round(2), digest).is_some());
        assert_eq!(gates.latest(digest), Some(7));
        assert_eq!(gates.latest(Sha256::hash(&[b"other"])), None);

        // Finalizing an earlier round keeps the block. Finalizing its own round releases it.
        gates.retain_after(round(1));
        assert_eq!(gates.latest(digest), Some(7));
        gates.retain_after(round(2));
        assert_eq!(gates.latest(digest), None);
    }

    /// An abandoned prepare can finish encoding after consensus locks in its replacement.
    #[test]
    fn test_latest_ignores_late_prepare() {
        // Consensus drops the prepare receiver and locks in another block for the same round.
        let gates = TestGates::new();
        let (tx, rx) = oneshot::channel();
        drop(rx);
        let selected = Sha256::hash(&[b"selected"]);
        let mut proposal = Box::pin(gates.stage(round(3), selected, 7, |_| {}, "proposal"));
        assert!((&mut proposal).now_or_never().is_none());
        assert!(gates.take_staged(round(3), selected).is_some());

        // The late prepare stages its block before discovering the closed receiver.
        let abandoned = Sha256::hash(&[b"abandoned"]);
        let mut prepare = Box::pin(gates.stage(
            round(3),
            abandoned,
            8,
            |digest| assert!(!tx.send_lossy(digest)),
            "prepare",
        ));
        assert!((&mut prepare).now_or_never().is_none());

        // The child still finds the selected parent without asking marshal.
        assert_eq!(gates.latest(selected), Some(7));
        assert_eq!(gates.latest(abandoned), None);
    }

    /// Lock-in keeps the proposal with the highest round.
    #[rstest]
    #[case::lower_round(2, false)]
    #[case::same_round(3, true)]
    #[case::higher_round(4, true)]
    fn test_latest_tracks_highest_locked_round(#[case] view: u64, #[case] replaces: bool) {
        // Lock in a block at round 3.
        let gates = TestGates::new();
        let current = Sha256::hash(&[b"current"]);
        let mut stage = Box::pin(gates.stage(round(3), current, 7, |_| {}, "test"));
        assert!((&mut stage).now_or_never().is_none());
        assert!(gates.take_staged(round(3), current).is_some());

        // Only lock-in can replace the parent, even when a higher round is staged.
        let other = Sha256::hash(&[b"other"]);
        let mut restage = Box::pin(gates.stage(round(view), other, 8, |_| {}, "test"));
        assert!((&mut restage).now_or_never().is_none());
        assert_eq!(gates.latest(current), Some(7));
        assert!(gates.take_staged(round(view), other).is_some());

        // Exactly one of the two blocks is the latest.
        assert_eq!(gates.latest(other), replaces.then_some(8));
        assert_eq!(gates.latest(current), (!replaces).then_some(7));
    }

    /// A late lock-in cannot restore a retired parent.
    #[rstest]
    #[case::below_cutoff(2, false)]
    #[case::at_cutoff(3, false)]
    #[case::above_cutoff(4, true)]
    fn test_latest_respects_decided_cutoff(#[case] view: u64, #[case] kept: bool) {
        // Finalize round 3 while the slot is empty.
        let gates = TestGates::new();
        gates.retain_after(round(3));

        // Lock in a block after the cutoff has been set.
        let digest = Sha256::hash(&[b"block"]);
        let mut stage = Box::pin(gates.stage(round(view), digest, 7, |_| {}, "test"));
        assert!((&mut stage).now_or_never().is_none());
        assert!(gates.take_staged(round(view), digest).is_some());

        // A retired block is neither kept nor served. A block above the cutoff is both.
        assert_eq!(gates.inner.lock().latest.is_some(), kept);
        assert_eq!(gates.latest(digest), kept.then_some(7));
    }
}

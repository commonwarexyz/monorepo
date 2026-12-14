//! Executor tests.

use super::*;
use bytes::BufMut;
use commonware_actor::{Feedback, mailbox::new as channel};
use commonware_codec::{
    Buf, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _, Write,
};
use commonware_consensus::{
    Automaton as _, Heightable, Monitor as _, Reporter,
    aggregation::{
        scheme::ed25519,
        types::{Ack, Activity, Certificate, Item},
    },
    marshal::{Finalized, Ledger},
    types::{Epoch, OutputIndex},
};
use commonware_cryptography::{
    Digest as _, Hasher as _, Sha256, certificate::mocks::Fixture, sha256::Digest,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Handle, Runner as _, Storage as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::translator::TwoCap;
use commonware_utils::{
    Acknowledgement as _, NZU16, NZU64, NZUsize,
    acknowledgement::{Exact, ExactWaiter},
    channel::ring::TryRecvError,
    non_empty,
    sync::Mutex,
};
use futures::{FutureExt as _, StreamExt as _};
use std::{convert::Infallible, num::NonZeroUsize, sync::Arc, time::Duration};

/// A finalized input: an amount to add.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Input {
    height: Height,
    amount: u64,
}

impl Write for Input {
    fn write(&self, buf: &mut impl BufMut) {
        self.height.write(buf);
        self.amount.write(buf);
    }
}

impl EncodeSize for Input {
    fn encode_size(&self) -> usize {
        self.height.encode_size() + self.amount.encode_size()
    }
}

impl Read for Input {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            height: Height::read(buf)?,
            amount: u64::read(buf)?,
        })
    }
}

impl Digestible for Input {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        Sha256::hash(&[
            b"input",
            &self.height.get().to_be_bytes(),
            &self.amount.to_be_bytes(),
        ])
    }
}

impl Heightable for Input {
    fn height(&self) -> Height {
        self.height
    }
}

impl Block for Input {
    fn parent(&self) -> Digest {
        Digest::EMPTY
    }
}

/// An executed block: the running total after its input.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Total {
    height: Height,
    parent: Digest,
    input: Option<Digest>,
    total: u64,
}

impl Write for Total {
    fn write(&self, buf: &mut impl BufMut) {
        self.height.write(buf);
        self.parent.write(buf);
        self.input.write(buf);
        self.total.write(buf);
    }
}

impl EncodeSize for Total {
    fn encode_size(&self) -> usize {
        self.height.encode_size()
            + self.parent.encode_size()
            + self.input.encode_size()
            + self.total.encode_size()
    }
}

impl Read for Total {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            height: Height::read(buf)?,
            parent: Digest::read(buf)?,
            input: Option::<Digest>::read(buf)?,
            total: u64::read(buf)?,
        })
    }
}

impl Digestible for Total {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        Sha256::hash(&[b"total", &self.encode()])
    }
}

impl Heightable for Total {
    fn height(&self) -> Height {
        self.height
    }
}

impl Block for Total {
    fn parent(&self) -> Digest {
        self.parent
    }
}

impl Executed<Digest> for Total {
    fn input(&self) -> Option<Digest> {
        self.input
    }
}

/// Adds each input's amount to the running total.
#[derive(Clone, Default)]
struct Adder {
    /// Added to every total, so two adders with different biases disagree.
    bias: u64,
    /// The heights of each execution's whole ancestry, newest first.
    ancestries: Arc<Mutex<Vec<Vec<u64>>>>,
    /// The height of each block execution resumed from.
    resumed: Arc<Mutex<Vec<u64>>>,
}

impl Execute<deterministic::Context> for Adder {
    type Input = Input;
    type Block = Total;

    async fn genesis(&mut self) -> Total {
        Total {
            height: Height::zero(),
            parent: Digest::EMPTY,
            input: None,
            total: 0,
        }
    }

    fn resume(&mut self, tip: Digested<Total>) {
        self.resumed.lock().push(tip.inner().height.get());
    }

    async fn execute(
        self,
        (_, context): (deterministic::Context, Context<Digest>),
        ancestry: impl Ancestry<Total>,
        input: Digested<Input>,
    ) -> Digested<Total> {
        let ancestry = ancestry.collect::<Vec<_>>().await;
        self.ancestries.lock().push(
            ancestry
                .iter()
                .map(|block| block.inner().height.get())
                .collect(),
        );
        let parent = ancestry.first().expect("ancestry starts at the parent");
        let block = Total {
            height: context.height,
            parent: parent.digest(),
            input: Some(context.input),
            total: parent.inner().total + input.inner().amount + self.bias,
        };
        Digested::compute(block, &Sequential).await
    }
}

/// The engine's marshal, which only records prunes.
#[derive(Clone, Default)]
struct Marshal {
    pruned: Arc<Mutex<Vec<OutputIndex>>>,
}

impl Ledger for Marshal {
    type Block = Input;
    type Error = Infallible;

    async fn prune(&self, below: OutputIndex) -> Result<(), Infallible> {
        self.pruned.lock().push(below);
        Ok(())
    }

    fn ack_window(&self) -> NonZeroUsize {
        NZUsize!(16)
    }
}

/// A block delivered to the consumer, with the acknowledgement it has not released yet.
struct Delivery {
    height: u64,
    block: Digested<Total>,
    acknowledgement: Option<Exact>,
}

/// A consumer that applies blocks only when told to.
#[derive(Clone, Default)]
struct Consumer {
    delivered: Arc<Mutex<Vec<Delivery>>>,
    /// Whether the consumer stopped accepting blocks.
    closed: Arc<Mutex<bool>>,
}

impl Consumer {
    fn heights(&self) -> Vec<u64> {
        self.delivered
            .lock()
            .iter()
            .map(|delivery| delivery.height)
            .collect()
    }

    fn totals(&self) -> Vec<u64> {
        self.delivered
            .lock()
            .iter()
            .map(|delivery| delivery.block.inner().total)
            .collect()
    }

    fn block(&self, height: u64) -> Digested<Total> {
        let delivered = self.delivered.lock();
        let delivery = delivered
            .iter()
            .rev()
            .find(|delivery| delivery.height == height)
            .expect("block was delivered");
        delivery.block.clone()
    }

    /// Takes the acknowledgement of the newest delivery of the block at `height`.
    fn take(&self, height: u64) -> Exact {
        let mut delivered = self.delivered.lock();
        let delivery = delivered
            .iter_mut()
            .rev()
            .find(|delivery| delivery.height == height)
            .expect("block was delivered");
        delivery
            .acknowledgement
            .take()
            .expect("block is not applied yet")
    }

    /// Applies the newest delivery of the block at `height`.
    fn apply(&self, height: u64) {
        self.take(height).acknowledge();
    }
}

impl Reporter for Consumer {
    type Activity = Finalized<Total>;

    fn report(&mut self, finalized: Finalized<Total>) -> Feedback {
        if *self.closed.lock() {
            return Feedback::Closed;
        }
        assert_eq!(finalized.index.get(), finalized.block.inner().height.get());
        assert_eq!(
            finalized.block.digest(),
            finalized.block.inner().digest(),
            "the executor must deliver each block with its own digest"
        );
        self.delivered.lock().push(Delivery {
            height: finalized.index.get(),
            block: finalized.block,
            acknowledgement: Some(finalized.acknowledgement),
        });
        Feedback::Ok
    }
}

type TestExecutor =
    Executor<deterministic::Context, Adder, Marshal, Consumer, TwoCap, Exact, Sequential>;
type TestInbox = Inbox<Finalized<Input>>;
type TestMailbox = Mailbox<Total>;

/// The executor's collaborators, kept across restarts.
#[derive(Clone, Default)]
struct Parts {
    adder: Adder,
    marshal: Marshal,
    consumer: Consumer,
}

impl Parts {
    async fn start(
        &self,
        context: &deterministic::Context,
    ) -> (Handle<Result<(), Halt>>, TestInbox, TestMailbox) {
        let config = Config {
            execute: self.adder.clone(),
            consumer: self.consumer.clone(),
            ack_window: NZUsize!(16),
            epoch: Epoch::zero(),
            store: StoreConfig {
                partition_prefix: "executor".into(),
                translator: TwoCap,
                page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                items_per_section: NZU64!(1),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                codec_config: (),
            },
            mailbox_size: NZUsize!(16),
            strategy: Sequential,
        };
        let (executor, inbox, mailbox) =
            TestExecutor::init::<Finalized<Input>>(context.child("executor"), config).await;
        (executor.start(self.marshal.clone()), inbox, mailbox)
    }
}

/// Returns the input at `index` and the waiter marshal holds for its acknowledgement.
fn input(index: u64, amount: u64) -> (Finalized<Input>, ExactWaiter) {
    let (acknowledgement, waiter) = Exact::handle();
    let block = Input {
        height: Height::new(index),
        amount,
    };
    let digest = block.digest();
    let finalized = Finalized {
        index: OutputIndex::new(index),
        block: Digested::precomputed(block, digest),
        acknowledgement,
    };
    (finalized, waiter)
}

/// Waits until `condition` holds.
async fn until(context: &deterministic::Context, condition: impl Fn() -> bool) {
    for _ in 0..1_000 {
        if condition() {
            return;
        }
        context.sleep(Duration::from_millis(1)).await;
    }
    panic!("condition never held");
}

/// Returns whether marshal's acknowledgement resolved. Polls a pending waiter only.
fn acknowledged(waiter: &mut ExactWaiter) -> bool {
    matches!(waiter.now_or_never(), Some(Ok(())))
}

/// Waits until marshal's acknowledgement resolves.
async fn until_acknowledged(context: &deterministic::Context, waiter: &mut ExactWaiter) {
    for _ in 0..1_000 {
        if acknowledged(waiter) {
            return;
        }
        context.sleep(Duration::from_millis(1)).await;
    }
    panic!("input was never acknowledged");
}

/// Reports the inputs `(index, amount)` and returns marshal's waiters for them.
fn report(inbox: &mut TestInbox, inputs: &[(u64, u64)]) -> Vec<ExactWaiter> {
    inputs
        .iter()
        .map(|&(index, amount)| {
            let (input, waiter) = input(index, amount);
            assert_eq!(inbox.report(input), Feedback::Ok);
            waiter
        })
        .collect()
}

#[test]
fn executes_each_input_and_acknowledges_it_once_applied() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, _) = parts.start(&context).await;
        let inputs = [(1, 5), (2, 7), (3, 3)];
        let mut waiters = report(&mut inbox, &inputs);
        until(&context, || parts.consumer.heights().len() == 3).await;
        assert_eq!(parts.consumer.heights(), vec![1, 2, 3]);
        assert_eq!(parts.consumer.totals(), vec![5, 12, 15]);
        for (index, amount) in inputs {
            let block = parts.consumer.block(index);
            assert_eq!(
                block.inner().input,
                Some(input(index, amount).0.block.digest())
            );
            if index > 1 {
                assert_eq!(
                    block.inner().parent,
                    parts.consumer.block(index - 1).digest()
                );
            }
        }

        // Marshal's acknowledgement follows the consumer's, in delivery order.
        context.sleep(Duration::from_millis(10)).await;
        assert!(!acknowledged(&mut waiters[0]));
        parts.consumer.apply(1);
        until_acknowledged(&context, &mut waiters[0]).await;
        parts.consumer.apply(3);
        context.sleep(Duration::from_millis(10)).await;
        assert!(!acknowledged(&mut waiters[2]));
        parts.consumer.apply(2);
        until_acknowledged(&context, &mut waiters[1]).await;
        until_acknowledged(&context, &mut waiters[2]).await;
    });
}

#[test]
fn genesis_input_is_acknowledged_without_execution() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, _) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(0, 9), (1, 1)]);
        until_acknowledged(&context, &mut waiters[0]).await;
        until(&context, || parts.consumer.heights() == vec![1]).await;
        assert_eq!(parts.consumer.totals(), vec![1]);
    });
}

#[test]
fn execution_sees_the_executed_chain_newest_first() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, _) = parts.start(&context).await;
        report(&mut inbox, &[(1, 1), (2, 1), (3, 1)]);
        until(&context, || parts.consumer.heights().len() == 3).await;
        assert_eq!(
            *parts.adder.ancestries.lock(),
            vec![vec![0], vec![1, 0], vec![2, 1, 0]]
        );
    });
}

#[test]
fn a_crash_before_recording_genesis_resumes_from_it() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, _inbox, _) = parts.start(&context).await;
        executor.abort();
        let _ = executor.await;

        // Without its applied cursor, the chain holds only genesis, as a crash between archiving
        // genesis and recording the cursor leaves it.
        context.remove("executor_applied", None).await.unwrap();
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, _) = parts.start(&restarted_context).await;
        assert_eq!(*parts.adder.resumed.lock(), vec![0, 0]);
        let mut waiters = report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;
        parts.consumer.apply(1);
        until_acknowledged(&context, &mut waiters[0]).await;
    });
}

#[test]
fn restart_redelivers_unapplied_blocks_and_acknowledges_applied_inputs() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _) = parts.start(&context).await;
        report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until(&context, || parts.consumer.heights().len() == 3).await;
        parts.consumer.apply(1);
        context.sleep(Duration::from_millis(10)).await;
        executor.abort();
        let _ = executor.await;

        // Execution resumes from the applied block, and marshal redelivers every input it did not
        // see acknowledged.
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, _) = parts.start(&restarted_context).await;
        assert_eq!(*parts.adder.resumed.lock(), vec![0, 1]);
        let mut waiters = report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until_acknowledged(&context, &mut waiters[0]).await;
        until(&context, || parts.consumer.heights() == vec![1, 2, 3, 2, 3]).await;
        assert_eq!(parts.consumer.totals(), vec![5, 12, 15, 12, 15]);
        assert!(!acknowledged(&mut waiters[1]));
        parts.consumer.apply(2);
        parts.consumer.apply(3);
        until_acknowledged(&context, &mut waiters[1]).await;
        until_acknowledged(&context, &mut waiters[2]).await;
    });
}

#[test]
#[should_panic(expected = "execution is not deterministic")]
fn nondeterministic_execution_halts() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _) = parts.start(&context).await;
        report(&mut inbox, &[(1, 5), (2, 7)]);
        until(&context, || parts.consumer.heights().len() == 2).await;
        // Applying the first block makes the second, already executed, durable too.
        parts.consumer.apply(1);
        context.sleep(Duration::from_millis(10)).await;
        executor.abort();
        let _ = executor.await;

        let parts = Parts {
            adder: Adder {
                bias: 1,
                ..Adder::default()
            },
            ..parts
        };
        let restarted_context = context.child("restarted");
        let (executor, mut inbox, _) = parts.start(&restarted_context).await;
        report(&mut inbox, &[(2, 7)]);
        let _ = executor.await;
    });
}

#[test]
#[should_panic(expected = "marshal redelivered an input other than the one executed")]
fn a_redelivered_input_below_applied_must_match_the_archive() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;
        parts.consumer.apply(1);
        until_acknowledged(&context, &mut waiters[0]).await;
        executor.abort();
        let _ = executor.await;

        // After a restart, marshal redelivers an applied input with a different payload.
        let restarted_context = context.child("restarted");
        let (executor, mut inbox, _) = parts.start(&restarted_context).await;
        report(&mut inbox, &[(1, 6)]);
        let _ = executor.await;
    });
}

#[test]
fn a_closed_consumer_halts_the_executor() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _) = parts.start(&context).await;
        *parts.consumer.closed.lock() = true;
        report(&mut inbox, &[(1, 5)]);
        assert_eq!(executor.await.unwrap(), Err(Halt::ConsumerClosed));
    });
}

#[test]
fn a_dropped_acknowledgement_halts_the_executor() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;
        drop(parts.consumer.take(1));
        assert_eq!(executor.await.unwrap(), Err(Halt::Unacknowledged));
        assert!(!acknowledged(&mut waiters[0]));
    });
}

#[test]
fn ledger_reads_the_executed_chain_and_prunes_behind_applied() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(1, 1), (2, 2), (3, 3), (4, 4)]);
        until(&context, || parts.consumer.heights().len() == 4).await;
        for height in 1..=3 {
            parts.consumer.apply(height);
        }
        until_acknowledged(&context, &mut waiters[2]).await;
        assert_eq!(Ledger::ack_window(&mailbox), NZUsize!(16));
        for height in 0..=4 {
            let block = mailbox.block_at(Height::new(height)).await.unwrap();
            assert_eq!(block.inner().height.get(), height);
        }
        assert!(mailbox.block_at(Height::new(5)).await.is_none());

        // Nothing is pruned before a checkpoint is certified.
        Ledger::prune(&mailbox, OutputIndex::new(9)).await.unwrap();
        context.sleep(Duration::from_millis(10)).await;
        assert!(parts.marshal.pruned.lock().is_empty());

        // Pruning never passes the applied block, and prunes marshal alike.
        let certified = mailbox.block_at(Height::new(4)).await.unwrap();
        mailbox.certified(Height::new(4), certified.digest());
        Ledger::prune(&mailbox, OutputIndex::new(9)).await.unwrap();
        until(&context, || !parts.marshal.pruned.lock().is_empty()).await;
        assert_eq!(*parts.marshal.pruned.lock(), vec![OutputIndex::new(3)]);
        assert!(mailbox.block_at(Height::new(2)).await.is_none());
        for height in 3..=4 {
            assert!(mailbox.block_at(Height::new(height)).await.is_some());
        }
    });
}

#[test]
fn a_replayed_checkpoint_below_the_pruned_chain_is_ignored_after_restart() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(1, 1), (2, 2), (3, 3), (4, 4)]);
        until(&context, || parts.consumer.heights().len() == 4).await;
        for height in 1..=4 {
            parts.consumer.apply(height);
        }
        until_acknowledged(&context, &mut waiters[3]).await;
        let older = parts.consumer.block(1).digest();
        let newer = parts.consumer.block(3).digest();
        mailbox.certified(Height::new(1), older);
        mailbox.certified(Height::new(3), newer);
        Ledger::prune(&mailbox, OutputIndex::new(4)).await.unwrap();
        until(&context, || !parts.marshal.pruned.lock().is_empty()).await;
        assert!(mailbox.block_at(Height::new(1)).await.is_none());
        executor.abort();
        let _ = executor.await;

        // Aggregation replays its journal oldest first: the pruned checkpoint is covered by the
        // newer one, which is retained and verified again.
        let restarted_context = context.child("restarted");
        let (executor, _inbox, mailbox) = parts.start(&restarted_context).await;
        mailbox.certified(Height::new(1), older);
        mailbox.certified(Height::new(3), newer);
        Ledger::prune(&mailbox, OutputIndex::new(4)).await.unwrap();
        until(&context, || parts.marshal.pruned.lock().len() == 2).await;
        assert!(mailbox.block_at(Height::new(3)).await.is_some());
        assert!(executor.now_or_never().is_none());
    });
}

#[test]
fn a_checkpoint_ahead_of_execution_that_diverges_halts_the_executor() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) = parts.start(&context).await;

        // The certified digest is checked once the block at its height executes, which is then
        // never delivered.
        mailbox.certified(Height::new(2), Sha256::hash(&[b"another block"]));
        report(&mut inbox, &[(1, 5), (2, 7)]);
        assert_eq!(executor.await.unwrap(), Err(Halt::Diverged(Height::new(2))));
        assert_eq!(parts.consumer.heights(), vec![1]);
    });
}

#[test]
fn a_checkpoint_of_an_executed_block_that_diverges_halts_the_executor() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;

        mailbox.certified(Height::new(1), Sha256::hash(&[b"another block"]));
        assert_eq!(executor.await.unwrap(), Err(Halt::Diverged(Height::new(1))));
    });
}

type TestCheckpoints = Checkpoints<ed25519::Scheme, Total>;

/// Returns a certificate of `digest` as checkpoint `checkpoint`, signed by a quorum of four.
fn certificate(
    context: &mut deterministic::Context,
    checkpoint: u64,
    digest: Digest,
) -> Certificate<ed25519::Scheme, Digest> {
    let Fixture { schemes, .. } = ed25519::fixture(context, b"executor-checkpoints", 4);
    let item = Item {
        height: Height::new(checkpoint),
        digest,
    };
    let acks = schemes[..3]
        .iter()
        .map(|scheme| Ack::sign(scheme, Epoch::zero(), item.clone()).unwrap())
        .collect::<Vec<_>>();
    Certificate::from_acks(&schemes[0], non_empty![@acks.iter()], &Sequential).unwrap()
}

#[test]
fn overflow_preserves_input_order_and_skips_abandoned_reads() {
    deterministic::Runner::default().start(|context| async move {
        let (inputs, mut pending) = channel(context.child("inputs"), NZUsize!(1));
        for index in 1..=3 {
            let (finalized, _) = input(index, index);
            let feedback = inputs.enqueue(mailbox::Input(finalized));
            let expected = if index == 1 {
                Feedback::Ok
            } else {
                Feedback::Backoff
            };
            assert_eq!(feedback, expected);
        }
        for index in 1..=3 {
            let mailbox::Input(next) = pending.try_recv().unwrap();
            assert_eq!(next.index, OutputIndex::new(index));
        }
        assert!(pending.try_recv().is_err());

        let (requests, mut queued) = channel(context.child("requests"), NZUsize!(1));
        let chain = TestMailbox::new(requests.clone(), NZUsize!(1), Epoch::zero());
        chain.prune(OutputIndex::new(1)).await.unwrap();
        let (response, abandoned) = commonware_utils::channel::oneshot::channel();
        drop(abandoned);
        let cancelled = mailbox::Message::Block {
            height: Height::zero(),
            response,
        };
        assert_eq!(requests.enqueue(cancelled), Feedback::Backoff);
        let mut live = std::pin::pin!(chain.block_at(Height::new(2)));
        assert!(live.as_mut().now_or_never().is_none());
        chain.prune(OutputIndex::new(3)).await.unwrap();
        assert!(matches!(
            queued.try_recv(),
            Ok(mailbox::Message::Prune { below }) if below == Height::new(1)
        ));
        let mailbox::Message::Block { height, response } = queued.try_recv().unwrap() else {
            panic!("the live read follows the first prune");
        };
        assert_eq!(height, Height::new(2));
        assert!(response.send(None).is_ok());
        assert!(live.await.is_none());
        assert!(matches!(
            queued.try_recv(),
            Ok(mailbox::Message::Prune { below }) if below == Height::new(3)
        ));
        assert!(queued.try_recv().is_err());
        drop(queued);
        assert!(matches!(
            chain.prune(OutputIndex::new(4)).await,
            Err(Stopped)
        ));
    });
}

#[test]
fn checkpoint_clones_share_the_newest_certificate_and_ignore_unrepresentable_heights() {
    deterministic::Runner::default().start(|mut context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let mut checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        let mut reporter = checkpoints.clone();
        let mut first = inbox.clone();
        report(&mut first, &[(1, 1), (2, 1)]);
        report(&mut inbox, &[(3, 1)]);
        until(&context, || parts.consumer.heights().len() == 3).await;
        let newest = certificate(&mut context, 1, parts.consumer.block(3).digest());
        let older = certificate(&mut context, 0, parts.consumer.block(1).digest());
        assert_eq!(
            reporter.report(Activity::Certified(newest.clone())),
            Feedback::Ok
        );
        assert_eq!(checkpoints.latest().unwrap().item, newest.item);
        assert_eq!(checkpoints.report(Activity::Certified(older)), Feedback::Ok);
        assert_eq!(reporter.latest().unwrap().item, newest.item);

        // (checkpoint + 1) fits, but multiplying it by the interval overflows.
        let out_of_range = u64::MAX / 2;
        let height = Height::new(out_of_range);
        let digest = parts.consumer.block(3).digest();
        assert!(checkpoints.propose(height).await.await.is_err());
        assert!(checkpoints.verify(height, digest).await.await.is_err());
        let invalid = certificate(&mut context, out_of_range, digest);
        assert_eq!(reporter.report(Activity::Tip(height)), Feedback::Ok);
        assert_eq!(
            reporter.report(Activity::Diverged(invalid.item.clone())),
            Feedback::Ok
        );
        assert_eq!(reporter.report(Activity::Certified(invalid)), Feedback::Ok);
        assert_eq!(checkpoints.latest().unwrap().item, newest.item);
        // This read follows all reports and confirms that no divergence stopped the executor.
        assert_eq!(
            mailbox.block_at(Height::new(3)).await.unwrap().digest(),
            digest
        );
    });
}

#[test]
fn checkpoints_certify_the_last_block_of_each_interval() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, _, mailbox) = parts.start(&context).await;
        let checkpoints = TestCheckpoints::new(mailbox, NZU64!(4));
        assert_eq!(checkpoints.height(Height::zero()), Some(Height::new(3)));
        assert_eq!(checkpoints.height(Height::new(1)), Some(Height::new(7)));
        assert_eq!(checkpoints.height(Height::new(u64::MAX)), None);
    });
}

#[test]
fn checkpoints_answer_once_the_block_is_executed() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let mut checkpoints = TestCheckpoints::new(mailbox, NZU64!(2));

        // Checkpoint zero certifies height one, which is not executed yet.
        let mut digest = checkpoints.propose(Height::zero()).await;
        context.sleep(Duration::from_millis(10)).await;
        assert!((&mut digest).now_or_never().is_none());
        report(&mut inbox, &[(1, 5)]);
        let digest = digest.await.unwrap();
        until(&context, || parts.consumer.heights() == vec![1]).await;
        assert_eq!(digest, parts.consumer.block(1).digest());

        // An executed block answers at once, and verification compares digests.
        assert_eq!(
            checkpoints.propose(Height::zero()).await.await.unwrap(),
            digest
        );
        assert!(
            checkpoints
                .verify(Height::zero(), digest)
                .await
                .await
                .unwrap()
        );
        let other = Sha256::hash(&[b"other"]);
        assert!(
            !checkpoints
                .verify(Height::zero(), other)
                .await
                .await
                .unwrap()
        );
    });
}

#[test]
fn certified_checkpoints_are_retained() {
    deterministic::Runner::default().start(|mut context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let mut checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        let mut waiters = report(&mut inbox, &[(1, 1), (2, 1), (3, 1), (4, 1)]);
        until(&context, || parts.consumer.heights().len() == 4).await;
        for height in 1..=4 {
            parts.consumer.apply(height);
        }
        until_acknowledged(&context, &mut waiters[3]).await;

        // Checkpoint zero certifies height one.
        let newest = certificate(&mut context, 0, parts.consumer.block(1).digest());
        assert!(checkpoints.latest().is_none());
        assert_eq!(
            checkpoints.report(Activity::Certified(newest.clone())),
            Feedback::Ok
        );
        let latest = checkpoints.latest().unwrap();
        assert_eq!(latest.item, newest.item);
        assert_eq!(latest.certificate, newest.certificate);

        // Pruning stops at the certified block and the inputs after it.
        Ledger::prune(&mailbox, OutputIndex::new(4)).await.unwrap();
        until(&context, || !parts.marshal.pruned.lock().is_empty()).await;
        assert_eq!(*parts.marshal.pruned.lock(), vec![OutputIndex::new(1)]);
        assert!(mailbox.block_at(Height::new(0)).await.is_none());
        assert!(mailbox.block_at(Height::new(1)).await.is_some());
    });
}

#[test]
fn checkpoints_monitor_the_executors_epoch() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, _, mailbox) = parts.start(&context).await;
        let mut checkpoints = TestCheckpoints::new(mailbox, NZU64!(2));

        // The epoch never changes, and the subscription stays open.
        let (epoch, mut updates) = checkpoints.subscribe().await;
        assert_eq!(epoch, Epoch::zero());
        context.sleep(Duration::from_millis(10)).await;
        assert!(matches!(updates.try_recv(), Err(TryRecvError::Empty)));
    });
}

#[test]
fn divergence_halts_the_executor() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, _, mailbox) = parts.start(&context).await;
        let mut checkpoints = TestCheckpoints::new(mailbox, NZU64!(2));
        let item = Item {
            height: Height::zero(),
            digest: Sha256::hash(&[b"ours"]),
        };
        assert_eq!(checkpoints.report(Activity::Diverged(item)), Feedback::Ok);
        assert_eq!(executor.await.unwrap(), Err(Halt::Diverged(Height::new(1))));
    });
}

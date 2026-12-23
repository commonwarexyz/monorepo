//! Executor tests.

mod rotation;
use super::{mailbox::JoinProgress, *};
use bytes::BufMut;
use commonware_actor::{Feedback, mailbox::new as channel};
use commonware_codec::{
    Buf, Decode as _, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _, Write,
};
use commonware_consensus::{
    Heightable, Reporter,
    aggregation::{
        scheme::ed25519,
        types::{Ack, Activity, Certificate, Item},
    },
    marshal::{Delivery as Reportable, Finalized, Ledger, Reported},
    multimmit::marshal::Update as StreamUpdate,
    types::{Epoch, OutputIndex},
};
use commonware_cryptography::{
    Digest as _, Hasher as _, Sha256,
    certificate::{Verifier as _, mocks::Fixture},
    ed25519::PublicKey,
    sha256::Digest,
};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{self, Link, Network},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Handle, Quota, Runner as _, Storage as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic, telemetry::metrics::has_metric_value,
};
use commonware_storage::translator::TwoCap;
use commonware_utils::{
    Acknowledgement as _, NZDuration, NZU16, NZU64, NZUsize,
    acknowledgement::{Exact, ExactWaiter},
    channel::{oneshot, ring},
    non_empty, probability,
    sync::Mutex,
};
use futures::{FutureExt as _, StreamExt as _};
use std::{
    convert::Infallible,
    future,
    num::{NonZeroU32, NonZeroUsize},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

const CHECKPOINT_NAMESPACE: &[u8] = b"_COMMONWARE_GLUE_EXECUTOR_CHECKPOINT_TEST";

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
    /// The height of each target a state sync started from.
    synced: Arc<Mutex<Vec<u64>>>,
    /// The height of each block reported as certified.
    certified: Arc<Mutex<Vec<u64>>>,
    /// The height of each input whose preparation started.
    prepared: Arc<Mutex<Vec<u64>>>,
    /// The height of each input whose preparation was aborted.
    aborted: Arc<Mutex<Vec<u64>>>,
    /// Keeps every preparation pending until it is aborted.
    stall: bool,
    /// Application callbacks in the order they started.
    events: Arc<Mutex<Vec<Event>>>,
    /// Counts the clones of the adder.
    clones: Clones,
    /// How many clones of the adder existed when each execution started.
    clones_at_execution: Arc<Mutex<Vec<usize>>>,
    /// Update signals held until the test records them.
    recordings: Arc<Mutex<Vec<oneshot::Sender<()>>>>,
    /// Which block a state sync reaches.
    reach: Reach,
}

/// Preparation tasks can start and stop in any order. Keep duplicate heights visible.
fn sorted(heights: &Mutex<Vec<u64>>) -> Vec<u64> {
    let mut heights = heights.lock().clone();
    heights.sort_unstable();
    heights
}

/// When an input reached an [`Adder`] hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Resumed(u64),
    Certified(u64),
    Prepared(u64),
    Executed(u64),
}

/// Counts its clones.
#[derive(Default)]
struct Clones(Arc<AtomicUsize>);

impl Clone for Clones {
    fn clone(&self) -> Self {
        self.0.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(&self.0))
    }
}

impl Clones {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// Records the height of an input whose preparation is dropped before finishing.
struct Aborted {
    height: u64,
    aborted: Arc<Mutex<Vec<u64>>>,
}

impl Drop for Aborted {
    fn drop(&mut self) {
        self.aborted.lock().push(self.height);
    }
}

/// Which block [`Adder`]'s state sync reaches.
#[derive(Clone, Copy, Default)]
enum Reach {
    /// The target it started from, at once.
    #[default]
    Target,
    /// Receive updates without recording or reaching them.
    Ignore,
    /// Let the test record updates in any order.
    Manual,
    /// The first newer target.
    Update,
    /// The target it started from, once a newer one arrives.
    Stale,
    /// The first update at or above this height, recording every update as it arrives.
    Record(u64),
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
        let height = tip.height().get();
        self.events.lock().push(Event::Resumed(height));
        self.resumed.lock().push(height);
    }

    fn certified(&mut self, block: Digested<Total>) {
        let height = block.height().get();
        self.events.lock().push(Event::Certified(height));
        self.certified.lock().push(height);
    }

    async fn sync(
        &mut self,
        target: Digested<Total>,
        mut updates: ring::Receiver<Update<Total>>,
    ) -> Digested<Total> {
        self.synced.lock().push(target.inner().height.get());
        if matches!(self.reach, Reach::Target) {
            return target;
        }
        loop {
            let Some(Update { block, recorded }) = updates.recv().await else {
                return future::pending().await;
            };
            match self.reach {
                Reach::Ignore => {}
                Reach::Manual => self.recordings.lock().push(recorded),
                Reach::Update => return block,
                Reach::Target | Reach::Stale => return target,
                Reach::Record(height) => {
                    let _ = recorded.send(());
                    if block.inner().height.get() >= height {
                        return block;
                    }
                }
            }
        }
    }

    async fn execute(
        self,
        (_, context): (deterministic::Context, Context<Digest>),
        ancestry: impl Ancestry<Total>,
        input: Digested<Input>,
    ) -> Digested<Total> {
        self.events
            .lock()
            .push(Event::Executed(context.height.get()));
        self.clones_at_execution.lock().push(self.clones.count());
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

    /// Records the preparation before returning its future, as an implementation that resolves
    /// what to prepare synchronously would.
    fn prepare(
        self,
        _: deterministic::Context,
        input: Digested<Input>,
    ) -> impl Future<Output = ()> + Send {
        let height = input.inner().height.get();
        self.prepared.lock().push(height);
        self.events.lock().push(Event::Prepared(height));
        async move {
            if self.stall {
                let _aborted = Aborted {
                    height,
                    aborted: Arc::clone(&self.aborted),
                };
                future::pending::<()>().await;
            }
        }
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

/// What the test's marshal reports: an input at its index, or one that is final but not yet
/// delivered.
enum Report {
    Finalized(Finalized<Input>),
    Final(Digested<Input>),
}

impl Reportable for Report {
    type Block = Input;
    type Acknowledgement = Exact;

    fn reported(self) -> Reported<Input> {
        match self {
            Self::Finalized(input) => input.reported(),
            Self::Final(input) => Reported::Final(input),
        }
    }
}

type TestExecutor<L = Marshal> =
    Executor<deterministic::Context, Adder, L, Consumer, TwoCap, Exact, Sequential>;
type TestInbox = Inbox<Report>;
type TestMailbox = Mailbox<Total>;

/// The executor's collaborators, kept across restarts.
#[derive(Clone, Default)]
struct Parts {
    adder: Adder,
    marshal: Marshal,
    consumer: Consumer,
    /// Starts an empty chain from a checkpoint instead of genesis.
    checkpoint: bool,
}

impl Parts {
    async fn start(
        &self,
        context: &deterministic::Context,
    ) -> (Handle<Result<(), Halt>>, TestInbox, TestMailbox) {
        let (executor, inbox, chain) = self.init_in::<Marshal>(context, Epoch::zero()).await;
        (executor.start(self.marshal.clone()), inbox, chain)
    }

    async fn init_in<L: Ledger<Block = Input>>(
        &self,
        context: &deterministic::Context,
        epoch: Epoch,
    ) -> (TestExecutor<L>, TestInbox, TestMailbox) {
        self.init_with_mailbox(context, epoch, NZUsize!(16)).await
    }

    async fn init_with_mailbox<L: Ledger<Block = Input>>(
        &self,
        context: &deterministic::Context,
        epoch: Epoch,
        mailbox_size: NonZeroUsize,
    ) -> (TestExecutor<L>, TestInbox, TestMailbox) {
        let config = self.config(self.adder.clone(), epoch, mailbox_size);
        TestExecutor::<L>::init::<Report>(context.child("executor"), config).await
    }

    fn config<X>(
        &self,
        execute: X,
        epoch: Epoch,
        mailbox_size: NonZeroUsize,
    ) -> Config<X, Consumer, TwoCap, (), Sequential> {
        Config {
            execute,
            consumer: self.consumer.clone(),
            ack_window: NZUsize!(16),
            epoch,
            start: if self.checkpoint {
                Start::Checkpoint
            } else {
                Start::Genesis
            },
            store: StoreConfig {
                partition_prefix: "executor".into(),
                translator: TwoCap,
                page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                items_per_section: NZU64!(1),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                codec_config: (),
            },
            mailbox_size,
            strategy: Sequential,
        }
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

/// Returns a block at `height` that executed the input `(height, amount)`, as a checkpoint might
/// certify.
fn certified(height: u64, amount: u64, total: u64) -> Digested<Total> {
    let block = Total {
        height: Height::new(height),
        parent: Sha256::hash(&[b"parent", &height.to_be_bytes()]),
        input: Some(input(height, amount).0.block.digest()),
        total,
    };
    let digest = block.digest();
    Digested::precomputed(block, digest)
}

/// Returns the block [`Adder`] executes on top of `parent` for an input of `amount`.
fn child(parent: &Digested<Total>, amount: u64) -> Digested<Total> {
    let height = parent.height().next();
    let block = Total {
        height,
        parent: parent.digest(),
        input: Some(input(height.get(), amount).0.block.digest()),
        total: parent.inner().total + amount,
    };
    let digest = block.digest();
    Digested::precomputed(block, digest)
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
            assert_eq!(inbox.report(Report::Finalized(input)), Feedback::Ok);
            waiter
        })
        .collect()
}

/// Reports the inputs `(index, amount)` as final before marshal orders them.
fn report_final(inbox: &mut TestInbox, inputs: &[(u64, u64)]) {
    for &(index, amount) in inputs {
        let (input, _) = input(index, amount);
        assert!(inbox.report(Report::Final(input.block)).accepted());
    }
}

/// All application state is in the parent block.
#[derive(Clone)]
struct Stateless;

impl Execute<deterministic::Context> for Stateless {
    type Input = Input;
    type Block = Total;

    async fn genesis(&mut self) -> Total {
        Adder::default().genesis().await
    }

    async fn execute(
        self,
        context: (deterministic::Context, Context<Digest>),
        ancestry: impl Ancestry<Total>,
        input: Digested<Input>,
    ) -> Digested<Total> {
        Adder::default().execute(context, ancestry, input).await
    }
}

#[test]
fn stateless_execution_resumes_from_the_certified_parent() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let config = parts.config(Stateless, Epoch::zero(), NZUsize!(16));
        let (executor, mut inbox, mailbox) =
            Executor::init::<Report>(context.child("executor"), config).await;
        let _executor = executor.start(parts.marshal.clone());
        let base = certified(7, 1, 50);
        assert!(mailbox.sync_to(base.clone()).await);
        until(&context, || {
            has_metric_value(&context.encode(), "applied_height", 7)
        })
        .await;
        report_final(&mut inbox, &[(8, 3)]);
        report(&mut inbox, &[(8, 3), (9, 5)]);
        until(&context, || parts.consumer.heights() == vec![8, 9]).await;
        assert_eq!(parts.consumer.block(8).inner().parent, base.digest());
        assert_eq!(parts.consumer.totals(), vec![53, 58]);
    });
}

#[test]
fn multimmit_boundaries_release_only_their_own_acknowledgement() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let parts = Parts::default();
        let config = parts.config(parts.adder.clone(), Epoch::zero(), NZUsize!(16));
        let (executor, mut inbox, _) =
            TestExecutor::init::<StreamUpdate<Input>>(context.child("executor"), config).await;
        let _executor = executor.start(parts.marshal.clone());
        let (acknowledgement, mut applied) = Exact::handle();
        let block = Arc::new(Input {
            height: Height::new(7),
            amount: 5,
        });
        let digest = block.digest();
        assert!(
            inbox
                .report(StreamUpdate::Block {
                    index: OutputIndex::new(1),
                    block,
                    acknowledgement
                })
                .accepted()
        );
        let (acknowledgement, boundary) = Exact::handle();
        assert!(
            inbox
                .report(StreamUpdate::Boundary {
                    through: OutputIndex::new(1),
                    record: Digest::EMPTY,
                    acknowledgement
                })
                .accepted()
        );
        boundary.await.unwrap();
        until(&context, || parts.consumer.heights() == vec![1]).await;
        assert_eq!(parts.consumer.block(1).inner().input, Some(digest));
        assert!(!acknowledged(&mut applied));
        parts.consumer.apply(1);
        until_acknowledged(&context, &mut applied).await;
    });
}

#[rstest::rstest]
#[case::syncing(true)]
#[case::executing(false)]
fn checkpoint_divergence_halts_at_the_scheduled_block(#[case] checkpoint: bool) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(move |context| async move {
        let parts = Parts {
            checkpoint,
            ..Parts::default()
        };
        let (executor, _inbox, mailbox) = parts.start(&context).await;
        let checkpoints = TestCheckpoints::new(mailbox, NZU64!(2));
        let mut item = Item {
            epoch: Epoch::new(1),
            height: Height::new(1),
            digest: Digest::EMPTY,
        };
        assert!(
            checkpoints
                .report(Activity::Diverged(item.clone()))
                .accepted()
        );
        item.epoch = Epoch::zero();
        item.height = Height::new(2);
        assert!(checkpoints.report(Activity::Diverged(item)).accepted());
        assert_eq!(executor.await.unwrap(), Err(Halt::Diverged(Height::new(5))));
        assert!(parts.consumer.heights().is_empty());
    });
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
fn restart_resumes_a_proofless_sync_at_height_zero() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let mut parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        parts.adder.reach = Reach::Ignore;
        let genesis = Digested::<Total>::compute(parts.adder.genesis().await, &Sequential).await;
        let (executor, _inbox, mailbox) = parts.start(&context).await;
        assert!(mailbox.sync_to(genesis).await);
        until(&context, || *parts.adder.synced.lock() == vec![0]).await;
        executor.abort();
        let _ = executor.await;
        assert!(parts.adder.resumed.lock().is_empty());

        // The persisted target takes precedence over the new start setting.
        parts.checkpoint = false;
        parts.adder.reach = Reach::Target;
        let restarted = context.child("restarted");
        let (_executor, _inbox, _mailbox) = parts.start(&restarted).await;
        until(&context, || !parts.adder.resumed.lock().is_empty()).await;
        assert_eq!(*parts.adder.synced.lock(), vec![0, 0]);
        assert_eq!(*parts.adder.resumed.lock(), vec![0]);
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
fn a_crash_before_recording_genesis_resumes_from_it_even_with_a_checkpoint_start() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, _inbox, _) = parts.start(&context).await;
        executor.abort();
        let _ = executor.await;

        // A chain holding only genesis started from it, so a checkpoint start does not sync.
        context.remove("executor_applied", None).await.unwrap();
        let parts = Parts {
            checkpoint: true,
            ..parts
        };
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, _) = parts.start(&restarted_context).await;
        assert_eq!(*parts.adder.resumed.lock(), vec![0, 0]);
        report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;
        assert!(parts.adder.synced.lock().is_empty());
    });
}

#[test]
fn restart_redelivers_unapplied_blocks_and_restores_the_proof_ahead_of_them() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until(&context, || parts.consumer.heights().len() == 3).await;
        parts.consumer.apply(1);
        until_acknowledged(&context, &mut waiters[0]).await;
        let checkpoints = TestCheckpoints::new(mailbox, NZU64!(2));
        let mut updates = checkpoints.subscribe_latest();
        let proof = certificate(&schemes, 1, parts.consumer.block(3).digest());
        checkpoints.report(Activity::Certified(proof.clone()));
        assert_eq!(updates.recv().await, Some(Height::new(1)));
        executor.abort();
        let _ = executor.await;
        parts.adder.events.lock().clear();

        // Execution resumes from the applied block, and marshal redelivers every input it did not
        // see acknowledged.
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, mailbox) = parts.start(&restarted_context).await;
        assert_eq!(*parts.adder.resumed.lock(), vec![0, 1]);
        let mut checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        checkpoints
            .restore(&mut context, &schemes[0], &Sequential)
            .await
            .unwrap();
        let (restored, block) = checkpoints.latest_retained().unwrap();
        assert_eq!(restored.encode(), proof.encode());
        assert_eq!(block.digest(), proof.item.digest);
        assert!(mailbox.block_at(Height::new(3)).await.is_none());
        assert_eq!(*parts.adder.events.lock(), vec![Event::Resumed(1)]);
        let mut waiters = report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until_acknowledged(&context, &mut waiters[0]).await;
        until(&context, || parts.consumer.heights() == vec![1, 2, 3, 2, 3]).await;
        assert_eq!(parts.consumer.totals(), vec![5, 12, 15, 12, 15]);
        let mut events = parts.adder.events.lock().clone();
        events.retain(|event| !matches!(event, Event::Prepared(_)));
        assert_eq!(
            events,
            vec![
                Event::Resumed(1),
                Event::Executed(2),
                Event::Executed(3),
                Event::Certified(3),
            ]
        );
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
fn redelivery_replaces_the_acknowledgements_of_executing_and_queued_inputs() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _mailbox) =
            parts.init_in::<Marshal>(&context, Epoch::zero()).await;
        let inputs = [(1, 3), (2, 5)];
        // Queue both deliveries before the executor starts. The inbox has priority over execution.
        let mut stale = report(&mut inbox, &inputs);
        let mut current = report(&mut inbox, &inputs);
        let _executor = executor.start(parts.marshal.clone());
        until(&context, || parts.consumer.heights() == vec![1, 2]).await;
        for waiter in &mut stale {
            assert!(acknowledged(waiter));
        }
        assert_eq!(parts.consumer.totals(), vec![3, 8]);
        for (index, waiter) in current.iter_mut().enumerate() {
            assert!(!acknowledged(waiter));
            parts.consumer.apply(index as u64 + 1);
            until_acknowledged(&context, waiter).await;
        }
    });
}

#[test]
fn a_prune_requested_before_attachment_can_be_retried_at_the_same_height() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) =
            parts.init_in::<Marshal>(&context, Epoch::zero()).await;
        let (_executor, attach) = executor.start_replay();
        let mut waiters = report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;
        parts.consumer.apply(1);
        until_acknowledged(&context, &mut waiters[0]).await;
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(1));
        let proof = certificate(&schemes, 1, parts.consumer.block(1).digest());
        checkpoints.report(Activity::Certified(proof));
        until(&context, || checkpoints.latest().is_some()).await;

        let below = OutputIndex::new(1);
        mailbox.prune(below).await.unwrap();
        assert!(mailbox.block_at(Height::zero()).await.is_some());
        attach(parts.marshal.clone());
        mailbox.prune(below).await.unwrap();
        mailbox.prune(below).await.unwrap();
        assert!(mailbox.block_at(Height::zero()).await.is_none());
        until(&context, || !parts.marshal.pruned.lock().is_empty()).await;
        assert_eq!(*parts.marshal.pruned.lock(), vec![below]);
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
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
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
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(1));
        checkpoints.report(Activity::Certified(certificate(
            &schemes,
            4,
            certified.digest(),
        )));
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
fn restart_restores_the_newest_proof_and_its_pruning_boundary() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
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
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        checkpoints.report(Activity::Certified(certificate(&schemes, 0, older)));
        let proof = certificate(&schemes, 1, newer);
        checkpoints.report(Activity::Certified(proof.clone()));
        Ledger::prune(&mailbox, OutputIndex::new(4)).await.unwrap();
        until(&context, || !parts.marshal.pruned.lock().is_empty()).await;
        assert!(mailbox.block_at(Height::new(1)).await.is_none());
        executor.abort();
        let _ = executor.await;
        parts.adder.events.lock().clear();

        // The checkpoint and the pruning boundary survive without a peer replaying a proof.
        let restarted_context = context.child("restarted");
        let (executor, _inbox, mailbox) = parts.start(&restarted_context).await;
        let mut checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        checkpoints
            .restore(&mut context, &schemes[0], &Sequential)
            .await
            .unwrap();
        let (restored, block) = checkpoints.latest_retained().unwrap();
        assert_eq!(restored.encode(), proof.encode());
        assert_eq!(block.digest(), newer);
        assert_eq!(
            *parts.adder.events.lock(),
            vec![Event::Resumed(4), Event::Certified(3)]
        );
        Ledger::prune(&mailbox, OutputIndex::new(4)).await.unwrap();
        until(&context, || parts.marshal.pruned.lock().len() == 2).await;
        assert!(mailbox.block_at(Height::new(3)).await.is_some());
        assert!(executor.now_or_never().is_none());
    });
}

#[test]
#[should_panic(expected = "stored checkpoint does not certify the retained block")]
fn restore_rejects_a_proof_from_another_committee() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, _, mailbox) = parts.start(&context).await;
        let base = certified(3, 2, 100);
        let proof = certificate(&schemes, 1, base.digest());
        assert!(mailbox.sync_to_with_proof(base, proof.encode()).await);

        let other = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let mut checkpoints = TestCheckpoints::new(mailbox, NZU64!(2));
        checkpoints
            .restore(&mut context, &other.schemes[0], &Sequential)
            .await
            .unwrap();
    });
}

#[rstest::rstest]
#[case::conflicting_certificate(true)]
#[case::two_distinct_dissenters(false)]
fn early_evidence_halts_before_the_executor_delivers_the_block(#[case] proof: bool) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(move |mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let genesis = mailbox.block_at(Height::zero()).await.unwrap();
        let checkpoints = TestCheckpoints::new(mailbox, NZU64!(1));
        let base = certificate(&schemes, 0, genesis.digest());
        checkpoints.report(Activity::Certified(base.clone()));
        until(&context, || checkpoints.latest().is_some()).await;

        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            simulated::Config {
                max_size: 4096,
                max_peers_per_set: NZUsize!(4),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            participants.clone(),
        )
        .await;
        network.start();
        let quota = Quota::per_second(NonZeroU32::MAX);
        let local = &participants[0];
        let control = oracle.control(local.clone());
        let channel = control.register(0, quota).await.unwrap();
        let driver = CheckpointDriver::new(
            context.child("driver"),
            CheckpointConfig {
                checkpoints,
                scheme: schemes[0].clone(),
                blocker: control,
                strategy: Sequential,
                window: NZU64!(2),
                retry_timeout: NZDuration!(Duration::from_secs(1)),
            },
        )
        .start(channel);

        type Wire = driver::Message<TestScheme, Digest>;
        let evidence = if proof {
            let other = certificate(&schemes[1..], 2, Sha256::hash(&[b"other"]));
            vec![Wire::Proof(other).encode()]
        } else {
            // With four validators f = 1. Each dissenter signed a different alternative.
            schemes[1..=2]
                .iter()
                .zip([b"a", b"b"])
                .map(|(scheme, fork)| {
                    let item = Item {
                        epoch: Epoch::zero(),
                        height: Height::new(2),
                        digest: Sha256::hash(&[fork]),
                    };
                    Wire::Ack(Ack::sign(scheme, item).unwrap()).encode()
                })
                .collect()
        };
        let expected = Wire::Proof(base).encode();
        for (peer, message) in participants[1..].iter().zip(evidence) {
            let (mut sender, mut receiver) = oracle
                .control(peer.clone())
                .register(0, quota)
                .await
                .unwrap();
            for (from, to) in [(peer, local), (local, peer)] {
                let link = Link {
                    latency: Duration::from_millis(1),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                oracle
                    .add_link(from.clone(), to.clone(), link)
                    .await
                    .unwrap();
            }
            // Each link delivers in order. A reply proves the driver processed this peer's
            // evidence before the executor receives either input.
            let to = Recipients::One(local.clone());
            sender.send(to.clone(), message, false);
            sender.send(to, Wire::Request(Height::zero()).encode(), false);
            loop {
                let (_, reply) = receiver.recv().await.unwrap();
                if reply == expected[..] {
                    break;
                }
            }
        }

        report(&mut inbox, &[(1, 5), (2, 7)]);
        assert_eq!(executor.await.unwrap(), Err(Halt::Diverged(Height::new(2))));
        assert_eq!(parts.consumer.heights(), vec![1]);
        driver.await.unwrap();
    });
}

#[test]
fn the_executor_rechecks_evidence_after_storage_before_delivery() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(1));
        // The executor publishes the height after the archive write. Only then does
        // the subscriber report a conflict.
        let digest = checkpoints.subscribe(Height::new(1), move |_| {
            has_metric_value(&context.encode(), "executed_height", 1)
        });
        // Wait for the executor to register the subscriber before supplying the input.
        mailbox.block_at(Height::zero()).await.unwrap();
        report(&mut inbox, &[(1, 5)]);
        assert_eq!(executor.await.unwrap(), Err(Halt::Diverged(Height::new(1))));
        assert!(digest.await.is_err());
        assert!(parts.consumer.heights().is_empty());
    });
}

#[test]
fn a_checkpoint_of_an_executed_block_that_diverges_halts_the_executor() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts::default();
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;

        let checkpoints = TestCheckpoints::new(mailbox, NZU64!(1));
        let other = certificate(&schemes, 1, Sha256::hash(&[b"another block"]));
        checkpoints.report(Activity::Certified(other));
        assert_eq!(executor.await.unwrap(), Err(Halt::Diverged(Height::new(1))));
    });
}

type TestScheme = ed25519::Scheme<PublicKey>;
type TestCheckpoints = Checkpoints<TestScheme, Total>;

/// Returns a certificate of `digest` as checkpoint `checkpoint`, signed by three of the four validators.
fn certificate(
    schemes: &[TestScheme],
    checkpoint: u64,
    digest: Digest,
) -> Certificate<TestScheme, Digest> {
    let item = Item {
        epoch: Epoch::zero(),
        height: Height::new(checkpoint),
        digest,
    };
    let acks = schemes[..3]
        .iter()
        .map(|scheme| Ack::sign(scheme, item.clone()).unwrap())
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

        let (finals, mut hints) = channel(context.child("finals"), NZUsize!(1));
        for index in 1..=3 {
            let (finalized, _) = input(index, index);
            assert!(
                finals
                    .enqueue(mailbox::Final {
                        input: finalized.block,
                        after: index,
                    })
                    .accepted()
            );
        }
        assert_eq!(hints.try_recv().unwrap().after, 1);
        assert_eq!(hints.try_recv().unwrap().after, 3);
        assert!(hints.try_recv().is_err());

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
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts::default();
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        let reporter = checkpoints.clone();
        let mut first = inbox.clone();
        report(&mut first, &[(1, 1), (2, 1)]);
        report(&mut inbox, &[(3, 1)]);
        until(&context, || parts.consumer.heights().len() == 3).await;
        let newest = certificate(&schemes, 1, parts.consumer.block(3).digest());
        let older = certificate(&schemes, 0, parts.consumer.block(1).digest());
        assert_eq!(
            reporter.report(Activity::Certified(newest.clone())),
            Feedback::Ok
        );
        until(&context, || checkpoints.latest().is_some()).await;
        assert_eq!(checkpoints.latest().unwrap().item, newest.item);
        assert_eq!(checkpoints.report(Activity::Certified(older)), Feedback::Ok);
        assert_eq!(reporter.latest().unwrap().item, newest.item);

        // (checkpoint + 1) fits, but multiplying it by the interval overflows.
        let out_of_range = u64::MAX / 2;
        let height = Height::new(out_of_range);
        let digest = parts.consumer.block(3).digest();
        assert_eq!(
            checkpoints.subscribe(height, |_| false).await.unwrap(),
            None
        );
        let invalid = certificate(&schemes, out_of_range, digest);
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
        assert_eq!(*parts.adder.certified.lock(), vec![3]);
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
        let checkpoints = TestCheckpoints::new(mailbox, NZU64!(2));

        // Checkpoint zero certifies height one, which is not executed yet.
        let mut digest = checkpoints.subscribe(Height::zero(), |_| false);
        context.sleep(Duration::from_millis(10)).await;
        assert!((&mut digest).now_or_never().is_none());
        report(&mut inbox, &[(1, 5)]);
        let digest = digest.await.unwrap();
        until(&context, || parts.consumer.heights() == vec![1]).await;
        assert_eq!(digest, Some(parts.consumer.block(1).digest()));

        // An executed block answers at once.
        assert_eq!(
            checkpoints
                .subscribe(Height::zero(), |_| false)
                .await
                .unwrap(),
            digest
        );
    });
}

#[test]
fn certified_checkpoints_are_retained() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts::default();
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        let mut waiters = report(&mut inbox, &[(1, 1), (2, 1), (3, 1), (4, 1)]);
        until(&context, || parts.consumer.heights().len() == 4).await;
        for height in 1..=4 {
            parts.consumer.apply(height);
        }
        until_acknowledged(&context, &mut waiters[3]).await;

        // Checkpoint zero certifies height one.
        let newest = certificate(&schemes, 0, parts.consumer.block(1).digest());
        assert!(checkpoints.latest().is_none());
        assert_eq!(
            checkpoints.report(Activity::Certified(newest.clone())),
            Feedback::Ok
        );
        until(&context, || checkpoints.latest().is_some()).await;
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
fn checkpoint_start_executes_after_the_synced_block() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(2));
        let below = checkpoints.subscribe(Height::zero(), |_| false);
        let at = checkpoints.subscribe(Height::new(1), |_| false);

        // Inputs from marshal's floor are held until the chain has a base.
        let mut waiters = report(&mut inbox, &[(2, 1), (3, 2), (4, 3), (5, 4)]);
        context.sleep(Duration::from_millis(10)).await;
        assert!(!acknowledged(&mut waiters[0]));
        assert!(parts.consumer.heights().is_empty());
        assert!(mailbox.block_at(Height::zero()).await.is_none());

        // Inputs at or below the synced block are acknowledged without executing them.
        assert_eq!(mailbox.join_progress().await, Some(JoinProgress::Waiting));
        let base = certified(3, 2, 100);
        mailbox.sync_to(base.clone()).await;
        until_acknowledged(&context, &mut waiters[1]).await;
        assert!(acknowledged(&mut waiters[0]));

        // Recording the sync target can acknowledge inputs before the base is installed.
        until(&context, || parts.consumer.heights() == vec![4, 5]).await;
        assert_eq!(*parts.adder.synced.lock(), vec![3]);
        assert_eq!(*parts.adder.resumed.lock(), vec![3]);
        assert_eq!(*parts.adder.certified.lock(), vec![3]);
        assert_eq!(
            mailbox
                .block_at(Height::new(3))
                .await
                .map(|block| block.inner().clone()),
            Some(base.inner().clone())
        );
        assert_eq!(parts.consumer.totals(), vec![103, 107]);

        // A checkpoint below the base can no longer be answered, and the base answers its own.
        assert_eq!(below.await.unwrap(), None);
        assert_eq!(at.await.unwrap(), Some(base.digest()));
    });
}

#[test]
fn checkpoint_voting_starts_at_the_installed_base_even_after_restart() {
    for restart in [false, true] {
        deterministic::Runner::default().start(move |mut context| async move {
            let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
            let parts = Parts {
                adder: Adder {
                    reach: Reach::Update,
                    ..Adder::default()
                },
                checkpoint: true,
                ..Parts::default()
            };
            let (executor, mut inbox, mailbox) = parts.start(&context).await;
            let earlier = certified(5, 1, 99);
            let base = child(&earlier, 1);
            assert!(mailbox.sync_to(earlier.clone()).await);
            until(&context, || *parts.adder.synced.lock() == vec![5]).await;
            assert!(mailbox.sync_to(base.clone()).await);
            until(&context, || *parts.adder.resumed.lock() == vec![6]).await;
            assert_eq!(*parts.adder.certified.lock(), vec![6]);

            let (_executor, _inbox, mailbox) = if restart {
                // Advance the applied cursor before the first proof arrives.
                let mut waiters = report(&mut inbox, &[(7, 2)]);
                until(&context, || parts.consumer.heights() == vec![7]).await;
                parts.consumer.apply(7);
                until_acknowledged(&context, &mut waiters[0]).await;
                executor.abort();
                let _ = executor.await;
                let restarted_context = context.child("restarted");
                parts.start(&restarted_context).await
            } else {
                (executor, inbox, mailbox)
            };

            // The earlier target is adjacent and readable, but voting starts at the base.
            let mut checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(1));
            let first = checkpoints
                .restore(&mut context, &schemes[0], &Sequential)
                .await
                .unwrap();
            assert_eq!(first, Height::new(6));
            assert_eq!(
                checkpoints.subscribe(first, |_| false).await.unwrap(),
                Some(base.digest())
            );
            assert!(checkpoints.latest().is_none());

            let proof = certificate(&schemes, 6, base.digest());
            checkpoints.report(Activity::Certified(proof.clone()));
            let retained = mailbox.block_at(Height::new(5)).await.unwrap();
            assert_eq!(retained.digest(), earlier.digest());
            assert_eq!(checkpoints.latest().unwrap().encode(), proof.encode());
            // The callback log spans both runs. Each run reports the base once.
            let expected = if restart { vec![6, 6] } else { vec![6] };
            assert_eq!(*parts.adder.certified.lock(), expected);
        });
    }
}

#[test]
fn checkpoint_driver_votes_above_a_proofless_sync_base() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = ed25519::fixture(
            &mut context,
            b"_COMMONWARE_GLUE_EXECUTOR_PROOFLESS_SYNC_TEST",
            4,
        );
        let parts = Parts {
            adder: Adder {
                reach: Reach::Update,
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let earlier = certified(3, 1, 94);
        assert!(mailbox.sync_to(earlier.clone()).await);
        until(&context, || *parts.adder.synced.lock() == vec![3]).await;
        let mut base = earlier.clone();
        for _ in 4..=9 {
            base = child(&base, 1);
        }
        assert!(mailbox.sync_to(base.clone()).await);
        until(&context, || *parts.adder.resumed.lock() == vec![9]).await;

        // Apply past the next checkpoint without certifying it. The applied
        // cursor and the oldest archive entry now lie outside its interval.
        let mut waiters = report(&mut inbox, &[(10, 2), (11, 3), (12, 1)]);
        until(&context, || parts.consumer.heights() == vec![10, 11, 12]).await;
        for height in 10..=12 {
            parts.consumer.apply(height);
        }
        until_acknowledged(&context, &mut waiters[2]).await;
        executor.abort();
        let _ = executor.await;

        // The archive retains the first target at block 3. The continuous chain
        // starts at block 9, so the first vote after restart must be for block 11.
        let restarted = context.child("before_certification");
        let (executor, _inbox, mailbox) = parts.start(&restarted).await;
        let checkpoints = TestCheckpoints::new(mailbox, NZU64!(4));
        let first = checkpoints.first();
        assert_eq!(checkpoints.height(first), Some(Height::new(3)));
        assert_eq!(
            checkpoints.subscribe(first, |_| false).await.unwrap(),
            Some(earlier.digest())
        );
        assert_eq!(
            checkpoints
                .subscribe(first.next(), |_| false)
                .await
                .unwrap(),
            None
        );

        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            simulated::Config {
                max_size: 4096,
                max_peers_per_set: NZUsize!(4),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            participants.clone(),
        )
        .await;
        network.start();
        let quota = Quota::per_second(NonZeroU32::MAX);
        let local = &participants[0];
        let control = oracle.control(local.clone());
        let channel = control.register(0, quota).await.unwrap();
        let link = Link {
            latency: Duration::from_millis(1),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        let mut peers = Vec::new();
        for peer in &participants[1..=2] {
            for (from, to) in [(peer, local), (local, peer)] {
                oracle
                    .add_link(from.clone(), to.clone(), link.clone())
                    .await
                    .unwrap();
            }
            peers.push(
                oracle
                    .control(peer.clone())
                    .register(0, quota)
                    .await
                    .unwrap(),
            );
        }
        let driver = CheckpointDriver::new(
            context.child("driver"),
            CheckpointConfig {
                checkpoints: checkpoints.clone(),
                scheme: schemes[0].clone(),
                blocker: control,
                strategy: Sequential,
                window: NZU64!(1),
                retry_timeout: NZDuration!(Duration::from_secs(1)),
            },
        )
        .start(channel);

        let tip = child(&child(&base, 2), 3);
        let item = Item {
            epoch: Epoch::zero(),
            height: Height::new(2),
            digest: tip.digest(),
        };
        type Wire = driver::Message<TestScheme, Digest>;
        let codec = schemes[0].certificate_codec_config();
        loop {
            let (peer, message) = peers[0].1.recv().await.unwrap();
            assert_eq!(&peer, local);
            if let Wire::Ack(ack) = Wire::decode_cfg(message, &codec).unwrap() {
                assert_eq!(ack.item, item);
                assert!(ack.verify(&mut context, &schemes[0], &Sequential));
                break;
            }
        }
        assert!(checkpoints.latest().is_none());

        // The peers supply only the two votes needed to form a quorum with the driver.
        for ((sender, _), scheme) in peers.iter_mut().zip(&schemes[1..=2]) {
            let vote = Wire::Ack(Ack::sign(scheme, item.clone()).unwrap()).encode();
            assert_eq!(
                sender.send(Recipients::One(local.clone()), vote, false),
                vec![local.clone()]
            );
        }
        until(&context, || checkpoints.latest().is_some()).await;
        let (proof, block) = checkpoints.latest_retained().unwrap();
        assert_eq!(proof.item, item);
        assert_eq!(block.height(), Height::new(11));
        assert_eq!(block.digest(), tip.digest());

        driver.abort();
        let _ = driver.await;
        executor.abort();
        let _ = executor.await;

        let restarted = context.child("restarted");
        let (_executor, _inbox, mailbox) = parts.start(&restarted).await;
        let mut checkpoints = TestCheckpoints::new(mailbox, NZU64!(4));
        checkpoints
            .restore(&mut context, &schemes[0], &Sequential)
            .await
            .unwrap();
        let (restored, block) = checkpoints.latest_retained().unwrap();
        assert_eq!(restored.encode(), proof.encode());
        assert_eq!(block.digest(), tip.digest());
    });
}

#[test]
fn join_progress_tracks_the_recorded_target_until_restart() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let mut parts = Parts {
            adder: Adder {
                reach: Reach::Ignore,
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let genesis = Digested::<Total>::compute(parts.adder.genesis().await, &Sequential).await;
        let first = certificate(&schemes, 0, genesis.digest());
        assert!(
            mailbox
                .sync_to_with_proof(genesis.clone(), first.encode())
                .await
        );
        let mut inputs = report(&mut inbox, &[(0, 9), (1, 1)]);
        until_acknowledged(&context, &mut inputs[0]).await;

        // The application can still return genesis after the executor persists block 15.
        let mut target = genesis;
        for _ in 1..=15 {
            target = child(&target, 1);
        }
        let private = certificate(&schemes, 15, target.digest());
        assert!(
            mailbox
                .sync_to_with_proof(target.clone(), private.encode())
                .await
        );
        assert_eq!(
            mailbox.join_progress().await,
            Some(JoinProgress::Syncing(OutputIndex::zero()))
        );
        assert!(!acknowledged(&mut inputs[1]));
        executor.abort();
        let _ = executor.await;
        assert_eq!(mailbox.join_progress().await, None);

        // A restart begins at the newest persisted target without another peer reply.
        parts.adder.reach = Reach::Target;
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, mailbox) = parts.start(&restarted_context).await;
        let mut checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(1));
        checkpoints
            .restore(&mut context, &schemes[0], &Sequential)
            .await
            .unwrap();
        let (proof, block) = checkpoints.latest_retained().unwrap();
        assert_eq!(proof.encode(), private.encode());
        assert_eq!(block.digest(), target.digest());

        let mut next = report(&mut inbox, &[(16, 3)]);
        until(&context, || parts.consumer.heights() == vec![16]).await;
        assert_eq!(
            mailbox.join_progress().await,
            Some(JoinProgress::Based(OutputIndex::new(15)))
        );
        parts.consumer.apply(16);
        until_acknowledged(&context, &mut next[0]).await;
        assert_eq!(
            mailbox.join_progress().await,
            Some(JoinProgress::Based(OutputIndex::new(16)))
        );
    });
}

#[test]
fn sync_follows_newer_targets_and_resumes_after_a_crash() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            adder: Adder {
                reach: Reach::Update,
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, _, mailbox) = parts.start(&context).await;
        mailbox.sync_to(certified(3, 2, 100)).await;
        until(&context, || parts.adder.synced.lock().len() == 1).await;
        executor.abort();
        let _ = executor.await;

        // The persisted target restarts the sync, and only newer targets reach it.
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, mailbox) = parts.start(&restarted_context).await;
        assert_eq!(
            mailbox.join_progress().await,
            Some(JoinProgress::Syncing(OutputIndex::new(3)))
        );
        until(&context, || *parts.adder.synced.lock() == vec![3, 3]).await;
        assert!(mailbox.sync_to(certified(2, 1, 50)).await);
        assert!(mailbox.sync_to(certified(3, 2, 100)).await);
        let base = certified(6, 3, 200);
        assert!(mailbox.sync_to(base.clone()).await);
        until(&context, || *parts.adder.resumed.lock() == vec![6]).await;
        assert_eq!(
            mailbox
                .block_at(Height::new(6))
                .await
                .map(|block| block.inner().clone()),
            Some(base.inner().clone())
        );

        // Offers no longer matter once the chain has a base.
        assert!(!mailbox.sync_to(certified(9, 4, 300)).await);

        let mut waiters = report(&mut inbox, &[(6, 3), (7, 1)]);
        until_acknowledged(&context, &mut waiters[0]).await;
        until(&context, || parts.consumer.heights() == vec![7]).await;
        assert_eq!(parts.consumer.totals(), vec![201]);
    });
}

#[test]
#[should_panic(expected = "marshal's input differs from the one a state sync target executed")]
fn a_base_that_executed_another_input_halts() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        report(&mut inbox, &[(3, 5)]);
        mailbox.sync_to(certified(3, 2, 100)).await;
        let _ = executor.await;
    });
}

#[test]
fn a_recorded_update_releases_inputs_while_an_earlier_signal_is_pending() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let parts = Parts {
            adder: Adder {
                reach: Reach::Manual,
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;
        let base = certified(3, 2, 100);
        mailbox.sync_to(base.clone()).await;
        let mut waiters = report(&mut inbox, &[(4, 1), (5, 1), (6, 1), (7, 1), (8, 1)]);
        let first = child(&child(&base, 1), 1);
        mailbox.sync_to(first.clone()).await;
        let signals = &parts.adder.recordings;
        until(&context, || signals.lock().len() == 1).await;
        mailbox.sync_to(child(&child(&first, 1), 1)).await;
        until(&context, || signals.lock().len() == 2).await;
        assert!(!acknowledged(&mut waiters[0]));

        // Keep the signal for block 5 open while the application records block 7.
        signals.lock().pop().unwrap().send(()).unwrap();
        until_acknowledged(&context, &mut waiters[3]).await;
        assert!(waiters[..3].iter_mut().all(acknowledged));
        assert!(!acknowledged(&mut waiters[4]));
        let progress = Some(JoinProgress::Syncing(OutputIndex::new(7)));
        assert_eq!(mailbox.join_progress().await, progress);

        signals.lock().pop().unwrap().send(()).unwrap();
        context.sleep(Duration::from_millis(1)).await;
        assert_eq!(mailbox.join_progress().await, progress);
        assert!(!acknowledged(&mut waiters[4]));
    });
}

#[test]
fn sync_acknowledges_the_inputs_it_is_certain_to_reach() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            adder: Adder {
                reach: Reach::Record(8),
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;

        // Without a target, every input is held.
        let mut waiters = report(&mut inbox, &[(2, 1), (3, 2), (4, 1), (5, 1)]);
        context.sleep(Duration::from_millis(10)).await;
        assert!(!acknowledged(&mut waiters[0]));

        // The first target covers the inputs at or below it.
        let base = certified(3, 2, 100);
        mailbox.sync_to(base.clone()).await;
        until_acknowledged(&context, &mut waiters[1]).await;
        assert!(acknowledged(&mut waiters[0]));
        assert!(!acknowledged(&mut waiters[2]));

        // A recorded update covers the inputs up to it, and later inputs are held again.
        let recorded = child(&child(&base, 1), 1);
        mailbox.sync_to(recorded.clone()).await;
        until_acknowledged(&context, &mut waiters[3]).await;
        assert_eq!(
            mailbox.join_progress().await,
            Some(JoinProgress::Syncing(OutputIndex::new(5)))
        );
        assert!(acknowledged(&mut waiters[2]));
        let mut later = report(&mut inbox, &[(6, 1), (7, 1)]);
        context.sleep(Duration::from_millis(10)).await;
        assert!(!acknowledged(&mut later[0]));
        assert!(parts.adder.resumed.lock().is_empty());

        // The sync reaches the newest update, which covers the rest.
        let reached = child(&child(&child(&recorded, 1), 1), 1);
        mailbox.sync_to(reached.clone()).await;
        until(&context, || *parts.adder.resumed.lock() == vec![8]).await;
        until_acknowledged(&context, &mut later[1]).await;
        assert!(acknowledged(&mut later[0]));
        report(&mut inbox, &[(8, 1), (9, 4)]);
        until(&context, || parts.consumer.heights() == vec![9]).await;
        assert_eq!(parts.consumer.totals(), vec![reached.inner().total + 4]);
    });
}

#[test]
fn a_floor_jump_before_the_first_target_drops_the_held_inputs() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;

        // Marshal delivers from its old floor, then jumps to the installed one.
        let mut stale = report(&mut inbox, &[(1, 1), (2, 1)]);
        let mut waiters = report(&mut inbox, &[(10, 1), (11, 2)]);
        until_acknowledged(&context, &mut stale[1]).await;
        assert!(acknowledged(&mut stale[0]));
        assert!(!acknowledged(&mut waiters[0]));

        let base = certified(10, 1, 100);
        mailbox.sync_to(base.clone()).await;
        until(&context, || parts.consumer.heights() == vec![11]).await;
        assert!(acknowledged(&mut waiters[0]));
        assert_eq!(parts.consumer.totals(), vec![102]);
    });
}

#[test]
fn a_floor_jump_that_arrives_after_the_first_target_drops_the_held_inputs() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            adder: Adder {
                reach: Reach::Record(12),
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;

        // The first target reaches the executor before marshal's first input from the floor
        // installed for it, and covers the inputs held from the old floor.
        let mut stale = report(&mut inbox, &[(1, 1), (2, 1)]);
        let base = certified(10, 1, 100);
        mailbox.sync_to(base.clone()).await;
        until_acknowledged(&context, &mut stale[1]).await;
        let mut waiters = report(&mut inbox, &[(10, 1), (11, 2), (12, 3)]);
        until_acknowledged(&context, &mut waiters[0]).await;
        assert!(!acknowledged(&mut waiters[1]));

        // The sync reaches a newer target, and execution resumes after it.
        let reached = child(&child(&base, 2), 3);
        mailbox.sync_to(reached.clone()).await;
        until(&context, || *parts.adder.resumed.lock() == vec![12]).await;
        until_acknowledged(&context, &mut waiters[2]).await;
        report(&mut inbox, &[(13, 4)]);
        until(&context, || parts.consumer.heights() == vec![13]).await;
        assert_eq!(parts.consumer.totals(), vec![reached.inner().total + 4]);
    });
}

#[test]
#[should_panic(expected = "marshal skipped inputs after a state sync target")]
fn a_floor_jump_past_the_recorded_target_halts() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            adder: Adder {
                reach: Reach::Record(100),
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        mailbox.sync_to(certified(3, 2, 100)).await;
        report(&mut inbox, &[(4, 1), (6, 1)]);
        let _ = executor.await;
    });
}

#[test]
#[should_panic(expected = "marshal's input differs from the one a state sync target executed")]
fn a_target_that_executed_another_input_halts_once_the_input_arrives() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            adder: Adder {
                reach: Reach::Record(100),
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let base = certified(3, 2, 100);
        mailbox.sync_to(base.clone()).await;
        mailbox.sync_to(child(&child(&base, 1), 1)).await;
        report(&mut inbox, &[(3, 2), (4, 1), (5, 7)]);
        let _ = executor.await;
    });
}

#[test]
#[should_panic(expected = "marshal's input differs from the one a state sync target executed")]
fn restart_checks_inputs_against_earlier_sync_targets() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let parts = Parts {
            adder: Adder {
                reach: Reach::Record(100),
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, _inbox, mailbox) = parts.start(&context).await;
        assert!(mailbox.sync_to(certified(3, 2, 100)).await);
        assert!(mailbox.sync_to(certified(5, 1, 200)).await);
        executor.abort();
        let _ = executor.await;

        // The sync resumes at 5. Marshal still has to replay the input at 3.
        let restarted = context.child("restarted");
        let (executor, mut inbox, _mailbox) = parts.start(&restarted).await;
        report(&mut inbox, &[(3, 7)]);
        let _ = executor.await;
    });
}

#[test]
fn a_target_below_the_inputs_marshal_delivers_is_ignored() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;

        // Marshal already passed the input after block 3, so a base there would miss inputs.
        let mut waiters = report(&mut inbox, &[(10, 1), (11, 2)]);
        assert!(mailbox.sync_to(certified(3, 2, 100)).await);
        context.sleep(Duration::from_millis(10)).await;
        assert!(parts.adder.synced.lock().is_empty());
        assert!(!acknowledged(&mut waiters[0]));

        // A target the inputs continue from starts the sync.
        let base = certified(10, 1, 100);
        assert!(mailbox.sync_to(base.clone()).await);
        until_acknowledged(&context, &mut waiters[0]).await;
        until(&context, || parts.consumer.heights() == vec![11]).await;
        assert_eq!(parts.consumer.totals(), vec![102]);
    });
}

#[test]
fn a_floor_jump_after_the_base_redelivers_the_inputs_it_holds() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;

        // The sync reaches its target at once, before marshal's jump to the floor installed for
        // it, so the inputs held from marshal's old floor are admitted after the base.
        let mut stale = report(&mut inbox, &[(11, 2), (12, 3)]);
        let base = certified(10, 1, 100);
        assert!(mailbox.sync_to(base.clone()).await);
        until(&context, || parts.consumer.heights() == vec![11, 12]).await;

        // Marshal jumps back and delivers the same inputs again. They are not executed again,
        // and only their new acknowledgements wait on the consumer.
        let mut waiters = report(&mut inbox, &[(10, 1), (11, 2), (12, 3), (13, 4)]);
        until_acknowledged(&context, &mut waiters[0]).await;
        until_acknowledged(&context, &mut stale[0]).await;
        until_acknowledged(&context, &mut stale[1]).await;
        until(&context, || parts.consumer.heights() == vec![11, 12, 13]).await;
        assert!(!acknowledged(&mut waiters[1]));
        for height in 11..=13 {
            parts.consumer.apply(height);
        }
        for waiter in &mut waiters[1..] {
            until_acknowledged(&context, waiter).await;
        }
        assert_eq!(parts.consumer.totals(), vec![102, 105, 109]);
    });
}

#[test]
fn a_replayed_checkpoint_below_the_synced_base_is_ignored_after_restart() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        let base = certified(10, 1, 100);
        assert!(mailbox.sync_to(base.clone()).await);
        let mut waiters = report(&mut inbox, &[(10, 1), (11, 2)]);
        until(&context, || parts.consumer.heights() == vec![11]).await;
        parts.consumer.apply(11);
        until_acknowledged(&context, &mut waiters[1]).await;
        executor.abort();
        let _ = executor.await;

        // A late proof below the installed base names a block this node never executed.
        let restarted_context = context.child("restarted");
        let (executor, _inbox, mailbox) = parts.start(&restarted_context).await;
        let checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(1));
        let old = certificate(&schemes, 5, Sha256::hash(&[b"never executed"]));
        checkpoints.report(Activity::Certified(old));
        checkpoints.report(Activity::Certified(certificate(
            &schemes,
            10,
            base.digest(),
        )));
        assert_eq!(
            mailbox
                .block_at(Height::new(10))
                .await
                .map(|block| block.inner().clone()),
            Some(base.inner().clone())
        );
        assert!(executor.now_or_never().is_none());
    });
}

#[test]
fn a_target_above_the_synced_block_is_checked_once_executed() {
    deterministic::Runner::default().start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, CHECKPOINT_NAMESPACE, 4);
        let parts = Parts {
            adder: Adder {
                reach: Reach::Stale,
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, _, mailbox) = parts.start(&context).await;

        // The sync reaches block 3 although block 6 was offered meanwhile.
        let base = certified(3, 2, 100);
        let later = child(&child(&child(&base, 1), 1), 1);
        let first = certificate(&schemes, 3, base.digest());
        let second = certificate(&schemes, 6, later.digest());
        mailbox
            .sync_to_with_proof(base.clone(), first.encode())
            .await;
        until(&context, || *parts.adder.synced.lock() == vec![3]).await;
        executor.abort();
        let _ = executor.await;

        // The restarted sync can still reach the first target after a newer offer.
        let restarted = context.child("restarted");
        let (executor, _, mailbox) = parts.start(&restarted).await;
        let mut checkpoints = TestCheckpoints::new(mailbox.clone(), NZU64!(1));
        let mut restore = Box::pin(checkpoints.restore(&mut context, &schemes[0], &Sequential));
        assert!(restore.as_mut().now_or_never().is_none());
        mailbox
            .sync_to_with_proof(later.clone(), second.encode())
            .await;
        restore.await.unwrap();
        assert_eq!(checkpoints.latest().unwrap().encode(), first.encode());
        until(&context, || *parts.adder.resumed.lock() == vec![3]).await;

        executor.abort();
        let _ = executor.await;

        // A second restart loses the in-memory offers. Reproducing block 6 must publish
        // its archived certificate without another message from a peer.
        let installed = context.child("installed");
        let (_executor, mut inbox, mailbox) = parts.start(&installed).await;
        let mut checkpoints = TestCheckpoints::new(mailbox, NZU64!(1));
        let mut updates = checkpoints.subscribe_latest();
        checkpoints
            .restore(&mut context, &schemes[0], &Sequential)
            .await
            .unwrap();
        assert_eq!(updates.recv().await, Some(Height::new(3)));
        assert_eq!(checkpoints.latest().unwrap().encode(), first.encode());
        report(&mut inbox, &[(4, 1), (5, 1), (6, 1), (7, 1)]);
        until(&context, || parts.consumer.heights() == vec![4, 5, 6, 7]).await;
        assert_eq!(parts.consumer.block(6).inner(), later.inner());
        assert_eq!(updates.try_recv().unwrap(), Height::new(6));
        let (proof, block) = checkpoints.latest_retained().unwrap();
        assert_eq!(proof.encode(), second.encode());
        assert_eq!(block.digest(), later.digest());
        assert_eq!(*parts.adder.certified.lock(), vec![3, 3, 6]);
    });
}

#[test]
fn final_inputs_are_prepared_before_they_execute() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, _) = parts.start(&context).await;
        report_final(&mut inbox, &[(1, 5), (2, 7)]);
        until(&context, || sorted(&parts.adder.prepared) == vec![1, 2]).await;
        assert!(parts.consumer.heights().is_empty());

        // Once ordered, they execute without being prepared again.
        report(&mut inbox, &[(1, 5), (2, 7)]);
        until(&context, || parts.consumer.heights() == vec![1, 2]).await;
        assert_eq!(parts.consumer.totals(), vec![5, 12]);
        assert_eq!(sorted(&parts.adder.prepared), vec![1, 2]);
    });
}

#[test]
fn repeated_and_late_final_reports_are_not_prepared_again() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, _) = parts.start(&context).await;
        report_final(&mut inbox, &[(1, 5), (1, 5)]);
        until(&context, || sorted(&parts.adder.prepared) == vec![1]).await;

        // A report that repeats a prepared input, or follows its execution, prepares nothing.
        report(&mut inbox, &[(1, 5)]);
        report_final(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;
        report_final(&mut inbox, &[(1, 5)]);
        parts.consumer.apply(1);
        report_final(&mut inbox, &[(1, 5)]);
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(sorted(&parts.adder.prepared), vec![1]);
    });
}

#[test]
fn queued_inputs_are_prepared_but_one_that_executes_at_once_is_not() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, _) = parts.start(&context).await;

        // The first input executes as it arrives, and the others wait behind it.
        report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until(&context, || parts.consumer.heights() == vec![1, 2, 3]).await;
        assert_eq!(sorted(&parts.adder.prepared), vec![2, 3]);

        // An input that arrives once every earlier one executed has nothing to wait for.
        report(&mut inbox, &[(4, 1)]);
        until(&context, || parts.consumer.heights() == vec![1, 2, 3, 4]).await;
        assert_eq!(sorted(&parts.adder.prepared), vec![2, 3]);
    });
}

#[test]
fn redelivered_inputs_at_or_below_applied_are_not_prepared_after_restart() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until(&context, || parts.consumer.heights() == vec![1, 2, 3]).await;
        for height in 1..=3 {
            parts.consumer.apply(height);
        }
        until_acknowledged(&context, &mut waiters[2]).await;
        executor.abort();
        let _ = executor.await;
        assert_eq!(sorted(&parts.adder.prepared), vec![2, 3]);

        // Marshal redelivers the applied inputs, which are acknowledged without executing. The
        // next input executes at once, and only the one queued behind it is prepared, even as
        // marshal reports an applied one final again.
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, _) = parts.start(&restarted_context).await;
        let mut waiters = report(&mut inbox, &[(1, 5), (2, 7), (3, 3), (4, 1), (5, 2)]);
        report_final(&mut inbox, &[(2, 7)]);
        until_acknowledged(&context, &mut waiters[2]).await;
        until(&context, || parts.consumer.heights() == vec![1, 2, 3, 4, 5]).await;
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(sorted(&parts.adder.prepared), vec![2, 3, 5]);
    });
}

#[test]
fn nothing_is_prepared_without_a_base() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (_executor, mut inbox, mailbox) = parts.start(&context).await;

        // Inputs reported while the chain has no base are not prepared, before or after the base
        // is known.
        report_final(&mut inbox, &[(11, 2), (12, 3)]);
        report(&mut inbox, &[(11, 2), (12, 3)]);
        context.sleep(Duration::from_millis(10)).await;
        assert!(parts.adder.prepared.lock().is_empty());
        assert!(mailbox.sync_to(certified(10, 1, 100)).await);
        until(&context, || parts.consumer.heights() == vec![11, 12]).await;
        assert!(parts.adder.prepared.lock().is_empty());

        // Once it has a base, final inputs are prepared.
        report_final(&mut inbox, &[(13, 4)]);
        until(&context, || sorted(&parts.adder.prepared) == vec![13]).await;
    });
}

#[test]
fn execution_does_not_wait_for_preparation_and_aborts_it() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            adder: Adder {
                stall: true,
                ..Adder::default()
            },
            ..Parts::default()
        };
        let (_executor, mut inbox, _) = parts.start(&context).await;
        report_final(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until(&context, || sorted(&parts.adder.prepared) == vec![1, 2, 3]).await;

        // Preparations never finish, yet each input executes and is acknowledged, and the
        // preparation of each executed input is aborted.
        let mut waiters = report(&mut inbox, &[(1, 5), (2, 7)]);
        until(&context, || parts.consumer.heights() == vec![1, 2]).await;
        parts.consumer.apply(1);
        parts.consumer.apply(2);
        until_acknowledged(&context, &mut waiters[1]).await;
        until(&context, || sorted(&parts.adder.aborted) == vec![1, 2]).await;
    });
}

#[test]
fn a_burst_of_final_inputs_does_not_delay_execution() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        // Final reports can fill two acknowledgement windows before ordered delivery.
        let (executor, mut inbox, _) = parts
            .init_with_mailbox::<Marshal>(&context, Epoch::zero(), NZUsize!(32))
            .await;
        let _executor = executor.start(parts.marshal.clone());
        let finals: Vec<_> = (100..1_100).map(|index| (index, 1)).collect();
        report_final(&mut inbox, &finals);
        let before = parts.adder.clones.count();
        report(&mut inbox, &[(1, 5)]);
        until(&context, || parts.consumer.heights() == vec![1]).await;

        // The input executed before the executor cloned the application for most of the
        // preparations reported ahead of it.
        let at_execution = parts.adder.clones_at_execution.lock()[0];
        assert!(
            at_execution - before < 100,
            "execution waited for {} preparations",
            at_execution - before
        );
        // Even finished preparations keep a handle until ordered delivery. A second burst
        // must not accumulate more handles or prevent ordered work from starting.
        until(&context, || parts.adder.prepared.lock().len() >= 32).await;
        let full = parts.adder.clones.count();
        report_final(&mut inbox, &[(1_100, 1)]);
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(parts.adder.clones.count(), full);
        assert_eq!(
            sorted(&parts.adder.prepared),
            (100..132).collect::<Vec<_>>()
        );

        // The executor clones the adder for both executions and to prepare input 3.
        // Execution can finish before the preparation task gets its first poll.
        report(&mut inbox, &[(2, 1), (3, 1)]);
        until(&context, || parts.consumer.heights() == vec![1, 2, 3]).await;
        assert_eq!(parts.adder.clones.count() - full, 3);
    });
}

#[test]
fn preparation_runs_on_its_own_task() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (_executor, mut inbox, _) = parts.start(&context).await;

        // The second input is prepared as it queues, but its preparation is called on its own
        // task, which runs only once the executor yields, after the first input started
        // executing.
        report(&mut inbox, &[(1, 5), (2, 7)]);
        until(&context, || parts.consumer.heights() == vec![1, 2]).await;
        let events = parts.adder.events.lock().clone();
        let prepared = events.iter().position(|event| *event == Event::Prepared(2));
        let executed = events.iter().position(|event| *event == Event::Executed(1));
        assert!(executed.unwrap() < prepared.unwrap(), "{events:?}");
    });
}

#[test]
fn final_reports_of_redeliverable_inputs_are_not_prepared_after_restart() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts::default();
        let (executor, mut inbox, _) = parts.start(&context).await;
        let mut waiters = report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        until(&context, || parts.consumer.heights() == vec![1, 2, 3]).await;
        for height in 1..=3 {
            parts.consumer.apply(height);
        }
        until_acknowledged(&context, &mut waiters[2]).await;
        executor.abort();
        let _ = executor.await;
        assert_eq!(sorted(&parts.adder.prepared), vec![2, 3]);

        // Replay overtakes the early reports. Only the hint sent after replay can start work.
        let restarted_context = context.child("restarted");
        let (_executor, mut inbox, _) = parts.start(&restarted_context).await;
        report_final(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        report(&mut inbox, &[(1, 5), (2, 7), (3, 3)]);
        report_final(&mut inbox, &[(4, 1)]);
        until(&context, || sorted(&parts.adder.prepared) == vec![2, 3, 4]).await;
        report(&mut inbox, &[(4, 1)]);
        until(&context, || parts.consumer.heights() == vec![1, 2, 3, 4]).await;
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(sorted(&parts.adder.prepared), vec![2, 3, 4]);
    });
}

#[test]
fn floor_jumps_after_the_base_skip_early_reports_even_after_restart() {
    deterministic::Runner::default().start(|context| async move {
        let parts = Parts {
            adder: Adder {
                stall: true,
                ..Adder::default()
            },
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, mut inbox, mailbox) = parts.start(&context).await;
        assert!(mailbox.sync_to(certified(95, 1, 100)).await);
        until(&context, || parts.adder.resumed.lock().len() == 1).await;

        // Marshal is still behind the base. Preparation for 10 would stay pending forever
        // if a floor skipped it without delivering it.
        let mut first = report(&mut inbox, &[(8, 1)]);
        until_acknowledged(&context, &mut first[0]).await;
        report_final(&mut inbox, &[(10, 1)]);
        context.sleep(Duration::from_millis(10)).await;
        assert!(parts.adder.prepared.lock().is_empty());
        executor.abort();
        let _ = executor.await;

        // Ordered deliveries overtake queued hints from both sides of the first jump.
        let restarted = context.child("restarted");
        let (_executor, mut inbox, _) = parts.start(&restarted).await;
        let mut other = inbox.clone();
        report_final(&mut other, &[(10, 1)]);
        let mut jumps = report(&mut inbox, &[(40, 1)]);
        report_final(&mut other, &[(42, 1)]);
        jumps.extend(report(&mut inbox, &[(95, 1)]));
        report_final(&mut other, &[(96, 2)]);
        for waiter in &mut jumps {
            until_acknowledged(&context, waiter).await;
        }
        until(&context, || sorted(&parts.adder.prepared) == vec![96]).await;

        // The useful preparation stays pending until execution releases it.
        let mut next = report(&mut inbox, &[(96, 2)]);
        until(&context, || parts.consumer.heights() == vec![96]).await;
        parts.consumer.apply(96);
        until_acknowledged(&context, &mut next[0]).await;
        until(&context, || sorted(&parts.adder.aborted) == vec![96]).await;
        assert_eq!(sorted(&parts.adder.prepared), vec![96]);
        assert_eq!(parts.consumer.totals(), vec![102]);
    });
}

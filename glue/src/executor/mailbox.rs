//! Ingress for the engine's marshal and the executed chain for consumers.

use bytes::Bytes;
use commonware_actor::{
    Feedback,
    mailbox::{Policy, Sender},
};
use commonware_consensus::{
    Block, Reporter,
    marshal::{Delivery, Finalized, Ledger, Linear, Reported},
    simplex::marshal::ancestry::BlockProvider,
    types::{Epoch, Height, OutputIndex, Round},
};
use commonware_cryptography::{Digested, Digestible};
use commonware_utils::{Acknowledgement as _, channel::oneshot, sync::Mutex};
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    future::Future,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

pub(super) type Subscriber<B> = oneshot::Sender<Option<<B as Digestible>::Digest>>;

type Guards<D> = Arc<Mutex<BTreeMap<Height, Box<dyn Fn(D) -> bool + Send>>>>;

/// A driver slot owns the check for its block until the slot is discarded.
pub(super) struct Guard<D> {
    guards: Guards<D>,
    height: Height,
}

impl<D> Drop for Guard<D> {
    fn drop(&mut self) {
        self.guards.lock().remove(&self.height);
    }
}

pub(super) type Publish<B> = Box<dyn FnOnce(&Digested<B>) + Send>;

/// An input the engine's marshal finalized.
pub(super) struct Input<I: Block, A>(pub(super) Finalized<I, A>);

/// Keeps every input, in order.
impl<I, A> Policy for Input<I, A>
where
    I: Block,
    A: Send + 'static,
{
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, input: Self) {
        overflow.push_back(input);
    }
}

/// An input that is final but not yet delivered in the finalized stream.
pub(super) struct Final<I: Block> {
    pub input: Digested<I>,
    /// Index of the last ordered delivery when marshal sent this hint.
    pub after: u64,
}

/// Keep only the newest overflow hint when the ready queue fills.
impl<I: Block> Policy for Final<I> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, input: Self) {
        overflow.clear();
        overflow.push_back(input);
    }
}

/// A verified certificate awaiting a match against local execution.
pub(super) struct Certified<B: Digestible> {
    pub digest: B::Digest,
    pub proof: Bytes,
    pub publish: Publish<B>,
}

/// Verifies and publishes a matched proof recovered from the archive.
pub(super) type Recover<B> = Box<dyn FnMut(&Digested<B>, Bytes) + Send>;

/// Registers the driver to recover the durable checkpoint and any later sync targets.
pub(super) struct Restore<B: Digestible> {
    pub response: oneshot::Sender<Height>,
    pub recover: Recover<B>,
}

/// The input index through which the executor can safely accept a marshal floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum JoinProgress {
    /// No checkpoint has been persisted.
    Waiting,
    /// The application must reach at least this index.
    Syncing(OutputIndex),
    /// The consumer has applied through this index.
    Based(OutputIndex),
}

/// A request to the executor.
pub(super) enum Message<B: Digestible> {
    /// Returns the executed block at `height`, if retained.
    Block {
        height: Height,
        response: oneshot::Sender<Option<Digested<B>>>,
    },
    /// Subscribes to a checkpoint digest. Returns None if the block is unavailable.
    Subscribe {
        height: Height,
        subscriber: Subscriber<B>,
    },
    /// Allows pruning executed blocks, and the inputs they executed, below `below`.
    Prune { below: Height },
    /// A checkpoint certifies a block at `height`.
    Certified {
        height: Height,
        certificate: Certified<B>,
    },
    /// Waits for installation and returns the newest durable block and proof.
    Restore(Restore<B>),
    /// More validators than can be faulty signed a block other than the executed one at
    /// `height`.
    Diverged { height: Height },
    /// Offers `block` as a verified state sync target and answers whether
    /// the chain still has no base.
    Target {
        block: Digested<B>,
        proof: Option<Bytes>,
        response: oneshot::Sender<bool>,
    },
    /// Returns the highest index a floor can cover without skipping a required input.
    JoinProgress {
        response: oneshot::Sender<JoinProgress>,
    },
}

/// Keeps every request in order, and drops reads whose caller left.
impl<B: Digestible> Policy for Message<B> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        if let Self::Block { response, .. } = &message
            && response.is_closed()
        {
            return;
        }
        overflow.push_back(message);
    }
}

/// The executor's ingress for the engine's marshal, which reports finalized inputs to it, and
/// final inputs before it orders them.
///
/// Final inputs arrive on an ingress of their own, which the executor serves only once it has
/// nothing else to do, so a backlog of them never delays ordered inputs, execution, or
/// acknowledgements.
pub struct Inbox<U: Delivery> {
    sender: Sender<Input<U::Block, U::Acknowledgement>>,
    finals: Sender<Final<U::Block>>,
    last_index: Arc<AtomicU64>,
}

impl<U: Delivery> Clone for Inbox<U> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            finals: self.finals.clone(),
            last_index: self.last_index.clone(),
        }
    }
}

impl<U: Delivery> Inbox<U> {
    pub(super) fn new(
        sender: Sender<Input<U::Block, U::Acknowledgement>>,
        finals: Sender<Final<U::Block>>,
    ) -> Self {
        Self {
            sender,
            finals,
            last_index: Arc::default(),
        }
    }
}

impl<U: Delivery> Reporter for Inbox<U> {
    type Activity = U;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match activity.reported() {
            Reported::Finalized(input) => {
                self.last_index.store(input.index.get(), Ordering::Relaxed);
                self.sender.enqueue(Input(input))
            }
            // The executor executes every input on its own, so boundaries carry nothing for it.
            Reported::Boundary(boundary) => {
                boundary.acknowledgement.acknowledge();
                Feedback::Ok
            }
            Reported::Final(input) => self.finals.enqueue(Final {
                input,
                after: self.last_index.load(Ordering::Relaxed),
            }),
            Reported::Advisory => Feedback::Ok,
        }
    }
}

/// The executor stopped, so the executed chain no longer serves requests.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("executor stopped")]
pub struct Stopped;

/// The executed chain, for its consumers.
///
/// The executed chain is [`Linear`]: the block at height `h` executed the input at index `h`, and
/// its parent is the block at height `h - 1`.
pub struct Mailbox<B: Block> {
    sender: Sender<Message<B>>,
    guards: Guards<B::Digest>,
    ack_window: NonZeroUsize,
    /// The epoch for new checkpoints.
    epoch: Epoch,
}

impl<B: Block> Clone for Mailbox<B> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            guards: Arc::clone(&self.guards),
            ack_window: self.ack_window,
            epoch: self.epoch,
        }
    }
}

impl<B: Block> Mailbox<B> {
    pub(super) fn new(sender: Sender<Message<B>>, ack_window: NonZeroUsize, epoch: Epoch) -> Self {
        Self {
            sender,
            guards: Arc::default(),
            ack_window,
            epoch,
        }
    }

    /// Returns the epoch for new checkpoints.
    pub(super) const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Returns the executed block at `height`, if retained, or `None` once the executor stopped.
    pub async fn block_at(&self, height: Height) -> Option<Digested<B>> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Block { height, response });
        receiver.await.ok().flatten()
    }

    /// Register before collecting evidence, even while the executor waits for storage.
    pub(super) fn guard(
        &self,
        height: Height,
        conflicts: impl Fn(B::Digest) -> bool + Send + 'static,
    ) -> Guard<B::Digest> {
        let mut guards = self.guards.lock();
        let Entry::Vacant(entry) = guards.entry(height) else {
            panic!("duplicate checkpoint slot");
        };
        entry.insert(Box::new(conflicts));
        Guard {
            guards: Arc::clone(&self.guards),
            height,
        }
    }

    pub(super) fn conflicts(&self, height: Height, digest: B::Digest) -> bool {
        self.guards
            .lock()
            .get(&height)
            .is_some_and(|check| check(digest))
    }

    /// Requests the executed digest.
    pub(super) fn subscribe(&self, height: Height, subscriber: Subscriber<B>) {
        let _ = self
            .sender
            .enqueue(Message::Subscribe { height, subscriber });
    }

    /// Reports a verified checkpoint for the block at `height`.
    pub(super) fn certified(&self, height: Height, certificate: Certified<B>) -> Feedback {
        self.sender.enqueue(Message::Certified {
            height,
            certificate,
        })
    }

    pub(super) async fn restore(&self, recover: Recover<B>) -> Result<Height, Stopped> {
        let (response, receiver) = oneshot::channel();
        let _ = self
            .sender
            .enqueue(Message::Restore(Restore { response, recover }));
        receiver.await.map_err(|_| Stopped)
    }

    /// Reports that more validators than can be faulty signed another block at `height`.
    pub(super) fn diverged(&self, height: Height) -> Feedback {
        self.sender.enqueue(Message::Diverged { height })
    }

    /// Offers a verified `block` as a state sync target when the chain has no base.
    ///
    /// Verify every target before offering it. The driver can sign the installed base
    /// even if the executor skipped execution of that block. Only a higher target
    /// moves the sync forward. Returns whether the chain still has no base.
    ///
    /// This offer carries only the block. Use [`probe::join`](fn@super::probe::join) to retain its certificate
    /// so the executor can serve the checkpoint and prune earlier blocks after installation.
    pub async fn sync_to(&self, block: Digested<B>) -> bool {
        self.offer(block, None).await
    }

    /// Offers a verified sync target with its encoded checkpoint certificate.
    pub(super) async fn sync_to_with_proof(&self, block: Digested<B>, proof: Bytes) -> bool {
        self.offer(block, Some(proof)).await
    }

    async fn offer(&self, block: Digested<B>, proof: Option<Bytes>) -> bool {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Target {
            block,
            proof,
            response,
        });
        receiver.await.unwrap_or(false)
    }

    /// Returns the safe floor bound, or `None` if the executor stopped.
    pub(super) async fn join_progress(&self) -> Option<JoinProgress> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::JoinProgress { response });
        receiver.await.ok()
    }
}

impl<B: Block> Ledger for Mailbox<B> {
    type Block = B;
    type Error = Stopped;

    async fn prune(&self, below: OutputIndex) -> Result<(), Stopped> {
        let below = Height::new(below.get());
        if self.sender.enqueue(Message::Prune { below }).accepted() {
            Ok(())
        } else {
            Err(Stopped)
        }
    }

    fn ack_window(&self) -> NonZeroUsize {
        self.ack_window
    }
}

impl<B: Block> Linear for Mailbox<B> {}

impl<B: Block> BlockProvider for Mailbox<B> {
    type Block = B;

    fn subscribe_parent(
        &self,
        block: &Digested<B>,
        _bound: Option<Round>,
    ) -> impl Future<Output = Option<Digested<B>>> + Send + 'static {
        let mailbox = self.clone();
        let parent = block.inner().height().previous();
        async move { mailbox.block_at(parent?).await }
    }
}

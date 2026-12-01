//! Mailbox for the [`super::Stateful`] actor.

use crate::stateful::{Application, actor::core::verifications::VerificationRequest};
use commonware_actor::{
    Feedback,
    mailbox::{Overflow, Policy, Sender},
};
use commonware_consensus::{
    Application as ConsensusApplication, CertifiableBlock, Epochable, Handoff, Reporter, Viewable,
    marshal::{
        Update,
        blocks::{Ancestry, Blocks},
    },
};
use commonware_cryptography::{Digested, Digestible};
use commonware_runtime::telemetry::traces::TracedExt as _;
use commonware_utils::{
    acknowledgement::Exact,
    channel::{fallible::OneshotExt, oneshot},
};
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
    task::{Context, Poll},
};
use tracing::{Span, info_span};

/// A weak reference to a [`Digested`] block that keeps its digest.
///
/// The request future holds a strong reference until the response arrives. Dropping the future
/// releases that reference. The weak handle does not keep the body alive.
pub(in crate::stateful::actor) struct WeakBlock<B: Digestible> {
    body: Weak<B>,
    digest: B::Digest,
}

impl<B: Digestible> WeakBlock<B> {
    /// Creates a weak reference to `block`.
    pub(in crate::stateful::actor) fn new(block: &Digested<B>) -> Self {
        Self {
            body: Arc::downgrade(&block.inner_shared()),
            digest: block.digest(),
        }
    }

    /// Returns the block, or `None` if every strong reference has been dropped.
    pub(in crate::stateful::actor) fn upgrade(&self) -> Option<Digested<B>> {
        self.body
            .upgrade()
            .map(|body| Digested::precomputed(body, self.digest))
    }
}

/// Response channel for a caller-scoped verification request.
pub(in crate::stateful::actor) struct Verification {
    response: oneshot::Sender<bool>,
}

impl Verification {
    /// Resolves once the caller drops its response channel.
    pub(in crate::stateful::actor) fn poll_cancelled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.response.poll_closed(cx)
    }

    /// Returns whether the caller has dropped its response channel.
    pub(in crate::stateful::actor) fn is_cancelled(&self) -> bool {
        self.response.is_closed()
    }

    /// Sends the verdict, dropping it if the request was cancelled.
    pub(in crate::stateful::actor) fn respond(self, valid: bool) {
        self.response.send_lossy(valid);
    }
}

/// Response channel for a proposal request, by request kind.
pub(in crate::stateful::actor) enum Proposal<B> {
    /// A proposal on a parent that has not yet certified: the block under the application's
    /// decision, or [`Handoff::Wait`] if none is built.
    Prepare(oneshot::Sender<Handoff<B>>),
    /// An ordinary proposal: the block, or `None` if none is built.
    Propose(oneshot::Sender<Option<B>>),
}

impl<B> Proposal<B> {
    /// Resolves once the caller drops its response channel.
    pub(in crate::stateful::actor) fn poll_cancelled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match self {
            Self::Prepare(response) => response.poll_closed(cx),
            Self::Propose(response) => response.poll_closed(cx),
        }
    }

    /// Returns whether the caller has dropped its response channel.
    pub(in crate::stateful::actor) fn is_cancelled(&self) -> bool {
        match self {
            Self::Prepare(response) => response.is_closed(),
            Self::Propose(response) => response.is_closed(),
        }
    }

    /// Answers that no block was built.
    pub(in crate::stateful::actor) fn decline(self) {
        match self {
            Self::Prepare(response) => {
                response.send_lossy(Handoff::Wait);
            }
            Self::Propose(response) => {
                response.send_lossy(None);
            }
        }
    }
}

/// The inputs and response of a request to prepare or propose a block.
///
/// The request holds its parent weakly, so caller cancellation releases the caller's reference
/// to the parent's body. The request also holds `blocks`, whose shared suffix walk may already
/// retain a body.
pub(super) struct ProposalRequest<E, A>
where
    A: Application<E>,
{
    pub(super) span: Span,
    pub(super) context: (E, A::Context),
    pub(super) parent: WeakBlock<A::Block>,
    pub(super) blocks: Blocks<A::Block>,
    pub(super) upstream: A::Input,
    pub(super) proposal: Proposal<Digested<A::Block>>,
}

/// Messages processed by the actor loop.
pub(super) enum Message<E, A>
where
    A: Application<E>,
{
    /// A request to prepare or propose a block.
    Propose(ProposalRequest<E, A>),

    /// A request to verify a block.
    Verify(VerificationRequest<E, A>),

    /// A finalized block and its marshal acknowledgement.
    Finalized {
        span: Span,
        block: Digested<A::Block>,
        acknowledgement: Exact,
    },

    /// Requests the database set (see [`Mailbox::subscribe_databases`]).
    SubscribeDatabases {
        response: oneshot::Sender<A::Databases>,
    },
}

impl<E, A> Message<E, A>
where
    A: Application<E>,
{
    fn is_obsolete(&self) -> bool {
        match self {
            Self::Propose(request) => request.proposal.is_cancelled(),
            Self::Verify(request) => request.verification.is_cancelled(),
            Self::SubscribeDatabases { response } => response.is_closed(),
            Self::Finalized { .. } => false,
        }
    }
}

/// FIFO overflow for reliable messages that do not fit in the bounded mailbox.
///
/// Caller-scoped requests are discarded after their response channel closes.
pub(super) struct Pending<E, A>(VecDeque<Message<E, A>>)
where
    A: Application<E>;

impl<E, A> Default for Pending<E, A>
where
    A: Application<E>,
{
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<E, A> Overflow<Message<E, A>> for Pending<E, A>
where
    A: Application<E>,
{
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn drain<F>(&mut self, mut push: F)
    where
        F: FnMut(Message<E, A>) -> Option<Message<E, A>>,
    {
        while let Some(message) = self.0.pop_front() {
            if message.is_obsolete() {
                continue;
            }

            if let Some(message) = push(message) {
                self.0.push_front(message);
                break;
            }
        }
    }
}

impl<E, A> Policy for Message<E, A>
where
    A: Application<E>,
{
    type Overflow = Pending<E, A>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        if message.is_obsolete() {
            return;
        }
        overflow.0.push_back(message);
    }
}

/// Handle to the [`Stateful`](super::Stateful) actor.
///
/// Implements the consensus [`Application`](commonware_consensus::Application) and receives
/// finalized blocks from marshal as a [`Reporter`]. The mailbox forwards proposal, verification,
/// and reporting calls to the actor. If the actor stops before responding, `prepare` returns
/// [`Handoff::Wait`], `propose` returns `None`, and `verify` panics with "stateful actor dropped
/// during verify".
pub struct Mailbox<E, A>
where
    A: Application<E>,
{
    sender: Sender<Message<E, A>>,
}

impl<E, A> Clone for Mailbox<E, A>
where
    A: Application<E>,
{
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }
}

impl<E, A> Mailbox<E, A>
where
    E: Send + 'static,
    A: Application<E>,
{
    /// Creates a mailbox from the send half of the actor's message channel.
    pub(super) const fn new(sender: Sender<Message<E, A>>) -> Self {
        Self { sender }
    }

    /// Returns the database set once startup completes.
    ///
    /// Resolves after the set is attached to the resolvers that serve peers (and after state sync,
    /// if it runs). After startup, each call resolves when the actor reaches it in mailbox order.
    ///
    /// Holders MUST NOT prune these databases. [`Stateful`](super::Stateful) prunes according to
    /// [`Config::prune_config`](crate::stateful::Config::prune_config) and never past the history
    /// needed for crash recovery.
    ///
    /// # Panics
    ///
    /// Panics if the actor stops before replying.
    pub async fn subscribe_databases(&self) -> A::Databases {
        let (response, receiver) = oneshot::channel();
        let _ = self
            .sender
            .enqueue(Message::SubscribeDatabases { response });
        receiver
            .await
            .expect("stateful actor dropped during subscribe_databases")
    }
}

impl<E, A> ConsensusApplication<E> for Mailbox<E, A>
where
    E: Send + 'static,
    A: Application<E>,
{
    type SigningScheme = A::SigningScheme;
    type Context = A::Context;
    type Block = A::Block;
    type Input = A::Input;

    /// Builds through [`Application::prepare`] on the actor, which owns the database batches.
    async fn prepare(
        &mut self,
        context: (E, Self::Context),
        Ancestry { parent, blocks }: Ancestry<Self::Block>,
        upstream: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        // The actor holds only a weak parent reference, so dropping this future releases its
        // strong reference to the parent even while the request is queued.
        let (response, receiver) = oneshot::channel();
        let span = info_span!(
            "stateful.mailbox.prepare",
            epoch = context.1.epoch().traced(),
            view = context.1.view().traced()
        );
        let _ = self.sender.enqueue(Message::Propose(ProposalRequest {
            span,
            context,
            parent: WeakBlock::new(&parent),
            blocks,
            upstream,
            proposal: Proposal::Prepare(response),
        }));
        let result = receiver.await.unwrap_or(Handoff::Wait);
        drop(parent);
        result
    }

    async fn propose(
        &mut self,
        context: (E, Self::Context),
        Ancestry { parent, blocks }: Ancestry<Self::Block>,
        upstream: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        // The actor holds only a weak parent reference, so dropping this future releases its
        // strong reference to the parent even while the request is queued.
        let (response, receiver) = oneshot::channel();
        let span = info_span!(
            "stateful.mailbox.propose",
            epoch = context.1.epoch().traced(),
            view = context.1.view().traced()
        );
        let _ = self.sender.enqueue(Message::Propose(ProposalRequest {
            span,
            context,
            parent: WeakBlock::new(&parent),
            blocks,
            upstream,
            proposal: Proposal::Propose(response),
        }));
        let result = receiver.await.ok().flatten();
        drop(parent);
        result
    }

    async fn verify(
        &mut self,
        context: (E, Self::Context),
        block: Digested<Self::Block>,
        Ancestry { parent, blocks }: Ancestry<Self::Block>,
    ) -> bool {
        // The actor holds only weak body references, so dropping this future releases its strong
        // references to the bodies even while the request is queued.
        let (response, receiver) = oneshot::channel();
        let span = info_span!(
            "stateful.mailbox.verify",
            epoch = context.1.epoch().traced(),
            view = context.1.view().traced()
        );
        let _ = self.sender.enqueue(Message::Verify(VerificationRequest {
            span,
            block: WeakBlock::new(&block),
            parent: WeakBlock::new(&parent),
            blocks,
            verification: Verification { response },
        }));

        let result = receiver
            .await
            .expect("stateful actor dropped during verify");
        drop((block, parent));
        result
    }
}

impl<E, A> Reporter for Mailbox<E, A>
where
    E: Send + 'static,
    A: Application<E>,
{
    type Activity = Update<A::Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let message = match activity {
            Update::Tip(_, _, _) => return Feedback::Ok,
            Update::Block(block, acknowledgement) => {
                let context = block.context();
                let span = info_span!(
                    "stateful.mailbox.finalized",
                    epoch = context.epoch().traced(),
                    view = context.view().traced(),
                    digest = %block.digest()
                );
                Message::Finalized {
                    span,
                    block,
                    acknowledgement,
                }
            }
        };

        self.sender.enqueue(message)
    }
}

#[cfg(test)]
mod tests {
    use super::Mailbox;
    use crate::stateful::tests::mocks::{TestApp, TestBlock, digested};
    use commonware_actor::{Feedback, mailbox};
    use commonware_consensus::{Reporter as _, marshal::Update};
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{
        NZUsize,
        acknowledgement::{Acknowledgement as _, Exact},
    };

    /// Once every mailbox is dropped, the receiver yields the queued finalization reports and then
    /// reports the channel closed. Dropping an unacknowledged report cancels its acknowledgement.
    #[rstest::rstest]
    #[case::receiver_drop(false)]
    #[case::ingress_exhaustion(true)]
    fn queued_finalizations_do_not_keep_ingress_open(#[case] drain: bool) {
        deterministic::Runner::default().start(|context| async move {
            let (sender, mut receiver) = mailbox::new(context.child("mailbox"), NZUsize!(1));
            let mut mailbox: Mailbox<deterministic::Context, TestApp> = Mailbox::new(sender);

            // The second report overflows the one-slot channel and is retained.
            let (first_ack, first_receipt) = Exact::handle();
            let (second_ack, second_receipt) = Exact::handle();
            assert_eq!(
                mailbox.report(Update::Block(digested(TestBlock::new(1, 1)), first_ack)),
                Feedback::Ok,
            );
            assert_eq!(
                mailbox.report(Update::Block(digested(TestBlock::new(2, 2)), second_ack)),
                Feedback::Backoff,
            );

            // Once the last mailbox drops, draining yields both reports, then the closed channel.
            drop(mailbox);
            if drain {
                let first = receiver
                    .recv()
                    .await
                    .expect("first report must be retained");
                let second = receiver
                    .recv()
                    .await
                    .expect("overflow report must be retained");
                assert!(receiver.recv().await.is_none());
                drop((first, second));
            }

            // Reports dropped unacknowledged cancel their acknowledgements.
            drop(receiver);
            assert!(first_receipt.await.is_err());
            assert!(second_receipt.await.is_err());
        });
    }
}

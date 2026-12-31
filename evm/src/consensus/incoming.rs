//! A follower can execute a known child while sealing the parent.
//! Marshal owns the requests. A hint never keeps a block alive.
//!
//! ```text
//! verify or finalize C    offer C ------------------> process C
//! parent P                  execute P -> seal P         |   |
//!                                      +-> execute C ---+   +-> seal C
//! ```

use commonware_actor::Feedback;
use commonware_consensus::{
    Application, Block, Handoff, Reporter,
    simplex::marshal::{Update, ancestry::Ancestry},
};
use commonware_cryptography::{Digested, Digestible as _, keccak256::Digest};
use commonware_utils::sync::{Mutex, Notify};
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
};

struct Child<B> {
    parent: Digest,
    digest: Digest,
    block: Weak<B>,
}

pub(super) struct Incoming<B> {
    children: Mutex<VecDeque<Child<B>>>,
    offered: Notify,
}

impl<B> Default for Incoming<B> {
    fn default() -> Self {
        Self {
            children: Mutex::new(VecDeque::new()),
            offered: Notify::new(),
        }
    }
}

impl<B: Block<Digest = Digest>> Incoming<B> {
    pub(super) fn offer(&self, block: &Digested<B>) {
        let mut children = self.children.lock();
        children.retain(|entry| entry.digest != block.digest() && entry.block.strong_count() != 0);

        // Keep at most the finalized delivery window. Losing a hint only
        // postpones execution until the application receives the request.
        if children.len() == super::orchestrator::PENDING_ACKS {
            children.pop_front();
        }
        children.push_back(Child {
            parent: block.inner().parent(),
            digest: block.digest(),
            block: Arc::downgrade(&block.inner_shared()),
        });
        drop(children);
        self.offered.notify_waiters();
    }

    // A hint can arrive between advancing the image and sealing the
    // block. Subscribe before inspecting the queue to cover both orders.
    pub(super) async fn available(&self, parent: Digest) {
        loop {
            let offered = self.offered.notified();
            if self
                .children
                .lock()
                .iter()
                .any(|entry| entry.parent == parent && entry.block.strong_count() != 0)
            {
                return;
            }
            offered.await;
        }
    }

    pub(super) fn child(&self, parent: Digest) -> Option<(Digest, Arc<B>)> {
        let mut children = self.children.lock();
        let index = children.iter().rposition(|entry| entry.parent == parent)?;
        let child = children.remove(index)?;
        Some((child.digest, child.block.upgrade()?))
    }
}

/// Forward every request, reply and acknowledgement to Stateful unchanged.
#[derive(Clone)]
pub(super) struct Mailbox<M, B> {
    pub inner: M,
    pub incoming: Arc<Incoming<B>>,
}

impl<M, B> Reporter for Mailbox<M, B>
where
    M: Reporter<Activity = Update<B>>,
    B: Block<Digest = Digest> + Clone,
{
    type Activity = Update<B>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        if let Update::Block(block, _) = &update {
            self.incoming.offer(block);
        }
        self.inner.report(update)
    }
}

impl<E, M, B> Application<E> for Mailbox<M, B>
where
    M: Application<E, Block = B>,
    B: Block<Digest = Digest> + Clone,
{
    type Verifier = M::Verifier;
    type Context = M::Context;
    type Block = B;
    type Input = M::Input;

    fn prepare(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<B>,
        input: Self::Input,
    ) -> impl Future<Output = Handoff<Digested<B>>> + Send {
        self.inner.prepare(context, ancestry, input)
    }

    fn propose(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<B>,
        input: Self::Input,
    ) -> impl Future<Output = Option<Digested<B>>> + Send {
        self.inner.propose(context, ancestry, input)
    }

    fn verify(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<B>,
    ) -> impl Future<Output = bool> + Send {
        if let Some(block) = ancestry.peek() {
            self.incoming.offer(block);
        }
        self.inner.verify(context, ancestry)
    }
}

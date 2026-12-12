//! Custody and lookups: staged and subscribed blocks, block and certificate lookups, progress.
//!
//! A staged block is written to the custody stream at once and its token resolves when the cut
//! covering it is durable. A subscription resolves when the exact block is held durably; the
//! broadcast buffer can supply it, but a subscription never starts a peer fetch.

use super::{Error, Event, Ledger, PartKey, Waiters};
use crate::{
    Reporter,
    multimmit::{
        actors::util::Completion,
        marshal::{
            input::{Message, Reply},
            store::blocks::{Inserted, Stream},
            types::{LqcVerifier, MarshalProgress, OutputIndex, Update},
            wire::Key,
        },
        scheme::Scheme,
        types::{Artifact, BlockRef, Body, CertificateId, Lqc, TransactionBlock},
    },
};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Hasher, PublicKey};
use commonware_macros::select;
use commonware_resolver::Resolver;
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::channel::oneshot;
use std::sync::Arc;

const OVERSIZED: &str = "the encoded block exceeds the configured maximum";
const OUTSIDE_RETENTION: &str = "the block is outside the retained chain range";

/// A certificate request waiting for its L-QC.
pub(super) struct CertificateWaiter<S: Scheme, D: commonware_cryptography::Digest> {
    id: CertificateId<D>,
    fetch: bool,
    reply: Reply<Option<Arc<Lqc<S, D>>>>,
}

/// A progress subscription waiting for progress to differ from `since`.
pub(super) struct ProgressWaiter<D: commonware_cryptography::Digest> {
    since: MarshalProgress<D>,
    reply: Reply<MarshalProgress<D>>,
}

impl<E, H, S, B, P, R, V, A> Ledger<E, H, S, B, P, R, V, A>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: PublicKey,
    R: Resolver<Key = Key<H::Digest>, Subscriber = ()>,
    V: LqcVerifier<H, S> + Clone,
    A: Reporter<Activity = Update<TransactionBlock<H, B>>>,
{
    /// Takes a public request.
    pub(super) fn on_message(&mut self, message: Message<H, S, B>) -> Result<(), Error> {
        match message {
            Message::Stage { block, reply } => {
                let reference = block.reference();
                let size = block.encode_size();
                if size > self.limits.max_block_bytes.get() {
                    let _ = reply.send(Err(Error::Rejected(OVERSIZED)));
                    return Ok(());
                }
                if !self.blocks.known(reference) && !self.can_stage(size) {
                    let _ = reply.send(Err(Error::Busy));
                    return Ok(());
                }
                match self.blocks.insert(Stream::Custody, Arc::clone(&block)) {
                    Inserted::Refused => {
                        let _ = reply.send(Err(Error::Rejected(
                            "the block is of another epoch or chain, or below retention",
                        )));
                        return Ok(());
                    }
                    Inserted::Queued | Inserted::Known => {}
                }
                self.on_block(block);
                let (token, custody) = Completion::channel(|| Error::Closed);
                if self.blocks.durable(reference) {
                    let _ = token.send(Ok(()));
                } else {
                    self.custody.entry(reference).or_default().push(token);
                }
                let _ = reply.send(Ok(custody));
            }
            Message::Lookup {
                block,
                fetch,
                reply,
            } => self.lookup(block, fetch, reply),
            Message::Subscribe { block, reply } => {
                if !self.blocks.index().admits(block) {
                    let _ = reply.send(Err(Error::Rejected(OUTSIDE_RETENTION)));
                    return Ok(());
                }
                if self.blocks.durable(block)
                    && let Some(body) = self.hot.get(block).cloned()
                {
                    let _ = reply.send(Ok(body));
                    return Ok(());
                }
                self.subscribers.entry(block).or_default().push(reply);
            }
            Message::Certificate { id, fetch, reply } => {
                self.certificate_waiters
                    .push(CertificateWaiter { id, fetch, reply });
            }
            Message::FloorAt { at, reply } => self.floor_at(at, reply),
            Message::Install { floor, reply } => self.install_floor(floor, reply),
            Message::Prune { below, reply } => self.prune(below, reply),
            Message::Progress { reply } => {
                let _ = reply.send(Ok(self.progress()));
            }
            Message::SubscribeProgress { since, reply } => {
                let progress = self.progress();
                if progress != since {
                    let _ = reply.send(Ok(progress));
                } else {
                    self.progress_waiters.push(ProgressWaiter { since, reply });
                }
            }
        }
        Ok(())
    }

    const fn can_stage(&self, bytes: usize) -> bool {
        self.blocks.pending_bytes(Stream::Custody)
            <= (self.limits.max_staged_bytes.get() - bytes) as u64
    }

    /// A full custody stream leaves subscriptions parked until an append frees space.
    /// Re-subscribing also checks the broadcast cache, without retaining another body here.
    fn subscribe_missing(&mut self) {
        if self.subscribers.is_empty() || !self.can_stage(self.limits.max_block_bytes.get()) {
            return;
        }
        let missing = self
            .subscribers
            .keys()
            .copied()
            .filter(|block| !self.blocks.known(*block) && !self.subscribing.contains_key(block))
            .collect::<Vec<_>>();
        for block in missing {
            let receiver = self.buffer.subscribe(block.digest());
            let (cancel, canceled) = oneshot::channel::<()>();
            self.subscribing.insert(block, cancel);
            self.spawn(
                "subscribe",
                async move {
                    select! {
                        found = receiver => found.ok(),
                        _ = canceled => None,
                    }
                },
                move |found| {
                    Event::Buffered(block, None, found.map(|digested| digested.inner_shared()))
                },
            );
        }
    }

    /// Returns marshal's progress.
    fn progress(&self) -> MarshalProgress<H::Digest> {
        let durable = self.meta.durable();
        MarshalProgress {
            floor: durable.floor,
            proven: OutputIndex::new(self.order.cut().index()),
            delivered: OutputIndex::new(self.delivery.index()),
            acknowledged: OutputIndex::new(durable.ack.index()),
        }
    }

    /// Answers progress subscriptions whose progress has changed.
    pub(super) fn drive_progress(&mut self) {
        if self.progress_waiters.is_empty() {
            return;
        }
        let progress = self.progress();
        for waiter in std::mem::take(&mut self.progress_waiters) {
            if waiter.reply.is_closed() {
                continue;
            }
            if waiter.since == progress {
                self.progress_waiters.push(waiter);
            } else {
                let _ = waiter.reply.send(Ok(progress));
            }
        }
    }

    /// Answers with the exact block when it is held or, with `fetch`, once peers supply it.
    fn lookup(
        &mut self,
        block: BlockRef<H::Digest>,
        fetch: bool,
        reply: Reply<Option<Arc<TransactionBlock<H, B>>>>,
    ) {
        if !self.blocks.index().admits(block) {
            let _ = reply.send(if fetch {
                Err(Error::Rejected(OUTSIDE_RETENTION))
            } else {
                Ok(None)
            });
            return;
        }
        if let Some(body) = self.hot.get(block).or_else(|| self.blocks.pending(block)) {
            let _ = reply.send(Ok(Some(Arc::clone(body))));
            return;
        }
        if self.blocks.index().get(block).is_some() {
            self.waiting.entry(block).or_default().push(reply);
            self.read_body(block);
            return;
        }
        if !fetch {
            let _ = reply.send(Ok(None));
            return;
        }
        self.waiting.entry(block).or_default().push(reply);
        self.fetch_block(block);
    }

    /// Fetches exactly `block` from peers.
    pub(super) fn fetch_block(&mut self, block: BlockRef<H::Digest>) {
        self.fetching.insert(block);
        self.fetch_range(block, block.height());
    }

    /// A durable floor permanently excludes these blocks, even if a read is still in flight.
    pub(super) fn prune_waiters(&mut self) {
        let index = self.blocks.index();
        reject_pruned(&mut self.custody, |block| index.admits(block));
        reject_pruned(&mut self.subscribers, |block| index.admits(block));
        reject_pruned(&mut self.waiting, |block| index.admits(block));
        self.subscribing.retain(|block, _| index.admits(*block));
        self.fetching.retain(|block| index.admits(*block));
        let canceled = self.asked.prune_blocks(|block| index.admits(block));
        if !canceled.is_empty() {
            let _ = self.resolver.retain(move |key, _| !canceled.contains(key));
        }
        self.issue_deferred();
    }

    /// Resolves custody tokens and subscriptions whose blocks are durable, and answers
    /// certificate requests.
    pub(super) fn drive_custody(&mut self) {
        let blocks = &self.blocks;
        let durable = self
            .custody
            .keys()
            .chain(self.subscribers.keys())
            .filter(|block| blocks.durable(**block))
            .copied()
            .collect::<Vec<_>>();
        for block in durable {
            if let Some(tokens) = self.custody.remove(&block) {
                for token in tokens {
                    let _ = token.send(Ok(()));
                }
            }
            if self.subscribers.contains_key(&block) {
                match self.hot.get(block).cloned() {
                    Some(body) => {
                        for reply in self.subscribers.remove(&block).into_iter().flatten() {
                            let _ = reply.send(Ok(Arc::clone(&body)));
                        }
                    }
                    None => self.read_body(block),
                }
            }
        }
        // Dropped callers no longer wait.
        self.custody.retain(|_, tokens| {
            tokens.retain(|token| !token.is_closed());
            !tokens.is_empty()
        });
        self.subscribers.retain(|_, replies| {
            replies.retain(|reply| !reply.is_closed());
            !replies.is_empty()
        });
        let (subscribers, blocks) = (&self.subscribers, &self.blocks);
        self.subscribing
            .retain(|block, _| subscribers.contains_key(block) && !blocks.known(*block));
        self.waiting.retain(|_, replies| {
            replies.retain(|reply| !reply.is_closed());
            !replies.is_empty()
        });

        self.fetching
            .retain(|block| self.waiting.contains_key(block));

        self.subscribe_missing();
        let waiters = std::mem::take(&mut self.certificate_waiters);
        for waiter in waiters {
            if waiter.reply.is_closed() {
                continue;
            }
            if let Some(proof) = self.lqcs.get(&waiter.id) {
                let Artifact::Lqc(lqc) = proof.artifact().as_ref() else {
                    unreachable!("proofs hold L-QCs");
                };
                let _ = waiter.reply.send(Ok(Some(Arc::new(lqc.clone()))));
                continue;
            }
            if let Some(entry) = self.proofs.index().lqc(&waiter.id).copied() {
                self.read_part(PartKey::Lqc(waiter.id), entry.stored);
            } else if waiter.fetch {
                self.fetch(Key::Lqc { id: waiter.id }, 0);
            } else {
                let _ = waiter.reply.send(Ok(None));
                continue;
            }
            self.certificate_waiters.push(waiter);
        }
    }

    /// Takes a block found in the broadcast buffer, or fetches it from peers when it was not
    /// there and is wanted down to `low`.
    pub(super) fn on_buffered(
        &mut self,
        block: BlockRef<H::Digest>,
        low: Option<crate::types::Height>,
        found: Option<Arc<TransactionBlock<H, B>>>,
    ) {
        let found = found.filter(|body| body.reference() == block);
        if let Some(low) = low {
            self.buffering.remove(&block);
            if self.blocks.index().admits(block) && !self.blocks.known(block) {
                if let Some(body) =
                    found.filter(|body| body.encode_size() <= self.limits.max_block_bytes.get())
                {
                    self.metrics.buffered_blocks.inc();
                    self.insert_block(Stream::Bulk, body);
                } else {
                    self.fetch_range(block, low);
                }
            }
            self.issue_deferred();
            return;
        }
        if self.subscribing.remove(&block).is_none() || self.blocks.known(block) {
            return;
        }
        let Some(body) = found else {
            for reply in self.subscribers.remove(&block).into_iter().flatten() {
                let _ = reply.send(Err(Error::Closed));
            }
            return;
        };
        let size = body.encode_size();
        if size > self.limits.max_block_bytes.get() {
            for reply in self.subscribers.remove(&block).into_iter().flatten() {
                let _ = reply.send(Err(Error::Rejected(OVERSIZED)));
            }
        } else if self.can_stage(size) {
            self.metrics.buffered_blocks.inc();
            self.insert_block(Stream::Custody, body);
        }
    }
}

fn reject_pruned<D: commonware_cryptography::Digest, T>(
    waiting: &mut Waiters<D, T>,
    admits: impl Fn(BlockRef<D>) -> bool,
) {
    waiting.retain(|block, replies| {
        if admits(*block) {
            return true;
        }
        for reply in replies.drain(..) {
            let _ = reply.send(Err(Error::Rejected(OUTSIDE_RETENTION)));
        }
        false
    });
}

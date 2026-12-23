//! Custody and lookups: staged and subscribed blocks, block and certificate lookups, progress.
//!
//! A staged block is queued on the custody stream at once, and its token resolves once a durable
//! cut covers it. A subscription resolves when the exact block is held durably. The broadcast
//! buffer can supply it, but a subscription never starts a peer fetch. Custody of a staged payment
//! includes the L-QC its producer hands over with it.

use super::{Error, Event, Fatal, Ledger, PartKey, hot::Reader, requests::Owner};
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
        order::SweepFact,
        scheme::Scheme,
        types::{BlockRef, Body, CertificateId, Lqc, TransactionBlock},
    },
};
use commonware_broadcast::Broadcaster as _;
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Digested, Hasher};
use commonware_macros::select;
use commonware_p2p::Recipients;
use commonware_resolver::Resolver;
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::{Array, channel::oneshot};
use std::{num::NonZeroU16, sync::Arc};
use tracing::debug;

/// Rejection for an encoded block too large to stage.
const OVERSIZED: &str = "the encoded block exceeds the configured maximum";

/// Rejection for a block outside the range this node still serves.
const OUTSIDE_RETENTION: &str = "the block is outside the retained chain range";

/// A broadcast-buffer subscription for a subscribed block that is not held.
///
/// A subscription owns no staging credit. A body that arrives while staging is full is dropped,
/// and the buffer is read again once appends free enough room for its size.
pub(super) enum Subscription {
    /// Listening on the buffer. Dropping `_cancel` ends the listener.
    Listening { _cancel: oneshot::Sender<()> },
    /// The body arrived while staging was full. Holds its encoded size.
    Waiting(usize),
    /// Reading the body from the buffer again, with its encoded size set aside from staging.
    Reading(usize),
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
    P: Array,
    R: Resolver<Key = Key<H::Digest>, Subscriber = ()>,
    V: LqcVerifier<H, S> + Clone,
    A: Reporter<Activity = Update<TransactionBlock<H, B>>>,
{
    /// Takes a public request.
    pub(super) fn on_message(&mut self, message: Message<H, S, B>) -> Result<(), Fatal> {
        match message {
            Message::Stage {
                block,
                reference: named,
                reply,
            } => {
                let reference = block.reference();
                let size = block.encode_size();
                if size > self.limits.max_block_bytes.get() {
                    let _ = reply.send(Err(Error::Rejected(OVERSIZED)));
                    return Ok(());
                }
                if let Some(proof) = &named
                    && (proof.lqc().leader().round().epoch() != self.meta.durable().epoch
                        || proof.lqc().leader().predecessor() != self.base.predecessor)
                {
                    let _ = reply.send(Err(Error::Rejected("wrong predecessor or epoch proof")));
                    return Ok(());
                }
                let secured = self.secured(reference)
                    && named
                        .as_ref()
                        .is_none_or(|proof| self.proofs.index().lqc(&proof.id()).is_some());
                if (!self.can_stage(size) && !self.blocks.known(reference))
                    || (!secured && !self.custody.can_park(&reference))
                {
                    self.metrics.stage_busy.inc();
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

                // The block names the L-QC from here on, so no prune drops it before the block.
                if let Some(proof) = named {
                    self.accept_proof(proof, None);
                }
                self.on_block(block);
                let (token, custody) = Completion::channel(|| Error::Closed);
                if secured {
                    let _ = token.send(Ok(()));
                } else {
                    self.custody.park(reference, token);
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
                if !self.subscribers.park(block, reply) {
                    self.metrics.waiters_busy.inc();
                }
            }
            Message::Closing { reply } => {
                if self.codec.closing_view().is_none() {
                    let _ = reply.send(Err(Error::Rejected("epoch has no closing view")));
                } else if !self.closing_waiters.park((), reply) {
                    self.metrics.waiters_busy.inc();
                }
            }
            Message::RetainClosing { proof, fact, reply } => {
                if proof.lqc().leader().round().epoch() != self.meta.durable().epoch
                    || proof.lqc().leader().predecessor() != self.base.predecessor
                {
                    let _ = reply.send(Err(Error::Rejected("wrong predecessor or epoch proof")));
                    return Ok(());
                }
                let id = proof.id();
                let Ok(fact) = SweepFact::try_from(&fact) else {
                    let _ = reply.send(Err(Error::Rejected("invalid closing fact")));
                    return Ok(());
                };
                if self.closing_sync.park(id, reply) {
                    self.accept_proof(proof, Some(Arc::new(fact)));
                } else {
                    self.metrics.waiters_busy.inc();
                }
            }
            Message::Certificate { id, fetch, reply } => {
                if !fetch && !self.lqcs.contains_key(&id) && self.proofs.index().lqc(&id).is_none()
                {
                    let _ = reply.send(Ok(None));
                } else if !self.certificate_waiters.lookup(id, reply, fetch) {
                    self.metrics.waiters_busy.inc();
                }
            }
            Message::FloorAt { at, reply } => self.floor_at(at, reply),
            Message::Install { floor, reply } => self.install_floor(floor, reply)?,
            Message::Prune { below, reply } => self.prune(below, reply),
            Message::Progress { reply } => {
                let _ = reply.send(Ok(self.progress()));
            }
            Message::SubscribeProgress { since, reply } => {
                let progress = self.progress();
                if self.progress_waiters.len() >= self.limits.mailbox_size.get() {
                    self.progress_waiters
                        .retain(|waiter| !waiter.reply.is_closed());
                }
                if progress != since {
                    let _ = reply.send(Ok(progress));
                } else if self.progress_waiters.len() >= self.limits.mailbox_size.get() {
                    self.metrics.waiters_busy.inc();
                    let _ = reply.send(Err(Error::Busy));
                } else {
                    self.progress_waiters.push(ProgressWaiter { since, reply });
                }
            }
        }
        Ok(())
    }

    /// Returns whether a block is durable, together with the L-QC it names if marshal was given it.
    ///
    /// Other nodes may hold only other L-QCs of that leader, so the node that vouches for a payment
    /// must be able to serve both.
    fn secured(&self, block: BlockRef<H::Digest>) -> bool {
        self.blocks.durable_header(block).is_some_and(|header| {
            header.context().reference().is_none_or(|id| {
                self.proofs.index().lqc(&id).is_some() || !self.proofs.known_lqc(&id)
            })
        })
    }

    /// Broadcasts the held block with header digest `digest`, once its body is in memory.
    pub(super) fn publish(&mut self, digest: H::Digest) {
        let Some(block) = self.blocks.find(&digest) else {
            debug!(?digest, "consensus published a block that is not held");
            return;
        };
        match self.hot.get(block).or_else(|| self.blocks.pending(block)) {
            Some(body) => self.broadcast(Arc::clone(body)),
            None => {
                self.publishing.insert(block);
            }
        }
    }

    /// Hands a block to every peer.
    pub(super) fn broadcast(&self, block: Arc<TransactionBlock<H, B>>) {
        let digest = block.reference().digest();
        let block = Digested::precomputed(block, digest);
        let _ = self.buffer.broadcast(Recipients::All, block);
    }

    const fn staging_room(&self) -> u64 {
        (self.limits.max_staged_bytes.get() as u64)
            .saturating_sub(self.blocks.pending_bytes(Stream::Custody))
    }

    const fn can_stage(&self, bytes: usize) -> bool {
        bytes as u64 <= self.staging_room()
    }

    fn subscribe_missing(&mut self) {
        if self.buffer_closed || self.subscribers.keys().next().is_none() {
            return;
        }

        // Keep one listener per missing block, so a block that never arrives does not keep
        // other subscribers from finding theirs. Buffer reads retry only while their sizes fit
        // the staging room left.
        let mut room = self.staging_room();
        for entry in self.subscribing.values() {
            if let Subscription::Reading(size) = entry {
                room = room.saturating_sub(*size as u64);
            }
        }
        let mut reads = Vec::new();
        for block in self.subscribers.keys().copied() {
            if self.blocks.known(block) {
                continue;
            }
            match self.subscribing.get(&block) {
                None => reads.push((block, None)),
                Some(Subscription::Waiting(size)) if *size as u64 <= room => {
                    room -= *size as u64;
                    reads.push((block, Some(*size)));
                }
                _ => {}
            }
        }
        for (block, retry) in reads {
            if let Some(size) = retry {
                self.subscribing.insert(block, Subscription::Reading(size));
                let buffer = self.buffer.clone();
                self.jobs.push(async move {
                    let found = buffer.get(block.digest()).await;
                    Event::Buffered(block, found.map(|body| body.inner_shared()))
                });
                continue;
            }
            let receiver = self.buffer.subscribe(block.digest());
            let (cancel, canceled) = oneshot::channel::<()>();
            self.subscribing
                .insert(block, Subscription::Listening { _cancel: cancel });
            self.jobs.push(async move {
                select! {
                    found = receiver => found.map_or_else(
                        |_| Event::BufferClosed,
                        |body| Event::Buffered(block, Some(body.inner_shared())),
                    ),
                    _ = canceled => Event::Canceled,
                }
            });
        }
    }

    /// Returns marshal's progress.
    fn progress(&self) -> MarshalProgress<H::Digest> {
        let durable = self.meta.durable();
        MarshalProgress {
            floor: durable.floor,
            closed_history: durable.ack.closed.then_some(durable.ack.history),
            proven: OutputIndex::new(self.base.offset.saturating_add(self.order.cut().index())),
            delivered: OutputIndex::new(self.base.offset.saturating_add(self.delivery.index())),
            acknowledged: OutputIndex::new(self.base.offset.saturating_add(durable.ack.index())),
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
        if !fetch && self.blocks.index().get(block).is_none() {
            let _ = reply.send(Ok(None));
            return;
        }
        if !self.waiting.lookup(block, reply, fetch) {
            self.metrics.waiters_busy.inc();
        }
    }

    /// Answers public lookups and certificate requests from memory, storage, or peers.
    ///
    /// A fetch is canceled once no caller waits for it.
    fn drive_lookups(&mut self) {
        let unneeded = self
            .asked
            .owned_by(Owner::Caller)
            .filter(|key| match key {
                Key::Blocks { head, .. } => {
                    !self.waiting.contains_key(head) || self.blocks.known(*head)
                }
                Key::Lqc { id } => {
                    !self.certificate_waiters.contains_key(id) || self.lqcs.contains_key(id)
                }
                _ => unreachable!("a caller must request a block or an L-QC"),
            })
            .collect::<Vec<_>>();
        for key in unneeded {
            self.cancel_request(key);
        }
        let ready = self
            .waiting
            .keys()
            .copied()
            .filter(|block| {
                if self.blocks.index().get(*block).is_some() {
                    !self.reading_bodies.contains_key(block)
                } else {
                    !self.buffering.contains_key(block)
                }
            })
            .collect::<Vec<_>>();
        let mut room = true;
        for block in ready {
            if self.blocks.index().get(block).is_some() {
                self.read_body(block, Reader::Caller);
            } else if !self.asked.claim(&block, Owner::Caller) && room {
                room = self.make_room(Owner::Caller);
                if room {
                    let key = Key::Blocks {
                        head: block,
                        len: NonZeroU16::MIN,
                    };
                    let reserve = self.limits.max_block_bytes.get() as u64;
                    self.issue(key, reserve, Owner::Caller);
                }
            }
        }
        let ready = self
            .certificate_waiters
            .keys()
            .copied()
            .filter(|id| {
                self.lqcs.contains_key(id)
                    || (!self.asked.in_flight(&Key::Lqc { id: *id })
                        && !self.verifying_lqcs.contains(id)
                        && !self.reading.contains(&PartKey::Lqc(*id)))
            })
            .collect::<Vec<_>>();
        for id in ready {
            if let Some(proof) = self.lqcs.get(&id) {
                self.answer_certificate(id, Arc::new(proof.lqc().clone()));
            } else if let Some(entry) = self.proofs.index().lqc(&id).copied() {
                self.read_part(PartKey::Lqc(id), entry.stored);
            } else {
                let key = Key::Lqc { id };
                self.issue(key, 0, Owner::Caller);
            }
        }
    }

    pub(super) fn answer_certificate(
        &mut self,
        id: CertificateId<H::Digest>,
        lqc: Arc<Lqc<S, H::Digest>>,
    ) {
        for reply in self.certificate_waiters.remove(&id) {
            let _ = reply.send(Ok(Some(Arc::clone(&lqc))));
        }
    }

    /// Answers and drops the waiters of blocks below retention, and cancels their fetches.
    ///
    /// A durable floor excludes these blocks permanently, even while a read of one is in flight.
    pub(super) fn prune_waiters(&mut self) {
        let index = self.blocks.index();
        self.waiting
            .finish_local_misses(|block| index.admits(block));

        // A newly accepted L-QC may still be queued for its first append, so check `known`.
        let proofs = &self.proofs;
        self.certificate_waiters
            .finish_local_misses(|id| proofs.known_lqc(&id));
        self.custody
            .prune(|block| index.admits(block), OUTSIDE_RETENTION);
        self.subscribers
            .prune(|block| index.admits(block), OUTSIDE_RETENTION);
        self.waiting
            .prune(|block| index.admits(block), OUTSIDE_RETENTION);
        self.subscribing.retain(|block, _| index.admits(*block));
        self.publishing.retain(|block| index.admits(*block));
        let canceled = self.asked.retire_blocks(|block, _| index.admits(block));
        self.cancel_requests(canceled);
    }

    /// Resolves custody tokens and subscriptions whose blocks are durable, and answers
    /// certificate requests.
    pub(super) fn drive_custody(&mut self) {
        let custody = self.custody.keys().copied();
        let secured = custody
            .filter(|block| self.secured(*block))
            .collect::<Vec<_>>();
        for block in secured {
            for token in self.custody.remove(&block) {
                let _ = token.send(Ok(()));
            }
        }
        let subscribed = self.subscribers.keys().copied();
        let durable = subscribed
            .filter(|block| self.blocks.durable(*block))
            .collect::<Vec<_>>();
        for block in durable {
            match self.hot.get(block).cloned() {
                Some(body) => {
                    for reply in self.subscribers.remove(&block) {
                        let _ = reply.send(Ok(Arc::clone(&body)));
                    }
                }
                None => self.read_body(block, Reader::Caller),
            }
        }

        // Drop the replies of callers that have gone.
        self.custody.sweep();
        self.subscribers.sweep();
        self.waiting.sweep();
        self.certificate_waiters.sweep();
        self.closing_sync.sweep();
        let synced = self
            .closing_sync
            .keys()
            .copied()
            .filter(|id| self.proofs.index().lqc(id).is_some())
            .collect::<Vec<_>>();
        for id in synced {
            for reply in self.closing_sync.remove(&id) {
                let _ = reply.send(Ok(()));
            }
        }
        for block in self.publishing.clone() {
            self.read_body(block, Reader::Caller);
        }
        let (subscribers, blocks) = (&self.subscribers, &self.blocks);
        self.subscribing
            .retain(|block, _| subscribers.contains_key(block) && !blocks.known(*block));
        self.subscribe_missing();
        self.drive_lookups();
    }

    /// Takes the result of a broadcast lookup for a wanted block, which a miss fetches with its
    /// ancestors from peers.
    ///
    /// The buffer keeps the first copy of a digest, whatever epoch and chain it is labelled with,
    /// so here and in [`Self::on_buffered`] every copy is relabelled before anything reads it.
    pub(super) fn on_probed(
        &mut self,
        block: BlockRef<H::Digest>,
        found: Option<Arc<TransactionBlock<H, B>>>,
    ) {
        // A finished install withdraws the lookups made before it.
        let Some(probe) = self.buffering.remove(&block) else {
            return;
        };
        if !self.blocks.index().admits(block) || self.blocks.known(block) {
            return;
        }
        let epoch = self.blocks.index().epoch();
        let found = found
            .and_then(|body| body.labelled(epoch, block))
            .filter(|body| body.encode_size() <= self.limits.max_block_bytes.get());
        if let Some(body) = found {
            self.metrics.buffered_blocks.inc();
            self.insert_block(Stream::Bulk, body);
        } else {
            self.fetch_range(block, probe);
        }
    }

    /// Takes the result of a broadcast subscription. A found block answers subscribers and is
    /// staged once staging has room for it.
    pub(super) fn on_buffered(
        &mut self,
        block: BlockRef<H::Digest>,
        found: Option<Arc<TransactionBlock<H, B>>>,
    ) {
        if self.subscribing.remove(&block).is_none() || self.blocks.known(block) {
            return;
        }
        let Some(body) = found else {
            // The buffer evicted the body while staging was full. The next drive listens again.
            return;
        };
        let Some(body) = body.labelled(self.blocks.index().epoch(), block) else {
            for reply in self.subscribers.remove(&block) {
                let _ = reply.send(Err(Error::Rejected(
                    "the broadcast block does not match the requested reference",
                )));
            }
            return;
        };
        let size = body.encode_size();
        if size > self.limits.max_block_bytes.get() {
            for reply in self.subscribers.remove(&block) {
                let _ = reply.send(Err(Error::Rejected(OVERSIZED)));
            }
        } else if self.can_stage(size) {
            self.metrics.buffered_blocks.inc();
            self.insert_block(Stream::Custody, body);
        } else {
            self.subscribing.insert(block, Subscription::Waiting(size));
        }
    }
}

//! Delivery: resolving and fetching blocks, dispatch, acknowledgements and the progress record.
//!
//! A position is dispatched only when its proof, the identity path from its tip down to it, and
//! its body are durable, and the acknowledgement window has room. Acknowledgements drain in
//! order; each drained group is written to the progress record, one write at a time.

use super::{Error, Event, Ledger, Probe, Want, failed, order::Slot};
use crate::{
    Reporter,
    multimmit::{
        marshal::{
            input::Delivered,
            store::{blocks::Stream, meta::State},
            types::{Cause, LqcVerifier, Update},
            wire::{Key, MAX_BLOCKS},
        },
        scheme::Scheme,
        types::{BlockRef, Body, CertificateId, TransactionBlock},
    },
    types::{Height, OutputIndex},
};
use commonware_actor::Feedback;
use commonware_cryptography::{Digested, Hasher, PublicKey};
use commonware_resolver::{Outcome, Resolution, Resolver};
use commonware_runtime::Spawner;
use commonware_storage::Context;
use std::{num::NonZeroU16, sync::Arc};

/// Most positions whose bodies are read ahead of dispatch (fewer when the hot cache cannot pin
/// that many maximum-size blocks).
const READ_AHEAD: usize = 32;

/// How long a request may stay in flight before marshal asks the resolver for it again.
const REASSERT: std::time::Duration = std::time::Duration::from_secs(5);

/// Final blocks of one chain whose bodies are read ahead of their report.
const FINAL_READ_AHEAD: usize = 2;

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
    /// Takes proven positions into the window and resolves their blocks, fetching what is
    /// missing.
    pub(super) fn drive_order(&mut self) -> Result<(), Error> {
        if self
            .install
            .as_ref()
            .is_some_and(|install| install.fenced())
        {
            return Ok(());
        }
        self.order
            .fill()
            .map_err(|_| failed(Cause::Safety("authenticated proofs do not form an order")))?;
        self.metrics.proven.set(self.order.cut().index() as i64);
        let blocks = &self.blocks;
        let needs = self
            .order
            .resolve(|block| blocks.header(block).map(|header| header.parent_ref()));
        for need in needs {
            self.want(need.block, need.low);
        }
        // A resolved position whose block is not held yet still needs it.
        let unheld = self
            .order
            .window()
            .iter()
            .filter_map(|slot| slot.block)
            .filter(|block| !self.blocks.known(*block))
            .collect::<Vec<_>>();
        for block in unheld {
            self.want(block, block.height());
        }
        Ok(())
    }

    /// Dispatches every position that is ready, in order.
    pub(super) fn drive_dispatch(&mut self) -> Result<(), Error> {
        if self
            .install
            .as_ref()
            .is_some_and(|install| install.fenced())
        {
            return Ok(());
        }
        self.durability_wanted = false;
        while self.delivery.outstanding() < self.limits.max_pending_acks.get() {
            if self.dispatch_boundary()? {
                continue;
            }
            let blocks = &self.blocks;
            let Some(slot) = self.order.ready(|block| blocks.durable(block)) else {
                // A resolved front whose path is all held waits only for a cut.
                self.durability_wanted = self
                    .order
                    .window()
                    .front()
                    .and_then(|slot| slot.block)
                    .is_some_and(|block| self.blocks.known(block));
                break;
            };
            let block = slot.block.expect("ready positions are resolved");
            let Some(body) = self.hot.get(block).cloned() else {
                self.read_body(block);
                break;
            };
            let slot = self.order.pop().expect("a ready position is first");
            self.hot.remove(block);
            self.dispatch(slot, body)?;
        }
        // Read the bodies of the next positions ahead of their turn, no more than the hot cache
        // pins.
        let read_ahead = READ_AHEAD.min(self.hot.max_pinned());
        let ahead = self
            .order
            .window()
            .iter()
            .take(read_ahead)
            .filter_map(|slot| slot.block)
            .filter(|block| self.hot.get(*block).is_none() && self.blocks.durable(*block))
            .collect::<Vec<_>>();
        // The next positions' bodies stay in memory until dispatched.
        let next = self
            .order
            .window()
            .iter()
            .take(read_ahead)
            .filter_map(|slot| slot.block);
        self.hot.pin(next);
        for block in ahead {
            self.read_body(block);
        }
        Ok(())
    }

    /// Delivers the next boundary when it closes at the delivered position, returning whether it
    /// did.
    ///
    /// A record's boundary is queued with its opening, before any position past it, so a boundary
    /// behind the delivered position means the authenticated proofs do not form an order.
    fn dispatch_boundary(&mut self) -> Result<bool, Error> {
        let Some(boundary) = self.order.boundary() else {
            return Ok(false);
        };
        let index = self.delivery.index();
        if boundary.through > index {
            return Ok(false);
        }
        if boundary.through < index {
            return Err(failed(Cause::Safety(
                "a record closed behind the delivered stream",
            )));
        }
        let boundary = self.order.pop_boundary().expect("a boundary is first");
        let update = Update::Boundary {
            through: OutputIndex::new(boundary.through),
            record: boundary.record,
            acknowledgement: self.delivery.boundary(boundary),
        };
        self.metrics.boundaries.inc();
        if self.application.report(update) == Feedback::Closed {
            return Err(failed(Cause::Application));
        }
        Ok(true)
    }

    /// Reports every chain's next final blocks whose bodies are in memory, oldest first, and reads
    /// the bodies of the next few from local custody. Never fetches from peers.
    pub(super) fn drive_finals(&mut self) -> Result<(), Error> {
        if self
            .install
            .as_ref()
            .is_some_and(|install| install.fenced())
        {
            return Ok(());
        }
        if std::mem::take(&mut self.finals_dirty) {
            let blocks = &self.blocks;
            self.finals
                .advance(|block| blocks.header(block).map(|header| header.parent_ref()));
        }
        let mut reads = Vec::new();
        for chain in 0..self.finals.chains() {
            loop {
                let Some(next) = self.finals.ready(chain).next() else {
                    break;
                };
                let body = self
                    .hot
                    .get(next)
                    .or_else(|| self.blocks.pending(next))
                    .cloned();
                let Some(body) = body else {
                    reads.extend(self.finals.ready(chain).take(1 + FINAL_READ_AHEAD));
                    break;
                };
                self.finals.delivered(next);
                self.finals_dirty = true;
                self.metrics.finals.inc();
                let update = Update::Final(Digested::precomputed(body, next.digest()));
                if self.application.report(update) == Feedback::Closed {
                    return Err(failed(Cause::Application));
                }
            }
        }
        for block in reads {
            if self.hot.get(block).is_none() {
                self.read_body(block);
            }
        }
        Ok(())
    }

    /// Delivers one position to the application.
    fn dispatch(
        &mut self,
        slot: Slot<H::Digest>,
        body: Arc<TransactionBlock<H, B>>,
    ) -> Result<(), Error> {
        let index = slot.position.index;
        let block = slot.block.expect("dispatched positions are resolved");
        let acknowledgement = self.delivery.block(slot);
        self.metrics.delivered.set(index as i64);
        self.write_cut_entries(index);
        self.finals.delivered(block);
        self.finals_dirty = true;
        let update = Update::Block {
            index: OutputIndex::new(index),
            block: Digested::precomputed(body, block.digest()),
            acknowledgement,
        };
        if self.application.report(update) == Feedback::Closed {
            return Err(failed(Cause::Application));
        }
        Ok(())
    }

    /// Writes the acknowledged cut once the previous write is durable.
    pub(super) fn drive_meta(&mut self) {
        // Only a fenced install holds acknowledgements back: until then they stay durable.
        if self.writing.is_some()
            || self
                .install
                .as_ref()
                .is_some_and(|install| install.fenced())
            || self.pruning()
        {
            return;
        }
        let durable = self.meta.durable();
        if &durable.ack == self.delivery.acknowledged() {
            return;
        }
        let state = State {
            ack: self.delivery.acknowledged().clone(),
            ..durable.clone()
        };
        self.write_meta(state, super::floor::Writer::Ack);
    }

    /// Starts writing `state` for `writer`, which continues once it is durable.
    pub(super) fn write_meta(&mut self, state: State<H::Digest>, writer: super::floor::Writer) {
        let job = self
            .meta
            .start(state)
            .expect("one progress-record write runs at a time");
        debug_assert!(self.writing.is_none());
        self.writing = Some(writer);
        self.spawn("meta", job.run(), Event::Meta);
    }

    /// Wants the exact block `block` and its ancestors down to `low`.
    pub(super) fn want(&mut self, block: BlockRef<H::Digest>, low: Height) {
        self.probe(block, low, Want::Order);
    }

    /// Looks for `block` in the broadcast buffer, then fetches it and its ancestors down to
    /// `low` from peers.
    pub(super) fn probe(&mut self, block: BlockRef<H::Digest>, low: Height, want: Want) {
        let speculative = want == Want::Hint;
        if self.blocks.known(block) || self.buffering.contains(&block) {
            return;
        }
        if self.asked.requests_head(&block) {
            // The order or floor now depends on this caller's request.
            if !speculative {
                self.public_fetches.remove(&Key::Blocks {
                    head: block,
                    len: NonZeroU16::MIN,
                });
            }
            return;
        }
        let bytes = self.limits.max_block_bytes.get() as u64;
        if speculative && !self.admits(bytes.saturating_mul(2)) {
            return;
        }
        if !self.admits(bytes) {
            // Reclaim borrowed credit first. A verified floor can also displace an order
            // or hint request outside the boundary. The order retries on its next turn.
            let wanted = |head| {
                self.install
                    .as_ref()
                    .is_some_and(|install| install.wants(head))
            };
            let public = self
                .public_fetches
                .iter()
                .copied()
                .find(|key| matches!(key, Key::Blocks { head, .. } if !wanted(*head)));
            let key = match (public, want) {
                (None, Want::Floor) => self.asked.outside_boundary(wanted),
                _ => public,
            };
            let Some(key) = key else {
                return;
            };
            self.cancel_request(key);
        }
        // The broadcast buffer is local: try it before asking peers.
        let buffer = self.buffer.clone();
        self.buffering.insert(block);
        self.spawn(
            "buffer",
            async move { buffer.get(block.digest()).await },
            move |found| {
                Event::Buffered(
                    block,
                    Some(Probe { low, want }),
                    found.map(|digested| digested.inner_shared()),
                )
            },
        );
    }

    /// Fetches `head` and its ancestors down to `low` from peers.
    pub(super) fn fetch_range(&mut self, head: BlockRef<H::Digest>, probe: Probe) {
        let Probe { low, want } = probe;
        let speculative = want == Want::Hint;
        // The buffer probe already reserved one block. Extend the request only into free
        // space. Each missing ancestor is requested again until the path is complete.
        let available =
            (self.limits.max_fetch_bytes.get() as u64).saturating_sub(self.fetch_bytes());
        let block = self.limits.max_block_bytes.get() as u64;
        let response = self.limits.max_response_bytes.get() as u64;
        // A stalled placement hint may never receive a response. Leave a full probe for
        // the authenticated order, even when the hint would fill an entire range.
        let slots = (available / block).saturating_sub(u64::from(speculative));
        let per_response = slots.min(response / block).min(u64::from(MAX_BLOCKS));
        if per_response == 0 {
            return;
        }
        let span = head
            .height()
            .get()
            .saturating_sub(low.get())
            .saturating_add(1);
        let len = NonZeroU16::new(span.min(per_response) as u16).expect("probe reserved a block");
        self.issue(Key::Blocks { head, len }, u64::from(len.get()) * block);
    }

    pub(super) fn cancel_request(&mut self, key: Key<H::Digest>) {
        self.public_fetches.remove(&key);
        if self.asked.settle(&key) {
            let _ = self.resolver.retain(move |other, _| *other != key);
        }
    }

    /// Returns whether a request reserving `reserve` bytes fits the budget now. Fetched blocks
    /// not yet appended count against it until their append runs.
    pub(super) fn admits(&self, reserve: u64) -> bool {
        reserve <= (self.limits.max_fetch_bytes.get() as u64).saturating_sub(self.fetch_bytes())
    }

    pub(super) fn fetch_bytes(&self) -> u64 {
        self.asked.bytes()
            + self.buffering.len() as u64 * self.limits.max_block_bytes.get() as u64
            + self.blocks.pending_bytes(Stream::Bulk)
    }

    /// Issues a request that fits the budget.
    pub(super) fn issue(&mut self, key: Key<H::Digest>, reserve: u64) {
        if self.asked.in_flight(&key) {
            return;
        }
        debug_assert!(self.admits(reserve));
        if matches!(key, Key::Blocks { .. }) {
            self.metrics.fetches.inc();
        }
        self.asked.issue(key, reserve, self.context.current());
        let _ = self.resolver.fetch(key);
    }

    /// Asks the resolver again for every request in flight longer than [`REASSERT`]: demand is
    /// level triggered, so a request the resolver lost (or kept sending to unresponsive peers) is
    /// never waited on forever. Fetching a key in flight is idempotent.
    pub(super) fn reassert(&mut self) {
        let now = self.context.current();
        let Some(before) = now.checked_sub(REASSERT) else {
            return;
        };
        for key in self.asked.stale(before, now) {
            if self.verifying_proof && matches!(key, Key::Proofs { .. }) {
                continue;
            }
            let _ = self.resolver.fetch(key);
        }
    }

    /// Walks placement hints down from their tips and fetches what is missing.
    pub(super) fn drive_acquire(&mut self) {
        let window = (4 * self.codec.pipeline_depth().max(1)) as u64;
        for chain in 0..self.hints.len() {
            let Some((tip, low)) = self.hints[chain] else {
                continue;
            };
            let delivered = self.delivery.tips()[chain].height();
            // Hints far beyond delivery would only grow memory; the order wants them in time.
            if low <= delivered || tip.height().get() > delivered.get() + window {
                if low <= delivered {
                    self.hints[chain] = None;
                }
                continue;
            }
            let mut cursor = tip;
            let mut missing = None;
            while cursor.height() >= low {
                match self.blocks.header(cursor) {
                    Some(header) => cursor = header.parent_ref(),
                    None => {
                        missing = Some(cursor);
                        break;
                    }
                }
            }
            match missing {
                Some(block) => self.probe(block, low, Want::Hint),
                None => self.hints[chain] = None,
            }
        }
    }

    /// Takes a peer response.
    pub(super) fn on_delivered(&mut self, delivered: Delivered<H, S, B>) -> Result<(), Error> {
        match delivered {
            Delivered::Blocks {
                head,
                len,
                blocks,
                verdict,
            } => {
                // Only the exact outstanding range owns a reservation. Charge new blocks to
                // the append queue before letting any other request spend unused bytes.
                if !self.asked.settle(&Key::Blocks { head, len }) {
                    let _ = verdict.send(Outcome::Ignored);
                    return Ok(());
                }
                self.public_fetches.remove(&Key::Blocks { head, len });
                self.metrics.fetched_blocks.inc_by(blocks.len() as u64);
                for block in blocks {
                    self.insert_block(Stream::Bulk, block);
                }
                let _ = verdict.send(Outcome::Resolved(Resolution::Complete));
            }
            Delivered::Records {
                before,
                records,
                verdict,
            } => {
                if !self.asked.settle(&Key::Records { before }) {
                    let _ = verdict.send(Outcome::Ignored);
                    return Ok(());
                }
                let progressed = self.on_records(records);
                let _ = verdict.send(if progressed {
                    Outcome::Resolved(Resolution::Complete)
                } else {
                    Outcome::Unresolved
                });
            }
            Delivered::Pruned { before, verdict } => {
                // An anonymous response says nothing about the other servers. Keep trying
                // while this exact record is missing, even after repeated pruning replies.
                let outcome = if self.asked.in_flight(&Key::Records { before }) {
                    Outcome::Unresolved
                } else {
                    Outcome::Ignored
                };
                let _ = verdict.send(outcome);
            }
            Delivered::Proof {
                after,
                id,
                lqc,
                record,
                verdict,
            } => {
                let Some(after) =
                    after.filter(|after| self.proof_after == Some(*after) && !self.verifying_proof)
                else {
                    let _ = verdict.send(Outcome::Ignored);
                    return Ok(());
                };
                self.verifying_proof = true;
                self.verify(
                    super::Verify::Proof {
                        after,
                        record,
                        verdict,
                    },
                    id,
                    lqc,
                );
            }
            Delivered::Lqc { id, lqc, verdict } => {
                let key = Key::Lqc { id };
                if !self.asked.in_flight(&key) {
                    let _ = verdict.send(Outcome::Ignored);
                    return Ok(());
                }
                // Missing keys must not occupy verification slots while waiting on peers.
                if self.verifying_lqcs.len() >= self.limits.max_serving.get() {
                    let _ = verdict.send(Outcome::Unresolved);
                    return Ok(());
                }
                self.asked.settle(&key);
                self.public_fetches.remove(&key);
                self.verifying_lqcs.insert(id);
                self.verify(super::Verify::Fetched(id, verdict), id, lqc);
            }
        }
        Ok(())
    }

    /// Returns whether a prune waits for its progress record.
    pub(super) fn pruning(&self) -> bool {
        self.floor_waiters.iter().any(|waiter| waiter.writing())
    }

    /// Drops in-memory state the delivered cut has passed, and every cached part the store no
    /// longer holds or queues (a prune or floor dropped it).
    pub(super) fn trim(&mut self) {
        let proofs = &self.proofs;
        let index = proofs.index();
        // Opened cuts above the acknowledged history may still project late L-QCs' ends.
        let Some(floor) = index.ordinal(&self.delivery.acknowledged().history) else {
            return;
        };
        let floor = floor.min(self.order.queued());
        self.order.forget_below(floor);
        self.records.retain(|commitment, _| {
            index
                .ordinal(commitment)
                .map_or_else(|| proofs.known(commitment), |ordinal| ordinal + 1 >= floor)
        });
        let keep = |id: &CertificateId<H::Digest>| {
            index.lqc(id).map_or_else(
                || proofs.known(&id.get()),
                |entry| {
                    index
                        .ordinal(&entry.history)
                        .is_none_or(|ordinal| ordinal >= floor)
                },
            )
        };
        self.facts.retain(|id, _| keep(id));
        self.lqcs.retain(|id, _| keep(id));
        self.cuts.retain(|id, _| index.cut_of(id).is_some());
        // Ends at or below the delivered output are written or will never be reached.
        let delivered = self.delivery.index();
        self.ends.trim(keep, delivered);
    }
}

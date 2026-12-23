//! Delivery: resolving and fetching blocks, dispatch, acknowledgements and the progress record.
//!
//! A position is dispatched only when its proof, the identity path from its tip down to it, and
//! its body are durable, and the acknowledgement window has room. Acknowledgements drain in
//! order. Each progress-record write takes every acknowledgement drained since the previous one,
//! and one write runs at a time.

use super::{Event, Fatal, Ledger, Probe, hot::Reader, order::Slot, requests::Owner};
use crate::{
    Reporter, Viewable as _,
    multimmit::{
        marshal::{
            input::Delivered,
            store::{blocks::Stream, meta::State},
            types::{LqcVerifier, Update},
            wire::Key,
        },
        scheme::Scheme,
        types::{BlockRef, Body, CertificateId, TransactionBlock},
    },
    types::Height,
};
use commonware_actor::Feedback;
use commonware_cryptography::Hasher;
use commonware_resolver::{Outcome, Resolution, Resolver};
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::Array;
use std::{collections::HashSet, num::NonZeroU16, sync::Arc};

/// Most positions whose bodies are read ahead of dispatch (fewer when the hot cache cannot pin
/// that many maximum-size blocks).
const READ_AHEAD: usize = 32;

/// How long a request may stay in flight before marshal asks the resolver for it again.
const REASSERT: std::time::Duration = std::time::Duration::from_secs(5);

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
    /// Takes proven positions into the window and resolves their blocks, fetching what is
    /// missing.
    pub(super) fn drive_order(&mut self) -> Result<(), Fatal> {
        if self
            .install
            .as_ref()
            .is_some_and(|install| install.fenced())
        {
            return Ok(());
        }
        self.order
            .fill()
            .map_err(|_| Fatal::Safety("authenticated proofs do not form an order"))?;
        self.metrics.proven.set(self.order.cut().index() as i64);
        let blocks = &self.blocks;
        let needs = self
            .order
            .resolve(|block| blocks.header(block).map(|header| header.parent_ref()));
        for need in needs {
            self.want(need.block, need.low, Owner::Order);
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
            self.want(block, block.height(), Owner::Order);
        }
        Ok(())
    }

    /// Dispatches every position that is ready, in order.
    pub(super) fn drive_dispatch(&mut self) -> Result<(), Fatal> {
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
            let block = slot.block.expect("a ready position must be resolved");
            let Some(body) = self.hot.get(block).cloned() else {
                self.read_body(block, Reader::Delivery);
                break;
            };
            let slot = self
                .order
                .pop()
                .expect("a ready position must be at the front");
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
            self.read_body(block, Reader::Delivery);
        }
        Ok(())
    }

    /// Delivers the next boundary when it closes at the delivered position, returning whether it
    /// did.
    ///
    /// A record's boundary is queued with its opening, before any position past it, so a boundary
    /// behind the delivered position means the authenticated proofs do not form an order.
    fn dispatch_boundary(&mut self) -> Result<bool, Fatal> {
        let Some(boundary) = self.order.boundary() else {
            return Ok(false);
        };
        let index = self.delivery.index();
        if boundary.through > index {
            return Ok(false);
        }
        if boundary.through < index {
            return Err(Fatal::Safety("a record closed behind the delivered stream"));
        }
        let boundary = self
            .order
            .pop_boundary()
            .expect("the boundary just returned must be at the front");
        let update = Update::Boundary {
            through: self.global_index(boundary.through)?,
            record: boundary.record,
            acknowledgement: self.delivery.boundary(boundary),
        };
        self.metrics.boundaries.inc();
        if self.application.report(update) == Feedback::Closed {
            return Err(Fatal::Closed);
        }
        Ok(true)
    }

    /// Delivers one position to the application.
    fn dispatch(
        &mut self,
        slot: Slot<H::Digest>,
        body: Arc<TransactionBlock<H, B>>,
    ) -> Result<(), Fatal> {
        let index = slot.position.index;
        let acknowledgement = self.delivery.block(slot);
        self.metrics.delivered.set(index as i64);
        self.write_cut_entries(index);
        let update = Update::Block {
            index: self.global_index(index)?,
            block: body,
            acknowledgement,
        };
        if self.application.report(update) == Feedback::Closed {
            return Err(Fatal::Closed);
        }
        Ok(())
    }

    /// Writes the acknowledged cut once the previous write is durable.
    pub(super) fn drive_meta(&mut self) {
        // A fenced install and a prune waiting on its record hold acknowledgement writes back.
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

    /// Starts writing `state` to the progress record. `writer` continues once it is durable.
    pub(super) fn write_meta(&mut self, state: State<H::Digest>, writer: super::floor::Writer) {
        let job = self
            .meta
            .start(state)
            .expect("only one progress-record write must run at a time");
        debug_assert!(self.writing.is_none());
        self.writing = Some(writer);
        self.spawn("meta", job.run(), Event::Meta);
    }

    /// Wants the exact block `block` and its ancestors down to `low` for `owner`.
    pub(super) fn want(&mut self, block: BlockRef<H::Digest>, low: Height, owner: Owner) {
        if self.blocks.known(block) {
            return;
        }
        if let Some(probe) = self.buffering.get_mut(&block) {
            if probe.owner < owner {
                *probe = Probe { low, owner };
            }
            return;
        }

        // A request in flight also serves this owner and outlives a weaker one.
        if self.asked.claim(&block, owner) || !self.make_room(owner) {
            return;
        }

        // The broadcast buffer is local, so try it before asking peers.
        let buffer = self.buffer.clone();
        self.buffering.insert(block, Probe { low, owner });
        self.spawn(
            "buffer",
            async move { buffer.get(block.digest()).await },
            move |found| Event::Probed(block, found.map(|digested| digested.inner_shared())),
        );
    }

    /// Frees fetch budget for one block, canceling requests whose owners have a weaker claim than
    /// `owner`, and returns whether it is free. Demand is computed again every turn, so what is
    /// canceled here is requested again once there is room.
    pub(super) fn make_room(&mut self, owner: Owner) -> bool {
        let block = self.limits.max_block_bytes.get() as u64;
        let budget = self.limits.max_fetch_bytes.get() as u64;
        let short = (self.fetch_bytes() + block).saturating_sub(budget);
        let Some(canceled) = self.asked.yielding(owner, short) else {
            return false;
        };
        for key in canceled {
            self.cancel_request(key);
        }
        true
    }

    /// Withdraws the block requests and broadcast lookups of the owners `from` names.
    pub(super) fn withdraw(&mut self, from: impl Fn(Owner) -> bool) {
        self.buffering.retain(|_, probe| !from(probe.owner));
        let canceled = self.asked.retire_blocks(|_, owner| !from(owner));
        self.cancel_requests(canceled);
    }

    /// Cancels requests that are no longer in flight here at the resolver.
    pub(super) fn cancel_requests(&mut self, canceled: HashSet<Key<H::Digest>>) {
        if !canceled.is_empty() {
            let _ = self.resolver.retain(move |key, _| !canceled.contains(key));
        }
    }

    /// Fetches `head` and its ancestors down to `low` from peers.
    pub(super) fn fetch_range(&mut self, head: BlockRef<H::Digest>, probe: Probe) {
        let Probe { low, owner } = probe;

        // The buffer probe already reserved one block. Extend the request only into free
        // space. Each missing ancestor is requested again until the path is complete.
        let available =
            (self.limits.max_fetch_bytes.get() as u64).saturating_sub(self.fetch_bytes());
        let block = self.limits.max_block_bytes.get() as u64;
        let span = head
            .height()
            .get()
            .saturating_sub(low.get())
            .saturating_add(1);
        let most = (available / block).min(u64::from(self.limits.max_range().get()));
        let Some(len) = NonZeroU16::new(span.min(most) as u16) else {
            return;
        };
        self.issue(
            Key::Blocks { head, len },
            u64::from(len.get()) * block,
            owner,
        );
    }

    pub(super) fn cancel_request(&mut self, key: Key<H::Digest>) {
        if self.asked.settle(&key) {
            let _ = self.resolver.retain(move |other, _| *other != key);
        }
    }

    /// Returns whether a request reserving `reserve` bytes fits the fetch budget. Fetched blocks
    /// count against it until their append runs.
    pub(super) fn admits(&self, reserve: u64) -> bool {
        reserve <= (self.limits.max_fetch_bytes.get() as u64).saturating_sub(self.fetch_bytes())
    }

    /// Returns the fetch budget in use by requests in flight, buffer reads, and fetched blocks
    /// awaiting their append.
    pub(super) fn fetch_bytes(&self) -> u64 {
        self.asked.bytes()
            + self.buffering.len() as u64 * self.limits.max_block_bytes.get() as u64
            + self.blocks.pending_bytes(Stream::Bulk)
    }

    /// Issues a request for `owner` that fits the budget.
    pub(super) fn issue(&mut self, key: Key<H::Digest>, reserve: u64, owner: Owner) {
        if self.asked.in_flight(&key) {
            return;
        }
        debug_assert!(self.admits(reserve));
        if matches!(key, Key::Blocks { .. }) {
            self.metrics.fetches.inc();
        }
        self.asked
            .issue(key, reserve, owner, self.context.current());
        let _ = self.resolver.fetch(key);
    }

    /// Asks the resolver again for every request in flight longer than [`REASSERT`].
    ///
    /// A request the resolver lost, or keeps sending to unresponsive peers, is never waited on
    /// forever. Fetching a key already in flight is idempotent.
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

            // Skip hints delivery has passed or that lie far ahead of it. Blocks fetched far
            // ahead would only hold memory until the order needs them.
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
                Some(block) => self.want(block, low, Owner::Hint),
                None => self.hints[chain] = None,
            }
        }
    }

    /// Takes a peer response.
    pub(super) fn on_delivered(&mut self, delivered: Delivered<H, S, B>) {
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
                    return;
                }
                self.metrics.fetched_blocks.inc_by(blocks.len() as u64);
                for block in blocks {
                    self.insert_block(Stream::Bulk, block);
                }
                let _ = verdict.send(Outcome::Resolved(Resolution::Complete));
            }
            Delivered::Records {
                before,
                len,
                records,
                verdict,
            } => {
                if !self.asked.settle(&Key::Records { before, len }) {
                    let _ = verdict.send(Outcome::Ignored);
                    return;
                }
                let progressed = self.on_records(records);
                let _ = verdict.send(if progressed {
                    Outcome::Resolved(Resolution::Complete)
                } else {
                    Outcome::Unresolved
                });
            }
            Delivered::Pruned {
                before,
                len,
                verdict,
            } => {
                // An anonymous response says nothing about the other servers. Keep trying
                // while this exact record is missing, even after repeated pruning replies.
                let outcome = if self.asked.in_flight(&Key::Records { before, len }) {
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
                let key = Key::Proofs { after };
                if !self.asked.in_flight(&key) {
                    let _ = verdict.send(Outcome::Ignored);
                    return;
                }

                // One proof is verified at a time, so reject what cannot help before it takes the
                // slot. An honest peer that is behind offers a proof this node is already past, or
                // an L-QC that does not close the epoch. It earns neither credit nor blame, and
                // the resolver asks the others.
                let useful = key.admits(lqc.view(), self.codec)
                    && (after.is_none()
                        || !self.proofs.known_lqc(&id)
                            && self.proofs.may_extend(lqc.view(), &lqc.leader().history()));
                if self.verifying_proof || !useful {
                    self.hold_verdict(after, verdict);
                    return;
                }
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
            Delivered::Level { after, verdict } => {
                if self.asked.in_flight(&Key::Proofs { after: Some(after) }) {
                    self.hold_verdict(Some(after), verdict);
                } else {
                    let _ = verdict.send(Outcome::Ignored);
                }
            }
            Delivered::Lqc { id, lqc, verdict } => {
                let key = Key::Lqc { id };
                if !self.asked.in_flight(&key) {
                    let _ = verdict.send(Outcome::Ignored);
                    return;
                }

                // While every verification or durability slot is busy, leave the fetch in flight
                // for another response so held fetched L-QCs stay bounded by `max_serving`.
                if self.verifying_lqcs.len() + self.fetched_storing.len()
                    >= self.limits.max_serving.get()
                {
                    let _ = verdict.send(Outcome::Unresolved);
                    return;
                }
                self.asked.settle(&key);
                self.verifying_lqcs.insert(id);
                self.verify(super::Verify::Fetched(id, verdict), id, lqc);
            }
        }
    }

    /// Returns whether a prune waits for its progress record.
    pub(super) fn pruning(&self) -> bool {
        self.floor_waiters.iter().any(|waiter| waiter.writing())
    }

    /// Drops the order's state the delivered cut has passed, and the parts it needed.
    pub(super) fn trim(&mut self) {
        let proofs = &self.proofs;
        let index = proofs.index();

        // Opened cuts above the acknowledged history may still project late L-QCs' ends.
        let Some(floor) = index.ordinal(&self.delivery.acknowledged().history) else {
            return;
        };
        let floor = floor.min(self.order.queued());
        self.order.forget_below(floor);

        // Ends at or below the delivered output are written or will never be reached.
        let delivered = self.delivery.index();
        let keep = |id: &CertificateId<H::Digest>| {
            index.lqc(id).map_or_else(
                || proofs.known_lqc(id),
                |entry| {
                    index
                        .ordinal(&entry.history)
                        .is_none_or(|ordinal| ordinal >= floor)
                },
            )
        };
        self.ends.trim(keep, delivered);
        self.evict();
    }
}

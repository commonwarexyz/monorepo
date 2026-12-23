//! Proofs: what consensus and peers report, the order's target, and record walks.
//!
//! Every L-QC consensus verifies arrives with the finality it proves, after the history records
//! consensus reports. Records are stored at once, proven or not. An L-QC is stored when it proves
//! more than the stored ones, whoever sent it, or when somebody named it. The order is fed up
//! to its target, the strongest durable L-QC whose leader history is durable and connected. An
//! L-QC whose history does not connect starts a walk. Records are fetched backward from its
//! history, each authenticated by the one after it, until they meet the stored chain.

use super::{
    Event, Fatal, Ledger, PartKey, Verify,
    order::{Feed, Target},
    requests::Owner,
};
use crate::{
    Reporter, Viewable as _,
    multimmit::{
        marshal::{
            input::{Fed, LANE_PROOFS},
            types::{LqcVerifier, Update},
            wire::Key,
        },
        order::{FinalSweep, SweepFact},
        scheme::Scheme,
        types::{
            Artifact, BlockRef, Body, CertificateId, Lqc, LqcProof, TipRecord, TransactionBlock,
        },
    },
    types::{Height, View},
};
use commonware_cryptography::Hasher;
use commonware_resolver::{Outcome, Resolution, Resolver};
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::{Array, channel::oneshot};
use std::{ops::Range, sync::Arc, time::SystemTime};

/// A walk of records backward from an L-QC's history toward the stored chain.
#[derive(Debug)]
pub(super) struct Walk<D: commonware_cryptography::Digest> {
    /// The history the walk connects.
    target: D,
    /// The first missing record, reached from `target` through stored records. A newer target
    /// that reaches it shares this request and its start time.
    before: D,
    /// When the walk first needed `before`. Retries keep that time.
    since: SystemTime,
}

/// One batch taken from the feed, from its insertion until it is durable.
pub(super) struct Batch {
    /// The proof store's end after the batch.
    end: u64,
    /// Bytes of its records.
    bytes: usize,
    /// How many L-QCs it holds.
    proofs: usize,
}

/// Openings whose records and L-QCs are read ahead of the order.
const READ_AHEAD: u64 = 8;

/// Openings ahead of the order whose records and facts stay in memory once they are durable, so
/// an application a few views behind causes no reads.
pub(super) const KEEP_AHEAD: u64 = 32;

/// Newest records that stay in memory though no L-QC proves them yet, since a record arrives before
/// its proof.
pub(super) const KEEP_UNPROVEN: usize = 32;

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
    /// Takes what consensus reported, except L-QCs beyond what the proof store may hold.
    pub(super) fn on_feed(&mut self) -> Result<(), Fatal> {
        loop {
            let room = LANE_PROOFS.saturating_sub(self.storing_proofs);
            let fed = self.feed.lane.take(room).ok_or(Fatal::Backlog)?;
            let taken = fed.proofs.len();
            let stored = self.take_feed(fed);
            self.feed_waiting = taken == room;

            // What was dropped as redundant left its room to the next.
            if !self.feed_waiting || stored == taken {
                return Ok(());
            }
        }
    }

    /// Takes one part of the feed, returning how many of its L-QCs were stored.
    fn take_feed(&mut self, fed: Fed<S, H::Digest>) -> usize {
        for (view, commitment, record) in fed.records {
            self.hold_record(view, commitment, record);
        }
        let mut stored = 0;
        for (proof, fact) in fed.proofs {
            // Consensus extracted the fact from the verified certificate, so nothing is hashed
            // or verified again here.
            let Ok(fact) = SweepFact::try_from(&fact) else {
                continue;
            };
            if self.offer(proof, Arc::new(fact), None) {
                self.last_proof = self.context.current();
                stored += 1;
            }
        }
        if fed.record_bytes > 0 || stored > 0 {
            self.storing_proofs += stored;
            self.storing.push_back(Batch {
                end: self.proofs.end(),
                bytes: fed.record_bytes,
                proofs: stored,
            });
            self.settle_feed();
        }
        for run in fed.placed {
            let chain = run.tip().chain().get() as usize;
            let Some(delivered) = self.delivery.tips().get(chain) else {
                continue;
            };
            if run.height() <= delivered.height() {
                continue;
            }
            let low = Height::new(run.above().get().max(delivered.height().get()) + 1);
            let hint = &mut self.hints[chain];
            if hint.is_none_or(|(tip, _)| tip.height() < run.tip().height()) {
                *hint = Some((run.tip(), low));
            }
        }
        for (chain, released) in fed.released.into_iter().enumerate() {
            if let Some(released) = released {
                let known = &mut self.released[chain];
                *known = Some(known.map_or(released, |known| known.max(released)));
            }
        }
        stored
    }

    /// Returns to the feed what the batches that are durable held.
    pub(super) fn settle_feed(&mut self) {
        while let Some(batch) = self
            .storing
            .pop_front_if(|batch| self.proofs.durable_through(batch.end))
        {
            self.storing_proofs -= batch.proofs;
            self.feed.lane.settle(batch.bytes);
        }
        while self
            .fetched_storing
            .pop_front_if(|end| self.proofs.durable_through(*end))
            .is_some()
        {}
    }

    /// Stores the record `commitment`, which a leader of `view` commits to if that is known.
    fn hold_record(
        &mut self,
        view: View,
        commitment: H::Digest,
        record: Arc<TipRecord<H::Digest>>,
    ) {
        if !self
            .proofs
            .insert_record(commitment, view, Arc::clone(&record))
        {
            return;
        }
        self.metrics.records.inc();
        self.records.insert(commitment, record);
        if self.unproven.len() == KEEP_UNPROVEN {
            self.unproven.pop_front();
        }
        self.unproven.push_back(commitment);
    }

    /// Returns the output index an L-QC with finality `fact` proves the order to, when the tips of
    /// its leader's record `history` are in memory. L-QCs of one leader prove prefixes of one
    /// order, so the index compares them.
    fn reach(&self, history: &H::Digest, fact: &SweepFact<H::Digest>) -> Option<u64> {
        match self.records.get(history) {
            Some(record) => Some(self.end(record.tips(), fact)),
            None if *history == self.order.cut().history() => {
                Some(self.end(self.order.cut().ordered(), fact))
            }
            None => None,
        }
    }

    /// Returns the output index the sweep of `fact` ends at above a record with `tips`, or zero
    /// when it does not fit that record.
    fn end(&self, tips: &[BlockRef<H::Digest>], fact: &SweepFact<H::Digest>) -> u64 {
        FinalSweep::placed(
            tips,
            fact.tips(),
            fact.proposed(),
            fact.settled(),
            self.order.lanes(),
        )
        .map_or(0, |placed| placed.iter().map(|height| height.get()).sum())
    }

    /// Takes a verified L-QC nobody asked for by identifier, with its leader's `record` when that
    /// came along, and returns whether it was stored. Whether consensus or a peer sent it, it has
    /// to prove more of the order than what is stored, or be the first to prove that the epoch
    /// closed.
    fn offer(
        &mut self,
        proof: LqcProof<S, H::Digest>,
        fact: Arc<SweepFact<H::Digest>>,
        record: Option<Arc<TipRecord<H::Digest>>>,
    ) -> bool {
        let (view, history) = (proof.lqc().view(), proof.lqc().leader().history());
        let end = record.as_ref().map_or_else(
            || self.reach(&history, &fact),
            |record| Some(self.end(record.tips(), &fact)),
        );
        let closes = self.codec.closing(view) && self.proofs.closing().is_none();
        if !closes && !self.proofs.extends(view, &history, end) {
            self.metrics.redundant_lqcs.inc();
            return false;
        }
        if let Some(record) = record {
            self.hold_record(view, history, record);
        }
        self.store_proof(proof, Some(fact), end)
    }

    /// Stores a verified L-QC somebody named by identifier: the anchor of a floor, a closing
    /// candidate, an answer to a caller, or what a payment references.
    pub(super) fn accept_proof(
        &mut self,
        proof: LqcProof<S, H::Digest>,
        fact: Option<Arc<SweepFact<H::Digest>>>,
    ) -> bool {
        let history = proof.lqc().leader().history();
        let end = fact.as_ref().and_then(|fact| self.reach(&history, fact));
        self.store_proof(proof, fact, end)
    }

    /// Stores a verified L-QC and keeps the finality it proves, returning whether it was new.
    fn store_proof(
        &mut self,
        proof: LqcProof<S, H::Digest>,
        fact: Option<Arc<SweepFact<H::Digest>>>,
        end: Option<u64>,
    ) -> bool {
        let leader = proof.lqc().leader();
        if leader.round().epoch() != self.meta.durable().epoch
            || leader.predecessor() != self.base.predecessor
            || !self.proofs.insert_lqc(&proof, end)
        {
            return false;
        }
        self.metrics.lqcs.inc();
        if let Some(record) = leader.frozen() {
            self.hold_record(leader.view(), leader.history(), Arc::clone(record));
        }
        let id = proof.id();
        if let Some(fact) = fact {
            self.facts.insert(id, fact);
        }
        self.lqcs.insert(id, proof);
        true
    }

    /// Queues the ends of newly indexed L-QCs whose history the order already opened, and cancels
    /// the walk once its target is connected.
    pub(super) fn on_indexed(&mut self, lqcs: &[CertificateId<H::Digest>]) {
        self.ends.indexed(lqcs, self.proofs.index());
        if let Some(walk) = &self.walk
            && self.proofs.index().ordinal(&walk.target).is_some()
        {
            self.cancel_walk();
        }
    }

    /// Returns the target, its view, and how many L-QCs at `ordinal` are scored, if scoring of
    /// that ordinal resumes from the target. It starts over unless the target is one of those
    /// L-QCs and still indexed.
    fn scored(&self, ordinal: u64) -> Option<(&Target<H::Digest>, View, usize)> {
        let current = self
            .target
            .as_ref()
            .filter(|current| current.ordinal == ordinal)?;
        let (_, cursor) = self.scored_tip.filter(|(scored, _)| *scored == ordinal)?;
        let entry = self.proofs.index().lqc(&current.id)?;
        Some((current, entry.view, cursor))
    }

    /// Returns which of the `count` L-QCs at `ordinal` scoring reads next: a bounded window from
    /// where it resumes.
    ///
    /// [`Self::drive_feed`] reads the facts of this window and [`Self::evict`] keeps them, so both
    /// take it from here.
    fn scoring_window(&self, ordinal: u64, count: usize) -> Range<usize> {
        let start = self
            .scored(ordinal)
            .map_or(0, |(_, _, cursor)| cursor.min(count));
        start..(start + super::PART_READS).min(count)
    }

    /// Chooses the target and feeds the order toward it.
    ///
    /// The target is the strongest durable L-QC at the highest connected ordinal at or above the
    /// queued one. The index keeps L-QCs by their history's ordinal, so choosing reads only the
    /// L-QCs at that ordinal. Their facts and their record are read first when not in memory.
    pub(super) fn drive_feed(&mut self) {
        if self
            .install
            .as_ref()
            .is_some_and(|install| install.fenced())
        {
            return;
        }
        self.settle_ends();
        let mut best: Option<(Target<H::Digest>, View)> = None;
        let mut missing = Vec::new();
        let index = self.proofs.index();
        let newest = index.newest_connected();
        if let Some((ordinal, ids)) = newest.filter(|(ordinal, _)| *ordinal >= self.order.queued())
        {
            // Every L-QC here shares one leader history, so one record scores them all.
            let history = index
                .at(ordinal)
                .expect("a connected ordinal must name its history");
            best = self
                .scored(ordinal)
                .map(|(current, view, _)| (current.clone(), view));
            let window = self.scoring_window(ordinal, ids.len());
            let mut cursor = window.start;
            let held = ids[window]
                .iter()
                .map(|id| (*id, index.lqc(id).map(|entry| entry.view)))
                .collect::<Vec<_>>();
            let mut contiguous = true;
            for (id, view) in held {
                let Some(view) = view else {
                    if contiguous {
                        cursor += 1;
                    }
                    continue;
                };
                let Some(fact) = self.facts.get(&id) else {
                    contiguous = false;
                    missing.push(id);
                    continue;
                };
                let Some(strength) = self.reach(&history, fact) else {
                    self.want_record(history);
                    return;
                };
                let candidate = Target {
                    id,
                    history,
                    ordinal,
                    fact: Arc::clone(fact),
                    strength,
                };
                self.proofs.proves(&history, strength);

                // The newest view breaks ties, so the choice never depends on storage order.
                if best.as_ref().is_none_or(|(best, newest)| {
                    (candidate.strength, view) > (best.strength, *newest)
                }) {
                    best = Some((candidate, view));
                }
                if contiguous {
                    cursor += 1;
                }
            }
            if best.is_some() {
                self.scored_tip = Some((ordinal, cursor));
            }
        }
        for id in missing {
            self.want_fact(id);
        }
        let Some((best, _)) = best else {
            return;
        };

        // A target the order already swept is replaced only by a stronger or later one.
        if let Some(current) = &self.target
            && self.order.swept() == Some(current.id)
            && (best.ordinal, best.strength) <= (current.ordinal, current.strength)
        {
            return;
        }
        let mut fed = self.feed_toward(&best);
        while let Feed::Unprojected(ordinal) = fed {
            // Openings just queued place new ends: feeding continues once they are known.
            self.settle_ends();
            if !self.ends.projected_through(ordinal) {
                break;
            }
            fed = self.feed_toward(&best);
        }

        // Read what the next openings need, a few at a time.
        if matches!(fed, Feed::Record(_) | Feed::Ahead | Feed::Unprojected(_)) {
            let from = self.order.queued() + 1;
            let through = best.ordinal.min(from + READ_AHEAD - 1);
            for ordinal in from..=through {
                let index = self.proofs.index();
                let Some(commitment) = index.at(ordinal) else {
                    break;
                };
                let ids = index.connected_at(ordinal);
                let ids = ids[..ids.len().min(super::LEADER_LQCS)].to_vec();
                self.want_record(commitment);
                for id in ids {
                    self.want_fact(id);
                }
            }
        }
        self.target = Some(best);

        // Openings just queued place new ends. Project them before anything is dispatched.
        self.settle_ends();
    }

    /// Reads the record `commitment` unless it is in memory.
    fn want_record(&mut self, commitment: H::Digest) {
        if self.records.contains_key(&commitment) {
            return;
        }
        if let Some(entry) = self.proofs.index().record(&commitment).copied() {
            self.read_part(PartKey::Record(commitment), entry.stored);
        }
    }

    /// Derives the finality L-QC `id` proves unless it is in memory, reading the L-QC first when
    /// that is not either.
    fn want_fact(&mut self, id: CertificateId<H::Digest>) {
        if self.facts.contains_key(&id) {
            return;
        }
        if self.lqcs.contains_key(&id) {
            self.extract(id);
        } else if let Some(entry) = self.proofs.index().lqc(&id).copied() {
            self.read_part(PartKey::Lqc(id), entry.stored);
        }
    }

    /// Drops every part from memory that storage can return and nobody is about to use:
    ///
    /// - Parts that are not durable stay, and so do those of the floor being collected.
    /// - The newest proven ordinal stays, since every turn scores its L-QCs against its record.
    /// - Records and facts of the openings [`KEEP_AHEAD`] of the order stay, and facts of opened
    ///   ordinals until their ends are projected.
    /// - The last [`KEEP_UNPROVEN`] records stay until an L-QC proves them.
    /// - An L-QC goes once its fact is known. Callers were answered when it arrived.
    ///
    /// The index stays in memory whatever is dropped, and [`Self::drive_feed`] reads parts back
    /// as the order approaches them.
    pub(super) fn evict(&mut self) {
        let proofs = &self.proofs;
        let index = proofs.index();
        let queued = self.order.queued();
        let newest = index.newest_connected().map(|(ordinal, _)| ordinal);
        let near = |ordinal: u64| {
            Some(ordinal) == newest || (queued < ordinal && ordinal <= queued + KEEP_AHEAD)
        };
        let collecting = self.collecting;
        let unproven = &self.unproven;
        self.records.retain(|commitment, _| {
            if index.record(commitment).is_none() {
                return proofs.known_record(commitment);
            }
            collecting.is_some_and(|(_, history)| history == *commitment)
                || index
                    .ordinal(commitment)
                    .map_or_else(|| unproven.contains(commitment), near)
        });
        let unscored = newest.map_or(&[][..], |ordinal| {
            let ids = index.connected_at(ordinal);
            &ids[self.scoring_window(ordinal, ids.len())]
        });
        let ends = &self.ends;
        let used = |id: &CertificateId<H::Digest>, fact: bool| {
            let Some(entry) = index.lqc(id) else {
                return proofs.known_lqc(id);
            };
            if !fact {
                return false;
            }
            let Some(ordinal) = index.ordinal(&entry.history) else {
                return false;
            };
            if Some(ordinal) == newest && unscored.contains(id) {
                return true;
            }
            if queued < ordinal && ordinal <= queued + KEEP_AHEAD {
                let ids = index.connected_at(ordinal);
                if ids[..ids.len().min(super::LEADER_LQCS)].contains(id) {
                    return true;
                }
            }
            ordinal <= queued && ends.needs(id, ordinal)
        };
        self.facts.retain(|id, _| used(id, true));
        let facts = &self.facts;
        self.lqcs.retain(|id, _| {
            used(id, !facts.contains_key(id)) || collecting.is_some_and(|(held, _)| held == *id)
        });
        self.cuts
            .retain(|id, _| collecting.is_some_and(|(held, _)| held == *id));
    }

    /// Feeds the order toward `target`, opening no record past an ordinal whose L-QCs' ends
    /// are not all projected, and none while a window of cut entries waits to become durable.
    fn feed_toward(&mut self, target: &Target<H::Digest>) -> Feed {
        if self.proofs.pending_cuts() >= self.order.capacity() {
            return Feed::Ahead;
        }
        let proofs = &self.proofs;
        let records = &self.records;
        let ends = &self.ends;
        self.order.feed(
            target,
            |ordinal| {
                let commitment = proofs.index().at(ordinal)?;
                records
                    .get(&commitment)
                    .map(|record| (commitment, Arc::clone(record)))
            },
            |ordinal| ends.projected_through(ordinal),
        )
    }

    /// Projects the ends of the L-QCs at every opened ordinal, reads or derives the facts they
    /// still need, and writes the cut entries of the ends delivery already stands at.
    pub(super) fn settle_ends(&mut self) {
        let view = super::ends::View {
            index: self.proofs.index(),
            order: &self.order,
            facts: &self.facts,
            delivered: self.delivery.tips(),
        };
        let (missing, closed) = self.ends.settle(&view);
        for id in missing {
            // Reads and derivations already in flight are not started again. A read the store
            // cannot start yet is retried on a later call.
            self.want_fact(id);
        }
        for closed in closed {
            self.proofs.insert_cut(closed.history, closed.entry);
        }
    }

    /// Derives the finality a stored L-QC proves, off the owner.
    pub(super) fn extract(&mut self, id: CertificateId<H::Digest>) {
        let Some(proof) = self.lqcs.get(&id) else {
            return;
        };
        if !self.extracting.insert(id) {
            return;
        }
        let artifact = Arc::clone(proof.artifact());
        let codec = self.codec;
        let handle = self
            .context
            .child("extract")
            .shared(true)
            .spawn(move |_| async move {
                let Artifact::Lqc(lqc) = artifact.as_ref() else {
                    return None;
                };
                SweepFact::from_lqc::<H, S>(lqc, codec).ok().map(Arc::new)
            });
        self.jobs.push(async move {
            match handle.await {
                Ok(fact) => Event::Fact(id, fact),
                Err(error) => Event::Task(error),
            }
        });
    }

    /// Writes the cut entries of the L-QCs whose order delivery just completed at output
    /// `index`, with the exact last delivered block of every chain as their boundary.
    pub(super) fn write_cut_entries(&mut self, index: u64) {
        let view = super::ends::View {
            index: self.proofs.index(),
            order: &self.order,
            facts: &self.facts,
            delivered: self.delivery.tips(),
        };
        for closed in self.ends.reached(index, &view) {
            self.proofs.insert_cut(closed.history, closed.entry);
        }
    }

    /// Verifies a peer L-QC, off the owner.
    pub(super) fn verify(
        &mut self,
        verify: Verify<H::Digest>,
        id: CertificateId<H::Digest>,
        lqc: Lqc<S, H::Digest>,
    ) {
        let mut verifier = self.verifier.clone();
        let codec = self.codec;
        self.spawn(
            "verify",
            async move {
                if let Err(error) = verifier.verify(&lqc).await {
                    return Err(if V::unresolved(&error) {
                        Outcome::Unresolved
                    } else {
                        Outcome::Invalid
                    });
                }
                let fact =
                    SweepFact::from_lqc::<H, S>(&lqc, codec).map_err(|_| Outcome::Invalid)?;
                let proof =
                    LqcProof::new(id, Arc::new(Artifact::Lqc(lqc))).ok_or(Outcome::Invalid)?;
                Ok((proof, Arc::new(fact)))
            },
            move |verified| Event::Verified(verify, verified),
        );
    }

    /// Takes a verified peer L-QC.
    pub(super) fn on_verified(
        &mut self,
        verify: Verify<H::Digest>,
        verified: Result<super::Proven<S, H::Digest>, Outcome>,
    ) {
        match verify {
            Verify::Proof {
                after,
                record,
                verdict,
            } => {
                self.verifying_proof = false;

                // A floor install or a new history can retire the query during verification.
                let key = Key::Proofs { after };
                let cursor = (self.order.cut().history(), self.order.cut().index());
                if !self.asked.in_flight(&key) || after.is_some_and(|after| after != cursor) {
                    let _ = verdict.send(Outcome::Ignored);
                    return;
                }
                let (proof, fact) = match verified {
                    Ok(verified) => verified,
                    // Keep the query charged, so the resolver's retry can answer it.
                    Err(Outcome::Invalid) => {
                        self.metrics.invalid_responses.inc();
                        let _ = verdict.send(Outcome::Invalid);
                        return;
                    }
                    Err(_) => {
                        self.hold_verdict(after, verdict);
                        return;
                    }
                };
                if after.is_none() {
                    // Any closing L-QC answers a query for one.
                    let history = proof.lqc().leader().history();
                    self.hold_record(proof.lqc().view(), history, record);
                    self.accept_proof(proof, Some(fact));
                } else if self.offer(proof, fact, Some(record)) {
                    // Ask again at once, so a node that is behind is not held to one answer per
                    // quiet interval.
                    self.proof_after = None;
                    self.last_ask = None;
                } else {
                    self.hold_verdict(after, verdict);
                    return;
                }
                self.asked.settle(&key);
                self.supplied = self.proofs.end();
                let _ = verdict.send(Outcome::Resolved(Resolution::Complete));
            }
            Verify::Fetched(id, verdict) => {
                self.verifying_lqcs.remove(&id);
                let (proof, fact) = match verified {
                    Ok(verified) => verified,
                    Err(outcome) => {
                        // Reissue the fetch for its callers, so the lookup driver cancels it if
                        // the last one left during verification.
                        let key = Key::Lqc { id };
                        let now = self.context.current();
                        self.asked.issue(key, 0, Owner::Caller, now);
                        if outcome == Outcome::Invalid {
                            self.metrics.invalid_responses.inc();
                        }
                        let _ = verdict.send(outcome);
                        return;
                    }
                };

                // An exact lookup can be answered even below the installed floor.
                self.answer_certificate(id, Arc::new(proof.lqc().clone()));
                let _ = verdict.send(Outcome::Resolved(Resolution::Complete));
                if self.accept_proof(proof, Some(fact)) {
                    self.fetched_storing.push_back(self.proofs.end());
                }
            }
            Verify::Floor => match verified {
                Ok((proof, fact)) => self.on_floor_verified(proof, fact),
                Err(_) => self.reject("the floor's certificate does not verify"),
            },
        }
    }

    /// Returns the request for the missing record `before` and as many ancestors as one response
    /// carries.
    const fn walk_key(&self, before: H::Digest) -> Key<H::Digest> {
        Key::Records {
            before,
            len: self.max_walk,
        }
    }

    fn cancel_walk(&mut self) {
        if let Some(walk) = self.walk.take() {
            let key = self.walk_key(walk.before);
            self.cancel_request(key);
            self.metrics.history_wait_seconds.set(0);
        }
    }

    pub(super) fn cancel_history(&mut self) {
        self.cancel_walk();
        self.cancel_query();
        self.last_ask = None;
    }

    /// Cancels the query for a later proof, if one is in flight.
    fn cancel_query(&mut self) {
        if let Some(after) = self.proof_after.take() {
            self.cancel_request(Key::Proofs { after: Some(after) });
        }
        self.unhelpful = None;
    }

    /// Answers a peer whose proof did not help. The resolver asks the next peer as soon as it
    /// hears, so the verdict on a query for a later proof waits for the rest of the interval.
    pub(super) fn hold_verdict(
        &mut self,
        after: Option<(H::Digest, u64)>,
        verdict: oneshot::Sender<Outcome>,
    ) {
        if after.is_some() {
            self.unhelpful = Some(verdict);
        } else {
            let _ = verdict.send(Outcome::Unresolved);
        }
    }

    /// Walks from the newest unconnected history down to its first missing record and requests
    /// it. A floor install skips its own history.
    fn drive_records(&mut self, now: SystemTime) {
        let installing = self.install.as_ref().map(|install| install.commitment());
        let index = self.proofs.index();
        let Some(target) = index
            .unconnected()
            .map(|(_, entry)| entry.history)
            .find(|history| Some(*history) != installing)
        else {
            self.cancel_walk();
            return;
        };

        let mut before = target;
        loop {
            // A newer target that reaches the previous target shares its whole known prefix, so
            // resume at the previous walk's gap.
            if let Some(walk) = &self.walk
                && before == walk.target
            {
                before = walk.before;
            }
            let Some(entry) = index.record(&before) else {
                break;
            };
            if entry.parent == before {
                break;
            }
            before = entry.parent;
        }
        if index.ordinal(&before).is_some() {
            self.cancel_walk();
            return;
        }

        if let Some(walk) = &mut self.walk
            && walk.before == before
        {
            walk.target = target;
            let seconds = now.duration_since(walk.since).unwrap_or_default().as_secs();
            let wait = i64::try_from(seconds).unwrap_or(i64::MAX);
            if self.metrics.history_wait_seconds.get() != wait {
                self.metrics.history_wait_seconds.set(wait);
            }
            return;
        }

        // One response of a peer is kept at a time until it is durable.
        if !self.proofs.durable_through(self.supplied) {
            return;
        }
        self.cancel_walk();
        self.metrics.walks.inc();
        self.walk = Some(Walk {
            target,
            before,
            since: now,
        });
        self.issue(self.walk_key(before), 0, Owner::Order);
    }

    /// Answers bootstrap requests for a durable closing L-QC, asking peers for the newest proof
    /// while none is stored. A close may share the current history and output index, so the
    /// request names no `after` history.
    fn drive_closing(&mut self) {
        let key = Key::Proofs { after: None };
        self.closing_waiters.sweep();
        if self.closing_waiters.contains_key(&()) {
            let Some(id) = self.proofs.closing() else {
                if !self.verifying_proof && !self.asked.in_flight(&key) {
                    self.issue(key, 0, Owner::Order);
                }
                return;
            };

            // The proof authenticates its own frozen record. Recovering the rest of the prefix
            // is a separate walk and may take much longer.
            if self.proofs.index().lqc(&id).is_some() {
                for reply in self.closing_waiters.remove(&()) {
                    let _ = reply.send(Ok(id));
                }
            }
        }
        if self.asked.in_flight(&key) {
            self.cancel_request(key);
        }
    }

    /// Returns whether consensus has reported no useful proof for [`QUIET`](super::QUIET).
    pub(super) fn quiet(&self) -> bool {
        let now = self.context.current();
        now.duration_since(self.last_proof).unwrap_or_default() >= super::QUIET
    }

    /// Connects missing history and asks peers for a proof when consensus has been quiet.
    pub(super) fn drive_walk(&mut self) {
        let now = self.context.current();
        self.drive_records(now);
        self.drive_closing();
        let cursor = (self.order.cut().history(), self.order.cut().index());
        if self.proof_after.is_some_and(|after| after != cursor) {
            self.cancel_query();
        }
        if self
            .last_ask
            .is_some_and(|asked| now.duration_since(asked).unwrap_or_default() < super::QUIET)
        {
            return;
        }
        if let Some(verdict) = self.unhelpful.take() {
            self.last_ask = Some(now);
            let _ = verdict.send(Outcome::Unresolved);
            return;
        }

        // A newer proof helps only once the order took everything the stored ones prove. While one
        // does not connect, a newer one would need the same missing records.
        let swept = self.target.as_ref().map(|target| target.id) == self.order.swept();
        if self.quiet()
            && self.proof_after.is_none()
            && !self.verifying_proof
            && self.order.exhausted()
            && self.order.window().is_empty()
            && swept
            && self.proofs.index().unconnected().next().is_none()
            && self.proofs.durable_through(self.supplied)
        {
            self.proof_after = Some(cursor);
            self.last_ask = Some(now);
            self.issue(
                Key::Proofs {
                    after: Some(cursor),
                },
                0,
                Owner::Order,
            );
        }
    }

    /// Takes records answering a walk.
    pub(super) fn on_records(
        &mut self,
        records: Vec<crate::multimmit::marshal::wire::Committed<H::Digest>>,
    ) -> bool {
        let mut stored = false;
        for (commitment, record) in records {
            if self.proofs.insert_record(commitment, View::zero(), record) {
                self.metrics.records.inc();
                stored = true;
            }
        }
        self.supplied = self.proofs.end();
        stored
    }
}

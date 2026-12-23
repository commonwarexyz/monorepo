//! Proofs: what consensus and peers report, the order's target, and record walks.
//!
//! Every L-QC consensus verifies arrives with the finality it proves, after the history records
//! consensus reports. Records are stored at once, proven or not. The order is fed up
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
            input::LANE_PROOFS,
            store::proofs::LqcEntry,
            types::{LqcVerifier, Update},
            wire::Key,
        },
        order::{FinalSweep, SweepFact},
        scheme::Scheme,
        types::{Artifact, Body, CertificateId, Lqc, LqcProof, TransactionBlock},
    },
    types::{Height, View},
};
use commonware_cryptography::Hasher;
use commonware_resolver::{Outcome, Resolution, Resolver};
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::{Array, channel::oneshot};
use std::{sync::Arc, time::SystemTime};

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

/// A stored L-QC.
type Proof<D> = (CertificateId<D>, LqcEntry<D>);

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

/// Views below the newest reported record for which records no L-QC proves yet stay in memory.
/// A record usually arrives just before its proof.
const KEEP_UNPROVEN: u64 = 8;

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
        let storing = self.storing.iter().map(|batch| batch.proofs).sum::<usize>();
        let fed = self
            .feed
            .lane
            .take(LANE_PROOFS - storing)
            .ok_or(Fatal::Backlog)?;
        let proofs = fed.proofs.len();
        self.feed_waiting = storing + proofs == LANE_PROOFS;
        for (view, commitment, record) in fed.records {
            if self
                .proofs
                .insert_record(commitment, view, Arc::clone(&record))
            {
                self.metrics.records.inc();
            }
            self.records.insert(commitment, record);
            self.newest_record = self.newest_record.max(view);
        }
        if !fed.proofs.is_empty() {
            self.last_proof = self.context.current();
        }
        for (proof, fact) in fed.proofs {
            // Consensus extracted the fact from the verified certificate, so nothing is hashed
            // or verified again here.
            let Ok(fact) = SweepFact::try_from(&fact) else {
                continue;
            };
            self.accept_proof(proof, Arc::new(fact));
        }
        if fed.record_bytes > 0 || proofs > 0 {
            self.storing.push_back(Batch {
                end: self.proofs.end(),
                bytes: fed.record_bytes,
                proofs,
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
        Ok(())
    }

    /// Returns to the feed what the batches that are durable held.
    pub(super) fn settle_feed(&mut self) {
        while let Some(batch) = self
            .storing
            .pop_front_if(|batch| self.proofs.durable_through(batch.end))
        {
            self.feed.lane.settle(batch.bytes);
        }
    }

    /// Stores a verified L-QC and keeps the finality it proves.
    pub(super) fn accept_proof(
        &mut self,
        proof: LqcProof<S, H::Digest>,
        fact: Arc<SweepFact<H::Digest>>,
    ) {
        if proof.lqc().leader().predecessor() != self.base.predecessor {
            return;
        }

        // Distinct quorums for the same leader can prove different prefix lengths. At the
        // floor's view, only an L-QC that strictly extends the acknowledged cut is kept.
        let durable = self.meta.durable();
        let floor_view = durable
            .floor
            .and_then(|floor| self.proofs.index().lqc(&floor))
            .map(|entry| entry.view);

        // Different closing quorums can end at the same floor but carry different payment
        // reports. Keep every closing L-QC at the base, so each stays available by its exact
        // identifier.
        let closing_at_base = proof.lqc().leader().frozen().is_some()
            && proof.lqc().leader().history() == durable.base;
        if let Some(floor) = floor_view
            && !closing_at_base
        {
            let view = proof.lqc().view();
            if view < floor || durable.floor == Some(proof.id()) {
                return;
            }
            if view == floor {
                let ack = &durable.ack;
                if proof.lqc().leader().history() != durable.base || ack.history != durable.base {
                    return;
                }
                let Ok(placed) = FinalSweep::placed(
                    &ack.ordered,
                    fact.tips(),
                    fact.proposed(),
                    fact.settled(),
                    self.order.lanes(),
                ) else {
                    return;
                };
                let mut extends = false;
                for ((height, prior), tip) in placed.iter().zip(&ack.emitted).zip(fact.tips()) {
                    if *height < prior.height() || (tip.height() == prior.height() && tip != prior)
                    {
                        return;
                    }
                    extends |= *height > prior.height();
                }
                if !extends {
                    return;
                }
            }
        }
        if let Some(record) = proof.lqc().leader().frozen() {
            let history = proof.lqc().leader().history();
            if self
                .proofs
                .insert_record(history, proof.lqc().view(), Arc::clone(record))
            {
                self.metrics.records.inc();
            }
            self.records.insert(history, Arc::clone(record));
        }
        let id = proof.id();
        if self.proofs.insert_lqc(&proof) {
            self.metrics.lqcs.inc();
        }
        self.facts.insert(id, fact);
        self.lqcs.insert(id, proof);
    }

    /// Queues the ends of newly indexed L-QCs whose history the order already opened.
    pub(super) fn on_indexed(&mut self, lqcs: &[CertificateId<H::Digest>]) {
        self.ends.indexed(lqcs, self.proofs.index());
    }

    /// Cancels the walk once its target connects to the stored chain.
    pub(super) fn on_connected(&mut self, connected: &[H::Digest]) {
        if let Some(walk) = &self.walk
            && (self.proofs.index().ordinal(&walk.target).is_some()
                || connected.contains(&walk.target))
        {
            self.cancel_walk();
        }
    }

    /// Chooses the target and feeds the order toward it.
    ///
    /// The target is the strongest durable L-QC at the highest connected ordinal at or above the
    /// queued one. The index keeps L-QCs by their history's ordinal, so choosing reads only the
    /// L-QCs at that ordinal. Their facts and their record are read first when not in memory.
    pub(super) fn drive_feed(&mut self) -> Result<(), Fatal> {
        if self
            .install
            .as_ref()
            .is_some_and(|install| install.fenced())
        {
            return Ok(());
        }
        self.settle_ends();
        let mut best: Option<(Target<H::Digest>, View)> = None;
        let mut missing = Vec::new();
        if let Some((ordinal, durable)) = self.newest_proven() {
            // Every L-QC here shares one leader history, so one record scores them all.
            let history = durable[0].1.history;
            let tips = match self.records.get(&history) {
                Some(record) => Some(record.tips()),
                None if history == self.order.cut().history() => Some(self.order.cut().ordered()),
                None => None,
            };
            let Some(tips) = tips else {
                self.want_record(history);
                return Ok(());
            };
            for (id, entry) in durable {
                let Some(fact) = self.facts.get(&id) else {
                    missing.push(id);
                    continue;
                };
                let strength = FinalSweep::placed(
                    tips,
                    fact.tips(),
                    fact.proposed(),
                    fact.settled(),
                    self.order.lanes(),
                )
                .map(|placed| placed.iter().map(|height| height.get()).sum())
                .unwrap_or(0);
                let candidate = Target {
                    id,
                    history,
                    ordinal,
                    fact: Arc::clone(fact),
                    strength,
                };

                // The newest view breaks ties, so the choice never depends on storage order.
                if best.as_ref().is_none_or(|(best, view)| {
                    (candidate.strength, entry.view) > (best.strength, *view)
                }) {
                    best = Some((candidate, entry.view));
                }
            }
        }
        for id in missing {
            self.want_fact(id);
        }
        let Some((best, _)) = best else {
            return Ok(());
        };

        // A target the order already swept is replaced only by a stronger or later one.
        if let Some(current) = &self.target
            && self.order.swept() == Some(current.id)
            && (best.ordinal, best.strength) <= (current.ordinal, current.strength)
        {
            return Ok(());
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
                let ids = index.connected_at(ordinal).to_vec();
                self.want_record(commitment);
                for id in ids {
                    self.want_fact(id);
                }
            }
        }
        self.target = Some(best);

        // Openings just queued place new ends. Project them before anything is dispatched.
        self.settle_ends();
        Ok(())
    }

    /// Returns the highest connected ordinal at or above the queued one with a durable L-QC, and
    /// its durable L-QCs.
    fn newest_proven(&self) -> Option<(u64, Vec<Proof<H::Digest>>)> {
        let index = self.proofs.index();
        let mut levels = index.connected_from(self.order.queued()).rev();
        levels.find_map(|(ordinal, ids)| {
            let durable = ids
                .iter()
                .filter_map(|id| index.lqc(id).map(|entry| (*id, *entry)))
                .filter(|(_, entry)| self.proofs.durable(entry.stored))
                .collect::<Vec<_>>();
            (!durable.is_empty()).then_some((ordinal, durable))
        })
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
    /// - An L-QC goes once its fact is known. Callers were answered when it arrived.
    ///
    /// The index stays in memory whatever is dropped, and [`Self::drive_feed`] reads parts back
    /// as the order approaches them.
    pub(super) fn evict(&mut self) {
        let proofs = &self.proofs;
        let index = proofs.index();
        let queued = self.order.queued();
        let newest = self.newest_proven().map(|(ordinal, _)| ordinal);
        let near = |ordinal: u64| {
            Some(ordinal) == newest || (queued < ordinal && ordinal <= queued + KEEP_AHEAD)
        };
        let collecting = self.collecting;
        let recent = self.newest_record.get().saturating_sub(KEEP_UNPROVEN);
        self.records.retain(|commitment, _| {
            let Some(entry) = index.record(commitment) else {
                return proofs.known(commitment);
            };
            !proofs.durable(entry.stored)
                || collecting.is_some_and(|(_, history)| history == *commitment)
                || index
                    .ordinal(commitment)
                    .map_or_else(|| entry.view.get() > recent, near)
        });
        let ends = &self.ends;
        let used = |id: &CertificateId<H::Digest>, fact: bool| {
            let Some(entry) = index.lqc(id) else {
                return proofs.known(&id.get());
            };
            !proofs.durable(entry.stored)
                || (fact
                    && index.ordinal(&entry.history).is_some_and(|ordinal| {
                        near(ordinal) || (ordinal <= queued && ends.needs(id, ordinal))
                    }))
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
    /// are not all projected.
    fn feed_toward(&mut self, target: &Target<H::Digest>) -> Feed {
        let proofs = &self.proofs;
        let records = &self.records;
        let ends = &self.ends;
        self.order.feed(
            target,
            |ordinal| {
                let commitment = proofs.index().at(ordinal)?;
                let entry = proofs.index().record(&commitment)?;
                if !proofs.durable(entry.stored) {
                    return None;
                }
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
                if !self.asked.in_flight(&key)
                    || after.is_some_and(|history| self.order.cut().history() != history)
                {
                    let _ = verdict.send(Outcome::Ignored);
                    return;
                }
                let (proof, fact) = match verified {
                    Ok(verified) => verified,
                    Err(outcome) => {
                        // Keep the query charged so the resolver's immediate retry can answer it.
                        self.refuse(outcome, verdict);
                        return;
                    }
                };
                if after.is_some() {
                    self.proof_after = None;
                }
                self.asked.settle(&key);
                let commitment = proof.lqc().leader().history();
                let _ = verdict.send(Outcome::Resolved(Resolution::Complete));
                if self
                    .proofs
                    .insert_record(commitment, proof.lqc().view(), Arc::clone(&record))
                {
                    self.metrics.records.inc();
                }
                self.records.insert(commitment, record);
                self.accept_proof(proof, fact);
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
                        self.refuse(outcome, verdict);
                        return;
                    }
                };

                // An exact lookup can be answered even below the installed floor.
                self.answer_certificate(id, Arc::new(proof.lqc().clone()));
                let _ = verdict.send(Outcome::Resolved(Resolution::Complete));
                self.accept_proof(proof, fact);
            }
            Verify::Floor => match verified {
                Ok((proof, fact)) => self.on_floor_verified(proof, fact),
                Err(_) => self.reject("the floor's certificate does not verify"),
            },
        }
    }

    /// Answers a peer whose L-QC this node could not accept.
    fn refuse(&self, outcome: Outcome, verdict: oneshot::Sender<Outcome>) {
        if outcome == Outcome::Invalid {
            self.metrics.invalid_responses.inc();
        }
        let _ = verdict.send(outcome);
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
        if let Some(after) = self.proof_after.take() {
            self.cancel_request(Key::Proofs { after: Some(after) });
        }
        self.last_ask = None;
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
            if self
                .proofs
                .index()
                .lqc(&id)
                .is_some_and(|entry| self.proofs.durable(entry.stored))
            {
                for reply in self.closing_waiters.remove(&()) {
                    let _ = reply.send(Ok(id));
                }
            }
        }
        if self.asked.in_flight(&key) {
            self.cancel_request(key);
        }
    }

    /// Connects missing history and asks peers for a proof when consensus has been quiet.
    pub(super) fn drive_walk(&mut self) {
        let now = self.context.current();
        self.drive_records(now);
        self.drive_closing();
        let history = self.order.cut().history();
        if let Some(after) = self.proof_after
            && after != history
        {
            self.cancel_request(Key::Proofs { after: Some(after) });
            self.proof_after = None;
        }
        let quiet = now.duration_since(self.last_proof).unwrap_or_default() >= super::QUIET;
        let asked = self
            .last_ask
            .is_some_and(|asked| now.duration_since(asked).unwrap_or_default() < super::QUIET);
        if quiet
            && !asked
            && self.proof_after.is_none()
            && !self.verifying_proof
            && self.order.exhausted()
            && self.order.window().is_empty()
        {
            self.proof_after = Some(history);
            self.last_ask = Some(now);
            self.issue(
                Key::Proofs {
                    after: Some(history),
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
        stored
    }
}

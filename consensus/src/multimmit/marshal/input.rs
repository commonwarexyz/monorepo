//! What reaches the owner: public requests, the consensus feed, and peer traffic.

use super::{
    store::blocks::Block,
    types::{Custody, Error, Floor, MarshalProgress, OutputIndex},
    wire::{self, Committed, Key, Records},
};
use crate::{
    Viewable as _,
    multimmit::{
        actors::BudgetMetrics,
        scheme::Scheme,
        types::{
            Activity, BlockRef, Body, CertificateId, CodecConfig, FinalityFact, Lqc, LqcProof,
            Placement, TipRecord,
        },
    },
    types::{Epoch, Height, View},
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{Decode as _, Encode as _, EncodeSize as _};
use commonware_cryptography::{Digest, Hasher};
use commonware_resolver::{Consumer, Delivery, Outcome, p2p::Producer};
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_utils::{
    channel::{mpsc, oneshot},
    sync::Mutex,
};
use std::{collections::VecDeque, num::NonZeroU16, sync::Arc};

/// A reply channel.
pub(crate) type Reply<T> = oneshot::Sender<Result<T, Error>>;

/// The reply to a certificate request.
pub(crate) type CertificateReply<S, D> = Reply<Option<Arc<Lqc<S, D>>>>;

/// The reply to a floor request.
pub(crate) type FloorReply<S, D> = Reply<Option<(OutputIndex, Floor<S, D>)>>;

/// A public request.
pub(crate) enum Message<H: Hasher, S: Scheme, B: Body<H>> {
    /// Hold a block durably in custody, with the L-QC it names if the caller hands it over.
    Stage {
        block: Block<H, B>,
        reference: Option<LqcProof<S, H::Digest>>,
        reply: Reply<Custody>,
    },
    /// Return a held block, optionally fetching it from peers.
    Lookup {
        block: BlockRef<H::Digest>,
        fetch: bool,
        reply: Reply<Option<Block<H, B>>>,
    },
    /// Return a block once it is held durably, from custody or the broadcast buffer.
    Subscribe {
        block: BlockRef<H::Digest>,
        reply: Reply<Block<H, B>>,
    },
    /// Return a retained L-QC, fetching it from peers when `fetch` is set.
    Certificate {
        id: CertificateId<H::Digest>,
        fetch: bool,
        reply: CertificateReply<S, H::Digest>,
    },
    /// Find a durable closing proof, asking peers if necessary.
    Closing {
        reply: Reply<CertificateId<H::Digest>>,
    },
    /// Persist the exact verified candidate before an opening vote can depend on it.
    RetainClosing {
        proof: LqcProof<S, H::Digest>,
        fact: FinalityFact<H::Digest>,
        reply: Reply<()>,
    },
    /// Return the newest retained floor at or below an output index.
    FloorAt {
        at: OutputIndex,
        reply: FloorReply<S, H::Digest>,
    },
    /// Install a floor.
    Install {
        floor: Floor<S, H::Digest>,
        reply: Reply<()>,
    },
    /// Drop what the newest floor at or below an output index makes obsolete.
    Prune {
        below: OutputIndex,
        reply: Reply<()>,
    },
    /// Return progress.
    Progress {
        reply: Reply<MarshalProgress<H::Digest>>,
    },
    /// Return progress once it differs from `since`.
    SubscribeProgress {
        since: MarshalProgress<H::Digest>,
        reply: Reply<MarshalProgress<H::Digest>>,
    },
}

/// Most verified L-QCs the feed holds, and most the owner stores ahead of a cut. A newer one
/// beyond this drops the one of the lowest view.
pub(super) const LANE_PROOFS: usize = 16;

/// Most placement runs the feed holds. A newer one beyond this drops the oldest.
const LANE_PLACEMENTS: usize = 4096;

/// What consensus reported and the owner has not taken yet.
pub(crate) struct Fed<S: Scheme, D: Digest> {
    /// History records with the view that commits to each and their commitments, in report order.
    /// Never dropped.
    pub(crate) records: Vec<(View, D, Arc<TipRecord<D>>)>,
    /// Verified L-QCs with the finality each proves, oldest first.
    pub(crate) proofs: VecDeque<(LqcProof<S, D>, FinalityFact<D>)>,
    /// Placement runs, oldest first.
    pub(crate) placed: VecDeque<Placement<D>>,
    /// The newest released height reported per chain.
    pub(crate) released: Vec<Option<Height>>,
    /// Bytes of the records held.
    pub(crate) record_bytes: usize,
    /// Bytes of the records the owner took and the proof store has not made durable.
    storing_bytes: usize,
}

impl<S: Scheme, D: Digest> Fed<S, D> {
    fn empty(chains: usize) -> Self {
        Self {
            records: Vec::new(),
            proofs: VecDeque::new(),
            placed: VecDeque::new(),
            released: vec![None; chains],
            record_bytes: 0,
            storing_bytes: 0,
        }
    }
}

/// The owner's side of the feed. Dropping it releases queued payloads even when
/// consensus still holds a clone of the mailbox.
pub(crate) struct Feed<S: Scheme, D: Digest> {
    pub(crate) lane: Arc<Lane<S, D>>,
    pub(crate) signal: mpsc::Receiver<()>,
}

impl<S: Scheme, D: Digest> Feed<S, D> {
    pub(crate) fn new(context: &impl Metrics, chains: usize, max_record_bytes: usize) -> Self {
        let backlog = BudgetMetrics::new(
            context,
            "record_backlog_bytes",
            "encoded history bytes awaiting durability",
        );
        backlog.observe(0, max_record_bytes);
        let (signal, receiver) = mpsc::channel(1);
        Self {
            lane: Arc::new(Lane {
                fed: Mutex::new(Some(Fed::empty(chains))),
                signal,
                max_record_bytes,
                backlog,
                overflows: context.counter("record_overflows", "terminal record backlog overflows"),
            }),
            signal: receiver,
        }
    }
}

impl<S: Scheme, D: Digest> Drop for Feed<S, D> {
    fn drop(&mut self) {
        self.lane.fed.lock().take();
        self.lane.backlog.used.observe(0);
    }
}

/// The consensus feed: a lane that never blocks consensus.
///
/// Placement runs and older L-QCs are dropped under pressure, since placement only hints at
/// fetches and the newest L-QC authenticates every record below it. Records are never dropped.
/// They count against their bound from the report until they are durable, wherever the owner
/// holds them. When they exceed it, marshal stops, because a lost record would break a link of
/// the history.
pub(crate) struct Lane<S: Scheme, D: Digest> {
    /// Set to `None` on overflow or owner shutdown. Admission then stays closed.
    fed: Mutex<Option<Fed<S, D>>>,

    signal: mpsc::Sender<()>,
    max_record_bytes: usize,
    backlog: BudgetMetrics,
    overflows: Counter,
}

impl<S: Scheme, D: Digest> Lane<S, D> {
    /// Takes the backlog with at most the `proofs` oldest L-QCs, without reopening a failed lane.
    ///
    /// The records taken stay charged until [`Self::settle`].
    pub(crate) fn take(&self, proofs: usize) -> Option<Fed<S, D>> {
        let mut slot = self.fed.lock();
        let held = slot.as_mut()?;
        let mut next = Fed::empty(held.released.len());
        next.storing_bytes = held.storing_bytes + held.record_bytes;
        next.proofs = held.proofs.split_off(proofs.min(held.proofs.len()));
        slot.replace(next)
    }

    /// Returns the charge of `bytes` of taken records, which are durable.
    pub(crate) fn settle(&self, bytes: usize) {
        if let Some(fed) = self.fed.lock().as_mut() {
            fed.storing_bytes -= bytes;
            self.backlog
                .used
                .observe(fed.record_bytes + fed.storing_bytes);
        }
    }

    /// Records one activity.
    pub(crate) fn report(&self, activity: Activity<S, D>) -> Feedback {
        let mut slot = self.fed.lock();
        let Some(fed) = slot.as_mut() else {
            return Feedback::Closed;
        };
        if !matches!(
            activity,
            Activity::Proven { .. }
                | Activity::HistoryAccepted { .. }
                | Activity::Placed { .. }
                | Activity::CertificateRecorded { .. }
        ) {
            return Feedback::Ok;
        }

        // Signal under the lock, so the owner cannot drain until this report is complete. A full
        // signal queue already guarantees a drain. `Feed::drop` closes admission under this same
        // lock before dropping the receiver.
        let _ = self.signal.try_send(());
        match activity {
            Activity::HistoryAccepted {
                view,
                commitment,
                record,
                ..
            } => {
                let bytes = record.encode_size();
                let total = fed.record_bytes + fed.storing_bytes + bytes;
                if total > self.max_record_bytes {
                    self.overflows.inc();
                    self.backlog.used.observe(0);
                    *slot = None;
                    return Feedback::Closed;
                }
                fed.record_bytes += bytes;
                self.backlog.observe(total, self.max_record_bytes);
                fed.records.push((view, commitment, record));
            }
            Activity::Proven { proof, fact } => {
                fed.proofs.push_back((proof, fact));
                if fed.proofs.len() > LANE_PROOFS {
                    let views = fed.proofs.iter().map(|(proof, _)| proof.lqc().view());
                    let (stalest, _) = views
                        .enumerate()
                        .min_by_key(|(_, view)| *view)
                        .expect("a full lane must hold a proof");
                    fed.proofs.remove(stalest);
                }
            }
            Activity::Placed { placed, .. } => {
                for run in placed {
                    if fed.placed.len() == LANE_PLACEMENTS {
                        fed.placed.pop_front();
                    }
                    fed.placed.push_back(run);
                }
            }
            Activity::CertificateRecorded {
                certified,
                released,
            } => {
                let chain = certified.chain().get() as usize;
                if let Some(slot) = fed.released.get_mut(chain) {
                    *slot = Some(slot.map_or(released, |known| known.max(released)));
                }
            }
            _ => unreachable!("activity must be one the feed admits"),
        }
        Feedback::Ok
    }
}

/// A peer response, decoded and authenticated against its key.
pub(crate) enum Delivered<H: Hasher, S: Scheme, B: Body<H>> {
    /// Blocks newest first, starting at `head`, answering the request for `len` blocks.
    Blocks {
        head: BlockRef<H::Digest>,
        len: NonZeroU16,
        blocks: Vec<Block<H, B>>,
        verdict: oneshot::Sender<Outcome>,
    },
    /// Records newest first, starting at `before`, with their commitments, answering the request
    /// for `len` records.
    Records {
        before: H::Digest,
        len: NonZeroU16,
        records: Vec<Committed<H::Digest>>,
        verdict: oneshot::Sender<Outcome>,
    },
    /// The server has pruned `before`, the newest of the `len` records requested.
    Pruned {
        before: H::Digest,
        len: NonZeroU16,
        verdict: oneshot::Sender<Outcome>,
    },
    /// An unverified L-QC and its leader's history record.
    Proof {
        after: Option<(H::Digest, u64)>,
        id: CertificateId<H::Digest>,
        lqc: Lqc<S, H::Digest>,
        record: Arc<TipRecord<H::Digest>>,
        verdict: oneshot::Sender<Outcome>,
    },
    /// The server is level with the cursor `after` and knows no stronger or later proof.
    Level {
        after: (H::Digest, u64),
        verdict: oneshot::Sender<Outcome>,
    },
    /// The unverified L-QC with `id`.
    Lqc {
        id: CertificateId<H::Digest>,
        lqc: Lqc<S, H::Digest>,
        verdict: oneshot::Sender<Outcome>,
    },
}

/// A peer request to serve.
pub(crate) struct Request<D: Digest> {
    pub(crate) key: Key<D>,
    pub(crate) reply: oneshot::Sender<Bytes>,
}

/// Attaches marshal to a network resolver, as its consumer and producer.
///
/// Responses are decoded and authenticated against their keys here, on the resolver's task,
/// so the owner never hashes peer bytes.
pub struct Bridge<H: Hasher, S: Scheme, B: Body<H>> {
    deliveries: mpsc::Sender<Delivered<H, S, B>>,
    requests: mpsc::Sender<Request<H::Digest>>,
    epoch: Epoch,
    codec: CodecConfig,
    body: B::Cfg,
    max_block_bytes: usize,
    max_response_bytes: usize,
}

impl<H: Hasher, S: Scheme, B: Body<H>> Clone for Bridge<H, S, B> {
    fn clone(&self) -> Self {
        Self {
            deliveries: self.deliveries.clone(),
            requests: self.requests.clone(),
            epoch: self.epoch,
            codec: self.codec,
            body: self.body.clone(),
            max_block_bytes: self.max_block_bytes,
            max_response_bytes: self.max_response_bytes,
        }
    }
}

impl<H: Hasher, S: Scheme, B: Body<H>> Bridge<H, S, B> {
    pub(crate) const fn new(
        deliveries: mpsc::Sender<Delivered<H, S, B>>,
        requests: mpsc::Sender<Request<H::Digest>>,
        epoch: Epoch,
        codec: CodecConfig,
        body: B::Cfg,
        limits: &super::Limits,
    ) -> Self {
        Self {
            deliveries,
            requests,
            epoch,
            codec,
            body,
            max_block_bytes: limits.max_block_bytes.get(),
            max_response_bytes: limits.max_response_bytes.get(),
        }
    }

    /// Decodes `value` for `key`, handing back the verdict sender when the value does not answer
    /// the key.
    fn decode(
        &self,
        key: Key<H::Digest>,
        value: Bytes,
        verdict: oneshot::Sender<Outcome>,
    ) -> Result<Delivered<H, S, B>, oneshot::Sender<Outcome>> {
        // Requests ask for no more than fits, so whatever the key, a longer value is not honest.
        if value.len() > self.max_response_bytes {
            return Err(verdict);
        }
        match key {
            Key::Blocks { head, len } => {
                match wire::decode_blocks::<H, B>(value, self.epoch, head, len, &self.body) {
                    Some(blocks)
                        if blocks
                            .iter()
                            .all(|block| block.encode_size() <= self.max_block_bytes) =>
                    {
                        Ok(Delivered::Blocks {
                            head,
                            len,
                            blocks,
                            verdict,
                        })
                    }
                    _ => Err(verdict),
                }
            }
            Key::Records { before, len } => {
                match Records::<H::Digest>::decode_cfg(value, &(len, self.codec)) {
                    Ok(Records::Records(records)) => {
                        match wire::authenticate_records::<H>(records, before) {
                            Some(records) => Ok(Delivered::Records {
                                before,
                                len,
                                records,
                                verdict,
                            }),
                            None => Err(verdict),
                        }
                    }
                    Ok(Records::Pruned) => Ok(Delivered::Pruned {
                        before,
                        len,
                        verdict,
                    }),
                    Err(_) => Err(verdict),
                }
            }
            Key::Proofs { after: Some(after) } if value.is_empty() => {
                Ok(Delivered::Level { after, verdict })
            }
            Key::Proofs { after } => {
                match wire::Proof::<S, H::Digest>::decode_cfg(value, &self.codec) {
                    Ok(proof) => {
                        if !proof.matches_history::<H>() {
                            return Err(verdict);
                        }
                        let id = wire::lqc_id::<H>(&proof.lqc.encode());
                        Ok(Delivered::Proof {
                            after,
                            id,
                            lqc: Arc::unwrap_or_clone(proof.lqc),
                            record: proof.record,
                            verdict,
                        })
                    }
                    Err(_) => Err(verdict),
                }
            }
            Key::Lqc { id } => {
                // The value is the certificate's canonical encoding, so its identifier is the
                // digest of the value itself.
                if wire::lqc_id::<H>(&value) != id {
                    return Err(verdict);
                }
                match Lqc::<S, H::Digest>::decode_cfg(value, &self.codec) {
                    Ok(lqc) => Ok(Delivered::Lqc { id, lqc, verdict }),
                    Err(_) => Err(verdict),
                }
            }
        }
    }
}

impl<H: Hasher, S: Scheme, B: Body<H>> Consumer for Bridge<H, S, B> {
    type Key = Key<H::Digest>;
    type Value = Bytes;
    type Subscriber = ();
    type Outcome = Outcome;

    fn deliver(
        &mut self,
        delivery: Delivery<Self::Key, Self::Subscriber>,
        value: Self::Value,
    ) -> oneshot::Receiver<Self::Outcome> {
        let (verdict, receiver) = oneshot::channel();
        crate::repair::Repairable::deliver_to(self, delivery, value, verdict);
        receiver
    }
}

impl<H: Hasher, S: Scheme, B: Body<H>> crate::repair::Repairable for Bridge<H, S, B> {
    fn deliver_to(
        &mut self,
        delivery: Delivery<Self::Key, Self::Subscriber>,
        value: Bytes,
        verdict: oneshot::Sender<Self::Outcome>,
    ) {
        match self.decode(delivery.key, value, verdict) {
            Ok(delivered) => {
                if let Err(error) = self.deliveries.try_send(delivered) {
                    // A busy owner retries later, attributing nothing to the peer.
                    let delivered = match error {
                        mpsc::error::TrySendError::Full(delivered)
                        | mpsc::error::TrySendError::Closed(delivered) => delivered,
                    };
                    let verdict = match delivered {
                        Delivered::Blocks { verdict, .. }
                        | Delivered::Records { verdict, .. }
                        | Delivered::Pruned { verdict, .. }
                        | Delivered::Proof { verdict, .. }
                        | Delivered::Level { verdict, .. }
                        | Delivered::Lqc { verdict, .. } => verdict,
                    };
                    let _ = verdict.send(Outcome::Unresolved);
                }
            }
            Err(verdict) => {
                let _ = verdict.send(Outcome::Invalid);
            }
        }
    }
}

impl<H: Hasher, S: Scheme, B: Body<H>> Producer for Bridge<H, S, B> {
    type Key = Key<H::Digest>;

    fn produce(&mut self, key: Self::Key) -> oneshot::Receiver<Bytes> {
        let (reply, receiver) = oneshot::channel();

        // A busy owner drops the request, and the peer asks another server.
        let _ = self.requests.try_send(Request { key, reply });
        receiver
    }
}

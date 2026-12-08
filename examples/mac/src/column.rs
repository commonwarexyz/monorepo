//! Per-validator MAC tag column channel.
//!
//! Leaders transmit each peer's private tag column over a dedicated p2p channel using
//! [`ColumnMessage`]. When `Application::prepare` completes, the upcoming leader sends
//! [`crate::types::EarlyColumn`] at low priority before the proposal exists. At proposal time,
//! once shard dispersal is requested and the leader's own `Notarize` vote is handed to the
//! batcher (normally leaving ahead on the wire), it sends [`ColumnFinal`] binding the early
//! prefix to the proposed block digest and carrying any topped-up tail tags, or
//! [`crate::types::Column`] for cold proposals and `Plan::Forward` resends to silent voters.
//!
//! The receiver store reads no consensus state. A validator's view can lag or lead the sender's
//! by any amount, so no view, round, epoch, or leader schedule enters an admission, retention,
//! or lookup decision. Every entry is partitioned by authenticated committee sender,
//! keyed by sender-chosen 128-bit `EarlyId`, and bounded by entry count only:
//!
//! ```text
//! per authenticated sender S                          bound  eviction / lookup
//!   early[S]   : VecDeque<(EarlyId, Arc<Tags>)>         2    LRU only, never consumed by use
//!   pending[S] : Option<ColumnFinal>                    1    newest replaces
//!   done[S]    : VecDeque<(block, ReceivedColumn)>      4    first per (S, block), FIFO arrival
//! waiters      : (S, block) -> Vec<oneshot::Sender>          closed waiters swept on subscribe
//! ```
//!
//! Early entries leave `early[S]` only by LRU eviction, never by use, so the result does not
//! depend on how many `ColumnFinal` messages name an id or in which order they arrive. If the
//! same sender sends another `EarlyColumn` with the same `EarlyId`, the newest
//! payload replaces the entry at the front of `early[S]`. A `ColumnFinal` for a block already
//! in `done[S]` is ignored and does not replace `pending[S]`. Incoming frames from
//! non-participants are dropped before decoding, malformed frames block the sender, and tag
//! concatenation and evicted-buffer drops run outside the store lock so `subscribe` never
//! contends with large allocations or copies.

#[cfg(test)]
use crate::types::Column;
use crate::{
    report::Report,
    tag::Tags,
    types::{ColumnFinal, ColumnMessage, EarlyId, ValidatorKey},
};
use commonware_codec::Decode;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver as P2pReceiver, Recipients, Sender as P2pSender};
use commonware_runtime::{Clock, ContextCell, Handle, Spawner, spawn_cell};
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot},
    ordered::Set,
    sync::Mutex,
};
#[cfg(test)]
use std::time::SystemTime;
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};
use tracing::debug;

/// Maximum number of completed columns retained per sender (evicted in arrival order).
pub const RETAINED_COLUMNS_PER_SENDER: usize = 4;

/// Maximum number of early prefixes retained per sender (LRU by sender-chosen `EarlyId`).
pub const RETAINED_EARLY_PER_SENDER: usize = 2;

/// Maximum number of unmatched finalizers retained per sender (newest replaces).
pub const RETAINED_PENDING_FINAL_PER_SENDER: usize = 1;

/// Arrival timestamps recorded when a column completes in [`Columns`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ColumnDelivery {
    /// Time the matching [`EarlyColumn`] arrived, or `None` when completed from a `Full` column.
    pub early_arrived_at: Option<SystemTime>,
    /// Time the [`ColumnFinal`] or `Full` [`Column`] arrived.
    pub final_arrived_at: SystemTime,
}

#[cfg(test)]
impl ColumnDelivery {
    /// Returns the timestamp the complete column became available (accounts for reordered arrival).
    pub(crate) fn completed_at(&self) -> SystemTime {
        self.early_arrived_at
            .map_or(self.final_arrived_at, |early| {
                early.max(self.final_arrived_at)
            })
    }
}

/// Complete per-transaction tag column returned by [`Columns::subscribe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedColumn {
    /// Complete bit-packed MAC tags for `(sender, block)`.
    pub tags: Arc<Tags>,
    /// Arrival timestamps of the early prefix (if used) and completing message.
    #[cfg(test)]
    pub(crate) delivery: ColumnDelivery,
}

/// Sends pre-encoded per-validator column messages to target peers without blocking consensus.
pub trait ColumnSender: Clone + Send + Sync + 'static {
    /// Sends pre-encoded `(recipient, encoded_message)` frames to every non-self recipient
    /// matched by `filter` (all non-self recipients when `filter` is `None`).
    ///
    /// `priority` selects the p2p channel's high-priority queue when `true` and low-priority
    /// queue when `false`.
    fn send_encoded_columns(
        &self,
        items: &[(ValidatorKey, commonware_runtime::IoBuf)],
        me: &ValidatorKey,
        filter: Option<&Recipients<ValidatorKey>>,
        priority: bool,
    );
}

/// Column sender backed directly by a p2p channel [`P2pSender`].
pub struct NetworkSender<S: P2pSender<PublicKey = ValidatorKey>> {
    sender: Arc<Mutex<S>>,
}

impl<S: P2pSender<PublicKey = ValidatorKey>> Clone for NetworkSender<S> {
    fn clone(&self) -> Self {
        Self {
            sender: Arc::clone(&self.sender),
        }
    }
}

impl<S: P2pSender<PublicKey = ValidatorKey>> NetworkSender<S> {
    /// Wraps `sender` for synchronous column transmission from [`crate::application`] and
    /// [`crate::gate::Gated`].
    pub fn new(sender: S) -> Self {
        Self {
            sender: Arc::new(Mutex::new(sender)),
        }
    }
}

impl<S: P2pSender<PublicKey = ValidatorKey>> ColumnSender for NetworkSender<S> {
    fn send_encoded_columns(
        &self,
        items: &[(ValidatorKey, commonware_runtime::IoBuf)],
        me: &ValidatorKey,
        filter: Option<&Recipients<ValidatorKey>>,
        priority: bool,
    ) {
        if items.is_empty() {
            return;
        }
        let mut sender = self.sender.lock();
        for (recipient, encoded) in items {
            if recipient == me {
                continue;
            }
            if let Some(recipients) = filter {
                let keep = match recipients {
                    Recipients::All => true,
                    Recipients::One(target) => recipient == target,
                    Recipients::Some(list) => list.contains(recipient),
                };
                if !keep {
                    continue;
                }
            }
            let sent = sender.send(
                Recipients::One(recipient.clone()),
                encoded.clone(),
                priority,
            );
            if sent.is_empty() {
                debug!(%recipient, "dropped encoded column send (peer offline or rate limited)");
            }
        }
    }
}

struct EarlyEntry {
    id: EarlyId,
    tags: Arc<Tags>,
    #[cfg(test)]
    arrived_at: SystemTime,
}

struct PendingFinal {
    final_msg: ColumnFinal,
    #[cfg(test)]
    arrived_at: SystemTime,
}

struct MatchedAssembly {
    block: Sha256Digest,
    prefix: Arc<Tags>,
    tail: Tags,
    #[cfg(test)]
    early_arrived_at: SystemTime,
    #[cfg(test)]
    final_arrived_at: SystemTime,
}

struct ColumnStore {
    early_by_sender: HashMap<ValidatorKey, VecDeque<EarlyEntry>>,
    pending_by_sender: HashMap<ValidatorKey, PendingFinal>,
    done_by_sender: HashMap<ValidatorKey, VecDeque<(Sha256Digest, ReceivedColumn)>>,
    waiters: HashMap<(ValidatorKey, Sha256Digest), Vec<oneshot::Sender<ReceivedColumn>>>,
    max_transactions: usize,
}

impl ColumnStore {
    fn new(max_transactions: usize) -> Self {
        Self {
            early_by_sender: HashMap::new(),
            pending_by_sender: HashMap::new(),
            done_by_sender: HashMap::new(),
            waiters: HashMap::new(),
            max_transactions: Report::clamp_entries(max_transactions),
        }
    }

    fn tags_compatible(max_transactions: usize, prefix: &Tags, tail: &Tags) -> bool {
        prefix.bits() == tail.bits()
            && prefix
                .len()
                .checked_add(tail.len())
                .is_some_and(|total| total <= max_transactions)
    }

    /// Stores `received` under `(sender, block)` if not yet completed, waking any waiters first
    /// and returning any duplicate or evicted entry so callers drop large buffers outside the lock.
    fn complete(
        &mut self,
        sender: ValidatorKey,
        block: Sha256Digest,
        received: ReceivedColumn,
    ) -> Option<ReceivedColumn> {
        if self
            .done_by_sender
            .get(&sender)
            .is_some_and(|done| done.iter().any(|(b, _)| *b == block))
        {
            return Some(received);
        }
        if let Some(waiters) = self.waiters.remove(&(sender.clone(), block)) {
            for tx in waiters {
                tx.send_lossy(received.clone());
            }
        }
        let done = self.done_by_sender.entry(sender).or_default();
        let evicted = if done.len() >= RETAINED_COLUMNS_PER_SENDER {
            done.pop_front().map(|(_, old)| old)
        } else {
            None
        };
        done.push_back((block, received));
        evicted
    }

    fn insert_full(
        &mut self,
        sender: ValidatorKey,
        block: Sha256Digest,
        tags: Arc<Tags>,
        #[cfg(test)] arrived_at: SystemTime,
    ) -> (Option<PendingFinal>, Option<ReceivedColumn>) {
        let evicted_pending = if self
            .pending_by_sender
            .get(&sender)
            .is_some_and(|pf| pf.final_msg.block == block)
        {
            self.pending_by_sender.remove(&sender)
        } else {
            None
        };
        let received = ReceivedColumn {
            tags,
            #[cfg(test)]
            delivery: ColumnDelivery {
                early_arrived_at: None,
                final_arrived_at: arrived_at,
            },
        };
        let evicted_done = self.complete(sender, block, received);
        (evicted_pending, evicted_done)
    }

    /// Inserts or replaces `(id, tags)` at the front of `early[sender]` (evicting only by
    /// LRU past `RETAINED_EARLY_PER_SENDER`), then returns any compatible pending `ColumnFinal`
    /// match without consuming the stored `EarlyEntry`.
    fn insert_early(
        &mut self,
        sender: &ValidatorKey,
        id: EarlyId,
        tags: Arc<Tags>,
        #[cfg(test)] arrived_at: SystemTime,
    ) -> (
        Option<MatchedAssembly>,
        Option<EarlyEntry>,
        Option<EarlyEntry>,
    ) {
        let early_q = self.early_by_sender.entry(sender.clone()).or_default();
        let replaced = early_q
            .iter()
            .position(|e| e.id == id)
            .and_then(|pos| early_q.remove(pos));
        early_q.push_front(EarlyEntry {
            id,
            tags: Arc::clone(&tags),
            #[cfg(test)]
            arrived_at,
        });
        let evicted = if early_q.len() > RETAINED_EARLY_PER_SENDER {
            early_q.pop_back()
        } else {
            None
        };

        let matched = if self.pending_by_sender.get(sender).is_some_and(|pf| {
            pf.final_msg.early_id == id
                && Self::tags_compatible(self.max_transactions, &tags, &pf.final_msg.tail_tags)
        }) {
            let pending = self
                .pending_by_sender
                .remove(sender)
                .expect("matched pending final");
            Some(MatchedAssembly {
                block: pending.final_msg.block,
                prefix: tags,
                tail: pending.final_msg.tail_tags,
                #[cfg(test)]
                early_arrived_at: arrived_at,
                #[cfg(test)]
                final_arrived_at: pending.arrived_at,
            })
        } else {
            None
        };
        (matched, replaced, evicted)
    }

    /// Matches `final_msg` against `early[sender]` (moving a matched entry to front without
    /// consuming it) or stores it as the single pending finalizer for `sender`.
    fn insert_final(
        &mut self,
        sender: &ValidatorKey,
        final_msg: ColumnFinal,
        #[cfg(test)] arrived_at: SystemTime,
    ) -> (Option<MatchedAssembly>, Option<PendingFinal>) {
        // Ignore a delayed Final for an already-completed block so it cannot displace a live
        // pending Final or trigger redundant assembly.
        if self
            .done_by_sender
            .get(sender)
            .is_some_and(|done| done.iter().any(|(b, _)| *b == final_msg.block))
        {
            return (None, None);
        }
        if let Some(early_q) = self.early_by_sender.get_mut(sender)
            && let Some(pos) = early_q.iter().position(|e| e.id == final_msg.early_id)
        {
            let compatible = Self::tags_compatible(
                self.max_transactions,
                &early_q[pos].tags,
                &final_msg.tail_tags,
            );
            if !compatible {
                return (None, None);
            }
            let early = early_q.remove(pos).expect("matched early entry");
            let prefix = Arc::clone(&early.tags);
            #[cfg(test)]
            let early_arrived_at = early.arrived_at;
            early_q.push_front(early);
            let evicted_pending = if self
                .pending_by_sender
                .get(sender)
                .is_some_and(|pf| pf.final_msg.block == final_msg.block)
            {
                self.pending_by_sender.remove(sender)
            } else {
                None
            };
            return (
                Some(MatchedAssembly {
                    block: final_msg.block,
                    prefix,
                    tail: final_msg.tail_tags,
                    #[cfg(test)]
                    early_arrived_at,
                    #[cfg(test)]
                    final_arrived_at: arrived_at,
                }),
                evicted_pending,
            );
        }
        // Capacity is RETAINED_PENDING_FINAL_PER_SENDER (1): newest unmatched final replaces.
        let displaced = self.pending_by_sender.insert(
            sender.clone(),
            PendingFinal {
                final_msg,
                #[cfg(test)]
                arrived_at,
            },
        );
        (None, displaced)
    }

    fn subscribe(
        &mut self,
        sender: ValidatorKey,
        digest: Sha256Digest,
    ) -> oneshot::Receiver<ReceivedColumn> {
        let (tx, rx) = oneshot::channel();
        if let Some((_, received)) = self
            .done_by_sender
            .get(&sender)
            .and_then(|q| q.iter().find(|(b, _)| *b == digest))
        {
            tx.send_lossy(received.clone());
            return rx;
        }
        self.waiters.retain(|_, list| {
            list.retain(|w| !w.is_closed());
            !list.is_empty()
        });
        self.waiters.entry((sender, digest)).or_default().push(tx);
        rx
    }
}

/// Ingests one validated [`ColumnMessage`] while keeping tag concatenation and evicted-buffer
/// deallocation outside the store mutex.
fn ingest_message(
    store: &Mutex<ColumnStore>,
    max_transactions: usize,
    sender: ValidatorKey,
    msg: ColumnMessage,
    #[cfg(test)] arrived_at: SystemTime,
) {
    let matched = match msg {
        ColumnMessage::Full(column) => {
            if column.tags.len() <= max_transactions {
                let tags = Arc::new(column.tags);
                let _evicted = store.lock().insert_full(
                    sender,
                    column.block,
                    tags,
                    #[cfg(test)]
                    arrived_at,
                );
            }
            return;
        }
        ColumnMessage::Early(early) => {
            if early.tags.is_empty() || early.tags.len() > max_transactions {
                return;
            }
            let id = early.id;
            let tags = Arc::new(early.tags);
            let (matched, _replaced, _evicted) = store.lock().insert_early(
                &sender,
                id,
                tags,
                #[cfg(test)]
                arrived_at,
            );
            matched
        }
        ColumnMessage::Final(final_msg) => {
            if max_transactions == 0 || final_msg.tail_tags.len() >= max_transactions {
                return;
            }
            let (matched, _evicted) = store.lock().insert_final(
                &sender,
                final_msg,
                #[cfg(test)]
                arrived_at,
            );
            matched
        }
    };

    if let Some(m) = matched {
        let tags = if m.tail.is_empty() {
            m.prefix
        } else {
            Arc::new(m.prefix.concat(&m.tail))
        };
        let received = ReceivedColumn {
            tags,
            #[cfg(test)]
            delivery: ColumnDelivery {
                early_arrived_at: Some(m.early_arrived_at),
                final_arrived_at: m.final_arrived_at,
            },
        };
        let _evicted = store.lock().complete(sender, m.block, received);
    }
}

/// Shared handle for subscribing to incoming per-validator tag columns.
#[derive(Clone)]
pub struct Columns {
    store: Arc<Mutex<ColumnStore>>,
}

impl Columns {
    /// Creates an empty column store handle capped at [`Report::MAX_ENTRIES`].
    pub fn new() -> Self {
        Self::with_max_transactions(Report::MAX_ENTRIES)
    }

    /// Creates an empty column store handle enforcing `max_transactions` (clamped to
    /// [`Report::MAX_ENTRIES`]).
    pub fn with_max_transactions(max_transactions: usize) -> Self {
        let max_transactions = Report::clamp_entries(max_transactions);
        Self {
            store: Arc::new(Mutex::new(ColumnStore::new(max_transactions))),
        }
    }

    /// Subscribes for the [`ReceivedColumn`] sent by `sender` for `digest`.
    ///
    /// Resolves immediately if already stored, or when a matching column completes. Never resolves
    /// for a column that names a different block digest.
    pub fn subscribe(
        &self,
        sender: ValidatorKey,
        digest: Sha256Digest,
    ) -> oneshot::Receiver<ReceivedColumn> {
        self.store.lock().subscribe(sender, digest)
    }

    #[cfg(test)]
    pub(crate) fn deliver_at(
        &self,
        sender: ValidatorKey,
        block: Sha256Digest,
        tags: Tags,
        arrived_at: SystemTime,
    ) {
        let max_txs = self.store.lock().max_transactions;
        ingest_message(
            &self.store,
            max_txs,
            sender,
            ColumnMessage::Full(Column { block, tags }),
            arrived_at,
        );
    }

    #[cfg(test)]
    pub(crate) fn deliver(&self, sender: ValidatorKey, block: Sha256Digest, tags: Tags) {
        self.deliver_at(sender, block, tags, SystemTime::UNIX_EPOCH);
    }

    #[cfg(test)]
    pub(crate) fn deliver_message_at(
        &self,
        sender: ValidatorKey,
        msg: ColumnMessage,
        arrived_at: SystemTime,
    ) {
        let max_txs = self.store.lock().max_transactions;
        ingest_message(&self.store, max_txs, sender, msg, arrived_at);
    }

    #[cfg(test)]
    pub(crate) fn deliver_message(&self, sender: ValidatorKey, msg: ColumnMessage) {
        self.deliver_message_at(sender, msg, SystemTime::UNIX_EPOCH);
    }
}

impl Default for Columns {
    fn default() -> Self {
        Self::new()
    }
}

/// Background actor receiving, validating, and indexing incoming [`ColumnMessage`] frames.
pub struct ReceiverActor<E, R, B>
where
    E: Clock + Spawner,
    R: P2pReceiver<PublicKey = ValidatorKey>,
    B: Blocker<PublicKey = ValidatorKey>,
{
    context: ContextCell<E>,
    receiver: R,
    blocker: B,
    participants: Set<ValidatorKey>,
    tag_bits: u32,
    max_transactions: usize,
    store: Arc<Mutex<ColumnStore>>,
}

impl<E, R, B> ReceiverActor<E, R, B>
where
    E: Clock + Spawner,
    R: P2pReceiver<PublicKey = ValidatorKey>,
    B: Blocker<PublicKey = ValidatorKey>,
{
    /// Creates a column receiver actor and its [`Columns`] subscription handle.
    pub fn new(
        context: E,
        receiver: R,
        blocker: B,
        participants: Set<ValidatorKey>,
        tag_bits: u32,
        max_transactions: usize,
    ) -> (Self, Columns) {
        let max_transactions = Report::clamp_entries(max_transactions);
        let columns = Columns::with_max_transactions(max_transactions);
        let actor = Self {
            context: ContextCell::new(context),
            receiver,
            blocker,
            participants,
            tag_bits,
            max_transactions,
            store: Arc::clone(&columns.store),
        };
        (actor, columns)
    }

    /// Spawns the column receiver loop.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        let cfg = (self.tag_bits, self.max_transactions);
        select_loop! {
            self.context,
            on_stopped => {
                debug!("column receiver stopped");
            },
            message = self.receiver.recv() => {
                let Ok((sender, payload)) = message else {
                    debug!("column p2p channel closed");
                    break;
                };
                if self.participants.position(&sender).is_none() {
                    debug!(%sender, "ignoring column from non-participant");
                    continue;
                }
                let Ok(msg) = ColumnMessage::decode_cfg(payload, &cfg) else {
                    commonware_p2p::block!(self.blocker, sender, "invalid column");
                    continue;
                };
                #[cfg(test)]
                let arrived_at = self.context.current();
                ingest_message(
                    &self.store,
                    self.max_transactions,
                    sender,
                    msg,
                    #[cfg(test)]
                    arrived_at,
                );
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        scheme::fixture,
        tag::{Binding, TagKey},
        types::EarlyColumn,
    };
    use commonware_codec::Encode;
    use commonware_consensus::types::Epoch;
    use commonware_cryptography::{
        Signer as _,
        ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    };
    use commonware_math::algebra::Random as _;
    use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
    use commonware_runtime::{Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZU32, NZUsize, Participant, probability, test_rng};
    use std::time::Duration;

    fn make_tags(bits: u32, count: usize, salt: u8) -> Tags {
        let key = TagKey::new([salt; 32]);
        let mut tags = Tags::new(bits);
        for i in 0..count {
            let d = Sha256Digest::from([salt.wrapping_add(i as u8); 32]);
            tags.push(&key.tag(Binding::None, Epoch::zero(), Participant::new(0), &d, bits));
        }
        tags
    }

    fn sample_column(digest_byte: u8, tag_byte: u8) -> Column {
        let mut tags = Tags::new(64);
        let tag = TagKey::new([tag_byte; 32]).tag(
            Binding::None,
            Epoch::zero(),
            Participant::new(0),
            &Sha256Digest::from([digest_byte; 32]),
            64,
        );
        tags.push(&tag);
        Column {
            block: Sha256Digest::from([digest_byte; 32]),
            tags,
        }
    }

    #[test]
    fn column_store_first_wins_arrival_retention_and_exact_digest_subscription() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_COL_TEST", 6);
        let sender = fix.participants[0].clone();
        let cols = Columns::new();

        // Subscribe before arrival for block 1 and for an unrelated block 99.
        let b1 = Sha256Digest::from([1u8; 32]);
        let b99 = Sha256Digest::from([99u8; 32]);
        let mut rx_good = cols.subscribe(sender.clone(), b1);
        let mut rx_wrong = cols.subscribe(sender.clone(), b99);
        let c1 = sample_column(1, 10);
        cols.deliver_message(sender.clone(), ColumnMessage::Full(c1.clone()));
        let got = rx_good.try_recv().unwrap();
        assert_eq!(*got.tags, c1.tags);
        assert!(got.delivery.early_arrived_at.is_none());
        assert!(rx_wrong.try_recv().is_err());

        // Second Full for the same (sender, block) is ignored so first entry stands.
        let c1_dup = sample_column(1, 20);
        cols.deliver_message(sender.clone(), ColumnMessage::Full(c1_dup));
        let mut rx_again = cols.subscribe(sender.clone(), b1);
        assert_eq!(*rx_again.try_recv().unwrap().tags, c1.tags);

        // Fill 4 blocks (1..=4), then insert block 5 which evicts block 1 by arrival order.
        for v in 2..=5u8 {
            cols.deliver_message(sender.clone(), ColumnMessage::Full(sample_column(v, v)));
        }
        assert!(cols.subscribe(sender.clone(), b1).try_recv().is_err());
        for v in 2..=5u8 {
            let mut rx = cols.subscribe(sender.clone(), Sha256Digest::from([v; 32]));
            assert_eq!(*rx.try_recv().unwrap().tags, sample_column(v, v).tags);
        }
        assert!(
            cols.subscribe(sender.clone(), Sha256Digest::from([88u8; 32]))
                .try_recv()
                .is_err()
        );

        // Full for a block clears any pending Final for that same block (verified strictly via
        // subscribe after evicting Full from done[S] so a lingering pending Final would re-fire).
        let p_drop = make_tags(25, 3, 71);
        let id_drop: EarlyId = [0x60; 16];
        let b_drop = Sha256Digest::from([0x60; 32]);
        cols.deliver_message(
            sender.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_drop,
                early_id: id_drop,
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            sender.clone(),
            ColumnMessage::Full(Column {
                block: b_drop,
                tags: make_tags(25, 3, 72),
            }),
        );
        for v in 0x61..=0x64u8 {
            cols.deliver_message(sender.clone(), ColumnMessage::Full(sample_column(v, v)));
        }
        assert!(cols.subscribe(sender.clone(), b_drop).try_recv().is_err());
        cols.deliver_message(
            sender.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_drop,
                tags: p_drop,
            }),
        );
        assert!(
            cols.subscribe(sender, b_drop).try_recv().is_err(),
            "Full(b_drop) must have cleared pending Final(b_drop)"
        );
    }

    #[test]
    fn decoupled_store_handles_ce1_through_ce7_and_out_of_order_delivery() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_DECOUPLED_CE", 6);
        let s0 = fix.participants[0].clone();
        let s1 = fix.participants[1].clone();
        let s2 = fix.participants[2].clone();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let t1 = t0 + Duration::from_millis(50);

        // CE1 (lagging follower) and CE2 (fresh store with high-view sender): a brand-new store
        // with no consensus view knowledge accepts Early + Final for any block immediately.
        let cols = Columns::with_max_transactions(16);
        let p_ce1 = make_tags(25, 4, 1);
        let id_ce1: EarlyId = [0x01; 16];
        let tail_ce1 = make_tags(25, 2, 2);
        let mut exp_ce1 = p_ce1.clone();
        exp_ce1.extend_from_tags(&tail_ce1);
        let b_ce1 = Sha256Digest::from([0x11; 32]);
        cols.deliver_message_at(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_ce1,
                tags: p_ce1,
            }),
            t0,
        );
        cols.deliver_message_at(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ce1,
                early_id: id_ce1,
                tail_tags: tail_ce1,
            }),
            t1,
        );
        let got_ce1 = cols.subscribe(s0.clone(), b_ce1).try_recv().unwrap();
        assert_eq!(*got_ce1.tags, exp_ce1);
        assert_eq!(got_ce1.delivery.early_arrived_at, Some(t0));
        assert_eq!(got_ce1.delivery.final_arrived_at, t1);

        // CE3: Early from s0 survives while other senders complete many blocks.
        let p_ce3 = make_tags(25, 3, 3);
        let id_ce3: EarlyId = [0x03; 16];
        let b_ce3 = Sha256Digest::from([0x33; 32]);
        cols.deliver_message_at(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_ce3,
                tags: p_ce3.clone(),
            }),
            t0,
        );
        for v in 5000u64..5010 {
            cols.deliver_message(
                s1.clone(),
                ColumnMessage::Full(sample_column((v & 0xff) as u8, 9)),
            );
        }
        cols.deliver_message_at(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ce3,
                early_id: id_ce3,
                tail_tags: Tags::new(25),
            }),
            t1,
        );
        assert_eq!(
            *cols.subscribe(s0.clone(), b_ce3).try_recv().unwrap().tags,
            p_ce3
        );

        // CE4: three Early messages before one Final naming the 3rd succeeds (no per-round cap).
        let e1 = make_tags(25, 3, 10);
        let e2 = make_tags(25, 3, 11);
        let e3 = make_tags(25, 3, 12);
        let id_e1: EarlyId = [0x10; 16];
        let id_e2: EarlyId = [0x11; 16];
        let id_e3: EarlyId = [0x12; 16];
        let b_ce4 = Sha256Digest::from([0x44; 32]);
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_e1,
                tags: e1,
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_e2,
                tags: e2,
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_e3,
                tags: e3.clone(),
            }),
        );
        // e1 was evicted by e3 (deque cap 2), so a Final naming id_e1 stays pending.
        let b_evicted = Sha256Digest::from([0x40; 32]);
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_evicted,
                early_id: id_e1,
                tail_tags: Tags::new(25),
            }),
        );
        assert!(cols.subscribe(s0.clone(), b_evicted).try_recv().is_err());
        // Final naming id_e3 matches e3 in early[s0] and completes.
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ce4,
                early_id: id_e3,
                tail_tags: Tags::new(25),
            }),
        );
        assert_eq!(
            *cols.subscribe(s0.clone(), b_ce4).try_recv().unwrap().tags,
            e3
        );

        // Repeated Early refreshes its LRU position so the older unrefreshed entry evicts next.
        let r1 = make_tags(25, 3, 14);
        let r2 = make_tags(25, 3, 15);
        let r3 = make_tags(25, 3, 16);
        let id_r1: EarlyId = [0x14; 16];
        let id_r2: EarlyId = [0x15; 16];
        let id_r3: EarlyId = [0x16; 16];
        let b_r1 = Sha256Digest::from([0x45; 32]);
        let b_r2 = Sha256Digest::from([0x46; 32]);
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_r1,
                tags: r1.clone(),
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_r2,
                tags: r2,
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_r1,
                tags: r1.clone(),
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_r3,
                tags: r3,
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_r2,
                early_id: id_r2,
                tail_tags: Tags::new(25),
            }),
        );
        assert!(
            cols.subscribe(s0.clone(), b_r2).try_recv().is_err(),
            "r2 must be evicted after r1 was refreshed by a repeated Early"
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_r1,
                early_id: id_r1,
                tail_tags: Tags::new(25),
            }),
        );
        assert_eq!(
            *cols.subscribe(s0.clone(), b_r1).try_recv().unwrap().tags,
            r1,
            "refreshed r1 must remain in early[S]"
        );

        // Same id with different tags from one sender: newest replaces in-place (preserving the
        // other LRU slot) and a subsequent Final pairs with the newest tags.
        let keep = make_tags(25, 3, 17);
        let dup_v1 = make_tags(25, 3, 18);
        let dup_v2 = make_tags(25, 4, 19);
        let dup_tail = make_tags(25, 1, 23);
        let exp_dup = dup_v2.concat(&dup_tail);
        let id_keep: EarlyId = [0x17; 16];
        let id_dup: EarlyId = [0x18; 16];
        let b_dup = Sha256Digest::from([0x47; 32]);
        let b_keep = Sha256Digest::from([0x48; 32]);
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_keep,
                tags: keep.clone(),
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_dup,
                tags: dup_v1,
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_dup,
                tags: dup_v2,
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_dup,
                early_id: id_dup,
                tail_tags: dup_tail,
            }),
        );
        assert_eq!(
            *cols.subscribe(s0.clone(), b_dup).try_recv().unwrap().tags,
            exp_dup,
            "Final must pair with the newest Early payload for a repeated id"
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_keep,
                early_id: id_keep,
                tail_tags: Tags::new(25),
            }),
        );
        assert_eq!(
            *cols.subscribe(s0, b_keep).try_recv().unwrap().tags,
            keep,
            "replacing a repeated id must not evict the other LRU slot"
        );

        // CE5: two Early messages arrive in swapped wire order (B then A), and Final names B.
        let ea = make_tags(25, 4, 20);
        let eb = make_tags(25, 4, 21);
        let id_ea: EarlyId = [0x20; 16];
        let id_eb: EarlyId = [0x21; 16];
        let tail_b = make_tags(25, 1, 22);
        let mut exp_b = eb.clone();
        exp_b.extend_from_tags(&tail_b);
        let b_ce5 = Sha256Digest::from([0x55; 32]);
        cols.deliver_message(
            s1.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_eb,
                tags: eb,
            }),
        );
        cols.deliver_message(
            s1.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_ea,
                tags: ea,
            }),
        );
        cols.deliver_message(
            s1.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ce5,
                early_id: id_eb,
                tail_tags: tail_b,
            }),
        );
        assert_eq!(*cols.subscribe(s1, b_ce5).try_recv().unwrap().tags, exp_b);

        // CE6: Full carries no epoch or round on the wire and completes directly by block digest.
        let c_full = sample_column(0x66, 33);
        cols.deliver_message(s2.clone(), ColumnMessage::Full(c_full.clone()));
        assert_eq!(
            *cols
                .subscribe(s2.clone(), c_full.block)
                .try_recv()
                .unwrap()
                .tags,
            c_full.tags
        );

        // CE7: same sender, second block via Full after first completed via Early+Final.
        let b_first = Sha256Digest::from([0x71; 32]);
        let b_second = Sha256Digest::from([0x72; 32]);
        let p_first = make_tags(25, 2, 41);
        let id_first: EarlyId = [0x41; 16];
        let full_second = make_tags(25, 3, 42);
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_first,
                tags: p_first.clone(),
            }),
        );
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_first,
                early_id: id_first,
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Full(Column {
                block: b_second,
                tags: full_second.clone(),
            }),
        );
        assert_eq!(
            *cols.subscribe(s2.clone(), b_first).try_recv().unwrap().tags,
            p_first
        );
        assert_eq!(
            *cols
                .subscribe(s2.clone(), b_second)
                .try_recv()
                .unwrap()
                .tags,
            full_second
        );

        // Final before Early: pending Final completes when matching Early arrives.
        let p_ooo = make_tags(25, 3, 50);
        let id_ooo: EarlyId = [0x50; 16];
        let tail_ooo = make_tags(25, 2, 51);
        let mut exp_ooo = p_ooo.clone();
        exp_ooo.extend_from_tags(&tail_ooo);
        let b_ooo = Sha256Digest::from([0x88; 32]);
        let mut rx_ooo = cols.subscribe(s2.clone(), b_ooo);
        cols.deliver_message_at(
            s2.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ooo,
                early_id: id_ooo,
                tail_tags: tail_ooo,
            }),
            t0,
        );
        assert!(rx_ooo.try_recv().is_err());
        cols.deliver_message_at(
            s2,
            ColumnMessage::Early(EarlyColumn {
                id: id_ooo,
                tags: p_ooo,
            }),
            t1,
        );
        let got_ooo = rx_ooo.try_recv().unwrap();
        assert_eq!(*got_ooo.tags, exp_ooo);
        assert_eq!(got_ooo.delivery.early_arrived_at, Some(t1));
        assert_eq!(got_ooo.delivery.final_arrived_at, t0);
        assert_eq!(got_ooo.delivery.completed_at(), t1);
    }

    // Pins the store rule that an Early entry leaves early[S] only by LRU eviction, never by use,
    // even when multiple Finals name the same EarlyId (an honest leader draws a fresh random id
    // per finished prepare and does not repeat ids).
    #[test]
    fn early_entry_leaves_only_by_lru_not_by_use() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_REUSE_EARLY", 6);
        let s0 = fix.participants[0].clone();
        let s1 = fix.participants[1].clone();
        let s2 = fix.participants[2].clone();
        let cols = Columns::with_max_transactions(16);

        let prefix = make_tags(25, 4, 61);
        let id: EarlyId = [0x61; 16];
        let tail_new = make_tags(25, 2, 62);
        let mut exp_new = prefix.clone();
        exp_new.extend_from_tags(&tail_new);

        // Pending Final{B_old, id}, then Early{id}, then Final{B_new, id}.
        let b_old = Sha256Digest::from([0x91; 32]);
        let b_new = Sha256Digest::from([0x92; 32]);
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_old,
                early_id: id,
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Early(EarlyColumn {
                id,
                tags: prefix.clone(),
            }),
        );
        cols.deliver_message(
            s0.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_new,
                early_id: id,
                tail_tags: tail_new.clone(),
            }),
        );
        assert_eq!(
            *cols.subscribe(s0.clone(), b_old).try_recv().unwrap().tags,
            prefix
        );
        assert_eq!(
            *cols.subscribe(s0, b_new).try_recv().unwrap().tags,
            exp_new,
            "Early matched by a pending Final must stay in early[S] for a second Final"
        );

        // Mirrored order: Early{id}, Final{B_old, id}, Final{B_new, id} resolves both blocks.
        let b_m1 = Sha256Digest::from([0x93; 32]);
        let b_m2 = Sha256Digest::from([0x94; 32]);
        cols.deliver_message(
            s1.clone(),
            ColumnMessage::Early(EarlyColumn {
                id,
                tags: prefix.clone(),
            }),
        );
        cols.deliver_message(
            s1.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_m1,
                early_id: id,
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            s1.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_m2,
                early_id: id,
                tail_tags: tail_new.clone(),
            }),
        );
        assert_eq!(
            *cols.subscribe(s1.clone(), b_m1).try_recv().unwrap().tags,
            prefix
        );
        assert_eq!(
            *cols.subscribe(s1, b_m2).try_recv().unwrap().tags,
            exp_new,
            "Early matched by Final(B_old) must stay in early[S] until LRU eviction"
        );

        // A Final match moves the Early entry to the front of early[S] (LRU refresh).
        let e_other = make_tags(25, 4, 63);
        let id_other: EarlyId = [0x63; 16];
        let e_third = make_tags(25, 4, 64);
        let id_third: EarlyId = [0x64; 16];
        let b_ref1 = Sha256Digest::from([0x95; 32]);
        let b_ref2 = Sha256Digest::from([0x96; 32]);
        let b_ev = Sha256Digest::from([0x97; 32]);
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Early(EarlyColumn {
                id,
                tags: prefix.clone(),
            }),
        );
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_other,
                tags: e_other,
            }),
        );
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ref1,
                early_id: id,
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_third,
                tags: e_third,
            }),
        );
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ev,
                early_id: id_other,
                tail_tags: Tags::new(25),
            }),
        );
        assert!(
            cols.subscribe(s2.clone(), b_ev).try_recv().is_err(),
            "e_other must evict after Final refreshed prefix to front"
        );
        cols.deliver_message(
            s2.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ref2,
                early_id: id,
                tail_tags: Tags::new(25),
            }),
        );
        assert_eq!(*cols.subscribe(s2, b_ref2).try_recv().unwrap().tags, prefix);

        // Exhaustive check of all 24 orders of {Early(id), Final(B1, id), Final(B2, id), Full(B1)}.
        let b1 = Sha256Digest::from([0xb1; 32]);
        let b2 = Sha256Digest::from([0xb2; 32]);
        let tail1 = make_tags(25, 1, 65);
        let tail2 = tail_new;
        let exp1 = prefix.concat(&tail1);
        let exp2 = exp_new;
        let full1 = make_tags(25, 5, 66);

        let mut perms: Vec<[u8; 4]> = Vec::new();
        for a in 0..4u8 {
            for b in 0..4u8 {
                if b == a {
                    continue;
                }
                for c in 0..4u8 {
                    if c == a || c == b {
                        continue;
                    }
                    let d = 6 - a - b - c;
                    perms.push([a, b, c, d]);
                }
            }
        }
        assert_eq!(perms.len(), 24);
        // 0 = Early(id), 1 = Final(B1, id), 2 = Final(B2, id), 3 = Full(B1).
        for perm in perms {
            let store = Columns::with_max_transactions(16);
            let sender = fix.participants[3].clone();
            for step in perm {
                let msg = match step {
                    0 => ColumnMessage::Early(EarlyColumn {
                        id,
                        tags: prefix.clone(),
                    }),
                    1 => ColumnMessage::Final(ColumnFinal {
                        block: b1,
                        early_id: id,
                        tail_tags: tail1.clone(),
                    }),
                    2 => ColumnMessage::Final(ColumnFinal {
                        block: b2,
                        early_id: id,
                        tail_tags: tail2.clone(),
                    }),
                    3 => ColumnMessage::Full(Column {
                        block: b1,
                        tags: full1.clone(),
                    }),
                    _ => unreachable!(),
                };
                store.deliver_message(sender.clone(), msg);
            }
            let got1 = store
                .subscribe(sender.clone(), b1)
                .try_recv()
                .unwrap_or_else(|_| panic!("perm {perm:?}: B1 must complete"));
            assert!(
                *got1.tags == exp1 || *got1.tags == full1,
                "perm {perm:?}: B1 tags mismatch"
            );
            let got2 = store.subscribe(sender, b2).try_recv();
            if perm == [2, 1, 0, 3] || perm == [2, 1, 3, 0] {
                assert!(
                    got2.is_err(),
                    "perm {perm:?}: newer Final(B1) replaces pending Final(B2) before Early/Full"
                );
            } else {
                assert_eq!(
                    *got2
                        .unwrap_or_else(|_| panic!("perm {perm:?}: B2 must complete"))
                        .tags,
                    exp2,
                    "perm {perm:?}: B2 tags mismatch"
                );
            }
        }
    }

    #[test]
    fn decoupled_store_isolates_senders_enforces_flood_bounds_and_replay_binding() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_ISOLATION", 6);
        let honest = fix.participants[0].clone();
        let byz = fix.participants[1].clone();
        let cols = Columns::with_max_transactions(16);

        // 1. Sender isolation: byz flooding Early, Final, and Full (including identical EarlyIds
        // and block digests) cannot evict, satisfy, or poison honest's early, pending, or done
        // entries.
        let p_honest = make_tags(25, 4, 1);
        let id_honest: EarlyId = [0xa1; 16];
        let b_honest = Sha256Digest::from([0xa1; 32]);
        let b_pending = Sha256Digest::from([0xa2; 32]);
        let p_pending = make_tags(25, 3, 2);
        let id_pending: EarlyId = [0xa2; 16];

        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_honest,
                tags: p_honest.clone(),
            }),
        );
        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_pending,
                early_id: id_pending,
                tail_tags: Tags::new(25),
            }),
        );
        let mut rx_pending = cols.subscribe(honest.clone(), b_pending);

        // Byz sends matching EarlyId for honest's pending Final and matching Final for honest's
        // Early, plus floods 20 Full/Early/Final frames.
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_pending,
                tags: p_pending.clone(),
            }),
        );
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_honest,
                early_id: id_honest,
                tail_tags: Tags::new(25),
            }),
        );
        for i in 0..20u8 {
            cols.deliver_message(
                byz.clone(),
                ColumnMessage::Early(EarlyColumn {
                    id: [i.wrapping_add(100); 16],
                    tags: make_tags(25, 2, i.wrapping_add(100)),
                }),
            );
            cols.deliver_message(
                byz.clone(),
                ColumnMessage::Final(ColumnFinal {
                    block: Sha256Digest::from([i; 32]),
                    early_id: [i.wrapping_add(50); 16],
                    tail_tags: Tags::new(25),
                }),
            );
            cols.deliver_message(byz.clone(), ColumnMessage::Full(sample_column(i, i)));
        }
        assert!(
            rx_pending.try_recv().is_err(),
            "byz Early must never satisfy honest pending Final"
        );
        assert!(
            cols.subscribe(honest.clone(), b_honest).try_recv().is_err(),
            "byz Final must never satisfy honest Early"
        );

        // Honest's own Final and Early still complete both entries cleanly.
        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_honest,
                early_id: id_honest,
                tail_tags: Tags::new(25),
            }),
        );
        assert_eq!(
            *cols
                .subscribe(honest.clone(), b_honest)
                .try_recv()
                .unwrap()
                .tags,
            p_honest
        );
        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_pending,
                tags: p_pending.clone(),
            }),
        );
        assert_eq!(*rx_pending.try_recv().unwrap().tags, p_pending);

        // 2. Per-sender flood bounds (observed strictly via subscribe):
        // Only the 4 latest Full blocks from byz (16..=19) resolve while 0..16 were evicted.
        assert!(
            cols.subscribe(byz.clone(), Sha256Digest::from([15u8; 32]))
                .try_recv()
                .is_err()
        );
        for i in 16..20u8 {
            assert!(
                cols.subscribe(byz.clone(), Sha256Digest::from([i; 32]))
                    .try_recv()
                    .is_ok()
            );
        }
        // Only the 2 latest Early entries (ids 118, 119) resolve while 117 was evicted.
        let e118 = make_tags(25, 2, 118);
        let e119 = make_tags(25, 2, 119);
        let b117 = Sha256Digest::from([0xd0; 32]);
        let b118 = Sha256Digest::from([0xd1; 32]);
        let b119 = Sha256Digest::from([0xd2; 32]);
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b117,
                early_id: [117; 16],
                tail_tags: Tags::new(25),
            }),
        );
        assert!(cols.subscribe(byz.clone(), b117).try_recv().is_err());
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b118,
                early_id: [118; 16],
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b119,
                early_id: [119; 16],
                tail_tags: Tags::new(25),
            }),
        );
        assert_eq!(
            *cols.subscribe(byz.clone(), b118).try_recv().unwrap().tags,
            e118
        );
        assert_eq!(
            *cols.subscribe(byz.clone(), b119).try_recv().unwrap().tags,
            e119
        );

        // Pending Final cap is 1 (newest replaces): send Final A then Final B, then Early A does
        // not complete while Early B does.
        let pa = make_tags(25, 2, 201);
        let pb = make_tags(25, 2, 202);
        let id_pa: EarlyId = [201; 16];
        let id_pb: EarlyId = [202; 16];
        let ba = Sha256Digest::from([0xe1; 32]);
        let bb = Sha256Digest::from([0xe2; 32]);
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: ba,
                early_id: id_pa,
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: bb,
                early_id: id_pb,
                tail_tags: Tags::new(25),
            }),
        );
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_pa,
                tags: pa,
            }),
        );
        assert!(cols.subscribe(byz.clone(), ba).try_recv().is_err());
        cols.deliver_message(
            byz.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: id_pb,
                tags: pb.clone(),
            }),
        );
        assert_eq!(*cols.subscribe(byz, bb).try_recv().unwrap().tags, pb);

        // 3. Replayed Early pairs ONLY when a Final names its exact id and combined length fits
        // within max_transactions (16).
        let old_early = make_tags(25, 10, 77);
        let old_id: EarlyId = [0x77; 16];
        let b_wrong_id = Sha256Digest::from([0xf1; 32]);
        let b_overflow = Sha256Digest::from([0xf2; 32]);
        let b_ok = Sha256Digest::from([0xf3; 32]);
        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Early(EarlyColumn {
                id: old_id,
                tags: old_early.clone(),
            }),
        );
        // Wrong id does not match.
        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_wrong_id,
                early_id: [0xff; 16],
                tail_tags: Tags::new(25),
            }),
        );
        assert!(
            cols.subscribe(honest.clone(), b_wrong_id)
                .try_recv()
                .is_err()
        );
        // Matching id with combined length 10 + 7 = 17 > 16 is rejected.
        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_overflow,
                early_id: old_id,
                tail_tags: make_tags(25, 7, 78),
            }),
        );
        assert!(
            cols.subscribe(honest.clone(), b_overflow)
                .try_recv()
                .is_err()
        );
        // Matching id with combined length 10 + 0 <= 16 completes.
        cols.deliver_message(
            honest.clone(),
            ColumnMessage::Final(ColumnFinal {
                block: b_ok,
                early_id: old_id,
                tail_tags: Tags::new(25),
            }),
        );
        assert_eq!(
            *cols.subscribe(honest, b_ok).try_recv().unwrap().tags,
            old_early
        );
    }

    #[test]
    fn receiver_ignores_non_participants_and_blocks_malformed_peers() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_COL_P2P", 6);
        let outsider = MlDsaPrivateKey::<MlDsa65>::random(&mut rng).public_key();
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let mut all_peers = fix.participants.clone();
        all_peers.push(outsider.clone());

        deterministic::Runner::seeded(83).start(move |context| async move {
            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 4096,
                    max_peers_per_set: NZUsize!(all_peers.len()),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                all_peers.clone(),
            )
            .await;
            let _nh = network.start();
            let link = Link {
                latency: Duration::from_millis(5),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            for p in &all_peers {
                if p != &fix.participants[0] {
                    oracle
                        .add_link(p.clone(), fix.participants[0].clone(), link.clone())
                        .await
                        .unwrap();
                }
            }

            let quota = Quota::per_second(NZU32!(64));
            let c0 = oracle.control(fix.participants[0].clone());
            let (_, rx0) = c0.register(0, quota).await.unwrap();
            let (actor, cols) =
                ReceiverActor::new(context.child("col_rx"), rx0, c0, participants, 64, 16);
            let _ah = actor.start();

            // Outsider column is ignored without blocking.
            let (mut out_tx, _) = oracle
                .control(outsider.clone())
                .register(0, quota)
                .await
                .unwrap();
            let out_col = sample_column(7, 7);
            let out_block = out_col.block;
            let _ = out_tx.send(
                Recipients::One(fix.participants[0].clone()),
                ColumnMessage::Full(out_col).encode(),
                false,
            );
            context.sleep(Duration::from_millis(30)).await;
            assert!(cols.subscribe(outsider, out_block).try_recv().is_err());

            // Malformed payload from participant 1 blocks participant 1.
            let (mut p1_tx, _) = oracle
                .control(fix.participants[1].clone())
                .register(0, quota)
                .await
                .unwrap();
            let _ = p1_tx.send(
                Recipients::One(fix.participants[0].clone()),
                vec![0xffu8; 3],
                false,
            );
            context.sleep(Duration::from_millis(30)).await;
            let blocked = oracle.blocked().await.unwrap();
            assert!(blocked.contains(&(fix.participants[0].clone(), fix.participants[1].clone())));
        });
    }

    #[test]
    fn network_sender_send_encoded_columns_filters_recipients() {
        use commonware_runtime::IoBuf;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_COL_FILTER", 6);
        let me = fix.participants[0].clone();

        deterministic::Runner::seeded(42).start(move |context| async move {
            let (net, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 4096,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(6),
                },
                fix.participants.clone(),
            )
            .await;
            let _nh = net.start();
            let link = Link {
                latency: Duration::from_millis(5),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            for peer in &fix.participants[1..] {
                oracle
                    .add_link(me.clone(), peer.clone(), link.clone())
                    .await
                    .unwrap();
            }

            let quota = Quota::per_second(NZU32!(64));
            let (tx0, _rx0) = oracle.control(me.clone()).register(0, quota).await.unwrap();
            let net_sender = NetworkSender::new(tx0);
            let mut rxs = Vec::new();
            for peer in &fix.participants[1..] {
                let (_tx, rx) = oracle
                    .control(peer.clone())
                    .register(0, quota)
                    .await
                    .unwrap();
                rxs.push(rx);
            }
            type ReceivedFrames = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;
            let received: ReceivedFrames = Arc::new(Mutex::new(Vec::new()));
            for (idx, mut rx) in rxs.into_iter().enumerate() {
                let rec = Arc::clone(&received);
                context
                    .child("rx")
                    .with_attribute("i", idx + 1)
                    .spawn(move |_| async move {
                        while let Ok((_from, msg)) = rx.recv().await {
                            rec.lock().push((idx + 1, msg.as_ref().to_vec()));
                        }
                    });
            }

            let items: Vec<(ValidatorKey, IoBuf)> = fix
                .participants
                .iter()
                .enumerate()
                .map(|(i, pk)| (pk.clone(), IoBuf::from(vec![i as u8; 4])))
                .collect();

            // filter = None sends to all 5 non-self peers with their respective payloads.
            net_sender.send_encoded_columns(&items, &me, None, false);
            context.sleep(Duration::from_millis(20)).await;
            {
                let mut got = received.lock();
                got.sort_by_key(|(i, _)| *i);
                assert_eq!(
                    *got,
                    (1..6).map(|i| (i, vec![i as u8; 4])).collect::<Vec<_>>()
                );
                got.clear();
            }

            // filter = Some(Recipients::Some([me, p2, p4])) sends only to p2 and p4.
            let some = Recipients::Some(vec![
                me.clone(),
                fix.participants[2].clone(),
                fix.participants[4].clone(),
            ]);
            net_sender.send_encoded_columns(&items, &me, Some(&some), true);
            context.sleep(Duration::from_millis(20)).await;
            {
                let mut got = received.lock();
                got.sort_by_key(|(i, _)| *i);
                assert_eq!(*got, vec![(2, vec![2u8; 4]), (4, vec![4u8; 4])]);
                got.clear();
            }

            // filter = Some(Recipients::One(p3)) sends only to p3.
            let one = Recipients::One(fix.participants[3].clone());
            net_sender.send_encoded_columns(&items, &me, Some(&one), false);
            context.sleep(Duration::from_millis(20)).await;
            {
                let mut got = received.lock();
                assert_eq!(*got, vec![(3, vec![3u8; 4])]);
                got.clear();
            }

            // filter = Some(Recipients::One(me)) sends nothing.
            let self_only = Recipients::One(me.clone());
            net_sender.send_encoded_columns(&items, &me, Some(&self_only), false);
            context.sleep(Duration::from_millis(20)).await;
            assert!(received.lock().is_empty());
        });
    }
}

//! Per-validator MAC tag column channel.
//!
//! Leaders send one [`Column`] per recipient over a dedicated p2p channel alongside each block
//! proposal. The receiver accepts columns only from committee participants (dropping messages
//! from non-participants before decoding), keeps the first column per `(sender, round)`,
//! retains at most the 4 highest rounds per sender, blocks participants that send malformed
//! encodings, and serves exact-digest subscriptions to [`crate::gate`].

use crate::{
    report::Report,
    tag::Tags,
    types::{Column, ValidatorKey},
};
use commonware_codec::Decode;
use commonware_consensus::types::Round;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver as P2pReceiver, Recipients, Sender as P2pSender};
use commonware_runtime::{ContextCell, Handle, Spawner, spawn_cell};
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot},
    ordered::Set,
    sync::Mutex,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use tracing::debug;

/// Maximum number of rounds retained per sender.
pub const RETAINED_ROUNDS_PER_SENDER: usize = 4;

/// Sends pre-encoded per-validator tag columns to target peers without blocking the consensus
/// relay.
pub trait ColumnSender: Clone + Send + Sync + 'static {
    /// Sends pre-encoded `(recipient, encoded_column)` frames to every non-self recipient matched
    /// by `filter` (all non-self recipients when `filter` is `None`).
    fn send_encoded_columns(
        &self,
        items: &[(ValidatorKey, commonware_runtime::IoBuf)],
        me: &ValidatorKey,
        filter: Option<&Recipients<ValidatorKey>>,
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
    /// Wraps `sender` for synchronous column transmission from [`crate::gate::Gated`].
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
            let sent = sender.send(Recipients::One(recipient.clone()), encoded.clone(), false);
            if sent.is_empty() {
                debug!(%recipient, "dropped encoded column send (peer offline or rate limited)");
            }
        }
    }
}
struct ColumnStore {
    // Per-sender map of up to RETAINED_ROUNDS_PER_SENDER highest rounds.
    by_sender: HashMap<ValidatorKey, BTreeMap<Round, (Sha256Digest, Tags)>>,
    waiters: HashMap<(ValidatorKey, Round, Sha256Digest), Vec<oneshot::Sender<Tags>>>,
}

impl ColumnStore {
    fn new() -> Self {
        Self {
            by_sender: HashMap::new(),
            waiters: HashMap::new(),
        }
    }

    fn insert(&mut self, sender: ValidatorKey, column: Column) {
        let rounds = self.by_sender.entry(sender.clone()).or_default();
        // First column received for (sender, round) stands.
        if rounds.contains_key(&column.round) {
            return;
        }
        if rounds.len() >= RETAINED_ROUNDS_PER_SENDER {
            let lowest = *rounds.keys().next().expect("non-empty round map");
            if column.round < lowest {
                return;
            }
            rounds.remove(&lowest);
            // Prune waiters strictly below the new lowest retained round for this sender.
            let new_lowest = rounds
                .keys()
                .next()
                .copied()
                .map_or(column.round, |r| r.min(column.round));
            self.waiters
                .retain(|(s, r, _), _| s != &sender || *r >= new_lowest);
        }
        let round = column.round;
        let block = column.block;
        let tags = column.tags;
        rounds.insert(round, (block, tags.clone()));
        if let Some(waiters) = self.waiters.remove(&(sender, round, block)) {
            for tx in waiters {
                tx.send_lossy(tags.clone());
            }
        }
    }

    fn subscribe(
        &mut self,
        sender: ValidatorKey,
        round: Round,
        digest: Sha256Digest,
    ) -> oneshot::Receiver<Tags> {
        let (tx, rx) = oneshot::channel();
        if let Some((stored_digest, tags)) = self.by_sender.get(&sender).and_then(|m| m.get(&round))
            && *stored_digest == digest
        {
            tx.send_lossy(tags.clone());
            return rx;
        }
        self.waiters.retain(|_, list| {
            list.retain(|w| !w.is_closed());
            !list.is_empty()
        });
        self.waiters
            .entry((sender, round, digest))
            .or_default()
            .push(tx);
        rx
    }
}

/// Shared handle for subscribing to incoming per-validator tag columns.
#[derive(Clone)]
pub struct Columns {
    store: Arc<Mutex<ColumnStore>>,
}

impl Columns {
    /// Creates an empty column store handle.
    pub fn new() -> Self {
        Self {
            store: Arc::new(Mutex::new(ColumnStore::new())),
        }
    }

    /// Subscribes for the [`Tags`] sent by `sender` for `(round, digest)`.
    ///
    /// Resolves immediately if already stored, or when a matching column arrives. Never resolves
    /// for a column that names a different digest.
    pub fn subscribe(
        &self,
        sender: ValidatorKey,
        round: Round,
        digest: Sha256Digest,
    ) -> oneshot::Receiver<Tags> {
        self.store.lock().subscribe(sender, round, digest)
    }

    #[cfg(test)]
    pub(crate) fn deliver(
        &self,
        sender: ValidatorKey,
        round: Round,
        block: Sha256Digest,
        tags: Tags,
    ) {
        self.store
            .lock()
            .insert(sender, Column { round, block, tags });
    }
}

impl Default for Columns {
    fn default() -> Self {
        Self::new()
    }
}

/// Background actor receiving, validating, and indexing incoming [`Column`] messages.
pub struct ReceiverActor<E, R, B>
where
    E: Spawner,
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
    E: Spawner,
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
        let columns = Columns::new();
        let actor = Self {
            context: ContextCell::new(context),
            receiver,
            blocker,
            participants,
            tag_bits,
            max_transactions: Report::clamp_entries(max_transactions),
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
                let Ok(column) = Column::decode_cfg(payload, &cfg) else {
                    commonware_p2p::block!(self.blocker, sender, "invalid column");
                    continue;
                };
                self.store.lock().insert(sender, column);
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
    };
    use commonware_codec::Encode;
    use commonware_consensus::types::{Epoch, View};
    use commonware_cryptography::{
        Signer as _,
        ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    };
    use commonware_math::algebra::Random as _;
    use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
    use commonware_runtime::{Clock as _, Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZU32, NZUsize, Participant, probability, test_rng};
    use std::time::Duration;

    fn sample_column(view: u64, digest_byte: u8, tag_byte: u8) -> Column {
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
            round: Round::new(Epoch::zero(), View::new(view)),
            block: Sha256Digest::from([digest_byte; 32]),
            tags,
        }
    }

    #[test]
    fn column_store_first_wins_retention_and_exact_digest_subscription() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_COL_TEST", 6);
        let sender = fix.participants[0].clone();
        let cols = Columns::new();

        // Subscribe before arrival for (view 1, digest 1) and for a wrong digest.
        let r1 = Round::new(Epoch::zero(), View::new(1));
        let mut rx_good = cols.subscribe(sender.clone(), r1, Sha256Digest::from([1u8; 32]));
        let mut rx_wrong = cols.subscribe(sender.clone(), r1, Sha256Digest::from([99u8; 32]));
        let c1 = sample_column(1, 1, 10);
        cols.store.lock().insert(sender.clone(), c1.clone());
        assert_eq!(rx_good.try_recv().unwrap(), c1.tags);
        assert!(rx_wrong.try_recv().is_err());

        // Second column for the same (sender, round) is ignored (first column stands).
        let c1_dup = sample_column(1, 99, 20);
        cols.store.lock().insert(sender.clone(), c1_dup);
        assert!(rx_wrong.try_recv().is_err());

        // Fill 4 highest rounds (1, 2, 3, 4), then insert round 5 which evicts round 1.
        for v in 2..=5u64 {
            cols.store
                .lock()
                .insert(sender.clone(), sample_column(v, v as u8, v as u8));
        }
        let rounds: Vec<u64> = cols.store.lock().by_sender[&sender]
            .keys()
            .map(|r| r.view().get())
            .collect();
        assert_eq!(rounds, vec![2, 3, 4, 5]);

        // Older round 1 is ignored while rounds 2..=5 remain retained.
        cols.store.lock().insert(sender.clone(), c1);
        let rounds_after: Vec<u64> = cols.store.lock().by_sender[&sender]
            .keys()
            .map(|r| r.view().get())
            .collect();
        assert_eq!(rounds_after, vec![2, 3, 4, 5]);

        // Subscribe after insert: matching digest resolves immediately, conflicting digest stays pending.
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let mut rx_after_good = cols.subscribe(sender.clone(), r5, Sha256Digest::from([5u8; 32]));
        let mut rx_after_bad = cols.subscribe(sender, r5, Sha256Digest::from([88u8; 32]));
        assert_eq!(
            rx_after_good.try_recv().unwrap(),
            sample_column(5, 5, 5).tags
        );
        assert!(rx_after_bad.try_recv().is_err());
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
            let out_col = sample_column(1, 7, 7);
            let _ = out_tx.send(
                Recipients::One(fix.participants[0].clone()),
                out_col.encode(),
                false,
            );
            context.sleep(Duration::from_millis(30)).await;
            assert!(!cols.store.lock().by_sender.contains_key(&outsider));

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
        use std::time::Duration;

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
            net_sender.send_encoded_columns(&items, &me, None);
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
            net_sender.send_encoded_columns(&items, &me, Some(&some));
            context.sleep(Duration::from_millis(20)).await;
            {
                let mut got = received.lock();
                got.sort_by_key(|(i, _)| *i);
                assert_eq!(*got, vec![(2, vec![2u8; 4]), (4, vec![4u8; 4])]);
                got.clear();
            }

            // filter = Some(Recipients::One(p3)) sends only to p3.
            let one = Recipients::One(fix.participants[3].clone());
            net_sender.send_encoded_columns(&items, &me, Some(&one));
            context.sleep(Duration::from_millis(20)).await;
            {
                let mut got = received.lock();
                assert_eq!(*got, vec![(3, vec![3u8; 4])]);
                got.clear();
            }

            // filter = Some(Recipients::One(me)) sends nothing.
            let self_only = Recipients::One(me.clone());
            net_sender.send_encoded_columns(&items, &me, Some(&self_only));
            context.sleep(Duration::from_millis(20)).await;
            assert!(received.lock().is_empty());
        });
    }
}

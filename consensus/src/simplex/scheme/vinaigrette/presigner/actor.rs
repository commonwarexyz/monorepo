//! Single-epoch multiplexed Direct King-DN presigner actor.

#[cfg(test)]
use super::super::mpc::TestFaultConfig;
use super::{
    super::{
        SimplexSlot, VoteKind,
        mpc::{MacMode, P2pError, batch::preprocess_batch_inner},
    },
    ingress::{Mailbox, Message},
    metrics::Metrics,
};
use crate::types::{Epoch, Round, View, ViewDelta};
use commonware_cryptography::{
    PublicKey,
    certificate::PresignedScheme,
    vinaigrette::{
        FileKeyStore, Params, PersistedKeyState, ShamirPresignatureShare,
        distributed::DistributedKeyShare,
    },
};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver, Sender, utils::mux::Muxer};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics as RuntimeMetrics, Spawner, spawn_cell,
};
use commonware_utils::{channel::mpsc, ordered::Set};
use rand_core::CryptoRng;
use std::{collections::BTreeSet, sync::Arc};

/// Which Simplex vote phases [`Actor`] pre-cooks on its sliding lookahead belt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PreCookPolicy {
    /// Pre-cook all 3 vote phases (`Notarize`, `Nullify`, `Finalize`) per lookahead view.
    #[default]
    AllPhases,
    /// Pre-cook only the 2 happy-path phases (`Notarize`, `Finalize`) per view (-33% MPC
    /// bandwidth, CPU, and WAL writes). `Nullify` slots are scheduled lazily via
    /// [`Mailbox::request_nullify`] or the scheme's missing-slot hook.
    HappyPathOnly,
}

/// Configuration for the unified multiplexed [`Actor`].
pub struct Config<Pk: PublicKey, P: Params, Sch> {
    /// Consensus epoch associated with `key_share`.
    pub epoch: Epoch,
    /// Deterministic base MPC session ID for this epoch.
    pub base_session_id: u64,
    /// Ordered validator committee.
    pub participants: Set<Pk>,
    /// This validator's isolated distributed epoch key share.
    pub key_share: DistributedKeyShare<P>,
    /// Target scheme into which generated presignature shares are installed and pruned.
    pub scheme: Sch,
    /// Number of future views to keep pre-populated ahead of the latest observed tip.
    pub lookahead: ViewDelta,
    /// Target number of slots per amortized Direct King-DN batch.
    pub batch_size: usize,
    /// Number of concurrent worker subchannels multiplexed onto the P2P channel via [`Muxer`].
    pub num_workers: usize,
    /// Per-verifier MAC delivery mode (`PerVerifier` for `N3f1`, `OptimisticNoMac` for `N5f1`).
    pub mac_mode: MacMode,
    /// Controls whether `Nullify` slots are eagerly pre-cooked or scheduled lazily.
    pub pre_cook_policy: PreCookPolicy,
    /// Optional crash-safe [`FileKeyStore`] persisting epoch key material on startup.
    pub key_store: Option<FileKeyStore<P>>,
}

/// Background presigner actor driving single-epoch Direct King-DN presignature generation.
///
/// Multiplexes `num_workers` concurrent workers onto one P2P channel via [`Muxer`], maps
/// view chunks and on-demand `Nullify` requests to deterministic `(session_id, worker_idx, slots)`
/// tuples so independent validators never desynchronize under async coalescing or restart, and
/// recovers transport halves cleanly across transient batch errors.
pub struct Actor<E, Pk, P, Sch, S, R, B>
where
    E: Clock + CryptoRng + Spawner + RuntimeMetrics,
    Pk: PublicKey,
    P: Params,
    Sch: PresignedScheme<Slot = SimplexSlot, Presignature = ShamirPresignatureShare<P>>,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    context: ContextCell<E>,
    cfg: Config<Pk, P, Sch>,
    network: (S, R),
    blocker: B,
    mailbox: mpsc::UnboundedReceiver<Message>,
    metrics: Metrics,
}

struct DispatcherState {
    epoch: Epoch,
    base_sid: u64,
    phases: &'static [VoteKind],
    views_per_batch: u64,
    lookahead: ViewDelta,
    scheduled_chunks: BTreeSet<u64>,
    scheduled_on_demand: BTreeSet<u64>,
    pruned_floor: View,
    highest_scheduled_view: View,
    worker_txs: Vec<mpsc::UnboundedSender<(u64, Vec<SimplexSlot>)>>,
    nullify_tx: mpsc::UnboundedSender<(u64, Vec<SimplexSlot>)>,
}

impl DispatcherState {
    fn new(
        epoch: Epoch,
        base_sid: u64,
        policy: PreCookPolicy,
        batch_size: usize,
        lookahead: ViewDelta,
        worker_txs: Vec<mpsc::UnboundedSender<(u64, Vec<SimplexSlot>)>>,
        nullify_tx: mpsc::UnboundedSender<(u64, Vec<SimplexSlot>)>,
    ) -> Self {
        let phases: &'static [VoteKind] = match policy {
            PreCookPolicy::AllPhases => &VoteKind::ALL,
            PreCookPolicy::HappyPathOnly => &[VoteKind::Notarize, VoteKind::Finalize],
        };
        let views_per_batch = (batch_size / phases.len()).max(1) as u64;
        Self {
            epoch,
            base_sid,
            phases,
            views_per_batch,
            lookahead,
            scheduled_chunks: BTreeSet::new(),
            scheduled_on_demand: BTreeSet::new(),
            pruned_floor: View::zero(),
            highest_scheduled_view: View::zero(),
            worker_txs,
            nullify_tx,
        }
    }

    fn dispatch_view_chunk(&mut self, chunk_idx: u64) {
        if !self.scheduled_chunks.insert(chunk_idx) {
            return;
        }
        let start_v = chunk_idx * self.views_per_batch + 1;
        let mut slots = Vec::with_capacity((self.views_per_batch as usize) * self.phases.len());
        for dv in 0..self.views_per_batch {
            let round = Round::new(self.epoch, View::new(start_v + dv));
            for &kind in self.phases {
                slots.push(SimplexSlot::new(round, kind));
            }
        }
        // Even session IDs = monotonic view chunks; odd session IDs = dedicated Nullify channel.
        let sid = self.base_sid.wrapping_add(chunk_idx.wrapping_mul(2));
        let w_idx = (chunk_idx as usize) % self.worker_txs.len();
        let _ = self.worker_txs[w_idx].send((sid, slots));
    }

    fn dispatch_nullify_view(&mut self, view: View) {
        let v = view.get();
        if v == 0 || !self.scheduled_on_demand.insert(v) {
            return;
        }
        let slot = SimplexSlot::new(Round::new(self.epoch, view), VoteKind::Nullify);
        let sid = self
            .base_sid
            .wrapping_add(v.wrapping_mul(2))
            .wrapping_add(1);
        let _ = self.nullify_tx.send((sid, vec![slot]));
    }

    fn handle_explicit_slots<Sch>(&mut self, scheme: &Sch, slots: Vec<SimplexSlot>)
    where
        Sch: PresignedScheme<Slot = SimplexSlot>,
    {
        for slot in slots {
            if slot.round.epoch() != self.epoch || slot.round.view() < self.pruned_floor {
                continue;
            }
            if scheme.has_presignature(&slot) {
                continue;
            }
            let v = slot.round.view();
            if v.get() == 0 {
                continue;
            }
            if self.phases.contains(&slot.kind) {
                let chunk_idx = (v.get() - 1) / self.views_per_batch;
                self.dispatch_view_chunk(chunk_idx);
            } else if slot.kind == VoteKind::Nullify {
                self.dispatch_nullify_view(v);
            }
        }
    }

    fn handle_advance<Sch>(&mut self, scheme: &Sch, metrics: &Metrics, tip: View, floor: View)
    where
        Sch: PresignedScheme<Slot = SimplexSlot>,
    {
        if floor > self.pruned_floor {
            let min_slot = SimplexSlot::view_floor(self.epoch, floor);
            let pruned = scheme.prune_slots(&min_slot);
            metrics.slots_pruned_total.inc_by(pruned as u64);
            if floor.get() > 1 {
                let min_chunk = (floor.get() - 1) / self.views_per_batch;
                self.scheduled_chunks.retain(|&c| c >= min_chunk);
            }
            self.scheduled_on_demand.retain(|&v| v >= floor.get());
            self.pruned_floor = floor;
        }
        if tip > self.highest_scheduled_view && !self.scheduled_chunks.is_empty() {
            metrics.pantry_starvation_total.inc();
        }
        let start = tip.max(View::new(1));
        let end = start.saturating_add(self.lookahead);
        let start_chunk = (start.get() - 1) / self.views_per_batch;
        let end_chunk = (end.get() - 1) / self.views_per_batch;
        for chunk_idx in start_chunk..=end_chunk {
            self.dispatch_view_chunk(chunk_idx);
        }
        if end > self.highest_scheduled_view {
            self.highest_scheduled_view = end;
        }
        metrics.pantry_depth.set(scheme.buffered_slots() as i64);
    }
}

impl<E, Pk, P, Sch, S, R, B> Actor<E, Pk, P, Sch, S, R, B>
where
    E: Clock + CryptoRng + Spawner + RuntimeMetrics,
    Pk: PublicKey,
    P: Params,
    Sch: PresignedScheme<Slot = SimplexSlot, Presignature = ShamirPresignatureShare<P>>,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    /// Creates a new [`Actor`] operating over a single `(Sender, Receiver)` P2P channel
    /// (multiplexed internally across `cfg.num_workers` subchannels via [`Muxer`]) and
    /// returns `(Actor, Mailbox)`.
    pub fn new(
        context: E,
        cfg: Config<Pk, P, Sch>,
        network: (S, R),
        blocker: B,
    ) -> (Self, Mailbox) {
        let metrics = Metrics::new(&context);
        let (mailbox, rx) = Mailbox::new();
        // Wire the scheme's missing-slot hook via a Weak sender so dropping external mailboxes
        // shuts down the actor cleanly without a reference cycle.
        let weak_sender = mailbox.downgrade();
        let expected_epoch = cfg.epoch;
        cfg.scheme
            .set_missing_slot_hook(Arc::new(move |slot: SimplexSlot| {
                if slot.round.epoch() == expected_epoch
                    && let Some(tx) = weak_sender.upgrade()
                {
                    let _ = tx.send(Message::RequestSlots(vec![slot]));
                }
            }));
        (
            Self {
                context: ContextCell::new(context),
                cfg,
                network,
                blocker,
                mailbox: rx,
                metrics,
            },
            mailbox,
        )
    }

    /// Starts the multiplexed background presigner actor.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    fn persist_key_if_needed(&self, key_share: &DistributedKeyShare<P>) -> bool {
        let Some(store) = &self.cfg.key_store else {
            return true;
        };
        let needs_save = match store.load() {
            Ok(Some(persisted)) => persisted.epoch != self.cfg.epoch.get(),
            _ => true,
        };
        if !needs_save {
            return true;
        }
        let state = PersistedKeyState {
            epoch: self.cfg.epoch.get(),
            next_session_id: self.cfg.base_session_id,
            key_share: key_share.clone(),
        };
        store.save(&state).is_ok()
    }

    async fn run(mut self) {
        let key_share = Arc::new(self.cfg.key_share.clone());
        if !self.persist_key_if_needed(&key_share) {
            return;
        }

        let (net_tx, net_rx) = self.network;
        let (muxer, mut mux_handle) = Muxer::new(self.context.child("muxer"), net_tx, net_rx);
        let _muxer_handle = muxer.start();

        let num_workers = self.cfg.num_workers.max(1);
        let mut worker_txs = Vec::with_capacity(num_workers);
        let mut worker_handles = Vec::with_capacity(num_workers);

        for w_idx in 0..num_workers {
            let Ok((sub_tx, sub_rx)) = mux_handle.register(w_idx as u64).await else {
                return;
            };
            let (w_tx, w_rx) = mpsc::unbounded_channel::<(u64, Vec<SimplexSlot>)>();
            worker_txs.push(w_tx);
            let participants = self.cfg.participants.clone();
            let ks = Arc::clone(&key_share);
            let scheme = self.cfg.scheme.clone();
            let mac_mode = self.cfg.mac_mode;
            let blocker = self.blocker.clone();
            let metrics = self.metrics.clone();

            let handle = self
                .context
                .child("p2p_worker")
                .with_attribute("worker", w_idx)
                .shared(true)
                .spawn(move |mut wctx| async move {
                    run_worker(
                        &mut wctx,
                        w_rx,
                        sub_tx,
                        sub_rx,
                        participants,
                        ks,
                        scheme,
                        mac_mode,
                        blocker,
                        metrics,
                    )
                    .await;
                });
            worker_handles.push(handle);
        }

        // Dedicated Muxer subchannel for on-demand Nullify slots so lazy Nullify cooking never
        // head-of-line blocks or reorders against lookahead view-chunk workers.
        let Ok((null_tx, null_rx)) = mux_handle.register(num_workers as u64).await else {
            return;
        };
        let (nullify_tx, nullify_rx) = mpsc::unbounded_channel::<(u64, Vec<SimplexSlot>)>();
        {
            let participants = self.cfg.participants.clone();
            let ks = Arc::clone(&key_share);
            let scheme = self.cfg.scheme.clone();
            let mac_mode = self.cfg.mac_mode;
            let blocker = self.blocker.clone();
            let metrics = self.metrics.clone();
            let handle = self.context.child("p2p_nullify_worker").shared(true).spawn(
                move |mut wctx| async move {
                    run_worker(
                        &mut wctx,
                        nullify_rx,
                        null_tx,
                        null_rx,
                        participants,
                        ks,
                        scheme,
                        mac_mode,
                        blocker,
                        metrics,
                    )
                    .await;
                },
            );
            worker_handles.push(handle);
        }

        let mut dispatcher = DispatcherState::new(
            self.cfg.epoch,
            self.cfg.base_session_id,
            self.cfg.pre_cook_policy,
            self.cfg.batch_size,
            self.cfg.lookahead,
            worker_txs,
            nullify_tx,
        );

        select_loop! {
            self.context,
            on_stopped => {},
            msg = self.mailbox.recv() => {
                let Some(first) = msg else {
                    break;
                };
                let (pending_adv, pending_explicit) = coalesce_messages(first, &mut self.mailbox);
                if let Some((tip, floor)) = pending_adv {
                    dispatcher.handle_advance(&self.cfg.scheme, &self.metrics, tip, floor);
                }
                dispatcher.handle_explicit_slots(&self.cfg.scheme, pending_explicit);
            },
        }

        drop(dispatcher);
        for h in worker_handles {
            let _ = h.await;
        }
    }
}

fn coalesce_messages(
    first: Message,
    mailbox: &mut mpsc::UnboundedReceiver<Message>,
) -> (Option<(View, View)>, Vec<SimplexSlot>) {
    let mut pending_adv: Option<(View, View)> = None;
    let mut pending_explicit = Vec::new();
    let mut ingest = |msg: Message| match msg {
        Message::Advance { tip, floor } => {
            pending_adv = Some(match pending_adv {
                Some((t0, f0)) => (t0.max(tip), f0.max(floor)),
                None => (tip, floor),
            });
        }
        Message::RequestSlots(slots) => pending_explicit.extend(slots),
    };
    ingest(first);
    while let Ok(next_msg) = mailbox.try_recv() {
        ingest(next_msg);
    }
    (pending_adv, pending_explicit)
}

#[allow(clippy::too_many_arguments)]
async fn run_worker<E, Pk, P, Sch, S, R, B>(
    wctx: &mut E,
    mut w_rx: mpsc::UnboundedReceiver<(u64, Vec<SimplexSlot>)>,
    mut sender: S,
    mut receiver: R,
    participants: Set<Pk>,
    key_share: Arc<DistributedKeyShare<P>>,
    scheme: Sch,
    mac_mode: MacMode,
    blocker: B,
    metrics: Metrics,
) where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    Sch: PresignedScheme<Slot = SimplexSlot, Presignature = ShamirPresignatureShare<P>>,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    while let Some((sid, slots)) = w_rx.recv().await {
        if slots.is_empty() {
            continue;
        }
        let start_time = wctx.current();
        let (shares, report, next_s, next_r) = match preprocess_batch_inner(
            wctx,
            sid,
            participants.clone(),
            &key_share,
            slots.len(),
            mac_mode,
            sender,
            receiver,
            blocker.clone(),
            #[cfg(test)]
            TestFaultConfig::default(),
        )
        .await
        {
            Ok(res) => res,
            Err((err, next_s, next_r)) => {
                sender = next_s;
                receiver = next_r;
                if matches!(err, P2pError::TransportClosed) {
                    break;
                }
                continue;
            }
        };
        sender = next_s;
        receiver = next_r;
        for (slot, share) in slots.into_iter().zip(shares) {
            scheme.install_presignature(slot, share);
        }
        let elapsed_ms = wctx
            .current()
            .duration_since(start_time)
            .unwrap_or_default()
            .as_millis() as i64;
        metrics.batch_latency_ms.set(elapsed_ms);
        metrics.batches_completed_total.inc();
        metrics
            .king_rotations_total
            .inc_by(report.king_rotations as u64);
        metrics
            .byzantine_peers_blocked_total
            .inc_by(report.blamed.len() as u64);
        metrics.pantry_depth.set(scheme.buffered_slots() as i64);
    }
}

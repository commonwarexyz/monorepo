//! Simplex activity reporter driving background presignature lookahead and pruning,
//! plus local mock presignature fixtures for tests.

#[cfg(any(test, feature = "mocks"))]
use super::SimplexSlot;
use crate::{
    Epochable, Reporter, Viewable,
    simplex::types::Activity,
    types::{Epoch, View, ViewDelta},
};
use commonware_actor::Feedback;
use commonware_cryptography::{Digest, certificate::Scheme as CertificateScheme};
#[cfg(any(test, feature = "mocks"))]
use commonware_cryptography::{
    certificate::PresignedScheme,
    vinaigrette::{CommitteeSession, Params, ShamirPresignatureShare},
};
#[cfg(any(test, feature = "mocks"))]
use commonware_macros::select_loop;
#[cfg(any(test, feature = "mocks"))]
use commonware_parallel::Strategy;
#[cfg(any(test, feature = "mocks"))]
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{Counter, Gauge, MetricsExt as _},
};
#[cfg(any(test, feature = "mocks"))]
use commonware_utils::channel::mpsc;
use commonware_utils::sync::Mutex;
#[cfg(any(test, feature = "mocks"))]
use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};
#[cfg(any(test, feature = "mocks"))]
use std::collections::BTreeSet;
use std::sync::Arc;

/// Handle notified by [`PresigningReporter`] whenever consensus advances views or finalizes.
pub trait PresignerHandle: Clone + Send + Sync + 'static {
    /// Notifies the background presigner of the latest observed `tip` view and finalized
    /// pruning `floor` view for `epoch`.
    fn advance(&self, epoch: Epoch, tip: View, floor: View);
}

/// [`Reporter`] wrapper that forwards every Simplex [`Activity`] unchanged while driving a
/// [`PresignerHandle`] (by default [`super::presigner::Mailbox`]) as views advance and finalize.
///
/// Tracks view watermarks strictly per epoch so late activities from a prior epoch can never
/// prune or suppress lookahead refills for a newer epoch.
#[derive(Clone)]
pub struct PresigningReporter<R, M = super::presigner::Mailbox> {
    inner: R,
    presigner: M,
    prune_lag: ViewDelta,
    watermarks: Arc<Mutex<(Option<Epoch>, View, View)>>,
}

impl<R, M: PresignerHandle> PresigningReporter<R, M> {
    /// Wraps `inner` and notifies `presigner` on every notarization, nullification,
    /// or finalization, retaining `prune_lag` finalized views before pruning.
    pub fn new(inner: R, presigner: M, prune_lag: ViewDelta) -> Self {
        Self {
            inner,
            presigner,
            prune_lag,
            watermarks: Arc::new(Mutex::new((None, View::zero(), View::zero()))),
        }
    }

    /// Returns a reference to the wrapped reporter.
    pub const fn inner(&self) -> &R {
        &self.inner
    }
}

impl<R, M, S, D> Reporter for PresigningReporter<R, M>
where
    M: PresignerHandle,
    S: CertificateScheme,
    D: Digest,
    R: Reporter<Activity = Activity<S, D>>,
{
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let update = match &activity {
            Activity::Notarization(n) => Some((n.epoch(), n.view(), false)),
            Activity::Nullification(n) => Some((n.epoch(), n.view(), false)),
            Activity::Finalization(f) => Some((f.epoch(), f.view(), true)),
            _ => None,
        };
        if let Some((epoch, view, is_final)) = update {
            let mut notify = false;
            let (tip_val, floor_val) = {
                let mut guard = self.watermarks.lock();
                if guard.0.is_some_and(|cur| epoch < cur) {
                    // Ignore late activities from an earlier epoch.
                    (View::zero(), View::zero())
                } else {
                    if guard.0 != Some(epoch) {
                        *guard = (Some(epoch), View::zero(), View::zero());
                    }
                    let next = view.next();
                    if next > guard.1 {
                        guard.1 = next;
                        notify = true;
                    }
                    if is_final && view > guard.2 {
                        guard.2 = view;
                        notify = true;
                    }
                    (guard.1, guard.2.saturating_sub(self.prune_lag))
                }
            };
            if notify {
                self.presigner.advance(epoch, tip_val, floor_val);
            }
        }
        self.inner.report(activity)
    }
}

/// Source of single-use presignatures for a committee of [`PresignedScheme`] participants in tests.
#[cfg(any(test, feature = "mocks"))]
pub trait PresignatureSource<S: PresignedScheme>: Send + Sync + 'static {
    /// Generates per-participant presignature shares for each slot in `slots`.
    fn generate_batch(
        &self,
        slots: &[S::Slot],
        strategy: &impl Strategy,
    ) -> Vec<(S::Slot, Vec<S::Presignature>)>;
}

/// Built-in mock [`PresignatureSource`] backed by a local Vinaigrette [`CommitteeSession`].
#[cfg(any(test, feature = "mocks"))]
pub struct CommitteePresignatureSource<P: Params> {
    session: Arc<CommitteeSession<P>>,
    rng: Mutex<StdRng>,
}

#[cfg(any(test, feature = "mocks"))]
impl<P: Params> CommitteePresignatureSource<P> {
    /// Creates a new committee presignature source seeded from `seed`.
    pub fn new(session: CommitteeSession<P>, seed: [u8; 32]) -> Self {
        Self {
            session: Arc::new(session),
            rng: Mutex::new(StdRng::from_seed(seed)),
        }
    }
}

#[cfg(any(test, feature = "mocks"))]
impl<S, P> PresignatureSource<S> for CommitteePresignatureSource<P>
where
    P: Params,
    S: PresignedScheme<Presignature = ShamirPresignatureShare<P>>,
{
    fn generate_batch(
        &self,
        slots: &[S::Slot],
        strategy: &impl Strategy,
    ) -> Vec<(S::Slot, Vec<ShamirPresignatureShare<P>>)> {
        let slot_seeds: Vec<(S::Slot, [u8; 32])> = {
            let mut rng = self.rng.lock();
            slots
                .iter()
                .map(|slot| {
                    let seed: [u8; 32] = rng.random();
                    (slot.clone(), seed)
                })
                .collect()
        };
        strategy.map_collect_vec(&slot_seeds, |(slot, seed)| {
            let mut local_rng = StdRng::from_seed(*seed);
            let shares = self
                .session
                .preprocess_one(&mut local_rng, strategy)
                .expect("committee Shamir presignature preprocessing should succeed");
            (slot.clone(), shares)
        })
    }
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug)]
enum PresignerMessage {
    Advance {
        epoch: Epoch,
        tip: View,
        floor: View,
    },
}

/// Handle for notifying a running local mock [`Presigner`] of Simplex view progress.
#[cfg(any(test, feature = "mocks"))]
#[derive(Clone)]
pub struct PresignerMailbox {
    sender: mpsc::UnboundedSender<PresignerMessage>,
}

#[cfg(any(test, feature = "mocks"))]
impl PresignerMailbox {
    /// Notifies the presigner of the latest observed consensus view and finalized floor
    /// for `epoch`.
    pub fn advance(&self, epoch: Epoch, tip: View, floor: View) {
        let _ = self
            .sender
            .send(PresignerMessage::Advance { epoch, tip, floor });
    }
}

#[cfg(any(test, feature = "mocks"))]
impl PresignerHandle for PresignerMailbox {
    fn advance(&self, epoch: Epoch, tip: View, floor: View) {
        Self::advance(self, epoch, tip, floor);
    }
}

/// Configuration for the local mock lookahead [`Presigner`] actor.
#[cfg(any(test, feature = "mocks"))]
pub struct PresignerConfig<S: PresignedScheme<Slot = SimplexSlot>, Src, T: Strategy> {
    /// Consensus epoch.
    pub epoch: Epoch,
    /// Number of future views to keep pre-populated ahead of the latest observed view.
    pub lookahead: ViewDelta,
    /// Participating schemes to populate (indexed by committee participant index).
    pub schemes: Vec<S>,
    /// Source generating single-use presignature batches.
    pub source: Arc<Src>,
    /// Parallelism strategy for CPU-intensive preprocessing.
    pub strategy: T,
}

/// Local mock lookahead actor that maintains a sliding window of ready
/// `(Epoch, View, VoteKind)` presignatures in tests.
///
/// Production deployments should use [`super::presigner::Actor`] instead.
#[cfg(any(test, feature = "mocks"))]
pub struct Presigner<E, S, Src, T>
where
    E: Clock + Spawner + Metrics,
    S: PresignedScheme<Slot = SimplexSlot>,
    Src: PresignatureSource<S>,
    T: Strategy,
{
    context: ContextCell<E>,
    epoch: Epoch,
    lookahead: ViewDelta,
    schemes: Vec<S>,
    source: Arc<Src>,
    strategy: T,
    mailbox: mpsc::UnboundedReceiver<PresignerMessage>,
    provisioned_views: BTreeSet<View>,
    pruned_floor: View,
    installed_counter: Counter,
    pruned_counter: Counter,
    buffered_gauge: Gauge,
}

#[cfg(any(test, feature = "mocks"))]
impl<E, S, Src, T> Presigner<E, S, Src, T>
where
    E: Clock + Spawner + Metrics,
    S: PresignedScheme<Slot = SimplexSlot>,
    Src: PresignatureSource<S>,
    T: Strategy,
{
    /// Creates a new [`Presigner`] actor and its [`PresignerMailbox`].
    pub fn new(context: E, cfg: PresignerConfig<S, Src, T>) -> (Self, PresignerMailbox) {
        let installed_counter =
            context.counter("presignatures_installed", "presignature slots installed");
        let pruned_counter = context.counter("presignatures_pruned", "presignature slots pruned");
        let buffered_gauge = context.gauge("presignatures_buffered", "presignature slots buffered");
        let (sender, mailbox) = mpsc::unbounded_channel();
        (
            Self {
                context: ContextCell::new(context),
                epoch: cfg.epoch,
                lookahead: cfg.lookahead,
                schemes: cfg.schemes,
                source: cfg.source,
                strategy: cfg.strategy,
                mailbox,
                provisioned_views: BTreeSet::new(),
                pruned_floor: View::zero(),
                installed_counter,
                pruned_counter,
                buffered_gauge,
            },
            PresignerMailbox { sender },
        )
    }

    /// Synchronously pre-populates views `start..=end` before starting consensus.
    pub fn prime(&mut self, start: View, end: View) {
        let slots = self.missing_slots_in_range(start, end);
        if slots.is_empty() {
            return;
        }
        let batch = self.source.generate_batch(&slots, &self.strategy);
        self.install_batch(batch);
    }

    /// Starts the background lookahead actor.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    fn missing_slots_in_range(&self, start: View, end: View) -> Vec<SimplexSlot> {
        let mut slots = Vec::new();
        let mut v = start;
        while v <= end {
            if !self.provisioned_views.contains(&v) {
                slots.extend(SimplexSlot::for_view(self.epoch, v));
            }
            v = v.next();
        }
        slots
    }

    fn install_batch(&mut self, batch: Vec<(SimplexSlot, Vec<S::Presignature>)>) {
        for (slot, shares) in batch {
            self.provisioned_views.insert(slot.round.view());
            for (scheme, share) in self.schemes.iter().zip(shares) {
                if scheme.install_presignature(slot, share) {
                    self.installed_counter.inc();
                }
            }
        }
        if let Some(first) = self.schemes.first() {
            self.buffered_gauge.set(first.buffered_slots() as i64);
        }
    }

    fn prune_below(&mut self, floor: View) {
        if floor <= self.pruned_floor {
            return;
        }
        self.pruned_floor = floor;
        self.provisioned_views.retain(|&v| v >= floor);
        let watermark = SimplexSlot::view_floor(self.epoch, floor);
        let mut pruned = 0usize;
        for scheme in &self.schemes {
            pruned += scheme.prune_slots(&watermark);
        }
        self.pruned_counter.inc_by(pruned as u64);
        if let Some(first) = self.schemes.first() {
            self.buffered_gauge.set(first.buffered_slots() as i64);
        }
    }

    async fn run(mut self) {
        let initial_end = View::new(1).saturating_add(self.lookahead);
        self.fill_async(View::new(1), initial_end).await;

        select_loop! {
            self.context,
            on_stopped => {},
            msg = self.mailbox.recv() => {
                let Some(PresignerMessage::Advance { epoch, tip, floor }) = msg else {
                    break;
                };
                let mut best: Option<(View, View)> = (epoch == self.epoch).then_some((tip, floor));
                while let Ok(PresignerMessage::Advance {
                    epoch: e2,
                    tip: t2,
                    floor: f2,
                }) = self.mailbox.try_recv()
                {
                    if e2 == self.epoch {
                        best = Some(match best {
                            Some((t0, f0)) => (t0.max(t2), f0.max(f2)),
                            None => (t2, f2),
                        });
                    }
                }
                if let Some((tip, floor)) = best {
                    self.prune_below(floor);
                    let start = floor.max(View::new(1));
                    let end = tip.saturating_add(self.lookahead);
                    self.fill_async(start, end).await;
                }
            },
        }
    }

    async fn fill_async(&mut self, start: View, end: View) {
        let slots = self.missing_slots_in_range(start, end);
        if slots.is_empty() {
            return;
        }
        let source = Arc::clone(&self.source);
        let strategy = self.strategy.clone();
        let batch = self
            .context
            .child("preprocess")
            .shared(true)
            .spawn(move |_| async move { source.generate_batch(&slots, &strategy) })
            .await;
        if let Ok(batch) = batch {
            self.install_batch(batch);
        }
    }
}

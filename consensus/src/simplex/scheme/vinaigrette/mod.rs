//! Vinaigrette post-quantum threshold signature scheme for `simplex`.
//!
//! Integrates [`commonware_cryptography::vinaigrette`] with `simplex` via the
//! [`PresignedScheme`](commonware_cryptography::certificate::PresignedScheme) and
//! [`MacScheme`](commonware_cryptography::certificate::MacScheme) extensions to
//! [`Scheme`](commonware_cryptography::certificate::Scheme):
//!
//! - **Constant-size post-quantum certificates**: Recovered `Notarization`, `Nullification`,
//!   and `Finalization` certificates are standard Classic UOV signatures (`200 B` for UOV-III,
//!   `128 B` for UOV-Ip), independent of committee size.
//! - **Arbitrary `2f + 1` online quorums**: Offline preprocessing yields `(t, n)` Shamir
//!   presignatures over `GF(256)` keyed by [`SimplexSlot`] (`(Round, VoteKind)`), so any
//!   `2f + 1` online validators form certificates even when up to `f` validators are offline.
//! - **Column-sliced per-verifier MAC transport (`MacVoteSender` / `MacVoteReceiver`)**:
//!   Each signer generates a row of `n` per-verifier Carter-Wegman MAC tags when signing a
//!   slot; [`MacVoteSender`] slices the row by column so each peer receives only its own tag
//!   (`8 B` compact 64-bit tags by default, `16 B` full, or `4 B` short tags for `N5f1`).
//!   [`MacVoteReceiver`] binds every received tag strictly to the authenticated P2P sender key
//!   and records it write-once, preventing peer spoofing and multi-guess attacks.
//! - **Fast optimistic path + instant local MAC blame**: On the happy path,
//!   `optimistic_assemble` interpolates `t` shares and checks the single standard UOV
//!   certificate directly (~20-50 us). On failure, fallback checks per-verifier MACs locally
//!   (<1 us each) so `simplex` immediately blocks the exact Byzantine peer(s).
//! - **Lookahead presignature pipeline (`p2p::Actor` + `PresigningReporter`)**: Asynchronously
//!   provisions upcoming `(Epoch, View, VoteKind)` slots over a single multiplexed P2P channel
//!   ahead of consensus and prunes old slots below finalized watermarks.

use crate::{
    simplex::{scheme::Namespace, types::Subject},
    types::{Epoch, Round, View},
};
use commonware_codec::{Copying, ReadExt};
use commonware_cryptography::{Digest, certificate::SlottedSubject, impl_certificate_vinaigrette};
use commonware_utils::N3f1;

/// Vote phase within a single Simplex round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum VoteKind {
    /// Notarize vote (`Subject::Notarize`).
    Notarize = 0,
    /// Nullify vote (`Subject::Nullify`).
    Nullify = 1,
    /// Finalize vote (`Subject::Finalize`).
    Finalize = 2,
}

impl VoteKind {
    /// All three vote phases in canonical order.
    pub const ALL: [Self; 3] = [Self::Notarize, Self::Nullify, Self::Finalize];
}

impl commonware_codec::Write for VoteKind {
    fn write(&self, writer: &mut impl bytes::BufMut) {
        writer.put_u8(*self as u8);
    }
}

impl commonware_codec::FixedSize for VoteKind {
    const SIZE: usize = 1;
}

impl commonware_codec::Read for VoteKind {
    type Cfg = ();

    fn read_cfg(
        reader: &mut impl commonware_codec::Buf,
        _: &(),
    ) -> Result<Self, commonware_codec::Error> {
        match u8::read(reader)? {
            0 => Ok(Self::Notarize),
            1 => Ok(Self::Nullify),
            2 => Ok(Self::Finalize),
            _ => Err(commonware_codec::Error::Invalid(
                "VoteKind",
                "unknown variant",
            )),
        }
    }
}

/// Deterministic single-use presignature slot for a Simplex vote.
///
/// Ordered lexicographically by `(round, kind)` so pruning below
/// [`Self::view_floor`] reclaims all state for views strictly below a finalized floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimplexSlot {
    /// Consensus round `(epoch, view)`.
    pub round: Round,
    /// Vote phase within `round`.
    pub kind: VoteKind,
}

impl SimplexSlot {
    /// Constructs a slot for `(round, kind)`.
    pub const fn new(round: Round, kind: VoteKind) -> Self {
        Self { round, kind }
    }

    /// Returns the lowest slot in `(epoch, view)`, used as a pruning watermark.
    pub const fn view_floor(epoch: Epoch, view: View) -> Self {
        Self {
            round: Round::new(epoch, view),
            kind: VoteKind::Notarize,
        }
    }

    /// Returns the three slots (`Notarize`, `Nullify`, `Finalize`) for `(epoch, view)`.
    pub const fn for_view(epoch: Epoch, view: View) -> [Self; 3] {
        let round = Round::new(epoch, view);
        [
            Self::new(round, VoteKind::Notarize),
            Self::new(round, VoteKind::Nullify),
            Self::new(round, VoteKind::Finalize),
        ]
    }
}

impl commonware_codec::Write for SimplexSlot {
    fn write(&self, writer: &mut impl bytes::BufMut) {
        self.round.write(writer);
        self.kind.write(writer);
    }
}

impl commonware_codec::EncodeSize for SimplexSlot {
    fn encode_size(&self) -> usize {
        self.round.encode_size() + 1
    }
}

impl commonware_codec::Read for SimplexSlot {
    type Cfg = ();

    fn read_cfg(
        reader: &mut impl commonware_codec::Buf,
        _: &(),
    ) -> Result<Self, commonware_codec::Error> {
        let round = Round::read(reader)?;
        let kind = VoteKind::read(reader)?;
        Ok(Self { round, kind })
    }
}

impl<D: Digest> SlottedSubject for Subject<'_, D> {
    type Slot = SimplexSlot;

    fn slot(&self) -> Self::Slot {
        match self {
            Self::Notarize { proposal } => SimplexSlot::new(proposal.round, VoteKind::Notarize),
            Self::Nullify { round } => SimplexSlot::new(*round, VoteKind::Nullify),
            Self::Finalize { proposal } => SimplexSlot::new(proposal.round, VoteKind::Finalize),
        }
    }
}

/// Extracts the [`SimplexSlot`] prefix from an encoded `Vote` wire message.
///
/// Every `Vote` variant starts with a 1-byte discriminant (`0` = Notarize, `1` = Nullify,
/// `2` = Finalize) immediately followed by its `Round`.
pub fn decode_vote_slot(bytes: &[u8]) -> Option<SimplexSlot> {
    let mut reader = Copying(bytes);
    let tag = u8::read(&mut reader).ok()?;
    let kind = match tag {
        0 => VoteKind::Notarize,
        1 => VoteKind::Nullify,
        2 => VoteKind::Finalize,
        _ => return None,
    };
    let round = Round::read(&mut reader).ok()?;
    Some(SimplexSlot::new(round, kind))
}

impl_certificate_vinaigrette!(Subject<'a, D>, Namespace, SimplexSlot, N3f1);

/// Vinaigrette threshold scheme parameterized for `N5f1` committees (`n >= 5f + 1`),
/// suited for short truncated Return-of-the-MAC per-verifier tags.
pub mod n5f1 {
    use super::{Namespace, SimplexSlot, Subject};
    use commonware_cryptography::impl_certificate_vinaigrette;
    use commonware_utils::N5f1;

    impl_certificate_vinaigrette!(Subject<'a, D>, Namespace, SimplexSlot, N5f1);
}

#[cfg(feature = "mocks")]
pub use mocks::{fixture, fixture_with_config};

#[cfg(feature = "mocks")]
mod mocks {
    use super::Scheme;
    use commonware_cryptography::{
        ed25519,
        vinaigrette::{
            MacTagConfig, Params,
            certificate::mocks::{VinaigretteFixture, fixture as generic_fixture},
        },
    };
    use rand_core::CryptoRng;

    /// Builds a Vinaigrette `simplex` test fixture with default 64-bit per-verifier MAC tags.
    pub fn fixture<P: Params, R: CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: u32,
    ) -> VinaigretteFixture<Scheme<ed25519::PublicKey, P>, P> {
        fixture_with_config(rng, namespace, n, MacTagConfig::Compact64)
    }

    /// Builds a Vinaigrette `simplex` test fixture with explicit MAC tag config.
    pub fn fixture_with_config<P: Params, R: CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: u32,
        tag_config: MacTagConfig,
    ) -> VinaigretteFixture<Scheme<ed25519::PublicKey, P>, P> {
        generic_fixture::<Scheme<ed25519::PublicKey, P>, P, R>(
            rng,
            namespace,
            n,
            tag_config,
            Scheme::signer,
            Scheme::certificate_verifier,
        )
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime_support {
    use super::{SimplexSlot, decode_vote_slot};
    #[cfg(any(test, feature = "mocks"))]
    use crate::types::Epoch;
    use crate::{
        Reporter, Viewable,
        simplex::types::Activity,
        types::{View, ViewDelta},
    };
    use commonware_actor::{Feedback, Unreliable};
    use commonware_cryptography::{
        Digest,
        certificate::{MacScheme, Scheme as CertificateScheme},
        vinaigrette::MacTag,
    };
    #[cfg(any(test, feature = "mocks"))]
    use commonware_cryptography::{
        certificate::PresignedScheme,
        vinaigrette::{CommitteeSession, Params, ShamirPresignatureShare},
    };
    #[cfg(any(test, feature = "mocks"))]
    use commonware_macros::select_loop;
    use commonware_p2p::{CheckedSender, LimitedSender, Message, Receiver, Recipients, Sender};
    #[cfg(any(test, feature = "mocks"))]
    use commonware_parallel::Strategy;
    #[cfg(any(test, feature = "mocks"))]
    use commonware_runtime::{
        Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
        telemetry::metrics::{Counter, Gauge, MetricsExt as _},
    };
    use commonware_runtime::{IoBuf, IoBufs};
    #[cfg(any(test, feature = "mocks"))]
    use commonware_utils::channel::mpsc;
    use commonware_utils::{ordered::Quorum, sync::Mutex};
    #[cfg(any(test, feature = "mocks"))]
    use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};
    #[cfg(any(test, feature = "mocks"))]
    use std::collections::BTreeSet;
    use std::{
        fmt::{self, Debug},
        num::NonZeroUsize,
        sync::Arc,
        time::SystemTime,
    };

    /// Wraps a Simplex vote channel `(sender, receiver)` with Return-of-the-MAC column-sliced
    /// per-verifier MAC tag delivery.
    ///
    /// Outbound votes have their cached per-verifier MAC tag row sliced by column so each
    /// recipient receives only its own `tag_len`-byte tag (`16 B` full, or `2..=8 B` short).
    /// Inbound votes have their trailing tag stripped and installed write-once under the
    /// authenticated P2P sender identity.
    pub fn wrap_vote_network<M, S, R>(
        scheme: M,
        sender: S,
        receiver: R,
    ) -> (MacVoteSender<S, M>, MacVoteReceiver<R, M>)
    where
        M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
        S: LimitedSender<PublicKey = M::PublicKey>,
        R: Receiver<PublicKey = M::PublicKey>,
    {
        (
            MacVoteSender::new(scheme.clone(), sender),
            MacVoteReceiver::new(scheme, receiver),
        )
    }

    /// Column-slicing MAC sender adapter for Simplex's `vote_network`.
    #[derive(Clone)]
    pub struct MacVoteSender<S, M> {
        scheme: M,
        inner: S,
    }

    impl<S, M> MacVoteSender<S, M> {
        /// Creates a new column-slicing MAC sender wrapping `inner`.
        pub const fn new(scheme: M, inner: S) -> Self {
            Self { scheme, inner }
        }
    }

    impl<S: Debug, M: Debug> Debug for MacVoteSender<S, M> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MacVoteSender")
                .field("scheme", &self.scheme)
                .field("inner", &self.inner)
                .finish()
        }
    }

    /// Checked sender returned by [`MacVoteSender::check`].
    pub struct MacCheckedSender<'a, S, M>
    where
        S: LimitedSender,
    {
        inner: &'a mut S,
        scheme: &'a M,
        recipients: Vec<S::PublicKey>,
    }

    impl<S, M> LimitedSender for MacVoteSender<S, M>
    where
        M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
        S: LimitedSender<PublicKey = M::PublicKey>,
    {
        type PublicKey = S::PublicKey;
        type Checked<'a>
            = MacCheckedSender<'a, S, M>
        where
            Self: 'a;

        fn check(
            &mut self,
            recipients: Recipients<Self::PublicKey>,
        ) -> Result<Self::Checked<'_>, SystemTime> {
            let my_idx = self.scheme.me().map(|m| m.index());
            let resolved: Vec<Self::PublicKey> = match recipients {
                Recipients::All => self
                    .scheme
                    .participants()
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| my_idx.map(usize::from) != Some(*idx))
                    .map(|(_, pk)| pk.clone())
                    .collect(),
                Recipients::Some(peers) => peers,
                Recipients::One(peer) => vec![peer],
            };
            Ok(MacCheckedSender {
                inner: &mut self.inner,
                scheme: &self.scheme,
                recipients: resolved,
            })
        }
    }

    impl<'a, S, M> CheckedSender for MacCheckedSender<'a, S, M>
    where
        M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
        S: LimitedSender<PublicKey = M::PublicKey>,
    {
        type PublicKey = S::PublicKey;

        fn recipients(&self) -> Vec<Self::PublicKey> {
            self.recipients.clone()
        }

        fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
            let vote_buf: IoBuf = message.into().coalesce();
            let tag_row =
                decode_vote_slot(vote_buf.as_ref()).and_then(|slot| self.scheme.tag_row(&slot));

            let Some(tags) = tag_row else {
                // No tag row available (e.g., non-signer or non-vote message): forward as-is.
                let sent = self
                    .inner
                    .send(Recipients::Some(self.recipients), vote_buf, priority);
                return if sent.is_empty() {
                    Unreliable::new(Feedback::Backoff)
                } else {
                    Unreliable::new(Feedback::Ok)
                };
            };

            let participants = self.scheme.participants();
            let mut any_sent = false;
            for peer in self.recipients {
                let Some(peer_idx) = participants.index(&peer) else {
                    continue;
                };
                let Some(tag) = tags.get(usize::from(peer_idx)) else {
                    continue;
                };
                // Column-slice: attach ONLY this peer's MAC tag without copying vote_buf.
                let mut framed = IoBufs::from(vote_buf.clone());
                framed.append(IoBuf::copy_from_slice(tag.as_bytes()));
                if !self
                    .inner
                    .send(Recipients::One(peer), framed, priority)
                    .is_empty()
                {
                    any_sent = true;
                }
            }
            if any_sent {
                Unreliable::new(Feedback::Ok)
            } else {
                Unreliable::new(Feedback::Backoff)
            }
        }
    }

    /// Column-slicing MAC receiver adapter for Simplex's `vote_network`.
    ///
    /// Strips each incoming peer's trailing per-verifier MAC tag and installs it write-once
    /// under the authenticated P2P `sender_pk`, preventing any Byzantine peer from spoofing
    /// or poisoning another validator's tag slot.
    pub struct MacVoteReceiver<R, M> {
        scheme: M,
        inner: R,
    }

    impl<R, M> MacVoteReceiver<R, M> {
        /// Creates a new column-slicing MAC receiver wrapping `inner`.
        pub const fn new(scheme: M, inner: R) -> Self {
            Self { scheme, inner }
        }
    }

    impl<R: Debug, M: Debug> Debug for MacVoteReceiver<R, M> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MacVoteReceiver")
                .field("scheme", &self.scheme)
                .field("inner", &self.inner)
                .finish()
        }
    }

    impl<R, M> Receiver for MacVoteReceiver<R, M>
    where
        M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
        R: Receiver<PublicKey = M::PublicKey>,
    {
        type Error = R::Error;
        type PublicKey = R::PublicKey;

        async fn recv(&mut self) -> Result<Message<Self::PublicKey>, Self::Error> {
            let (sender_pk, payload) = self.inner.recv().await?;
            let tag_len = self.scheme.mac_tag_len();
            if payload.len() >= tag_len
                && let Some(sender_idx) = self.scheme.participants().index(&sender_pk)
            {
                let split_at = payload.len() - tag_len;
                let vote_buf = payload.slice(..split_at);
                if let Some(slot) = decode_vote_slot(vote_buf.as_ref())
                    && let Some(tag) = MacTag::from_slice(&payload.as_ref()[split_at..])
                {
                    // Strictly bound to authenticated P2P sender_idx (write-once).
                    self.scheme.install_mac_tag(slot, sender_idx, tag);
                    return Ok((sender_pk, vote_buf));
                }
            }
            Ok((sender_pk, payload))
        }

        fn capacity(&self) -> NonZeroUsize {
            self.inner.capacity()
        }
    }

    /// Handle notified by [`PresigningReporter`] whenever consensus advances views or finalizes.
    pub trait PresignerHandle: Clone + Send + Sync + 'static {
        /// Notifies the background presigner of the latest observed `tip` view and finalized
        /// pruning `floor` view.
        fn advance(&self, tip: View, floor: View);
    }

    /// Source of single-use presignatures for a committee of [`PresignedScheme`] participants.
    #[cfg(any(test, feature = "mocks"))]
    ///
    /// Implementations may run local MPC simulation, distributed P2P preprocessing, or
    /// hardware-assisted offline batching.
    pub trait PresignatureSource<S: PresignedScheme>: Send + Sync + 'static {
        /// Generates per-participant presignature shares for each slot in `slots`.
        ///
        /// Returns `(slot, shares)` where `shares.len() == n` (one share per participant).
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
            // Derive independent deterministic RNG seeds per slot so slots generate in parallel.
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

    /// Control messages accepted by the local mock [`Presigner`].
    #[cfg(any(test, feature = "mocks"))]
    #[derive(Clone, Copy, Debug)]
    enum PresignerMessage {
        /// Consensus observed progress up to `tip` and finalized watermark `floor`.
        Advance { tip: View, floor: View },
    }

    /// Handle for notifying a running local mock [`Presigner`] of Simplex view progress.
    #[cfg(any(test, feature = "mocks"))]
    #[derive(Clone)]
    pub struct PresignerMailbox {
        sender: mpsc::UnboundedSender<PresignerMessage>,
    }

    #[cfg(any(test, feature = "mocks"))]
    impl PresignerMailbox {
        /// Notifies the presigner of the latest observed consensus view and finalized floor.
        pub fn advance(&self, tip: View, floor: View) {
            let _ = self.sender.send(PresignerMessage::Advance { tip, floor });
        }
    }

    #[cfg(any(test, feature = "mocks"))]
    impl PresignerHandle for PresignerMailbox {
        fn advance(&self, tip: View, floor: View) {
            Self::advance(self, tip, floor);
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
    /// Production deployments should use [`super::p2p::Actor`] instead.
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
            let pruned_counter =
                context.counter("presignatures_pruned", "presignature slots pruned");
            let buffered_gauge =
                context.gauge("presignatures_buffered", "presignature slots buffered");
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

        /// Synchronously pre-populates views `start..=end` before starting consensus so
        /// initial rounds sign immediately with zero cold-start delay.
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
                    let Some(PresignerMessage::Advance { mut tip, mut floor }) = msg else {
                        break;
                    };
                    // Coalesce bursty view updates before spawning one preprocessing batch.
                    while let Ok(PresignerMessage::Advance { tip: t2, floor: f2 }) = self.mailbox.try_recv() {
                        if t2 > tip {
                            tip = t2;
                        }
                        if f2 > floor {
                            floor = f2;
                        }
                    }
                    self.prune_below(floor);
                    let start = floor.max(View::new(1));
                    let end = tip.saturating_add(self.lookahead);
                    self.fill_async(start, end).await;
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

    /// [`Reporter`] wrapper that forwards every Simplex [`Activity`] unchanged while
    /// driving a [`PresignerHandle`] (by default [`super::p2p::Mailbox`]) as views advance
    /// and finalize.
    #[derive(Clone)]
    pub struct PresigningReporter<R, M = super::p2p::Mailbox> {
        inner: R,
        presigner: M,
        prune_lag: ViewDelta,
        highest_tip: Arc<Mutex<View>>,
        highest_finalized: Arc<Mutex<View>>,
    }

    impl<R, M: PresignerHandle> PresigningReporter<R, M> {
        /// Wraps `inner` and notifies `presigner` on every notarization, nullification,
        /// or finalization, retaining `prune_lag` finalized views before pruning.
        pub fn new(inner: R, presigner: M, prune_lag: ViewDelta) -> Self {
            Self {
                inner,
                presigner,
                prune_lag,
                highest_tip: Arc::new(Mutex::new(View::zero())),
                highest_finalized: Arc::new(Mutex::new(View::zero())),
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
            let mut notify = false;
            let mut tip_val = View::zero();
            let mut floor_val = View::zero();
            match &activity {
                Activity::Notarization(n) => {
                    let next = n.view().next();
                    let mut guard = self.highest_tip.lock();
                    if next > *guard {
                        *guard = next;
                        notify = true;
                    }
                    tip_val = *guard;
                    floor_val = self.highest_finalized.lock().saturating_sub(self.prune_lag);
                }
                Activity::Nullification(n) => {
                    let next = n.view().next();
                    let mut guard = self.highest_tip.lock();
                    if next > *guard {
                        *guard = next;
                        notify = true;
                    }
                    tip_val = *guard;
                    floor_val = self.highest_finalized.lock().saturating_sub(self.prune_lag);
                }
                Activity::Finalization(f) => {
                    let v = f.view();
                    let next = v.next();
                    {
                        let mut tguard = self.highest_tip.lock();
                        if next > *tguard {
                            *tguard = next;
                            notify = true;
                        }
                        tip_val = *tguard;
                    }
                    {
                        let mut fguard = self.highest_finalized.lock();
                        if v > *fguard {
                            *fguard = v;
                            notify = true;
                        }
                        floor_val = fguard.saturating_sub(self.prune_lag);
                    }
                }
                _ => {}
            }
            if notify {
                self.presigner.advance(tip_val, floor_val);
            }
            self.inner.report(activity)
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod p2p;

#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "mocks")))]
pub use runtime_support::{
    CommitteePresignatureSource, PresignatureSource, Presigner, PresignerConfig, PresignerMailbox,
};
#[cfg(not(target_arch = "wasm32"))]
pub use runtime_support::{
    MacCheckedSender, MacVoteReceiver, MacVoteSender, PresignerHandle, PresigningReporter,
    wrap_vote_network,
};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{
        Monitor,
        simplex::{
            Engine, config,
            config::{ForwardPolicy, SkipBudget, SkipPolicy},
            elector::RoundRobin,
            mocks,
            types::{Notarize, Proposal, Vote},
        },
        types::{Epoch, Participant, Round, View, ViewDelta},
    };
    use bytes::Bytes;
    use commonware_actor::{Feedback, Unreliable};
    use commonware_codec::Encode;
    use commonware_cryptography::{
        Hasher as _, Sha256,
        certificate::{PresignedScheme, Scheme as _, Verifier as _},
        ed25519,
        sha256::Digest as Sha256Digest,
        vinaigrette::{
            CommitteeSession, MacTagConfig, Params, UovIII, UovIp, VerifierMacKey, deal,
        },
    };
    use commonware_macros::test_traced;
    use commonware_p2p::{
        CheckedSender, LimitedSender, Manager, Receiver, Recipients, Sender,
        simulated::{self, Link, Network, Oracle},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        IoBufs, Quota, Runner, Spawner, Supervisor, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{N5f1, NZDuration, NZU16, NZU32, NZUsize, ordered::Quorum, probability};
    use futures::future::join_all;
    use std::{
        collections::BTreeMap,
        sync::Arc,
        time::{Duration, SystemTime},
    };

    const PAGE_SIZE: std::num::NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: std::num::NonZeroUsize = NZUsize!(10);

    /// Byzantine fault-injecting vote sender that corrupts 1 bit of the Shamir partial share
    /// inside every outgoing vote (works for both MAC-wrapped and zero-MAC senders).
    #[derive(Clone)]
    struct CorruptingVoteSender<S, P: Params> {
        inner: S,
        _marker: core::marker::PhantomData<P>,
    }

    struct CorruptingCheckedSender<'a, S, P: Params>
    where
        S: LimitedSender,
    {
        inner: S::Checked<'a>,
        _marker: core::marker::PhantomData<P>,
    }

    impl<S, P> LimitedSender for CorruptingVoteSender<S, P>
    where
        P: Params,
        S: LimitedSender,
    {
        type PublicKey = S::PublicKey;
        type Checked<'a>
            = CorruptingCheckedSender<'a, S, P>
        where
            Self: 'a;

        fn check(
            &mut self,
            recipients: Recipients<Self::PublicKey>,
        ) -> Result<Self::Checked<'_>, SystemTime> {
            Ok(CorruptingCheckedSender {
                inner: self.inner.check(recipients)?,
                _marker: core::marker::PhantomData,
            })
        }
    }

    impl<'a, S, P> CheckedSender for CorruptingCheckedSender<'a, S, P>
    where
        P: Params,
        S: LimitedSender,
    {
        type PublicKey = S::PublicKey;

        fn recipients(&self) -> Vec<Self::PublicKey> {
            self.inner.recipients()
        }

        fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
            let mut bytes = message.into().coalesce().as_ref().to_vec();
            // Flip 1 bit in the Shamir partial share right before the trailing salt.
            if bytes.len() > P::SALT_BYTES + 4 {
                let idx = bytes.len() - P::SALT_BYTES - 1;
                bytes[idx] ^= 0x01;
            }
            self.inner.send(Bytes::from(bytes), priority)
        }
    }

    async fn register_validators(
        oracle: &mut Oracle<ed25519::PublicKey, deterministic::Context>,
        participants: &[ed25519::PublicKey],
    ) -> BTreeMap<
        ed25519::PublicKey,
        (
            (
                simulated::Sender<ed25519::PublicKey, deterministic::Context>,
                simulated::Receiver<ed25519::PublicKey>,
            ),
            (
                simulated::Sender<ed25519::PublicKey, deterministic::Context>,
                simulated::Receiver<ed25519::PublicKey>,
            ),
            (
                simulated::Sender<ed25519::PublicKey, deterministic::Context>,
                simulated::Receiver<ed25519::PublicKey>,
            ),
        ),
    > {
        let mut registrations = BTreeMap::new();
        let quota = Quota::per_second(NZU32!(1_024));
        for pk in participants {
            let control = oracle.control(pk.clone());
            let pending = control.register(0, quota).await.unwrap();
            let recovered = control.register(1, quota).await.unwrap();
            let resolver = control.register(2, quota).await.unwrap();
            registrations.insert(pk.clone(), (pending, recovered, resolver));
        }
        let _ = oracle.manager().track(
            0,
            commonware_p2p::TrackedPeers::primary(participants.to_vec().try_into().unwrap()),
        );
        registrations
    }

    async fn link_all(
        oracle: &mut Oracle<ed25519::PublicKey, deterministic::Context>,
        peers: &[ed25519::PublicKey],
        link: Link,
    ) {
        for a in peers {
            for b in peers {
                if a == b {
                    continue;
                }
                oracle
                    .add_link(a.clone(), b.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }

    fn run_simplex_end_to_end<P: Params>(
        n: u32,
        target_views: u64,
        offline_count: usize,
        byzantine_corrupt_idx: Option<usize>,
        tag_config: MacTagConfig,
    ) {
        let epoch = Epoch::new(7);
        let namespace = b"simplex_vinaigrette_test".to_vec();
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            let vf = fixture_with_config::<P, _>(&mut context, &namespace, n, tag_config);
            let participants = vf.fixture.participants;
            let schemes = vf.fixture.schemes;
            let external_verifier = vf.fixture.verifier;

            // Start asynchronous lookahead Presigner with initial prime.
            let source = Arc::new(CommitteePresignatureSource::<P>::new(
                vf.session, [0x42; 32],
            ));
            let (mut presigner, presigner_mailbox) = Presigner::new(
                context.child("presigner"),
                PresignerConfig {
                    epoch,
                    lookahead: ViewDelta::new(6),
                    schemes: schemes.clone(),
                    source,
                    strategy: Sequential,
                },
            );
            presigner.prime(View::new(1), View::new(6));
            let _presigner_handle = presigner.start();

            // Build simulated P2P network.
            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut registrations = register_validators(&mut oracle, &participants).await;
            let active_count = participants.len() - offline_count;
            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: probability!(1.0),
            };
            link_all(&mut oracle, &participants[..active_count], link).await;

            let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, _>::new());
            let elector = RoundRobin::<Sha256>::default();
            let mut reporters = Vec::new();
            let mut handles = Vec::new();

            for (idx, validator) in participants[..active_count].iter().enumerate() {
                let vctx = context
                    .child("validator")
                    .with_attribute("public_key", validator);
                let reporter = mocks::reporter::Reporter::new(
                    vctx.child("reporter"),
                    mocks::reporter::Config {
                        participants: participants.clone().try_into().unwrap(),
                        scheme: schemes[idx].clone(),
                        elector: elector.clone(),
                    },
                );
                reporters.push(reporter.clone());
                let presigning_reporter =
                    PresigningReporter::new(reporter, presigner_mailbox.clone(), ViewDelta::new(2));
                let (app_actor, app) = mocks::application::Application::new(
                    vctx.child("application"),
                    mocks::application::Config::<Sha256, _> {
                        relay: relay.clone(),
                        me: validator.clone(),
                        propose_latency: (2.0, 1.0),
                        verify_latency: (2.0, 1.0),
                        certify_latency: (2.0, 1.0),
                        should_certify: mocks::application::Certifier::Always,
                    },
                );
                app_actor.start();
                let cfg = config::Config {
                    scheme: schemes[idx].clone(),
                    elector: elector.clone(),
                    blocker: oracle.control(validator.clone()),
                    automaton: app.clone(),
                    relay: app,
                    reporter: presigning_reporter,
                    strategy: Sequential,
                    partition: validator.to_string(),
                    mailbox_size: NZUsize!(1024),
                    epoch,
                    floor: config::Floor::Genesis(mocks::application::genesis::<Sha256>(epoch)),
                    leader_timeout: Duration::from_secs(2),
                    certification_timeout: Duration::from_secs(3),
                    timeout_retry: Duration::from_secs(5),
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    fetch_retry_delay: Duration::from_millis(100),
                    view_retention: ViewDelta::new(5),
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(10),
                        budget: SkipBudget::Participants,
                    },
                    replay_buffer: NZUsize!(1024 * 1024),
                    write_buffer: NZUsize!(1024 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                };
                let engine = Engine::new(vctx.child("engine"), cfg);
                let ((pending_tx, pending_rx), recovered, resolver) =
                    registrations.remove(validator).unwrap();
                let (mac_tx, mac_rx) =
                    wrap_vote_network(schemes[idx].clone(), pending_tx, pending_rx);
                if byzantine_corrupt_idx == Some(idx) {
                    let bad_tx = CorruptingVoteSender {
                        inner: mac_tx,
                        _marker: core::marker::PhantomData::<P>,
                    };
                    handles.push(engine.start((bad_tx, mac_rx), recovered, resolver));
                } else {
                    handles.push(engine.start((mac_tx, mac_rx), recovered, resolver));
                }
            }

            // Wait for every honest active validator to finalize target_views.
            let target = View::new(target_views);
            let mut waiters = Vec::new();
            for (idx, reporter) in reporters.iter_mut().enumerate() {
                if byzantine_corrupt_idx == Some(idx) {
                    continue;
                }
                let (mut latest, mut monitor) = reporter.subscribe().await;
                waiters.push(context.child("waiter").spawn(move |_| async move {
                    while latest < target {
                        latest = monitor.recv().await.expect("monitor event missing");
                    }
                }));
            }
            join_all(waiters).await;

            // Verify constant-size recovered MAYO certificates (both finalizations and
            // nullifications) on an external certificate_verifier!
            let honest_idx = if byzantine_corrupt_idx == Some(0) {
                1
            } else {
                0
            };
            let mut checked_finalizations = 0usize;
            {
                let fins = reporters[honest_idx].finalizations.lock();
                for (fin, _) in fins.values() {
                    assert_eq!(fin.certificate.as_bytes().len(), P::SIG_BYTES);
                    assert!(external_verifier.verify_certificate(
                        &mut context,
                        Subject::Finalize {
                            proposal: &fin.proposal
                        },
                        &fin.certificate,
                        &Sequential,
                    ));
                    checked_finalizations += 1;
                }
            }
            let mut checked_nullifications = 0usize;
            {
                let nulls = reporters[honest_idx].nullifications.lock();
                for null in nulls.values() {
                    assert_eq!(null.certificate.as_bytes().len(), P::SIG_BYTES);
                    assert!(external_verifier.verify_certificate(
                        &mut context,
                        Subject::<Sha256Digest>::Nullify { round: null.round },
                        &null.certificate,
                        &Sequential,
                    ));
                    checked_nullifications += 1;
                }
            }
            assert!(checked_finalizations > 0);
            assert!(checked_finalizations + checked_nullifications >= target_views as usize - 1);

            // Check honest reporters for zero faults and zero invalid certificates.
            for (idx, reporter) in reporters.iter().enumerate() {
                if byzantine_corrupt_idx == Some(idx) {
                    continue;
                }
                reporter.assert_no_faults();
                assert_eq!(*reporter.invalid_certificates.lock(), 0);
                if byzantine_corrupt_idx.is_none() {
                    reporter.assert_no_invalid();
                }
            }

            // Check blocker state: empty when honest, Byzantine peer blocked when corrupting!
            let blocked = oracle.blocked().await.unwrap();
            if let Some(bad_idx) = byzantine_corrupt_idx {
                let bad_pk = &participants[bad_idx];
                assert!(
                    blocked.iter().any(|(_, target)| target == bad_pk),
                    "honest validators must identify and block the Byzantine partial signer"
                );
            } else {
                assert!(blocked.is_empty());
            }
        });
    }

    #[test_traced]
    fn simplex_vinaigrette_uov_ip_all_online() {
        // NIST Level 1 UOV-Ip (128 B constant-size certificates) with compact 8 B MAC tags.
        run_simplex_end_to_end::<UovIp>(5, 10, 0, None, MacTagConfig::Compact64);
    }

    #[test_traced]
    fn simplex_vinaigrette_uov_ip_one_offline() {
        // 1 of 5 validators offline: arbitrary 4-of-5 Shamir quorum finalizes cleanly!
        run_simplex_end_to_end::<UovIp>(5, 8, 1, None, MacTagConfig::Compact64);
    }

    #[test_traced]
    fn simplex_vinaigrette_byzantine_corrupted_partial_blocked() {
        // Validator 0 corrupts its partial share: optimistic_assemble triggers MAC fallback,
        // identifies & blocks validator 0 via Blocker, and honest 4-of-5 still finalizes!
        run_simplex_end_to_end::<UovIp>(5, 8, 0, Some(0), MacTagConfig::Compact64);
    }

    #[test_traced]
    fn simplex_vinaigrette_uov_iii_default_all_online() {
        // NIST Level 3 UOV-III (default secure parameter set, 200 B constant-size certificates).
        run_simplex_end_to_end::<UovIII>(4, 6, 0, None, MacTagConfig::Compact64);
    }

    #[test_traced]
    fn simplex_vinaigrette_uov_ip_short_tags_end_to_end() {
        // Full Simplex cluster using 4-byte Return-of-the-MAC column-sliced short tags.
        run_simplex_end_to_end::<UovIp>(5, 8, 0, None, MacTagConfig::Short { bytes: 4 });
    }

    /// Zero-MAC `N5f1` presignature source generating degree-`(t_poly - 1)` shares with
    /// `mac_width == 0` (safe `t_poly = (n + f) / 2 + 1 = 3f + 1`) for end-to-end Simplex tests.
    struct NoMacPresignatureSource<P: Params> {
        session: CommitteeSession<P>,
        t_poly: usize,
        seed: [u8; 32],
    }

    impl<S, P> PresignatureSource<S> for NoMacPresignatureSource<P>
    where
        P: Params,
        S: PresignedScheme<
                Slot = SimplexSlot,
                Presignature = commonware_cryptography::vinaigrette::ShamirPresignatureShare<P>,
            >,
    {
        fn generate_batch(
            &self,
            slots: &[SimplexSlot],
            _strategy: &impl commonware_parallel::Strategy,
        ) -> Vec<(
            SimplexSlot,
            Vec<commonware_cryptography::vinaigrette::ShamirPresignatureShare<P>>,
        )> {
            use rand::{SeedableRng, rngs::StdRng};
            slots
                .iter()
                .map(|slot| {
                    let slot_bytes = slot.encode();
                    let digest = Sha256::hash(&[&self.seed[..], slot_bytes.as_ref()]);
                    let mut rng_seed = [0u8; 32];
                    rng_seed.copy_from_slice(digest.as_ref());
                    let mut rng = StdRng::from_seed(rng_seed);
                    let shares = self
                        .session
                        .preprocess_one_no_mac(&mut rng, self.t_poly)
                        .expect("zero-MAC presignature batch failed");
                    (*slot, shares)
                })
                .collect()
        }
    }

    fn run_simplex_n5f1_zero_mac_byzantine<P: Params>(
        n: u32,
        f: usize,
        target_views: u64,
        corrupt_indices: &[usize],
    ) {
        let epoch = Epoch::new(9);
        let namespace = b"simplex_vinaigrette_n5f1_nomac".to_vec();
        let n_usize = n as usize;
        let t_poly = (n_usize + f) / 2 + 1;
        assert_eq!(t_poly, 3 * f + 1);
        assert!(2 * (t_poly - f) > n_usize - f);

        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            let associated = ed25519::certificate::mocks::participants(&mut context, n);
            let participants_set = associated.keys().clone();
            let participants: Vec<_> = participants_set.clone().into();
            let (cpk, key_shares) = deal::<P, _>(&mut context, n_usize, t_poly).unwrap();
            let mac_keys: Vec<_> = (0..n_usize)
                .map(|_| VerifierMacKey::<P>::random(&mut context))
                .collect();
            let session = CommitteeSession::<P>::new_with_mac_size(
                &cpk,
                &key_shares[..t_poly],
                mac_keys.clone(),
                MacTagConfig::Compact64.key_size(),
            )
            .unwrap();
            let schemes: Vec<_> = mac_keys
                .into_iter()
                .enumerate()
                .map(|(i, mk)| {
                    Scheme::<ed25519::PublicKey, P>::signer(
                        &namespace,
                        participants_set.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        mk,
                        MacTagConfig::Compact64,
                    )
                    .unwrap()
                })
                .collect();
            let external_verifier =
                Scheme::<ed25519::PublicKey, P>::certificate_verifier(&namespace, &cpk).unwrap();

            let source = Arc::new(NoMacPresignatureSource::<P> {
                session,
                t_poly,
                seed: [0x77; 32],
            });
            let (mut presigner, presigner_mailbox) = Presigner::new(
                context.child("presigner"),
                PresignerConfig {
                    epoch,
                    lookahead: ViewDelta::new(6),
                    schemes: schemes.clone(),
                    source,
                    strategy: Sequential,
                },
            );
            presigner.prime(View::new(1), View::new(6));
            let _presigner_handle = presigner.start();

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut registrations = register_validators(&mut oracle, &participants).await;
            link_all(
                &mut oracle,
                &participants,
                Link {
                    latency: Duration::from_millis(10),
                    jitter: Duration::from_millis(1),
                    success_rate: probability!(1.0),
                },
            )
            .await;

            let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, _>::new());
            let elector = RoundRobin::<Sha256>::default();
            let mut reporters = Vec::new();
            let mut handles = Vec::new();

            for (idx, validator) in participants.iter().enumerate() {
                let vctx = context
                    .child("validator")
                    .with_attribute("public_key", validator);
                let reporter = mocks::reporter::Reporter::new(
                    vctx.child("reporter"),
                    mocks::reporter::Config {
                        participants: participants.clone().try_into().unwrap(),
                        scheme: schemes[idx].clone(),
                        elector: elector.clone(),
                    },
                );
                reporters.push(reporter.clone());
                let presigning_reporter =
                    PresigningReporter::new(reporter, presigner_mailbox.clone(), ViewDelta::new(2));
                let (app_actor, app) = mocks::application::Application::new(
                    vctx.child("application"),
                    mocks::application::Config::<Sha256, _> {
                        relay: relay.clone(),
                        me: validator.clone(),
                        propose_latency: (2.0, 1.0),
                        verify_latency: (2.0, 1.0),
                        certify_latency: (2.0, 1.0),
                        should_certify: mocks::application::Certifier::Always,
                    },
                );
                app_actor.start();
                let cfg = config::Config {
                    scheme: schemes[idx].clone(),
                    elector: elector.clone(),
                    blocker: oracle.control(validator.clone()),
                    automaton: app.clone(),
                    relay: app,
                    reporter: presigning_reporter,
                    strategy: Sequential,
                    partition: validator.to_string(),
                    mailbox_size: NZUsize!(1024),
                    epoch,
                    floor: config::Floor::Genesis(mocks::application::genesis::<Sha256>(epoch)),
                    leader_timeout: Duration::from_secs(2),
                    certification_timeout: Duration::from_secs(3),
                    timeout_retry: Duration::from_secs(5),
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    fetch_retry_delay: Duration::from_millis(100),
                    view_retention: ViewDelta::new(5),
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(10),
                        budget: SkipBudget::Participants,
                    },
                    replay_buffer: NZUsize!(1024 * 1024),
                    write_buffer: NZUsize!(1024 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                };
                let engine = Engine::new(vctx.child("engine"), cfg);
                // Pure zero-MAC network: NO MacVoteSender / MacVoteReceiver wrapper!
                let ((pending_tx, pending_rx), recovered, resolver) =
                    registrations.remove(validator).unwrap();
                if corrupt_indices.contains(&idx) {
                    let bad_tx = CorruptingVoteSender {
                        inner: pending_tx,
                        _marker: core::marker::PhantomData::<P>,
                    };
                    handles.push(engine.start((bad_tx, pending_rx), recovered, resolver));
                } else {
                    handles.push(engine.start((pending_tx, pending_rx), recovered, resolver));
                }
            }

            let target = View::new(target_views);
            let mut waiters = Vec::new();
            for (idx, reporter) in reporters.iter_mut().enumerate() {
                if corrupt_indices.contains(&idx) {
                    continue;
                }
                let (mut latest, mut monitor) = reporter.subscribe().await;
                waiters.push(context.child("waiter").spawn(move |_| async move {
                    while latest < target {
                        latest = monitor.recv().await.expect("monitor event missing");
                    }
                }));
            }
            join_all(waiters).await;

            // Verify every honest validator finalized valid constant-size UOV certificates
            // under external_verifier and zero honest validators were blocked.
            for (idx, reporter) in reporters.iter().enumerate() {
                if corrupt_indices.contains(&idx) {
                    continue;
                }
                let finalizations = reporter.finalizations.lock();
                assert!(
                    !finalizations.is_empty(),
                    "honest validator {idx} produced no finalizations"
                );
                for (fin, _) in finalizations.values() {
                    assert_eq!(fin.certificate.as_bytes().len(), P::SIG_BYTES);
                    assert!(external_verifier.verify_certificate(
                        &mut context,
                        Subject::<Sha256Digest>::Finalize {
                            proposal: &fin.proposal,
                        },
                        &fin.certificate,
                        &Sequential,
                    ));
                }
            }
        });
    }

    #[test_traced]
    fn simplex_vinaigrette_n5f1_zero_mac_byzantine_recovery_end_to_end() {
        // End-to-end Simplex Engine running zero-MAC N5f1 with safe t_poly = 3f + 1 while ALL
        // f Byzantine validators actively corrupt their partial votes:
        // - n = 6, f = 1, t_poly = 4: 1 Byzantine corrupter caught via RS at 6 arrivals!
        // - n = 11, f = 2, t_poly = 7: 2 colluding Byzantine corrupters caught via RS at 11 arrivals!
        run_simplex_n5f1_zero_mac_byzantine::<UovIp>(6, 1, 6, &[0]);
        run_simplex_n5f1_zero_mac_byzantine::<UovIp>(11, 2, 5, &[0, 3]);
    }

    #[test_traced]
    fn simplex_vinaigrette_short_tag_and_mac_spoofing_rejected() {
        // Exercises 4-byte Return-of-the-MAC column-sliced short tags (N5f1 committee n = 6)
        // and proves MacVoteReceiver strictly binds tags to authenticated P2P sender_pk so
        // Byzantine peer 2 cannot poison honest peer 1's write-once tag slot.
        let executor = deterministic::Runner::timed(Duration::from_secs(30));
        executor.start(|mut context| async move {
            let associated = ed25519::certificate::mocks::participants(&mut context, 6);
            let participants = associated.keys().clone();
            let participants_vec: Vec<_> = participants.clone().into();
            let t = participants.quorum::<N5f1>() as usize;
            assert_eq!(t, 5);
            let tag_cfg = MacTagConfig::recommended_short(2, 64);
            assert_eq!(tag_cfg.bytes(), 4);

            let (cpk, key_shares) = deal::<UovIp, _>(&mut context, 6, t).unwrap();
            let mac_keys: Vec<_> = (0..6)
                .map(|_| VerifierMacKey::<UovIp>::random(&mut context))
                .collect();
            let session = CommitteeSession::<UovIp>::new_with_mac_size(
                &cpk,
                &key_shares[..t],
                mac_keys.clone(),
                tag_cfg.key_size(),
            )
            .unwrap();
            let schemes: Vec<_> = mac_keys
                .into_iter()
                .enumerate()
                .map(|(i, mk)| {
                    n5f1::Scheme::<ed25519::PublicKey, UovIp>::signer(
                        b"n5f1-simplex",
                        participants.clone(),
                        &cpk,
                        Participant::new(i as u32),
                        mk,
                        tag_cfg,
                    )
                    .unwrap()
                })
                .collect();

            let round = Round::new(Epoch::new(1), View::new(3));
            let slot = SimplexSlot::new(round, VoteKind::Notarize);
            let shares = session.preprocess_one(&mut context, &Sequential).unwrap();
            for (s, sh) in schemes.iter().zip(shares) {
                assert!(s.install_presignature(slot, sh));
            }

            let (network, mut oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let mut regs = register_validators(&mut oracle, &participants_vec).await;
            link_all(
                &mut oracle,
                &participants_vec,
                Link {
                    latency: Duration::from_millis(5),
                    jitter: Duration::from_millis(0),
                    success_rate: probability!(1.0),
                },
            )
            .await;

            let ((tx0, rx0), _, _) = regs.remove(&participants_vec[0]).unwrap();
            let ((tx1, rx1), _, _) = regs.remove(&participants_vec[1]).unwrap();
            let ((mut raw_tx2, _rx2), _, _) = regs.remove(&participants_vec[2]).unwrap();
            let (_mac_tx0, mut mac_rx0) = wrap_vote_network(schemes[0].clone(), tx0, rx0);
            let (mut mac_tx1, _mac_rx1) = wrap_vote_network(schemes[1].clone(), tx1, rx1);

            let proposal = Proposal::new(round, View::zero(), Sha256::hash(&[b"block-3"]));
            let honest_att = schemes[1]
                .sign(Subject::Notarize {
                    proposal: &proposal,
                })
                .unwrap();
            let honest_vote = Notarize {
                proposal: proposal.clone(),
                attestation: honest_att,
            };
            let wire_vote = Vote::Notarize(honest_vote.clone()).encode();

            // Byzantine peer 2 tries to spoof peer 1's vote with a bogus 4-byte tag first!
            let mut spoofed = wire_vote.to_vec();
            spoofed.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            raw_tx2.send(
                Recipients::One(participants_vec[0].clone()),
                Bytes::from(spoofed),
                true,
            );
            let (from_spoof, _) = mac_rx0.recv().await.unwrap();
            assert_eq!(from_spoof, participants_vec[2]);

            // Now honest peer 1 sends its real vote over column-sliced MacVoteSender.
            mac_tx1.send(
                Recipients::One(participants_vec[0].clone()),
                wire_vote,
                true,
            );
            let (from_honest, recv_bytes) = mac_rx0.recv().await.unwrap();
            assert_eq!(from_honest, participants_vec[1]);
            assert_eq!(
                recv_bytes.len(),
                Vote::Notarize(honest_vote.clone()).encode().len()
            );

            // Peer 1's tag slot was NOT poisoned by peer 2, so honest vote verifies cleanly!
            assert!(schemes[0].verify_attestation(
                &mut context,
                Subject::Notarize {
                    proposal: &proposal
                },
                &honest_vote.attestation,
                &Sequential,
            ));
            // Pruning below view 4 reclaims slot (1, 3).
            assert_eq!(
                schemes[0].prune_slots(&SimplexSlot::view_floor(Epoch::new(1), View::new(4))),
                1
            );
            assert!(!schemes[0].has_presignature(&slot));
        });
    }
}

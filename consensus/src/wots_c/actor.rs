//! Authenticated, epoch-scoped manifest exchange and durable public archive.
//!
//! [`Actor`] owns the durable public manifest journal and services P2P
//! announcements and on-demand fetches (`GET` / `FOUND` / `ANNOUNCE`).
//! The supervisor polls the private lease writer alongside the public actor.
//! Lease extension can proceed while a network request or journal sync is
//! pending. Forest preparation runs on a separate CPU task.

use super::{Authority, Catalog, Error, ForestId, Initial, Manifest, Session, signing::Writer};
use bytes::Buf as _;
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_codec::{DecodeExt, Encode, FixedSize, ReadExt, Write};
use commonware_cryptography::PublicKey;
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{EpochConfig, suite_id},
};
use commonware_formatting::hex;
use commonware_macros::select;
use commonware_p2p::{Blocker, CheckedSender as _, Receiver, Recipients, Sender, block};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Handle, IoBuf, Spawner,
    buffer::paged::{self, CacheRef},
};
use commonware_storage::{
    Context,
    journal::contiguous::{Contiguous, fixed},
};
use commonware_utils::{
    NZU64, NZUsize, Participant,
    channel::{fallible::OneshotExt, oneshot},
};
use futures::FutureExt as _;
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Wire tag requesting a manifest by [`ForestId`].
const GET: u8 = 0;

/// Wire tag replying to a `GET` request with the serialized [`Manifest`].
pub(super) const FOUND: u8 = 1;

/// Wire tag broadcasting a newly prepared local [`Manifest`] to peers.
pub(super) const ANNOUNCE: u8 = 2;

/// Maximum number of `GET` attempts sent to a single peer for one `(peer, ForestId)`.
const MAX_FETCH_ATTEMPTS: u8 = 3;

/// Configuration and admission limits for one epoch's refresh service.
///
/// Configure the dedicated P2P refresh channel with a frame limit of at least
/// `1 + Manifest::<E, V>::SIZE` bytes (one tag byte plus one manifest).
#[derive(Clone, Debug)]
pub struct Config {
    /// Deployment-unique partition prefix for this epoch's public and private stores.
    ///
    /// Must be non-empty. The public journal partition embeds the WOTS+C suite ID
    /// while the private lease partition stays shared to fence suite mismatches.
    pub partition: String,
    /// Shared waiting-slot limit and mailbox queue depth.
    ///
    /// Committee members retain one parallel repair batch beyond this shared
    /// limit so withholding non-members cannot starve validator repairs.
    pub capacity: NonZeroUsize,
    /// Maximum new remote discovery attempts allowed per source in one [`Self::interval`].
    ///
    /// Each committee member has an independent budget. Non-member suppliers
    /// share a single budget. Checking an announcement charges its issuer.
    /// A fetch charges the peer serving the artifact. Local publications and
    /// [`Mailbox::install`] bypass discovery budgets.
    pub burst: NonZeroUsize,
    /// Window after which each source's discovery [`Self::burst`] replenishes.
    ///
    /// Must be non-zero.
    pub interval: Duration,
    /// Number of one-time slots prepaid per durable metadata sync.
    ///
    /// Larger leases amortize metadata syncs at the cost of skipping more
    /// unused slots after an unclean crash.
    pub lease: NonZeroUsize,
    /// Trailing slots in each forest reserved exclusively for control traffic.
    ///
    /// Must satisfy `control_reserve < E::SLOTS - (lease.min(E::SLOTS) / 4).max(1)`
    /// so every forest has enough non-reserve capacity to trigger rollover.
    pub control_reserve: usize,
    /// Delay between repeated `GET` attempts to the same peer.
    ///
    /// Must be non-zero.
    pub retry: Duration,
}

impl Config {
    /// Start the next sync while a quarter of the current lease remains.
    pub(super) fn refill_threshold<E: EpochConfig>(&self) -> usize {
        (self.lease.get().min(E::SLOTS) / 4).max(1)
    }

    fn validate<E: EpochConfig>(&self, now: SystemTime) -> Result<(), Error> {
        if self.partition.is_empty()
            || self.retry.is_zero()
            || self.interval.is_zero()
            || now.checked_add(self.interval).is_none()
            || now.checked_add(self.retry).is_none()
            || self.control_reserve >= E::SLOTS.saturating_sub(self.refill_threshold::<E>())
        {
            return Err(Error::Config);
        }
        Ok(())
    }
}

type Reply = oneshot::Sender<Result<(), Error>>;
type Prepared<E, V> = commonware_utils::channel::mpsc::Receiver<(Manifest<E, V>, Reply)>;

enum Message<P: PublicKey, E: EpochConfig, V: Variant> {
    Ensure(P, Participant, ForestId, Reply),
    Install(Box<Manifest<E, V>>, Reply),
}

impl<P: PublicKey, E: EpochConfig, V: Variant> UnreliablePolicy for Message<P, E, V> {
    type Overflow = VecDeque<Self>;

    fn handle(_: &mut Self::Overflow, _: Self) -> bool {
        false
    }
}

/// Bounded handle for querying and repairing the public manifest archive.
///
/// Cloning a mailbox shares access to the public [`Catalog`] and actor inbox
/// without granting any private signing authority.
#[derive(Clone)]
pub struct Mailbox<P: PublicKey, E: EpochConfig, V: Variant = super::DefaultVariant> {
    sender: mailbox::UnreliableSender<Message<P, E, V>>,
    pub(super) catalog: Arc<Catalog<P, E, V>>,
    pub(super) parallelism: usize,
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Mailbox<P, E, V> {
    /// Returns the authenticated public [`Catalog`] maintained by this actor.
    pub const fn catalog(&self) -> &Arc<Catalog<P, E, V>> {
        &self.catalog
    }

    async fn request(&self, make: impl FnOnce(Reply) -> Message<P, E, V>) -> Result<(), Error> {
        let (tx, rx) = oneshot::channel();
        if !self.sender.enqueue(make(tx)).accepted() {
            return Err(Error::Busy);
        }
        rx.await.map_err(|_| Error::Closed)?
    }

    /// Ensures that `id` (issued by `issuer`) is durably installed in the catalog.
    ///
    /// Returns immediately if `(issuer, id)` is already present. Otherwise
    /// requests the manifest from `source` (the authenticated sender of the
    /// artifact) within that source's discovery budget.
    ///
    /// Returns [`Error::Invalid`] for an unknown issuer or a known owner mismatch, [`Error::Busy`]
    /// if the actor's admission queue is saturated, [`Error::Missing`] if
    /// `source` fails to supply a valid manifest within the retry budget, or
    /// [`Error::Closed`] if the actor has stopped. A timeout is inconclusive
    /// and callers may retry against another supplier. A canceled request can
    /// occupy a slot until its next retry or budget deadline.
    pub async fn ensure(&self, source: P, issuer: Participant, id: ForestId) -> Result<(), Error> {
        match self.catalog.check_reference(issuer, id) {
            Err(Error::Missing(_)) => {
                self.request(|tx| Message::Ensure(source, issuer, id, tx))
                    .await
            }
            result => result,
        }
    }

    /// Verifies and durably persists an externally supplied [`Manifest`].
    ///
    /// Use this on live nodes instead of [`Catalog::import`] so every visible
    /// manifest is synced in the public journal before the caller exposes
    /// dependent objects. Bypasses remote discovery budgets.
    pub async fn install(&self, manifest: Manifest<E, V>) -> Result<(), Error> {
        self.request(|tx| Message::Install(Box::new(manifest), tx))
            .await
    }
}

pub(super) struct Publisher<E: EpochConfig, V: Variant>(
    commonware_utils::channel::mpsc::Sender<(Manifest<E, V>, Reply)>,
);

impl<E: EpochConfig, V: Variant> Publisher<E, V> {
    pub(super) async fn publish(&self, manifest: Manifest<E, V>) -> Result<(), Error> {
        let (tx, rx) = oneshot::channel();
        self.0
            .send((manifest, tx))
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)?
    }
}

/// Fixed window limiting new manifest discoveries per source.
///
/// Charge the peer supplying the artifact before sending a `GET`. A faulty issuer
/// cannot exhaust the budget an honest relay needs to serve its manifests.
#[derive(Clone)]
struct Budget {
    start: SystemTime,
    used: usize,
}

impl Budget {
    fn reserve(&mut self, now: SystemTime, config: &Config) -> Result<(), SystemTime> {
        if now.duration_since(self.start).unwrap_or_default() >= config.interval {
            self.start = now;
            self.used = 0;
        }
        if self.used == config.burst.get() {
            return Err(self.start.checked_add(config.interval).unwrap_or(now));
        }
        self.used += 1;
        Ok(())
    }
}

struct Pending<P> {
    peer: P,
    id: ForestId,
    issuer: Participant,
    replies: Vec<Reply>,
    attempts: u8,
    deadline: SystemTime,
}

fn encode_manifest_frame<E: EpochConfig, V: Variant>(
    tag: u8,
    manifest: &Manifest<E, V>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + Manifest::<E, V>::SIZE);
    tag.write(&mut buf);
    manifest.write(&mut buf);
    buf
}

/// Background manifest-exchange and private-lease service for one epoch.
///
/// Open with [`Actor::open`], optionally bind local signing authority once via
/// [`Actor::signer`], and launch with [`Actor::start`] (or [`Actor::start_local`]
/// for offline sealing). Start before the consensus engine and supervise the
/// returned [`Handle`]. Stop the engine if the service exits with an error.
///
/// Protect the private lease partition like the consensus journal (exclusive
/// single writer, non-rollback storage). A read-only archive requires only the
/// authenticated [`Catalog`], public partition and network channel.
pub struct Actor<
    C: Context,
    P: PublicKey,
    E: EpochConfig,
    T: Strategy,
    V: Variant = super::DefaultVariant,
> {
    context: C,
    config: Config,
    mailbox: Mailbox<P, E, V>,
    inbox: mailbox::UnreliableReceiver<Message<P, E, V>>,
    public: fixed::Journal<C, Manifest<E, V>>,
    writer: Option<Writer<C, E, V>>,
    strategy: T,
    // One entry per (supplier, forest), in arrival order. Budget waiters
    // keep their place ahead of fresh requests when a window replenishes.
    pending: Vec<Pending<P>>,
    waiting: usize,
    budgets: Vec<Budget>,
    previews: BTreeMap<Participant, (ForestId, Manifest<E, V>)>,
    // The journal also reconstructs the evidence needed to block issuers on restart.
    issued: BTreeSet<(Participant, u32)>,
    faults: BTreeMap<P, &'static str>,
}

impl<C: Context + Spawner + CryptoRng, P: PublicKey, E: EpochConfig, T: Strategy, V: Variant>
    Actor<C, P, E, T, V>
{
    /// Opens the public manifest journal, verifies all retained manifests and
    /// binds `catalog` exclusively to this actor.
    ///
    /// Call [`Self::signer`] once before starting if this node participates as
    /// a validator, or call [`Self::start`] directly for a read-only archive.
    ///
    /// Returns [`Error::Config`] if `config` is invalid or `catalog` is already
    /// bound or populated, [`Error::Invalid`] if a stored manifest fails
    /// verification against `catalog`, or [`Error::Journal`] on storage failure.
    pub async fn open(
        context: C,
        config: Config,
        catalog: Arc<Catalog<P, E, V>>,
        strategy: T,
    ) -> Result<(Self, Mailbox<P, E, V>), Error> {
        config.validate::<E>(context.current())?;
        catalog.bind()?;
        // Fixed journal recovery can truncate a partial record. Isolate suites
        // before opening it, since their root lists can have different widths.
        // The private lease partition stays shared to fence a change of suite.
        let public = fixed::Journal::<_, Manifest<E, V>>::init(
            context.child("manifests"),
            fixed::Config {
                partition: format!(
                    "{}_wots_public_{}",
                    config.partition,
                    hex(&suite_id::<V, E>())
                ),
                items_per_blob: NZU64!(256),
                page_cache: CacheRef::new(paged::page_size(4096), NZUsize!(32)),
                write_buffer: NZUsize!(262144),
                replay_buffer: NZUsize!(1048576),
            },
        )
        .await?;
        let budgets = vec![
            Budget {
                start: context.current(),
                used: 0,
            };
            catalog.members.len() + 1
        ];
        let (sender, inbox) = mailbox::new_unreliable(context.child("mailbox"), config.capacity);
        let mailbox = Mailbox {
            sender,
            catalog,
            parallelism: config.capacity.get().min(8),
        };
        let mut actor = Self {
            context,
            config,
            mailbox: mailbox.clone(),
            inbox,
            public,
            writer: None,
            strategy,
            pending: Vec::new(),
            waiting: 0,
            budgets,
            previews: BTreeMap::new(),
            issued: BTreeSet::new(),
            faults: BTreeMap::new(),
        };
        for position in 0..actor.public.size() {
            let manifest = actor.public.read(position).await?;
            let id = manifest.id();
            mailbox.catalog.check(id, &manifest)?;
            actor.index(id, manifest);
        }
        Ok((actor, mailbox))
    }

    /// Binds this node's SLH-DSA [`Authority`] to its durable private lease cursor.
    ///
    /// Pass `Some(initial)` on first activation (or `None` when recovering an
    /// active partition or finishing activation after [`Initial::provision`]).
    /// May be called at most once per actor.
    ///
    /// Returns [`Error::Config`] if `authority` is not in the catalog roster,
    /// [`Error::Fenced`] if the private state is missing, mismatched, already
    /// active while `Some(initial)` was passed, or if `signer` was already
    /// called, or [`Error::Storage`] on metadata failure.
    pub async fn signer(
        mut self,
        authority: Authority,
        initial: Option<Initial<E, V>>,
    ) -> Result<(Self, Session<P, E, V>), Error> {
        if self.writer.is_some() {
            return Err(Error::Fenced);
        }
        let (writer, session) = Writer::open(
            self.context.child("writer"),
            &self.config,
            Arc::clone(&self.mailbox.catalog),
            authority,
            initial,
        )
        .await?;
        self.writer = Some(writer);
        Ok((self, session))
    }

    /// Starts the public manifest actor and supervised private lease writer.
    ///
    /// `network` must be a dedicated authenticated P2P channel sized for
    /// `1 + Manifest::<E, V>::SIZE` bytes. Set its per-peer quota for that
    /// response size. Pass the network's [Blocker] to disconnect senders of
    /// malformed frames or invalid proofs and issuers of conflicting manifests.
    /// An unavailable manifest is retryable. The returned [`Handle`] resolves to
    /// `Ok(())` on context shutdown or `Err(_)` on a fatal storage, fencing or
    /// channel error.
    pub fn start(
        self,
        network: (impl Sender<Name = P>, impl Receiver<Name = P>),
        blocker: impl Blocker<Name = P>,
    ) -> Handle<Result<(), Error>> {
        self.supervise(move |actor, prepared| actor.run(network, blocker, prepared))
    }

    /// Starts the actor and private lease writer without a network channel.
    ///
    /// Use this for offline epoch sealing after the voter has stopped. Local
    /// rollovers and [`Mailbox::install`] still persist into the public journal,
    /// while [`Mailbox::ensure`] succeeds only for already-local manifests and
    /// returns [`Error::Missing`] otherwise. Export any newly generated
    /// manifests via [`Catalog::export`] alongside the seal.
    pub fn start_local(self) -> Handle<Result<(), Error>> {
        self.supervise(|mut actor, mut prepared| async move {
            loop {
                select! {
                    update = prepared.recv() => {
                        let (manifest, reply) = update.ok_or(Error::Closed)?;
                        actor = actor.retain(manifest.id(), manifest).await?;
                        reply.send_lossy(Ok(()));
                    },
                    request = actor.inbox.recv() => match request.ok_or(Error::Closed)? {
                        Message::Ensure(_, issuer, id, reply) => {
                            reply.send_lossy(actor.mailbox.catalog.check_reference(issuer, id));
                        }
                        install => actor = actor.handle(install).await?,
                    },
                }
            }
        })
    }

    fn supervise<F>(
        mut self,
        run: impl FnOnce(Self, Prepared<E, V>) -> F + Send + 'static,
    ) -> Handle<Result<(), Error>>
    where
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        self.context.child("service").spawn(move |ctx| async move {
            let mut stopped = ctx.stopped();
            let writer = self.writer.take();
            let (tx, rx) = commonware_utils::channel::mpsc::channel(1);
            let strategy = self.strategy.clone();
            let child = ctx.child("signing");
            let signing = async move {
                match writer {
                    Some(writer) => writer.run(child, Publisher(tx), strategy).await,
                    None => {
                        let _keep_open = tx;
                        futures::future::pending().await
                    }
                }
            };
            select! {
                _ = &mut stopped => Ok(()),
                result = signing => result,
                result = run(self, rx) => result,
            }
        })
    }

    fn peer_waiting(&self, peer: &P) -> usize {
        self.pending
            .iter()
            .filter(|pending| &pending.peer == peer)
            .map(|pending| pending.replies.len())
            .sum()
    }

    /// Index only authenticated, durable manifests. Each serial is reserved
    /// before preparation. A second ID at that serial implicates the issuer,
    /// even when an honest archive supplies both proofs.
    fn index(&mut self, id: ForestId, manifest: Manifest<E, V>) {
        let catalog = &self.mailbox.catalog;
        if catalog.manifest(id).is_some() {
            return;
        }
        if !self.issued.insert((manifest.issuer, manifest.serial)) {
            let issuer = catalog
                .members
                .get(usize::from(manifest.issuer))
                .expect("verified issuer");
            self.faults
                .insert(issuer.clone(), "conflicting forest manifests");
        }
        catalog.insert(id, Arc::new(manifest));
    }

    async fn retain(mut self, id: ForestId, manifest: Manifest<E, V>) -> Result<Self, Error> {
        if self.mailbox.catalog.manifest(id).is_none() {
            let (journal, _) = self.public.append(&manifest).await?;
            self.public = journal.sync().await?;
            self.index(id, manifest);
        }
        self.complete(id);
        Ok(self)
    }

    async fn run(
        mut self,
        (mut sender, mut receiver): (impl Sender<Name = P>, impl Receiver<Name = P>),
        mut blocker: impl Blocker<Name = P>,
        mut prepared: Prepared<E, V>,
    ) -> Result<(), Error> {
        loop {
            while let Some((peer, reason)) = self.faults.pop_first() {
                block!(blocker, peer, reason, "invalid forest refresh");
            }
            let next = self.pending.iter().map(|p| p.deadline).min();
            let timeout = next.map(|t| self.context.sleep_until(t));
            let timer = async move {
                match timeout {
                    Some(t) => t.await,
                    None => futures::future::pending().await,
                }
            };
            select! {
                update = prepared.recv() => {
                    let (manifest, reply) = update.ok_or(Error::Closed)?;
                    let id = manifest.id();
                    let frame = encode_manifest_frame(ANNOUNCE, &manifest);
                    self = self.retain(id, manifest).await?;
                    sender.send(Recipients::All, frame, false);
                    reply.send_lossy(Ok(()));
                },
                _ = timer => self.retry(&mut sender),
                request = self.inbox.recv() => {
                    self = self.handle(request.ok_or(Error::Closed)?).await?;
                    // The biased mailbox arm must also service replies when
                    // local consumers keep the inbox continuously ready.
                    if let Some(incoming) = receiver.recv().now_or_never() {
                        let (peer, bytes) = incoming.map_err(|_| Error::Closed)?;
                        self = self.receive(peer, bytes, &mut sender).await?;
                    }
                },
                incoming = receiver.recv() => {
                    let (peer, bytes) = incoming.map_err(|_| Error::Closed)?;
                    self = self.receive(peer, bytes, &mut sender).await?;
                },
            }
        }
    }

    async fn handle(mut self, message: Message<P, E, V>) -> Result<Self, Error> {
        match message {
            Message::Install(manifest, reply) => {
                let id = manifest.id();
                if self.mailbox.catalog.check(id, &manifest).is_err() {
                    reply.send_lossy(Err(Error::Invalid));
                } else {
                    self = self.retain(id, *manifest).await?;
                    reply.send_lossy(Ok(()));
                }
            }
            Message::Ensure(peer, issuer, id, reply) => {
                // Another delivery may have installed this ID while the request waited.
                let status = self.mailbox.catalog.check_reference(issuer, id);
                if !matches!(status, Err(Error::Missing(_))) {
                    reply.send_lossy(status);
                    return Ok(self);
                }
                let members = &self.mailbox.catalog.members;
                let source = members.position(&peer);
                if self.waiting >= self.config.capacity.get()
                    && (source.is_none() || self.peer_waiting(&peer) >= self.mailbox.parallelism)
                {
                    reply.send_lossy(Err(Error::Busy));
                    return Ok(self);
                }
                // Only the registered issuer can send a preview. A bad preview
                // must not consume the relay's budget for fetching the real proof.
                if self
                    .previews
                    .get(&issuer)
                    .is_some_and(|(key, _)| *key == id)
                    && self.budgets[usize::from(issuer)]
                        .reserve(self.context.current(), &self.config)
                        .is_ok()
                {
                    let (_, manifest) = self.previews.remove(&issuer).expect("matched preview");
                    if self.mailbox.catalog.check(id, &manifest).is_ok() {
                        self = self.retain(id, manifest).await?;
                        reply.send_lossy(Ok(()));
                        return Ok(self);
                    }
                    let owner = members
                        .get(usize::from(issuer))
                        .expect("announcement from owner");
                    self.faults
                        .insert(owner.clone(), "invalid forest announcement");
                }
                self.queue(peer, issuer, id, reply);
            }
        }
        Ok(self)
    }

    fn queue(&mut self, peer: P, issuer: Participant, id: ForestId, reply: Reply) {
        if let Some(pending) = self
            .pending
            .iter_mut()
            .find(|p| p.peer == peer && p.id == id)
        {
            // Until we authenticate the manifest we cannot tell which claim is wrong.
            if pending.issuer != issuer {
                reply.send_lossy(Err(Error::Busy));
                return;
            }
            pending.replies.push(reply);
        } else {
            self.pending.push(Pending {
                peer,
                id,
                issuer,
                replies: vec![reply],
                attempts: 0,
                deadline: self.context.current(),
            });
        }
        self.waiting += 1;
    }

    async fn receive(
        mut self,
        peer: P,
        mut bytes: IoBuf,
        sender: &mut impl Sender<Name = P>,
    ) -> Result<Self, Error> {
        let Ok(tag) = u8::read(&mut bytes) else {
            self.faults.insert(peer, "empty refresh frame");
            return Ok(self);
        };
        match tag {
            GET => {
                let Ok(id) = ForestId::decode(bytes) else {
                    self.faults.insert(peer, "malformed forest request");
                    return Ok(self);
                };
                if let Some(manifest) = self.mailbox.catalog.manifest(id)
                    && let Ok(checked) = sender.check(Recipients::One(peer))
                {
                    checked.send(encode_manifest_frame(FOUND, &manifest), false);
                }
            }
            FOUND | ANNOUNCE => {
                let catalog = &self.mailbox.catalog;
                // A delayed frame can belong to an epoch with a different forest size.
                if Manifest::<E, V>::read_context(&mut bytes.clone())
                    .is_ok_and(|context| context != catalog.context)
                {
                    return Ok(self);
                }
                if bytes.remaining() != Manifest::<E, V>::SIZE {
                    self.faults.insert(peer, "invalid forest manifest size");
                    return Ok(self);
                }
                let Ok(manifest) = Manifest::<E, V>::decode(bytes) else {
                    self.faults.insert(peer, "malformed forest manifest");
                    return Ok(self);
                };
                let issuer = manifest.issuer;
                if usize::from(issuer) >= catalog.members.len() {
                    self.faults.insert(peer, "unknown forest issuer");
                    return Ok(self);
                }
                let id = manifest.id();
                if catalog.manifest(id).is_some() {
                    return Ok(self);
                }
                // GET names the forest, not the issuer claimed by the artifact.
                // Authenticate the matching response under its actual owner.
                // complete() reports a proven mismatch to each waiter.
                let expected = self.pending.iter().position(|p| {
                    p.peer == peer
                        && p.id == id
                        && p.attempts > 0
                        && p.replies.iter().any(|tx| !tx.is_closed())
                });
                if let Some(index) = expected {
                    if self.mailbox.catalog.check(id, &manifest).is_ok() {
                        self = self.retain(id, manifest).await?;
                    } else {
                        let pending = self.pending.remove(index);
                        self.faults.insert(peer, "invalid forest signature");
                        // Consume the attempt. Replaying a bad signature over
                        // the same ID cannot keep forcing SLH verification.
                        self.waiting -= pending.replies.len();
                        for reply in pending.replies {
                            reply.send_lossy(Err(Error::Missing(id)));
                        }
                    }
                } else if tag == ANNOUNCE
                    && self.mailbox.catalog.members.get(usize::from(issuer)) == Some(&peer)
                {
                    // A peer cannot force a signature check or a durable write
                    // by announcing a succession of unrelated delegations.
                    self.previews.insert(issuer, (id, manifest));
                }
            }
            _ => {
                self.faults.insert(peer, "unknown refresh tag");
            }
        }
        Ok(self)
    }

    fn complete(&mut self, id: ForestId) {
        self.pending.retain_mut(|pending| {
            if pending.id != id {
                return true;
            }
            self.waiting -= pending.replies.len();
            for reply in pending.replies.drain(..) {
                reply.send_lossy(if self.mailbox.catalog.contains(pending.issuer, id) {
                    Ok(())
                } else {
                    Err(Error::Invalid)
                });
            }
            false
        });
    }

    fn retry(&mut self, sender: &mut impl Sender<Name = P>) {
        let now = self.context.current();
        let members = &self.mailbox.catalog.members;
        self.pending.retain_mut(|pending| {
            if pending.deadline > now {
                return true;
            }
            self.waiting -= pending.replies.len();
            pending.replies.retain(|tx| !tx.is_closed());
            if pending.replies.is_empty() {
                return false;
            }
            if pending.attempts >= MAX_FETCH_ATTEMPTS {
                for reply in pending.replies.drain(..) {
                    reply.send_lossy(Err(Error::Missing(pending.id)));
                }
                return false;
            }
            self.waiting += pending.replies.len();
            if pending.attempts == 0 {
                let index = members.position(&pending.peer).unwrap_or(members.len());
                if let Err(next) = self.budgets[index].reserve(now, &self.config) {
                    pending.deadline = next;
                    return true;
                }
            }
            sender.send(
                Recipients::One(pending.peer.clone()),
                (GET, pending.id).encode(),
                true,
            );
            pending.attempts += 1;
            pending.deadline = now.checked_add(self.config.retry).unwrap_or(now);
            true
        });
    }
}

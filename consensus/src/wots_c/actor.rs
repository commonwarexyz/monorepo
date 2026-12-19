//! Authenticated, epoch-scoped manifest exchange. The actor owns the durable
//! catalogue. A supervisor runs the private lease writer independently of pulls.

use super::{Authority, Catalog, Error, ForestId, Initial, Manifest, Session, signing::Writer};
use bytes::Buf as _;
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_codec::{DecodeExt, Encode, FixedSize, ReadExt};
use commonware_cryptography::PublicKey;
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{EpochConfig, suite_id},
};
use commonware_formatting::hex;
use commonware_macros::select;
use commonware_p2p::{Receiver, Recipients, Sender};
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
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Limits for one epoch. Provision the dedicated channel for [Manifest] plus one tag byte.
#[derive(Clone, Debug)]
pub struct Config {
    /// Deployment-unique private partition prefix for this epoch.
    pub partition: String,
    /// Shared waiting slots and mailbox depth. Each committee member
    /// also has one parallel repair batch when shared slots are occupied.
    pub capacity: NonZeroUsize,
    /// New remote discovery attempts per source in one window. Committee
    /// members have independent budgets. Other suppliers share one budget.
    /// Local publication and explicit archive imports bypass this limit.
    pub burst: NonZeroUsize,
    /// Window for replenishing each source's discovery budget.
    pub interval: Duration,
    /// How many new leaves to prepay per lease sync.
    pub lease: NonZeroUsize,
    /// Protect this many final positions from data traffic while preparing.
    pub control_reserve: usize,
    /// Interval between attempts at the same source.
    pub retry: Duration,
}

const GET: u8 = 0;
const FOUND: u8 = 1;
const ANNOUNCE: u8 = 2;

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

/// Bounded access to the public archive. Clones have no private signing rights.
#[derive(Clone)]
pub struct Mailbox<P: PublicKey, E: EpochConfig, V: Variant = super::DefaultVariant> {
    sender: mailbox::UnreliableSender<Message<P, E, V>>,
    pub(super) catalog: Arc<Catalog<P, E, V>>,
    pub(super) parallelism: usize,
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Mailbox<P, E, V> {
    /// The local verifier's authenticated inventory.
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

    /// Fetches the exact evidence from the authenticated source of an artifact.
    /// A timeout is inconclusive. Retry a required object from its next supplier.
    pub async fn ensure(&self, source: P, issuer: Participant, id: ForestId) -> Result<(), Error> {
        if self.catalog.contains(issuer, id) {
            return Ok(());
        }
        if usize::from(issuer) >= self.catalog.members.len() {
            return Err(Error::Invalid);
        }
        self.request(|tx| Message::Ensure(source, issuer, id, tx))
            .await
    }

    /// Validates and syncs an imported manifest before the caller exposes its object.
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

// Charge the source before a GET. A faulty issuer cannot spend the
// budget an honest relay needs to supply a certificate from that issuer.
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

struct Pending {
    issuer: Participant,
    replies: Vec<Reply>,
    attempts: u8,
    deadline: SystemTime,
}

/// Background refresh and evidence service. Use one writer for each private
/// partition. Protect the partition like the engine journal, including against
/// rollback, and stop both before transferring exclusive ownership.
///
/// Start before the engine. Keep the public archive available for the entire
/// lifetime of every dependent object. A read-only archive needs only the
/// authenticated roster, the public partition and the network.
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
    pending: BTreeMap<(P, ForestId), Pending>,
    waiting: usize,
    budgets: Vec<Budget>,
    previews: BTreeMap<Participant, (ForestId, Manifest<E, V>)>,
}

impl<C: Context + Spawner + CryptoRng, P: PublicKey, E: EpochConfig, T: Strategy, V: Variant>
    Actor<C, P, E, T, V>
{
    /// Opens and authenticates retained public material. Call [Self::signer]
    /// once for a validator, or start directly as an archive.
    pub async fn open(
        context: C,
        config: Config,
        catalog: Arc<Catalog<P, E, V>>,
        strategy: T,
    ) -> Result<(Self, Mailbox<P, E, V>), Error> {
        if config.partition.is_empty()
            || config.retry.is_zero()
            || config.interval.is_zero()
            || context.current().checked_add(config.interval).is_none()
            || context.current().checked_add(config.retry).is_none()
            || config.control_reserve >= E::SLOTS - (config.lease.get().min(E::SLOTS) / 4).max(1)
        {
            return Err(Error::Config);
        }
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
                used: 0
            };
            catalog.members.len() + 1
        ];
        for position in 0..public.size() {
            let manifest = public.read(position).await?;
            let id = manifest.id();
            catalog.check(id, &manifest)?;
            catalog.insert(id, Arc::new(manifest));
        }
        let (sender, inbox) = mailbox::new_unreliable(context.child("mailbox"), config.capacity);
        let mailbox = Mailbox {
            sender,
            catalog,
            parallelism: config.capacity.get().min(8),
        };
        Ok((
            Self {
                context,
                config,
                mailbox: mailbox.clone(),
                inbox,
                public,
                writer: None,
                strategy,
                pending: BTreeMap::new(),
                waiting: 0,
                budgets,
                previews: BTreeMap::new(),
            },
            mailbox,
        ))
    }

    /// Binds the authority to this node's durable cursor. Supply fresh initial
    /// material only when provisioning a new partition. Reopens require `None`.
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
            self.mailbox.catalog.clone(),
            authority,
            initial,
        )
        .await?;
        self.writer = Some(writer);
        Ok((self, session))
    }

    /// Starts the actor and its supervised private worker on the epoch's refresh channel.
    pub fn start(
        self,
        network: (impl Sender<Name = P>, impl Receiver<Name = P>),
    ) -> Handle<Result<(), Error>> {
        self.supervise(move |actor, prepared| actor.run(network, prepared))
    }

    /// Reopens the exclusive writer for a stopped epoch without a network.
    /// This lets a producer complete a fenced seal even when every other
    /// member has retired. Export any new public proofs with the seal.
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
                        Message::Ensure(_, _, id, reply) => {
                            reply.send_lossy(Err(Error::Missing(id)));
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

    async fn retain(mut self, id: ForestId, manifest: Manifest<E, V>) -> Result<Self, Error> {
        if self.mailbox.catalog.manifest(id).is_none() {
            let (journal, _) = self.public.append(&manifest).await?;
            self.public = journal.sync().await?;
            self.mailbox.catalog.insert(id, Arc::new(manifest));
        }
        self.complete(id);
        Ok(self)
    }

    async fn run(
        mut self,
        (mut sender, mut receiver): (impl Sender<Name = P>, impl Receiver<Name = P>),
        mut prepared: Prepared<E, V>,
    ) -> Result<(), Error> {
        loop {
            let next = self.pending.values().map(|p| p.deadline).min();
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
                    self = self.retain(id, manifest.clone()).await?;
                    sender.send(Recipients::All, (ANNOUNCE, manifest).encode(), false);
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
                let members = &self.mailbox.catalog.members;
                let source = members.position(&peer);
                if self.mailbox.catalog.contains(issuer, id) {
                    reply.send_lossy(Ok(()));
                } else if self.waiting >= self.config.capacity.get()
                    && (source.is_none()
                        || self
                            .pending
                            .iter()
                            .filter(|((p, _), _)| p == &peer)
                            .map(|(_, pending)| pending.replies.len())
                            .sum::<usize>()
                            >= self.mailbox.parallelism)
                {
                    reply.send_lossy(Err(Error::Busy));
                } else if self
                    .previews
                    .get(&issuer)
                    .is_some_and(|(key, _)| *key == id)
                    && self.budgets[source.unwrap_or(members.len())]
                        .reserve(self.context.current(), &self.config)
                        .is_ok()
                {
                    let (_, manifest) = self.previews.remove(&issuer).expect("matched preview");
                    if self.mailbox.catalog.check(id, &manifest).is_ok() {
                        self = self.retain(id, manifest).await?;
                        reply.send_lossy(Ok(()));
                    } else {
                        self.queue(peer, issuer, id, reply);
                    }
                } else {
                    self.queue(peer, issuer, id, reply);
                }
            }
        }
        Ok(self)
    }

    fn queue(&mut self, peer: P, issuer: Participant, id: ForestId, reply: Reply) {
        let now = self.context.current();
        let pending = self.pending.entry((peer, id)).or_insert_with(|| Pending {
            issuer,
            replies: Vec::new(),
            attempts: 0,
            deadline: now,
        });
        if pending.issuer != issuer {
            reply.send_lossy(Err(Error::Invalid));
        } else {
            pending.replies.push(reply);
            self.waiting += 1;
        }
    }

    async fn receive(
        mut self,
        peer: P,
        mut bytes: IoBuf,
        sender: &mut impl Sender<Name = P>,
    ) -> Result<Self, Error> {
        let Ok(tag) = u8::read(&mut bytes) else {
            return Ok(self);
        };
        match tag {
            GET => {
                if let Ok(id) = ForestId::decode(bytes)
                    && let Some(m) = self.mailbox.catalog.manifest(id)
                {
                    sender.send(
                        Recipients::One(peer),
                        (FOUND, m.as_ref().clone()).encode(),
                        false,
                    );
                }
            }
            FOUND | ANNOUNCE if bytes.remaining() == Manifest::<E, V>::SIZE => {
                let Ok(manifest) = Manifest::<E, V>::decode(bytes) else {
                    return Ok(self);
                };
                let id = manifest.id();
                let issuer = manifest.issuer;
                if self.mailbox.catalog.manifest(id).is_some()
                    || usize::from(issuer) >= self.mailbox.catalog.members.len()
                {
                    return Ok(self);
                }
                let expected = self.pending.get(&(peer.clone(), id)).is_some_and(|p| {
                    p.issuer == issuer
                        && p.attempts > 0
                        && p.replies.iter().any(|tx| !tx.is_closed())
                });
                if expected {
                    if self.mailbox.catalog.check(id, &manifest).is_ok() {
                        self = self.retain(id, manifest).await?;
                    } else if let Some(pending) = self.pending.remove(&(peer, id)) {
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
            _ => {}
        }
        Ok(self)
    }

    fn complete(&mut self, id: ForestId) {
        self.pending.retain(|(_, key), p| {
            if *key != id {
                return true;
            }
            self.waiting -= p.replies.len();
            for reply in p.replies.drain(..) {
                reply.send_lossy(if self.mailbox.catalog.contains(p.issuer, id) {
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
        self.pending.retain(|(peer, id), p| {
            if p.deadline > now {
                return true;
            }
            self.waiting -= p.replies.len();
            p.replies.retain(|tx| !tx.is_closed());
            if p.replies.is_empty() {
                return false;
            }
            if p.attempts >= 3 {
                for reply in p.replies.drain(..) {
                    reply.send_lossy(Err(Error::Missing(*id)));
                }
                return false;
            }
            self.waiting += p.replies.len();
            if p.attempts == 0 {
                let members = &self.mailbox.catalog.members;
                let index = members.position(peer).unwrap_or(members.len());
                if let Err(next) = self.budgets[index].reserve(now, &self.config) {
                    p.deadline = next;
                    return true;
                }
            }
            sender.send(Recipients::One(peer.clone()), (GET, *id).encode(), true);
            p.attempts += 1;
            p.deadline = now.checked_add(self.config.retry).unwrap_or(now);
            true
        });
    }
}

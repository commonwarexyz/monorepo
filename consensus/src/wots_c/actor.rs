//! Authenticated, epoch-scoped manifest exchange. The actor owns the durable
//! catalogue. A supervisor runs the private lease writer independently of pulls.

use super::{Authority, Catalog, Error, ForestId, Initial, Manifest, Session, signing::Writer};
use bytes::Buf as _;
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_codec::{DecodeExt, Encode, FixedSize, ReadExt};
use commonware_cryptography::PublicKey;
use commonware_cryptography_wots_c::consensus::EpochConfig;
use commonware_macros::select;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Handle, IoBuf, Spawner};
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::{
    Participant,
    channel::{fallible::OneshotExt, oneshot},
};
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
    /// Number of outstanding requests and mailbox slots.
    pub capacity: NonZeroUsize,
    /// Maximum retained replacement manifests per issuer in this epoch.
    pub retention: NonZeroUsize,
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
enum Message<P: PublicKey, E: EpochConfig> {
    Ensure(P, Participant, ForestId, Reply),
    Install(Box<Manifest<E>>, Reply),
}
impl<P: PublicKey, E: EpochConfig> UnreliablePolicy for Message<P, E> {
    type Overflow = VecDeque<Self>;
    fn handle(_: &mut Self::Overflow, _: Self) -> bool {
        false
    }
}

/// Bounded access to the public archive. Clones have no private signing rights.
#[derive(Clone)]
pub struct Mailbox<P: PublicKey, E: EpochConfig> {
    sender: mailbox::UnreliableSender<Message<P, E>>,
    pub(super) catalog: Arc<Catalog<P, E>>,
}

impl<P: PublicKey, E: EpochConfig> Mailbox<P, E> {
    /// The local verifier's authenticated inventory.
    pub const fn catalog(&self) -> &Arc<Catalog<P, E>> {
        &self.catalog
    }

    async fn request(&self, make: impl FnOnce(Reply) -> Message<P, E>) -> Result<(), Error> {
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
    pub async fn install(&self, manifest: Manifest<E>) -> Result<(), Error> {
        self.request(|tx| Message::Install(Box::new(manifest), tx))
            .await
    }
}

pub(super) struct Publisher<E: EpochConfig>(
    commonware_utils::channel::mpsc::Sender<(Manifest<E>, Reply)>,
);
impl<E: EpochConfig> Publisher<E> {
    pub(super) async fn publish(&self, manifest: Manifest<E>) -> Result<(), Error> {
        let (tx, rx) = oneshot::channel();
        self.0
            .send((manifest, tx))
            .await
            .map_err(|_| Error::Closed)?;
        rx.await.map_err(|_| Error::Closed)?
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
pub struct Actor<C: Context, P: PublicKey, E: EpochConfig, T: Strategy> {
    context: C,
    config: Config,
    mailbox: Mailbox<P, E>,
    inbox: mailbox::UnreliableReceiver<Message<P, E>>,
    public: Metadata<C, ForestId, Manifest<E>>,
    writer: Option<Writer<C, E>>,
    strategy: T,
    pending: BTreeMap<(P, ForestId), Pending>,
    waiting: usize,
    retained: Vec<usize>,
    previews: BTreeMap<Participant, (ForestId, Manifest<E>)>,
}

impl<C: Context + Spawner + CryptoRng, P: PublicKey, E: EpochConfig, T: Strategy>
    Actor<C, P, E, T>
{
    /// Opens and authenticates retained public material. Call [Self::signer]
    /// once for a validator, or start directly as an archive.
    pub async fn open(
        context: C,
        config: Config,
        catalog: Arc<Catalog<P, E>>,
        strategy: T,
    ) -> Result<(Self, Mailbox<P, E>), Error> {
        if config.partition.is_empty()
            || config.retry.is_zero()
            || config.control_reserve >= E::SLOTS - (config.lease.get().min(E::SLOTS) / 4).max(1)
        {
            return Err(Error::Config);
        }
        catalog.bind()?;
        let public = Metadata::<_, ForestId, Manifest<E>>::init(
            context.child("manifests"),
            metadata::Config {
                partition: format!("{}_wots_public", config.partition),
                codec_config: (),
            },
        )
        .await?;
        let mut retained = vec![0; catalog.members.len()];
        for id in public.keys() {
            let manifest = public.get(id).ok_or(Error::Invalid)?;
            catalog.check(*id, manifest)?;
            let count = &mut retained[usize::from(manifest.issuer)];
            *count += 1;
            if *count > config.retention.get() {
                return Err(Error::Config);
            }
            catalog.insert(*id, Arc::new(manifest.clone()));
        }
        let (sender, inbox) = mailbox::new_unreliable(context.child("mailbox"), config.capacity);
        let mailbox = Mailbox { sender, catalog };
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
                retained,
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
        initial: Option<Initial<E>>,
    ) -> Result<(Self, Session<P, E>), Error> {
        if self.writer.is_some() {
            return Err(Error::Fenced);
        }
        let (writer, session) = Writer::open(
            self.context.child("writer"),
            &self.config,
            self.mailbox.catalog.clone(),
            authority,
            initial,
            self.strategy.clone(),
        )
        .await?;
        self.writer = Some(writer);
        Ok((self, session))
    }

    /// Starts the actor and its supervised private worker on the epoch's refresh channel.
    pub fn start(
        mut self,
        network: (impl Sender<Name = P>, impl Receiver<Name = P>),
    ) -> Handle<Result<(), Error>> {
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
                result = self.run(network,rx) => result,
            }
        })
    }

    fn full(&self, issuer: Participant) -> bool {
        self.retained[usize::from(issuer)] >= self.config.retention.get()
    }

    async fn retain(mut self, id: ForestId, manifest: Manifest<E>) -> Result<Self, Error> {
        if self.public.get(&id).is_none() {
            self.retained[usize::from(manifest.issuer)] += 1;
            self.public = self.public.put_sync(id, manifest.clone()).await?;
            self.mailbox.catalog.insert(id, Arc::new(manifest));
        }
        self.complete(id);
        Ok(self)
    }

    async fn run(
        mut self,
        (mut sender, mut receiver): (impl Sender<Name = P>, impl Receiver<Name = P>),
        mut prepared: commonware_utils::channel::mpsc::Receiver<(Manifest<E>, Reply)>,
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
                    let (manifest,reply)=update.ok_or(Error::Closed)?;
                    if self.full(manifest.issuer){return Err(Error::Busy);}
                    let id=manifest.id();
                    self=self.retain(id,manifest.clone()).await?;
                    sender.send(Recipients::All,(ANNOUNCE,manifest).encode(),false);
                    reply.send_lossy(Ok(()));
                },
                _ = timer => self.retry(&mut sender),
                request = self.inbox.recv() => {
                    self=self.handle(request.ok_or(Error::Closed)?).await?;
                },
                incoming = receiver.recv() => {
                    let (peer,bytes)=incoming.map_err(|_|Error::Closed)?;
                    self=self.receive(peer,bytes,&mut sender).await?;
                },
            }
        }
    }

    async fn handle(mut self, message: Message<P, E>) -> Result<Self, Error> {
        match message {
            Message::Install(manifest, reply) => {
                let id = manifest.id();
                if self.mailbox.catalog.check(id, &manifest).is_err() {
                    reply.send_lossy(Err(Error::Invalid));
                } else if self.public.get(&id).is_none() && self.full(manifest.issuer) {
                    reply.send_lossy(Err(Error::Busy));
                } else {
                    self = self.retain(id, *manifest).await?;
                    reply.send_lossy(Ok(()));
                }
            }
            Message::Ensure(peer, issuer, id, reply) => {
                if self.mailbox.catalog.contains(issuer, id) {
                    reply.send_lossy(Ok(()));
                } else if self.full(issuer) || self.waiting >= self.config.capacity.get() {
                    reply.send_lossy(Err(Error::Busy));
                } else if self
                    .previews
                    .get(&issuer)
                    .is_some_and(|(key, _)| *key == id)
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
                    && let Some(m) = self.public.get(&id)
                {
                    sender.send(Recipients::One(peer), (FOUND, m.clone()).encode(), false);
                }
            }
            FOUND | ANNOUNCE if bytes.remaining() == Manifest::<E>::SIZE => {
                let Ok(manifest) = Manifest::<E>::decode(bytes) else {
                    return Ok(self);
                };
                let id = manifest.id();
                let issuer = manifest.issuer;
                if self.public.get(&id).is_some()
                    || usize::from(issuer) >= self.retained.len()
                    || self.full(issuer)
                {
                    return Ok(self);
                }
                let expected = self
                    .pending
                    .get(&(peer.clone(), id))
                    .is_some_and(|p| p.issuer == issuer);
                if expected {
                    if self.mailbox.catalog.check(id, &manifest).is_ok() {
                        self = self.retain(id, manifest).await?;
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
            sender.send(Recipients::One(peer.clone()), (GET, *id).encode(), true);
            p.attempts += 1;
            p.deadline = now.checked_add(self.config.retry).unwrap_or(now);
            true
        });
    }
}

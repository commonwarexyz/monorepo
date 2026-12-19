//! Sole writer for a local forest. The lease end only moves after a successful
//! metadata sync. Private signing can therefore run independently of an engine's
//! journal, including speculative work whose result is never exposed.

use super::{Authority, Catalog, Error, ForestId, Manifest, Registration, Seed, Tree};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{PublicKey, Secret, Signer};
use commonware_cryptography_wots_c::{
    Label, SEED_LEN, Variant,
    consensus::{EpochConfig, refresh::Permit},
};
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::{Participant, channel::watch, sequence::Unit, sync::Mutex};
use rand_core::CryptoRng;
use std::sync::Arc;

/// Fresh secret material for a single registration. Consumed at first open.
pub struct Initial<E: EpochConfig, V: Variant = super::DefaultVariant> {
    seed: Seed,
    tree: Tree<E, V>,
}

impl<E: EpochConfig, V: Variant> Initial<E, V> {
    /// Persists the initial secret before returning its registration material.
    /// Repeat with the same authority after a crash before activation. Once
    /// activated, only the lease recovery path can reopen this partition.
    pub async fn provision<C: Context + Spawner + CryptoRng>(
        context: C,
        config: &super::Config,
        authority: &Authority,
        strategy: impl Strategy,
    ) -> Result<Self, Error> {
        let store = private_store::<C, E, V>(&context, config).await?;
        match store.get(&Unit) {
            None => {
                let initial = context
                    .child("bootstrap")
                    .shared(true)
                    .spawn(move |mut rng| async move { Self::generate(&mut rng, &strategy) })
                    .await
                    .map_err(|_| Error::Closed)?;
                let record =
                    Private::Registered(initial.seed.clone(), initial.registration(authority));
                store.put_sync(Unit, record).await?;
                Ok(initial)
            }
            Some(Private::Registered(seed, registration))
                if registration.authority == authority.public_key() =>
            {
                let seed = seed.clone();
                let tree = restore(&context, seed.clone(), registration.roots.clone(), 0).await?;
                Ok(Self { seed, tree })
            }
            _ => Err(Error::Fenced),
        }
    }

    /// Generates independent signing material on the supplied CPU strategy.
    pub fn generate(rng: &mut impl CryptoRng, strategy: &impl Strategy) -> Self {
        let mut seed = [0; SEED_LEN];
        let mut label = Label::default();
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);
        Self {
            seed: Secret::new(seed),
            tree: Tree::build(seed, label, strategy),
        }
    }

    /// The application authenticates this public registration in its roster.
    pub fn registration(&self, authority: &Authority) -> Registration<E, V> {
        Registration {
            authority: authority.public_key(),
            roots: self.tree.roots().clone(),
        }
    }
}

/// Private state. Keep this partition on the same non-rollback storage as the
/// engine journal. Only the current generation needs secret material.
#[derive(Clone)]
struct Cursor {
    context: ForestId,
    owner: Participant,
    id: ForestId,
    serial: u32,
    last_prepared: u32,
    end: u32,
    seed: Seed,
    label: Label,
    retired: Vec<(ForestId, u32)>,
}

impl EncodeSize for Cursor {
    fn encode_size(&self) -> usize {
        1 + 2 * ForestId::SIZE + 4 * u32::SIZE + SEED_LEN + Label::SIZE + self.retired.encode_size()
    }
}
impl Write for Cursor {
    fn write(&self, out: &mut impl bytes::BufMut) {
        1u8.write(out);
        self.context.write(out);
        self.owner.get().write(out);
        self.id.write(out);
        self.serial.write(out);
        self.last_prepared.write(out);
        self.end.write(out);
        self.seed.expose(|seed| seed.write(out));
        self.label.write(out);
        self.retired.write(out);
    }
}
impl Read for Cursor {
    type Cfg = usize;
    fn read_cfg(reader: &mut impl Buf, max: &usize) -> Result<Self, CodecError> {
        if u8::read(reader)? != 1 {
            return Err(CodecError::Invalid("Cursor", "version"));
        }
        Ok(Self {
            context: ForestId::read(reader)?,
            owner: Participant::new(u32::read(reader)?),
            id: ForestId::read(reader)?,
            serial: u32::read(reader)?,
            last_prepared: u32::read(reader)?,
            end: u32::read(reader)?,
            seed: Secret::new(<[u8; SEED_LEN]>::read(reader)?),
            label: Label::read(reader)?,
            retired: Vec::read_cfg(reader, &((..=*max).into(), ((), ())))?,
        })
    }
}

// The pending registration and the first lease share a single atomic
// record. A crash can never leave an independently reusable seed file.
#[derive(Clone)]
enum Private<E: EpochConfig, V: Variant> {
    Registered(Seed, Registration<E, V>),
    Active(Cursor),
}

impl<E: EpochConfig, V: Variant> Write for Private<E, V> {
    fn write(&self, out: &mut impl bytes::BufMut) {
        match self {
            Self::Registered(seed, entry) => {
                0u8.write(out);
                seed.expose(|raw| raw.write(out));
                entry.write(out);
            }
            Self::Active(cursor) => {
                1u8.write(out);
                cursor.write(out);
            }
        }
    }
}

impl<E: EpochConfig, V: Variant> EncodeSize for Private<E, V> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Registered(..) => SEED_LEN + Registration::<E, V>::SIZE,
            Self::Active(cursor) => cursor.encode_size(),
        }
    }
}

impl<E: EpochConfig, V: Variant> Read for Private<E, V> {
    type Cfg = ();
    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => Ok(Self::Registered(
                Secret::new(<[u8; SEED_LEN]>::read(reader)?),
                Registration::read(reader)?,
            )),
            1 => Ok(Self::Active(Cursor::read_cfg(
                reader,
                &(u32::MAX as usize),
            )?)),
            _ => Err(CodecError::Invalid("Private", "unknown state")),
        }
    }
}

async fn private_store<C: Context, E: EpochConfig, V: Variant>(
    context: &C,
    config: &super::Config,
) -> Result<Metadata<C, Unit, Private<E, V>>, Error> {
    if config.partition.is_empty() {
        return Err(Error::Config);
    }
    Ok(Metadata::init(
        context.child("leases"),
        metadata::Config {
            partition: format!("{}_wots_private", config.partition),
            codec_config: (),
        },
    )
    .await?)
}

async fn restore<C: Context + Spawner, E: EpochConfig, V: Variant>(
    context: &C,
    seed: Seed,
    roots: Arc<super::Roots<E, V>>,
    next: usize,
) -> Result<Tree<E, V>, Error> {
    context
        .child("restore")
        .shared(true)
        .spawn(move |_| async move { seed.expose(|s| Tree::resume(*s, roots, next)) })
        .await
        .map_err(|_| Error::Closed)?
        .ok_or(Error::Fenced)
}

pub(super) type Key<E, V> = (ForestId, Permit<V, E>);

struct Active<E: EpochConfig, V: Variant> {
    id: ForestId,
    tree: Tree<E, V>,
    end: usize,
    reserve: usize,
    low: usize,
    retired: std::collections::BTreeMap<ForestId, u32>,
    stopped: bool,
}

pub(crate) struct Issuer<E: EpochConfig, V: Variant> {
    pub(super) owner: Participant,
    active: Mutex<Active<E, V>>,
    refill: watch::Sender<()>,
    progress: watch::Receiver<()>,
}

impl<E: EpochConfig, V: Variant> Issuer<E, V> {
    // A journal entry may refer to any earlier generation. Never move the
    // local cursor based on an untrusted peer signature.
    pub(crate) fn issued(&self, id: ForestId, slot: u32) -> bool {
        let active = self.active.lock();
        if active.id == id {
            return (slot as usize) < active.tree.next();
        }
        active.retired.get(&id).is_some_and(|end| slot < *end)
    }

    pub(crate) fn take(
        &self,
        count: usize,
        control: bool,
    ) -> Result<Option<Vec<Key<E, V>>>, Error> {
        let mut active = self.active.lock();
        if active.stopped || self.refill.is_closed() {
            return Err(Error::Closed);
        }
        let reserve = if control { 0 } else { active.reserve };
        let limit = E::SLOTS - reserve;
        if count == 0 {
            return Err(Error::Config);
        }
        // Make progress even if a control vote spent the first slot of
        // every forest. A batch may span leases, pages and generations.
        let next = active.tree.next();
        let end = active.end.min(limit).min(active.tree.prepared());
        let count = count.min(end.saturating_sub(next));
        if count == 0 {
            self.refill.send_replace(());
            return Ok(None);
        }
        let id = active.id;
        let mut permits = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(key) = active.tree.take(end) else {
                active.stopped = true;
                return Err(Error::Fenced);
            };
            permits.push((id, key));
        }
        if end - next - count <= active.low {
            self.refill.send_replace(());
        }
        Ok(Some(permits))
    }

    pub(crate) async fn reserve(
        &self,
        count: usize,
        control: bool,
    ) -> Result<Vec<Key<E, V>>, Error> {
        // One authorized job can span a forest boundary. Acquire all
        // its keys before releasing the job, including on outbox replay.
        let mut progress = self.progress.clone();
        let mut keys = Vec::new();
        while keys.len() < count {
            let chunk = count - keys.len();
            if let Some(batch) = self.take(chunk, control)? {
                if keys.is_empty() {
                    keys = batch;
                } else {
                    keys.extend(batch);
                }
            } else {
                progress.changed().await.map_err(|_| Error::Closed)?;
            }
        }
        Ok(keys)
    }

    pub(crate) async fn ready(&self) -> bool {
        let mut progress = self.progress.clone();
        loop {
            {
                let active = self.active.lock();
                if active.stopped || self.refill.is_closed() {
                    return false;
                }
                if active.tree.next() < active.end.min(active.tree.prepared()) {
                    return true;
                }
                self.refill.send_replace(());
            }
            if progress.changed().await.is_err() {
                return false;
            }
        }
    }
}

/// Signing capability for one voter. Consumed when constructing the role handles.
pub struct Session<P: PublicKey, E: EpochConfig, V: Variant = super::DefaultVariant> {
    pub(crate) catalog: Arc<Catalog<P, E, V>>,
    pub(super) issuer: Arc<Issuer<E, V>>,
}

pub(super) struct Writer<C: Context, E: EpochConfig, V: Variant> {
    state: Metadata<C, Unit, Private<E, V>>,
    issuer: Arc<Issuer<E, V>>,
    authority: Authority,
    refill: watch::Receiver<()>,
    progress: watch::Sender<()>,
    lease: usize,
}

impl<C: Context + Spawner + CryptoRng, E: EpochConfig, V: Variant> Writer<C, E, V> {
    pub(super) async fn open<P: PublicKey>(
        context: C,
        config: &super::Config,
        catalog: Arc<Catalog<P, E, V>>,
        authority: Authority,
        initial: Option<Initial<E, V>>,
    ) -> Result<(Self, Session<P, E, V>), Error> {
        let key = authority.public_key();
        let index = catalog
            .keys
            .iter()
            .position(|r| r.authority == key)
            .ok_or(Error::Config)?;
        let owner = Participant::from_usize(index);
        let store = private_store::<C, E, V>(&context, config).await?;
        let private = store.get(&Unit);
        let initial = match (private, initial) {
            (Some(Private::Registered(seed, entry)), None) if *entry == catalog.keys[index] => {
                let tree = restore(&context, seed.clone(), entry.roots.clone(), 0).await?;
                Some(Initial {
                    seed: seed.clone(),
                    tree,
                })
            }
            (Some(Private::Registered(_, entry)), initial) if *entry == catalog.keys[index] => {
                initial
            }
            (Some(Private::Registered(..)), _) => return Err(Error::Fenced),
            (_, initial) => initial,
        };
        let (mut cursor, tree) = match (private, initial) {
            (None | Some(Private::Registered(..)), Some(initial))
                if catalog.keys[index] == initial.registration(&authority) =>
            {
                let cursor = Cursor {
                    context: catalog.context,
                    owner,
                    id: catalog.initial[index],
                    serial: 0,
                    last_prepared: 0,
                    end: 0,
                    retired: Vec::new(),
                    seed: initial.seed,
                    label: initial.tree.roots().label,
                };
                (cursor, initial.tree)
            }
            (Some(Private::Active(cursor)), None)
                if cursor.context == catalog.context
                    && cursor.owner == owner
                    && cursor.end as usize <= E::SLOTS =>
            {
                let (serial, roots) = catalog.lookup(owner, cursor.id).ok_or(Error::Fenced)?;
                if serial != cursor.serial || cursor.last_prepared < serial {
                    return Err(Error::Fenced);
                }
                let seed = cursor.seed.clone();
                let next = cursor.end as usize;
                if roots.label != cursor.label {
                    return Err(Error::Fenced);
                }
                let tree = restore(&context, seed, roots, next).await?;
                (cursor.clone(), tree)
            }
            _ => return Err(Error::Fenced),
        };
        let lease = config.lease.get().min(E::SLOTS);
        let end = tree.next().saturating_add(lease).min(E::SLOTS);
        cursor.end = end as u32;
        let id = cursor.id;
        let mut retired = std::collections::BTreeMap::new();
        let mut previous = None;
        for &(old, limit) in &cursor.retired {
            let (serial, _) = catalog.lookup(owner, old).ok_or(Error::Fenced)?;
            if previous.is_some_and(|prev| prev >= serial)
                || serial >= cursor.serial
                || limit as usize > E::SLOTS
            {
                return Err(Error::Fenced);
            }
            retired.insert(old, limit);
            previous = Some(serial);
        }
        let state = store.put_sync(Unit, Private::Active(cursor)).await?;
        let (tx, refill) = watch::channel(());
        let (progress, rx) = watch::channel(());
        let issuer = Arc::new(Issuer {
            owner,
            refill: tx,
            progress: rx,
            active: Mutex::new(Active {
                id,
                tree,
                end,
                retired,
                reserve: config.control_reserve,
                low: (lease / 4).max(1),
                stopped: false,
            }),
        });
        Ok((
            Self {
                state,
                authority,
                issuer: issuer.clone(),
                refill,
                progress,
                lease,
            },
            Session { catalog, issuer },
        ))
    }

    // Separate from the public service so a slow peer cannot delay local leases.
    pub(super) async fn run(
        mut self,
        context: C,
        mailbox: super::actor::Publisher<E, V>,
        strategy: impl Strategy,
    ) -> Result<(), Error> {
        let mut standby = None;
        loop {
            let Some(Private::Active(mut cursor)) = self.state.get(&Unit).cloned() else {
                return Err(Error::Fenced);
            };
            let serial = cursor.last_prepared.checked_add(1).ok_or(Error::Fenced)?;
            let authority = self.authority.clone();
            let strategy = strategy.clone();
            let owner = cursor.owner;
            let binding = cursor.context;
            // Reserve the serial before delegating any work to the builder.
            // A crash can abandon a standby but cannot fork its serial.
            cursor.last_prepared = serial;
            self.state = self
                .state
                .put_sync(Unit, Private::Active(cursor.clone()))
                .await?;
            let issuer = self.issuer.clone();
            let progress = self.progress.clone();
            let build = context
                .child("prepare")
                .shared(true)
                .spawn(move |mut rng| async move {
                    // Rebuild the unspent part of a resumed forest before
                    // preparing its successor. Keep the lock out of keygen.
                    // Start small so the second subtree is ready promptly.
                    let mut batch = 4;
                    loop {
                        let job = issuer.active.lock().tree.rebuild(batch, strategy.clone());
                        let Some(job) = job else { break };
                        let pages = job();
                        if !issuer.active.lock().tree.install(pages) {
                            return Err(Error::Fenced);
                        }
                        progress.send_replace(());
                        batch = 64;
                    }
                    let initial = Initial::<E, V>::generate(&mut rng, &strategy);
                    let manifest = Manifest::sign(
                        &authority,
                        binding,
                        owner,
                        serial,
                        initial.tree.roots().clone(),
                    );
                    Ok((initial, manifest))
                });
            // The active forest can extend its lease even while the
            // public journal is syncing the next manifest.
            let mut preparing = std::pin::pin!(async {
                let (initial, manifest) = build.await.map_err(|_| Error::Closed)??;
                let id = manifest.id();
                mailbox.publish(manifest).await?;
                Ok::<_, Error>((id, initial))
            });
            loop {
                let prepared = async {
                    if standby.is_some() {
                        futures::future::pending().await
                    } else {
                        (&mut preparing).await
                    }
                };
                commonware_macros::select! {
                    result = prepared => standby = Some(result?),
                    result = self.refill.changed() => {
                        result.map_err(|_| Error::Closed)?;
                    },
                }
                let (next, low, reserve) = {
                    let active = self.issuer.active.lock();
                    (active.tree.next(), active.low, active.reserve)
                };
                if next >= E::SLOTS - reserve
                    && let Some((id, initial)) = standby.take()
                {
                    let prior = (cursor.id, cursor.end);
                    cursor.retired.push(prior);
                    cursor.id = id;
                    cursor.serial = serial;
                    cursor.label = initial.tree.roots().label;
                    cursor.seed = initial.seed;
                    let end = self.lease;
                    cursor.end = end as u32;
                    self.state = self.state.put_sync(Unit, Private::Active(cursor)).await?;
                    {
                        let mut active = self.issuer.active.lock();
                        active.tree = initial.tree;
                        active.retired.insert(prior.0, prior.1);
                        active.id = id;
                        active.end = end;
                    }
                    self.progress.send_replace(());
                    break;
                }
                let old = cursor.end as usize;
                if old < E::SLOTS && next + low >= old {
                    let end = old.saturating_add(self.lease).min(E::SLOTS);
                    cursor.end = end as u32;
                    self.state = self
                        .state
                        .put_sync(Unit, Private::Active(cursor.clone()))
                        .await?;
                    self.issuer.active.lock().end = end;
                    self.progress.send_replace(());
                }
            }
        }
    }
}

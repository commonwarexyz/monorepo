//! Sole writer for a local forest. The lease end only moves after a successful
//! metadata sync. Private signing can therefore run independently of an engine's
//! journal, including speculative work whose result is never exposed.

use super::{Authority, Catalog, Error, ForestId, Manifest, Registration, Seed, Tree, Wots};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{PublicKey, Secret, Signer};
use commonware_cryptography_wots_c::{
    Label, SEED_LEN,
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
pub struct Initial<E: EpochConfig> {
    seed: Seed,
    tree: Tree<E>,
}

impl<E: EpochConfig> Initial<E> {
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
    pub fn registration(&self, authority: &Authority) -> Registration<E> {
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

pub(super) type Key<E> = (ForestId, Permit<Wots, E>);

struct Active<E: EpochConfig> {
    id: ForestId,
    tree: Tree<E>,
    end: usize,
    requested: usize,
    reserve: usize,
    low: usize,
    retired: std::collections::BTreeMap<ForestId, u32>,
    stopped: bool,
}

pub(crate) struct Issuer<E: EpochConfig> {
    pub(super) owner: Participant,
    active: Mutex<Active<E>>,
    refill: watch::Sender<()>,
    progress: watch::Receiver<()>,
}

impl<E: EpochConfig> Issuer<E> {
    // A journal entry may refer to any earlier generation. Never move the
    // local cursor based on an untrusted peer signature.
    pub(crate) fn issued(&self, id: ForestId, slot: u32) -> bool {
        let active = self.active.lock();
        if active.id == id {
            return (slot as usize) < active.tree.next();
        }
        active.retired.get(&id).is_some_and(|end| slot < *end)
    }

    pub(crate) fn take(&self, count: usize, control: bool) -> Result<Option<Vec<Key<E>>>, Error> {
        let mut active = self.active.lock();
        if active.stopped || self.refill.is_closed() {
            return Err(Error::Closed);
        }
        let reserve = if control { 0 } else { active.reserve };
        let limit = E::SLOTS - reserve;
        if count == 0 || count > limit {
            return Err(Error::Config);
        }
        let next = active.tree.next();
        let end = active.end;
        if next + count > end.min(limit) {
            active.requested = active.requested.max(count + reserve);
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
        if end - next - count <= active.low || limit - next - count < active.low {
            self.refill.send_replace(());
        }
        Ok(Some(permits))
    }

    pub(crate) async fn reserve(&self, count: usize, control: bool) -> Result<Vec<Key<E>>, Error> {
        let mut progress = self.progress.clone();
        loop {
            if let Some(keys) = self.take(count, control)? {
                return Ok(keys);
            }
            progress.changed().await.map_err(|_| Error::Closed)?;
        }
    }

    pub(crate) async fn ready(&self) -> bool {
        let mut progress = self.progress.clone();
        loop {
            {
                let active = self.active.lock();
                if active.stopped || self.refill.is_closed() {
                    return false;
                }
                if active.tree.next() < active.end {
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
pub struct Session<P: PublicKey, E: EpochConfig> {
    pub(crate) catalog: Arc<Catalog<P, E>>,
    pub(super) issuer: Arc<Issuer<E>>,
}

pub(super) struct Writer<C: Context, E: EpochConfig> {
    state: Metadata<C, Unit, Cursor>,
    issuer: Arc<Issuer<E>>,
    authority: Authority,
    refill: watch::Receiver<()>,
    progress: watch::Sender<()>,
    lease: usize,
}

impl<C: Context + Spawner + CryptoRng, E: EpochConfig> Writer<C, E> {
    pub(super) async fn open<P: PublicKey>(
        context: C,
        config: &super::Config,
        catalog: Arc<Catalog<P, E>>,
        authority: Authority,
        initial: Option<Initial<E>>,
        strategy: impl Strategy,
    ) -> Result<(Self, Session<P, E>), Error> {
        let key = authority.public_key();
        let index = catalog
            .keys
            .iter()
            .position(|r| r.authority == key)
            .ok_or(Error::Config)?;
        let owner = Participant::from_usize(index);
        let store = Metadata::<_, Unit, Cursor>::init(
            context.child("leases"),
            metadata::Config {
                partition: format!("{}_wots_private", config.partition),
                codec_config: config.retention.get(),
            },
        )
        .await?;
        let (mut cursor, mut tree) = match (store.get(&Unit), initial) {
            (None, Some(initial)) if catalog.keys[index] == initial.registration(&authority) => {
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
            (Some(cursor), None)
                if cursor.context == catalog.context
                    && cursor.owner == owner
                    && cursor.end as usize <= E::SLOTS =>
            {
                let (serial, roots) = catalog.lookup(owner, cursor.id).ok_or(Error::Fenced)?;
                if serial != cursor.serial || cursor.last_prepared < serial {
                    return Err(Error::Fenced);
                }
                let seed = cursor.seed.clone();
                let label = cursor.label;
                let tree = context
                    .child("restore")
                    .shared(true)
                    .spawn(
                        move |_| async move { seed.expose(|s| Tree::build(*s, label, &strategy)) },
                    )
                    .await
                    .map_err(|_| Error::Closed)?;
                if tree.roots() != &roots {
                    return Err(Error::Fenced);
                }
                (cursor.clone(), tree)
            }
            _ => return Err(Error::Fenced),
        };
        tree.skip_to(cursor.end as usize);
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
        let state = store.put_sync(Unit, cursor).await?;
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
                requested: 0,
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
        mailbox: super::actor::Publisher<E>,
        strategy: impl Strategy,
    ) -> Result<(), Error> {
        let mut standby = None;
        loop {
            let mut cursor = self.state.get(&Unit).ok_or(Error::Fenced)?.clone();
            let serial = cursor.last_prepared.checked_add(1).ok_or(Error::Fenced)?;
            let authority = self.authority.clone();
            let strategy = strategy.clone();
            let owner = cursor.owner;
            let binding = cursor.context;
            let mut build =
                context
                    .child("prepare")
                    .shared(true)
                    .spawn(move |mut rng| async move {
                        let initial = Initial::<E>::generate(&mut rng, &strategy);
                        let manifest = Manifest::sign(
                            &authority,
                            binding,
                            owner,
                            serial,
                            initial.tree.roots().clone(),
                        );
                        (initial, manifest)
                    });
            loop {
                commonware_macros::select! {
                    result = async { if standby.is_some(){futures::future::pending().await} else { (&mut build).await } } => {
                        let (initial,manifest)=result.map_err(|_|Error::Closed)?;
                        let id=manifest.id();
                        // A crash may abandon this standby. Reserve its serial before
                        // any peer could learn the delegation.
                        cursor.last_prepared=serial;
                        self.state=self.state.put_sync(Unit,cursor.clone()).await?;
                        mailbox.publish(manifest).await?;
                        standby=Some((id,initial));
                    },
                    result = self.refill.changed() => {
                        result.map_err(|_|Error::Closed)?;
                    },
                }
                let (next, requested, low, reserve) = {
                    let active = self.issuer.active.lock();
                    (
                        active.tree.next(),
                        active.requested,
                        active.low,
                        active.reserve,
                    )
                };
                let need = next.saturating_add(requested.max(low));
                if need.max(next + reserve + low) >= E::SLOTS
                    && let Some((id, initial)) = standby.take()
                {
                    let prior = (cursor.id, cursor.end);
                    cursor.retired.push(prior);
                    cursor.id = id;
                    cursor.serial = serial;
                    cursor.label = initial.tree.roots().label;
                    cursor.seed = initial.seed;
                    let end = self.lease.max(requested).min(E::SLOTS);
                    cursor.end = end as u32;
                    self.state = self.state.put_sync(Unit, cursor).await?;
                    {
                        let mut active = self.issuer.active.lock();
                        active.tree = initial.tree;
                        active.retired.insert(prior.0, prior.1);
                        active.id = id;
                        active.end = end;
                        active.requested = 0;
                    }
                    self.progress.send_replace(());
                    break;
                }
                let old = cursor.end as usize;
                if old < E::SLOTS && need >= old {
                    let end = old.saturating_add(self.lease).max(need).min(E::SLOTS);
                    cursor.end = end as u32;
                    self.state = self.state.put_sync(Unit, cursor.clone()).await?;
                    let mut active = self.issuer.active.lock();
                    active.end = end;
                    if active.tree.next() + active.requested <= end {
                        active.requested = 0;
                    }
                    self.progress.send_replace(());
                }
            }
        }
    }
}

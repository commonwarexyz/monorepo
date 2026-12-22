//! Exclusive local lease writer and one-time key allocator.
//!
//! The private metadata record commits an exclusive upper bound (`end`) before
//! any slot below that bound can be checked out as a [`Permit`]. Because every
//! prepaid range is synced before use and skipped on restart, private signing
//! can run independently of the consensus engine's journal, including
//! speculative or canceled work whose permits are dropped without producing a
//! signature.

mod record;

use super::{
    Authority, Catalog, Error, ForestId, Manifest, Registration, Roots, Seed, Tree,
    actor::Publisher,
};
use commonware_cryptography::{PublicKey, Secret, Signer};
use commonware_cryptography_wots_c::{
    Label, SEED_LEN, Variant,
    consensus::{EpochConfig, refresh::Permit},
};
use commonware_macros::select;
use commonware_parallel::Strategy;
use commonware_runtime::{Handle, Spawner};
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::{Participant, channel::watch, sequence::Unit, sync::Mutex};
use rand_core::CryptoRng;
use record::{Cursor, Private};
use std::{collections::BTreeMap, convert::Infallible, pin::pin, sync::Arc};

/// Initial rebuild batch size so the second subtree after recovery becomes ready quickly.
const INITIAL_REBUILD_BATCH: usize = 4;

/// Steady-state rebuild batch size once recovery has a buffer of prepared leaves.
const STEADY_REBUILD_BATCH: usize = 64;

/// Fresh secret material for a validator's initial (generation-zero) forest.
///
/// Create with [`Initial::provision`] to persist the seed durably before
/// publishing the returned [`Registration`], or [`Initial::generate`] for
/// ephemeral tests and manual provisioning. Pass the value to
/// [`super::Actor::signer`] on first activation. Once activated, the private
/// partition transitions to a lease cursor and reopens require `None`.
pub struct Initial<E: EpochConfig, V: Variant = super::DefaultVariant> {
    seed: Seed,
    tree: Tree<E, V>,
}

impl<E: EpochConfig, V: Variant> Initial<E, V> {
    /// Persists the initial secret before returning its registration material.
    ///
    /// Safe to repeat with the same `authority` and `config` if the node
    /// crashes before registering and activating the epoch. Once the signer
    /// has activated via [`super::Actor::signer`], calling `provision` again
    /// returns [`Error::Fenced`] so an active partition can never be reset.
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
                let tree =
                    restore(&context, seed.clone(), Arc::clone(&registration.roots), 0).await?;
                Ok(Self { seed, tree })
            }
            _ => Err(Error::Fenced),
        }
    }

    /// Generates independent initial forest material on the supplied CPU strategy.
    ///
    /// This material lives only in memory until activation. Use [`Self::provision`]
    /// when registration must survive a crash before activation.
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

    /// Returns the public [`Registration`] to authenticate in the committee roster.
    pub fn registration(&self, authority: &Authority) -> Registration<E, V> {
        Registration {
            authority: authority.public_key(),
            roots: Arc::clone(self.tree.roots()),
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
    roots: Arc<Roots<E, V>>,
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

fn validate_retired<P: PublicKey, E: EpochConfig, V: Variant>(
    catalog: &Catalog<P, E, V>,
    owner: Participant,
    active_serial: u32,
    entries: &[(ForestId, u32)],
) -> Result<BTreeMap<ForestId, u32>, Error> {
    let mut retired = BTreeMap::new();
    let mut previous = None;
    for &(old, limit) in entries {
        let (serial, _) = catalog.lookup(owner, old).ok_or(Error::Fenced)?;
        if previous.is_some_and(|prev| prev >= serial)
            || serial >= active_serial
            || limit as usize > E::SLOTS
        {
            return Err(Error::Fenced);
        }
        retired.insert(old, limit);
        previous = Some(serial);
    }
    Ok(retired)
}

pub(super) type Key<E, V> = (ForestId, Permit<V, E>);

struct Active<E: EpochConfig, V: Variant> {
    id: ForestId,
    tree: Tree<E, V>,
    end: usize,
    reserve: usize,
    low: usize,
    retired: BTreeMap<ForestId, u32>,
    fenced: bool,
}

impl<E: EpochConfig, V: Variant> Active<E, V> {
    fn check_running(&self, refill: &watch::Sender<()>) -> Result<(), Error> {
        if self.fenced {
            return Err(Error::Fenced);
        }
        if refill.is_closed() {
            return Err(Error::Closed);
        }
        Ok(())
    }

    fn available_end(&self, control: bool) -> usize {
        let reserve = if control { 0 } else { self.reserve };
        let limit = E::SLOTS - reserve;
        self.end.min(limit).min(self.tree.prepared())
    }
}

pub(super) struct Issuer<E: EpochConfig, V: Variant> {
    pub(super) owner: Participant,
    active: Mutex<Active<E, V>>,
    refill: watch::Sender<()>,
    progress: watch::Receiver<()>,
}

impl<E: EpochConfig, V: Variant> Issuer<E, V> {
    /// Returns whether `(id, slot)` falls within this signer's durable history.
    ///
    /// A journal entry may refer to any earlier generation. The local cursor
    /// never advances based on an untrusted peer signature.
    pub(super) fn issued(&self, id: ForestId, slot: u32) -> bool {
        let active = self.active.lock();
        if active.id == id {
            return (slot as usize) < active.tree.next();
        }
        active.retired.get(&id).is_some_and(|end| slot < *end)
    }

    /// Extract up to `count` available keys under one lock. The callback
    /// only moves keys into the caller's storage. Signing runs after unlock.
    pub(super) fn take(
        &self,
        count: usize,
        control: bool,
        mut store: impl FnMut(Key<E, V>),
    ) -> Result<usize, Error> {
        let mut active = self.active.lock();
        active.check_running(&self.refill)?;
        let end = active.available_end(control);
        let remaining = end.saturating_sub(active.tree.next());
        let granted = count.min(remaining);
        for _ in 0..granted {
            let Some(permit) = active.tree.take(end) else {
                active.fenced = true;
                self.refill.send_replace(());
                return Err(Error::Fenced);
            };
            store((active.id, permit));
        }
        if remaining - granted <= active.low {
            self.refill.send_replace(());
        }
        Ok(granted)
    }

    /// Direct signers need no heap allocation for a single key.
    pub(super) fn take_one(&self, control: bool) -> Result<Option<Key<E, V>>, Error> {
        let mut key = None;
        self.take(1, control, |permit| key = Some(permit))?;
        Ok(key)
    }

    // The page builder can still hold a progress sender after the service
    // stops. Only the service owns refill receivers, and it drops the last one
    // after deciding whether to fence. The caller then reads the outcome from
    // [Active::check_running].
    async fn wait(&self, progress: &mut watch::Receiver<()>) {
        select! {
            _ = self.refill.closed() => {},
            _ = progress.changed() => {},
        }
    }

    /// Reserve the whole effect before dispatch. Keep partial grants across
    /// refills so control votes can use any slot without starving a batch.
    pub(super) async fn reserve(
        &self,
        count: usize,
        control: bool,
    ) -> Result<Vec<Key<E, V>>, Error> {
        let mut progress = self.progress.clone();
        let mut keys = Vec::with_capacity(count.min(E::SLOTS));
        while keys.len() < count {
            if self.take(count - keys.len(), control, |key| keys.push(key))? == 0 {
                self.wait(&mut progress).await;
            }
        }
        Ok(keys)
    }

    /// Waits until at least one control-eligible permit is ready to sign, or
    /// returns `false` if the writer has stopped or fenced.
    pub(super) async fn ready(&self) -> bool {
        let mut progress = self.progress.clone();
        loop {
            {
                let active = self.active.lock();
                if active.check_running(&self.refill).is_err() {
                    return false;
                }
                if active.tree.next() < active.available_end(true) {
                    return true;
                }
                self.refill.send_replace(());
            }
            self.wait(&mut progress).await;
        }
    }
}

/// Exclusive signing capability returned by [`super::Actor::signer`].
///
/// Pass this value to the consensus engine's signing scheme constructor (for
/// example, Simplex's `refresh::Scheme::signer` or Multimmit's
/// `wots_c::Scheme::signer`). The capability stays usable only while its owning
/// [`super::Actor`] remains alive.
pub struct Session<P: PublicKey, E: EpochConfig, V: Variant = super::DefaultVariant> {
    pub(crate) catalog: Arc<Catalog<P, E, V>>,
    pub(super) issuer: Arc<Issuer<E, V>>,
}

struct PreparedForest<E: EpochConfig, V: Variant> {
    initial: Initial<E, V>,
    manifest: Manifest<E, V>,
}

/// The actor has synced this forest's manifest to its public journal.
/// Only this state can be committed to the private cursor.
struct PublishedForest<E: EpochConfig, V: Variant> {
    initial: Initial<E, V>,
    id: ForestId,
    serial: u32,
}

impl<E: EpochConfig, V: Variant> PreparedForest<E, V> {
    async fn publish(self, publisher: &Publisher<E, V>) -> Result<PublishedForest<E, V>, Error> {
        let id = self.manifest.id();
        let serial = self.manifest.serial;
        publisher.publish(self.manifest).await?;
        Ok(PublishedForest {
            initial: self.initial,
            id,
            serial,
        })
    }
}

/// Keeps signers waiting until the supervisor knows why the service ended.
///
/// Dropping it reports [`Error::Closed`] to every signer.
pub(super) struct Signers<E: EpochConfig, V: Variant> {
    issuer: Arc<Issuer<E, V>>,
    _refill: watch::Receiver<()>,
}

impl<E: EpochConfig, V: Variant> Signers<E, V> {
    /// Reports [`Error::Fenced`] to every signer.
    pub(super) fn fence(self) {
        self.issuer.active.lock().fenced = true;
    }
}

pub(super) struct Writer<C: Context, E: EpochConfig, V: Variant> {
    state: Metadata<C, Unit, Private<E, V>>,
    cursor: Cursor,
    issuer: Arc<Issuer<E, V>>,
    authority: Authority,
    refill: watch::Receiver<()>,
    progress: watch::Sender<()>,
    lease: usize,
}

impl<C: Context + Spawner + CryptoRng, E: EpochConfig, V: Variant> Writer<C, E, V> {
    pub(super) fn signers(&self) -> Signers<E, V> {
        Signers {
            issuer: Arc::clone(&self.issuer),
            _refill: self.refill.clone(),
        }
    }

    /// Rebuilds the remaining pages and prepares the next forest off the voter.
    fn prepare(
        &self,
        context: C,
        strategy: impl Strategy,
    ) -> Handle<Result<PreparedForest<E, V>, Error>> {
        let issuer = Arc::clone(&self.issuer);
        let progress = self.progress.clone();
        let authority = self.authority.clone();
        let binding = self.cursor.context;
        let owner = self.cursor.owner;
        let serial = self.cursor.last_prepared;
        context.shared(true).spawn(move |mut rng| async move {
            // Rebuild any unspent pages of a resumed forest before preparing its
            // successor. Keep the lock out of key generation and start with a small
            // batch so the second subtree becomes ready promptly.
            let mut batch = INITIAL_REBUILD_BATCH;
            loop {
                if issuer.refill.is_closed() {
                    return Err(Error::Closed);
                }
                let job = issuer.active.lock().tree.rebuild(batch, strategy.clone());
                let Some(job) = job else { break };
                let pages = job();
                if issuer.refill.is_closed() {
                    return Err(Error::Closed);
                }
                if !issuer.active.lock().tree.install(pages) {
                    return Err(Error::Fenced);
                }
                progress.send_replace(());
                batch = STEADY_REBUILD_BATCH;
            }
            if issuer.refill.is_closed() {
                return Err(Error::Closed);
            }
            let initial = Initial::<E, V>::generate(&mut rng, &strategy);
            let manifest = Manifest::sign(
                &authority,
                binding,
                owner,
                serial,
                Arc::clone(initial.tree.roots()),
            );
            Ok(PreparedForest { initial, manifest })
        })
    }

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
            .position(|entry| entry.authority == key)
            .ok_or(Error::Config)?;
        let owner = Participant::from_usize(index);
        let store = private_store::<C, E, V>(&context, config).await?;
        let (mut cursor, tree) = Self::resolve_state(
            &context,
            &catalog,
            &authority,
            owner,
            store.get(&Unit),
            initial,
        )
        .await?;

        let retired = validate_retired(&catalog, owner, cursor.serial, &cursor.retired)?;
        let lease = config.lease.get().min(E::SLOTS);
        let end = tree.next().saturating_add(lease).min(E::SLOTS);
        cursor.end = end as u32;
        let id = cursor.id;
        let state = store
            .put_sync(Unit, Private::Active(cursor.clone()))
            .await?;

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
                low: config.refill_threshold::<E>(),
                fenced: false,
            }),
        });
        Ok((
            Self {
                state,
                cursor,
                authority,
                issuer: Arc::clone(&issuer),
                refill,
                progress,
                lease,
            },
            Session { catalog, issuer },
        ))
    }

    async fn resolve_state<P: PublicKey>(
        context: &C,
        catalog: &Catalog<P, E, V>,
        authority: &Authority,
        owner: Participant,
        stored: Option<&Private<E, V>>,
        initial: Option<Initial<E, V>>,
    ) -> Result<(Cursor, Tree<E, V>), Error> {
        let index = usize::from(owner);
        let activate = |initial: Initial<E, V>| -> Result<(Cursor, Tree<E, V>), Error> {
            if catalog.keys[index] != initial.registration(authority) {
                return Err(Error::Fenced);
            }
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
            Ok((cursor, initial.tree))
        };

        match (stored, initial) {
            (Some(Private::Active(cursor)), _) if cursor.context != catalog.context => {
                Err(Error::Partition)
            }
            (None, Some(initial)) => activate(initial),
            (Some(Private::Registered(_, entry)), Some(initial))
                if *entry == catalog.keys[index] =>
            {
                activate(initial)
            }
            (Some(Private::Registered(seed, entry)), None) if *entry == catalog.keys[index] => {
                let tree = restore(context, seed.clone(), Arc::clone(&entry.roots), 0).await?;
                activate(Initial {
                    seed: seed.clone(),
                    tree,
                })
            }
            (Some(Private::Active(cursor)), None)
                if cursor.owner == owner && cursor.end as usize <= E::SLOTS =>
            {
                let (serial, roots) = catalog.lookup(owner, cursor.id).ok_or(Error::Fenced)?;
                if serial != cursor.serial
                    || cursor.last_prepared < serial
                    || roots.label != cursor.label
                {
                    return Err(Error::Fenced);
                }
                let tree =
                    restore(context, cursor.seed.clone(), roots, cursor.end as usize).await?;
                Ok((cursor.clone(), tree))
            }
            _ => Err(Error::Fenced),
        }
    }

    /// Commit the cursor before exposing a new lease or generation to the signer.
    async fn sync_cursor(mut self) -> Result<Self, Error> {
        self.state = self
            .state
            .put_sync(Unit, Private::Active(self.cursor.clone()))
            .await?;
        Ok(self)
    }

    async fn activate_standby(mut self, standby: PublishedForest<E, V>) -> Result<Self, Error> {
        let PublishedForest {
            initial,
            id,
            serial,
        } = standby;
        // `cursor.end` already bounds every slot that can be issued from the
        // outgoing forest while `put_sync` runs, including any control vote
        // taken concurrently before the swap completes.
        let prior = (self.cursor.id, self.cursor.end);
        self.cursor.retired.push(prior);
        self.cursor.id = id;
        self.cursor.serial = serial;
        self.cursor.label = initial.tree.roots().label;
        self.cursor.seed = initial.seed;
        let end = self.lease;
        self.cursor.end = end as u32;
        self = self.sync_cursor().await?;
        {
            let mut active = self.issuer.active.lock();
            active.tree = initial.tree;
            active.retired.insert(prior.0, prior.1);
            active.id = id;
            active.end = end;
        }
        self.progress.send_replace(());
        Ok(self)
    }

    async fn extend_lease(mut self) -> Result<Self, Error> {
        let end = (self.cursor.end as usize)
            .saturating_add(self.lease)
            .min(E::SLOTS);
        self.cursor.end = end as u32;
        self = self.sync_cursor().await?;
        self.issuer.active.lock().end = end;
        self.progress.send_replace(());
        Ok(self)
    }

    /// A crash can abandon a standby but cannot fork its serial.
    async fn reserve_serial(mut self) -> Result<Self, Error> {
        self.cursor.last_prepared = self
            .cursor
            .last_prepared
            .checked_add(1)
            .ok_or(Error::Fenced)?;
        self.sync_cursor().await
    }

    /// Continue granting control keys through the reserve if publication is slow.
    async fn refill_if_needed(self) -> Result<Self, Error> {
        let needs_lease = {
            let active = self.issuer.active.lock();
            active.check_running(&self.issuer.refill)?;
            active.end < E::SLOTS && active.tree.next() + active.low >= active.end
        };
        if needs_lease {
            return self.extend_lease().await;
        }
        Ok(self)
    }

    fn at_reserve(&self) -> Result<bool, Error> {
        let active = self.issuer.active.lock();
        active.check_running(&self.issuer.refill)?;
        Ok(active.tree.next() >= E::SLOTS - active.reserve)
    }

    /// Keep one successor in preparation or on standby. Lease extensions
    /// continue during both the build and the public journal sync.
    pub(super) async fn run(
        mut self,
        context: C,
        publisher: Publisher<E, V>,
        strategy: impl Strategy,
    ) -> Result<Infallible, Error> {
        loop {
            self = self.reserve_serial().await?;
            let build = self.prepare(context.child("prepare"), strategy.clone());
            let mut publishing = pin!(async {
                let prepared = build.await.map_err(|_| Error::Closed)??;
                prepared.publish(&publisher).await
            });
            let standby = loop {
                select! {
                    published = &mut publishing => break published?,
                    changed = self.refill.changed() => {
                        changed.map_err(|_| Error::Closed)?;
                        self = self.refill_if_needed().await?;
                    },
                }
            };

            // Publication can finish after the data region is already spent.
            // Check before waiting so activation needs no further signing attempt.
            while !self.at_reserve()? {
                self = self.refill_if_needed().await?;
                self.refill.changed().await.map_err(|_| Error::Closed)?;
            }
            self = self.activate_standby(standby).await?;
        }
    }
}

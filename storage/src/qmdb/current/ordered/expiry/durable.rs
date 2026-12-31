//! The manifest publishes a tip only after both journals are durable. A
//! journal can recover a shorter prefix after tail damage. The independent
//! tip distinguishes a lost committed diff from an interrupted append.

use super::{
    Batch, Db, Error, Header, MAX_VALUE, Operation, Snapshot,
    auth::Summary,
    format::{self, Checkpoint, Image, Manifest},
};
use crate::{
    Context,
    journal::{
        authenticated::{Backing as _, BackingRecovery as _},
        contiguous::{
            Contiguous, Many, Mutable,
            variable::{Config, Journal},
        },
    },
    metadata::{self, Metadata},
};
use bytes::Bytes;
use commonware_codec::{FixedSize, RangeCfg};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
use commonware_runtime::{
    Blob as _, Handle, ReadOptions, Spawner, WriteOptions, buffer::paged::CacheRef,
};
use commonware_utils::{NZU16, NZU64, NZUsize, sequence::U64, sync::Mutex};
use futures::{
    FutureExt as _, TryStreamExt as _,
    future::{BoxFuture, try_join},
    pin_mut,
};
use std::{collections::VecDeque, future::poll_fn, num::NonZeroU64, sync::Arc};

type Publisher<E> = Metadata<E, U64, Bytes>;
const KEY: U64 = U64::new(0);

async fn persist<J: Mutable>(journal: J, items: &[J::Item]) -> Result<J, crate::journal::Error> {
    let (journal, _) = journal.append_many(Many::Flat(items)).await?;
    journal.commit().await
}

type Merge = BoxFuture<'static, Result<Checkpoint, Error>>;

// Aborting a spawned task only schedules its destruction. Keep the storage
// future in a slot the owner can empty before an immediate same-runtime open.
// The worker holds the lock for one poll, never while waiting for I/O.
struct Pending {
    work: Arc<Mutex<Option<Merge>>>,
    handle: Handle<Result<Checkpoint, Error>>,
}

impl Pending {
    fn spawn(context: impl Spawner, merge: Merge) -> Self {
        let work = Arc::new(Mutex::new(Some(merge)));
        let worker = Arc::clone(&work);
        let handle = context.shared(true).spawn(move |_| {
            poll_fn(move |cx| {
                let mut work = worker.lock();
                let merge = work.as_mut().ok_or(commonware_runtime::Error::Aborted)?;
                merge.poll_unpin(cx)
            })
        });
        Self { work, handle }
    }

    async fn join(mut self) -> Result<Checkpoint, Error> {
        (&mut self.handle).await?
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.handle.abort();
        let work = self.work.lock().take();
        drop(work);
    }
}

/// Durable validator backed by separate Current operation and bitmap diff journals.
/// Checkpoint at the oldest commit the coordinator can reopen. Every mutating
/// I/O operation consumes the handle. Reopen after an interruption.
pub struct Store<E: Context, const N: usize = 512> {
    context: E,
    name: String,
    db: Db<N>,
    log: Journal<E, Operation>,
    diffs: Journal<E, Bytes>,
    publisher: Publisher<E>,
    manifest: Manifest,
    pending: Option<Pending>,
}

fn config<C>(partition: String, items_per_section: NonZeroU64, codec_config: C) -> Config<C> {
    Config {
        partition,
        items_per_section,
        codec_config,
        compression: None,
        page_cache: CacheRef::new(NZU16!(4096), NZUsize!(64)),
        write_buffer: NZUsize!(64 * 1024),
        replay_buffer: NZUsize!(64 * 1024),
    }
}

fn ops_config(name: &str) -> Config<((), RangeCfg<usize>)> {
    // The journal honors exact logical cuts within a physical section.
    // Share the same layout across bitmap widths and proof policies.
    config(
        format!("{name}-log"),
        NZU64!(1 << 20),
        ((), (0..=MAX_VALUE).into()),
    )
}

fn diff_config(name: &str) -> Config<RangeCfg<usize>> {
    config(format!("{name}-clears"), NZU64!(256), (0..).into())
}

async fn publisher<E: Context>(context: &E, name: &str) -> Result<Publisher<E>, Error> {
    Ok(Metadata::init(
        context.child("manifest"),
        metadata::Config {
            partition: format!("{name}-manifest"),
            // Fixed fields, followed by the MMB pins at the log start.
            codec_config: (0..=512 + crate::merkle::MAX_PINNED_NODES * Digest::SIZE).into(),
        },
    )
    .await?)
}

async fn write_checkpoint<E: Context>(
    context: &E,
    name: &str,
    slot: u8,
    header: Header,
    bytes: Vec<u8>,
) -> Result<Checkpoint, Error> {
    let digest = Sha256::hash(&[&bytes]);
    let (blob, len) = context.open(&format!("{name}-bitmap"), &[slot]).await?;
    if len > bytes.len() as u64 {
        blob.resize(bytes.len() as u64).await?;
    }
    blob.write_at(0, bytes, WriteOptions::default()).await?;
    blob.sync().await?;
    Ok(Checkpoint {
        header,
        slot,
        digest,
    })
}

// Shared by bounded recovery and checkpoint construction. No operation log
// or mutable view of the latest bitmap is needed to materialize an older tip.
async fn load_image<E: Context, const N: usize>(
    context: &E,
    name: &str,
    checkpoint: Checkpoint,
    start: u64,
    diffs: &impl Contiguous<Item = Bytes>,
    tip: Header,
) -> Result<Image<N>, Error> {
    let (blob, len) = context
        .open(&format!("{name}-bitmap"), &[checkpoint.slot])
        .await?;
    let size = checkpoint.header.size;
    let chunks = size.div_ceil(Summary::<N>::WIDTH);
    let roots = checkpoint.header.policy.root_count(chunks);
    let max_len = chunks
        .saturating_mul((N + 10) as u64)
        .saturating_add(roots.saturating_mul(Digest::SIZE as u64))
        .saturating_add(10 + (crate::merkle::MAX_PINNED_NODES * Digest::SIZE) as u64);
    if len == 0 || len > max_len {
        return Err(Error::Storage("invalid checkpoint length"));
    }
    let bytes = blob
        .read_at(
            0,
            usize::try_from(len).map_err(|_| Error::Size)?,
            ReadOptions::default(),
        )
        .await?
        .coalesce();
    if Sha256::hash(&[bytes.as_ref()]) != checkpoint.digest {
        return Err(Error::Storage("checkpoint checksum mismatch"));
    }
    let mut image = format::unpack(
        bytes.as_ref(),
        checkpoint.header,
        format::root_end::<N>(size),
        start,
    )?;
    drop(bytes);
    let mut parent = checkpoint.header;
    {
        let batches = diffs
            .replay(
                parent.height..tip.height,
                NZUsize!(65536),
                ReadOptions::default(),
            )
            .await?;
        pin_mut!(batches);
        while let Some(batch) = batches.try_next().await? {
            for bytes in batch.items {
                parent = format::roll_forward(&mut image.bits, bytes, parent, tip)?;
            }
        }
    }
    if parent != tip {
        return Err(Error::Snapshot);
    }
    Ok(image)
}

impl<E: Context, const N: usize> Store<E, N> {
    /// Install a fresh, activated, or synced validator in a dedicated partition
    /// prefix. Never overwrite a published store.
    pub async fn create(context: E, name: String, db: Db<N>) -> Result<Self, Error> {
        let publisher = publisher(&context, &name).await?;
        if publisher.get(&KEY).is_some() {
            return Err(Error::Storage("store already exists"));
        }
        let start = db.log_start();
        let log =
            Journal::<E, Operation>::init_at_size(context.child("log"), ops_config(&name), start)
                .await?;
        let diffs = Journal::<E, Bytes>::init_at_size(
            context.child("clears"),
            diff_config(&name),
            db.header.height,
        )
        .await?;
        let (a, b) = db.log.as_slices();
        let (log, _) = log.append_many(Many::Nested(&[a, b])).await?;
        let log = log.sync().await?;
        let checkpoint =
            write_checkpoint(&context, &name, 0, db.header, db.checkpoint_bytes()).await?;
        let manifest = Manifest {
            tip: db.header,
            checkpoint,
            start,
            pinned_nodes: db.summary.pinned_nodes().to_vec(),
        };
        let publisher = publisher.put_sync(KEY, manifest.encode::<N>()).await?;
        Ok(Self {
            context,
            name,
            db,
            log,
            diffs,
            publisher,
            manifest,
            pending: None,
        })
    }

    /// Recover the latest published block under an optional exclusive operation
    /// count. A successful bounded open discards subsequent blocks durably.
    /// Checkpoint publication and log pruning limit the supported recovery range.
    pub async fn open(context: E, name: String, max_size: Option<u64>) -> Result<Self, Error> {
        let mut publisher = publisher(&context, &name).await?;
        let bytes = publisher
            .get(&KEY)
            .ok_or(Error::Storage("no published tip"))?;
        let mut manifest = Manifest::decode::<N>(bytes.clone())?;
        let Manifest {
            checkpoint, start, ..
        } = manifest;
        let limit = max_size.unwrap_or(manifest.tip.size);
        if limit < checkpoint.header.size {
            return Err(Error::Pruned);
        }
        let recovery = Journal::<E, Bytes>::recover(
            context.child("clears"),
            diff_config(&name),
            Some(manifest.tip.height),
        )
        .await?;
        if recovery.bounds().start > checkpoint.header.height
            || recovery.bounds().end != manifest.tip.height
        {
            return Err(Error::Storage("missing durable clear list"));
        }
        if limit < manifest.tip.size {
            let mut selected = checkpoint.header;
            for idx in checkpoint.header.height..manifest.tip.height {
                let next = format::diff_header(&mut recovery.read(idx).await?, selected)?;
                if next.size > limit {
                    break;
                }
                selected = next;
            }
            // A crash while discarding either suffix must select the same bound again.
            manifest.tip = selected;
            publisher = publisher.put_sync(KEY, manifest.encode::<N>()).await?;
        }
        let tip = manifest.tip;
        let diffs = recovery.finish(tip.height).await?;
        let log = Journal::<E, Operation>::init_at_most(
            context.child("log"),
            ops_config(&name),
            tip.size,
        )
        .await?;
        if log.bounds().start > start || log.size() != tip.size {
            return Err(Error::Storage("missing durable operations"));
        }
        let Image {
            bits,
            roots,
            grafted_pins,
        } = load_image::<_, N>(&context, &name, checkpoint, start, &diffs, tip).await?;
        let mut tail = VecDeque::new();
        {
            let batches = log
                .replay(start..tip.size, NZUsize!(65536), ReadOptions::default())
                .await?;
            pin_mut!(batches);
            while let Some(batch) = batches.try_next().await? {
                tail.extend(batch.items);
            }
        }
        let db = Db::recover(
            tip,
            Snapshot {
                bits,
                roots,
                pinned_nodes: manifest.pinned_nodes.clone(),
                grafted_pins,
                log: tail,
            },
        )?;
        // Finish any interrupted garbage collection only after verifying the state.
        let log = log.prune(start).await?.0;
        let diffs = diffs.prune(checkpoint.header.height).await?.0;
        Ok(Self {
            context,
            name,
            db,
            log,
            diffs,
            publisher,
            manifest,
            pending: None,
        })
    }

    /// The validator at the last durable tip.
    pub const fn db(&self) -> &Db<N> {
        &self.db
    }

    /// First operation retained by the durable journal and its in-memory index.
    pub const fn log_start(&self) -> u64 {
        self.manifest.start
    }

    /// Persist the diff and operations concurrently, then publish their common
    /// tip. Recovery ignores either journal's unpublished suffix.
    pub async fn commit(mut self, batch: Batch<N>) -> Result<Self, Error> {
        if self.db.header != batch.parent {
            return Err(Error::Stale);
        }
        (self.diffs, self.log) = try_join(
            persist(self.diffs, &[batch.diff()]),
            persist(self.log, batch.operations()),
        )
        .await?;
        self.manifest.tip = batch.header;
        self.publisher = self
            .publisher
            .put_sync(KEY, self.manifest.encode::<N>())
            .await?;
        self.db.apply_retained(batch)?;
        Ok(self)
    }

    /// Stage the exact image at the oldest commit the coordinator may reopen.
    /// Freeze the diff range and newly settled roots. The merge, encoding,
    /// write and sync run in the background while the writer keeps committing.
    /// [Self::publish_checkpoint] joins that task before advancing recovery.
    pub async fn stage_checkpoint(mut self, oldest: Header) -> Result<Self, Error>
    where
        E: Spawner,
    {
        if self.pending.is_some() {
            return Err(Error::Storage("checkpoint already in progress"));
        }
        let previous = self.manifest.checkpoint;
        if oldest.height < previous.header.height {
            return Err(Error::Pruned);
        }
        if oldest.height > self.manifest.tip.height || oldest.size > self.manifest.tip.size {
            return Err(Error::Stale);
        }
        // Check the caller's branch before staging. The merge also checks every
        // intermediate height and requires the exact same final header.
        let expected = if oldest.height == self.manifest.tip.height {
            self.manifest.tip
        } else if oldest.height == previous.header.height {
            previous.header
        } else {
            let mut diff = self.diffs.read(oldest.height - 1).await?;
            format::read_tip(&mut diff, previous.header)?
        };
        if oldest != expected {
            return Err(Error::Snapshot);
        }
        let previous_end = format::root_end::<N>(previous.header.size);
        let first = previous_end / Summary::<N>::WIDTH;
        let end = format::root_end::<N>(oldest.size) / Summary::<N>::WIDTH;
        let added: Vec<_> = self.db.summary.roots.range(first..end).copied().collect();
        let (diffs, reader) = self.diffs.snapshot().await?;
        self.diffs = diffs;
        let name = self.name.clone();
        let context = self.context.child("checkpoint");
        let worker = context.child("worker");
        let merge = async move {
            let Image {
                bits,
                roots,
                grafted_pins,
            } = load_image::<_, N>(&context, &name, previous, previous_end, &reader, oldest)
                .await?;
            drop(reader);
            let mut bytes = Vec::new();
            format::encode_summary(&grafted_pins, roots.iter().chain(&added), &bits, &mut bytes);
            drop((bits, roots, added));
            write_checkpoint(&context, &name, 1 - previous.slot, oldest, bytes).await
        };
        self.pending = Some(Pending::spawn(worker, merge.boxed()));
        Ok(self)
    }

    /// Publish the staged image, then release complete diff sections covered by it.
    pub async fn publish_checkpoint(mut self) -> Result<Self, Error> {
        let checkpoint = self
            .pending
            .take()
            .ok_or(Error::Storage("no staged checkpoint"))?
            .join()
            .await?;
        self.manifest.checkpoint = checkpoint;
        self.publisher = self
            .publisher
            .put_sync(KEY, self.manifest.encode::<N>())
            .await?;
        self.diffs = self.diffs.prune(checkpoint.header.height).await?.0;
        Ok(self)
    }

    /// Release only chunks already cold and grafted at the published checkpoint.
    /// The latest live boundary and a staged checkpoint cannot advance pruning.
    pub async fn prune(mut self) -> Result<Self, Error> {
        let start = self.manifest.checkpoint.header.prune_bound::<N>();
        if start > self.manifest.start {
            self.db.prune_to(start);
            self.manifest.start = start;
            self.manifest.pinned_nodes = self.db.summary.pinned_nodes().to_vec();
            self.publisher = self
                .publisher
                .put_sync(KEY, self.manifest.encode::<N>())
                .await?;
            self.log = self.log.prune(start).await?.0;
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmdb::current::ordered::expiry::{Action, Policy, Transaction};
    use commonware_runtime::{Runner as _, deterministic};

    #[test]
    fn unpublished_journal_tails_never_change_the_tip() {
        for (diff, operations) in [(true, false), (false, true), (true, true)] {
            let (expected, checkpoint) =
                deterministic::Runner::default().start_and_recover(move |context| async move {
                    let db = Db::<32>::new(Policy::default()).unwrap();
                    let expected = db.header();
                    let store = Store::create(context, "expiry".into(), db).await.unwrap();
                    let tx = Transaction {
                        actions: vec![Action::Put(Digest([1; 32]), Bytes::new())],
                        revert: false,
                    };
                    let batch = store.db.prepare(&[tx], &[]).unwrap();
                    if diff {
                        persist(store.diffs, &[batch.diff()]).await.unwrap();
                    }
                    if operations {
                        persist(store.log, batch.operations()).await.unwrap();
                    }
                    expected
                });
            deterministic::Runner::from(checkpoint).start(move |context| async move {
                let store = Store::<_, 32>::open(context, "expiry".into(), None)
                    .await
                    .unwrap();
                assert_eq!(expected, store.db.header());
                assert_eq!(store.log.size(), 1);
                assert_eq!(store.diffs.size(), 0);
                let next = store.db.prepare(&[], &[]).unwrap();
                store.commit(next).await.unwrap();
            });
        }
    }
}

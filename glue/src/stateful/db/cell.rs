//! Splits access to a live database. A unique [`Writer`] runs consuming
//! mutations, and cloneable [`Reader`]s hand out short read guards, one per
//! storage call. [`Reader`] documents the lock rules.

use commonware_utils::sync::{AsyncRwLock, AsyncRwLockWriteGuard, OwnedAsyncRwLockReadGuard};
use std::{
    future::Future,
    marker::PhantomData,
    ops::Deref,
    sync::{Arc, Weak},
};
use thiserror::Error;

/// The database behind a cell. `None` while a mutation owns the database, and for good once a
/// mutation is interrupted.
///
/// The [`Writer`] holds the only lasting strong reference. A read upgrades its weak reference
/// and moves the result into its guard, which keeps the slot alive until the guard drops.
type Slot<T> = AsyncRwLock<Option<T>>;

/// A read found that the [`Writer`] had dropped or a mutation was interrupted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("database closed")]
pub struct Closed;

/// The unique handle that mutates the database behind a cell.
///
/// Dropping the writer closes the cell. Granted guards keep the database for their storage
/// calls. A queued read releases its reference when it next polls and returns [`Closed`], or
/// when the caller drops the read future.
pub struct Writer<T> {
    slot: Arc<Slot<T>>,
    /// Liveness of this writer. Readers hold it weakly and see the writer as gone once it drops.
    live: Arc<()>,
    label: &'static str,
}

impl<T> Writer<T> {
    /// Put `db` in a fresh cell identified by `label` in lock traces, and
    /// return its writer.
    pub fn new(label: &'static str, db: T) -> Self {
        Self {
            slot: Arc::new(AsyncRwLock::new(Some(db))),
            live: Arc::new(()),
            label,
        }
    }

    /// A reader over the writer's cell.
    pub fn reader(&self) -> Reader<T> {
        Reader {
            slot: Arc::downgrade(&self.slot),
            live: Arc::downgrade(&self.live),
            label: self.label,
        }
    }

    /// Run one consuming mutation to completion, returning the writer.
    ///
    /// Starts once every granted read guard drops, each covering at most one
    /// storage call, since new read guards queue behind it. Dropping the future
    /// drops the writer, and reads then return [`Closed`], including reads queued
    /// behind the mutation.
    pub async fn mutate<F, Fut, R>(self, mutation: F) -> (Self, R)
    where
        F: FnOnce(T) -> Fut,
        Fut: Future<Output = (T, R)>,
    {
        let mut slot = self.write().await;
        let db = slot
            .take()
            .expect("a writer only exists while its cell holds the database");
        let (db, result) = mutation(db).await;
        *slot = Some(db);
        drop(slot);
        (self, result)
    }

    /// Wait for exclusive access to the cell, recording lock-wait time.
    #[tracing::instrument(name = "stateful.db.cell.write", level = "info", skip_all, fields(lock = self.label))]
    async fn write(&self) -> AsyncRwLockWriteGuard<'_, Option<T>> {
        self.slot.write().await
    }
}

/// A cloneable read handle over the database behind a cell.
///
/// The lock is fair and write-preferring. Once a mutation waits, new read guards queue behind
/// it, and guards already granted finish first, so a mutation is never starved. Hold a guard
/// for one storage call only, never across an application await. Never wait for a second guard,
/// even on a different database, while holding one. The lock is not reentrant, and two tasks
/// doing that deadlock once mutations wait on both databases.
///
/// An idle reader holds only weak references. A call to [`Self::read`] keeps the slot alive
/// while it waits for a guard.
pub struct Reader<T> {
    slot: Weak<Slot<T>>,
    live: Weak<()>,
    label: &'static str,
}

impl<T> Clone for Reader<T> {
    fn clone(&self) -> Self {
        Self {
            slot: self.slot.clone(),
            live: self.live.clone(),
            label: self.label,
        }
    }
}

impl<T> Reader<T> {
    /// Acquire a read guard for one storage call (see [`Reader`] for the lock rules).
    ///
    /// The guard proves the database is present for that call, not that the caller's batch is
    /// still current (see [`commonware_storage::qmdb::Error::StaleRead`]). A guard granted
    /// before the writer dropped can still complete its call on the last applied state.
    ///
    /// # Errors
    ///
    /// Returns [`Closed`] once the writer is gone or a mutation was interrupted, including to a
    /// read that was waiting for that mutation.
    #[tracing::instrument(name = "stateful.db.cell.read", level = "info", skip_all, fields(lock = self.label))]
    pub async fn read(&self) -> Result<ReadGuard<'_, T>, Closed> {
        let slot = self.slot.upgrade().ok_or(Closed)?;
        self.guard(slot.read_owned().await)
    }

    /// Skip a prefetch if the database is busy or closed.
    pub(super) fn try_read(&self) -> Option<ReadGuard<T>> {
        let slot = self.slot.upgrade()?;
        self.guard(slot.try_read_owned().ok()?).ok()
    }

    fn guard(&self, guard: OwnedAsyncRwLockReadGuard<Option<T>>) -> Result<ReadGuard<T>, Closed> {
        // A guard granted earlier can keep the database in the slot after the writer drops, so
        // the writer's liveness decides. Without a writer no mutation waits, so a read made
        // after the writer dropped was granted at once.
        if self.live.strong_count() == 0 {
            return Err(Closed);
        }
        OwnedAsyncRwLockReadGuard::try_map(guard, Option::as_ref)
            .map(|guard| ReadGuard(guard, PhantomData))
            .map_err(|_| Closed)
    }
}

/// Shared access to the database behind a cell.
///
/// Must cover exactly one storage call, never an application await, so a waiting mutation is
/// delayed by at most one call. A merkleize counts as one call and holds its guard for the whole
/// merkleization. The guard keeps the database alive until it drops.
///
/// A guard borrows its reader. Returning it from a capture hook would keep
/// the database locked across the write that follows capture.
///
/// ```compile_fail
/// use commonware_glue::stateful::db::Reader;
/// use std::ops::Deref;
///
/// async fn capture(reader: Reader<u64>) -> impl Deref<Target = u64> + 'static {
///     reader.read().await.unwrap()
/// }
/// ```
///
/// The guard exposes the database only, never the lock behind it, so a reader cannot take the
/// writer's place.
///
/// ```compile_fail,E0599
/// fn lock<T>(guard: &commonware_glue::stateful::db::ReadGuard<'_, T>) {
///     let _ = commonware_glue::stateful::db::ReadGuard::<T>::rwlock(guard);
/// }
/// ```
pub struct ReadGuard<'a, T>(OwnedAsyncRwLockReadGuard<Option<T>, T>, PhantomData<&'a ()>);

impl<T> Deref for ReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use commonware_macros::select;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic};
    use commonware_utils::channel::oneshot;
    use futures::{FutureExt as _, future};
    use std::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    /// Split `db` into its unique [`Writer`] and a cloneable [`Reader`].
    pub(crate) fn split<T>(db: T) -> (Writer<T>, Reader<T>) {
        let writer = Writer::new("database_cell", db);
        let reader = writer.reader();
        (writer, reader)
    }

    /// Polls `mutation` until it waits for the write lock behind a granted guard. A waiting
    /// mutation holds every free read permit, so a new read can no longer be granted.
    async fn queue_mutation<T>(
        slot: &Weak<Slot<T>>,
        mut mutation: Pin<&mut impl Future<Output = (Writer<T>, ())>>,
    ) {
        loop {
            assert!(
                futures::poll!(mutation.as_mut()).is_pending(),
                "the mutation must wait for the granted guard"
            );
            if slot.upgrade().expect("a guard is held").try_read().is_err() {
                return;
            }
            commonware_runtime::reschedule().await;
        }
    }

    /// Reads that arrive while a mutation waits queue behind it, so the mutation runs once the
    /// guards granted before it drop, and the later reads see its update.
    #[test]
    fn mutation_is_not_starved_by_read_storm() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (writer, reader) = split(0u64);
            let slot = Arc::downgrade(&writer.slot);

            // Each worker holds a guard until it is released.
            let mut releases = Vec::new();
            let mut workers = Vec::new();
            for worker in ["r0", "r1", "r2", "r3"] {
                let reader = reader.clone();
                let (held_tx, held) = oneshot::channel();
                let (release, released) = oneshot::channel::<()>();
                workers.push(context.child(worker).spawn(move |_| async move {
                    let guard = reader.read().await.expect("the writer is alive");
                    assert_eq!(*guard, 0);
                    held_tx.send(()).expect("the test waits for the guard");
                    let _ = released.await;
                }));
                held.await.expect("the worker must hold a guard");
                releases.push(release);
            }

            // The mutation waits behind the held guards.
            let mut mutation = Box::pin(writer.mutate(|db| async move { (db + 1, ()) }));
            queue_mutation(&slot, mutation.as_mut()).await;

            // Later readers enter the lock while the mutation waits. A read has no await before
            // the lock queue, so a reader that sent its signal has queued or been granted.
            let mut later = Vec::new();
            for worker in ["l0", "l1", "l2", "l3"] {
                let reader = reader.clone();
                let (reading_tx, reading) = oneshot::channel();
                later.push(context.child(worker).spawn(move |_| async move {
                    reading_tx.send(()).expect("the test waits for the read");
                    *reader.read().await.expect("the writer is alive")
                }));
                reading.await.expect("the reader must start its read");
            }

            // Releasing the held guards lets the mutation run before every later read.
            for release in releases {
                release.send(()).expect("the worker holds its guard");
            }
            let (_writer, ()) = mutation.await;
            for worker in workers {
                worker.await.expect("worker should release its guard");
            }
            for reader in later {
                assert_eq!(
                    reader.await.expect("later read should finish"),
                    1,
                    "a read queued behind the mutation sees its update"
                );
            }
        });
    }

    /// A read waits out an in-flight mutation and then sees the mutated
    /// state, never a gap.
    #[test]
    fn reads_wait_out_a_parked_mutation() {
        deterministic::Runner::default().start(|context| async move {
            let (writer, reader) = split(0u64);
            let (release_tx, release) = oneshot::channel::<()>();
            let (acquired_tx, acquired) = oneshot::channel::<()>();

            let mutation_task = context.child("mutation").spawn(move |_| async move {
                let (writer, ()) = writer
                    .mutate(|db| async move {
                        let _ = acquired_tx.send(());
                        let _ = release.await;
                        (db + 1, ())
                    })
                    .await;
                writer
            });

            acquired.await.expect("mutation must start");
            assert!(reader.try_read().is_none());
            let read = reader.read();
            futures::pin_mut!(read);
            assert!(
                read.as_mut().now_or_never().is_none(),
                "a read must wait while a mutation holds the cell",
            );

            release_tx.send(()).expect("mutation is waiting");
            let _writer = mutation_task.await.expect("mutation completes");
            assert_eq!(
                *read.await.expect("the writer is alive"),
                1,
                "the read sees the mutated state"
            );
        });
    }

    /// Dropping the writer closes the cell, and later reads return [`Closed`].
    #[test]
    fn dropped_writer_closes_readers() {
        deterministic::Runner::default().start(|_context| async move {
            let (writer, reader) = split(0u64);
            assert_eq!(*reader.read().await.expect("the writer is alive"), 0);
            drop(writer);
            assert_eq!(reader.read().await.err(), Some(Closed));
        });
    }

    /// Counts drops of the value it wraps.
    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Dropping the writer drops the database even while readers remain.
    #[test]
    fn dropped_writer_drops_database() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            drop(writer);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            drop(reader);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        });
    }

    /// A guard held when the writer drops keeps the database until it drops, even though idle
    /// readers remain. Later reads return [`Closed`].
    #[test]
    fn last_guard_drops_database_after_writer_drop() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let second = reader.clone();
            let first_guard = reader.read().await.expect("the writer is alive");
            let second_guard = second.read().await.expect("the writer is alive");
            drop(writer);
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            drop(first_guard);
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            drop(second_guard);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(second.read().await.err(), Some(Closed));
        });
    }

    /// Dropping a mutation still queued behind a read guard closes the cell without taking the
    /// database. The guard's drop frees the database, and later reads return [`Closed`].
    #[test]
    fn queued_mutation_dropped_closes_cell() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let slot = Arc::downgrade(&writer.slot);
            let second = reader.clone();
            let guard = reader.read().await.expect("the writer is alive");

            let mut mutation = Box::pin(writer.mutate(|db| async move { (db, ()) }));
            queue_mutation(&slot, mutation.as_mut()).await;
            drop(mutation);
            assert_eq!(
                drops.load(Ordering::SeqCst),
                0,
                "the guard keeps the database"
            );
            drop(guard);
            assert_eq!(
                drops.load(Ordering::SeqCst),
                1,
                "the last guard frees the database"
            );
            assert_eq!(second.read().await.err(), Some(Closed));
        });
    }

    /// Cancelling a read that was queued behind a dropped mutation leaves nothing that keeps the
    /// database open.
    #[test]
    fn cancelled_read_does_not_keep_database() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let slot = Arc::downgrade(&writer.slot);
            let second = reader.clone();
            let guard = reader.read().await.expect("the writer is alive");

            // A mutation queues behind the guard, and a read queues behind the mutation. A read
            // has no await before the lock queue, so its first poll queues it.
            let mut mutation = Box::pin(writer.mutate(|db| async move { (db, ()) }));
            queue_mutation(&slot, mutation.as_mut()).await;
            let mut read = Box::pin(second.read());
            assert!(
                read.as_mut().now_or_never().is_none(),
                "the read queues behind the mutation"
            );

            // The writer goes away with its mutation, the guard drops, and the read is cancelled
            // without being polled again.
            drop(mutation);
            drop(guard);
            drop(read);
            assert_eq!(
                drops.load(Ordering::SeqCst),
                1,
                "idle readers must not keep the database"
            );
        });
    }

    /// A read that starts after the writer dropped returns [`Closed`], even while an earlier guard
    /// keeps the database alive.
    #[test]
    fn read_after_writer_drop_is_closed_while_a_guard_lives() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let guard = reader.read().await.expect("the writer is alive");
            drop(writer);
            assert!(reader.try_read().is_none());
            assert_eq!(reader.read().await.err(), Some(Closed));
            assert_eq!(
                drops.load(Ordering::SeqCst),
                0,
                "the guard keeps the database"
            );
            drop(guard);
            assert_eq!(drops.load(Ordering::SeqCst), 1, "the last guard frees it");
        });
    }

    /// A read issued while a mutation waits for the lock returns [`Closed`] once that mutation is
    /// dropped, even while an earlier guard keeps the database alive.
    #[test]
    fn read_behind_dropped_queued_mutation_is_closed() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let slot = Arc::downgrade(&writer.slot);
            let guard = reader.read().await.expect("the writer is alive");

            // The mutation waits behind the guard, and a read waits behind the mutation.
            let mut mutation = Box::pin(writer.mutate(|db| async move { (db, ()) }));
            queue_mutation(&slot, mutation.as_mut()).await;
            let mut read = Box::pin(reader.read());
            assert!(read.as_mut().now_or_never().is_none());

            // Dropping the mutation releases the read while the guard still holds the database.
            drop(mutation);
            assert_eq!(read.await.err(), Some(Closed));
            assert_eq!(
                drops.load(Ordering::SeqCst),
                0,
                "the guard keeps the database"
            );
            drop(guard);
            assert_eq!(drops.load(Ordering::SeqCst), 1, "the last guard frees it");
        });
    }

    /// A read queued behind a mutation that is dropped mid-flight returns [`Closed`], and the
    /// database is dropped with the mutation.
    #[test]
    fn interrupted_mutation_closes_queued_reader() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let (started_tx, started) = oneshot::channel::<()>();

            let mut mutation = Box::pin(writer.mutate(|db| async move {
                let _ = started_tx.send(());
                future::pending::<()>().await;
                (db, ())
            }));
            select! {
                _ = &mut mutation => panic!("the mutation must park in its closure"),
                started = started => started.expect("mutation must reach its closure"),
            }

            let read = reader.read();
            futures::pin_mut!(read);
            assert!(
                read.as_mut().now_or_never().is_none(),
                "the read queues behind the mutation"
            );
            drop(mutation);
            assert_eq!(
                drops.load(Ordering::SeqCst),
                1,
                "the mutation drops the database"
            );
            assert_eq!(read.await.err(), Some(Closed));
        });
    }

    /// Dropping a mutation mid-flight loses the database, and later reads return [`Closed`].
    #[test]
    fn interrupted_mutation_closes_readers() {
        deterministic::Runner::default().start(|_context| async move {
            let (writer, reader) = split(0u64);
            let (started_tx, started) = oneshot::channel::<()>();

            let mut mutation = Box::pin(writer.mutate(|db| async move {
                let _ = started_tx.send(());
                future::pending::<()>().await;
                (db, ())
            }));
            select! {
                _ = &mut mutation => panic!("the mutation must park in its closure"),
                started = started => started.expect("mutation must reach its closure"),
            }
            drop(mutation);
            assert_eq!(reader.read().await.err(), Some(Closed));
        });
    }
}

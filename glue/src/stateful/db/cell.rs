//! Splits access to a live database. A unique [`Writer`] runs consuming
//! mutations, and cloneable [`Reader`]s hand out short read guards, one per
//! storage call. [`Reader`] documents the lock rules.

use commonware_utils::sync::{AsyncRwLockReadGuard, TracedAsyncRwLock};
use futures::future;
use std::{
    future::Future,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

enum State<T> {
    Live(T),
    /// A mutation owns the database, or the writer dropped and reclaimed it.
    Gone,
}

struct Cell<T> {
    /// Identifies this cell in lock traces and parking logs.
    label: &'static str,
    state: TracedAsyncRwLock<State<T>>,
    /// Set when the writer drops. One-way, so a relaxed load suffices.
    closed: AtomicBool,
}

impl<T> Cell<T> {
    async fn read(&self) -> ReadGuard<'_, T> {
        let guard = self.state.read().await;
        if self.closed.load(Ordering::Relaxed) {
            // The writer is gone. Park rather than serve frozen state.
            drop(guard);
            tracing::debug!(cell = self.label, "database cell closed, parking reader");
            return future::pending().await;
        }
        match AsyncRwLockReadGuard::try_map(guard, |state| match state {
            State::Live(db) => Some(db),
            State::Gone => None,
        }) {
            Ok(guard) => ReadGuard(guard),
            Err(guard) => {
                // An interrupted mutation lost the database. Park until this task is dropped
                // with the actor.
                drop(guard);
                tracing::debug!(cell = self.label, "database cell lost, parking reader");
                future::pending().await
            }
        }
    }
}

/// The unique handle that mutates the database behind a cell.
///
/// Not [`Clone`], so at most one exists. Dropping it closes the cell, and
/// later reads park rather than serve frozen state. The drop also drops the
/// database unless a read guard is held at that moment, in which case the
/// remaining [`Reader`]s keep it alive.
pub struct Writer<T>(Arc<Cell<T>>);

impl<T> Drop for Writer<T> {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Relaxed);
        if let Some(mut guard) = self.0.state.try_write() {
            *guard = State::Gone;
        }
    }
}

impl<T> Writer<T> {
    /// Put `db` in a fresh cell identified by `label` in lock traces, and
    /// return its writer.
    pub fn new(label: &'static str, db: T) -> Self {
        Self(Arc::new(Cell {
            label,
            state: TracedAsyncRwLock::new(label, State::Live(db)),
            closed: AtomicBool::new(false),
        }))
    }

    /// A reader over the writer's cell.
    pub fn reader(&self) -> Reader<T> {
        Reader(self.0.clone())
    }

    /// Run one consuming mutation to completion, returning the writer.
    ///
    /// Starts once every granted read guard drops, each covering at most one
    /// storage call, since new read guards queue behind it. Dropping the future
    /// loses the database, and later reads park.
    pub async fn mutate<F, Fut, R>(self, mutation: F) -> (Self, R)
    where
        F: FnOnce(T) -> Fut,
        Fut: Future<Output = (T, R)>,
    {
        let mut guard = self.0.state.write().await;
        let State::Live(db) = std::mem::replace(&mut *guard, State::Gone) else {
            unreachable!("a writer only exists while its cell is live")
        };
        let (db, result) = mutation(db).await;
        *guard = State::Live(db);
        drop(guard);
        (self, result)
    }
}

/// A cloneable read handle over the database behind a cell.
///
/// The lock is fair and write-preferring. Once a mutation waits, new read guards queue behind
/// it, and guards already granted finish first, so a mutation is never starved. Hold a guard
/// for one storage call only, never across an application await. Never wait for a second guard,
/// even on a different database, while holding one. The lock is not reentrant, and two tasks
/// doing that deadlock once mutations wait on both databases.
pub struct Reader<T>(Arc<Cell<T>>);

impl<T> Clone for Reader<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Reader<T> {
    /// Acquire a read guard for one storage call (see [`Reader`] for the lock rules).
    ///
    /// The guard proves the database is present for that call, not that the caller's batch is
    /// still current (see [`commonware_storage::qmdb::Error::StaleRead`]). Parks forever once
    /// the writer is gone or a mutation was interrupted.
    pub async fn read(&self) -> ReadGuard<'_, T> {
        self.0.read().await
    }
}

/// Shared access to the database behind a cell.
///
/// Must cover exactly one storage call, never an application await, so a waiting mutation is
/// delayed by at most one call. A merkleize counts as one call and holds its guard for the whole
/// merkleization.
pub struct ReadGuard<'a, T>(AsyncRwLockReadGuard<'a, T>);

impl<T> Deref for ReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use commonware_runtime::{Clock, Runner as _, Spawner as _, Supervisor as _, deterministic};
    use commonware_utils::channel::oneshot;
    use futures::FutureExt as _;
    use std::{sync::atomic::AtomicUsize, time::Duration};

    /// Split `db` into its unique [`Writer`] and a cloneable [`Reader`].
    pub(crate) fn split<T>(db: T) -> (Writer<T>, Reader<T>) {
        let writer = Writer::new("database_cell", db);
        let reader = writer.reader();
        (writer, reader)
    }

    /// A waiting mutation cannot be starved by a stream of overlapping reads,
    /// and no read ever observes taken-out state.
    #[test]
    fn mutation_is_not_starved_by_read_storm() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let (writer, reader) = split(0u64);

            let mut workers = Vec::new();
            for (worker, offset) in [("r0", 0), ("r1", 1), ("r2", 2), ("r3", 3)] {
                let reader = reader.clone();
                workers.push(context.child(worker).spawn(move |ctx| async move {
                    ctx.sleep(Duration::from_micros(offset * 250)).await;
                    loop {
                        // Hold each guard across an await, so some guard is
                        // always granted while the mutation waits.
                        let guard = reader.read().await;
                        assert!(*guard == 0 || *guard == 1);
                        if *guard == 1 {
                            return;
                        }
                        ctx.sleep(Duration::from_millis(1)).await;
                        drop(guard);
                    }
                }));
            }

            context.sleep(Duration::from_millis(5)).await;
            let (_writer, ()) = writer
                .mutate(|db| async move {
                    assert_eq!(db, 0);
                    (db + 1, ())
                })
                .await;

            for worker in workers {
                worker.await.expect("worker should observe the mutation");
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
            let read = reader.read();
            futures::pin_mut!(read);
            assert!(
                read.as_mut().now_or_never().is_none(),
                "a read must wait while a mutation holds the cell",
            );

            release_tx.send(()).expect("mutation is waiting");
            let _writer = mutation_task.await.expect("mutation completes");
            assert_eq!(*read.await, 1, "the read sees the mutated state");
        });
    }

    /// Dropping the writer closes the cell, and later reads park.
    #[test]
    fn dropped_writer_parks_readers() {
        deterministic::Runner::default().start(|_context| async move {
            let (writer, reader) = split(0u64);
            assert_eq!(*reader.read().await, 0);
            drop(writer);

            let read = reader.read();
            futures::pin_mut!(read);
            assert!(
                read.as_mut().now_or_never().is_none(),
                "a read after the writer drops must park, not serve frozen state",
            );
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
    fn dropped_writer_reclaims_database() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            drop(writer);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            drop(reader);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        });
    }

    /// A guard held when the writer drops leaves the database to the
    /// remaining readers, which drop it last.
    #[test]
    fn guard_held_at_writer_drop_defers_reclaim_to_readers() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let second = reader.clone();
            let guard = reader.read().await;
            drop(writer);
            drop(guard);

            // The database is still in the cell, but the closed writer parks later reads.
            {
                let read = second.read();
                futures::pin_mut!(read);
                assert!(
                    read.as_mut().now_or_never().is_none(),
                    "a read after the writer drops must park, not serve frozen state",
                );
            }

            drop(reader);
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            drop(second);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        });
    }

    /// Dropping a mutation still queued behind a read guard closes the cell without taking the
    /// database, frees the lock once the guard drops, and parks later reads.
    #[test]
    fn queued_mutation_dropped_closes_cell() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let second = reader.clone();
            let guard = reader.read().await;

            let mut mutation = Box::pin(writer.mutate(|db| async move { (db, ()) }));
            assert!(
                mutation.as_mut().now_or_never().is_none(),
                "the mutation queues behind the guard"
            );
            drop(mutation);
            drop(guard);
            assert!(
                second.0.state.try_write().is_some(),
                "the dropped mutation must not hold the lock"
            );
            {
                let read = second.read();
                futures::pin_mut!(read);
                assert!(
                    read.as_mut().now_or_never().is_none(),
                    "a read after the writer drops must park, not serve frozen state",
                );
            }

            drop(reader);
            assert_eq!(
                drops.load(Ordering::SeqCst),
                0,
                "the database stays in the cell"
            );
            drop(second);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        });
    }

    /// A read queued behind a mutation that is dropped mid-flight parks, and the database is
    /// dropped with the mutation.
    #[test]
    fn interrupted_mutation_parks_queued_reader() {
        deterministic::Runner::default().start(|_context| async move {
            let drops = Arc::new(AtomicUsize::new(0));
            let (writer, reader) = split(DropCounter(drops.clone()));
            let (started_tx, started) = oneshot::channel::<()>();

            let mut mutation = Box::pin(writer.mutate(|db| async move {
                let _ = started_tx.send(());
                future::pending::<()>().await;
                (db, ())
            }));
            assert!(mutation.as_mut().now_or_never().is_none());
            started.await.expect("mutation must reach its closure");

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
            assert!(
                read.as_mut().now_or_never().is_none(),
                "the queued read must park, not observe a gap",
            );
        });
    }

    /// Dropping a mutation mid-flight loses the database, and later reads park.
    #[test]
    fn interrupted_mutation_parks_readers() {
        deterministic::Runner::default().start(|_context| async move {
            let (writer, reader) = split(0u64);
            let (started_tx, started) = oneshot::channel::<()>();

            let mut mutation = Box::pin(writer.mutate(|db| async move {
                let _ = started_tx.send(());
                future::pending::<()>().await;
                (db, ())
            }));
            assert!(
                mutation.as_mut().now_or_never().is_none(),
                "mutation must park mid-flight",
            );
            started.await.expect("mutation must reach its closure");
            drop(mutation);

            let read = reader.read();
            futures::pin_mut!(read);
            assert!(
                read.as_mut().now_or_never().is_none(),
                "a read after an interrupted mutation must park, not observe a gap",
            );
        });
    }
}

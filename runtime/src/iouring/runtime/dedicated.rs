//! Dedicated workers and their launch gate.
//!
//! Each dedicated task runs as the root of its dedicated worker, a solo
//! [`Worker`] with an io_uring ring of its own, on a thread named
//! `iou-dedicated`, through [`Launch::run`].
//!
//! [`Gate`] counts every live dedicated task from before its factory runs
//! until its cleanup and failure publication finish, so shutdown waits for
//! each of them. A spawn whose factory returns after [`Gate::close`] is
//! refused by [`launch`] without starting a thread and dropped unpolled on its
//! caller.

use super::{Launch, Worker, blocking};
use crate::iouring::{engine::park::Parker, panics::Panics, sched::local::Role};
use commonware_utils::sync::{Condvar, Mutex, MutexGuard};
use std::{sync::Arc, thread};

/// Registration and cleanup barrier for dedicated tasks.
#[derive(Default)]
pub(super) struct Gate {
    /// Closure flag and live dedicated-task count, protected by one lock.
    state: Mutex<State>,
    /// Notify shutdown when the last live dedicated task finishes cleanup.
    done: Condvar,
}

/// Dedicated-task registration state that shutdown waits on.
#[derive(Default)]
pub(super) struct State {
    /// Whether shutdown has stopped accepting dedicated tasks.
    pub(super) closed: bool,
    /// Live [`Reservation`]s, one per reserved dedicated task whose factory,
    /// execution, or cleanup has not finished.
    pub(super) live: usize,
}

impl Gate {
    /// Reserve a dedicated task before its factory runs, unless the gate has
    /// closed.
    pub(super) fn reserve(self: &Arc<Self>) -> Option<Reservation> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }

        // Closing the gate under this same lock cannot miss an accepted
        // reservation.
        state.live += 1;
        Some(Reservation(self.clone()))
    }

    /// Commit a reserved dedicated launch unless the gate has closed.
    fn commit(&self) -> bool {
        !self.state.lock().closed
    }

    /// Stop accepting dedicated tasks while retaining every existing
    /// reservation, and refuse launches whose factories return afterwards.
    pub(super) fn close(&self) {
        self.state.lock().closed = true;
    }

    /// Wake the runner for a close queued during shutdown. Taking the gate
    /// lock orders this notification after the runner's last queue check.
    pub(super) fn notify_close(&self) {
        let _state = self.state.lock();
        self.done.notify_one();
    }

    /// Wait until every reserved dedicated task has finished its cleanup. Call
    /// after [`Self::close`] so no new reservation can extend the count.
    pub(super) fn wait(&self, blocking: &blocking::Pool) {
        let mut state = self.state.lock();
        while state.live > 0 {
            // A reserved factory can be waiting for a file's directory hold.
            if let Some(close) = blocking.take_close() {
                MutexGuard::unlocked(&mut state, || Panics::contain(|| close(Ok(()))));
                continue;
            }

            #[cfg(test)]
            super::tests::before_reservation_wait();

            self.done.wait(&mut state);
        }
    }
}

/// Count a reserved dedicated task until its cleanup finishes.
///
/// Retains only [`Gate`], allowing Shared and its storage hold to be released
/// before the count reaches zero.
pub(super) struct Reservation(
    /// Gate whose live count includes this reservation.
    Arc<Gate>,
);

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.live -= 1;
        if state.live == 0 {
            self.0.done.notify_all();
        }
        drop(state);

        #[cfg(test)]
        super::tests::after_release(&*self.0);
    }
}

/// Transfer a reserved dedicated task and its cleanup to a new `iou-dedicated`
/// thread. Returns `Err(launch)` without starting a thread if the dedicated
/// gate has closed, so the caller can abort its subtree and destroy it
/// unpolled. Panics in the caller if the thread cannot be created.
pub(super) fn launch(launch: Launch<Reservation>) -> Result<(), Launch<Reservation>> {
    if !launch.shared.dedicated.commit() {
        return Err(launch);
    }

    #[cfg(test)]
    let launch = tests::before_dedicated_launch(launch);

    thread::Builder::new()
        .name("iou-dedicated".into())
        .stack_size(launch.shared.cfg.thread_stack_size)
        .spawn(move || {
            launch.run(|shared, task| {
                let parker = Parker::new();
                let (mut worker, output) =
                    Worker::run(shared.clone(), Role::Solo, parker, None, || task, None)?;

                worker.cleanup();
                worker.result(output)
            });
        })
        .expect("failed to spawn thread");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Gate, State};
    use crate::{
        Blob as _, ReadOptions, Runner as _, Storage as _, WriteOptions,
        iouring::runtime::{tests::*, *},
        utils::extract_panic_message,
    };
    use commonware_utils::{channel::oneshot, sync::MutexGuard};
    use futures::{FutureExt, future::pending};
    use std::{
        fs::{self, File},
        ptr,
        sync::atomic::AtomicUsize,
        thread,
    };

    impl Gate {
        /// Access the locked gate for white-box tests.
        pub fn state(&self) -> MutexGuard<'_, State> {
            self.state.lock()
        }
    }

    /// Model a rejected thread destroying `launch` before reporting launch
    /// failure.
    pub(super) fn before_dedicated_launch(
        launch: Launch<dedicated::Reservation>,
    ) -> Launch<dedicated::Reservation> {
        if take_worker_fault(ptr::from_ref(&*launch.shared.dedicated).cast(), |fault| {
            matches!(fault, WorkerFault::Launch)
        })
        .is_some()
        {
            // Dispose before raising the injected panic so a destructor can
            // itself panic without causing a second panic during unwinding.
            drop(launch);
            panic!("failed to spawn thread: injected worker launch failure");
        }

        launch
    }

    /// A reservation taken before [`Gate::close`] stays counted after it, and
    /// [`Gate::wait`] blocks until that reservation is dropped.
    #[test]
    fn test_dedicated_reservation_before_close_remains_counted_until_release() {
        // The holder thread keeps its reservation until the test releases it.
        let gate = Arc::new(dedicated::Gate::default());
        let holder_gate = gate.clone();
        let (reserved, reserving) = mpsc::channel();
        let (release, released) = mpsc::channel();

        let holder = thread::spawn(move || {
            let reservation = holder_gate.reserve().unwrap();
            reserved.send(()).unwrap();
            released.recv_timeout(TEST_TIMEOUT).unwrap();
            drop(reservation);
        });

        // Close only after the holder thread owns a reservation. Closure
        // refuses new reservations and keeps counting this one.
        reserving.recv_timeout(TEST_TIMEOUT).unwrap();
        gate.close();
        assert_eq!(gate.state().live, 1);
        assert!(gate.reserve().is_none());

        // The waiter signals once it blocks in the gate wait.
        let waiting_gate = gate.clone();
        let (finished, completion) = mpsc::channel();
        let (waiter, waiting) = spawn_waiter(move || {
            waiting_gate.wait(&blocking::Pool::default());
            assert_eq!(waiting_gate.state().live, 0);
            finished.send(()).unwrap();
        });

        waiting
            .recv_timeout(TEST_TIMEOUT)
            .expect("the dedicated gate must wait for the reservation");

        // Releasing the last reservation permits the gate wait to finish.
        release.send(()).unwrap();
        completion.recv_timeout(TEST_TIMEOUT).unwrap();
        holder.join().unwrap();
        waiter.join().unwrap();

        assert_eq!(gate.state().live, 0);
    }

    /// A reservation attempted after [`Gate::close`] is refused without
    /// changing the live count, so [`Gate::wait`] returns at once.
    #[test]
    fn test_dedicated_closure_before_reservation_refuses_without_counting() {
        let gate = Arc::new(dedicated::Gate::default());
        gate.close();

        // Reserve from another thread, as a spawning caller would.
        let holder_gate = gate.clone();
        thread::spawn(move || assert!(holder_gate.reserve().is_none()))
            .join()
            .unwrap();

        // Nothing was counted, so the wait cannot block.
        assert_eq!(gate.state().live, 0);
        gate.wait(&blocking::Pool::default());
    }

    /// A dedicated factory can be waiting for a hold released by a close
    /// queued after the runner has started waiting for the factory.
    #[test]
    fn test_close_wakes_dedicated_reservation_wait() {
        let waiter = Runner::new(config()).start(|context| async move {
            let reservation = context.shared.dedicated.reserve().unwrap();
            let waiting = arm_waiter();

            thread::spawn(move || {
                // Enqueue only after the runner is waiting on our reservation.
                // The close must wake that wait before the factory can finish.
                waiting.recv_timeout(TEST_TIMEOUT).unwrap();

                let (send, receive) = mpsc::channel();
                context.shared.retire(move || {
                    let _ = send.send(());
                });

                // Release the reservation on timeout too, so the runner can
                // return and report a missed wake.
                let result = receive.recv_timeout(TEST_TIMEOUT);
                drop(reservation);

                result.unwrap();
            })
        });

        waiter.join().unwrap();
    }

    /// A dedicated spawn whose factory returns after the gate closes but before
    /// the runner aborts the tree is refused without creating a thread. Its
    /// future is destroyed unpolled on the caller while its reservation is
    /// still counted, with and without panic catching and a panicking
    /// destructor.
    ///
    /// [`refuse_launch`] holds the factory until closure and arms an injected
    /// launch failure, so an attempted thread creation would panic.
    #[test]
    fn test_dedicated_launch_refused_between_close_and_abort() {
        for catch in [false, true] {
            for panic_on_drop in [false, true] {
                Runner::new(config().with_catch_panics(catch))
                    .start(|context| async move {
                        let gate = context.shared.dedicated.clone();
                        refuse_launch(
                            context.child("refused").dedicated(),
                            context.child("sibling"),
                            panic_on_drop,
                            Some(FaultKey::Dedicated(Arc::downgrade(&gate))),
                            // The gate is closed and counts the refused task
                            // only while its reservation is held.
                            move |reserved| {
                                let state = gate.state();
                                assert!(state.closed);
                                assert_eq!(state.live, reserved);
                            },
                        )
                        .await
                    })
                    .check();
            }
        }
    }

    /// A failed dedicated thread creation panics in the spawning task. With
    /// panic catching, only that task exits and the runner keeps running other
    /// tasks, whether the caller is a shared or a dedicated task.
    #[test]
    fn test_creation_failure_in_caught_task_leaves_runner_usable() {
        for dedicated in [false, true] {
            Runner::new(config().with_catch_panics(true)).start(|context| async move {
                let caller = context.child("launch_caller");
                let caller = if dedicated {
                    caller.dedicated()
                } else {
                    caller
                };

                let result = caller
                    .spawn(|context| async move {
                        // The next dedicated thread creation fails.
                        let _fault = inject_worker_fault(
                            FaultKey::Dedicated(Arc::downgrade(&context.shared.dedicated)),
                            WorkerFault::Launch,
                        );
                        context
                            .child("failed_launch")
                            .dedicated()
                            .spawn(|_| async {})
                            .await
                            .unwrap();
                    })
                    .await;

                // The caller exited with the panic, and a new task still runs.
                assert!(matches!(result, Err(Error::Exited)));
                assert_eq!(
                    context
                        .child("survivor")
                        .spawn(|_| async { 7 })
                        .await
                        .unwrap(),
                    7
                );
            });
        }
    }

    /// A dedicated worker whose ring initialization fails destroys its unpolled
    /// future once, with its reservation still counted, and fails the runner
    /// with the startup error even when that destructor panics.
    #[test]
    fn test_startup_failure_survives_rejected_payload_destructor_panic() {
        let drops = Arc::new(AtomicUsize::new(0));
        let observed = drops.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            Runner::new(config().with_catch_panics(false)).start(|context| async move {
                // The payload panics when destroyed and checks that its
                // reservation is still counted.
                let payload = RejectedPayload {
                    owner: ReservationOwner::Dedicated(context.shared.dedicated.clone()),
                    drops,
                    panic_on_drop: true,
                };

                // The new dedicated worker fails before creating its ring.
                let _fault = inject_worker_fault(
                    FaultKey::Shared(Arc::downgrade(&context.shared)),
                    WorkerFault::Startup,
                );
                drop(
                    context
                        .child("failed_launch")
                        .dedicated()
                        .spawn(move |_| payload),
                );
                pending::<()>().await;
            });
        }));

        // The startup error, not the destructor's panic, fails the runner, and
        // the payload was destroyed exactly once.
        let panic = result.expect_err("native startup failure must fail the runner");
        assert!(
            extract_panic_message(&*panic)
                .contains("injected native worker initialization failure")
        );
        assert_eq!(observed.load(Ordering::SeqCst), 1);
    }

    /// Shutdown closes the dedicated gate and aborts a pending dedicated task,
    /// then waits for that task's destruction to finish before the runner
    /// returns.
    ///
    /// The task's future holds a destructor that blocks until the test releases
    /// it, so the test can observe the gate while shutdown waits.
    #[test]
    fn test_shutdown_waits_for_dedicated_task_destruction() {
        /// Hold task disposal open until the test inspects the shutdown wait.
        struct HeldDestructor {
            /// Tell the test that destruction has begun.
            entered: mpsc::Sender<()>,
            /// Keep the worker active until the test permits destruction to
            /// finish.
            release: mpsc::Receiver<()>,
        }

        impl Drop for HeldDestructor {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                let _ = self.release.recv_timeout(TEST_TIMEOUT);
            }
        }

        // The runner hands the test its dedicated gate.
        let (metadata, received) = mpsc::channel();
        let (entered, entering) = mpsc::channel();
        let (release, released) = mpsc::channel();

        // The root returns once the dedicated task is running, which starts
        // shutdown while the task is pending.
        let (runner, waiting) = spawn_waiter(move || {
            Runner::new(config()).start(|context| async move {
                metadata.send(context.shared.dedicated.clone()).unwrap();

                let (started, starting) = oneshot::channel();
                context
                    .child("cancelled_worker")
                    .dedicated()
                    .spawn(move |_| async move {
                        let _payload = HeldDestructor {
                            entered,
                            release: released,
                        };
                        started.send(()).unwrap();
                        pending::<()>().await;
                    });

                starting.await.unwrap();
            });
        });

        // Destruction has started, but shutdown still waits for this dedicated
        // task's reservation.
        let gate = received.recv_timeout(TEST_TIMEOUT).unwrap();
        entering.recv_timeout(TEST_TIMEOUT).unwrap();
        assert!(gate.state().closed);
        assert_eq!(gate.state().live, 1);
        waiting
            .recv_timeout(TEST_TIMEOUT)
            .expect("shutdown must wait for the reservation");

        // Finishing destruction releases the reservation and lets the runner
        // return.
        release.send(()).unwrap();
        runner.join().unwrap();

        assert_eq!(gate.state().live, 0);
    }

    /// Close job admission separately from task cancellation so the
    /// dedicated worker can drive its own ring through both reads.
    #[test]
    fn test_dedicated_storage_after_pool_close() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        Runner::new(cfg).start(|context| async move {
            let (blob, _) = context.open("partition", b"blob").await.unwrap();
            context
                .child("reader")
                .dedicated()
                .spawn(move |context| async move {
                    context.shared.blocking.close();
                    assert!(matches!(
                        context.open("partition", b"late").await,
                        Err(Error::Closed)
                    ));
                    assert!(matches!(
                        context.scan("partition").await,
                        Err(Error::Closed)
                    ));
                    assert!(matches!(
                        context.remove("partition", Some(b"blob")).await,
                        Err(Error::Closed)
                    ));

                    blob.write_at(0, b"ring", WriteOptions::default())
                        .await
                        .unwrap();
                    blob.sync().await.unwrap();
                    for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                        let read = blob.read_at(0, 4, options).await.unwrap();
                        assert_eq!(read.coalesce().as_ref(), b"ring");
                    }
                })
                .await
                .unwrap();
        });

        fs::remove_dir_all(directory).unwrap();
    }

    /// A dedicated worker releases its storage lock, finishes its durable
    /// writes, and drops its Shared reference before it releases its gate
    /// reservation, so shutdown never returns with storage still held.
    #[test]
    fn test_dedicated_worker_releases_storage_and_durable_io_before_its_reservation() {
        let cfg = config();
        let directory = cfg.storage_directory().clone();
        let (released, after_release) = mpsc::channel();
        let (finish, finished) = mpsc::channel();

        let (shared, gate, _fault) = Runner::new(cfg).start(|context| async move {
            let shared = Arc::downgrade(&context.shared);
            let gate = context.shared.dedicated.clone();
            let fault = inject_worker_fault(
                FaultKey::Dedicated(Arc::downgrade(&gate)),
                WorkerFault::AfterRelease(Box::new(move || {
                    // Keep the dropping reservation and the thread's locals
                    // alive after the live count reaches zero, so their
                    // destruction cannot hide a retained Shared reference.
                    let _ = released.send(());
                    let _ = finished.recv_timeout(TEST_TIMEOUT);
                })),
            );

            context
                .child("durable_worker")
                .dedicated()
                .spawn(move |context| async move {
                    let (blob, _) = context.open("partition", b"retained").await.unwrap();

                    // Drop the write after registration so shutdown must finish
                    // its durable I/O without an observer.
                    let write = blob.write_at(0, b"durable", WriteOptions::SYNC);
                    assert!(write.now_or_never().is_none());
                    drop(blob);
                })
                .await
                .unwrap();

            (shared, gate, fault)
        });

        // The live count reached zero while the thread's locals are
        // deliberately held alive.
        after_release.recv_timeout(TEST_TIMEOUT).unwrap();
        assert_eq!(gate.state().live, 0);
        assert!(shared.upgrade().is_none());

        // Runtime cleanup must already have released both the lock and durable
        // I/O.
        let contender = File::options()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();
        contender
            .try_lock()
            .expect("runtime cleanup must release storage before the reservation is released");

        let bytes = fs::read(
            directory
                .join("partition")
                .join(commonware_formatting::hex(b"retained")),
        )
        .unwrap();
        assert!(bytes.ends_with(b"durable"));

        // Let the held thread finish before removing the directory.
        finish.send(()).unwrap();
        drop(contender);
        fs::remove_dir_all(directory).unwrap();
    }
}

//! Task execution and I/O on Linux io_uring.
//!
//! [`Runner`] polls ordinary tasks and drives their I/O on a pool of
//! [`Config::with_worker_threads`] workers, two by default, each with its own
//! io_uring ring. The first worker runs on the calling thread and also polls
//! the root.
//!
//! A task woken while idle is first queued on the pool worker that woke it,
//! and one woken during its poll is first requeued on its poller. Tasks
//! spawned or woken from outside the pool, and tasks spawned on a worker with
//! other work queued when the pool has more than one worker, go to the global
//! queue that any worker takes from.
//!
//! Each worker has a bounded run queue. A push into a full run queue sends its
//! newest half and the new task to the global queue, or only the new task
//! while another worker is stealing from it. Before parking, a worker with
//! nothing to run can steal half of another worker's queued tasks, rounded
//! down, so a task queued alone behind a long poll waits for it.
//!
//! Each dedicated task runs as the root of a dedicated worker, on a thread with
//! an io_uring ring of its own. Blocking tasks run on up to
//! [`Config::with_max_blocking_threads`] blocking threads, one task at a time
//! on each. The runner starts [`Config::with_min_blocking_threads`] of them,
//! none by default, and keeps that many while idle. Any others exit once they
//! have waited idle for [`Config::with_blocking_keep_alive`], 10 seconds by
//! default. Blocking tasks beyond the limit wait for a thread to finish its
//! task, and blocking threads take them in the order their spawns queue them,
//! once their task factories have returned. Thread-local values on a blocking
//! thread outlive its tasks, and their destructors run when the thread exits.
//! Ordinary descendants of dedicated and blocking tasks execute on the pool.
//! Task factories run synchronously on the thread that calls
//! [`crate::Spawner::spawn`].
//!
//! Blocking threads have no io_uring ring, so the kernel's io_uring resources
//! do not grow with blocking concurrency. The runner starts one blocking I/O
//! worker with its pool, a thread with a ring of its own outside the blocking
//! thread limit, which performs the ring-backed I/O of every blocking task
//! until the runner shuts down. Uncontended single directory operations,
//! binds and accepts that find a connection waiting run synchronously on
//! the blocking thread itself. Like a pool worker's failure, a
//! failure of the blocking I/O worker fails the runner, and so does a panic in
//! a waker or buffer destructor that it runs for a blocking task's I/O.
//!
//! Ring-backed I/O in a blocking task is slower than in an ordinary or
//! dedicated task, since each operation crosses to the blocking I/O worker's
//! thread (see [`Config`]).
//!
//! Sockets, blobs, and pending I/O and sleep futures can move between workers.
//! Registrations stay on their original worker without keeping it alive. If it
//! closes, pending I/O futures return errors, and pending sleeps whose deadline
//! has not passed panic when polled. The worker of a dedicated task closes when
//! the task ends. The I/O and sleeps a blocking task registered close when the
//! task ends, even when its thread then runs another blocking task.
//! [`crate::Blob::start_sync`] handles can be awaited on another thread, even
//! after the original runner shuts down.
//!
//! # Ownership
//!
//! Workers own request and result progress. Each worker's sleep registrations
//! live in its timers, which any thread can reach to poll or drop a sleep,
//! and which a busy peer may expire while the owner is stalled. Each
//! ordinary task has at most one runnable, which a queue or poller owns, and
//! at most one poll of that task runs at a time. A queued task can move
//! through overflow or stealing, and each run queue synchronizes its owner
//! with the workers that steal from it. Each open serializes its syncs and
//! durable writes across workers until their results are recorded. Forwarded
//! results, mailboxes, timers, the global queue, the task set, task
//! handles, supervision, and metrics are also synchronized across threads.
//!
//! # Storage
//!
//! Workers with a ring, including dedicated workers, submit namespace
//! operations, predecessor flushes, direct opens and descriptor closes to
//! the blocking pool. Blocking tasks can run uncontended calls inline.
//! Directory operations take turns in submission order within each partition.
//! A wait continues independently of its caller. Removal can return after
//! the directory sync, before reclamation. When all blocking task slots are
//! occupied, storage can use one more ringless thread (see
//! [Config::with_max_blocking_threads]).
//!
//! A nonempty removal batch reserves all its partitions before returning.
//! Batches always run on the originating runtime's pool. They make progress
//! even when their handles are dropped. Shutdown abandons turn and dependency
//! waits with [crate::Error::Closed] and drains admitted jobs, including
//! closes triggered by retiring the last I/O requests.
//!
//! An escaped context retains the directory hold. An uncontended single
//! operation can still run on the calling thread or its pool. Waiting for
//! a turn or submitting a batch requires the originating runner to be live.
//! A cold uncached read stays with the worker that began opening its direct
//! descriptor, even if the next poll occurs elsewhere.
//!
//! Failures while synchronizing blob contents, including during
//! [SYNC](crate::WriteOptions::SYNC) writes, are retained across opens of the
//! blob, even after every handle is dropped. Creation failures are retained
//! when the header is complete. Removing or recreating the blob clears its
//! retained error. A new runtime instance starts without the error record and
//! still requires normal storage recovery.
//!
//! # Requirements and Progress
//!
//! The runtime requires Linux 7.0 or newer. Each ring uses single-issuer mode
//! with deferred task work and rewinds its submission queue on every enter.
//! Task polls must return so their worker can service I/O and deadlines. I/O
//! stays registered on the worker that first polled it, or on the blocking I/O
//! worker for a blocking task, so a poll that blocks one worker also delays its
//! results for tasks that have moved elsewhere. The blocking I/O worker polls
//! no task, so a blocking task's I/O is not held up this way. It runs the
//! wakers and buffer destructors of every blocking task's I/O, though, so a
//! waker or destructor that blocks delays the I/O of all blocking tasks. Sleeps
//! stay registered on the worker that first polled them too, but a busy pool
//! peer expires a blocked pool worker's sleeps once they are about a
//! millisecond overdue. No peer expires the sleeps of a dedicated or blocking
//! worker, and while every other pool worker is parked, none expires a
//! pool worker's either.
//!
//! # I/O in Flight
//!
//! Open workers never refuse I/O or limit how much network I/O is in flight,
//! except that a blocking task's I/O fails at once after the blocking I/O
//! worker has failed, with its operation's error. A network request is
//! submitted to the kernel as soon as its worker's submission queue has room
//! and waits there for its socket, so a receive waiting on its peer cannot hold
//! back the send that answers it. A network request whose deadline passes, and
//! a network request or read whose worker closes, or whose future is dropped on
//! that worker, before staging, end without reaching the kernel. A drop on
//! another thread, including any drop of a blocking task's I/O, takes effect
//! once the worker receives it, so the request may reach the kernel first,
//! unless the blocking I/O worker had not admitted it yet. Each worker with a
//! ring keeps at most [`Config::with_storage_queue_depth`] storage requests in
//! flight, and further ones wait on the worker in order.
//! [`Config::with_ring_size`] only bounds how many requests one submission
//! passes to the kernel. Completions that do not fit in the completion queue
//! wait in the kernel. A completion the kernel drops fails its worker, and the
//! process aborts, since cleanup cannot retire the requests still in flight.
//!
//! # Shutdown
//!
//! On shutdown, the runner refuses new tasks, including dedicated and blocking
//! spawns whose factories return after shutdown begins, and the I/O of pool
//! tasks, aborts supervised tasks, and drains registered I/O before returning.
//! Running dedicated and blocking tasks can still register ring I/O until
//! they end. Once the blocking pool closes, a dedicated task gets
//! [`crate::Error::Closed`] for new opens, scans, removals and reopen flushes.
//! A first uncached read on that task falls back to buffered I/O if it cannot
//! submit the direct open. Blocking tasks can still run uncontended foreground
//! storage operations inline.
//!
//! Registered storage writes, syncs, and resizes run to completion
//! even if dropped while queued. Dropping a pending read or network operation
//! or closing its worker requests cancellation.
//!
//! Shutdown waits for all workers to finish runtime cleanup and failure
//! publication, including the blocking I/O worker, with no timeout. The runner
//! stops the blocking I/O worker only once every dedicated and blocking task
//! has finished and every blocking thread has exited, and the worker finishes
//! the writes, syncs, and resizes that blocking tasks registered before it
//! exits. A blocking I/O worker that fails stops earlier, once it has finished
//! those it holds. No pool worker closes its mailbox or io_uring ring until
//! every pool task's future has been dropped, though dedicated and blocking
//! tasks may still run and find a pool worker closed. Native thread-local
//! destructors may run after the runner returns.
//!
//! # Examples
//!
//! ```no_run
//! use commonware_runtime::{Runner as _, Spawner, Supervisor, iouring};
//!
//! iouring::Runner::default().start(|context| async move {
//!     let child = context.child("worker").spawn(|_| async { 42 });
//!     assert_eq!(child.await.unwrap(), 42);
//! });
//! ```

pub(crate) mod engine;
pub(crate) mod operation;
mod panics;
mod runtime;
mod sched;
mod slab;
mod spinner;
mod wheel;

pub use runtime::{Config, Context, Runner};
pub(crate) use runtime::{
    Shared as Runtime,
    blocking::{offload, storage_pool},
};
pub use spinner::Config as SpinnerConfig;

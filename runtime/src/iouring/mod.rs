//! Task execution and I/O on Linux io_uring.
//!
//! [`Runner`] polls ordinary tasks and drives their I/O on a pool of
//! [`Config::with_worker_threads`] workers, two by default, each with its own
//! io_uring ring. The first worker runs on the calling thread and also polls
//! the root.
//!
//! A task woken while idle is first queued on the pool worker that woke it,
//! and one woken during its poll is first requeued on its poller. Tasks
//! spawned or woken from outside the pool go to the global queue that any
//! worker takes from. When the pool has more than one worker, so do tasks
//! spawned on a worker with other work queued, and every spawn of a poll after
//! its first. While that queue looks empty, a later spawn, normally the
//! second, also moves a task still queued alone on its worker there, normally
//! the first, if another worker could steal it, and the pair wakes up to two
//! parked workers.
//!
//! Each worker has a bounded run queue. A push into a full run queue sends its
//! newest half and the new task to the global queue, or only the new task while
//! another worker is stealing from it. Before parking, a worker can steal half
//! of another worker's queued tasks, rounded down. It takes a task queued alone
//! only if a spawn queued it there, or a wake from the poll of another task or
//! of the root. Such a wake also tries to wake a parked worker, so the woken
//! task can run while the waking poll continues. A lone spawn wakes no worker,
//! so only one that is already looking for work steals it.
//!
//! A poll should not hold its worker with long CPU work, which belongs on a
//! strategy that offloads it, through
//! [`Strategy::spawn`](commonware_parallel::Strategy::spawn), or on a
//! dedicated task ([`crate::Spawner::dedicated`]), awaiting its result.
//! `Strategy::spawn` can run the work inline instead, as `Sequential` and a
//! single-threaded Rayon pool do. A task queued alone can still wait behind a
//! longer poll when no other worker may steal it. That holds for a task woken
//! by a callback, by a task it awaits that returned ready rather than
//! panicked, or by the destruction of a spawned future that returned ready, for
//! one that woke itself, and for one that a steal, a take from the global
//! queue, or an overflow left in the run queue. For example, a worker that
//! steals two tasks can leave the second waiting alone while it polls the
//! first.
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
//! until the runner shuts down. Binds and accepts of queued connections run
//! synchronously on the blocking thread itself. Like a pool worker's failure, a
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
//! Synchronous filesystem calls run on a separate pool of threads without
//! rings. The pool starts with one thread and grows on demand up to
//! [`Config::with_max_storage_threads`] (32 by default). Surplus threads
//! can retire after an idle period of [`Config::with_storage_keep_alive`],
//! 10 seconds by default.
//!
//! Directory operations run in submission order within each partition
//! and can run concurrently across partitions. An uncached read can wait
//! for a direct descriptor before registering its I/O. If the task moves
//! during that wait, the worker that resumes it registers the read.
//!
//! [Removal batches](crate::Storage::start_remove_many) reserve every
//! partition they name before returning a handle. The storage pool runs
//! the batch once it owns every turn. Only an unresolved dependency needs
//! a background task. Shutdown can abandon that wait with [`crate::Error::Closed`]
//! and drains batches already queued in storage, including those waiting
//! only for earlier operations on their partitions.
//!
//! After draining the rings, the runner stops accepting new storage jobs
//! and waits for accepted jobs to finish. A context that outlives the
//! runner gets [`crate::Error::Closed`] on new directory operations. Blobs
//! that outlive it keep one storage thread for their final closes and hold
//! the storage directory until their descriptors close.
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
//! stays on the worker that registered the request, or on the blocking I/O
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
//! The worker checks network deadlines at registration. For queued requests,
//! it rounds each deadline up to a timer tick, so a request can still reach
//! the kernel just after the requested deadline.
//!
//! # Shutdown
//!
//! On shutdown, the runner refuses new tasks, including dedicated and blocking
//! spawns whose factories return after shutdown begins, and the I/O of pool
//! tasks, aborts supervised tasks, and drains registered I/O before returning.
//! Dedicated and blocking tasks still running can register I/O until they end.
//! Except for uncached reads waiting for a direct descriptor, the first poll
//! registers an I/O request with its worker. Registered storage writes, syncs,
//! and resizes run to completion even if their futures are dropped while still
//! queued. For pending reads and network operations, dropping the future or
//! closing the worker requests cancellation.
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
pub(crate) mod slab;
mod spinner;
mod wheel;

pub use runtime::{Config, Context, Runner};
pub use spinner::Config as SpinnerConfig;

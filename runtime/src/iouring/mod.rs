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
//! Dedicated and blocking tasks each receive a supervised thread and io_uring
//! ring. Their ordinary descendants execute on the pool. Task factories run
//! synchronously on the thread that calls [`crate::Spawner::spawn`].
//!
//! Sockets, blobs, and pending I/O and sleep futures can move between workers.
//! Registrations stay on their original worker without keeping it alive. If it
//! closes, pending I/O futures return errors, and pending sleeps whose deadline
//! has not passed panic when polled. [`crate::Blob::start_sync`] handles can be
//! awaited on another thread, even after the original runner shuts down.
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
//! Failures while synchronizing blob contents, including during
//! [SYNC](crate::WriteOptions::SYNC) writes, are retained across opens of the
//! blob, even after every handle is dropped. Creation failures are retained
//! when the header is complete. Removing or recreating the blob clears its
//! retained error. A new runtime instance starts without the error record and
//! still requires normal storage recovery.
//!
//! # Requirements and Progress
//!
//! The runtime requires Linux 7.0 or newer. Each worker's ring uses
//! single-issuer mode with deferred task work and rewinds its submission queue
//! on every enter. Task polls must return so their worker can service I/O and
//! deadlines. I/O stays registered on the worker that first polled it, so a
//! poll that blocks one worker also delays its results for tasks that have
//! moved elsewhere. Sleeps stay registered there too, but a busy pool peer
//! expires a blocked pool worker's sleeps once they are about a millisecond
//! overdue. No peer expires a dedicated worker's sleeps, and while every other
//! pool worker is parked, none expires a pool worker's either.
//!
//! # I/O in Flight
//!
//! Open workers never refuse I/O or limit how much network I/O is in flight. A
//! network request is submitted to the kernel as soon as its worker's
//! submission queue has room and waits there for its socket, so a receive
//! waiting on its peer cannot hold back the send that answers it. A network
//! request whose deadline passes, and a network request or read whose future is
//! dropped or whose worker closes before staging, end without reaching the
//! kernel. Each worker keeps at most [`Config::with_storage_queue_depth`]
//! storage requests in flight, and further ones wait on the worker in order.
//! [`Config::with_ring_size`] only bounds how many requests one submission
//! passes to the kernel. Completions that do not fit in the completion queue
//! wait in the kernel. A completion the kernel drops fails its worker, and the
//! process aborts, since cleanup cannot retire the requests still in flight.
//!
//! # CPU Affinity
//!
//! By default ([`Affinity::Inherit`]), the runner writes no CPU affinity mask:
//! every runtime thread keeps the mask of the thread that creates it, starting
//! with the thread calling [`crate::Runner::start`].
//!
//! With [`Affinity::CacheDomain`], set through [`Config::with_affinity`], the
//! runner homes each pool worker to one last-level cache domain. At start, it
//! reads the mask of the calling thread and each CPU's last-level cache (its
//! highest-level Data or Unified cache) from sysfs. A domain is usable when
//! that mask allows at least two of its physical cores, counting SMT siblings
//! once. The domain the calling thread runs on comes first, then the domains
//! with the most allowed cores. Workers fill them in index order, each domain
//! taking up to one worker per allowed core, so a pool that fits one domain
//! stays in it and no domain holds more workers than cores while another has
//! room. If the last domain used would hold a single worker, it takes a second
//! one from the domain before it when that domain keeps at least two. Workers
//! beyond all allowed cores go to the usable domains in turn. A worker's mask
//! is every allowed CPU of its domain, never a single CPU, and each worker
//! applies it before it creates its ring. A worker whose mask the kernel
//! refuses takes the calling thread's starting mask instead.
//!
//! Even with [`Affinity::CacheDomain`], the runner writes no mask when the pool
//! has one worker, when fewer than two domains are usable, when an allowed CPU
//! belongs to no domain (for example, because the cache lists of the CPUs of
//! a domain disagree), or when the topology or the calling thread's mask
//! cannot be read.
//!
//! Worker zero runs on the calling thread, so that thread is homed while the
//! runner runs, and the runner restores its starting mask when
//! [`crate::Runner::start`] returns or unwinds. The pool that
//! [`crate::Strategizer::strategy`] builds and the thread of each dedicated or
//! blocking task start with that starting mask, whichever thread creates them.
//! Everything else created inside a task inherits the mask of the thread that
//! creates it, which on a pool worker is its home domain. This includes
//! threads from [`std::thread::spawn`], lazily initialized global pools such as
//! Rayon's, and other async runtimes, and
//! [`std::thread::available_parallelism`] in a pool task reports only the
//! home's CPUs. Create such pools before [`crate::Runner::start`] or from a
//! dedicated task, or use [`crate::Strategizer::strategy`].
//!
//! Opt in when one runner owns the machine or its cpuset and the latency of
//! wakes and offloaded work matters. Runners are not coordinated, in one
//! process or across processes, so two of them can home their workers to the
//! same domain: give each its own cpuset (with taskset or a cgroup) or keep
//! [`Affinity::Inherit`]. A pool that fills a domain also shares its cores with
//! any strategy group that `commonware_parallel` homes there for work
//! offloaded from that domain.
//!
//! A written mask stays a thread's requested affinity, and threads it creates
//! inherit the request. When the cgroup cpuset grows, such a thread does not
//! gain the added CPUs. When the cpuset shrinks, the kernel runs the thread on
//! the CPUs in both the request and the cpuset, and on the whole cpuset only
//! when none are in both. This applies to pool workers, to the calling thread
//! after its mask is restored, and to the threads given the starting mask. The
//! starting mask omits CPUs that were offline at start, so these threads do not
//! use CPUs brought online later. The cache topology is read once per process,
//! when the first runner that homes its workers starts. A CPU that was offline
//! then has no domain, so a later runner whose mask allows it writes no mask.
//!
//! # Shutdown
//!
//! On shutdown, the runner rejects new tasks and I/O, aborts supervised tasks,
//! and drains registered I/O before returning. The first poll registers an I/O
//! request with its worker. Registered storage writes, syncs, and resizes run to
//! completion even if their futures are dropped while still queued. For pending
//! reads and network operations, dropping the future or closing the worker
//! requests cancellation.
//!
//! Shutdown waits for all workers to finish runtime cleanup and failure publication,
//! with no timeout. No pool worker closes its mailbox or io_uring ring until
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
mod placement;
mod runtime;
mod sched;
mod slab;
mod spinner;
mod wheel;

pub use placement::Affinity;
pub use runtime::{Config, Context, Runner};
pub use spinner::Config as SpinnerConfig;

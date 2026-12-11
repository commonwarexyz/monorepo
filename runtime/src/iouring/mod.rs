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
//! its first. The second also moves the first there if it is still queued
//! alone, and the pair wakes up to two parked workers.
//!
//! Each worker has a bounded run queue. A push into a full run queue sends its
//! newest half and the new task to the global queue, or only the new task
//! while another worker is stealing from it. Before parking, a worker can
//! steal half of another worker's queued tasks, rounded down. It takes a task
//! queued alone only if that task was just spawned there, so a woken task
//! queued alone behind a long poll waits for it. A push that sees only one
//! task queued does not wake a parked peer.
//!
//! A task should return from each poll within about 100 us of wall time.
//! Longer CPU work belongs on a strategy that offloads it, through
//! [`Strategy::spawn`](commonware_parallel::Strategy::spawn), or on a
//! dedicated task ([`crate::Spawner::dedicated`]), awaiting its result.
//! `Strategy::spawn` can run the work inline instead, as `Sequential` and a
//! single-threaded Rayon pool do. A task queued behind a longer poll can wait
//! for it, since no worker steals a woken task queued alone.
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
//! # CPU Placement
//!
//! [`Config::with_placement`] chooses where pool workers and the strategies
//! [`crate::Strategizer::strategy`] builds run. With the default,
//! [`Placement::Inherit`], the runner writes no CPU affinity mask: every
//! runtime thread keeps the mask of the thread that creates it, and each
//! strategy places its workers as [`commonware_parallel::Rayon::new`] does,
//! from the mask of the thread that builds it.
//!
//! [`Placement::Auto`] plans the runner's cores when it starts, from the
//! physical cores the calling thread may use, one pool or strategy worker per
//! core. Unless [`Config::with_worker_threads`] sets the worker count, the
//! pool takes the runtime share of the cores, where the share is the part of
//! CPU time the application spends on pool workers. Without a share, it takes
//! half of the cores, rounded up and at least four, or every core when there
//! are fewer. The default strategy parallelism,
//! [`Context::strategy_parallelism`], is the cores the pool leaves, at least
//! one. A cgroup CPU quota below the cores, as
//! [`std::thread::available_parallelism`] reports it, takes their place, and
//! then the plan has no homes. Nor does it when fewer than two last-level
//! cache domains each hold two or more cores the calling thread may use, or
//! when the host topology is unknown. Such a plan homes no worker, and its
//! strategies are one group without a home. The runner still keeps the
//! starting mask: a strategy built on a narrowed thread, and a dedicated or
//! blocking thread spawned from one, take it back.
//!
//! Otherwise each pool worker and strategy group is homed to the allowed CPUs
//! of one domain, and no generated strategy group with a home has fewer than
//! two workers: strategy workers left over beyond the cores, or alone in a
//! domain, form one group without a home. [`Shape::Packed`] puts the workers
//! in the fewest domains that can hold them, preferring among equally few the
//! domains with fewer workers of other runners and then the calling thread's
//! domain, and homes strategy groups on the cores they leave. It suits work
//! that runs mostly on the pool. [`Shape::Cells`] gives every domain workers
//! in proportion to its cores, when each gets at least four, and a strategy
//! group on the cores they leave, so a strategy job can run in the domain of
//! the task that submits it. It suits work that offloads much of its CPU
//! time, with the near-first wakes below. [`Shape::Auto`] packs while some
//! domain can hold every worker and otherwise uses cells.
//!
//! [`Placement::Manual`] takes worker homes and strategy groups as given, at
//! their widths, one worker included, in one domain or without a known
//! topology too. [`crate::Runner::start`] panics when the calling thread's
//! mask cannot be read, a home lies outside it, or the kernel refuses a
//! worker's home, also when worker zero returns to it after starting the
//! others.
//!
//! Every strategy a planned runner builds uses the planned groups under the
//! calling thread's starting mask, whichever thread builds it, and then
//! requests the thread's own mask back, also when the build panics. A pool
//! worker of the runner that the kernel does not let back into its home is
//! handled as a refused home. Another thread logs a warning, and its mask may
//! stay changed. A strategy of the default parallelism gets the planned groups
//! at their widths. Another parallelism scales them, and a scaled group too
//! narrow for two workers is dropped or, last, loses its home. Building a
//! manual strategy panics when the CPUs of a group it builds lie outside the
//! mask the building thread holds, which is the starting mask unless the
//! kernel refuses or narrows it.
//! [`Strategy::spawn`](commonware_parallel::Strategy::spawn) can still run a
//! job inline on the calling worker. The other pool workers and the dedicated
//! and blocking threads start with the starting mask too. A worker whose
//! automatic home the kernel refuses logs a warning, with the mask it runs on
//! instead. Worker zero runs on the calling thread, which gets its mask back
//! when the runner returns.
//!
//! Everything else created inside a pool task inherits its worker's home:
//! threads from [`std::thread::spawn`], lazily initialized global pools such
//! as Rayon's, and other async runtimes, while
//! [`std::thread::available_parallelism`] there reports only the home's CPUs.
//! Create such pools before [`crate::Runner::start`] or from a dedicated task,
//! or use [`crate::Strategizer::strategy`].
//!
//! When the workers' homes lie in two or more domains, each within one, and
//! the host topology is known, a task pushed to the global queue wakes a
//! parked worker homed in the pusher's domain first, unless that worker's word
//! shows an armed blocking wait while the lowest parked worker's does not, a
//! hint that can be stale. A worker's backlog wakes the lowest parked worker,
//! as without homes. Each worker samples its CPU after every blocking wait,
//! and the preference holds only while every worker's last sample lies in its
//! home's domain: a refused home turns it off for good, and a sample outside a
//! worker's home turns it off until that worker's next sample inside.
//!
//! Every planned runner plans all the cores of its starting mask. Runners in
//! one process only order domains by the workers the others planned there,
//! preferring domains with fewer pool workers and then fewer workers in all,
//! counting strategies whether or not they are built. They never shrink each
//! other's plans, so runners that share CPUs should be given disjoint masks
//! or explicit worker counts. Runners in other processes, and runners that
//! inherit their masks, are not seen, so separate processes should be given
//! disjoint cpusets. The host topology is read once per process, and each
//! runner plans from the calling thread's mask when it starts. A written mask
//! stays a thread's requested affinity, and threads it creates inherit the
//! request. When the cgroup cpuset grows, such a thread does not gain the
//! added CPUs. When it shrinks, the kernel runs the thread on the CPUs in both
//! the request and the cpuset, and on the whole cpuset only when none are in
//! both. CPUs brought online later go unused as well, so a runner whose cpuset
//! changes while it runs should use [`Placement::Inherit`].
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

pub use placement::{Placement, Shape};
pub use runtime::{Config, Context, Runner};
pub use spinner::Config as SpinnerConfig;

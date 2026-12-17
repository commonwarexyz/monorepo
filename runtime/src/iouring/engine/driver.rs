//! Worker-local io_uring submission, completion, and deadlines.
//!
//! [`Waiters`] owns each request's descriptors, buffers, progress, and observer.
//! The driver queues only IDs. Durability requests first acquire their open's
//! permit. Eligible requests and partial completions join the ready queue,
//! waiting for SQ space. Detached sync results leave through [`Deferred`].
//!
//! # Operations in Flight
//!
//! The driver accepts every request, and only SQ space delays a network
//! operation, so a blocked receive cannot hold back a send that satisfies it.
//! Every exit, whether completion, local cancellation, expiry, or cleanup,
//! passes through the waiter's single terminal transition. Completions can
//! spill into the kernel's CQ overflow backlog. Service reaps after every SQ
//! flush and flushes at most [`MAX_FLUSHES`] times per turn. A dropped
//! completion fails the worker. Cleanup aborts if kernel-visible resources
//! cannot be retired.
//!
//! Storage requests (reads, writes, syncs and resizes) are the exception: at
//! most the configured storage queue depth of their operations is in flight.
//! They always complete, so this cap cannot block a request that another one
//! depends on. Beyond it, they wait in FIFO order in a storage backlog while
//! network requests keep staging, instead of reaching a device that would
//! retry them on kernel worker threads.
//!
//! # Submission and Cancellation
//!
//! Staging keeps every SQE-referenced resource alive until the operation CQE,
//! including when submission returns a transient error. A successful
//! cancellation posts no CQE of its own (CQE_SKIP_SUCCESS), and a failed one
//! only reports the attempt. Neither can release those resources.
//!
//! Dropping a local or forwarded observer cancels reads and network operations.
//! Queued requests can finish immediately, while in-flight requests need a cancellation
//! SQE and must await their operation CQE. Writes, syncs, and resizes continue through
//! all follow-up SQEs after their observers are dropped.
//!
//! Cancellations stage first. Operations follow in FIFO order within two lanes:
//! storage requests that waited for the storage queue depth stage first while
//! it has room, then the ready queue. A full SQ needs a flush.
//!
//! # Service and Parking
//!
//! Each service turn reaps completions, expires due request deadlines, installs
//! new ones, and stages queued work. Reaping first lets a terminal completion
//! win a race with expiry. Partial progress after expiry cannot issue another SQE.
//! Queued requests expire even while waiting for SQ space. Request deadlines
//! live in a driver-local [`Deadlines`], unlinked as soon as their request
//! completes or is cancelled.
//!
//! The ring uses SINGLE_ISSUER and DEFER_TASKRUN. Unfinished requests need a
//! GETEVENTS enter even when tasks keep the worker busy. An idle turn may defer
//! that enter to [`Driver::park`]. The kernel runs a bounded batch of task work
//! per enter, so a busy turn enters again while each enter yields a full batch
//! of completions, or any completions while more wait in the CQ overflow
//! backlog. It stops once the repeats have reaped one timer budget or no
//! request remains. A storm of cancelled requests thus retires about a budget
//! per turn, not one batch. [`Driver::is_behind`] tells the worker whether a
//! pass left such work behind: a due deadline bound, a queued cancellation, or
//! task work beyond its budget. Control SQEs ([`Control`]) carry no request
//! resources and may remain until later I/O service or ring teardown.
//!
//! Parking arms the worker's [`Parker`] and blocks only while its word still
//! carries the sequence the worker observed before checking its sources.
//! Without a live ring futex wait, it reserves an SQ slot before arming and
//! queues one against the exact post-arm state, so an unpark that lands before
//! the kernel queues the wait fails its compare. A wait stays live across parks
//! until its CQE is reaped, which [`RingWait`] tracks together with the
//! keepalive of the word. See the scheduler's [idle] module for how pool worker
//! selection fits with this wait.
//!
//! [idle]: crate::iouring::sched::idle
//!
//! A park counts as iowait while a storage SQE is in flight, from its staging
//! to its operation CQE. Otherwise it passes NO_IOWAIT, so waiting only on
//! network requests is not iowait. A request waiting for its durability
//! permit, or holding it with no SQE staged, has nothing in flight and does
//! not count.
//!
//! # Cleanup
//!
//! Observer callbacks and request-resource destruction go through [`Deferred`],
//! outside the worker borrow. Closure detaches local and forwarded observers and
//! cancels eligible requests. The worker continues servicing until all requests
//! retire, keeping the driver in place throughout the drain. Dropping the
//! driver on its owner thread synchronously cancels a live ring futex wait, so
//! no stale wait stays queued at the word's address once the word can be freed.

use super::{
    deferred::Deferred,
    park::{Parker, Unparker},
    request::{Request, RequestOutput},
    sys::{CompletionQueue, IoUring, SubmissionQueue},
    waiter::{
        CANCEL, CompletionOutcome, Observation, Observer, RESERVED_INDEX, RING_WAIT, UserData,
        WaiterId, Waiters,
    },
};
#[cfg(not(feature = "loom"))]
use super::{park::RingTarget, sys::SqueueEntry};
use crate::{
    Error,
    iouring::wheel::{self, BUDGET},
};
use commonware_utils::{channel::oneshot, sync::OwnedAsyncMutexGuard};
use control::Control;
use deadlines::Deadlines;
use futures::{Stream, future::BoxFuture, stream::FuturesUnordered};
use std::{
    collections::VecDeque,
    io, mem,
    num::NonZeroU32,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Instant,
};
use tracing::warn;

mod control;
mod deadlines;

// Slot indices become deadline wheel keys, so the index Waiters never allocates
// must be the wheel's null link.
const _: () = assert!(RESERVED_INDEX == wheel::NIL);

/// Most SQ flushes one service turn performs, bounding the turn's staging work
/// to this many full SQs while requests remain queued.
pub(in crate::iouring) const MAX_FLUSHES: usize = 8;

/// Deferred task-work items that the kernel runs per pass over its task-work
/// list by default (`IO_LOCAL_TW_DEFAULT_MAX`, 20 since Linux 6.13). A
/// GETEVENTS enter that does not wait runs one pass, or two when it first
/// submits every staged SQE. A batch of fewer completions suggests the pass
/// finished its list, which assumes each item posts one CQE, as the task work
/// of a cancelled or completed request does. Items that post none, such as
/// wakeups that find no data and rearm their polls, can end a turn's drain
/// early, and later turns run the rest. The kernel's TASKRUN flag would tell
/// exactly, but reading it every turn cost measurable CPU.
const TASK_WORK_BATCH: usize = 20;

/// Ring and request state accessed exclusively by the owning worker.
///
/// The ring's registered slot belongs to the thread that creates the driver,
/// so the driver is neither `Send` nor `Sync` and always drops on that thread,
/// the only one that can cancel its ring futex wait and release the slot.
pub struct Driver {
    /// The worker's ring. Closing it only queues its teardown in the kernel, so
    /// cleanup retires every operation that can access request memory before
    /// the driver drops, and the drop cancels a live ring wait before any
    /// field drops. The field order carries no teardown guarantee.
    ring: IoUring,
    /// Kept separately to allow batching SQ access while updating request state.
    state: State,
    /// Whether the latest service turn stopped draining the kernel's task work
    /// at its budget while more seemed to wait.
    task_work_left: bool,
}

/// Requests waiting to stage: a FIFO queue, and a FIFO backlog of storage
/// requests served before it while the storage queue depth has room.
///
/// Every queued request has exactly one ID here, in the queue or the backlog,
/// except durability requests still awaiting their open's permit. Cancelled and
/// expired requests leave their IDs behind until staging or compaction drops
/// them. A storage request that reaches the front of the queue while
/// `storage_limit` storage operations are in flight moves to the backlog, so it
/// does not hold back the network requests behind it.
struct ReadyQueue {
    /// IDs of requests awaiting an initial or follow-up SQE.
    queue: VecDeque<WaiterId>,
    /// Storage requests waiting for the storage queue depth to have room.
    backlog: VecDeque<WaiterId>,
    /// Maximum storage operation SQEs in flight at once.
    storage_limit: usize,
}

impl ReadyQueue {
    /// Create an empty queue with room for `capacity` IDs that keeps at most
    /// `storage_limit` storage operations in flight.
    fn new(capacity: usize, storage_limit: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(capacity),
            backlog: VecDeque::new(),
            storage_limit,
        }
    }

    /// Whether the storage queue depth has room for another operation.
    const fn storage_ready(&self, waiters: &Waiters) -> bool {
        waiters.storage_in_flight() < self.storage_limit
    }

    /// Whether a request may be ready to stage now.
    fn ready(&self, waiters: &Waiters) -> bool {
        !self.queue.is_empty() || (!self.backlog.is_empty() && self.storage_ready(waiters))
    }

    /// Queue `id` behind every request already queued.
    fn enqueue(&mut self, id: WaiterId) {
        self.queue.push_back(id);
    }

    /// Remove and return the next request to stage.
    ///
    /// Drops stale IDs on the way, and moves storage requests that reach the
    /// front of the queue while the storage queue depth is full to the backlog.
    fn dequeue(&mut self, waiters: &Waiters) -> Option<WaiterId> {
        // The backlog goes first while the depth has room, in the order its
        // requests arrived.
        if self.storage_ready(waiters) {
            while let Some(id) = self.backlog.pop_front() {
                if waiters.is_pending(id) {
                    return Some(id);
                }
            }
        }

        while let Some(id) = self.queue.pop_front() {
            // Drop stale IDs without consuming SQ capacity.
            if !waiters.is_pending(id) {
                continue;
            }

            // A storage request beyond the depth waits in the backlog for a
            // storage CQE, letting the requests behind it stage.
            if !self.storage_ready(waiters) && waiters.is_storage(id) {
                self.backlog.push_back(id);
                continue;
            }

            return Some(id);
        }

        None
    }

    /// Return `id`, which [`Self::dequeue`] just removed, to the front of the
    /// staging order. Must directly follow that dequeue.
    ///
    /// A storage request goes to the front of the backlog. [`Self::dequeue`]
    /// returns one only while the storage queue depth has room, and one taken
    /// from the queue left the backlog empty. Only staging takes that room, so
    /// the backlog is served first at the next dequeue and the request still
    /// stages ahead of everything that was behind it.
    fn restore(&mut self, waiters: &Waiters, id: WaiterId) {
        if waiters.is_storage(id) {
            assert!(
                self.storage_ready(waiters),
                "a restored storage request must fit within the storage queue depth"
            );
            self.backlog.push_front(id);
        } else {
            self.queue.push_front(id);
        }
    }

    /// Drop stale IDs once they exceed both 64 and `queued`, the number of
    /// live requests waiting here. Both queues keep their FIFO order.
    fn compact(&mut self, waiters: &Waiters, queued: usize) {
        let stale = self
            .queue
            .len()
            .checked_add(self.backlog.len())
            .expect("ready queue lengths must sum within usize")
            .checked_sub(queued)
            .expect("queued request missing from ready queue");

        if stale <= 64 || stale <= queued {
            return;
        }

        self.queue.retain(|id| waiters.is_pending(*id));
        self.backlog.retain(|id| waiters.is_pending(*id));
    }
}

/// Request state borrowed independently of the ring's SQ and CQ mappings.
struct State {
    /// Queued requests, in-flight requests, and unconsumed local results.
    waiters: Waiters,
    /// Requests waiting to stage.
    ready_queue: ReadyQueue,
    /// Accepted durability requests awaiting their open's permit, absent from the FIFO.
    acquiring: FuturesUnordered<BoxFuture<'static, (WaiterId, OwnedAsyncMutexGuard<()>)>>,
    /// Permit grants wake ring service even after the ordinary mailbox closes.
    acquisition_waker: Waker,
    /// New requests whose deadlines must be installed by the next service turn.
    pending_deadlines: VecDeque<WaiterId>,
    /// Requests awaiting a cancellation SQE, skipped if their operation finishes first.
    pending_cancels: VecDeque<WaiterId>,
    /// Deadlines for queued and in-flight requests, independent of sleepers.
    deadlines: Deadlines,
    /// Slots whose deadlines the latest expiry pass detached, kept for the
    /// allocation.
    expired: Vec<u32>,
    /// State of the one-shot ring futex wait.
    ring_wait: RingWait,
}

/// One ring futex wait and the keepalive for its word.
pub(super) struct RingWait {
    /// Unparker of the worker's word, the word every ring wait waits on. It
    /// keeps the word allocated while a ring wait can still be queued at its
    /// address, and the driver's drop leaks it if that wait cannot be
    /// cancelled.
    unparker: Unparker,
    /// Whether the next blocking park must stage a wait. False from staging
    /// until the wait's CQE is reaped, which covers an SQE not yet submitted
    /// and a wait that has ended with its CQE not yet reaped.
    needed: bool,
}

/// What [`Driver::enter`] asks of the kernel after submitting queued SQEs.
#[derive(Clone, Copy)]
enum Enter {
    /// Nothing more, unless the CQ has overflowed, when the kernel also moves
    /// its overflow backlog into the CQ. Used to make room in a full SQ.
    Flush,
    /// Run deferred task work, which posts finished requests to the CQ, and
    /// return without waiting.
    TaskWork,
    /// Run deferred task work and sleep until a completion arrives.
    Wait {
        /// When to stop waiting, or `None` to wait without a bound. A
        /// deadline that already passed does not sleep.
        deadline: Option<Instant>,
        /// Whether a blocking wait should count as waiting for storage I/O.
        iowait: bool,
    },
}

impl Driver {
    /// Create a ring on its permanent owner thread after configuration validation.
    ///
    /// Fails if the thread's ring table, which other io_uring users on the
    /// thread share, already holds 16 rings.
    ///
    /// The ring has `ring_size` SQ entries, with the CQ sizing and overflow
    /// policy described by [`Config::with_ring_size`]. At most `storage_depth`
    /// storage operations are in flight at once. Request deadlines are measured
    /// from `now`.
    ///
    /// [`Config::with_ring_size`]: crate::iouring::Config::with_ring_size
    pub fn new(
        ring_size: NonZeroU32,
        storage_depth: NonZeroU32,
        unparker: Unparker,
        now: Instant,
    ) -> io::Result<Self> {
        assert!(ring_size.is_power_of_two() && ring_size.get() <= 32_768);
        let ring_size = ring_size.get();

        // Deferred task work runs during GETEVENTS, supplied by service or park.
        let ring = IoUring::new(ring_size)?;
        let size = ring_size as usize;

        Ok(Self {
            ring,
            state: State {
                waiters: Waiters::new(size),
                ready_queue: ReadyQueue::new(size, storage_depth.get() as usize),
                acquiring: FuturesUnordered::new(),
                acquisition_waker: Arc::new(unparker.clone()).into(),
                pending_deadlines: VecDeque::with_capacity(size),
                pending_cancels: VecDeque::with_capacity(size),
                deadlines: Deadlines::new(now),
                expired: Vec::new(),
                ring_wait: RingWait {
                    unparker,
                    needed: true,
                },
            },
            task_work_left: false,
        })
    }

    /// Accept an owned request without staging kernel work.
    ///
    /// Cached time can reject expired requests immediately. Service installs
    /// remaining deadlines against its own time.
    pub fn admit(
        &mut self,
        request: Request,
        observer: Observer,
        now: Instant,
        deferred: &mut Deferred,
    ) -> WaiterId {
        let deadline = request.deadline();
        let durability = request.durability().cloned();

        // Transfer ownership before any wait for staging capacity or durability.
        let id = self.state.waiters.insert(request, observer);
        if let Some(deadline) = deadline {
            if deadline <= now {
                self.state.complete(id, Err(Error::Timeout), deferred);
                return id;
            }

            // A task poll may have taken long enough to make the cached time
            // stale. Service checks the deadline again before installing it.
            self.state.pending_deadlines.push_back(id);
        }

        // A durability request holds the open's permit through terminal accounting so a later
        // barrier observes any earlier failure. Contended requests wait in `acquiring` outside
        // the ready queue. They have no deadline and finish even if their caller is dropped.
        if let Some(durability) = durability {
            match durability.clone().try_lock_owned() {
                Ok(permit) => self.state.acquired(id, permit, deferred),
                Err(_) => {
                    // The native driver owns this wait, so no cooperative budget
                    // of a task polling the driver may delay it. Admission may
                    // follow the last service turn before parking, so poll now
                    // to register the foreign release's wake target.
                    self.state.acquiring.push(Box::pin(async move {
                        (
                            id,
                            tokio::task::unconstrained(durability.lock_owned()).await,
                        )
                    }));
                    self.state.poll_acquisitions(deferred);
                }
            }
        } else {
            self.state.ready_queue.enqueue(id);
        }
        id
    }

    /// Number of active logical requests, excluding retained completed outputs.
    pub const fn len(&self) -> usize {
        self.state.waiters.len()
    }

    /// Whether all logical requests retired, excluding retained completed outputs.
    pub const fn is_empty(&self) -> bool {
        self.state.waiters.is_empty()
    }

    /// Whether actionable staging or deadline registration must run before parking.
    pub fn has_pending_submissions(&self) -> bool {
        self.state.ready_queue.ready(&self.state.waiters)
            || !self.state.pending_deadlines.is_empty()
            || !self.state.pending_cancels.is_empty()
    }

    /// Whether the driver has work that the worker should return to soon: its
    /// request-deadline bound is at or before `now`, a cancellation ID remains
    /// queued, or the latest service pass stopped draining the kernel's task
    /// work at its budget while more seemed to wait. The bound can be early
    /// (see [`Self::next_deadline`]) and a queued ID's operation can already
    /// have finished, so this can be true with nothing left to do.
    #[inline]
    pub fn is_behind(&self, now: Instant) -> bool {
        self.next_deadline().is_some_and(|deadline| deadline <= now)
            || !self.state.pending_cancels.is_empty()
            || self.task_work_left
    }

    /// Earliest firing time of an installed request deadline, or a time never
    /// later than it.
    pub const fn next_deadline(&self) -> Option<Instant> {
        self.state.deadlines.next_deadline()
    }

    /// Consume a retained result or check whether its waker needs refreshing.
    pub fn observe(&mut self, id: WaiterId, waker: &Waker) -> Observation {
        self.state.waiters.observe(id, waker)
    }

    /// Install a waker cloned outside the worker borrow, returning the displaced one.
    pub fn set_waker(&mut self, id: WaiterId, waker: Waker) -> Option<Waker> {
        self.state.waiters.set_waker(id, waker)
    }

    /// Forward local observation while retaining all kernel resources locally.
    pub fn forward(
        &mut self,
        id: WaiterId,
        sender: oneshot::Sender<Result<RequestOutput, Error>>,
        deferred: &mut Deferred,
    ) {
        self.state.waiters.forward(id, sender, deferred);
    }

    /// Detach local or forwarded observation and request eligible cancellation.
    pub fn orphan(&mut self, id: WaiterId, deferred: &mut Deferred) {
        if self.state.waiters.orphan(id, deferred) {
            self.state.cancel(id, deferred);
        }
    }

    /// Clear local and forwarded observation before draining retained writes, syncs, and
    /// resizes.
    pub fn close(&mut self, deferred: &mut Deferred) {
        for id in self.state.waiters.close(deferred) {
            self.state.cancel(id, deferred);
        }
    }

    /// Process completions, deadlines, and queued submissions without callbacks.
    ///
    /// Returns whether this turn deferred GETEVENTS for unfinished requests. The
    /// `defer_kernel_service` argument permits the following idle ring wait to
    /// supply GETEVENTS. It is ignored when callbacks or unfinished staging
    /// already require another busy turn.
    pub fn service(
        &mut self,
        now: Instant,
        defer_kernel_service: bool,
        deferred: &mut Deferred,
    ) -> io::Result<bool> {
        // Finish posted work before expiring requests, then install new
        // deadlines.
        self.state.reap(self.ring.completion(), deferred);
        self.state.advance_timeouts(now, deferred);
        self.state.register_deadlines(now, deferred);
        self.state.poll_acquisitions(deferred);
        self.state.compact_ready_queue();

        // An expiry pass that ran out of budget leaves due requests behind.
        // Staging times out the queued ones it reaches, so none of them
        // reaches the kernel.
        let latest_due = self.state.deadlines.latest_due(now);

        // Stage and submit until the queued requests fit, one SQ at a time. A
        // fill that returns true left requests queued because the SQ is full.
        let mut flushes = 0;
        while self
            .state
            .fill_submission_queue(&mut self.ring.submission(), latest_due, deferred)
        {
            // Remember how many SQEs wait, to tell whether the kernel took any.
            let before = self.ring.submission().len();
            Self::enter(&mut self.ring, Enter::Flush)?;

            // Reap at once, so the completions this flush produced free CQ
            // space before the next flush adds more.
            self.state.reap(self.ring.completion(), deferred);

            // Bound the work of one turn. Also stop when the kernel consumed
            // no SQE, as after a transient EAGAIN or EBUSY, since staging
            // again would only find the same full SQ. Queued requests keep
            // their place for the next turn.
            flushes += 1;
            if flushes == MAX_FLUSHES || self.ring.submission().len() >= before {
                break;
            }
        }

        // Busy turns must run deferred kernel work. An idle turn can leave this
        // enter to park, unless callbacks or more submissions need attention.
        let service_kernel = !self.is_empty()
            && (!defer_kernel_service || !deferred.is_empty() || self.has_pending_submissions());

        // New CQEs can complete requests or end the ring futex wait, which the
        // next blocking park then queues again.
        self.task_work_left = false;
        if service_kernel {
            // Each enter runs a bounded amount of the kernel's deferred task
            // work (see `TASK_WORK_BATCH`), and cancelled requests need that
            // task work to post their completions. A storm of them, such as
            // many receives timing out together, would otherwise retire about
            // one batch per turn. Run further batches until the turn has reaped
            // one budget of completions or no request remains.
            let mut reaped = 0;
            loop {
                Self::enter(&mut self.ring, Enter::TaskWork)?;
                let batch = self.state.reap(self.ring.completion(), deferred);
                reaped += batch;

                // A full batch suggests the kernel stopped at its limit with
                // more task work waiting. A CQ smaller than the batch cannot
                // return a full batch, so completions that the kernel holds in
                // its overflow list also call for another enter.
                let more = batch >= TASK_WORK_BATCH
                    || (batch != 0 && self.ring.has_overflowed_completions());

                if !more || self.is_empty() {
                    break;
                }

                // Bound the work of one turn so tasks run again soon. The
                // worker then keeps its turns short until the rest is reaped.
                if reaped >= BUDGET as usize {
                    self.task_work_left = true;
                    break;
                }
            }
        } else {
            self.state.reap(self.ring.completion(), deferred);
        }

        #[cfg(test)]
        tests::after_service(&self.ring, &self.state, deferred)?;

        Ok(!service_kernel && !self.is_empty())
    }

    /// Wait for ring activity or the deadline while retaining worker ownership.
    ///
    /// `parker` must be the parker of the word whose unparker this driver was
    /// created with, since permit grants unpark that word. Returns `false` when
    /// submissions still need staging, the SQ has no room for the ring wait,
    /// or a notification since the worker observed `seen` rejects sleeping.
    /// A skipped wait does not satisfy a deferred GETEVENTS requirement, so
    /// the worker must service nonblocking before its next task-polling turn
    /// when kernel work remains.
    pub fn park(
        &mut self,
        parker: &Parker,
        seen: u32,
        deadline: Option<Instant>,
    ) -> io::Result<bool> {
        assert!(
            self.state.ring_wait.unparks(parker),
            "a driver must park on the word it was created with"
        );
        if self.has_pending_submissions() {
            return Ok(false);
        }

        // Reserve the wait's SQ slot before arming, since only the exact
        // post-arm state rejects a wake that lands before the kernel queues the
        // wait. A transient flush can leave the SQ full, in which case service
        // must run before trying again.
        if self.state.ring_wait.needed() && self.ring.submission().is_full() {
            Self::enter(&mut self.ring, Enter::Flush)?;
            if self.ring.submission().is_full() {
                return Ok(false);
            }
        }

        // Keep the arm guard alive through the wait. A notification racing this
        // check either prevents sleeping or wakes the ring wait.
        let arm = parker.arm_ring(seen);
        if !arm.still_idle() {
            return Ok(false);
        }

        // A ring wait that an earlier ring park left queued serves this park,
        // even when thread parks came in between, since their wakes pass over
        // it. Its compare belonged to the ring park that installed it, so this
        // arm alone guards the sequence since `seen`, and a later notification
        // finds the ring bit and wakes that wait.
        //
        // A transient enter can leave a new wait's SQE unsubmitted. Its
        // snapshot carries the ring bit, so a later enter queues it only
        // inside a park armed with the same word and otherwise fails it with
        // EAGAIN.
        if self.state.ring_wait.needed() {
            #[cfg(not(feature = "loom"))]
            {
                let wait = RingWait::entry(&arm.ring_target());

                // SAFETY: The `unparks(parker)` assertion at the top of this
                // function and the arm made from that parker show that the SQE
                // points at the word whose unparker RingWait retains. A
                // transient enter can leave the SQE unsubmitted, so the word
                // stays alive through later enters on this ring, which only
                // this driver enters. The kernel reads the word while queuing
                // the wait and then uses its futex key. Drop cancels the wait
                // on this ring or leaks the keepalive before the ring drops.
                unsafe { self.ring.submission().push(&wait) };
            }
            self.state.ring_wait.staged();
        }

        let iowait = self.state.waiters.storage_in_flight() != 0;
        Self::enter(&mut self.ring, Enter::Wait { deadline, iowait })?;
        Ok(true)
    }

    /// Submit queued SQEs, then do what `mode` asks of the kernel.
    ///
    /// A timeout or a transient error (`EINTR`, `EAGAIN`, `EBUSY`) returns
    /// `Ok` because the next service turn retries, so `Ok` does not mean the
    /// kernel consumed the SQ or posted a completion. Other errors are
    /// permanent, and once the kernel has dropped a completion every enter
    /// fails with `EBADR`.
    fn enter(ring: &mut IoUring, mut mode: Enter) -> io::Result<()> {
        #[cfg(test)]
        if matches!(mode, Enter::Flush) && tests::stall_flush(ring) {
            return Ok(());
        }

        // Read the clock once, right before the syscall. A wait for one
        // completion with a zero timeout arms an expired timer and sleeps until
        // it fires whenever no completion is ready, so a deadline that already
        // passed runs only the task work.
        let mut timeout = None;
        if let Enter::Wait {
            deadline: Some(deadline),
            ..
        } = mode
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                mode = Enter::TaskWork;
            } else {
                timeout = Some(remaining);
            }
        }

        let result = match mode {
            // Submit the staged SQEs. While the CQ has overflowed, also ask for
            // events, so the kernel moves its overflow backlog into the CQ.
            Enter::Flush => ring.submit(),
            // Submit the staged SQEs, then run a batch of deferred task work
            // without waiting. If the kernel submits fewer SQEs than staged,
            // the ring runs the task work in a second enter.
            Enter::TaskWork => ring.submit_and_get_events(),
            // Submit the staged SQEs, then sleep until a completion is posted
            // or the timeout passes.
            Enter::Wait { iowait, .. } => match ring.submit_and_wait(timeout, iowait) {
                // A park sleeps until the next deadline at most, so reaching
                // it is the expected way the wait ends, not an error. The next
                // service turn expires what is due.
                Err(err) if timeout.is_some() && err.raw_os_error() == Some(libc::ETIME) => Ok(0),
                result => result,
            },
        };

        // The ring drops the SQEs the kernel consumed from its queue before
        // any error is normalized here.
        if let Err(err) = result {
            match err.raw_os_error() {
                // A transient error falls through and returns `Ok`, so the
                // caller reaps before retrying. An immediate retry here could
                // spin while the kernel needs CQ space to make further
                // progress.
                Some(libc::EINTR | libc::EAGAIN | libc::EBUSY) => {}
                _ => return Err(err),
            }
        }

        // The kernel reports a dropped completion only once, and only from an
        // enter that submitted no SQEs and then waited with no completion
        // ready. An enter that submits discards the wait's result, and a flush,
        // a task-work enter or a wait that finds completions queued never
        // reaches the check. The kernel's count of dropped completions grows
        // only when it drops a CQE and never decreases, so check it after
        // every enter. Every later enter fails too, since the driver cannot tell
        // which request lost its completion and a drain would otherwise wait
        // for it forever.
        if ring.has_dropped_completions() {
            return Err(io::Error::from_raw_os_error(libc::EBADR));
        }
        Ok(())
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.state.ring_wait.cancel(&self.ring);
    }
}

impl RingWait {
    /// The entry of a ring futex wait: a one-shot wait on the word and armed
    /// snapshot that `target` captured, with its bitset and flags, tagged with
    /// [`RING_WAIT`]. The driver stages it in [`Driver::park`], and the park
    /// tests stage the same entry on rings of their own.
    #[cfg(not(feature = "loom"))]
    pub(super) fn entry(target: &RingTarget<'_>) -> SqueueEntry {
        SqueueEntry::futex_wait(
            target.word(),
            target.expected(),
            target.bitset(),
            target.flags(),
        )
        .with_user_data(RING_WAIT)
    }

    /// Whether this wait uses the given parker's word.
    #[inline]
    fn unparks(&self, parker: &Parker) -> bool {
        self.unparker.unparks(parker)
    }

    /// Whether the next park must stage a wait.
    #[inline]
    const fn needed(&self) -> bool {
        self.needed
    }

    /// Record that a wait is staged for the next enter.
    #[inline]
    const fn staged(&mut self) {
        self.needed = false;
    }

    /// Record that the live wait ended and validate its completion.
    fn on_cqe(&mut self, result: i32) {
        // The kernel allocates the wait without blocking, so memory
        // pressure can fail it with ENOMEM. That ends the wait like the
        // others, and the next blocking park installs another. Anything
        // else breaks an invariant, such as EINVAL from a kernel without
        // IORING_OP_FUTEX_WAIT. The wait ended whatever its result, so it
        // is recorded before the check, and a panic leaves no live wait
        // behind for cleanup's parks and the drop's cancel.
        self.needed = true;
        assert!(
            matches!(-result, 0 | libc::EAGAIN | libc::ECANCELED | libc::ENOMEM),
            "ring futex wait failed: {result}"
        );
    }

    /// Cancel a live wait synchronously before the driver drops its ring. If
    /// the cancel fails in a way that can leave the wait queued, keep the word
    /// allocated for good and warn.
    fn cancel(&self, ring: &IoUring) {
        // A queued ring wait never reads or writes the word again, since wakes
        // and cancellations find it through its futex key (the address space
        // and the word's address) and kernel-owned nodes. Freeing the word
        // under a queued wait is still a hazard, since a later futex at the
        // same address could have a wake absorbed by the stale wait. So cancel
        // a live wait synchronously, and keep the word allocated if that fails.
        //
        // SINGLE_ISSUER rejects the cancel from any thread but the owner with
        // EEXIST. The driver is not `Send`, so it always drops on its owner
        // thread.
        //
        // No wait is live once its completion was reaped. The ring's own drop
        // then releases its registered slot.
        if self.needed {
            return;
        }

        loop {
            let result = ring.register_sync_cancel(RING_WAIT);
            #[cfg(test)]
            let result = tests::cancel_failure(ring).map_or(result, Err);
            match result {
                Ok(()) => return,
                Err(error) => match error.raw_os_error() {
                    // The wait already completed, a wake already claimed it
                    // (which leaves only its completion pending, and never
                    // reads the word), or its SQE was never submitted.
                    // Without SQPOLL, an unsubmitted SQE stays inert through
                    // ring destruction.
                    Some(libc::ENOENT) => return,
                    Some(libc::EINTR) => continue,
                    _ => {
                        // The wait may still be queued at the word's address,
                        // so keep the word allocated. Keep it before the
                        // warning, whose subscriber can panic.
                        mem::forget(self.unparker.clone());
                        warn!(%error, "failed to cancel the ring futex wait");
                        return;
                    }
                },
            }
        }
    }
}

impl State {
    /// Make a granted request eligible only after checking the open's retained outcome.
    fn acquired(
        &mut self,
        id: WaiterId,
        permit: OwnedAsyncMutexGuard<()>,
        deferred: &mut Deferred,
    ) {
        if let Some(result) = self.waiters.acquire_durability(id, permit) {
            self.complete(id, result, deferred);
        } else {
            self.ready_queue.enqueue(id);
        }
    }

    /// Advance only notified permit waits, using a wake path that survives worker closure.
    fn poll_acquisitions(&mut self, deferred: &mut Deferred) {
        // Every service pass comes here, and almost always nothing waits. An
        // empty set has no wait to advance or wake target to register, and
        // admission polls the set right after it pushes a wait.
        if self.acquiring.is_empty() {
            return;
        }

        while let Poll::Ready(Some((id, permit))) = Pin::new(&mut self.acquiring)
            .poll_next(&mut Context::from_waker(&self.acquisition_waker))
        {
            self.acquired(id, permit, deferred);
        }
    }

    /// Store the terminal result and defer resource destruction and callbacks.
    fn complete(&mut self, id: WaiterId, result: Result<(), Error>, deferred: &mut Deferred) {
        // A deadline still installed leaves with its request. Only a request
        // with a timeout can have one, so others, such as storage requests,
        // skip the wheel. One that cancellation or expiry already removed, or
        // that was never installed, is not there to remove. A request leaves
        // its slot only through here, so a slot never keeps the deadline of
        // an earlier occupant.
        if self.waiters.deadline(id).is_some() {
            self.deadlines.remove(id.0.index);
        }

        // Finish splits the request into its result and deferred resources.
        self.waiters.finish(id, result, deferred);
    }

    /// Request cancellation once, finishing locally if no SQE is in flight.
    fn cancel(&mut self, id: WaiterId, deferred: &mut Deferred) {
        if !self.waiters.cancel(id) {
            return;
        }

        // An in-flight request completes only at its CQE, so remove its
        // deadline now, before expiry could cancel it a second time.
        if self.waiters.deadline(id).is_some() {
            self.deadlines.remove(id.0.index);
        }

        self.retire_cancelled(id, deferred);
    }

    /// Finish a request whose cancellation was just recorded, or queue its
    /// cancellation SQE while its operation is in flight.
    fn retire_cancelled(&mut self, id: WaiterId, deferred: &mut Deferred) {
        if self.waiters.is_in_flight(id) {
            self.pending_cancels.push_back(id);
        } else {
            // No kernel access remains, including between partial completions.
            self.complete(id, Err(Error::Timeout), deferred);
        }
    }

    /// Cancel the requests whose deadlines are due at `now`, at most one
    /// expiry budget of them per turn.
    fn advance_timeouts(&mut self, now: Instant, deferred: &mut Deferred) {
        // Retiring a request needs the whole state, so the buffer leaves it
        // for the pass.
        let mut expired = mem::take(&mut self.expired);
        self.deadlines.expire(now, &mut expired);

        for slot in expired.drain(..) {
            // Completion and cancellation remove a deadline, so the slot
            // that expiry detached still holds the active request that
            // installed it.
            let id = self
                .waiters
                .id_at(slot)
                .expect("expired deadline without a request");
            assert!(self.waiters.cancel(id), "expired request already cancelled");
            self.retire_cancelled(id, deferred);
        }

        self.expired = expired;
    }

    /// Install the deadlines of new requests, finishing those already due at
    /// this turn's time.
    fn register_deadlines(&mut self, now: Instant, deferred: &mut Deferred) {
        while let Some(id) = self.pending_deadlines.pop_front() {
            // Cancellation may have retired the request before registration.
            let Some(deadline) = self.waiters.deadline(id) else {
                continue;
            };

            // Time spent waiting for service can exhaust the deadline.
            // Complete before staging, leaving the ready ID for lazy removal.
            if deadline <= now {
                self.complete(id, Err(Error::Timeout), deferred);
                continue;
            }

            // Completion, cancellation or expiry later removes it exactly once.
            self.deadlines.insert(id.0.index, deadline);
        }
    }

    /// Remove stale queue IDs once they exceed both 64 and the live queued count.
    fn compact_ready_queue(&mut self) {
        // Requests awaiting a permit have no ready ID. Every other pending
        // request without an in-flight SQE has exactly one. Extra IDs are
        // stale. Queued cancellations and expirations leave IDs behind even
        // when staging stops early.
        let queued = self.waiters.len() - self.waiters.in_flight() - self.acquiring.len();
        self.ready_queue.compact(&self.waiters, queued);
    }

    /// Stage operation SQEs in FIFO order, returning whether an SQ flush is
    /// needed. A request whose deadline is at or before `latest_due` times
    /// out instead of staging.
    fn stage_ready_requests(
        &mut self,
        submission_queue: &mut SubmissionQueue<'_>,
        latest_due: Option<Instant>,
        deferred: &mut Deferred,
    ) -> bool {
        while let Some(id) = self.ready_queue.dequeue(&self.waiters) {
            // Time spent queued can exhaust the deadline, so a due request
            // finishes here, as at admission, and never reaches the kernel.
            // The requests behind it still stage.
            if latest_due.is_some_and(|latest_due| {
                self.waiters
                    .deadline(id)
                    .is_some_and(|deadline| deadline <= latest_due)
            }) {
                self.complete(id, Err(Error::Timeout), deferred);
                continue;
            }

            // A full SQ needs a flush before this request can stage. It returns
            // to the front of the staging order meanwhile.
            if submission_queue.is_full() {
                self.ready_queue.restore(&self.waiters, id);
                return true;
            }

            // Staging counts a storage request toward the storage queue depth
            // until its operation CQE.
            let sqe = self.waiters.stage(id);

            // SAFETY: The waiter retains everything this SQE references until
            // the SQE's own operation CQE is reaped. Buffers, the boxed iovec
            // scratch and the boxed socket address are allocations of their
            // own, so growing the waiter table moves none of them. Each request
            // encodes extents inside its own buffers, iovec scratch or socket
            // address, and until that CQE nothing in Rust accesses a buffer the
            // kernel writes or writes memory it reads, since no second SQE is
            // built while one is in flight and a request gives up its owners
            // only when it finishes with no SQE in flight. An SQE that a short
            // or transient enter leaves in the SQ, and a CQE that the kernel
            // holds in its overflow list, do not end that. A partial completion
            // can leave the request queued for another SQE. The same Driver
            // owns this ring and the waiter table, and cleanup takes the driver
            // only once no request remains. The SQ has room, and no callback
            // runs between staging and pushing.
            unsafe { submission_queue.push(&sqe) };
        }

        false
    }

    /// Stage cancellation SQEs, returning whether an SQ flush is needed.
    fn stage_cancellations(&mut self, submission_queue: &mut SubmissionQueue<'_>) -> bool {
        while !submission_queue.is_full() {
            let Some(id) = self.pending_cancels.pop_front() else {
                return false;
            };

            // The operation may have finished before its cancellation staged.
            if !self.waiters.is_in_flight(id) {
                continue;
            }

            Control::cancel(id).push(submission_queue);
        }

        !self.pending_cancels.is_empty()
    }

    /// Fill available SQ slots and report whether more work requires a flush.
    /// Due operations time out instead of staging (see
    /// [`Self::stage_ready_requests`]).
    fn fill_submission_queue(
        &mut self,
        submission_queue: &mut SubmissionQueue<'_>,
        latest_due: Option<Instant>,
        deferred: &mut Deferred,
    ) -> bool {
        // Cancellations stage before new operations.
        if self.stage_cancellations(submission_queue) {
            return true;
        }

        self.stage_ready_requests(submission_queue, latest_due, deferred)
    }

    /// Reap every CQE in `completion` without invoking observer callbacks,
    /// returning how many there were.
    fn reap(&mut self, completion: CompletionQueue<'_>, deferred: &mut Deferred) -> usize {
        // Dropping this CQ view returns the consumed slots to the kernel.
        // Observer callbacks remain deferred until the worker borrow ends.
        let mut reaped = 0;
        for cqe in completion {
            reaped += 1;
            self.handle_cqe(cqe.user_data(), cqe.result(), deferred);
        }
        reaped
    }

    /// Apply a CQE without invoking observer callbacks.
    fn handle_cqe(&mut self, user_data: UserData, result: i32, deferred: &mut Deferred) {
        // The reserved ring wait token is outside the waiter's ID space. A
        // wake, a changed word, or cancellation ends the one-shot ring futex
        // wait, and the next blocking park queues another, even after
        // service's final reap.
        if user_data == RING_WAIT {
            self.ring_wait.on_cqe(result);
            return;
        }

        // Only the target operation's CQE can retire its resource owners.
        // SKIP_SUCCESS suppresses a successful cancellation's CQE, so this
        // token arrives only with a failure.
        if user_data == CANCEL {
            if result == -libc::EALREADY {
                // Cancellation is no longer possible at this stage. The target
                // operation CQE should follow shortly.
            } else if result == -libc::ENOENT {
                // The target may already have completed and vacated its slot.
            } else if result == -libc::EINVAL {
                panic!("async cancel SQE rejected by kernel: EINVAL");
            } else {
                warn!(result, "unexpected async cancel CQE result");
            }

            return;
        }

        // Waiters releases an operation's in-flight count before returning its outcome.
        match self.waiters.on_completion(user_data, result) {
            // Partial progress rejoins the tail behind already queued work.
            CompletionOutcome::Requeue(id) => self.ready_queue.enqueue(id),
            CompletionOutcome::Complete(id, result) => self.complete(id, result, deferred),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        Clock as _, IoBuf, IoBufMut, IoBufs, Runner as _,
        iouring::{
            engine::{
                driver::deadlines::RESOLUTION,
                mailbox::Mailbox,
                park::tests::{handles, unpark_when_armed, wait_until_armed, wake},
                request::{
                    Cache, DIRECT_ALIGN, IOVEC_BATCH_SIZE, ReadAtRequest, RecvRequest,
                    RequestOutput, ResizeRequest, SyncRequest, WriteAtRequest, WriteIntent,
                },
                sys::tests::{cq_entries, fail_next_enter, last_enter, set_dropped_completions},
            },
            operation::Operation,
            sched::local::{Local, Scope},
            wheel::BUDGET,
        },
        storage::{hold::Hold, iouring::open::Shared},
    };
    use commonware_utils::{NZU32, NZUsize, TestRng, channel::oneshot, sync::Mutex};
    use rand::RngExt as _;
    use std::{
        cell::{Cell, RefCell},
        fs::{self, OpenOptions},
        io::Write,
        os::{
            fd::{AsRawFd as _, FromRawFd, OwnedFd, RawFd},
            unix::{fs::OpenOptionsExt as _, net::UnixStream},
        },
        panic::{AssertUnwindSafe, catch_unwind},
        path::PathBuf,
        rc::Rc,
        sync::Arc,
        task::Wake,
        thread,
        time::Duration,
    };
    use tracing_subscriber::layer::SubscriberExt as _;

    /// Bound of a timed wait that times out. It leaves the deadline in the
    /// future when `Driver::enter` samples the clock on a loaded runner, so
    /// the wait takes the timed path rather than the elapsed one.
    const TIMED_WAIT: Duration = Duration::from_millis(10);

    /// Kernel outcomes that cannot be scheduled reliably with a real ring.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        /// A transient flush leaves every SQ entry untouched.
        StallFlush,
        /// Service fails with retired resources awaiting deferred cleanup.
        AfterCompletion,
        /// The kernel refuses to cancel the ring futex wait.
        FailCancel,
        /// A signal interrupts the cancel of the ring futex wait.
        InterruptCancel,
    }

    thread_local! {
        /// One failure scoped to the calling thread and the selected ring.
        static FAULT: Cell<Option<(RawFd, Fault)>> = const { Cell::new(None) };

        /// Driver teardown steps on this thread, in order.
        static TEARDOWN: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };

        /// Callback run once at the end of this thread's next service turn
        /// that leaves a durability request waiting for its permit.
        static WHILE_ACQUIRING: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    }

    /// Clear an unused injection when its test scope exits or unwinds.
    pub struct FaultGuard;

    impl Drop for FaultGuard {
        fn drop(&mut self) {
            FAULT.set(None);
        }
    }

    /// Install one failure without changing the driver's production state.
    fn inject(driver: &Driver, fault: Fault) -> FaultGuard {
        assert!(FAULT.get().is_none(), "driver fault already installed");
        FAULT.set(Some((driver.ring.as_raw_fd(), fault)));
        FaultGuard
    }

    /// Fail service after completion ownership has moved to deferred cleanup.
    pub fn fail_after_completion(driver: &Driver) -> FaultGuard {
        inject(driver, Fault::AfterCompletion)
    }

    /// Requests with an SQE in the kernel.
    pub fn in_flight(driver: &Driver) -> usize {
        driver.state.waiters.in_flight()
    }

    /// Consume the selected fault once, leaving later cleanup turns unaffected.
    fn take_fault(ring: &IoUring, fault: Fault) -> bool {
        if FAULT.get() != Some((ring.as_raw_fd(), fault)) {
            return false;
        }

        FAULT.set(None);
        true
    }

    /// Model a transient flush before the kernel consumes any SQ entries.
    pub fn stall_flush(ring: &IoUring) -> bool {
        take_fault(ring, Fault::StallFlush)
    }

    /// Record a teardown step on this thread.
    fn teardown_step(step: &'static str) {
        TEARDOWN.with_borrow_mut(|steps| steps.push(step));
    }

    /// Take this thread's recorded teardown steps.
    fn teardown_steps() -> Vec<&'static str> {
        TEARDOWN.take()
    }

    /// Record a cancel of the ring futex wait and model its refusal. The real
    /// cancel still runs first.
    pub fn cancel_failure(ring: &IoUring) -> Option<io::Error> {
        teardown_step("cancel");
        if take_fault(ring, Fault::InterruptCancel) {
            return Some(io::Error::from_raw_os_error(libc::EINTR));
        }
        take_fault(ring, Fault::FailCancel).then(|| io::Error::from_raw_os_error(libc::EIO))
    }

    /// Fail service when retired resources are awaiting deferred cleanup, and
    /// otherwise run the hook installed by [`on_service_while_acquiring`] if
    /// a durability request still waits for its permit.
    pub(super) fn after_service(
        ring: &IoUring,
        state: &State,
        deferred: &Deferred,
    ) -> io::Result<()> {
        if !deferred.resources.is_empty() && take_fault(ring, Fault::AfterCompletion) {
            return Err(io::Error::other(
                "injected service failure after completion",
            ));
        }

        if !state.acquiring.is_empty()
            && let Some(hook) = WHILE_ACQUIRING.take()
        {
            hook();
        }
        Ok(())
    }

    /// Run `hook` on the calling thread at the end of its next service turn
    /// that leaves a durability request waiting for its permit, after that
    /// turn polled the request's acquisition. The hook runs while the worker's
    /// local state is borrowed, so it must not reach that state.
    pub fn on_service_while_acquiring(hook: impl FnOnce() + 'static) {
        let previous = WHILE_ACQUIRING.replace(Some(Box::new(hook)));
        assert!(previous.is_none(), "service hook already installed");
    }

    /// Duplicate the driver's ring descriptor, so the kernel keeps the ring
    /// until the duplicate closes, even after the driver drops.
    fn hold_ring(driver: &Driver) -> OwnedFd {
        // SAFETY: `dup` only reads the driver's open ring descriptor.
        let fd = unsafe { libc::dup(driver.ring.as_raw_fd()) };
        assert!(
            fd >= 0,
            "failed to duplicate the ring descriptor: {}",
            io::Error::last_os_error()
        );

        // SAFETY: `fd` is a new open descriptor that nothing else owns.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    /// A tracing layer that panics on every event, standing in for a
    /// subscriber that panics while recording a warning.
    struct PanicOnEvent;

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for PanicOnEvent {
        fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            panic!("subscriber panicked on an event");
        }
    }

    /// Destination of a result collected by the harness.
    enum TestObserver {
        /// Local result identified by a test-assigned tag.
        Local(u64),
        /// Detached sync awaiting explicit publication by the test.
        DetachedSync(oneshot::Sender<Result<(), Error>>),
        /// Discarded result from an orphaned request.
        Orphaned,
    }

    /// Completed request and the observer that would receive its output.
    struct Completed {
        /// Destination retained for assertions or detached publication.
        observer: TestObserver,
        /// Request result removed from its waiter or deferred callbacks.
        output: RequestOutput,
    }

    /// Distinct waker allocation used to identify a local completion.
    struct Notify;

    // Each observer needs a distinct identity for matching its deferred wake.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for Notify {
        fn wake(self: Arc<Self>) {}
    }

    /// Collect results while driving a real ring or injecting operation CQEs.
    struct Harness {
        /// Ring and request state under test.
        driver: Driver,
        /// The word's parker, which the test thread holds as the worker.
        parker: Parker,
        /// Callbacks and resources detached by driver transitions.
        deferred: Deferred,
        /// Local observers matched by waker identity, with test-assigned tags.
        tracked: Vec<(WaiterId, u64, Waker)>,
        /// Collected results retained for assertions.
        completed: Vec<Completed>,
        /// Driver creation time, the origin of request deadlines and of
        /// simulated time.
        start: Instant,
    }

    impl Harness {
        /// Create a real ring with an SQ of `size` entries and the same
        /// storage queue depth.
        fn new(size: u32) -> Self {
            let start = Instant::now();
            let parker = Parker::new();
            Self {
                driver: {
                    let size = NZU32!(size);
                    Driver::new(size, size, parker.unparker(), start).unwrap()
                },
                parker,
                deferred: Deferred::default(),
                tracked: Vec::new(),
                completed: Vec::new(),
                start,
            }
        }

        /// Queue a local request whose result `collect` will consume automatically.
        fn admit(&mut self, request: Request, tag: u64) -> WaiterId {
            let waker = Waker::from(Arc::new(Notify));
            let id = self.driver.admit(
                request,
                Observer::Local(Some(waker.clone())),
                self.start,
                &mut self.deferred,
            );
            self.tracked.push((id, tag, waker));
            id
        }

        /// Stage a request without submitting its SQE, for simulated completions.
        fn stage(&mut self, request: Request, deadline: Option<Instant>, tag: u64) -> WaiterId {
            let waker = Waker::from(Arc::new(Notify));
            let id = self
                .driver
                .state
                .waiters
                .insert(request, Observer::Local(Some(waker.clone())));

            if let Some(deadline) = deadline {
                self.driver.state.deadlines.insert(id.0.index, deadline);
            }

            // Keep the fixture out of the ready queue and the kernel. Only
            // simulated_completion may release this operation's in-flight count.
            self.driver.state.waiters.stage(id);
            self.tracked.push((id, tag, waker));
            id
        }

        /// The instant at which the driver expires a request due at `deadline`.
        fn fires_at(&self, deadline: Instant) -> Instant {
            self.driver.state.deadlines.fires_at(deadline)
        }

        /// Collect deferred outputs and consume local results in wake order.
        fn collect(&mut self) {
            for output in self.deferred.outputs.drain(..) {
                self.completed.push(Completed {
                    observer: TestObserver::Orphaned,
                    output,
                });
            }

            for waker in self.deferred.wakes.drain(..) {
                // Match by observer identity to preserve completion order even
                // when earlier requests have already vacated and reused slots.
                let index = self
                    .tracked
                    .iter()
                    .position(|(_, _, current)| current.will_wake(&waker))
                    .unwrap();
                let (id, tag, _) = self.tracked.swap_remove(index);
                let Observation::Ready(output) = self.driver.observe(id, &waker) else {
                    panic!("completion wake without retained output");
                };
                self.completed.push(Completed {
                    observer: TestObserver::Local(tag),
                    output,
                });
                waker.wake();
            }

            // Orphaned observers leave a waker to discard without consuming a result.
            for waker in self.deferred.drops.drain(..) {
                if let Some(index) = self
                    .tracked
                    .iter()
                    .position(|(_, _, current)| current.will_wake(&waker))
                {
                    self.tracked.swap_remove(index);
                }
            }
            self.deferred.resources.clear();

            // Let tests delay detached publication until after the driver drains.
            for (sender, output) in self.deferred.completions.drain(..) {
                self.completed.push(Completed {
                    observer: TestObserver::DetachedSync(sender),
                    output: RequestOutput::Sync(output),
                });
            }
        }

        /// Drop a local or forwarded observer and collect any immediately discarded output.
        fn orphan(&mut self, id: WaiterId) {
            self.driver.orphan(id, &mut self.deferred);
            self.collect();
        }

        /// Service at a chosen time and collect results.
        fn service_at(&mut self, now: Instant, defer: bool) {
            self.driver.service(now, defer, &mut self.deferred).unwrap();
            self.collect();
        }

        /// Service using wall-clock time and run deferred kernel work immediately.
        fn service(&mut self) {
            self.service_at(Instant::now(), false);
        }

        /// Fill the one-entry SQ with a control SQE, which carries no request.
        fn fill_with_control(&mut self) {
            Control::nop().push(&mut self.driver.ring.submission());
        }

        /// Park the driver as the worker would, against `seen`.
        fn park(&mut self, seen: u32, deadline: Option<Instant>) -> io::Result<bool> {
            self.driver.park(&self.parker, seen, deadline)
        }

        /// Require a real ring wait CQE before any further submission can mask
        /// its absence.
        fn reap_ring_wait(&mut self) {
            let cqe = self
                .driver
                .ring
                .completion()
                .next()
                .expect("missing ring wait CQE");
            assert_eq!(cqe.user_data(), RING_WAIT);
            self.driver
                .state
                .handle_cqe(cqe.user_data(), cqe.result(), &mut self.deferred);
        }

        /// Drive until `count` results have been collected, failing if progress stalls.
        fn until(&mut self, count: usize) {
            let limit = Instant::now() + Duration::from_secs(10);
            while self.completed.len() < count {
                assert!(Instant::now() < limit, "driver completion stalled");
                self.service();
                thread::yield_now();
            }
        }

        /// Notify observers of closure without trying to consume retained results.
        fn close(&mut self) {
            self.driver.close(&mut self.deferred);
            for waker in self.deferred.wakes.drain(..) {
                waker.wake();
            }
            self.tracked.clear();
            self.collect();
        }

        /// Close local and forwarded observation and wait for request retirement.
        fn drain(&mut self) {
            self.close();

            let limit = Instant::now() + Duration::from_secs(10);
            while !self.driver.is_empty() || self.driver.has_pending_submissions() {
                assert!(Instant::now() < limit, "driver retirement stalled");
                self.service();
                thread::yield_now();
            }
        }

        /// Inject progress only for SQEs deliberately kept out of the real ring.
        ///
        /// This models the completion status and byte count without writing data.
        fn simulated_completion(&mut self, id: WaiterId, result: i32) {
            self.driver
                .state
                .handle_cqe(id.user_data(), result, &mut self.deferred);
            self.collect();
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            // A failed assertion unwinds while the kernel may still write into
            // buffers of in-flight requests, and the unwind would free them.
            // Abort before the driver and its requests drop.
            if thread::panicking() && self.driver.state.waiters.in_flight() > 0 {
                std::process::abort();
            }
        }
    }

    /// Build an exact receive with initialized storage for payload assertions.
    fn recv(fd: UnixStream, len: usize, deadline: Option<Instant>) -> Request {
        Request::Recv(RecvRequest {
            fd: Arc::new(fd.into()),
            buf: IoBufMut::zeroed(len),
            offset: 0,
            len,
            exact: true,
            deadline,
        })
    }

    /// Borrow the initialized prefix reported by a successful receive.
    fn received(output: &Completed) -> &[u8] {
        match &output.output {
            RequestOutput::Recv(Ok((buf, len))) => &buf.as_ref()[..*len],
            _ => panic!("expected successful recv"),
        }
    }

    /// Create an isolated open for tests that control durability completion.
    pub fn make_file(name: &str) -> (PathBuf, Arc<Shared>) {
        let directory =
            std::env::temp_dir().join(format!("commonware_driver_{name}_{}", std::process::id()));
        let hold = Hold::acquire(&directory).unwrap();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(directory.join("blob"))
            .unwrap();
        (directory, Shared::detached(file, hold))
    }

    #[test]
    fn test_unconsumed_results_leave_staging_and_deadline_tracking() {
        // Keep one receive in flight as a baseline that stale IDs must not
        // disturb.
        let mut harness = Harness::new(1);
        let (active, mut peer) = UnixStream::pair().unwrap();
        harness.admit(recv(active, 1, None), 0);
        harness.service();

        assert_eq!(harness.driver.state.waiters.in_flight(), 1);

        // Requests that expire at registration keep their results in their
        // slots. Without a staging pass, their queue IDs must still count as
        // stale although their generations match the retained results. The
        // requests have no waker, so `collect` never consumes their results,
        // and 65 of them exceed the compaction threshold of 64 stale IDs.
        let mut results = Vec::new();
        let deadline = harness.start + Duration::from_nanos(1);
        for _ in 0..65 {
            let (socket, _peer) = UnixStream::pair().unwrap();
            results.push(harness.driver.admit(
                recv(socket, 1, Some(deadline)),
                Observer::Local(None),
                harness.start,
                &mut harness.deferred,
            ));
        }

        // Their 1ns deadline has passed, so registration expires every one
        // and compaction drops their queue IDs.
        let now = Instant::now();
        harness
            .driver
            .state
            .register_deadlines(now, &mut harness.deferred);
        harness.driver.state.compact_ready_queue();

        // Only the baseline receive stays pending, with no queued ID or
        // deadline left behind.
        assert_eq!(harness.driver.len(), 1);
        assert!(harness.driver.state.ready_queue.queue.is_empty());
        assert!(harness.driver.state.pending_deadlines.is_empty());
        assert!(harness.driver.next_deadline().is_none());
        assert!(!harness.driver.has_pending_submissions());

        // Below the compaction threshold, staging itself must skip the ID
        // even though its generation still matches a retained result. One more
        // expired request leaves a single stale ID, which compaction keeps.
        let (socket, _peer) = UnixStream::pair().unwrap();
        results.push(harness.driver.admit(
            recv(socket, 1, Some(deadline)),
            Observer::Local(None),
            harness.start,
            &mut harness.deferred,
        ));
        harness
            .driver
            .state
            .register_deadlines(now, &mut harness.deferred);
        harness.driver.state.compact_ready_queue();

        assert_eq!(harness.driver.state.ready_queue.queue.len(), 1);

        // Staging pops the stale ID without pushing an SQE, so no flush is
        // needed and only the baseline receive stays in flight.
        let flush = harness.driver.state.stage_ready_requests(
            &mut harness.driver.ring.submission(),
            None,
            &mut harness.deferred,
        );

        assert!(!flush);
        assert!(harness.driver.state.ready_queue.queue.is_empty());
        assert!(harness.driver.ring.submission().is_empty());
        assert_eq!(harness.driver.state.waiters.in_flight(), 1);

        // Complete the baseline receive. The driver then holds no pending
        // request or submission.
        peer.write_all(b"x").unwrap();
        harness.until(1);
        harness.service();

        assert!(harness.driver.is_empty());
        assert!(!harness.driver.has_pending_submissions());

        // Neither compaction nor skipped staging may consume the results.
        for id in results {
            assert!(matches!(
                harness.driver.observe(id, Waker::noop()),
                Observation::Ready(RequestOutput::Recv(Err((_, Error::Timeout))))
            ));
        }

        harness.drain();
    }

    #[test]
    fn test_stale_backlog_compacts_behind_live_requests() {
        let mut harness = Harness::new(1);

        // Cancellation and expiry must bound stale storage while live requests
        // stay queued, as when staging stops at a full SQ or the flush limit.
        // Nothing stages until the end, so the live requests stay queued.
        let mut live = Vec::new();
        let mut now = harness.start;
        let mut peak_queued = 0;
        for tag in 0..3 {
            // Each live receive has its byte waiting, so it completes as soon
            // as it is finally staged.
            let (queued, mut peer) = UnixStream::pair().unwrap();
            peer.write_all(b"x").unwrap();
            live.push(harness.admit(recv(queued, 1, None), tag));

            // Stale IDs sit behind live requests. Later live requests also
            // reuse slots still named by earlier stale queue entries.
            for round in 0..256 {
                // Even rounds cancel a queued request and odd rounds let one
                // expire. Both leave a stale ID behind.
                let (socket, _peer) = UnixStream::pair().unwrap();
                if round % 2 == 0 {
                    let id = harness.admit(recv(socket, 1, None), 3);
                    harness.orphan(id);
                } else {
                    let deadline = now + Duration::from_millis(10);
                    let id = harness.admit(recv(socket, 1, Some(deadline)), 4);

                    // Exercise expiry during initial registration and through
                    // the installed deadline, without staging live requests.
                    if round % 4 == 1 {
                        harness
                            .driver
                            .state
                            .register_deadlines(now, &mut harness.deferred);
                    }

                    // Move simulated time to when the deadline fires, then
                    // expire it through whichever path still holds it.
                    now = harness.fires_at(deadline);
                    harness
                        .driver
                        .state
                        .advance_timeouts(now, &mut harness.deferred);
                    harness
                        .driver
                        .state
                        .register_deadlines(now, &mut harness.deferred);
                    harness.collect();

                    // The request retires with a timeout without staging.
                    assert!(!harness.driver.state.waiters.is_pending(id));
                    assert_eq!(harness.completed.len(), 1);
                    assert!(matches!(
                        harness.completed[0].output,
                        RequestOutput::Recv(Err((_, Error::Timeout)))
                    ));
                }

                // Compact after every round and track the longest queue.
                harness.driver.state.compact_ready_queue();
                harness.completed.clear();
                peak_queued = peak_queued.max(harness.driver.state.ready_queue.queue.len());
            }
        }

        // Only the live requests remain, and compaction kept the queue far
        // shorter than the 768 stale IDs that passed through it.
        assert_eq!(harness.driver.len(), 3);
        assert!(peak_queued <= 128, "retained {peak_queued} queue entries");

        // Compaction must preserve the live identities and their FIFO order.
        let queued: Vec<_> = harness
            .driver
            .state
            .ready_queue
            .queue
            .iter()
            .copied()
            .filter(|id| harness.driver.state.waiters.is_pending(*id))
            .collect();
        assert_eq!(queued, live);

        // Staging now completes the live requests in FIFO order.
        harness.until(3);
        for (tag, completed) in harness.completed.iter().enumerate() {
            assert!(matches!(completed.observer, TestObserver::Local(id) if id == tag as u64));
            assert_eq!(received(completed), b"x");
        }

        harness.drain();
    }

    #[test]
    fn test_restore_returns_a_storage_request_to_the_front() {
        // A one-entry SQ, so a single staged receive fills it.
        let mut harness = Harness::new(1);

        // A file with one 8-byte range for the read.
        let (directory, held) = make_file("storage_restore");
        fs::write(directory.join("blob"), [7_u8; 8]).unwrap();

        // Two receives whose bytes already wait, so they complete at
        // submission.
        let (first, mut first_peer) = UnixStream::pair().unwrap();
        let (second, mut second_peer) = UnixStream::pair().unwrap();
        first_peer.write_all(b"a").unwrap();
        second_peer.write_all(b"b").unwrap();

        // Queue a receive, a read and another receive, in that order.
        harness.admit(recv(first, 1, None), 0);
        let read = harness.admit(
            Request::ReadAt(ReadAtRequest::new(
                held.clone(),
                0,
                IoBufMut::zeroed(8),
                Cache::Enabled,
            )),
            1,
        );
        let receive = harness.admit(recv(second, 1, None), 2);

        // Staging fills the SQ with the first receive. The read, taken next
        // while the storage queue depth has room, finds the SQ full and
        // returns to the front of the backlog, ahead of the receive still in
        // the queue.
        assert!(harness.driver.state.stage_ready_requests(
            &mut harness.driver.ring.submission(),
            None,
            &mut harness.deferred,
        ));
        assert_eq!(harness.driver.state.ready_queue.backlog, [read]);
        assert_eq!(harness.driver.state.ready_queue.queue, [receive]);

        // The restored read keeps the worker from parking, since the depth has
        // room for it.
        assert!(harness.driver.has_pending_submissions());

        // A flush empties the SQ. The next staging pass serves the backlog
        // first, so the read takes the only slot and the receive waits.
        Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
        assert!(harness.driver.state.stage_ready_requests(
            &mut harness.driver.ring.submission(),
            None,
            &mut harness.deferred,
        ));
        assert!(harness.driver.state.waiters.is_in_flight(read));
        assert!(!harness.driver.state.waiters.is_in_flight(receive));

        // Service submits the rest, and every request completes.
        harness.until(3);

        // Drop the ring before the open and its directory.
        harness.drain();
        drop(harness);
        drop(held);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn test_storage_beyond_queue_depth_waits_without_holding_back_network() {
        // A storage queue depth of three on a ring of two entries keeps more
        // reads in flight than one submission holds.
        let mut harness = Harness::new(2);
        harness.driver.state.ready_queue.storage_limit = 3;

        // A file of eight 8-byte ranges to read from.
        let (directory, held) = make_file("storage_cap");
        fs::write(directory.join("blob"), [7_u8; 64]).unwrap();

        // Build a read of one of the file's eight ranges.
        let read = |tag: u64| {
            Request::ReadAt(ReadAtRequest::new(
                held.clone(),
                tag % 8 * 8,
                IoBufMut::zeroed(8),
                Cache::Enabled,
            ))
        };

        // Stage without a flush, returning whether requests remain queued.
        let stage = |harness: &mut Harness| {
            harness.driver.state.stage_ready_requests(
                &mut harness.driver.ring.submission(),
                None,
                &mut harness.deferred,
            )
        };

        // List the live IDs in the storage backlog, skipping stale ones.
        let backlog = |harness: &Harness| -> Vec<WaiterId> {
            harness
                .driver
                .state
                .ready_queue
                .backlog
                .iter()
                .copied()
                .filter(|id| harness.driver.state.waiters.is_pending(*id))
                .collect()
        };

        // Eight reads queue ahead of a receive, five more than the depth.
        let reads: Vec<_> = (0..8).map(|tag| harness.admit(read(tag), tag)).collect();
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let receive = harness.admit(recv(socket, 1, None), 8);

        // Report which of the reads are in flight.
        let staged = |harness: &Harness| -> Vec<bool> {
            reads
                .iter()
                .map(|id| harness.driver.state.waiters.is_in_flight(*id))
                .collect()
        };

        // Stage and flush without reaping, so no read can release capacity.
        // Each flush submits at most two SQEs.
        let mut more = true;
        for _ in 0..8 {
            more = harness.driver.state.fill_submission_queue(
                &mut harness.driver.ring.submission(),
                None,
                &mut harness.deferred,
            );
            Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
            if !more {
                break;
            }
        }
        assert!(!more, "staging did not converge");

        // The first three reads and the receive are in flight, since network
        // requests bypass the storage depth.
        assert_eq!(
            staged(&harness),
            [true, true, true, false, false, false, false, false]
        );
        assert!(harness.driver.state.waiters.is_in_flight(receive));
        assert_eq!(harness.driver.state.waiters.in_flight(), 4);
        assert_eq!(harness.driver.state.waiters.storage_in_flight(), 3);

        // The other reads wait in the backlog in order. At the depth, they
        // need a storage CQE, not another turn.
        assert_eq!(harness.driver.state.ready_queue.backlog, &reads[3..]);
        assert!(!harness.driver.has_pending_submissions());

        // An orphaned read in the backlog retires at once, without a
        // cancellation SQE or a change to the storage count.
        harness.orphan(reads[4]);
        assert_eq!(harness.driver.len(), 8);
        assert!(harness.driver.state.pending_cancels.is_empty());
        assert_eq!(harness.driver.state.waiters.storage_in_flight(), 3);

        // Its output surfaces without an observer.
        assert_eq!(harness.completed.len(), 1);
        assert!(matches!(
            harness.completed[0].observer,
            TestObserver::Orphaned
        ));

        // Reads orphaned at the depth leave stale IDs in the backlog. Each
        // round queues one more read behind the depth, orphans it and
        // compacts.
        let mut peak = 0;
        for _ in 0..256 {
            let id = harness.admit(read(9), 9);
            stage(&mut harness);
            harness.orphan(id);

            harness.driver.state.compact_ready_queue();
            harness.completed.clear();
            peak = peak.max(harness.driver.state.ready_queue.backlog.len());
        }

        // Compaction bounds the stale IDs and keeps the live reads in FIFO
        // order.
        assert!(peak <= 128, "retained {peak} backlog entries");
        assert_eq!(backlog(&harness), [reads[3], reads[5], reads[6], reads[7]]);
        assert_eq!(harness.driver.len(), 8);

        // The three staged reads complete into the CQ, still unreaped.
        // Task-work enters run their completions without reaping them.
        let limit = Instant::now() + Duration::from_secs(10);
        while harness.driver.ring.completion().len() < 3 {
            assert!(Instant::now() < limit, "storage completion stalled");
            Driver::enter(&mut harness.driver.ring, Enter::TaskWork).unwrap();
            thread::yield_now();
        }

        // Two receives whose bytes already wait queue while the reads still
        // hold the depth.
        let mut peers = Vec::new();
        for tag in 10..12 {
            let (socket, mut peer) = UnixStream::pair().unwrap();
            peer.write_all(b"x").unwrap();
            harness.admit(recv(socket, 1, None), tag);
            peers.push(peer);
        }

        // Stage them without a flush, so they fill the SQ.
        stage(&mut harness);
        assert!(harness.driver.ring.submission().is_full());

        // Reaping the reads frees the depth.
        harness
            .driver
            .state
            .reap(harness.driver.ring.completion(), &mut harness.deferred);
        harness.collect();
        assert_eq!(harness.driver.state.waiters.storage_in_flight(), 0);

        // The backlog waits for SQ space instead of staging into the full SQ,
        // keeps its order, and asks for another turn.
        assert!(stage(&mut harness));
        assert_eq!(backlog(&harness), [reads[3], reads[5], reads[6], reads[7]]);
        assert!(harness.driver.has_pending_submissions());

        // Once the SQ drains, the freed depth goes to the oldest waiting
        // reads, past the orphaned one. Two fit per flush.
        Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
        assert!(stage(&mut harness));
        Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
        assert!(!stage(&mut harness));
        assert_eq!(
            staged(&harness),
            [false, false, false, true, false, true, true, false]
        );

        // The last read waits for a storage CQE, with the stale IDs still
        // queued behind it.
        assert_eq!(backlog(&harness), [reads[7]]);
        assert!(harness.driver.state.ready_queue.backlog.len() > 1);
        assert!(!harness.driver.has_pending_submissions());

        // The seven live reads and the two ready receives complete. The first
        // receive stays blocked and the orphaned read already surfaced.
        harness.until(9);
        let mut tags: Vec<_> = harness
            .completed
            .iter()
            .map(|completed| match completed.observer {
                TestObserver::Local(tag) => tag,
                _ => panic!("expected local observer"),
            })
            .collect();
        tags.sort_unstable();
        assert_eq!(tags, [0, 1, 2, 3, 5, 6, 7, 10, 11]);

        // Staging dropped the stale IDs once the depth had room again.
        assert_eq!(harness.driver.state.waiters.storage_in_flight(), 0);
        assert!(harness.driver.state.ready_queue.backlog.is_empty());

        // The blocked receive still completes once its peer writes.
        peer.write_all(b"x").unwrap();
        harness.until(10);
        assert_eq!(received(&harness.completed[9]), b"x");

        // Drop the ring before the open and its directory.
        harness.drain();
        drop(harness);
        drop(held);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn test_service_bounds_flushes_per_turn() {
        let mut harness = Harness::new(1);

        // Queue two more blocked receives than one turn can flush through the
        // one-entry SQ.
        let mut peers = Vec::new();
        for tag in 0..MAX_FLUSHES + 2 {
            let (socket, peer) = UnixStream::pair().unwrap();
            harness.admit(recv(socket, 1, None), tag as u64);
            peers.push(peer);
        }

        // Each flush passes the one-entry SQ to the kernel. The rest stays
        // queued for the next turn, which must come before any park.
        harness.service();

        assert_eq!(harness.driver.state.waiters.in_flight(), MAX_FLUSHES);
        assert_eq!(harness.driver.state.ready_queue.queue.len(), 2);
        assert!(harness.driver.has_pending_submissions());
        assert!(!harness.park(0, None).unwrap());

        // The next turn submits the rest.
        harness.service();

        assert_eq!(harness.driver.state.waiters.in_flight(), MAX_FLUSHES + 2);
        assert!(!harness.driver.has_pending_submissions());

        // Unblock every receive so the driver can drain.
        for (tag, peer) in peers.iter_mut().enumerate() {
            peer.write_all(&[tag as u8]).unwrap();
        }
        harness.until(MAX_FLUSHES + 2);

        harness.drain();
    }

    #[test]
    fn test_due_expiry_retires_without_staging() {
        let mut harness = Harness::new(1);
        let (first, _first_peer) = UnixStream::pair().unwrap();
        let first = harness.admit(recv(first, 1, None), 0);
        harness.service();

        let (timed, _timed_peer) = UnixStream::pair().unwrap();
        let timed = harness.admit(
            recv(timed, 1, Some(harness.start + Duration::from_secs(1))),
            1,
        );

        // A queued request already due at service needs no SQE to retire.
        harness.service_at(harness.start + Duration::from_secs(2), false);

        assert!(!harness.driver.state.waiters.is_pending(timed));
        assert_eq!(harness.completed.len(), 1);
        assert!(matches!(
            harness.completed[0].output,
            RequestOutput::Recv(Err((_, Error::Timeout)))
        ));
        assert!(harness.driver.state.waiters.is_in_flight(first));
        assert_eq!(harness.driver.state.waiters.in_flight(), 1);
        assert!(!harness.driver.has_pending_submissions());

        // Cancelling the active request must still stage its cancellation.
        harness.drain();

        assert_eq!(harness.driver.state.waiters.in_flight(), 0);
    }

    #[test]
    fn test_expired_registration_never_stages() {
        let mut harness = Harness::new(1);
        let (left, _right) = UnixStream::pair().unwrap();
        let deadline = harness.start + Duration::from_nanos(1);
        harness.admit(recv(left, 8, Some(deadline)), 0);

        // A deadline equal to this turn's time has already expired.
        harness.service_at(deadline, true);

        assert!(matches!(
            harness.completed[0].output,
            RequestOutput::Recv(Err((_, Error::Timeout)))
        ));
        assert!(harness.driver.is_empty());
        assert!(harness.driver.next_deadline().is_none());

        // The expired receive never reached the SQ.
        assert!(harness.driver.ring.submission().is_empty());

        harness.drain();
    }

    #[test]
    fn test_staging_discards_stale_ids_with_full_sq() {
        for with_pending in [false, true] {
            let mut harness = Harness::new(1);

            // A control SQE, which carries no request, fills the SQ.
            harness.fill_with_control();

            assert!(harness.driver.ring.submission().is_full());

            let (socket, _peer) = UnixStream::pair().unwrap();
            let deadline = harness.start + Duration::from_secs(10);
            let stale = harness.admit(recv(socket, 1, Some(deadline)), 0);
            harness.orphan(stale);

            let pending = with_pending.then(|| {
                let (socket, mut peer) = UnixStream::pair().unwrap();
                peer.write_all(b"x").unwrap();
                harness.admit(recv(socket, 1, None), 1)
            });
            if let Some(pending) = pending {
                assert_eq!(stale.0.index, pending.0.index);
                assert_ne!(stale, pending);
            }

            let flush = harness.driver.state.stage_ready_requests(
                &mut harness.driver.ring.submission(),
                None,
                &mut harness.deferred,
            );

            // Only a live request justifies a flush. A stale ID must disappear
            // even if there is no SQ space and its slot has already been reused.
            assert_eq!(flush, with_pending);
            assert_eq!(
                harness.driver.state.ready_queue.queue.len(),
                usize::from(with_pending)
            );
            assert_eq!(
                harness.driver.state.ready_queue.queue.front().copied(),
                pending
            );
            assert_eq!(harness.driver.state.waiters.in_flight(), 0);
            assert!(harness.driver.ring.submission().is_full());

            if with_pending {
                harness.until(2);

                assert_eq!(received(&harness.completed[1]), b"x");
            }

            harness.drain();

            // The old deadline registration must also be skipped after reuse.
            assert!(harness.driver.next_deadline().is_none());
            assert!(harness.driver.state.pending_deadlines.is_empty());
        }
    }

    #[test]
    fn test_slot_reuse_keeps_each_request_on_its_own_deadline() {
        let mut harness = Harness::new(1);
        let early = harness.start + Duration::from_millis(5);
        let late = harness.start + Duration::from_millis(15);
        let (old, _old_peer) = UnixStream::pair().unwrap();
        let old = harness.admit(recv(old, 1, Some(early)), 0);
        let (survivor, _survivor_peer) = UnixStream::pair().unwrap();
        let survivor = harness.admit(recv(survivor, 1, Some(early)), 1);
        harness
            .driver
            .state
            .register_deadlines(harness.start, &mut harness.deferred);

        // The orphan's deadline leaves at once, while a survivor keeps the
        // early deadline live.
        harness.orphan(old);
        harness.completed.clear();
        assert_eq!(harness.driver.state.deadlines.len(), 1);
        let (current, _current_peer) = UnixStream::pair().unwrap();
        let current = harness.admit(recv(current, 1, Some(late)), 2);
        assert_eq!(old.0.index, current.0.index);
        assert_ne!(old, current);
        harness
            .driver
            .state
            .register_deadlines(harness.start, &mut harness.deferred);
        assert!(harness.driver.state.deadlines.contains(current.0.index));

        // Every path that unlinks resolves the full identity first, so the
        // stale one reaches neither the waiter nor the deadline.
        harness.orphan(old);
        harness.driver.state.cancel(old, &mut harness.deferred);
        assert!(harness.driver.state.deadlines.contains(current.0.index));
        assert!(harness.driver.state.waiters.is_pending(current));

        // The early deadline expires, but must not cancel the replacement in
        // the orphan's slot or remove the replacement's later deadline.
        let (early, late) = (harness.fires_at(early), harness.fires_at(late));
        harness
            .driver
            .state
            .advance_timeouts(early, &mut harness.deferred);
        harness.collect();

        assert!(!harness.driver.state.waiters.is_pending(survivor));
        assert!(harness.driver.state.waiters.is_pending(current));
        assert_eq!(harness.completed.len(), 1);
        assert_eq!(harness.driver.next_deadline(), Some(late));

        // The replacement must still expire at its own deadline.
        harness
            .driver
            .state
            .advance_timeouts(late, &mut harness.deferred);
        harness.collect();

        assert!(harness.driver.is_empty());
        assert!(harness.driver.next_deadline().is_none());
        assert_eq!(harness.completed.len(), 2);
        for (tag, completed) in (1..=2).zip(&harness.completed) {
            assert!(matches!(completed.observer, TestObserver::Local(id) if id == tag));
            assert!(matches!(
                completed.output,
                RequestOutput::Recv(Err((_, Error::Timeout)))
            ));
        }

        harness.drain();
    }

    #[test]
    fn test_deadline_registration_after_a_long_idle_period() {
        let mut harness = Harness::new(1);
        let now = harness.start + Duration::from_secs(3600) + Duration::from_millis(1);
        let deadline = now + Duration::from_secs(60);
        let (left, _right) = UnixStream::pair().unwrap();
        let id = harness.admit(recv(left, 1, Some(deadline)), 0);

        // The driver has not served for an hour. The deadline is checked
        // against this service turn and installed exactly.
        harness.service_at(now, true);

        assert!(harness.completed.is_empty());
        let scheduled = harness.driver.next_deadline().unwrap();
        assert!(scheduled >= deadline);
        assert!(scheduled < deadline + Duration::from_nanos(RESOLUTION));

        harness.orphan(id);
        harness.drain();
    }

    #[test]
    fn test_far_deadline_is_installed() {
        let mut harness = Harness::new(1);
        let (left, _right) = UnixStream::pair().unwrap();

        // Deadlines have no horizon short of the 30 year timeout limit.
        let deadline = harness.start + Duration::from_secs(30 * 365 * 24 * 60 * 60);
        let id = harness.admit(recv(left, 1, Some(deadline)), 0);
        harness.service_at(harness.start, true);

        // The request is in flight, and its firing time bounds the next wait.
        assert!(harness.completed.is_empty());
        assert!(harness.driver.state.waiters.is_in_flight(id));
        assert_eq!(
            harness.driver.next_deadline(),
            Some(harness.fires_at(deadline))
        );

        harness.orphan(id);
        harness.drain();
    }

    #[test]
    fn test_completion_wins_cancellation() {
        let mut harness = Harness::new(1);
        let (left, _right) = UnixStream::pair().unwrap();
        let id = harness.stage(recv(left, 5, None), None, 0);
        harness.driver.state.cancel(id, &mut harness.deferred);

        // A cancellation request cannot undo a successful terminal CQE.
        harness.simulated_completion(id, 5);

        assert_eq!(received(&harness.completed[0]).len(), 5);

        harness.drain();
    }

    #[test]
    fn test_failed_cancellations_leave_requests_and_results_untouched() {
        let mut harness = Harness::new(1);
        let (left, _right) = UnixStream::pair().unwrap();
        let id = harness.stage(recv(left, 5, None), None, 0);
        harness.driver.state.cancel(id, &mut harness.deferred);

        // Failed cancellations cannot release the operation's kernel resources.
        for result in [-libc::EALREADY, -libc::ENOENT, -libc::EPERM] {
            harness
                .driver
                .state
                .handle_cqe(CANCEL, result, &mut harness.deferred);

            assert_eq!(harness.driver.state.waiters.in_flight(), 1);
            assert!(harness.driver.state.waiters.is_pending(id));
        }

        // Complete without collecting the result, leaving it in its waiter slot.
        harness
            .driver
            .state
            .handle_cqe(id.user_data(), 5, &mut harness.deferred);

        // The completion was for this waiter: its request is finished, and its
        // slot retains the result under the same identity.
        let retained = |harness: &Harness| {
            let waiters = &harness.driver.state.waiters;
            !waiters.is_pending(id) && waiters.id_at(id.0.index) == Some(id)
        };
        assert!(retained(&harness));
        assert_eq!(harness.driver.state.waiters.in_flight(), 0);

        // A late failed cancellation leaves the retained result alone.
        harness
            .driver
            .state
            .handle_cqe(CANCEL, -libc::ENOENT, &mut harness.deferred);
        assert!(retained(&harness));
        assert_eq!(harness.driver.state.waiters.in_flight(), 0);

        harness.collect();
        assert_eq!(harness.completed.len(), 1);
        assert_eq!(received(&harness.completed[0]).len(), 5);
        harness.drain();
    }

    /// A successful cancellation posts only its target's CQE.
    #[test]
    fn test_successful_cancellation_posts_only_its_target_cqe() {
        let mut harness = Harness::new(1);

        // A receive without data stays in the kernel until cancelled.
        let (left, _right) = UnixStream::pair().unwrap();
        let id = harness.admit(recv(left, 1, None), 0);
        harness.service();
        assert!(harness.driver.state.waiters.is_in_flight(id));
        harness.driver.orphan(id, &mut harness.deferred);
        assert!(
            !harness
                .driver
                .state
                .stage_cancellations(&mut harness.driver.ring.submission())
        );

        // Enter until the target's CQE arrives, then once more so a
        // cancellation CQE would show.
        let mut cqes = Vec::new();
        let mut last = false;
        let deadline = Instant::now() + Duration::from_secs(1);
        while !last {
            assert!(Instant::now() < deadline, "target CQE missing");
            last = !cqes.is_empty();
            Driver::enter(&mut harness.driver.ring, Enter::TaskWork).unwrap();
            let completion = harness.driver.ring.completion();
            cqes.extend(completion.map(|cqe| (cqe.user_data(), cqe.result())));
        }
        assert_eq!(cqes, [(id.user_data(), -libc::ECANCELED)]);

        for (user_data, result) in cqes {
            harness
                .driver
                .state
                .handle_cqe(user_data, result, &mut harness.deferred);
        }
        assert!(!harness.driver.state.waiters.is_in_flight(id));

        harness.drain();
    }

    #[test]
    fn test_cancellation_cqe_invariants() {
        // Both control tokens use the index that Waiters refuses to allocate.
        assert_ne!(CANCEL, RING_WAIT);
        for token in [CANCEL, RING_WAIT] {
            assert_eq!(token as u32, RESERVED_INDEX);
        }

        let mut harness = Harness::new(1);

        // EINVAL rejects the cancellation SQE itself, regardless of slot reuse.
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                harness
                    .driver
                    .state
                    .handle_cqe(CANCEL, -libc::EINVAL, &mut harness.deferred);
            }))
            .is_err()
        );
    }

    #[test]
    fn test_request_retirement_releases_hold_before_cancellation_cqe() {
        for consume_cancel in [false, true] {
            for reuse in [false, true] {
                let mut harness = Harness::new(1);
                let directory = std::env::temp_dir().join(format!(
                    "commonware_driver_retirement_{}_{}_{}",
                    std::process::id(),
                    consume_cancel,
                    reuse,
                ));
                let hold = Hold::acquire(&directory).unwrap();
                let path = directory.join("read");
                fs::write(&path, b"hello").unwrap();
                let file = OpenOptions::new().read(true).open(path).unwrap();
                let probe = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(directory.join(".hold"))
                    .unwrap();
                let id = harness.admit(
                    Request::ReadAt(ReadAtRequest::new(
                        Shared::detached(file, hold),
                        0,
                        IoBufMut::zeroed(5),
                        Cache::Enabled,
                    )),
                    0,
                );

                // Complete the real read in the kernel, retaining its CQE and
                // userspace owner while a later cancellation enters the SQ.
                assert!(!harness.driver.state.stage_ready_requests(
                    &mut harness.driver.ring.submission(),
                    None,
                    &mut harness.deferred,
                ));
                harness.driver.ring.submit_and_wait(None, true).unwrap();
                assert!(matches!(
                    probe.try_lock(),
                    Err(fs::TryLockError::WouldBlock)
                ));
                harness.driver.orphan(id, &mut harness.deferred);
                assert!(
                    !harness
                        .driver
                        .state
                        .stage_cancellations(&mut harness.driver.ring.submission())
                );
                assert_eq!(harness.driver.ring.submission().len(), 1);

                // Only processing the target CQE permits resource retirement.
                // The deferred owner still protects the directory until disposal.
                harness
                    .driver
                    .state
                    .reap(harness.driver.ring.completion(), &mut harness.deferred);
                assert!(matches!(
                    probe.try_lock(),
                    Err(fs::TryLockError::WouldBlock)
                ));
                harness.collect();
                let RequestOutput::ReadAt(Ok(buf)) = &harness.completed[0].output else {
                    panic!("real read did not complete successfully");
                };
                assert_eq!(buf.as_ref(), b"hello");
                probe.try_lock().unwrap();
                probe.unlock().unwrap();

                if consume_cancel {
                    // The cancellation finds no target, and its failure CQE is
                    // consumed without the driver seeing it.
                    harness.driver.ring.submit_and_wait(None, true).unwrap();
                    assert!(harness.driver.ring.submission().is_empty());
                    let cqes: Vec<_> = harness
                        .driver
                        .ring
                        .completion()
                        .map(|cqe| (cqe.user_data(), cqe.result()))
                        .collect();
                    assert_eq!(cqes, [(CANCEL, -libc::ENOENT)]);
                } else {
                    assert_eq!(harness.driver.ring.submission().len(), 1);
                }

                if reuse {
                    let (left, mut right) = UnixStream::pair().unwrap();
                    right.write_all(b"x").unwrap();
                    let next = harness.admit(recv(left, 1, None), 1);
                    assert_eq!(next.0.index, id.0.index);
                    assert_ne!(next, id);
                    harness.until(2);
                    assert_eq!(received(&harness.completed[1]), b"x");
                }

                harness.drain();
                drop(harness);
                probe.try_lock().unwrap();
                drop(probe);
                fs::remove_dir_all(directory).unwrap();
            }
        }
    }

    #[test]
    fn test_timeout_between_partial_completions() {
        let mut harness = Harness::new(1);
        let (left, _right) = UnixStream::pair().unwrap();
        let deadline = harness.start + Duration::from_millis(5);
        let id = harness.stage(recv(left, 8, None), Some(deadline), 0);

        // Partial progress leaves the request queued, with no SQE in flight.
        harness.simulated_completion(id, 4);

        assert_eq!(harness.driver.state.ready_queue.queue.len(), 1);

        // Expiring between SQEs must finish locally, without an async cancel.
        let fires = harness.fires_at(deadline);
        harness
            .driver
            .state
            .advance_timeouts(fires, &mut harness.deferred);
        assert!(harness.driver.state.pending_cancels.is_empty());
        assert!(harness.driver.is_empty());
        harness.collect();

        assert!(matches!(
            harness.completed[0].output,
            RequestOutput::Recv(Err((_, Error::Timeout)))
        ));

        harness.drain();
    }

    #[test]
    fn test_orphaned_follow_up_cannot_stage_reused_slot() {
        let mut harness = Harness::new(1);
        let (left, _right) = UnixStream::pair().unwrap();
        let id = harness.stage(recv(left, 8, None), None, 0);
        harness.simulated_completion(id, 4);
        harness.orphan(id);

        // Reuse the slot while the abandoned follow-up ID is still queued.
        let (left, mut right) = UnixStream::pair().unwrap();
        right.write_all(b"fresh").unwrap();
        let new = harness.admit(recv(left, 5, None), 1);
        assert_eq!(new.0.index, id.0.index);
        harness.until(2);

        assert_eq!(received(&harness.completed[1]), b"fresh");

        harness.drain();
    }

    #[test]
    fn test_orphaned_read_retries_do_not_requeue() {
        let directory = std::env::temp_dir().join(format!(
            "commonware_driver_read_test_{}",
            std::process::id()
        ));
        let hold = Hold::acquire(&directory).unwrap();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(directory.join("read"))
            .unwrap();
        let held = Shared::detached(file, hold);

        for close in [false, true] {
            for result in [-libc::EAGAIN, 2] {
                let mut harness = Harness::new(1);
                let id = harness.stage(
                    Request::ReadAt(ReadAtRequest::new(
                        held.clone(),
                        0,
                        IoBufMut::zeroed(5),
                        Cache::Enabled,
                    )),
                    None,
                    0,
                );

                if close {
                    harness.close();
                } else {
                    harness.orphan(id);
                }

                // ReadAt reports a retry or partial progress even after
                // cancellation. CancelRequested prevents a follow-up SQE
                // and retires the request at this CQE.
                harness.simulated_completion(id, result);

                assert!(harness.driver.state.ready_queue.queue.is_empty());
                assert!(harness.driver.is_empty());
                assert_eq!(harness.completed.len(), 1);
                assert!(matches!(
                    harness.completed[0].observer,
                    TestObserver::Orphaned
                ));

                harness.drain();
            }
        }

        drop(held);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Cancelling a direct read never stages a successor. When its observer is dropped or its
    /// worker closes, a read the kernel holds keeps its open and buffer until its operation CQE
    /// decides its outcome, even when a failed cancellation's CQE arrives first. A read the
    /// kernel does not hold releases them at once when its observer is dropped, whether it is
    /// queued for its first submission or requeued after aligned progress or a switch to a
    /// buffered read.
    #[test]
    fn test_cancelled_direct_reads_retain_their_owners_until_completion() {
        let (directory, file) = make_file("direct_cancel");
        file.set_direct(
            OpenOptions::new()
                .read(true)
                .open(directory.join("blob"))
                .unwrap(),
        );
        let probe = OpenOptions::new()
            .write(true)
            .open(directory.join(".hold"))
            .unwrap();

        // Each read covers three blocks less 200 bytes at offset 0, so its superset is three
        // blocks. An output returns its request's buffer, so the buffer's address ties the two.
        let len = 3 * DIRECT_ALIGN - 200;
        let request = || {
            let mut request = ReadAtRequest::direct(file.clone(), 0, len).unwrap();
            let target = request.buffer_ptr();
            (Request::ReadAt(request), target)
        };
        let returned = |completed: &mut Completed| match &mut completed.output {
            RequestOutput::ReadAt(Ok(buf) | Err((buf, _))) => buf.as_mut_ptr(),
            _ => unreachable!("a read request must return a read output"),
        };

        for close in [false, true] {
            for cancel_failed in [false, true] {
                for (result, outcome) in [
                    (-libc::EAGAIN, Err(Error::Timeout)),
                    (DIRECT_ALIGN as i32, Err(Error::Timeout)),
                    (10, Err(Error::Timeout)),
                    (0, Err(Error::Timeout)),
                    (-libc::EINVAL, Err(Error::Timeout)),
                    (-libc::EIO, Err(Error::Timeout)),
                    (-libc::ECANCELED, Err(Error::ReadFailed)),
                    (3 * DIRECT_ALIGN as i32, Ok(())),
                ] {
                    // Orphan a staged read or close its worker, with or without a simulated
                    // failed cancellation, the only cancellation CQE the kernel posts. The
                    // kernel may write the buffer until the operation CQE, so the request
                    // keeps its open and buffer.
                    let mut harness = Harness::new(1);
                    let (request, target) = request();
                    let id = harness.stage(request, None, 0);
                    if close {
                        harness.close();
                    } else {
                        harness.orphan(id);
                    }
                    if cancel_failed {
                        harness.driver.state.handle_cqe(
                            CANCEL,
                            -libc::EALREADY,
                            &mut harness.deferred,
                        );
                        harness.collect();
                    }
                    assert_eq!(Arc::strong_count(&file), 2);
                    assert_eq!(harness.driver.state.waiters.in_flight(), 1);
                    assert!(harness.completed.is_empty());

                    // The simulated operation CQE ends the read without a successor. A covering
                    // completion succeeds, ECANCELED fails, and any other result times out,
                    // including one that would otherwise continue the read or fall back.
                    harness.simulated_completion(id, result);
                    assert!(harness.driver.is_empty());
                    assert!(harness.driver.state.ready_queue.queue.is_empty());
                    assert_eq!(harness.driver.state.waiters.in_flight(), 0);
                    let RequestOutput::ReadAt(output) = &harness.completed[0].output else {
                        panic!("a read request must return a read output");
                    };
                    match (output, outcome) {
                        (Ok(buf), Ok(())) => assert_eq!(buf.len(), len),
                        (Err((_, Error::Timeout)), Err(Error::Timeout))
                        | (Err((_, Error::ReadFailed)), Err(Error::ReadFailed)) => {}
                        (output, outcome) => panic!("{result}: {output:?} must match {outcome:?}"),
                    }

                    // The CQE released the open, and the unobserved output owns the buffer until
                    // the worker disposes of it.
                    assert_eq!(Arc::strong_count(&file), 1);
                    assert_eq!(harness.completed.len(), 1);
                    assert_eq!(returned(&mut harness.completed[0]), target);

                    harness.completed.clear();
                    harness.drain();
                }
            }
        }

        // Cancel a read still queued for its first submission, or requeued after simulated
        // aligned progress or a rejection that switched it to a buffered read. The kernel holds
        // none of them, so cancelling completes the read at once with a timeout and releases its
        // open and buffer, and the next service has nothing to submit.
        for progress in [None, Some(DIRECT_ALIGN as i32), Some(-libc::EINVAL)] {
            let mut harness = Harness::new(1);
            let (request, target) = request();
            let id = match progress {
                None => harness.admit(request, 0),
                Some(result) => {
                    let id = harness.stage(request, None, 0);
                    harness.simulated_completion(id, result);
                    assert_eq!(harness.driver.state.ready_queue.queue.len(), 1);
                    id
                }
            };
            assert_eq!(harness.driver.state.waiters.in_flight(), 0);
            assert_eq!(Arc::strong_count(&file), 2);

            harness.orphan(id);
            assert!(harness.driver.is_empty());
            assert_eq!(Arc::strong_count(&file), 1);
            assert_eq!(harness.completed.len(), 1);
            assert_eq!(returned(&mut harness.completed[0]), target);
            assert!(matches!(
                harness.completed[0].output,
                RequestOutput::ReadAt(Err((_, Error::Timeout)))
            ));

            harness.service();
            assert!(harness.driver.state.ready_queue.queue.is_empty());
            assert_eq!(harness.driver.state.waiters.in_flight(), 0);

            harness.completed.clear();
            harness.drain();
        }

        // Only the open retains the directory hold, so dropping it releases the hold.
        assert!(matches!(
            probe.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(file);
        probe.try_lock().unwrap();

        drop(probe);
        fs::remove_dir_all(directory).unwrap();
    }

    /// A direct read whose observer is forwarded before its rejection falls back within the same
    /// request and delivers the buffered result through that observer.
    #[test]
    fn test_forwarded_direct_read_falls_back_through_its_observer() {
        let (directory, file) = make_file("direct_forwarded");
        let data: Vec<u8> = (0..2 * DIRECT_ALIGN).map(|i| (i % 251) as u8).collect();
        fs::write(directory.join("blob"), &data).unwrap();
        file.set_direct(
            OpenOptions::new()
                .read(true)
                .open(directory.join("blob"))
                .unwrap(),
        );
        let request =
            Request::ReadAt(ReadAtRequest::direct(file.clone(), 100, DIRECT_ALIGN).unwrap());

        // Forward the observer of a staged read, then simulate a rejection of its direct read.
        // The request switches to a buffered read and requeues, so it stays in the driver and the
        // forwarded observer has no result yet.
        let mut harness = Harness::new(1);
        let id = harness.stage(request, None, 0);
        let (sender, mut receiver) = oneshot::channel();
        harness.driver.forward(id, sender, &mut harness.deferred);
        harness.collect();
        harness.simulated_completion(id, -libc::EINVAL);
        assert_eq!(harness.driver.len(), 1);
        assert_eq!(harness.driver.state.ready_queue.queue.len(), 1);

        // The kernel serves the buffered read through the open's file, and the request retires
        // with one result for the forwarded observer.
        let limit = Instant::now() + Duration::from_secs(10);
        while !harness.driver.is_empty() {
            assert!(Instant::now() < limit, "the buffered read must finish");
            harness.service();
        }
        assert_eq!(harness.deferred.results.len(), 1);

        // Publishing the result delivers the range's bytes to the forwarded observer.
        for (sender, output) in harness.deferred.results.drain(..) {
            let _ = sender.send(output);
        }
        let Ok(Ok(RequestOutput::ReadAt(Ok(buf)))) = receiver.try_recv() else {
            panic!("the forwarded observer must receive a successful read");
        };
        assert_eq!(buf.as_ref(), &data[100..100 + DIRECT_ALIGN]);

        harness.drain();
        drop(file);
        fs::remove_dir_all(directory).unwrap();
    }

    /// The kernel serves direct reads through a real `O_DIRECT` descriptor, for an unaligned
    /// range and for a range ending at an unaligned end of file. The open's own file is empty, so
    /// only a read served by the direct descriptor returns the data.
    #[test]
    fn test_direct_reads_are_served_by_the_direct_descriptor() {
        let (directory, file) = make_file("direct_served");
        let data: Vec<u8> = (0..3 * DIRECT_ALIGN - 50)
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(directory.join("data"), &data).unwrap();
        file.set_direct(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(directory.join("data"))
                .expect("temporary directory must support O_DIRECT"),
        );

        // The direct read of the first range fills its whole superset [0, 8192). The second range
        // ends at the end of the file, inside the last superset, so its direct read completes
        // short and unaligned.
        let mut harness = Harness::new(1);
        for (offset, len) in [(100, 5000), (2 * DIRECT_ALIGN + 10, DIRECT_ALIGN - 60)] {
            let request = ReadAtRequest::direct(file.clone(), offset as u64, len).unwrap();
            harness.admit(Request::ReadAt(request), 0);
            harness.until(1);
            let RequestOutput::ReadAt(Ok(buf)) = harness.completed.remove(0).output else {
                panic!("the direct read of {offset}..{} must succeed", offset + len);
            };
            assert_eq!(buf.as_ref(), &data[offset..offset + len]);
        }

        harness.drain();
        drop(file);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_service_retires_a_budget_of_cancelled_requests() {
        // More receives than one GETEVENTS enter that does not wait completes
        // on Linux 6.13 and later, and more than a budget of them.
        const COUNT: usize = BUDGET as usize + 64;

        // Blocked receives, each on its own socket whose peer never writes.
        let mut harness = Harness::new(512);
        let mut peers = Vec::with_capacity(COUNT);
        let ids: Vec<_> = (0..COUNT)
            .map(|tag| {
                let (socket, peer) = UnixStream::pair().unwrap();
                peers.push(peer);
                harness.admit(recv(socket, 1, None), tag as u64)
            })
            .collect();

        // One turn submits them all, and all stay in flight.
        harness.service();
        assert_eq!(harness.driver.state.waiters.in_flight(), COUNT);

        // Orphaning queues a cancellation for each. Each cancelled receive
        // needs deferred task work in the kernel to post its own CQE.
        for id in ids {
            harness.orphan(id);
        }

        // One busy turn submits the cancellations and keeps reaping while the
        // kernel returns full batches, so it retires at least a budget of
        // receives, not one batch.
        harness.service();
        let left = harness.driver.len();
        assert!(left <= COUNT - BUDGET as usize, "{left} requests left");

        // Later turns retire the rest.
        harness.until(COUNT);
        assert_eq!(harness.driver.len(), 0);
    }

    #[test]
    fn test_service_reaps_after_every_flush() {
        // One turn submits up to MAX_FLUSHES SQs of requests, several times
        // what the CQ holds and more than a budget.
        const SIZE: u32 = 64;
        const COUNT: usize = MAX_FLUSHES * SIZE as usize;
        let mut harness = Harness::new(SIZE);
        assert!(COUNT > cq_entries(&harness.driver.ring) as usize + BUDGET as usize);

        // Receives on one socket whose bytes already arrived, so each
        // completes during its own submission.
        let (socket, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&[7; COUNT]).unwrap();
        for tag in 0..COUNT {
            harness.admit(recv(socket.try_clone().unwrap(), 1, None), tag as u64);
        }

        // Reaping after each flush empties the CQ before the next flush
        // fills it, so the turn retires every request. Completions left for
        // the end of the turn would overflow the CQ and outlast its budget.
        harness.service();
        assert_eq!(harness.completed.len(), COUNT);
        assert!(harness.driver.is_empty());

        // Nothing was left in the kernel's overflow list.
        assert!(!harness.driver.ring.has_overflowed_completions());

        harness.drain();
    }

    #[test]
    fn test_task_work_that_posts_no_completion_delays_the_drain() {
        // Receives whose wakeups find no data rearm their polls without
        // posting a CQE, yet each still counts against the kernel's batch of
        // 20 task-work items per enter. Enough of them fill a whole batch.
        const SPURIOUS: usize = 20;
        const COUNT: usize = BUDGET as usize + 64;
        let mut harness = Harness::new(512);

        // Blocked receives on their own sockets. Keep a second handle on each
        // spurious socket so the test can take its byte before the kernel.
        let mut spurious = Vec::new();
        for tag in 0..SPURIOUS {
            let (socket, peer) = UnixStream::pair().unwrap();
            let thief = socket.try_clone().unwrap();
            harness.admit(recv(socket, 1, None), tag as u64);
            spurious.push((thief, peer));
        }

        // Then more ready-to-be receives than one budget.
        let mut peers = Vec::new();
        for tag in SPURIOUS..SPURIOUS + COUNT {
            let (socket, peer) = UnixStream::pair().unwrap();
            harness.admit(recv(socket, 1, None), tag as u64);
            peers.push(peer);
        }

        // Submit every receive.
        while harness.driver.has_pending_submissions() {
            harness.service();
        }
        assert_eq!(harness.driver.state.waiters.in_flight(), SPURIOUS + COUNT);

        // Wake the spurious receives first, so their task work leads the
        // kernel's list, and drain each byte before the receive can see it.
        for (thief, peer) in &mut spurious {
            peer.write_all(b"x").unwrap();
            let mut byte = [0u8; 1];
            std::io::Read::read_exact(thief, &mut byte).unwrap();
        }

        // Then make every other receive ready.
        for peer in &mut peers {
            peer.write_all(b"x").unwrap();
        }

        // The first enter of the next busy turn runs only the spurious task
        // work and posts nothing, which ends that turn's drain.
        harness.service();
        assert_eq!(harness.driver.len(), SPURIOUS + COUNT);

        // Later turns run the rest of the task work and retire every ready
        // receive.
        harness.until(COUNT);
        assert_eq!(harness.driver.len(), SPURIOUS);

        // Unblock the spurious receives so the driver can drain.
        for (_, peer) in &mut spurious {
            peer.write_all(b"x").unwrap();
        }
        harness.until(SPURIOUS + COUNT);

        harness.drain();
    }

    #[test]
    fn test_service_drains_one_budget_of_task_work() {
        // More ready in-flight receives than one budget.
        const COUNT: usize = BUDGET as usize + 64;

        // A ring of size 8 has a CQ smaller than one kernel batch of task
        // work, so its completions also overflow while the turn drains.
        for size in [512, 8] {
            let mut harness = Harness::new(size);

            // Blocked receives, one per socket.
            let mut peers = Vec::new();
            for tag in 0..COUNT {
                let (socket, peer) = UnixStream::pair().unwrap();
                harness.admit(recv(socket, 1, None), tag as u64);
                peers.push(peer);
            }

            // Submit every receive. A small ring needs several turns.
            while harness.driver.has_pending_submissions() {
                harness.service();
            }
            assert_eq!(harness.driver.state.waiters.in_flight(), COUNT);

            // Make every receive ready at once. Each needs deferred task work
            // in the kernel to post its CQE.
            for peer in &mut peers {
                peer.write_all(b"x").unwrap();
            }

            // One busy turn keeps entering while batches come back full or the
            // CQ overflows, so it retires at least a budget. It then stops,
            // leaving the rest for later turns.
            harness.service();
            let retired = COUNT - harness.driver.len();
            assert!(retired >= BUDGET as usize, "size {size}: {retired} retired");
            assert!(retired < COUNT, "size {size}: {retired} retired");

            // Later turns retire the rest.
            harness.until(COUNT);
            harness.drain();
        }
    }

    #[test]
    fn test_orphan_in_flight_cancels_once_and_releases_deadline() {
        for expire_bucket in [false, true] {
            // An in-flight receive with a deadline, and with `expire_bucket`
            // a sibling that shares it.
            let mut harness = Harness::new(1);
            let deadline = harness.start + Duration::from_secs(10);
            let (left, _right) = UnixStream::pair().unwrap();
            let id = harness.admit(recv(left, 8, Some(deadline)), 0);
            let (survivor, _survivor_peer) = UnixStream::pair().unwrap();
            let sibling =
                expire_bucket.then(|| harness.admit(recv(survivor, 1, Some(deadline)), 1));
            harness.service();

            assert!(harness.driver.state.waiters.is_in_flight(id));

            // Repeated observer drops queue one cancellation and unlink the
            // orphan's deadline once, leaving the sibling's installed.
            harness.orphan(id);
            harness.orphan(id);

            assert!(!harness.driver.state.deadlines.contains(id.0.index));
            assert!(!harness.driver.state.deadlines.remove(id.0.index));

            if let Some(sibling) = sibling {
                assert!(harness.driver.state.deadlines.contains(sibling.0.index));

                // A live sibling expires before the orphan's cancellation or
                // operation CQE arrives, without reaching the orphan again.
                let fires = harness.fires_at(deadline);
                harness
                    .driver
                    .state
                    .advance_timeouts(fires, &mut harness.deferred);

                assert!(harness.driver.state.waiters.is_in_flight(id));
            }

            assert_eq!(
                harness.driver.state.pending_cancels.len(),
                1 + usize::from(expire_bucket)
            );
            assert!(harness.driver.next_deadline().is_none());

            // The orphan retires without an observer, and the sibling times
            // out. Both receives can be in flight, so the sibling's local
            // observer stays until its cancellation completes through the
            // kernel.
            harness.until(1 + usize::from(expire_bucket));
            harness.drain();

            assert_eq!(harness.completed.len(), 1 + usize::from(expire_bucket));
            assert_eq!(
                harness
                    .completed
                    .iter()
                    .filter(|completed| matches!(completed.observer, TestObserver::Orphaned))
                    .count(),
                1
            );

            if expire_bucket {
                let survivor = harness
                    .completed
                    .iter()
                    .find(|completed| matches!(completed.observer, TestObserver::Local(1)))
                    .unwrap();

                assert!(matches!(
                    survivor.output,
                    RequestOutput::Recv(Err((_, Error::Timeout)))
                ));
            }
        }
    }

    #[test]
    fn test_expiring_bucket_preserves_unconsumed_success() {
        let mut harness = Harness::new(1);
        let deadline = harness.start + Duration::from_secs(30);
        let (socket, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"x").unwrap();
        let completed = harness.admit(recv(socket, 1, Some(deadline)), 0);
        let (survivor, _peer) = UnixStream::pair().unwrap();
        harness.admit(recv(survivor, 1, Some(deadline)), 1);

        // Retain the first result while another request keeps its deadline live.
        let limit = Instant::now() + Duration::from_secs(10);
        while harness.driver.state.waiters.is_pending(completed) {
            assert!(Instant::now() < limit, "receive stalled");
            harness
                .driver
                .service(Instant::now(), false, &mut harness.deferred)
                .unwrap();
            thread::yield_now();
        }

        assert_eq!(harness.driver.state.deadlines.len(), 1);
        let fires = harness.fires_at(deadline);
        harness
            .driver
            .state
            .advance_timeouts(fires, &mut harness.deferred);

        assert!(harness.driver.next_deadline().is_none());

        harness.collect();
        assert!(matches!(
            harness.completed[0].observer,
            TestObserver::Local(0)
        ));
        assert_eq!(received(&harness.completed[0]), b"x");

        // The expired survivor was in flight. Its cancellation retires it
        // through its own operation CQE.
        harness.until(2);
        harness.drain();
        assert_eq!(harness.completed.len(), 2);
        assert!(matches!(
            harness.completed[1].observer,
            TestObserver::Local(1)
        ));
        assert!(matches!(
            harness.completed[1].output,
            RequestOutput::Recv(Err((_, Error::Timeout)))
        ));
    }

    #[test]
    fn test_stale_waiter_identity_cannot_orphan_reused_slot() {
        let mut harness = Harness::new(1);
        let (old, _old_peer) = UnixStream::pair().unwrap();
        let old = harness.admit(recv(old, 1, None), 0);
        harness.orphan(old);
        harness.completed.clear();

        let (socket, mut peer) = UnixStream::pair().unwrap();
        let current = harness.admit(recv(socket, 1, None), 1);
        assert_eq!(old.0.index, current.0.index);
        assert_ne!(old, current);

        // A delayed drop from the old observer cannot affect its replacement.
        harness.orphan(old);

        assert_eq!(harness.driver.len(), 1);
        assert!(harness.completed.is_empty());
        peer.write_all(b"x").unwrap();
        harness.until(1);

        assert!(matches!(
            harness.completed[0].observer,
            TestObserver::Local(1)
        ));

        harness.drain();
    }

    #[test]
    fn test_deferred_taskrun_is_serviced_during_busy_turn() {
        // The SQE fits, so staging does not itself force a submission syscall.
        let mut harness = Harness::new(2);
        let (left, mut right) = UnixStream::pair().unwrap();
        harness.admit(recv(left, 1, None), 0);
        harness.service_at(harness.start, true);

        assert!(harness.completed.is_empty());
        assert!(!harness.driver.is_empty());
        assert_eq!(harness.driver.ring.submission().len(), 1);

        // The next busy turn submits the receive, which then waits for data.
        harness.service();
        assert_eq!(harness.driver.ring.submission().len(), 0);
        assert!(harness.completed.is_empty());

        // The data's completion waits in deferred task work. Only busy turns
        // run from here, so their enter alone must post it.
        right.write_all(b"x").unwrap();
        harness.until(1);

        assert_eq!(received(&harness.completed[0]), b"x");

        harness.drain();
    }

    /// A ring wait left queued by a park does not by itself make a CPU-only
    /// service turn stage work or enter the kernel.
    #[test]
    fn test_ring_wait_alone_does_not_require_kernel_service() {
        let mut harness = Harness::new(1);

        // A live ring wait must not make a CPU-only turn enter the kernel.
        // An enter would submit the control SQE staged after the park.
        assert!(harness.park(0, Some(Instant::now())).unwrap());
        harness.fill_with_control();
        harness.service();

        assert!(harness.driver.is_empty());
        assert!(!harness.driver.has_pending_submissions());
        assert!(!harness.driver.state.ring_wait.needed());
        assert_eq!(harness.driver.ring.submission().len(), 1);

        harness.drain();
    }

    #[test]
    fn test_skipped_park_keeps_deferred_service_obligation() {
        let mut harness = Harness::new(2);
        let (left, mut right) = UnixStream::pair().unwrap();
        right.write_all(b"x").unwrap();
        harness.admit(recv(left, 1, None), 0);
        harness.service_at(harness.start, true);

        // A notification prevents parking, so the deferred GETEVENTS enter
        // must still happen through service before the next busy turn.
        harness.driver.state.ring_wait.unparker.unpark();
        assert!(!harness.park(0, None).unwrap());
        assert!(!harness.driver.is_empty());
        harness.until(1);

        harness.drain();
    }

    /// Every way a ring wait can end leads the next blocking park to install
    /// another.
    #[test]
    fn test_ring_wait_completion_results() {
        let mut harness = Harness::new(1);
        for result in [0, -libc::EAGAIN, -libc::ECANCELED, -libc::ENOMEM] {
            harness.driver.state.ring_wait.staged();
            harness
                .driver
                .state
                .handle_cqe(RING_WAIT, result, &mut harness.deferred);
            assert!(harness.driver.state.ring_wait.needed(), "result {result}");
        }
    }

    /// Any other ring wait result breaks an invariant, such as EINVAL from a
    /// kernel without IORING_OP_FUTEX_WAIT.
    #[test]
    #[should_panic(expected = "ring futex wait failed")]
    fn test_ring_wait_rejected_by_the_kernel_panics() {
        let mut harness = Harness::new(1);
        harness.driver.state.ring_wait.staged();
        harness
            .driver
            .state
            .handle_cqe(RING_WAIT, -libc::EINVAL, &mut harness.deferred);
    }

    /// Dropping a driver cancels its submitted ring wait, so no waiter remains
    /// on a futex word whose address can be reused, and then releases its
    /// handles on the word. A wait that a wake already took is not found by
    /// the cancel, which also lets the word go.
    #[test]
    fn test_driver_drop_cancels_ring_wait() {
        // Create the word shared by both cancellation cases.
        let parker = Parker::new();
        let unparker = parker.unparker();
        let handles_without_driver = handles(&parker);
        for cancel in [false, true] {
            // A park with a short deadline leaves its ring wait queued.
            let mut driver =
                Driver::new(NZU32!(128), NZU32!(128), unparker.clone(), Instant::now()).unwrap();
            assert!(
                driver
                    .park(&parker, 0, Some(Instant::now() + Duration::from_millis(2)))
                    .unwrap()
            );

            if cancel {
                // A duplicate descriptor keeps the ring alive across the drop,
                // so its teardown, which also removes the wait, cannot run
                // before the check.
                let ring = hold_ring(&driver);

                // Cancel the live wait by dropping its owner.
                drop(driver);

                // No wait remains while the duplicate keeps the ring alive, so
                // only the drop's synchronous cancel removed it.
                assert_eq!(wake(&unparker, 2), 0, "driver left its ring wait queued");
                drop(ring);
            } else {
                // Release the wait directly to prove the park queued it. The
                // driver has not reaped its completion, so the drop's cancel
                // finds no wait.
                let woken = wake(&unparker, 2);

                // Exactly the driver's ring wait was present.
                assert_eq!(woken, 1, "park did not queue its ring wait");
                drop(driver);
            }

            // The drop kept no handle, so the word can be freed.
            assert_eq!(handles(&parker), handles_without_driver);
        }
    }

    /// Cleanup destroys the driver it has taken while the worker is still
    /// installed. A subscriber to the warning of a failed cancel can then drop
    /// an operation of that worker, whose release finds nothing to release.
    #[test]
    fn test_cancel_warning_can_drop_an_operation_after_retirement() {
        /// A tracing layer that drops the held operation on the first event.
        struct Release(Arc<Mutex<Option<Operation>>>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Release {
            fn on_event(
                &self,
                _: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let operation = self.0.lock().take().unwrap();
                assert!(!Local::current().unwrap().borrow().has_driver());
                drop(operation);
            }
        }

        // A park with a short deadline leaves its ring wait queued.
        let parker = Parker::new();
        let local = Local::new(&parker, NZU32!(128), NZU32!(128), None).unwrap();
        let owner = Rc::new(RefCell::new(local));
        let _scope = Scope::install(owner.clone());
        assert!(
            owner
                .borrow_mut()
                .park(&parker, 0, Some(Instant::now() + Duration::from_millis(2)))
                .unwrap()
        );

        // An unstaged receive holds the identity of this worker.
        let (socket, _peer) = UnixStream::pair().unwrap();
        let operation = Operation::register(recv(socket, 1, None));

        // Close the worker as cleanup does. No request remains.
        owner.borrow_mut().begin_closing();
        assert!(owner.borrow().mailbox().close().is_empty());
        assert_eq!(owner.borrow_mut().close_io(), 0);

        // Run the callbacks that closing produced.
        let mut deferred = Deferred::default();
        owner.borrow_mut().swap_deferred(&mut deferred);
        drop(deferred);

        // Take the driver as cleanup does, and fail the cancel of its ring wait
        // when it is destroyed.
        let driver = owner.borrow_mut().take_driver().unwrap();
        let _fault = inject(&driver, Fault::FailCancel);

        // Destroy the driver with the worker still installed. A subscriber to
        // the warning of the failed cancel drops the operation.
        let held = Arc::new(Mutex::new(Some(operation)));
        let subscriber = tracing_subscriber::registry().with(Release(held.clone()));
        tracing::subscriber::with_default(subscriber, || drop(driver));
        assert!(
            held.lock().is_none(),
            "the warning did not reach the subscriber"
        );
    }

    /// A drop whose cancel fails keeps the word allocated before it reports
    /// the failure, so a tracing subscriber that panics on the warning cannot
    /// free the word under a wait left queued. The unwind still drops the
    /// ring, which releases its slot.
    #[test]
    fn test_failed_cancel_keeps_the_word_if_the_warning_panics() {
        // A park with a short deadline leaves its ring wait queued.
        let parker = Parker::new();
        let handles_without_driver = handles(&parker);
        let mut driver =
            Driver::new(NZU32!(128), NZU32!(128), parker.unparker(), Instant::now()).unwrap();
        let slot = driver.ring.slot();
        assert!(
            driver
                .park(&parker, 0, Some(Instant::now() + Duration::from_millis(2)))
                .unwrap()
        );

        // Report the drop's cancel as failed, under a subscriber that panics
        // on the warning. The real cancel still runs first.
        let fault = inject(&driver, Fault::FailCancel);
        let subscriber = tracing_subscriber::registry().with(PanicOnEvent);
        let panicked = tracing::subscriber::with_default(subscriber, || {
            catch_unwind(AssertUnwindSafe(|| drop(driver))).is_err()
        });
        assert!(panicked, "the warning did not reach the subscriber");
        assert!(FAULT.get().is_none(), "cancel did not run");
        drop(fault);

        // The drop kept one handle on the word before it warned.
        assert_eq!(handles(&parker), handles_without_driver + 1);

        // The unwind dropped the ring, so the next driver on this thread takes
        // the released slot.
        let next =
            Driver::new(NZU32!(128), NZU32!(128), parker.unparker(), Instant::now()).unwrap();
        assert_eq!(next.ring.slot(), slot);
    }

    /// A park reserves an SQ slot for its ring wait before arming. A full SQ is
    /// flushed, or sent back to service when the flush makes no room, and the
    /// request that filled it stays in flight while a notification after the
    /// arm ends the wait.
    #[test]
    fn test_park_reserves_ring_wait_slot_with_full_sq() {
        for stalled in [false, true] {
            let mut harness = Harness::new(1);
            let (socket, mut peer) = UnixStream::pair().unwrap();
            let id = harness.admit(recv(socket, 1, None), 0);

            // The receive fills the SQ before the ring wait has a slot. Keep
            // the SQE unsubmitted so park must flush before arming.
            assert!(!harness.driver.state.fill_submission_queue(
                &mut harness.driver.ring.submission(),
                None,
                &mut harness.deferred
            ));
            assert!(harness.driver.ring.submission().is_full());
            assert!(harness.driver.state.waiters.is_in_flight(id));
            assert!(harness.driver.state.ring_wait.needed());

            let _fault = stalled.then(|| inject(&harness.driver, Fault::StallFlush));
            if stalled {
                // An unchanged SQ has no slot for the ring wait. Park must
                // return to service with the request and the wait still needed.
                assert!(!harness.park(0, Some(Instant::now())).unwrap());
                assert!(harness.driver.state.ring_wait.needed());
                assert!(!harness.driver.is_empty());
                assert!(harness.driver.ring.submission().is_full());
                harness.service();

                // Service submits the receive but leaves the wait to park.
                assert!(harness.driver.state.ring_wait.needed());
            }

            // Keep the receive blocked. Only a notification after arming can
            // produce a CQE during this bounded wait.
            let deadline = Instant::now() + Duration::from_secs(10);
            let producer =
                unpark_when_armed(harness.driver.state.ring_wait.unparker.clone(), deadline);
            assert!(harness.park(0, Some(deadline)).unwrap());
            producer.join().unwrap();

            assert!(harness.parker.moved(0));
            assert!(!harness.driver.state.ring_wait.needed());

            // Reap directly so the wait's own CQE carries the wake. The receive
            // must still be in flight.
            harness.reap_ring_wait();
            assert!(harness.driver.state.waiters.is_in_flight(id));

            // Reserving the slot must preserve the receive that occupied the SQ.
            peer.write_all(b"x").unwrap();
            harness.until(1);

            assert_eq!(received(&harness.completed[0]), b"x");

            harness.drain();
        }
    }

    #[test]
    fn test_transient_flush_without_sq_progress_returns_through_service() {
        let mut harness = Harness::new(1);
        harness.fill_with_control();

        assert_eq!(harness.driver.ring.submission().len(), 1);

        // Stall the flush needed to get past the already staged control SQE.
        let _fault = inject(&harness.driver, Fault::StallFlush);
        let (left, mut right) = UnixStream::pair().unwrap();
        right.write_all(b"x").unwrap();
        let id = harness.admit(recv(left, 1, None), 0);
        harness.service();

        // The failed flush must not consume or mark the queued operation as
        // in-flight. Its next attempt follows one GETEVENTS service point.
        assert!(!harness.driver.state.waiters.is_in_flight(id));
        assert_eq!(harness.driver.state.ready_queue.queue.front(), Some(&id));
        assert!(FAULT.get().is_none());

        harness.until(1);

        assert_eq!(received(&harness.completed[0]), b"x");

        harness.drain();
    }

    #[test]
    fn test_partial_completion_requeues_behind_queued_request() {
        // A one-entry SQ, so the second receive waits in the queue while the
        // first is submitted.
        let mut harness = Harness::new(1);
        let (first, mut first_peer) = UnixStream::pair().unwrap();
        first_peer.write_all(b"a").unwrap();
        let first = harness.admit(recv(first, 2, None), 0);

        let (second, mut second_peer) = UnixStream::pair().unwrap();
        second_peer.write_all(b"x").unwrap();
        let second = harness.admit(recv(second, 1, None), 1);

        // Submit the first receive alone. One of its two bytes waits, so it
        // completes at submission with partial progress.
        assert!(harness.driver.state.stage_ready_requests(
            &mut harness.driver.ring.submission(),
            None,
            &mut harness.deferred,
        ));
        Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
        let reaped = harness
            .driver
            .state
            .reap(harness.driver.ring.completion(), &mut harness.deferred);
        assert_eq!(reaped, 1);

        // The first request needs another SQE. Its follow-up rejoins the
        // queue behind the second request.
        assert_eq!(harness.driver.state.ready_queue.queue, [second, first]);
        harness.until(1);

        assert!(matches!(
            harness.completed[0].observer,
            TestObserver::Local(1)
        ));
        assert_eq!(received(&harness.completed[0]), b"x");
        assert!(harness.driver.state.waiters.in_flight() <= 1);

        // The retry must append to the original buffer and finish second.
        first_peer.write_all(b"b").unwrap();
        harness.until(2);

        assert!(matches!(
            harness.completed[1].observer,
            TestObserver::Local(0)
        ));
        assert_eq!(received(&harness.completed[1]), b"ab");
        assert_eq!(harness.driver.state.waiters.in_flight(), 0);

        harness.drain();
    }

    #[test]
    fn test_same_open_sync_waits_for_failure_accounting() {
        for write in [false, true] {
            let (directory, held) = make_file("sync_order");
            held.record_mutation();
            held.complete_mutation();

            // Both barriers are accepted while staging capacity remains available.
            let mut harness = Harness::new(2);
            let first = harness.admit(Request::Sync(SyncRequest::new(held.clone())), 0);
            let successor = if write {
                Request::WriteAt(WriteAtRequest::new(
                    held.clone(),
                    0,
                    IoBufs::from(IoBuf::from(b"new")).into(),
                    WriteIntent::Durable,
                    Cache::Enabled,
                ))
            } else {
                Request::Sync(SyncRequest::new(held.clone()))
            };
            let second = harness.admit(successor, 1);
            assert_eq!(harness.driver.len(), 2);
            assert_eq!(
                harness.driver.state.ready_queue.queue.pop_front(),
                Some(first)
            );
            assert!(
                !harness.driver.state.ready_queue.queue.contains(&second)
                    && !harness.driver.state.ready_queue.backlog.contains(&second),
                "durability request became ready before its predecessor was accounted"
            );

            // Keep the SQE out of the ring so its failure is supplied only by the
            // synthetic CQE. This models terminal ordering without a disk fault.
            harness.driver.state.waiters.stage(first);
            assert_eq!(harness.driver.state.waiters.in_flight(), 1);
            assert!(!harness.driver.has_pending_submissions());
            harness
                .driver
                .state
                .handle_cqe(first.user_data(), -libc::EIO, &mut harness.deferred);
            assert!(matches!(
                held.retained_failure(),
                Some(Error::BlobSyncFailed(_, _, error))
                    if error.raw_os_error() == Some(libc::EIO)
            ));

            // The already accepted successor observes the retained failure without
            // staging a second kernel barrier or consuming the first result.
            harness
                .driver
                .service(Instant::now(), true, &mut harness.deferred)
                .unwrap();
            assert!(harness.driver.is_empty());
            assert_eq!(harness.driver.state.waiters.in_flight(), 0);
            harness.collect();
            assert_eq!(harness.completed.len(), 2);
            assert!(matches!(
                &harness.completed[0].output,
                RequestOutput::Sync(Err(Error::BlobSyncFailed(_, _, error)))
                    if error.raw_os_error() == Some(libc::EIO)
            ));
            assert!(matches!(
                &harness.completed[1].output,
                RequestOutput::Sync(Err(Error::BlobSyncFailed(_, _, error)))
                    | RequestOutput::WriteAt(Err(Error::BlobSyncFailed(_, _, error)))
                    if error.raw_os_error() == Some(libc::EIO)
            ));

            harness.drain();
            drop(harness);
            drop(held);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn test_durable_write_keeps_permit_through_follow_up_sqes() {
        for multibatch in [false, true] {
            let (directory, file) = make_file("durable_follow_up");
            file.record_mutation();
            file.complete_mutation();
            let mut harness = Harness::new(2);
            let (bufs, completions) = if !multibatch {
                (
                    IoBufs::from(IoBuf::from(b"hello")),
                    vec![-libc::EOPNOTSUPP, -libc::EINTR, 2, 3, 0],
                )
            } else {
                (
                    (0..IOVEC_BATCH_SIZE + 1)
                        .map(|_| IoBuf::from(b"x"))
                        .collect(),
                    vec![
                        -libc::EOPNOTSUPP,
                        -libc::EAGAIN,
                        IOVEC_BATCH_SIZE as i32,
                        1,
                        0,
                    ],
                )
            };
            let first = harness.driver.admit(
                Request::WriteAt(WriteAtRequest::new(
                    file.clone(),
                    0,
                    bufs.into(),
                    WriteIntent::Durable,
                    Cache::Disabled,
                )),
                Observer::Local(None),
                harness.start,
                &mut harness.deferred,
            );
            let second = harness.admit(Request::Sync(SyncRequest::new(file.clone())), 1);

            // Orphaned work and unconsumed local outputs have the same permit lifetime.
            if multibatch {
                harness.driver.orphan(first, &mut harness.deferred);
            }
            for (index, result) in completions.iter().enumerate() {
                assert_eq!(
                    harness.driver.state.ready_queue.queue.pop_front(),
                    Some(first)
                );
                assert!(harness.driver.state.ready_queue.queue.is_empty());
                assert!(harness.driver.state.ready_queue.backlog.is_empty());
                harness.driver.state.waiters.stage(first);
                harness
                    .driver
                    .state
                    .handle_cqe(first.user_data(), *result, &mut harness.deferred);
                harness
                    .driver
                    .state
                    .poll_acquisitions(&mut harness.deferred);

                if index + 1 < completions.len() {
                    assert_eq!(harness.driver.state.acquiring.len(), 1);
                    assert!(!harness.driver.state.ready_queue.queue.contains(&second));
                    assert!(!harness.driver.state.ready_queue.backlog.contains(&second));
                    assert!(file.gate().try_lock().is_err());
                }
            }

            assert!(harness.driver.state.acquiring.is_empty());
            assert!(!harness.driver.state.waiters.is_pending(first));

            // The whole-file sync credits the write completed before it under the permit, so the
            // successor resolves without an SQE.
            assert!(harness.driver.state.ready_queue.queue.is_empty());
            assert!(harness.driver.state.ready_queue.backlog.is_empty());
            assert!(!harness.driver.state.waiters.is_pending(second));
            if !multibatch {
                assert!(matches!(
                    harness.driver.observe(first, Waker::noop()),
                    Observation::Ready(RequestOutput::WriteAt(Ok(())))
                ));
            }
            harness.collect();
            assert_eq!(harness.completed.len(), 1 + usize::from(multibatch));
            assert!(harness.completed.iter().all(|completion| matches!(
                completion.output,
                RequestOutput::WriteAt(Ok(())) | RequestOutput::Sync(Ok(()))
            )));
            assert!(!file.is_dirty());
            harness.drain();
            drop(harness);
            drop(file);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn test_durable_write_at_depth_one_blocks_only_its_successor() {
        /// The output of the request admitted with `tag`, once collected.
        fn output(harness: &Harness, tag: u64) -> Option<&RequestOutput> {
            harness
                .completed
                .iter()
                .find_map(|completed| match completed.observer {
                    TestObserver::Local(found) if found == tag => Some(&completed.output),
                    _ => None,
                })
        }

        for poison in [false, true] {
            // A storage queue depth of one on a ring with room to spare, so
            // only the depth holds storage requests back.
            let mut harness = Harness::new(4);
            harness.driver.state.ready_queue.storage_limit = 1;

            // The open under test. To poison it, reopen its file read-only, so
            // the kernel refuses the write. Otherwise give it a completed
            // mutation that no sync covers, so it is dirty until a data sync
            // settles.
            let (directory, mut file) = make_file("depth_one");
            if poison {
                drop(file);
                let hold = Hold::acquire(&directory).unwrap();
                file = Shared::detached(fs::File::open(directory.join("blob")).unwrap(), hold);
            } else {
                file.record_mutation();
                file.complete_mutation();
                assert!(file.is_dirty());
            }

            // Another file, with eight bytes to read.
            let (other_directory, other) = make_file("depth_one_other");
            fs::write(other_directory.join("blob"), [7_u8; 8]).unwrap();

            // Build a durable write to the open under test. It takes a write
            // SQE and then a data sync SQE, and one more write SQE for each
            // time the kernel writes fewer bytes than asked.
            let durable = |bytes: &'static [u8]| {
                Request::WriteAt(WriteAtRequest::new(
                    file.clone(),
                    0,
                    IoBufs::from(IoBuf::from(bytes)).into(),
                    WriteIntent::Durable,
                    Cache::Enabled,
                ))
            };

            // Stage as a service turn does, without a flush, returning whether
            // requests remain queued for want of SQ space.
            let stage = |harness: &mut Harness| {
                harness.driver.state.stage_ready_requests(
                    &mut harness.driver.ring.submission(),
                    None,
                    &mut harness.deferred,
                )
            };

            // Submit the one staged SQE, wait for its completion, reap it and
            // let a released permit pass to its waiter. One completion need not
            // end a request: a short transfer or a transient status queues it
            // again for another SQE.
            let complete = |harness: &mut Harness| {
                Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
                let limit = Instant::now() + Duration::from_secs(10);
                while harness.driver.ring.completion().is_empty() {
                    assert!(Instant::now() < limit, "storage completion stalled");
                    Driver::enter(&mut harness.driver.ring, Enter::TaskWork).unwrap();
                    thread::yield_now();
                }
                let reaped = harness
                    .driver
                    .state
                    .reap(harness.driver.ring.completion(), &mut harness.deferred);
                assert_eq!(reaped, 1);
                harness
                    .driver
                    .state
                    .poll_acquisitions(&mut harness.deferred);
                harness.collect();
            };

            // Whether either staging queue holds the request.
            let queued = |harness: &Harness, id: WaiterId| {
                let ready_queue = &harness.driver.state.ready_queue;
                ready_queue.queue.contains(&id) || ready_queue.backlog.contains(&id)
            };

            // The write takes the permit and queues. Its successor waits for
            // the permit, and the read of the other file queues behind the
            // write.
            let write = harness.admit(durable(b"hello"), 0);
            let successor = harness.admit(durable(b"world"), 1);
            let read = harness.admit(
                Request::ReadAt(ReadAtRequest::new(
                    other.clone(),
                    0,
                    IoBufMut::zeroed(8),
                    Cache::Enabled,
                )),
                2,
            );
            assert_eq!(harness.driver.state.ready_queue.queue, [write, read]);
            assert_eq!(harness.driver.state.acquiring.len(), 1);
            assert!(!queued(&harness, successor));

            // The write's first SQE takes the depth, so the read moves to the
            // backlog. The successor is in neither queue.
            assert!(!stage(&mut harness));
            assert!(harness.driver.state.waiters.is_in_flight(write));
            assert!(harness.driver.state.ready_queue.queue.is_empty());
            assert_eq!(harness.driver.state.ready_queue.backlog, [read]);
            assert!(!queued(&harness, successor));

            complete(&mut harness);
            if poison {
                // The kernel refused the write, which poisons the open. The
                // successor takes the permit and resolves with the retained
                // failure and no SQE: nothing is in flight, and the read still
                // waits in the backlog.
                assert!(file.retained_failure().is_some());
                assert!(harness.driver.state.acquiring.is_empty());
                assert!(!harness.driver.state.waiters.is_pending(successor));
                assert!(!queued(&harness, successor));
                assert_eq!(harness.driver.state.waiters.in_flight(), 0);
                assert_eq!(harness.driver.state.ready_queue.backlog, [read]);
                assert_eq!(harness.completed.len(), 2);
                assert!(matches!(
                    &harness.completed[0],
                    Completed {
                        observer: TestObserver::Local(0),
                        output: RequestOutput::WriteAt(Err(Error::Io(_))),
                    }
                ));
                assert!(matches!(
                    &harness.completed[1],
                    Completed {
                        observer: TestObserver::Local(1),
                        output: RequestOutput::WriteAt(Err(Error::BlobSyncFailed(_, _, error))),
                    } if error.raw_os_error() == Some(libc::EBADF)
                ));
            } else {
                // The write is not settled. It still needs its data sync, and
                // first the rest of its bytes if the kernel wrote fewer, so it
                // rejoins the queue and keeps the permit. The open stays dirty.
                assert_eq!(harness.driver.state.ready_queue.queue, [write]);
                assert_eq!(harness.driver.state.ready_queue.backlog, [read]);
                assert!(!queued(&harness, successor));
                assert!(file.gate().try_lock().is_err());
                assert!(file.is_dirty());

                // The depth has room again and the backlog goes first: the read
                // stages ahead of the write's next SQE, which takes its place
                // in the backlog.
                assert!(!stage(&mut harness));
                assert!(harness.driver.state.waiters.is_in_flight(read));
                assert!(!harness.driver.state.waiters.is_in_flight(write));
                assert_eq!(harness.driver.state.ready_queue.backlog, [write]);
                assert!(!queued(&harness, successor));

                // From here the read and the write take turns at the depth, one
                // SQE each, so the read progresses between the write's SQEs.
                // One transfer usually ends the read and the data sync then
                // settles the write, and a short transfer or a transient status
                // only adds turns. Until the write settles, the successor waits
                // for the permit in neither queue and the open is dirty.
                let mut turns = 0;
                loop {
                    complete(&mut harness);
                    if output(&harness, 0).is_some() {
                        break;
                    }

                    turns += 1;
                    assert!(turns < 64, "the durable write makes no progress");
                    assert_eq!(harness.driver.state.acquiring.len(), 1);
                    assert!(!queued(&harness, successor));
                    assert!(file.gate().try_lock().is_err());
                    assert!(file.is_dirty());
                    assert!(!stage(&mut harness));
                    assert_eq!(harness.driver.state.waiters.in_flight(), 1);
                }

                // The data sync settled the write, which leaves the open clean,
                // and releases the permit. Only now does the successor queue. A
                // read that is not done yet waits in the backlog, where the
                // write's last SQE left it.
                assert!(!file.is_dirty());
                assert!(!harness.driver.state.waiters.is_pending(write));
                assert!(harness.driver.state.acquiring.is_empty());
                assert_eq!(harness.driver.state.ready_queue.queue, [successor]);
                if output(&harness, 2).is_some() {
                    assert!(harness.driver.state.ready_queue.backlog.is_empty());
                } else {
                    assert_eq!(harness.driver.state.ready_queue.backlog, [read]);
                }
            }

            // What remains completes: the read after the poisoned write, or the
            // successor after the settled one, with a read that came up short.
            harness.until(3);
            let Some(RequestOutput::ReadAt(Ok(buf))) = output(&harness, 2) else {
                panic!("the read must succeed");
            };
            assert_eq!(buf.as_ref(), [7_u8; 8]);
            if !poison {
                for tag in [0, 1] {
                    assert!(matches!(
                        output(&harness, tag),
                        Some(RequestOutput::WriteAt(Ok(())))
                    ));
                }
                assert!(!file.is_dirty());
            }

            harness.drain();
            drop(harness);
            drop(file);
            drop(other);
            fs::remove_dir_all(directory).unwrap();
            fs::remove_dir_all(other_directory).unwrap();
        }
    }

    #[test]
    fn test_blocked_durability_does_not_count_as_ready_during_compaction() {
        let (directory, file) = make_file("blocked_compaction");
        file.record_mutation();
        file.complete_mutation();
        let permit = file.gate().clone().try_lock_owned().unwrap();
        let mut harness = Harness::new(1);
        let (active, mut active_peer) = UnixStream::pair().unwrap();
        harness.admit(recv(active, 1, None), 0);
        harness.service();
        let (independent, mut independent_peer) = UnixStream::pair().unwrap();
        independent_peer.write_all(b"x").unwrap();
        let independent = harness.admit(recv(independent, 1, None), 1);
        for tag in 2..4 {
            harness.admit(Request::Sync(SyncRequest::new(file.clone())), tag);
        }
        for _ in 0..65 {
            let (socket, _peer) = UnixStream::pair().unwrap();
            let stale = harness.admit(recv(socket, 1, None), 4);
            harness.orphan(stale);
        }
        harness.completed.clear();

        // Permit waits have no queue entry. Counting them as queued would
        // leave the 65 stale IDs below the compaction threshold.
        harness.driver.state.compact_ready_queue();
        assert_eq!(harness.driver.state.ready_queue.queue, [independent]);
        assert_eq!(harness.driver.state.acquiring.len(), 2);
        assert_eq!(harness.driver.len(), 4);

        harness.until(1);
        active_peer.write_all(b"x").unwrap();
        harness.until(2);
        assert_eq!(harness.driver.len(), 2);
        assert_eq!(harness.driver.state.waiters.in_flight(), 0);
        assert!(!harness.driver.has_pending_submissions());
        assert!(harness.driver.state.ready_queue.queue.is_empty());
        drop(permit);
        harness.until(4);
        for (completed, tag) in harness.completed.iter().zip([1, 0, 2, 3]) {
            assert!(matches!(completed.observer, TestObserver::Local(id) if id == tag));
        }
        harness.drain();
        drop(harness);
        drop(file);
        fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn test_durability_admitted_after_service_registers_its_wait() {
        let (directory, file) = make_file("admission_poll");
        let permit = file.gate().clone().try_lock_owned().unwrap();
        let mut harness = Harness::new(2);
        harness.service();

        // The native driver must progress even once the enclosing task has spent its
        // cooperative budget.
        while tokio::task::coop::has_budget_remaining() {
            tokio::task::consume_budget().await;
        }

        // A deferred callback can admit work after service, immediately before parking.
        harness.admit(Request::Sync(SyncRequest::new(file.clone())), 0);
        drop(permit);
        assert!(
            file.gate().try_lock().is_err(),
            "accepted wait did not reserve the released permit"
        );
        harness.until(1);
        assert!(matches!(
            harness.completed[0].output,
            RequestOutput::Sync(Ok(()))
        ));
        harness.drain();
        drop(harness);
        drop(file);
        fs::remove_dir_all(directory).unwrap();
    }

    /// A permit released on another thread after a closed worker observed its
    /// word ends the worker's ring wait, since the driver's acquisition waker
    /// notifies the word after the mailbox closes.
    #[test]
    fn test_foreign_durability_release_wakes_closed_worker_park() {
        let (directory, file) = make_file("closed_permit_wake");
        let permit = file.gate().clone().try_lock_owned().unwrap();
        let parker = Parker::new();
        let mailbox = Arc::new(Mailbox::new(parker.unparker()));
        let mut driver = Driver::new(
            NZU32!(2),
            NZU32!(2),
            mailbox.unparker.clone(),
            Instant::now(),
        )
        .unwrap();
        let mut deferred = Deferred::default();
        let (sender, receiver) = oneshot::channel();
        driver.admit(
            Request::Sync(SyncRequest::new(file.clone())),
            Observer::DetachedSync(sender),
            Instant::now(),
            &mut deferred,
        );
        drop(receiver);
        assert!(mailbox.close().is_empty());
        driver.close(&mut deferred);
        driver.service(Instant::now(), true, &mut deferred).unwrap();

        // Observe before service, as cleanup does on every pass, so the measured
        // park compares against every earlier notification. No operation SQE can
        // produce a CQE.
        let seen = parker.observe();
        driver.service(Instant::now(), true, &mut deferred).unwrap();
        assert_eq!(driver.len(), 1);
        assert_eq!(driver.state.waiters.in_flight(), 0);
        assert!(!driver.has_pending_submissions());
        assert!(driver.ring.completion().is_empty());
        let deadline = Instant::now() + Duration::from_secs(10);
        let producer = thread::spawn(move || {
            wait_until_armed(&mailbox.unparker, deadline);
            assert!(!mailbox.is_open());
            drop(permit);
        });
        assert!(driver.park(&parker, seen, Some(deadline)).unwrap());
        producer.join().unwrap();
        let cqe = driver
            .ring
            .completion()
            .next()
            .expect("permit release did not wake the ring");
        assert_eq!(cqe.user_data(), RING_WAIT);
        assert!(parker.moved(seen));
        driver
            .state
            .handle_cqe(cqe.user_data(), cqe.result(), &mut deferred);
        driver.service(Instant::now(), true, &mut deferred).unwrap();
        assert!(driver.is_empty());
        assert_eq!(deferred.completions.len(), 1);
        let (sender, result) = deferred.completions.pop().unwrap();
        assert!(result.is_ok());
        assert!(sender.send(result).is_err());
        drop(deferred);
        drop(driver);
        drop(file);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_shutdown_finishes_orphaned_write_and_detached_sync() {
        let mut harness = Harness::new(1);
        let directory =
            std::env::temp_dir().join(format!("commonware_driver_test_{}", std::process::id()));
        let hold = Hold::acquire(&directory).unwrap();
        let path = directory.join("durable");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let held = Shared::detached(file, hold);

        // More than one iovec batch forces a follow-up write before the sync.
        let bufs = (0..IOVEC_BATCH_SIZE + 1)
            .map(|_| IoBuf::from(b"x"))
            .collect::<IoBufs>();
        let id = harness.admit(
            Request::WriteAt(WriteAtRequest::new(
                held.clone(),
                0,
                bufs.into(),
                WriteIntent::Durable,
                Cache::Enabled,
            )),
            0,
        );
        harness.orphan(id);

        let (sender, receiver) = oneshot::channel();
        harness.driver.admit(
            Request::Sync(SyncRequest::new(held)),
            Observer::DetachedSync(sender),
            harness.start,
            &mut harness.deferred,
        );

        // Retained completion receivers do not participate in drain progress.
        harness.drain();

        assert_eq!(fs::read(&path).unwrap(), vec![b'x'; IOVEC_BATCH_SIZE + 1]);
        assert_eq!(harness.driver.state.waiters.in_flight(), 0);

        // Publish only after request ownership has retired. The receiver has
        // not participated in the drain.
        let mut published = false;
        for completed in std::mem::take(&mut harness.completed) {
            if let TestObserver::DetachedSync(sender) = completed.observer {
                let RequestOutput::Sync(result) = completed.output else {
                    panic!("wrong sync result");
                };
                assert!(sender.send(result).is_ok());
                published = true;
            }
        }

        assert!(published);
        assert!(futures::executor::block_on(receiver).unwrap().is_ok());

        fs::remove_dir_all(directory).unwrap();
    }

    /// Voluntary context switches of the calling thread so far.
    fn voluntary_switches() -> libc::c_long {
        // SAFETY: rusage holds only integers and timevals, for which all-zero
        // bytes are a valid value.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        assert_eq!(
            // SAFETY: `usage` is valid, writable storage for one rusage.
            unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut usage) },
            0
        );
        usage.ru_nvcsw
    }

    /// Busy service turns and parks whose deadline already passed must not
    /// sleep while a request is unfinished, and such a park must still run the
    /// deferred task work. A zero-timeout GETEVENTS wait arms a timer and
    /// schedules whenever no completion is ready, which shows as a voluntary
    /// context switch per enter.
    #[test]
    fn test_busy_service_and_expired_park_do_not_sleep() {
        /// Turns of one busy service enter and one expired park each.
        const TURNS: usize = 200;
        /// Voluntary context switches that unrelated sources may add over the
        /// turns. A sleeping enter would cost one for every enter.
        const MAX_VOLUNTARY_SWITCHES: libc::c_long = 20;

        // Keep a receive in flight with no data, so every turn must enter the
        // ring for its deferred task work and no completion is ready.
        let mut harness = Harness::new(2);
        let (left, mut right) = UnixStream::pair().unwrap();
        harness.admit(recv(left, 1, None), 0);
        harness.service();
        assert_eq!(harness.driver.state.waiters.in_flight(), 1);

        // Each turn makes one busy service enter and one park whose deadline
        // has already passed.
        let before = voluntary_switches();
        for _ in 0..TURNS {
            harness.service();
            assert!(harness.park(0, Some(Instant::now())).unwrap());
        }
        let switches = voluntary_switches() - before;
        assert!(
            switches < MAX_VOLUNTARY_SWITCHES,
            "{switches} voluntary context switches in {TURNS} turns"
        );

        // The data's completion now waits in deferred task work, which a park
        // whose deadline already passed must still run.
        right.write_all(b"x").unwrap();
        assert_eq!(harness.driver.ring.completion().len(), 0);
        assert!(harness.park(0, Some(Instant::now())).unwrap());
        assert_eq!(harness.driver.ring.completion().len(), 1);
        harness.until(1);
        assert_eq!(received(&harness.completed[0]), b"x");
        harness.drain();
    }

    /// Once the ring's mapped count of dropped completions is nonzero,
    /// every kind of enter fails with `EBADR`, and keeps failing, since the
    /// driver cannot tell which request lost its completion. The kernel itself
    /// reports a drop only to a wait that finds no completion ready.
    #[test]
    fn test_every_enter_reports_a_dropped_completion() {
        // A flush fails, here the one park needs to reserve its ring wait's
        // SQ slot behind a receive that fills the SQ.
        let mut harness = Harness::new(1);
        let (socket, _peer) = UnixStream::pair().unwrap();
        harness.admit(recv(socket, 1, None), 0);
        assert!(!harness.driver.state.fill_submission_queue(
            &mut harness.driver.ring.submission(),
            None,
            &mut harness.deferred
        ));
        assert!(harness.driver.ring.submission().is_full());
        assert!(harness.driver.state.ring_wait.needed());
        set_dropped_completions(&harness.driver.ring, true);
        let error = harness.park(0, Some(Instant::now())).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADR));

        // The flush failed before installing the ring wait, not a later enter
        // in this park.
        assert!(harness.driver.state.ring_wait.needed());
        set_dropped_completions(&harness.driver.ring, false);
        harness.drain();

        // Keep a receive in flight, so every turn enters the ring.
        let mut harness = Harness::new(2);
        let (left, mut right) = UnixStream::pair().unwrap();
        harness.admit(recv(left, 1, None), 0);
        harness.service();
        assert_eq!(harness.driver.state.waiters.in_flight(), 1);

        // A task-work enter fails, here the next busy service turn, and so
        // does the turn after it.
        set_dropped_completions(&harness.driver.ring, true);
        for _ in 0..2 {
            let error = harness
                .driver
                .service(Instant::now(), false, &mut harness.deferred)
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EBADR));
        }

        // So does a park whose deadline already passed.
        let error = harness.park(0, Some(Instant::now())).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADR));

        // A timed wait fails too, here one that times out.
        let deadline = Instant::now() + TIMED_WAIT;
        let error = harness.park(0, Some(deadline)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADR));

        // So does a wait that returns a completion, here an unbounded one
        // whose receive has data.
        right.write_all(b"x").unwrap();
        let error = harness.park(0, None).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADR));
        set_dropped_completions(&harness.driver.ring, false);

        // With no completion dropped, the receive completes and retires.
        harness.until(1);
        assert_eq!(received(&harness.completed[0]), b"x");
        harness.drain();
    }

    #[test]
    fn test_dropped_completion_aborts_worker_cleanup() {
        // A dropped completion fails every later enter, so worker cleanup
        // cannot retire the request whose completion was lost, and must abort
        // rather than free buffers the kernel may still write. The abort runs
        // in a child process, the test binary re-run on this test alone.
        const CHILD: &str = "COMMONWARE_IOURING_DROPPED_CHILD";

        // In the child, run a worker that loses a completion.
        if std::env::var_os(CHILD).is_some() {
            crate::iouring::Runner::new(
                crate::iouring::Config::default().with_worker_threads(NZUsize!(1)),
            )
            .start(|context| async move {
                // Keep a receive pending, so cleanup has a request to
                // retire.
                let (socket, _peer) = UnixStream::pair().unwrap();
                let _operation =
                    crate::iouring::operation::Operation::register(recv(socket, 1, None));

                // Mark the worker's ring as having dropped a completion.
                {
                    let owner = crate::iouring::sched::local::Local::current().unwrap();
                    let local = owner.borrow();
                    set_dropped_completions(&local.driver().ring, true);
                }

                // A short sleep makes the worker enter the ring again,
                // which fails the worker.
                context.sleep(Duration::from_millis(1)).await;
                futures::future::pending::<()>().await;
            });

            // Cleanup must abort the process instead of returning here.
            panic!("worker cleanup returned after a dropped completion");
        }

        // Re-run this test in a child without core dumps, replacing the shell
        // so the parent sees the test binary's own status.
        let name = format!(
            "{}::test_dropped_completion_aborts_worker_cleanup",
            module_path!().split_once("::").unwrap().1
        );
        let output = std::process::Command::new("sh")
            .args(["-c", "ulimit -c 0; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();

        // The child was killed by SIGABRT.
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&output.status),
            Some(libc::SIGABRT),
            "{:?}: {stderr}",
            output.status
        );

        // Its worker failed on the dropped completion first, so the abort
        // did not follow some other panic.
        assert!(
            stderr.contains(&format!("code: {}", libc::EBADR)),
            "{stderr}"
        );
    }

    /// A blocking wait counts as iowait only while a storage operation is in
    /// flight, including a cancelled one whose operation CQE has not arrived.
    #[test]
    fn test_blocking_wait_counts_as_iowait_only_with_storage_in_flight() {
        let mut harness = Harness::new(4);
        let (directory, file) = make_file("iowait");

        // Return whether an unbounded park passed NO_IOWAIT. A NOP the park
        // submits ends its wait, so the check depends on no deadline.
        let no_iowait = |harness: &mut Harness| {
            Control::nop().push(&mut harness.driver.ring.submission());
            assert!(harness.park(0, None).unwrap());
            let enter = last_enter().unwrap();
            assert_eq!(enter.min_complete, 1);
            enter.no_iowait
        };

        // A receive without data keeps only network I/O in flight.
        let (left, _right) = UnixStream::pair().unwrap();
        harness.admit(recv(left, 1, None), 0);
        harness.service();
        assert!(no_iowait(&mut harness));

        // A read kept out of the kernel stands in for one in flight.
        let read = harness.stage(
            Request::ReadAt(ReadAtRequest::new(
                file.clone(),
                0,
                IoBufMut::zeroed(1),
                Cache::Enabled,
            )),
            None,
            1,
        );
        assert!(!no_iowait(&mut harness));

        // Cancellation leaves the read in flight until its operation CQE.
        harness.orphan(read);
        harness.service();
        assert!(harness.driver.state.waiters.is_in_flight(read));
        assert!(!no_iowait(&mut harness));

        // A failed cancellation does not release it either.
        harness
            .driver
            .state
            .handle_cqe(CANCEL, -libc::EALREADY, &mut harness.deferred);
        assert_eq!(harness.driver.state.waiters.storage_in_flight(), 1);
        assert!(!no_iowait(&mut harness));

        // Its operation CQE does.
        harness.simulated_completion(read, -libc::ECANCELED);
        assert!(no_iowait(&mut harness));

        // A resize counts as storage until its operation CQE.
        file.record_mutation();
        let resize = harness.stage(Request::Resize(ResizeRequest::new(file, 0)), None, 2);
        assert!(!no_iowait(&mut harness));

        harness.simulated_completion(resize, 0);
        assert!(no_iowait(&mut harness));

        harness.drain();
        fs::remove_dir_all(directory).unwrap();
    }

    /// On an empty ring, the enters that never wait and a wait whose deadline
    /// already passed return at once, and a timed wait sleeps until its
    /// deadline and returns without an error.
    #[test]
    fn test_enter_runs_task_work_and_waits() {
        let mut harness = Harness::new(1);

        // The empty ring cannot produce a CQE, so these return at once.
        for enter in [
            Enter::Flush,
            Enter::TaskWork,
            Enter::Wait {
                deadline: Some(Instant::now()),
                iowait: false,
            },
        ] {
            Driver::enter(&mut harness.driver.ring, enter).unwrap();
        }

        // A timed wait sleeps until its deadline, which is no error.
        let start = Instant::now();
        let wait = Enter::Wait {
            deadline: Some(start + TIMED_WAIT),
            iowait: false,
        };
        Driver::enter(&mut harness.driver.ring, wait).unwrap();
        assert!(start.elapsed() >= TIMED_WAIT);
    }

    /// Transient errors, and the timeout of a timed wait, return `Ok` so the
    /// caller reaps. Every other error fails the enter, including a timeout of
    /// an enter that set none.
    #[test]
    fn test_enter_classifies_errors() {
        let mut harness = Harness::new(1);

        // Each error the kernel can return, in every enter mode. Only the
        // timed wait sets a timeout.
        let errors = [
            libc::EINTR,
            libc::EAGAIN,
            libc::EBUSY,
            libc::ETIME,
            libc::EBADF,
            libc::EINVAL,
        ];
        let enters = || {
            [
                (Enter::Flush, false),
                (Enter::TaskWork, false),
                (
                    Enter::Wait {
                        deadline: None,
                        iowait: false,
                    },
                    false,
                ),
                (
                    Enter::Wait {
                        deadline: Some(Instant::now() + Duration::from_secs(10)),
                        iowait: false,
                    },
                    true,
                ),
            ]
        };

        for errno in errors {
            for (enter, timed) in enters() {
                // The ring returns the error instead of entering.
                fail_next_enter(errno);
                let result = Driver::enter(&mut harness.driver.ring, enter);
                assert_eq!(last_enter().unwrap().timed, timed);

                // Transient errors and a timed wait's own timeout return Ok,
                // so the next service turn retries. Everything else is
                // permanent and keeps its errno.
                let retried = matches!(errno, libc::EINTR | libc::EAGAIN | libc::EBUSY)
                    || (errno == libc::ETIME && timed);

                match result {
                    Ok(()) => assert!(retried, "errno {errno} was not reported"),
                    Err(error) => {
                        assert!(!retried, "errno {errno} was reported");
                        assert_eq!(error.raw_os_error(), Some(errno));
                    }
                }
            }
        }
    }

    #[test]
    fn test_dependency_chain_beyond_sq_size_makes_progress() {
        // Request k receives on socket k, and each completion unblocks the
        // request before it. Every request must reach the kernel although the
        // SQ holds two entries and the earlier requests stay blocked.
        const N: usize = 6;
        let mut harness = Harness::new(2);

        // Queue the receives. Their peers write nothing yet.
        let mut peers = Vec::new();
        for tag in 0..N {
            let (socket, peer) = UnixStream::pair().unwrap();
            harness.admit(recv(socket, 1, None), tag as u64);
            peers.push(peer);

            // Grow the waiter slab while the kernel holds the first request.
            if tag == 0 {
                harness.service();
            }
        }

        // One turn submits the rest over several flushes, so all are in
        // flight and nothing stays queued behind the blocked receives.
        harness.service();
        assert_eq!(harness.driver.state.waiters.in_flight(), N);
        assert!(!harness.driver.has_pending_submissions());

        // The worker may park with more requests in flight than the SQ holds.
        assert!(harness.park(0, Some(Instant::now())).unwrap());

        // Unblock the last request.
        peers[N - 1].write_all(&[(N - 1) as u8]).unwrap();

        // Each completion arrives in reverse tag order with its own byte, and
        // then unblocks its predecessor.
        for step in 0..N {
            harness.until(step + 1);
            let tag = N - 1 - step;
            let completed = &harness.completed[step];
            assert!(matches!(completed.observer, TestObserver::Local(t) if t == tag as u64));
            assert_eq!(received(completed), &[tag as u8]);

            if tag > 0 {
                peers[tag - 1].write_all(&[(tag - 1) as u8]).unwrap();
            }
        }

        harness.drain();
    }

    #[test]
    fn test_cq_overflow_completes_every_operation_once() {
        // A ring of size 2 has a CQ of four entries.
        let mut harness = Harness::new(2);
        assert_eq!(cq_entries(&harness.driver.ring), 4);

        // Two receives stay blocked. Keep their descriptors to check when the
        // driver releases them.
        let mut targets = Vec::new();
        for tag in 100..102 {
            let (socket, peer) = UnixStream::pair().unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let request = Request::Recv(RecvRequest {
                fd: fd.clone(),
                buf: IoBufMut::zeroed(1),
                offset: 0,
                len: 1,
                exact: true,
                deadline: None,
            });
            targets.push((harness.admit(request, tag), fd, peer));
        }

        // Twelve receives whose bytes already wait complete at submission,
        // three times what the CQ holds.
        let mut peers = Vec::new();
        for tag in 0..12u8 {
            let (socket, mut peer) = UnixStream::pair().unwrap();
            peer.write_all(&[tag]).unwrap();
            harness.admit(recv(socket, 1, None), tag as u64);
            peers.push(peer);
        }

        // Stage and flush every receive without reaping, so the completions
        // that do not fit in the CQ go to the kernel's overflow list.
        let mut more = true;
        for _ in 0..16 {
            more = harness.driver.state.fill_submission_queue(
                &mut harness.driver.ring.submission(),
                None,
                &mut harness.deferred,
            );
            Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
            if !more {
                break;
            }
        }
        assert!(!more, "staging did not converge");

        // The kernel took every SQE, all fourteen receives are in flight, and
        // completions overflowed without being dropped.
        assert!(harness.driver.ring.submission().is_empty());
        assert_eq!(harness.driver.state.waiters.in_flight(), 14);
        assert!(harness.driver.ring.has_overflowed_completions());
        assert!(!harness.driver.ring.has_dropped_completions());

        // Cancel the blocked receives while unrelated completions wait in the
        // overflow list. A successful cancellation posts no CQE of its own, so
        // each target must keep its descriptor until its own CQE, however the
        // completions around it arrive.
        for (id, _, _) in &targets {
            harness.orphan(*id);
        }

        // Reap by hand, so each target can be checked just before its CQE is
        // handled.
        let mut retired = 0;
        let limit = Instant::now() + Duration::from_secs(10);
        while retired < targets.len() {
            assert!(Instant::now() < limit, "cancelled receive never completed");

            // Submit the cancellations, move overflowed completions into the
            // CQ, and run the kernel's deferred task work.
            harness.driver.state.fill_submission_queue(
                &mut harness.driver.ring.submission(),
                None,
                &mut harness.deferred,
            );
            Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
            Driver::enter(&mut harness.driver.ring, Enter::TaskWork).unwrap();

            // Handle every CQE now in the CQ. The driver and the test each
            // hold a target's descriptor until the driver handles its CQE.
            let cqes: Vec<_> = harness
                .driver
                .ring
                .completion()
                .map(|cqe| (cqe.user_data(), cqe.result()))
                .collect();
            for (user_data, result) in cqes {
                if let Some((_, fd, _)) = targets.iter().find(|t| t.0.user_data() == user_data) {
                    assert_eq!(Arc::strong_count(fd), 2, "released before its own CQE");
                    retired += 1;
                }
                harness
                    .driver
                    .state
                    .handle_cqe(user_data, result, &mut harness.deferred);
            }
            harness.collect();
        }

        // Service retires whatever remains.
        harness.until(14);

        // Each receive completes exactly once, the ready ones with their own
        // byte and the cancelled ones without an observer.
        let mut tags = Vec::new();
        let mut orphaned = 0;
        for completed in &harness.completed {
            match completed.observer {
                TestObserver::Local(tag) => {
                    assert_eq!(received(completed), &[tag as u8]);
                    tags.push(tag);
                }
                TestObserver::Orphaned => orphaned += 1,
                _ => panic!("unexpected observer"),
            }
        }
        tags.sort_unstable();
        assert_eq!(tags, (0..12).collect::<Vec<_>>());
        assert_eq!(orphaned, 2);

        // The driver released both cancelled receives' descriptors, and no
        // completion was dropped.
        for (_, fd, _) in &targets {
            assert_eq!(Arc::strong_count(fd), 1);
        }
        assert!(!harness.driver.ring.has_dropped_completions());

        harness.drain();
    }

    /// A flush adds GETEVENTS while the CQ has overflowed, so the kernel moves
    /// overflowed completions into the CQ once reaping makes room.
    #[test]
    fn test_flush_moves_overflowed_completions_into_the_cq() {
        let mut harness = Harness::new(1);
        let cq_entries = cq_entries(&harness.driver.ring) as usize;

        // Each NOP completes inline during its flush. One more than the CQ
        // holds leaves a completion in the kernel's overflow list. Until then,
        // a flush only submits.
        for _ in 0..=cq_entries {
            Control::nop().push(&mut harness.driver.ring.submission());
            Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
            assert!(!last_enter().unwrap().getevents);
        }
        assert_eq!(harness.driver.ring.completion().count(), cq_entries);

        // With nothing to submit, the flush still enters for the overflow.
        Driver::enter(&mut harness.driver.ring, Enter::Flush).unwrap();
        assert_eq!(harness.driver.ring.completion().count(), 1);
        assert!(last_enter().unwrap().getevents);

        harness.drain();
    }

    /// Whether `completed` is a local receive with tag `tag` that timed out.
    fn timed_out(completed: &Completed, tag: u64) -> bool {
        matches!(completed.observer, TestObserver::Local(id) if id == tag)
            && matches!(
                completed.output,
                RequestOutput::Recv(Err((_, Error::Timeout)))
            )
    }

    #[test]
    fn test_completed_requests_leave_no_deadlines() {
        // Six receives with installed deadlines, each with a byte waiting.
        let mut harness = Harness::new(8);
        let deadline = harness.start + Duration::from_secs(30);
        let mut peers = Vec::new();

        for tag in 0..6 {
            let (socket, mut peer) = UnixStream::pair().unwrap();
            peer.write_all(b"x").unwrap();
            harness.admit(recv(socket, 1, Some(deadline)), tag);
            peers.push(peer);
        }

        harness
            .driver
            .state
            .register_deadlines(harness.start, &mut harness.deferred);

        assert_eq!(harness.driver.state.deadlines.len(), 6);
        assert!(harness.driver.next_deadline().is_some());

        // Each completion unlinks its deadline at once.
        harness.until(6);

        assert_eq!(harness.driver.state.deadlines.len(), 0);
        assert!(harness.driver.next_deadline().is_none());

        harness.drain();
    }

    #[test]
    fn test_expiry_cancels_and_reports_timeout() {
        for in_flight in [false, true] {
            // A receive that never completes, with its deadline installed
            // while queued or in flight.
            let mut harness = Harness::new(1);
            let deadline = harness.start + Duration::from_secs(10);
            let (socket, _peer) = UnixStream::pair().unwrap();
            let id = harness.admit(recv(socket, 1, Some(deadline)), 0);

            if in_flight {
                harness.service_at(harness.start, false);
                assert!(harness.driver.state.waiters.is_in_flight(id));
            } else {
                harness
                    .driver
                    .state
                    .register_deadlines(harness.start, &mut harness.deferred);
            }

            assert!(harness.driver.state.deadlines.contains(id.0.index));

            // Never early: one nanosecond before the rounded deadline.
            let fires = harness.fires_at(deadline);
            assert!(fires >= deadline && fires < deadline + Duration::from_nanos(RESOLUTION));

            harness
                .driver
                .state
                .advance_timeouts(fires - Duration::from_nanos(1), &mut harness.deferred);

            assert!(harness.driver.state.deadlines.contains(id.0.index));
            assert!(harness.driver.state.pending_cancels.is_empty());

            // At its firing time, expiry unlinks the deadline and cancels the
            // request.
            harness
                .driver
                .state
                .advance_timeouts(fires, &mut harness.deferred);

            assert_eq!(harness.driver.state.deadlines.len(), 0);
            assert!(harness.driver.next_deadline().is_none());

            if in_flight {
                // The owner's ring cancels the operation, which retires the
                // request at its CQE.
                assert_eq!(harness.driver.state.pending_cancels.len(), 1);
                assert!(harness.driver.state.waiters.is_in_flight(id));
                harness.until(1);
            } else {
                // A queued request finishes locally without an async cancel.
                assert!(harness.driver.state.pending_cancels.is_empty());
                assert!(harness.driver.is_empty());
                harness.collect();
            }

            // Either way, the request reports a timeout.
            assert_eq!(harness.completed.len(), 1);
            assert!(timed_out(&harness.completed[0], 0));

            harness.drain();
        }
    }

    /// Check that every installed deadline belongs to the active request in
    /// its slot.
    fn assert_deadlines_belong_to_active_requests(harness: &Harness) {
        let state = &harness.driver.state;
        let mut installed = 0;

        for index in 0..state.waiters.slots() {
            if !state.deadlines.contains(index as u32) {
                continue;
            }

            installed += 1;
            let holder = state.waiters.active_at(index).unwrap();
            assert!(state.waiters.deadline(holder).is_some());
        }

        assert_eq!(installed, state.deadlines.len());
    }

    #[test]
    fn test_randomized_requests_keep_deadlines_on_active_occupants() {
        let (mut timeouts, mut reuses, mut stale) = (0usize, 0usize, 0usize);

        for seed in 0..16 {
            // Random admissions, peer traffic, drops and cancellations of any
            // identity ever issued, stale ones included, and services at
            // later times, with the invariant checked after every step.
            let mut rng = TestRng::new(seed);
            let mut harness = Harness::new(4);
            let mut issued: Vec<WaiterId> = Vec::new();
            let mut peers: Vec<UnixStream> = Vec::new();
            let mut elapsed = Duration::ZERO;

            for step in 0..3_000u64 {
                match rng.random_range(0..10) {
                    // Admit a receive of one or two bytes without a deadline,
                    // or with one that is due, near, or far.
                    0..=3 => {
                        if harness.driver.len() >= 12 {
                            continue;
                        }

                        let now = harness.start + elapsed;

                        let deadline = match rng.random_range(0..5) {
                            0 => None,
                            1 => Some(now - elapsed.min(Duration::from_millis(1))),
                            2 | 3 => Some(now + Duration::from_micros(rng.random_range(1..20_000))),
                            _ => Some(now + Duration::from_secs(60)),
                        };

                        let (socket, peer) = UnixStream::pair().unwrap();
                        peer.set_nonblocking(true).unwrap();
                        let len = rng.random_range(1..=2);
                        let id = harness.admit(recv(socket, len, deadline), step);
                        harness.collect();

                        if id.0.generation > 0 {
                            reuses += 1;
                        }

                        issued.push(id);
                        peers.push(peer);
                    }
                    // Send a byte to a random socket, or close it.
                    4 | 5 => {
                        if peers.is_empty() {
                            continue;
                        }

                        let pick = rng.random_range(0..peers.len());

                        if rng.random_range(0..4) == 0 {
                            peers.swap_remove(pick);
                        } else {
                            let _ = peers[pick].write(b"x");
                        }
                    }
                    // Drop the observer of any identity ever issued.
                    6 => {
                        if issued.is_empty() {
                            continue;
                        }

                        let id = issued[rng.random_range(0..issued.len())];

                        if !harness.driver.state.waiters.is_pending(id) {
                            stale += 1;
                        }

                        harness.orphan(id);
                    }
                    // Cancel any identity ever issued.
                    7 => {
                        if issued.is_empty() {
                            continue;
                        }

                        let id = issued[rng.random_range(0..issued.len())];

                        if !harness.driver.state.waiters.is_pending(id) {
                            stale += 1;
                        }

                        harness.driver.state.cancel(id, &mut harness.deferred);
                        harness.collect();
                    }
                    // Service at a later time.
                    _ => {
                        elapsed += Duration::from_micros(rng.random_range(0..5_000));
                        harness.service_at(harness.start + elapsed, false);
                    }
                }

                assert_deadlines_belong_to_active_requests(&harness);
            }

            // Draining completes every request and leaves no deadline.
            harness.drain();

            assert_deadlines_belong_to_active_requests(&harness);
            assert_eq!(harness.driver.state.deadlines.len(), 0);

            timeouts += harness
                .completed
                .iter()
                .filter(|completed| {
                    matches!(
                        completed.output,
                        RequestOutput::Recv(Err((_, Error::Timeout)))
                    )
                })
                .count();
        }

        // The steps reached timeouts, reused slots and stale identities.
        assert!(timeouts > 0 && reuses > 0 && stale > 0);
    }

    #[test]
    fn test_staging_times_out_the_due_requests_a_budgeted_expiry_leaves() {
        let mut harness = Harness::new(1);
        let deadline = harness.start + Duration::from_secs(1);

        // More than one budget of queued receives on one shared socket fall
        // due at once, and a receive without a deadline queues behind them.
        let (socket, _peer) = UnixStream::pair().unwrap();
        let fd: Arc<OwnedFd> = Arc::new(socket.into());
        let count = u64::from(BUDGET) + 3;
        let receive = |deadline| {
            Request::Recv(RecvRequest {
                fd: fd.clone(),
                buf: IoBufMut::zeroed(1),
                offset: 0,
                len: 1,
                exact: true,
                deadline,
            })
        };

        for tag in 0..count {
            harness.admit(receive(Some(deadline + Duration::from_nanos(tag % 5))), tag);
        }

        let last = harness.admit(receive(None), count);

        harness
            .driver
            .state
            .register_deadlines(harness.start, &mut harness.deferred);

        assert_eq!(harness.driver.state.deadlines.len(), count as usize);

        // One expiry pass times out one budget. While some remain due, the
        // next deadline stays at or before now, so the drive loop serves
        // again instead of parking.
        let now = harness.fires_at(deadline + Duration::from_nanos(4));
        harness
            .driver
            .state
            .advance_timeouts(now, &mut harness.deferred);
        harness.collect();

        assert_eq!(harness.completed.len(), BUDGET as usize);
        assert_eq!(harness.driver.state.deadlines.len(), 3);
        assert!(harness.driver.next_deadline().unwrap() <= now);

        // Staging times out the due rest rather than submit them, and stages
        // the receive behind them.
        let latest_due = harness.driver.state.deadlines.latest_due(now);
        harness.driver.state.fill_submission_queue(
            &mut harness.driver.ring.submission(),
            latest_due,
            &mut harness.deferred,
        );
        harness.collect();

        assert_eq!(harness.completed.len(), count as usize);
        assert_eq!(harness.driver.state.deadlines.len(), 0);
        assert!(harness.driver.state.waiters.is_in_flight(last));

        for tag in 0..count {
            assert!(
                harness
                    .completed
                    .iter()
                    .any(|completed| timed_out(completed, tag))
            );
        }

        harness.drain();
    }

    /// An interrupted cancel at drop retries instead of keeping the word and
    /// warning.
    #[test]
    fn test_interrupted_cancel_is_retried() {
        // A park with a short deadline leaves its ring wait queued.
        let parker = Parker::new();
        let handles_without_driver = handles(&parker);
        let mut driver =
            Driver::new(NZU32!(128), NZU32!(128), parker.unparker(), Instant::now()).unwrap();
        assert!(
            driver
                .park(&parker, 0, Some(Instant::now() + Duration::from_millis(2)))
                .unwrap()
        );

        // Report the drop's first cancel as interrupted, under a subscriber
        // that panics on any warning.
        let fault = inject(&driver, Fault::InterruptCancel);
        teardown_steps();
        let subscriber = tracing_subscriber::registry().with(PanicOnEvent);
        tracing::subscriber::with_default(subscriber, || drop(driver));

        // The drop cancelled again instead of warning.
        assert!(FAULT.get().is_none(), "cancel did not run");
        assert_eq!(teardown_steps(), ["cancel", "cancel"]);
        drop(fault);

        // The wait was removed, so the drop kept no handle on the word.
        assert_eq!(handles(&parker), handles_without_driver);
    }
}

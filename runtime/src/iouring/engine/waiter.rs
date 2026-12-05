//! Waiter identity and lifecycle state for tracked io_uring requests.
//!
//! A registration keeps one ID while queued, in flight, and awaiting result
//! consumption. A pending entry owns the request and its observer. Terminal
//! completion retains the result for a local observer, or recycles the slot
//! for forwarded, detached, and orphaned requests.
//!
//! Unfinished requests and outstanding operation SQEs are counted separately.
//! Retained results contribute to neither count, so a slow observer cannot hold
//! staging capacity. Driver queues and deadlines must also reject these results
//! even though their IDs still resolve in the slab. Outstanding storage SQEs
//! are also counted on their own.
//!
//! This module also owns the kernel's `user_data` tags. An operation SQE
//! carries its waiter's ID, the slot index in the low 32 bits and the low 32
//! bits of the generation above them, which [`Waiters::stage`] applies once
//! the request has built the SQE. No slot uses [`RESERVED_INDEX`], which the
//! two control tags share: [`CANCEL`] for cancellation SQEs and
//! [`RING_WAIT`] for the ring's futex wait. The driver matches both before it
//! looks up a waiter.
//!
//! Observer wakers, detached publications, and owners ready for destruction
//! are handed to [`Deferred`]. The worker invokes callbacks after releasing
//! its local borrow.

use super::{
    deferred::Deferred,
    request::{Request, RequestOutput, WaiterState},
    sys::SqueueEntry,
};
use crate::{
    Error,
    iouring::slab::{Id, Slab},
};
use commonware_utils::{channel::oneshot, sync::OwnedAsyncMutexGuard};
use std::{mem, task::Waker, time::Instant};

/// Kernel completion identity packed into an SQE's `user_data` field.
pub type UserData = u64;

/// Slot index reserved for control completions.
pub const RESERVED_INDEX: u32 = u32::MAX;

/// Completion tag for control SQEs: cancellations, which post CQEs only on
/// failure, and the test-only NOP.
pub const CANCEL: UserData = RESERVED_INDEX as UserData;

/// Completion tag for the ring futex wait.
pub const RING_WAIT: UserData = UserData::MAX;

// Both control tags carry the index that no waiter slot uses, so no operation
// CQE can carry either, and they differ, so the driver tells them apart.
const _: () = assert!(CANCEL as u32 == RESERVED_INDEX);
const _: () = assert!(RING_WAIT as u32 == RESERVED_INDEX);
const _: () = assert!(CANCEL != RING_WAIT);

/// Slab identity used for operation SQE/CQE `user_data`.
///
/// Userspace retains the full generation. Kernel `user_data` packs the index in
/// the low 32 bits and the low 32 generation bits in the high 32 bits.
/// An operation CQE cannot be stale because its slot cannot recycle before it
/// arrives, so completion lookup recovers the full identity from the live slot.
/// Control completions use the reserved tags [`CANCEL`] and [`RING_WAIT`],
/// which the driver handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaiterId(pub Id);

impl WaiterId {
    /// Encode this waiter id as `user_data` for the operation SQE/CQE.
    ///
    /// The packed generation wraps at 2^32. Userspace handles and queues must
    /// retain the full ID rather than using this truncated kernel identity.
    pub const fn user_data(self) -> UserData {
        ((self.0.generation & u32::MAX as UserData) << 32) | self.0.index as UserData
    }

    /// Decode the slot index and truncated generation from kernel `user_data`.
    const fn from_user_data(user_data: UserData) -> (u32, u32) {
        (user_data as u32, (user_data >> 32) as u32)
    }
}

/// Destination of a logical request's terminal output.
pub enum Observer {
    /// Local observer whose result stays in the slot until consumed or dropped.
    ///
    /// The waker is absent until the future first installs one.
    /// Completion retains the result even if it races that installation.
    Local(Option<Waker>),
    /// Forwarded observer receiving its result through a channel.
    Forwarded(oneshot::Sender<Result<RequestOutput, Error>>),
    /// Independent sync completion sender, used outside the worker borrow.
    DetachedSync(oneshot::Sender<Result<(), Error>>),
    /// No caller remains, so terminal output is deferred for destruction.
    Orphaned,
}

/// State for one tracked logical request.
struct Waiter {
    /// Lifecycle state for the logical request stored in this slot.
    state: WaiterState,
    /// Whether the logical request currently has an operation SQE in flight.
    in_flight: bool,
    /// Result destination and any waker awaiting terminal completion.
    observer: Observer,
    /// The active request state machine.
    request: Request,
    /// Held across every SQE until terminal durability accounting finishes.
    durability: Option<OwnedAsyncMutexGuard<()>>,
}

/// One identity retained from registration through result consumption.
enum Entry {
    /// Queued or in-flight request that still owns its kernel resources.
    Pending(Waiter),
    /// Local result retained under the same ID until consumption or drop.
    Ready(RequestOutput),
    /// Temporary replacement while [`Waiters::finish`] splits owned state.
    ///
    /// Before returning, finish replaces this with Ready or removes the slot.
    Retiring,
}

/// Outcome produced when handling an operation CQE for a waiter.
pub enum CompletionOutcome {
    /// The logical request needs another SQE and should be placed back in the
    /// ready queue.
    Requeue(WaiterId),
    /// Terminal status the driver must pass to [`Waiters::finish`] for this ID.
    Complete(WaiterId, Result<(), Error>),
}

/// Inspection without cloning or invoking the observer's waker.
pub enum Observation {
    /// The request has completed and relinquished its output.
    Ready(RequestOutput),
    /// The installed waker already matches the current task.
    Pending,
    /// A new waker must be cloned outside the worker borrow.
    Refresh,
}

/// Tracks logical requests and the state needed to complete them.
pub struct Waiters {
    /// Pending requests and retained local results sharing one identity space.
    entries: Slab<Entry>,
    /// Unfinished logical requests, excluding retained results.
    pending: usize,
    /// Staged operation SQEs whose CQEs have not been consumed.
    in_flight: usize,
    /// The subset of `in_flight` staged for storage requests.
    storage_in_flight: usize,
}

impl Waiters {
    /// Preallocate storage without imposing a request limit.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Slab::with_capacity(capacity),
            pending: 0,
            in_flight: 0,
            storage_in_flight: 0,
        }
    }

    /// Number of unfinished logical requests, excluding retained results.
    pub const fn len(&self) -> usize {
        self.pending
    }

    /// Whether all logical requests have finished, regardless of result consumption.
    pub const fn is_empty(&self) -> bool {
        self.pending == 0
    }

    /// Number of staged operation SQEs whose CQEs have not been consumed.
    ///
    /// Cancellation SQEs and completed results do not contribute to this count.
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Number of staged storage operation SQEs whose CQEs have not been
    /// consumed.
    pub const fn storage_in_flight(&self) -> usize {
        self.storage_in_flight
    }

    /// Insert a request and return its assigned id.
    ///
    /// The driver installs any deadline before staging the request. The slot
    /// remains occupied until a local result is consumed or dropped.
    pub fn insert(&mut self, request: Request, observer: Observer) -> WaiterId {
        let id = self.entries.insert_with(|id| {
            // Reserve the maximum index for cancellation and ring wait tokens.
            assert!(id.index < RESERVED_INDEX, "waiter slot index overflow");
            Entry::Pending(Waiter {
                state: WaiterState::Active,
                in_flight: false,
                observer,
                request,
                durability: None,
            })
        });
        self.pending += 1;
        WaiterId(id)
    }

    /// Borrow an unfinished request, rejecting stale IDs and retained results.
    fn get(&self, id: WaiterId) -> Option<&Waiter> {
        match self.entries.get(id.0)? {
            Entry::Pending(waiter) => Some(waiter),
            _ => None,
        }
    }

    /// Mutably borrow an unfinished request, rejecting stale IDs and retained results.
    fn get_mut(&mut self, id: WaiterId) -> Option<&mut Waiter> {
        match self.entries.get_mut(id.0)? {
            Entry::Pending(waiter) => Some(waiter),
            _ => None,
        }
    }

    /// Install an acquired permit before checking for a local terminal result.
    pub fn acquire_durability(
        &mut self,
        id: WaiterId,
        permit: OwnedAsyncMutexGuard<()>,
    ) -> Option<Result<(), Error>> {
        let waiter = self.get_mut(id).expect("durability waiter missing");
        assert!(
            waiter.durability.is_none(),
            "durability permit already held"
        );
        waiter.durability = Some(permit);
        waiter.request.prepare_durability()
    }

    /// Identity of the request or retained result in slot `index`, if any.
    pub fn id_at(&self, index: u32) -> Option<WaiterId> {
        self.entries.id_at(index as usize).map(WaiterId)
    }

    /// Original absolute deadline of an unfinished request, if it has one.
    ///
    /// Stale IDs and retained results return `None`. Cancellation does not
    /// erase this deadline. The driver's deadlines track whether it is installed.
    pub fn deadline(&self, id: WaiterId) -> Option<Instant> {
        self.get(id).and_then(|waiter| waiter.request.deadline())
    }

    /// Inspect or consume a result without running observer callbacks.
    ///
    /// A ready result is removed and its slot recycled. An unfinished request
    /// remains in place, returning whether its waker needs refreshing. Panics
    /// if the ID no longer belongs to a local observer.
    pub fn observe(&mut self, id: WaiterId, waker: &Waker) -> Observation {
        match self.entries.get(id.0).expect("live observer missing") {
            Entry::Ready(_) => {
                let Some(Entry::Ready(output)) = self.entries.remove(id.0) else {
                    unreachable!()
                };
                Observation::Ready(output)
            }
            Entry::Pending(waiter) => {
                let Observer::Local(current) = &waiter.observer else {
                    panic!("request has no local observer");
                };
                if current
                    .as_ref()
                    .is_some_and(|current| current.will_wake(waker))
                {
                    Observation::Pending
                } else {
                    Observation::Refresh
                }
            }
            Entry::Retiring => unreachable!(),
        }
    }

    /// Install a waker already cloned outside the worker borrow.
    ///
    /// Returns the previous waker for deferred destruction. Panics unless the
    /// request has a pending local observer.
    pub fn set_waker(&mut self, id: WaiterId, waker: Waker) -> Option<Waker> {
        let waiter = self.get_mut(id).expect("observer waiter missing");
        let Observer::Local(current) = &mut waiter.observer else {
            panic!("request has no local observer");
        };
        current.replace(waker)
    }

    /// Move local observation to a channel without moving the request.
    pub fn forward(
        &mut self,
        id: WaiterId,
        sender: oneshot::Sender<Result<RequestOutput, Error>>,
        deferred: &mut Deferred,
    ) {
        // Local cancellation can overtake this mailbox message and recycle the slot.
        match self.entries.get_mut(id.0) {
            Some(Entry::Pending(waiter)) if matches!(waiter.observer, Observer::Local(_)) => {
                let Observer::Local(waker) =
                    mem::replace(&mut waiter.observer, Observer::Forwarded(sender))
                else {
                    panic!("request has no local observer");
                };
                deferred.extend_drops(waker);
            }
            Some(Entry::Ready(_)) => {
                let Some(Entry::Ready(output)) = self.entries.remove(id.0) else {
                    unreachable!()
                };
                deferred.push_result((sender, Ok(output)));
            }
            _ => deferred.push_result((sender, Err(Error::Closed))),
        }
    }

    /// Detach local or forwarded observation, returning whether cancellation is needed.
    ///
    /// Pending writes, syncs, and resizes keep running without their observer.
    /// Other newly orphaned requests return `true` so the driver can cancel them.
    /// A retained result is removed and deferred for destruction. Stale IDs,
    /// detached syncs, and already orphaned requests are left alone.
    pub fn orphan(&mut self, id: WaiterId, deferred: &mut Deferred) -> bool {
        match self.entries.get_mut(id.0) {
            Some(Entry::Pending(waiter)) => {
                match &waiter.observer {
                    Observer::Local(_) | Observer::Forwarded(_) => {}
                    _ => return false,
                }
                match mem::replace(&mut waiter.observer, Observer::Orphaned) {
                    Observer::Local(waker) => deferred.extend_drops(waker),
                    Observer::Forwarded(sender) => {
                        deferred.push_result((sender, Err(Error::Closed)));
                    }
                    _ => unreachable!(),
                }

                // The driver cancels eligible requests before processing more CQEs.
                !waiter.request.retains_on_orphan()
            }
            Some(Entry::Ready(_)) => {
                let Some(Entry::Ready(output)) = self.entries.remove(id.0) else {
                    unreachable!()
                };
                deferred.push_output(output);
                false
            }
            None => false,
            Some(Entry::Retiring) => unreachable!(),
        }
    }

    /// Remove local and forwarded observers, returning pending cancellation IDs.
    ///
    /// Writes, syncs, and resizes remain owned until they finish. Detached sync
    /// senders stay installed. Surviving observers are notified of closure.
    pub fn close(&mut self, deferred: &mut Deferred) -> Vec<WaiterId> {
        let mut cancel = Vec::new();
        for index in 0..self.entries.slots() {
            let Some(id) = self.entries.id_at(index).map(WaiterId) else {
                continue;
            };

            // Take local wakers before orphaning so shared futures can notify surviving
            // observers. Callbacks run after the worker borrow is released.
            if let Some(waiter) = self.get_mut(id)
                && let Observer::Local(waker) = &mut waiter.observer
            {
                deferred.extend_wakes(waker.take());
            }

            // Orphaning reports closure to forwarded observers and releases retained
            // results. Writes, syncs, and resizes keep running without requesting
            // cancellation.
            if self.orphan(id, deferred) {
                cancel.push(id);
            }
        }
        cancel
    }

    /// Request cancellation for an active waiter.
    ///
    /// Returns `true` only when it first records a cancellation request.
    /// The driver must remove an installed deadline and arrange local completion
    /// or a cancellation SQE. Stale IDs and completed results return `false`.
    pub fn cancel(&mut self, id: WaiterId) -> bool {
        let Some(waiter) = self.get_mut(id) else {
            return false;
        };
        match waiter.state {
            WaiterState::Active => {
                waiter.state = WaiterState::CancelRequested;
                true
            }
            WaiterState::CancelRequested => false,
        }
    }

    /// Split terminal ownership and retain a local result in the same slot.
    ///
    /// `result` is the terminal CQE status or an explicit local failure.
    /// Local output replaces the pending request. Forwarded, detached, and
    /// orphaned output leaves the slab, freeing its slot immediately.
    ///
    /// Waking, detached publication, and resource destruction are deferred.
    /// Panics if the request is missing, already completed, or still has an
    /// SQE in flight.
    pub fn finish(&mut self, id: WaiterId, result: Result<(), Error>, deferred: &mut Deferred) {
        // The kernel must be done with the request before we move or release
        // the resources referenced by its SQE.
        let entry = self.entries.get_mut(id.0).expect("finished waiter missing");

        let Entry::Pending(waiter) = entry else {
            panic!("finished waiter not pending");
        };

        assert!(!waiter.in_flight, "cannot finish kernel-visible request");

        // Keep the identity occupied while separating the output from the
        // resources whose destruction must wait for the worker borrow to end.
        let Entry::Pending(waiter) = mem::replace(entry, Entry::Retiring) else {
            unreachable!()
        };

        // A retained result must not keep the request counted as pending.
        self.pending -= 1;

        // Permit waiters wake only through their driver's acquisition waker,
        // which runs no user code. Accounting precedes their release. File and
        // buffer owners remain deferred.
        let (output, resources) = waiter.request.complete(result);
        drop(waiter.durability);
        deferred.push_resources(resources);

        match waiter.observer {
            Observer::Local(waker) => {
                // The future still holds this ID and will consume the result
                // on a later poll.
                *entry = Entry::Ready(output);
                deferred.extend_wakes(waker);
            }
            Observer::DetachedSync(sender) => {
                // The receiver no longer needs the slot. Sending may wake user
                // code, so defer publication until the worker borrow ends.
                let RequestOutput::Sync(output) = output else {
                    panic!("sync observer received other request");
                };
                self.entries.remove(id.0);
                deferred.push_completion((sender, output));
            }
            Observer::Forwarded(sender) => {
                self.entries.remove(id.0);
                deferred.push_result((sender, Ok(output)));
            }
            Observer::Orphaned => {
                // Nobody will consume the result. Its buffers may run user code
                // when dropped, so defer their destruction after freeing the slot.
                self.entries.remove(id.0);
                deferred.push_output(output);
            }
        }
    }

    /// Stage the next SQE for a waiter.
    ///
    /// Tags the SQE with the waiter's `user_data`. Marks the request in flight
    /// before returning the SQE. The driver retires cancelled requests before
    /// staging or at their operation CQE. The waiter retains all descriptors,
    /// buffers and scratch memory referenced by the SQE until its operation
    /// CQE, including after cancellation is requested.
    /// Panics if the ID is not pending, is cancelled, or already has an SQE in flight.
    pub(super) fn stage(&mut self, id: WaiterId) -> SqueueEntry {
        let waiter = self.get_mut(id).expect("stage called for untracked waiter");
        assert!(
            !waiter.in_flight,
            "stage called for waiter with op already in flight"
        );
        assert!(
            matches!(waiter.state, WaiterState::Active),
            "stage called for cancelled waiter"
        );
        assert!(
            waiter.request.durability().is_none() || waiter.durability.is_some(),
            "durability request staged without its permit"
        );

        // Construction can reject an invalid buffer range. Until it
        // succeeds, cleanup must remain able to finish the request locally.
        let sqe = waiter.request.build_sqe().with_user_data(id.user_data());
        waiter.in_flight = true;
        if waiter.request.is_storage() {
            self.storage_in_flight += 1;
        }
        self.in_flight += 1;
        sqe
    }

    /// Process one operation CQE for a waiter.
    ///
    /// An operation CQE releases its in-flight count and updates progress in
    /// place. The driver then requeues or finishes the request. A cancelled
    /// request never requeues, returning its terminal result or `Error::Timeout`
    /// if another SQE would be needed.
    ///
    /// A missing entry or mismatched packed generation is an invariant failure.
    pub fn on_completion(&mut self, user_data: UserData, result: i32) -> CompletionOutcome {
        let (index, generation) = WaiterId::from_user_data(user_data);

        // The outstanding SQE keeps this slot occupied, even if the packed
        // generation has wrapped. Recover the full ID before returning it.
        let id = self.id_at(index).expect("operation CQE for missing waiter");
        assert_eq!(
            id.0.generation as u32, generation,
            "operation CQE for mismatched waiter generation"
        );
        let waiter = self
            .get_mut(id)
            .expect("operation CQE for completed waiter");

        // The operation CQE retires the currently in-flight SQE, regardless of
        // whether the request completes or is requeued for another one.
        assert!(waiter.in_flight);
        waiter.in_flight = false;

        let outcome = match waiter.request.on_cqe(waiter.state, result) {
            Some(result) => CompletionOutcome::Complete(id, result),
            None if matches!(waiter.state, WaiterState::CancelRequested) => {
                // Preserve terminal results above, but never issue a follow-up
                // SQE after cancellation, including for an orphaned file read.
                CompletionOutcome::Complete(id, Err(Error::Timeout))
            }
            None => CompletionOutcome::Requeue(id),
        };

        if waiter.request.is_storage() {
            self.storage_in_flight -= 1;
        }
        self.in_flight -= 1;
        outcome
    }

    /// Return whether the ID refers to an unfinished request.
    pub fn is_pending(&self, id: WaiterId) -> bool {
        self.get(id).is_some()
    }

    /// Return whether a waiter currently has an operation SQE in flight.
    ///
    /// Returns `false` for stale IDs and retained results.
    pub fn is_in_flight(&self, id: WaiterId) -> bool {
        self.get(id).is_some_and(|waiter| waiter.in_flight)
    }

    /// Return whether the ID refers to an unfinished storage request.
    pub fn is_storage(&self, id: WaiterId) -> bool {
        self.get(id)
            .is_some_and(|waiter| waiter.request.is_storage())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        IoBuf, IoBufMut, IoBufs,
        iouring::{
            engine::request::{
                Cache, ConnectRequest, PollRequest, ReadAtRequest, RecvRequest, ResizeRequest,
                SendRequest, SyncRequest, WriteAtRequest, WriteIntent,
            },
            slab::tests::set_generation,
        },
        storage::{hold::Hold, iouring::open::Shared},
    };
    use commonware_utils::channel::oneshot::error::TryRecvError;
    use std::{
        fs::File,
        net::{SocketAddr, TcpListener},
        os::{fd::OwnedFd, unix::net::UnixStream},
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Arc, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
        task::Wake,
    };

    impl Waiters {
        /// Number of slots, including vacant ones.
        pub(crate) const fn slots(&self) -> usize {
            self.entries.slots()
        }

        /// Identity of the unfinished request in slot `index` that has not
        /// been cancelled, if any.
        pub(crate) fn active_at(&self, index: usize) -> Option<WaiterId> {
            let id = WaiterId(self.entries.id_at(index)?);
            self.get(id)
                .is_some_and(|waiter| matches!(waiter.state, WaiterState::Active))
                .then_some(id)
        }
    }

    /// Counts deferred wake invocations without touching worker state.
    #[derive(Default)]
    struct Counter(
        /// Number of times the waker was invoked.
        AtomicUsize,
    );

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Build a full waiter identity without registering a request.
    pub fn waiter_id(index: u32, generation: u64) -> WaiterId {
        WaiterId(Id { index, generation })
    }

    /// Share one directory hold across the simulated file requests in this process.
    fn make_file(file: File) -> Arc<Shared> {
        static HOLD: OnceLock<Arc<Hold>> = OnceLock::new();
        let hold = HOLD.get_or_init(|| {
            Hold::acquire(
                &std::env::temp_dir()
                    .join(format!("commonware_waiter_test_{}", std::process::id())),
            )
            .unwrap()
        });
        Shared::detached(file, hold.clone())
    }

    /// Build a socket descriptor for SQE construction without kernel submission.
    fn make_socket_fd() -> OwnedFd {
        let (socket, _peer) = UnixStream::pair().unwrap();
        socket.into()
    }

    /// Build a `Sync` request backed by a socket fd so waiter tests can
    /// exercise slot lifecycle without submitting kernel work.
    fn make_sync_request() -> Request {
        let file = make_file(File::from(make_socket_fd()));
        file.record_mutation();
        file.complete_mutation();
        Request::Sync(SyncRequest::new(file))
    }

    /// Build a send that needs five bytes of progress before completing.
    fn make_send_request() -> Request {
        Request::Send(SendRequest {
            fd: Arc::new(make_socket_fd()),
            write: IoBufs::from(IoBuf::from(b"hello")).into(),
            deadline: None,
        })
    }

    /// Build an exact recv that needs five bytes of progress before completing.
    fn make_recv_request() -> Request {
        Request::Recv(RecvRequest {
            fd: Arc::new(make_socket_fd()),
            buf: IoBufMut::with_capacity(5),
            offset: 0,
            len: 5,
            exact: true,
            deadline: None,
        })
    }

    /// Build a file read that needs five bytes of progress before completing.
    fn make_read_request() -> Request {
        Request::ReadAt(ReadAtRequest::new(
            make_file(File::from(make_socket_fd())),
            0,
            IoBufMut::zeroed(5),
            Cache::Enabled,
        ))
    }

    /// Build a plain file write backed by a socket fd that needs five bytes of
    /// progress before completing. Waiter tests only stage it, so the fd never
    /// reaches the kernel.
    fn make_write_request() -> Request {
        Request::WriteAt(WriteAtRequest::new(
            make_file(File::from(make_socket_fd())),
            0,
            IoBufs::from(IoBuf::from(b"hello")).into(),
            WriteIntent::Plain,
            Cache::Enabled,
        ))
    }

    /// Build a connect with an address that remains valid across retries.
    fn make_connect_request() -> Request {
        Request::Connect(ConnectRequest {
            fd: Arc::new(make_socket_fd()),
            address: Box::new("127.0.0.1:1234".parse::<SocketAddr>().unwrap().into()),
            deadline: None,
        })
    }

    /// Build a single readiness observation on a listener.
    fn make_poll_request() -> Request {
        Request::Poll(PollRequest {
            fd: Arc::new(TcpListener::bind("127.0.0.1:0").unwrap()),
            deadline: None,
        })
    }

    /// Local observation before the future installs its first waker.
    fn observer() -> Observer {
        Observer::Local(None)
    }

    /// Supply the driver's permit step before staging a simulated request.
    fn stage(waiters: &mut Waiters, id: WaiterId) -> SqueueEntry {
        let waiter = waiters.get(id).unwrap();
        if waiter.durability.is_none()
            && let Some(mutex) = waiter.request.durability()
        {
            let permit = mutex.clone().try_lock_owned().unwrap();
            assert!(waiters.acquire_durability(id, permit).is_none());
        }
        let sqe = waiters.stage(id);
        assert_eq!(sqe.user_data(), id.user_data());
        sqe
    }

    /// Apply a terminal simulated CQE and finish its request.
    fn complete(waiters: &mut Waiters, id: WaiterId, result: i32, deferred: &mut Deferred) {
        let CompletionOutcome::Complete(current, result) =
            waiters.on_completion(id.user_data(), result)
        else {
            panic!("expected terminal completion");
        };
        assert_eq!(current, id);
        waiters.finish(id, result, deferred);
    }

    /// Consume a local result, failing if the request is still pending.
    fn output(waiters: &mut Waiters, id: WaiterId) -> RequestOutput {
        let Observation::Ready(output) = waiters.observe(id, Waker::noop()) else {
            panic!("expected retained output");
        };
        output
    }

    #[test]
    fn test_user_data_encoding() {
        // All index bits survive, while only the low 32 generation bits reach the kernel.
        for (index, generation, encoded) in [
            (0, 0, 0),
            (0x89ab_cdef, 0x0123_4567, 0x0123_4567_89ab_cdef),
            (7, 1 << 31, 0x8000_0000_0000_0007),
            (7, 1 << 32, 7),
            (u32::MAX - 1, u64::MAX, u64::MAX - 1),
        ] {
            let id = waiter_id(index, generation);
            assert_eq!(id.user_data(), encoded);
            assert_eq!(
                WaiterId::from_user_data(encoded),
                (index, generation as u32)
            );
        }
    }

    #[test]
    fn test_cqe_resolves_full_generation_after_kernel_wrap() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let id = waiters.insert(make_sync_request(), observer());
        let last = WaiterId(set_generation(&mut waiters.entries, id.0, u32::MAX as u64));
        waiters.finish(last, Err(Error::Closed), &mut deferred);
        drop(output(&mut waiters, last));

        let current = waiters.insert(make_sync_request(), observer());
        assert_eq!(current.0.generation, 1 << 32);

        // Kernel generations wrap while userspace IDs retain the full generation.
        assert_eq!(current.user_data(), id.user_data());
        assert!(!waiters.is_pending(id));
        assert!(!waiters.cancel(id));
        stage(&mut waiters, current);

        // Neither a different generation nor a duplicate CQE can retire this SQE.
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                waiters.on_completion(last.user_data(), 0)
            }))
            .is_err()
        );
        assert_eq!(waiters.in_flight(), 1);
        assert!(matches!(
            waiters.on_completion(current.user_data(), -libc::EINTR),
            CompletionOutcome::Requeue(id) if id == current
        ));
        assert_eq!(waiters.in_flight(), 0);
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                waiters.on_completion(current.user_data(), 0)
            }))
            .is_err()
        );

        stage(&mut waiters, current);
        complete(&mut waiters, current, 0, &mut deferred);
        assert!(waiters.is_empty());
        assert!(matches!(
            output(&mut waiters, current),
            RequestOutput::Sync(Ok(()))
        ));
    }

    #[test]
    fn test_retained_result_does_not_count_as_pending_or_recycle_early() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        assert!(waiters.is_empty());

        let first = waiters.insert(make_sync_request(), observer());
        assert_eq!(waiters.len(), 1);
        stage(&mut waiters, first);
        complete(&mut waiters, first, 0, &mut deferred);

        // The live result keeps its ID but must disappear from all I/O queries.
        assert!(waiters.is_empty());
        assert!(!waiters.is_pending(first));
        assert!(!waiters.is_in_flight(first));
        assert_eq!(waiters.deadline(first), None);
        assert!(!waiters.cancel(first));
        assert!(catch_unwind(AssertUnwindSafe(|| waiters.stage(first))).is_err());
        assert!(
            catch_unwind(AssertUnwindSafe(
                || waiters.on_completion(first.user_data(), 0)
            ))
            .is_err()
        );

        let second = waiters.insert(make_sync_request(), observer());
        assert_ne!(first.0.index, second.0.index);
        assert!(matches!(
            output(&mut waiters, first),
            RequestOutput::Sync(Ok(()))
        ));

        // Consuming the result makes the slot reusable, with a different identity.
        let reused = waiters.insert(make_sync_request(), observer());
        assert_eq!(reused.0.index, first.0.index);
        assert_ne!(reused, first);
        assert!(!waiters.orphan(first, &mut deferred));
        assert!(waiters.is_pending(reused));
    }

    #[test]
    fn test_exhausted_generation_retires_slot_after_result_consumption() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let id = waiters.insert(make_sync_request(), observer());
        let exhausted = WaiterId(set_generation(&mut waiters.entries, id.0, u64::MAX));

        stage(&mut waiters, exhausted);
        complete(&mut waiters, exhausted, 0, &mut deferred);
        drop(output(&mut waiters, exhausted));

        // Consumption cannot put an exhausted slot back on the free list.
        let next = waiters.insert(make_sync_request(), observer());
        assert_ne!(next.0.index, exhausted.0.index);
        assert_eq!(waiters.in_flight(), 0);
    }

    #[test]
    fn test_observer_refresh_and_completion_defer_waking() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let id = waiters.insert(make_sync_request(), observer());
        let counter = Arc::new(Counter::default());
        let waker = Waker::from(counter.clone());

        assert!(matches!(waiters.observe(id, &waker), Observation::Refresh));
        assert!(waiters.set_waker(id, waker.clone()).is_none());
        assert!(matches!(waiters.observe(id, &waker), Observation::Pending));

        let other = Waker::from(Arc::new(Counter::default()));
        assert!(matches!(waiters.observe(id, &other), Observation::Refresh));
        assert!(
            waiters
                .set_waker(id, other.clone())
                .unwrap()
                .will_wake(&waker)
        );
        assert!(waiters.set_waker(id, waker).unwrap().will_wake(&other));

        // Completion stores the result immediately, but waking is deferred.
        waiters.finish(id, Err(Error::Closed), &mut deferred);
        assert_eq!(counter.0.load(Ordering::Relaxed), 0);
        assert_eq!(deferred.wakes_mut().len(), 1);

        deferred.wakes_mut().pop().unwrap().wake();
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            output(&mut waiters, id),
            RequestOutput::Sync(Err(Error::Closed))
        ));
    }

    #[test]
    fn test_cancellation_waits_for_operation_completion() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let id = waiters.insert(make_sync_request(), observer());
        stage(&mut waiters, id);
        assert!(waiters.cancel(id));
        assert!(!waiters.cancel(id));

        // Cancellation cannot release resources before the operation's CQE.
        assert!(catch_unwind(AssertUnwindSafe(|| waiters.stage(id))).is_err());
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                waiters.finish(id, Err(Error::Closed), &mut deferred)
            }))
            .is_err()
        );
        assert_eq!(waiters.in_flight(), 1);

        complete(&mut waiters, id, 0, &mut deferred);
        assert_eq!(waiters.in_flight(), 0);
        assert!(matches!(
            output(&mut waiters, id),
            RequestOutput::Sync(Ok(()))
        ));
    }

    #[test]
    fn test_storage_sqes_count_until_their_cqes() {
        let mut waiters = Waiters::new(5);
        let mut deferred = Deferred::default();
        let file = make_file(File::from(make_socket_fd()));
        file.record_mutation();

        let read = waiters.insert(make_read_request(), observer());
        let write = waiters.insert(make_write_request(), observer());
        let sync = waiters.insert(make_sync_request(), observer());
        let resize = waiters.insert(Request::Resize(ResizeRequest::new(file, 0)), observer());
        let recv = waiters.insert(make_recv_request(), observer());

        // Queued requests do not count until they stage.
        assert_eq!(waiters.storage_in_flight(), 0);

        // Every staged storage SQE counts, and the receive does not.
        for id in [read, write, sync, resize, recv] {
            stage(&mut waiters, id);
        }
        assert_eq!(waiters.in_flight(), 5);
        assert_eq!(waiters.storage_in_flight(), 4);

        // Partial progress releases an SQE until its follow-up stages.
        for id in [read, write] {
            assert!(matches!(
                waiters.on_completion(id.user_data(), 2),
                CompletionOutcome::Requeue(_)
            ));
        }
        assert_eq!(waiters.storage_in_flight(), 2);
        stage(&mut waiters, read);
        stage(&mut waiters, write);
        assert_eq!(waiters.storage_in_flight(), 4);

        // A cancelled read stays counted until its operation CQE.
        assert!(waiters.cancel(read));
        assert_eq!(waiters.storage_in_flight(), 4);
        complete(&mut waiters, read, -libc::ECANCELED, &mut deferred);
        assert_eq!(waiters.storage_in_flight(), 3);

        // Storage mutations stay counted after their observers disappear.
        assert!(!waiters.orphan(write, &mut deferred));
        assert!(!waiters.orphan(resize, &mut deferred));
        assert_eq!(waiters.storage_in_flight(), 3);
        complete(&mut waiters, write, 3, &mut deferred);
        complete(&mut waiters, resize, 0, &mut deferred);
        assert_eq!(waiters.storage_in_flight(), 1);

        // The sync's CQE leaves only the receive in flight.
        complete(&mut waiters, sync, 0, &mut deferred);
        assert_eq!(waiters.storage_in_flight(), 0);
        assert_eq!(waiters.in_flight(), 1);
    }

    #[test]
    fn test_invalid_ids() {
        let mut waiters = Waiters::new(1);

        for id in [waiter_id(0, 0), waiter_id(7, 0)] {
            assert!(!waiters.is_pending(id));
            assert!(!waiters.cancel(id));
            assert!(!waiters.is_in_flight(id));
            assert!(catch_unwind(AssertUnwindSafe(|| waiters.stage(id))).is_err());
            assert!(
                catch_unwind(AssertUnwindSafe(|| waiters.on_completion(id.user_data(), 0)))
                    .is_err()
            );
        }
    }

    #[test]
    fn test_failed_sqe_construction_keeps_request_unsubmitted() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let mut request = make_recv_request();
        let Request::Recv(recv) = &mut request else {
            unreachable!()
        };
        recv.len = 6;
        let id = waiters.insert(request, observer());

        // SQE construction rejects a target larger than the owned buffer.
        assert!(catch_unwind(AssertUnwindSafe(|| waiters.stage(id))).is_err());
        assert!(!waiters.is_in_flight(id));
        assert_eq!(waiters.in_flight(), 0);

        waiters.finish(id, Err(Error::RecvFailed), &mut deferred);
        assert!(matches!(
            output(&mut waiters, id),
            RequestOutput::Recv(Err((_, Error::RecvFailed)))
        ));
    }

    #[test]
    fn test_cancelled_network_requests_do_not_requeue() {
        for (request, progress, result) in [
            (make_send_request(), Some(2), -libc::EAGAIN),
            (make_send_request(), Some(2), 1),
            (make_recv_request(), Some(3), -libc::EINTR),
            (make_recv_request(), Some(3), 1),
            (make_connect_request(), None, -libc::EALREADY),
            (make_connect_request(), None, -libc::EAGAIN),
            (make_connect_request(), None, -libc::EINTR),
            (make_poll_request(), None, -libc::EINTR),
        ] {
            let mut waiters = Waiters::new(1);
            let mut deferred = Deferred::default();
            let id = waiters.insert(request, observer());
            stage(&mut waiters, id);

            // Exercise cancellation after earlier SQEs have made progress too.
            if let Some(progress) = progress {
                assert!(matches!(
                    waiters.on_completion(id.user_data(), progress),
                    CompletionOutcome::Requeue(current) if current == id
                ));
                stage(&mut waiters, id);
            }

            assert!(waiters.cancel(id));
            assert!(matches!(
                waiters.on_completion(id.user_data(), result),
                CompletionOutcome::Complete(current, Err(Error::Timeout)) if current == id
            ));
            assert_eq!(waiters.in_flight(), 0);

            // Cancellation still leaves a local result for the waiting future.
            waiters.finish(id, Err(Error::Timeout), &mut deferred);
            assert!(waiters.is_empty());
            assert!(matches!(
                output(&mut waiters, id),
                RequestOutput::Send(Err(Error::Timeout))
                    | RequestOutput::Recv(Err((_, Error::Timeout)))
                    | RequestOutput::Connect(Err(Error::Timeout))
                    | RequestOutput::Poll(Err(Error::Timeout))
            ));
        }
    }

    #[test]
    fn test_cancellation_preserves_terminal_results() {
        for (request, result) in [
            (make_send_request(), 5),
            (make_recv_request(), 5),
            (make_connect_request(), 0),
            (make_connect_request(), -libc::EISCONN),
            (make_poll_request(), libc::POLLIN as i32),
        ] {
            let mut waiters = Waiters::new(1);
            let id = waiters.insert(request, observer());
            stage(&mut waiters, id);
            assert!(waiters.cancel(id));

            // Cancellation can lose the race with a successful operation.
            assert!(matches!(
                waiters.on_completion(id.user_data(), result),
                CompletionOutcome::Complete(current, Ok(())) if current == id
            ));
            assert_eq!(waiters.in_flight(), 0);
        }

        let mut waiters = Waiters::new(1);
        let id = waiters.insert(make_send_request(), observer());
        stage(&mut waiters, id);
        assert!(waiters.cancel(id));

        // An operation's terminal error also takes precedence over Timeout.
        assert!(matches!(
            waiters.on_completion(id.user_data(), -libc::EPIPE),
            CompletionOutcome::Complete(current, Err(Error::SendFailed)) if current == id
        ));
        assert_eq!(waiters.in_flight(), 0);
    }

    #[test]
    fn test_orphaned_reads_and_sends_stop_before_staging_or_after_partial_completion() {
        let requests: [fn() -> Request; 3] =
            [make_send_request, make_recv_request, make_read_request];

        for request in requests {
            let mut waiters = Waiters::new(1);
            let mut deferred = Deferred::default();
            let id = waiters.insert(request(), observer());

            assert!(waiters.orphan(id, &mut deferred));
            assert!(waiters.cancel(id));

            // The driver retires queued cancellations without staging an SQE.
            waiters.finish(id, Err(Error::Timeout), &mut deferred);
            assert!(waiters.is_empty());

            for result in [-libc::EAGAIN, 2] {
                let id = waiters.insert(request(), observer());
                stage(&mut waiters, id);
                assert!(waiters.orphan(id, &mut deferred));
                assert!(!waiters.orphan(id, &mut deferred));
                assert!(waiters.cancel(id));

                // Partial progress and retryable errors cannot revive a
                // request whose observer already requested cancellation.
                complete(&mut waiters, id, result, &mut deferred);
                assert!(waiters.is_empty());
            }
        }
    }

    #[test]
    fn test_queued_timeout_retains_result_until_drop() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let deadline = Instant::now();
        let mut request = make_recv_request();
        let Request::Recv(recv) = &mut request else {
            unreachable!()
        };
        recv.deadline = Some(deadline);
        let id = waiters.insert(request, observer());
        assert_eq!(waiters.deadline(id), Some(deadline));
        assert!(waiters.cancel(id));
        assert_eq!(waiters.deadline(id), Some(deadline));
        assert!(catch_unwind(AssertUnwindSafe(|| waiters.stage(id))).is_err());
        assert!(!waiters.is_in_flight(id));
        waiters.finish(id, Err(Error::Timeout), &mut deferred);
        assert!(waiters.is_empty());
        assert!(!waiters.is_pending(id));

        // Dropping the future after completion releases its retained output.
        assert!(!waiters.orphan(id, &mut deferred));
        assert!(matches!(
            deferred.outputs_mut().pop(),
            Some(RequestOutput::Recv(Err((_, Error::Timeout))))
        ));

        let next = waiters.insert(make_recv_request(), observer());
        assert_eq!(id.0.index, next.0.index);
        assert_ne!(id, next);
    }

    #[test]
    fn test_close_defers_local_and_forwarded_notifications() {
        // Register two pending reads and transfer one observer to a channel.
        // Distinct notification targets identify each shutdown path independently.
        let mut waiters = Waiters::new(2);
        let mut deferred = Deferred::default();
        let counter = Arc::new(Counter::default());
        let waker = Waker::from(counter.clone());
        let local = waiters.insert(make_recv_request(), observer());
        assert!(waiters.set_waker(local, waker.clone()).is_none());
        let forwarded = waiters.insert(make_recv_request(), observer());
        let (sender, mut receiver) = oneshot::channel();
        waiters.forward(forwarded, sender, &mut deferred);
        assert!(deferred.is_empty());

        // Closure detaches both observers and requests cancellation. Notifications
        // must remain deferred so callbacks cannot run under the worker borrow.
        let cancel = waiters.close(&mut deferred);
        assert_eq!(cancel.len(), 2);
        assert!(cancel.contains(&local));
        assert!(cancel.contains(&forwarded));
        assert_eq!(deferred.wakes_mut().len(), 1);
        assert!(deferred.wakes_mut()[0].will_wake(&waker));
        assert!(deferred.drops_mut().is_empty());
        assert_eq!(deferred.results_mut().len(), 1);
        assert_eq!(counter.0.load(Ordering::Relaxed), 0);
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));

        // Run the deferred actions and verify each observer receives its notification.
        deferred.wakes_mut().pop().unwrap().wake();
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        let (sender, result) = deferred.results_mut().pop().unwrap();
        assert!(sender.send(result).is_ok());
        assert!(matches!(receiver.try_recv(), Ok(Err(Error::Closed))));
        assert!(deferred.is_empty());
    }

    #[test]
    fn test_close_clears_results_and_keeps_unobserved_syncs() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let pending = waiters.insert(make_recv_request(), observer());
        let sync = waiters.insert(make_sync_request(), observer());
        let ready = waiters.insert(make_recv_request(), observer());
        waiters.finish(ready, Err(Error::Timeout), &mut deferred);

        let (sender, receiver) = oneshot::channel();
        let detached = waiters.insert(make_sync_request(), Observer::DetachedSync(sender));

        assert_eq!(waiters.close(&mut deferred), vec![pending]);
        assert!(!waiters.is_pending(ready));
        assert!(!waiters.orphan(sync, &mut deferred));
        assert_eq!(waiters.len(), 3);

        // Closing removes observers without cancelling committed sync work.
        stage(&mut waiters, sync);
        assert!(
            matches!(waiters.on_completion(sync.user_data(), -libc::EINTR), CompletionOutcome::Requeue(id) if id == sync)
        );
        stage(&mut waiters, sync);
        complete(&mut waiters, sync, 0, &mut deferred);

        stage(&mut waiters, detached);
        complete(&mut waiters, detached, 0, &mut deferred);

        assert!(waiters.cancel(pending));
        waiters.finish(pending, Err(Error::Timeout), &mut deferred);
        assert!(waiters.is_empty());
        assert_eq!(waiters.entries.len(), 0);

        // Detached results are published after leaving the worker borrow.
        let (sender, result) = deferred.completions_mut().pop().unwrap();
        sender.send(result).unwrap();
        assert!(futures::executor::block_on(receiver).unwrap().is_ok());
    }

    #[test]
    fn test_growth_preserves_in_flight_identity_and_counts() {
        let mut waiters = Waiters::new(1);
        let mut deferred = Deferred::default();
        let first = waiters.insert(make_sync_request(), observer());
        stage(&mut waiters, first);

        // Growing the slab cannot change the identity already handed to the kernel.
        for _ in 0..64 {
            waiters.insert(make_sync_request(), observer());
        }
        assert_eq!(waiters.len(), 65);
        assert_eq!(waiters.in_flight(), 1);
        assert!(waiters.is_in_flight(first));

        complete(&mut waiters, first, 0, &mut deferred);
        assert_eq!(waiters.len(), 64);
        assert_eq!(waiters.in_flight(), 0);
    }
}

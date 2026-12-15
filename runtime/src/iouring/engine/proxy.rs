//! Handing I/O requests to a worker through its mailbox.
//!
//! A read that moves during direct descriptor preparation goes to the worker
//! that first polled it. [`Proxied::register_on`] sends the admission straight
//! to that worker. Only the operation can release the ticket because the read
//! belongs to the original worker, independent of the task that resumes it.
//!
//! A blocking worker has no ring, since the kernel resources of a ring
//! must not grow with blocking concurrency. Its root carries a [`Scope`], which
//! keeps a proxy on the thread for as long as the root lives. Registration
//! there builds an [`Admission`]: the request, the channel its result goes to,
//! and a [`Ticket`]. The proxy sends it to the blocking I/O worker in a
//! [`Message::Admit`] inside [`mailbox::Message::Proxy`] and keeps the ticket,
//! and the operation observes the channel from the start through a
//! [`Proxied`]. Applying the message admits the request to the worker's driver
//! and records its waiter ID in the ticket.
//!
//! ```text
//! blocking task                          blocking I/O worker
//!   Proxied::register
//!     +-- Proxy(Admit(admission)) ----------> Message::apply: admit, record
//!     |                                          the waiter ID in the ticket
//!     `-- the proxy keeps the ticket             |
//!   Proxied::poll: released ticket, or the       v
//!     channel
//!   drop Proxied: Proxy(Release(ticket)) ---> Message::apply: stop observing
//!   drop the root's Scope: release each
//!     live ticket, Proxy(Release(ticket)) --> Message::apply: stop observing
//! ```
//!
//! A release follows its admission in the same mailbox, so the blocking I/O
//! worker finds the waiter ID when it applies the release, which cancels a read
//! or network request and lets a write, sync, or resize finish. A request
//! released before the worker admits it stops being observed at admission,
//! before the driver can stage it.
//!
//! Destroying the root, on any path, takes the proxy off the thread and then
//! releases the tickets that an operation still holds, so no request is handed
//! over or tracked from then on, and an operation that escaped the task reports
//! closure when polled, even with its result already sent. A closing worker
//! with a ring likewise discards a local result it retained, but an operation
//! that observes its result through a forwarding channel still returns a result
//! forwarded before the closure. An observer waiting for an escaped operation
//! is woken once the blocking I/O worker applies the release, and its waker
//! stays in the operation's channel until the operation is polled or dropped,
//! even after the runner has returned. A detached sync carries no ticket, since
//! its handle outlives the task.

use super::{
    deferred::Deferred,
    driver::Driver,
    mailbox::{self, Mailbox},
    request::{Request, RequestOutput, SyncRequest},
    waiter::{Observer, WaiterId},
};
use crate::{Error, iouring::panics::Panics};
use commonware_utils::channel::oneshot;
use std::{
    cell::RefCell,
    future::Future as _,
    marker::PhantomData,
    pin::Pin,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    thread,
    time::Instant,
};

/// A handoff message carried in [`mailbox::Message::Proxy`].
pub enum Message {
    /// Admit a request handed over by another thread.
    Admit(Box<Admission>),
    /// Stop observing a request handed over with [`Self::Admit`].
    Release(Arc<Ticket>),
}

impl Message {
    /// Wrap an admission as a mailbox message.
    fn admit(admission: Admission) -> mailbox::Message {
        mailbox::Message::Proxy(Self::Admit(Box::new(admission)))
    }

    /// Wrap a ticket release as a mailbox message.
    const fn release(ticket: Arc<Ticket>) -> mailbox::Message {
        mailbox::Message::Proxy(Self::Release(ticket))
    }

    /// Apply this handoff message to the owning worker's `driver` at
    /// `now`, collecting callbacks in `deferred`. Runs no user code.
    pub fn apply(self, driver: &mut Driver, now: Instant, deferred: &mut Deferred) {
        match self {
            Self::Admit(admission) => admission.admit(driver, now, deferred),
            // A release follows its admission in this mailbox, so the ticket
            // carries the waiter ID by now.
            Self::Release(ticket) => driver.orphan(ticket.id(), deferred),
        }
    }

    /// Close this handoff message before [`Driver::close`].
    ///
    /// A write, sync, or resize counts as registered for its task, so the
    /// blocking I/O worker admits and finishes it. Queued releases are dropped
    /// here because closing the driver subsumes them, and a discarded
    /// admission may never have recorded a waiter ID. Any other admission
    /// hands back its request and observer for separate destruction outside
    /// any borrow of the worker. Runs no user code.
    pub fn close(
        self,
        driver: &mut Driver,
        now: Instant,
        deferred: &mut Deferred,
    ) -> Option<(Request, Observer)> {
        match self {
            Self::Admit(admission) if admission.retains() => {
                admission.admit(driver, now, deferred);
                None
            }
            Self::Admit(admission) => {
                let Admission {
                    request, observer, ..
                } = *admission;

                Some((request, observer))
            }
            Self::Release(_) => None,
        }
    }
}

/// A request handed to its owning worker through its mailbox.
pub struct Admission {
    /// The request, owned by the message until the worker admits it.
    request: Request,
    /// Where the result goes: a forwarding channel, or a detached sync's.
    observer: Observer,
    /// The identity of the request for its release, absent for a detached sync,
    /// which nothing releases.
    ticket: Option<Arc<Ticket>>,
}

impl Admission {
    /// Whether the request keeps running once nothing observes it: a write,
    /// sync, or resize.
    const fn retains(&self) -> bool {
        self.request.retains_on_orphan()
    }

    /// Admit the request to the owning worker's `driver` at `now`, and
    /// record its waiter ID in its ticket.
    fn admit(self, driver: &mut Driver, now: Instant, deferred: &mut Deferred) {
        let Self {
            request,
            observer,
            ticket,
        } = self;

        let id = driver.admit(request, observer, now, deferred);

        // An operation released before its admission stops being observed
        // before the driver can stage its request, as one dropped on its own
        // worker would. Its release message then finds nothing to release.
        if let Some(ticket) = ticket {
            ticket.admit(id);
            if ticket.is_released() {
                driver.orphan(id, deferred);
            }
        }
    }
}

/// The identity of a handed-over request, shared by its operation, the
/// worker that admits it and, for a blocking task, the task's proxy.
///
/// The ticket exists from registration, since the operation can be released
/// before the owning worker has taken the request. The waiter ID that a
/// release needs does not exist at registration. The worker's driver assigns
/// it on admission, when the worker records it in the ticket, and the worker
/// reads it back when it applies the release.
pub struct Ticket {
    /// The request's waiter ID, set once by the worker that admits it and read
    /// only there. It is set after the ticket is shared with other threads,
    /// which only read the release flag, so it needs a cell that is safe to
    /// share and is written at most once.
    id: OnceLock<WaiterId>,
    /// Set once by whichever releases the request first: its operation, when
    /// dropped or when a contained panic ends its poll, or the end of the root
    /// that handed it over, after which the operation reports closure.
    released: AtomicBool,
}

impl Ticket {
    /// Construct an unreleased ticket with no waiter ID yet.
    const fn new() -> Self {
        Self {
            id: OnceLock::new(),
            released: AtomicBool::new(false),
        }
    }

    /// Record the waiter ID that admission gave the request.
    fn admit(&self, id: WaiterId) {
        let _ = self.id.set(id);
    }

    /// The waiter ID that admission gave the request. A release follows its
    /// admission in the same mailbox, so the worker that applies it finds the
    /// ID.
    fn id(&self) -> WaiterId {
        *self.id.get().expect("a release follows its admission")
    }

    /// End the request's observation. Returns whether this call ended it, in
    /// which case the caller sends [`Message::Release`] to stop the
    /// observation on the owning worker.
    fn release(&self) -> bool {
        !self.released.swap(true, Ordering::AcqRel)
    }

    /// Whether the request's observation has ended.
    fn is_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }
}

thread_local! {
    /// The proxy of the blocking task whose root lives on this thread.
    static CURRENT: RefCell<Option<Proxy>> = const { RefCell::new(None) };
}

/// The blocking I/O worker's mailbox, and the tickets of the requests that
/// the current root handed over.
struct Proxy {
    /// The blocking I/O worker's mailbox.
    mailbox: Arc<Mailbox>,
    /// The tickets of the requests that the root handed over and that an
    /// operation may still observe.
    tickets: Vec<Arc<Ticket>>,
}

impl Proxy {
    /// A proxy to the blocking I/O worker whose mailbox is `mailbox`.
    const fn new(mailbox: Arc<Mailbox>) -> Self {
        Self {
            mailbox,
            tickets: Vec::new(),
        }
    }

    /// Send `admission` to the blocking I/O worker, and keep its ticket if the
    /// mailbox accepted it. Returns the mailbox for the release, or the
    /// rejected message for destruction outside the proxy's borrow.
    fn send(&mut self, admission: Admission) -> Result<Weak<Mailbox>, mailbox::Message> {
        let ticket = admission.ticket.clone();
        self.mailbox.send(Message::admit(admission))?;
        if let Some(ticket) = ticket {
            self.track(ticket);
        }

        Ok(Arc::downgrade(&self.mailbox))
    }

    /// Keep `ticket` until the root ends, so that the end of the root can
    /// release its request if an operation still observes it.
    ///
    /// An operation can outlive its root, even with its result already in its
    /// channel, and it completes or drops on whichever thread polls it.
    /// Removing its entry there would need synchronization with this thread,
    /// so the list is pruned here instead. The other references to a ticket
    /// belong to its operation and to messages in flight, so an entry that
    /// only the list still references belongs to an operation that has
    /// completed or dropped. Once the list fills, those entries are discarded
    /// and room is reserved for as many again as remain, so pruning costs
    /// amortized constant time per request.
    fn track(&mut self, ticket: Arc<Ticket>) {
        let tickets = &mut self.tickets;
        if tickets.len() == tickets.capacity() {
            tickets.retain(|ticket| Arc::strong_count(ticket) > 1);
            let live = tickets.len();
            tickets.reserve(live);
        }

        tickets.push(ticket);
    }

    /// Release the requests that the ending root handed over and that an
    /// operation still observes, so those operations report closure at once and
    /// the blocking I/O worker stops observing their requests. Runs no user
    /// code.
    fn close(self) {
        for ticket in self.tickets {
            if Arc::strong_count(&ticket) > 1 && ticket.release() {
                let _ = self.mailbox.send(Message::release(ticket));
            }
        }
    }
}

/// Send `admission` to the blocking I/O worker through this thread's proxy.
/// Returns the mailbox for the release, or `None`, after destroying the
/// admission outside the proxy's borrow, if the thread has no proxy or the
/// mailbox has closed.
fn send(admission: Admission) -> Option<Weak<Mailbox>> {
    let mut admission = Some(admission);
    let sent = CURRENT.try_with(|current| {
        let mut current = current.borrow_mut();
        let proxy = current.as_mut()?;
        let admission = admission.take().expect("only a proxy takes the admission");
        Some(proxy.send(admission))
    });

    match sent {
        Ok(Some(Ok(mailbox))) => Some(mailbox),
        Ok(Some(Err(rejected))) => {
            drop(rejected);
            None
        }
        Ok(None) | Err(_) => {
            drop(admission);
            None
        }
    }
}

/// The proxy of a blocking task's root on this thread, from
/// [`Scope::install`] until the scope drops. The root carries it, so
/// destroying the root, on any path, takes the proxy off the thread and
/// releases the requests that the root handed over.
#[must_use = "the proxy leaves the thread when the scope drops"]
pub struct Scope(
    /// Keeps the scope on the thread whose proxy it installed, and makes
    /// [`Scope::install`] the only way to create one.
    PhantomData<*const ()>,
);

impl Scope {
    /// Install a proxy that hands this thread's requests to the blocking I/O
    /// worker whose mailbox is `mailbox`. Panics if the thread already has
    /// one.
    pub fn install(mailbox: Arc<Mailbox>) -> Self {
        CURRENT.with(|current| {
            let mut current = current.borrow_mut();
            assert!(current.is_none(), "nested blocking I/O proxy");
            *current = Some(Proxy::new(mailbox));
        });

        Self(PhantomData)
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        // The proxy leaves the thread before it releases its tickets, so no
        // request is handed over or tracked afterwards.
        let proxy = CURRENT.with(|current| current.borrow_mut().take());
        if let Some(proxy) = proxy {
            proxy.close();
        }
    }
}

/// Hand a detached sync to the blocking I/O worker through this thread's
/// proxy. It has no ticket, since its handle outlives its task. Without a
/// proxy, or once the worker has closed its mailbox, the sync is destroyed
/// with `sender`, so its receiver observes closure. Destroying it can run user
/// code, so the caller holds no borrow of its worker.
pub fn sync(request: SyncRequest, sender: oneshot::Sender<Result<(), Error>>) {
    let admission = Admission {
        request: Request::Sync(request),
        observer: Observer::DetachedSync(sender),
        ticket: None,
    };

    let _ = send(admission);
}

/// An operation's end of a handed-over request: its ticket and the channel its
/// result comes through, which it observes from the start, whichever thread
/// polls it.
///
/// Dropping it releases the request unless its observation has ended. The
/// channel, not a worker, holds the waker of the operation's last poll until
/// the next poll or the drop. A drop usually destroys that waker at once,
/// rather than deferring the destruction as a worker with a ring does, and a
/// panic of its destructor then fails the task that drops the operation, unless
/// that task is already unwinding. If the owning worker is sending the result
/// meanwhile, it can destroy the waker instead, once its send ends, and a
/// panic of the destructor then fails that worker.
pub struct Proxied(
    /// What the operation keeps until its observation ends.
    Option<Handoff>,
);

/// What a proxied operation keeps until its observation ends.
struct Handoff {
    /// The owning worker, without extending its lifetime.
    mailbox: Weak<Mailbox>,
    /// The request's identity, released by the operation's drop or by the end
    /// of the registering root, whichever comes first.
    ticket: Arc<Ticket>,
    /// The observation path.
    receiver: oneshot::Receiver<Result<RequestOutput, Error>>,
}

impl Proxied {
    /// Hand `request` to the blocking I/O worker through this thread's proxy.
    /// Returns `None`, after destroying the request, if the thread has no
    /// proxy or the worker has closed its mailbox. Creating the result channel
    /// and destroying the request can run user code, so the caller holds no
    /// borrow of its worker.
    pub fn register(request: Request) -> Option<Self> {
        Self::handoff(request, send)
    }

    /// Send a read that moved during preparation to its original worker.
    /// Bypass the current thread's proxy even if a blocking task resumed it.
    pub fn register_on(request: Request, mailbox: &Weak<Mailbox>) -> Option<Self> {
        Self::handoff(request, |admission| {
            mailbox.upgrade()?.send(Message::admit(admission)).ok()?;
            Some(mailbox.clone())
        })
    }

    /// Share a ticket with the worker that admits the request.
    fn handoff(
        request: Request,
        send: impl FnOnce(Admission) -> Option<Weak<Mailbox>>,
    ) -> Option<Self> {
        let (sender, receiver) = oneshot::channel();

        // This operation keeps a copy to release the request when dropped.
        // A blocking task's proxy also keeps one to release when its root ends.
        let ticket = Arc::new(Ticket::new());
        let admission = Admission {
            request,
            observer: Observer::Forwarded(sender),
            ticket: Some(ticket.clone()),
        };

        // The release goes to the same mailbox as the admission, so it always
        // follows it. The operation can outlive the worker without keeping its
        // mailbox and unparker alive.
        let mailbox = send(admission)?;
        Some(Self(Some(Handoff {
            mailbox,
            ticket,
            receiver,
        })))
    }

    /// Poll for the result. A request that the end of its root released
    /// reports closure, even with its result already sent. Panics once the
    /// observation has ended.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<RequestOutput, Error>> {
        let handoff = self
            .0
            .as_mut()
            .expect("io_uring operation polled after completion");

        // A ticket released by the end of its root reports closure at once,
        // before the blocking I/O worker has applied the release, and discards
        // a result that arrived unobserved, as a closing worker does.
        if handoff.ticket.is_released() {
            self.release();
            return Poll::Ready(Err(Error::Closed));
        }

        // The channel's poll can destroy the waker of an earlier poll, when it
        // installs a different waker or when it completes. On a thread that is
        // already unwinding, a panic of that waker's destructor would abort the
        // process, so the poll is contained there, and a contained panic
        // releases the operation.
        let receiver = &mut handoff.receiver;
        let polled = if thread::panicking() {
            Panics::contain(|| Pin::new(&mut *receiver).poll(cx))
        } else {
            Some(Pin::new(receiver).poll(cx))
        };

        let Some(polled) = polled else {
            self.release();
            return Poll::Ready(Err(Error::Closed));
        };

        let result = std::task::ready!(polled);

        // The root can end on its own thread while this poll is inside the
        // channel. The worker completes requests until it applies that release,
        // so a result taken here may have been sent after the release, and is
        // discarded as well.
        let result = if handoff.ticket.is_released() {
            Err(Error::Closed)
        } else {
            result.unwrap_or(Err(Error::Closed))
        };

        // The observation ends with the result, without a release.
        let handoff = self.0.take().expect("the handoff stays until the result");
        dispose(handoff.receiver);
        Poll::Ready(result)
    }

    /// End the observation unless it has ended, releasing the request unless
    /// the end of its root already has.
    fn release(&mut self) {
        let Some(Handoff {
            mailbox,
            ticket,
            receiver,
        }) = self.0.take()
        else {
            return;
        };

        // The release follows the admission in the blocking I/O worker's
        // mailbox.
        if ticket.release()
            && let Some(mailbox) = mailbox.upgrade()
        {
            let _ = mailbox.send(Message::release(ticket));
        }

        dispose(receiver);
    }
}

impl Drop for Proxied {
    fn drop(&mut self) {
        self.release();
    }
}

/// Destroy `receiver`, usually with the waker of the operation's last pending
/// poll that it holds. On a thread that is already unwinding, as a panicking
/// task's is when it drops its pending operations, a panic of that waker's
/// destructor would abort the process, so it is contained.
fn dispose(receiver: oneshot::Receiver<Result<RequestOutput, Error>>) {
    if thread::panicking() {
        Panics::contain(|| drop(receiver));
    } else {
        drop(receiver);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        IoBuf, IoBufs,
        iouring::engine::{
            park::Parker,
            request::{ResizeRequest, SendRequest},
        },
        storage::{hold::Hold, iouring::open::Shared},
    };
    use bytes::Bytes;
    use commonware_utils::{NZU32, sync::Mutex};
    use std::{
        env,
        fs::{self, File},
        os::{fd::OwnedFd, unix::net::UnixStream},
        panic::{AssertUnwindSafe, catch_unwind},
        process,
        task::{Wake, Waker},
    };

    /// Whether every ticket tracked on this blocking thread has been admitted
    /// by the blocking I/O worker.
    pub fn tickets_admitted() -> bool {
        CURRENT.with(|slot| {
            slot.borrow()
                .as_ref()
                .expect("a blocking proxy must be installed")
                .tickets
                .iter()
                .all(|ticket| ticket.id.get().is_some())
        })
    }

    /// A waker whose destruction runs a callback.
    struct OnDrop(Mutex<Option<Box<dyn FnOnce() + Send>>>);

    impl OnDrop {
        /// A waker that runs `callback` when its last copy is destroyed.
        fn waker(callback: impl FnOnce() + Send + 'static) -> Waker {
            Waker::from(Arc::new(Self(Mutex::new(Some(Box::new(callback))))))
        }
    }

    // The destructor performs the callback, which Waker::noop cannot model.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for OnDrop {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for OnDrop {
        fn drop(&mut self) {
            (self.0.get_mut().take().unwrap())();
        }
    }

    /// A send of `bytes` on a socket whose peer is gone.
    fn send_request(bytes: Bytes) -> Request {
        let (socket, _peer) = UnixStream::pair().unwrap();
        Request::Send(SendRequest {
            fd: Arc::new(socket.into()),
            write: IoBufs::from(IoBuf::from(bytes)).into(),
            deadline: None,
        })
    }

    #[test]
    fn test_proxy_prunes_tickets_that_no_operation_holds() {
        // An operation still holds every eighth ticket.
        let mut proxy = Proxy::new(Arc::new(Mailbox::new(Parker::new().unparker())));
        let mut held = Vec::new();
        for index in 0..1024 {
            let ticket = Arc::new(Ticket::new());
            if index % 8 == 0 {
                held.push(ticket.clone());
            }

            proxy.track(ticket);
        }

        // The list keeps every held ticket and stays within a constant factor
        // of them, rather than growing with every request.
        let tickets = &proxy.tickets;
        assert!(tickets.capacity() <= 4 * held.len());
        for ticket in &held {
            assert!(tickets.iter().any(|kept| Arc::ptr_eq(kept, ticket)));
        }

        // Pruning at capacity reserves room for at least as many entries again
        // as remain live, keeping later transient tickets amortized O(1).
        let mut proxy = Proxy::new(Arc::new(Mailbox::new(Parker::new().unparker())));
        let mut live = Vec::new();
        for _ in 0..33 {
            let ticket = Arc::new(Ticket::new());
            live.push(ticket.clone());
            proxy.track(ticket);
        }

        let capacity = proxy.tickets.capacity();
        while live.len() + 1 < capacity {
            let ticket = Arc::new(Ticket::new());
            live.push(ticket.clone());
            proxy.track(ticket);
        }

        proxy.track(Arc::new(Ticket::new()));
        proxy.track(Arc::new(Ticket::new()));
        let tickets = &proxy.tickets;
        assert!(
            tickets.capacity() >= 2 * live.len(),
            "pruning must reserve amortized headroom: capacity={}, live={}",
            tickets.capacity(),
            live.len()
        );

        assert!(tickets.capacity() <= 4 * live.len());
    }

    /// A result that the blocking I/O worker sends after the request's release
    /// is discarded, also when the release comes while a poll is inside the
    /// channel.
    #[test]
    fn test_proxied_poll_discards_a_result_sent_after_release() {
        let (sender, receiver) = oneshot::channel();
        let ticket = Arc::new(Ticket::new());
        let mut proxied = Proxied(Some(Handoff {
            mailbox: Weak::new(),
            ticket: ticket.clone(),
            receiver,
        }));

        // The first poll leaves this waker in the channel. The second replaces
        // it, after it has checked the ticket, so the registering root ends and
        // the worker then completes the request while that poll is inside the
        // channel.
        let waker = OnDrop::waker(move || {
            assert!(ticket.release());
            assert!(sender.send(Ok(RequestOutput::Sync(Ok(())))).is_ok());
        });

        let polled = proxied.poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        drop(waker);

        // The second poll takes the result sent during it and discards it as
        // sent after the release.
        let polled = proxied.poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(polled, Poll::Ready(Err(Error::Closed))));
    }

    /// Dropping an operation releases its request before it destroys the waker
    /// of its last poll, so the release reaches the blocking I/O worker's
    /// mailbox even when the waker's destructor panics. Dropping the proxy
    /// scope sends no second release.
    #[test]
    fn test_proxied_drop_releases_before_destroying_a_panicking_waker() {
        let mailbox = Arc::new(Mailbox::new(Parker::new().unparker()));
        let scope = Scope::install(mailbox.clone());
        let mut proxied = Proxied::register(send_request(Bytes::from_static(b"hi"))).unwrap();

        // The channel keeps the only copy of the waker.
        let waker = OnDrop::waker(|| panic!("waker destructor failed"));
        assert!(proxied.poll(&mut Context::from_waker(&waker)).is_pending());
        drop(waker);

        // The drop releases the request, then the waker's panic reaches the
        // dropping thread.
        let panic = catch_unwind(AssertUnwindSafe(|| drop(proxied))).unwrap_err();
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"waker destructor failed")
        );

        // The mailbox holds the admission followed by its release.
        let mut messages = Vec::new();
        assert!(mailbox.take(&mut messages));
        assert!(matches!(
            messages.as_slice(),
            [
                mailbox::Message::Proxy(Message::Admit(_)),
                mailbox::Message::Proxy(Message::Release(_))
            ]
        ));

        // The ticket is already released, so the scope sends nothing more.
        drop(scope);
        assert!(!mailbox.has_mail());
    }

    /// Applying an admission admits it and records its waiter ID for a
    /// following release. Closing admits retained mutations, drops queued
    /// releases without needing a waiter ID, and hands back discarded requests
    /// and observers.
    #[test]
    fn test_proxy_message_apply_and_close() {
        let parker = Parker::new();
        let now = Instant::now();
        let mut driver = Driver::new(NZU32!(8), NZU32!(8), parker.unparker(), now).unwrap();
        let mut deferred = Deferred::default();

        // Apply admits a send and records its waiter ID, then Release cancels it.
        let (socket, _peer) = UnixStream::pair().unwrap();
        let (sender, _receiver) = oneshot::channel();
        let ticket = Arc::new(Ticket::new());
        let admit = Message::Admit(Box::new(Admission {
            request: Request::Send(SendRequest {
                fd: Arc::new(socket.into()),
                write: IoBufs::from(IoBuf::from(b"hi".as_slice())).into(),
                deadline: None,
            }),
            observer: Observer::Forwarded(sender),
            ticket: Some(ticket.clone()),
        }));

        admit.apply(&mut driver, now, &mut deferred);
        assert_eq!(driver.len(), 1);

        Message::Release(ticket).apply(&mut driver, now, &mut deferred);
        assert_eq!(driver.len(), 0);
        assert!(!deferred.resources.is_empty());
        deferred.resources.clear();

        // Close hands back a non-retained admission's request and observer and
        // drops a queued release whose admission never recorded a waiter ID.
        let (socket, _peer) = UnixStream::pair().unwrap();
        let (sender, _receiver) = oneshot::channel();
        let discarded_ticket = Arc::new(Ticket::new());
        let discarded = Message::Admit(Box::new(Admission {
            request: Request::Send(SendRequest {
                fd: Arc::new(socket.into()),
                write: IoBufs::from(IoBuf::from(b"no".as_slice())).into(),
                deadline: None,
            }),
            observer: Observer::Forwarded(sender),
            ticket: Some(discarded_ticket.clone()),
        }));

        let parts = discarded.close(&mut driver, now, &mut deferred);
        assert!(parts.is_some());
        assert_eq!(driver.len(), 0);
        drop(parts);

        assert!(
            Message::Release(discarded_ticket)
                .close(&mut driver, now, &mut deferred)
                .is_none()
        );

        // Close admits a retained mutation (such as a resize) so the driver
        // finishes it during cleanup.
        let dir = env::temp_dir().join(format!(
            "commonware_proxy_close_test_{}_{:?}",
            process::id(),
            thread::current().id()
        ));

        let hold = Hold::acquire(&dir).unwrap();
        let (socket, _peer) = UnixStream::pair().unwrap();
        let file = Shared::detached(File::from(OwnedFd::from(socket)), hold);
        let (sender, _receiver) = oneshot::channel();
        let retained = Message::Admit(Box::new(Admission {
            request: Request::Resize(ResizeRequest::new(file, 0)),
            observer: Observer::Forwarded(sender),
            ticket: None,
        }));

        assert!(retained.close(&mut driver, now, &mut deferred).is_none());
        assert_eq!(driver.len(), 1);
        driver.close(&mut deferred);
        drop(driver);
        drop(deferred);
        let _ = fs::remove_dir_all(dir);
    }
}

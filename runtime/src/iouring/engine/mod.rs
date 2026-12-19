//! The I/O engine: one worker's io_uring ring, the requests on it, and the ways
//! the worker's thread blocks and is notified.
//!
//! Each worker with a ring, which is every worker but a blocking worker, owns
//! one [`Driver`](driver::Driver), created and dropped on its own thread. Only
//! that thread enters the ring and advances its requests. Other threads hand it
//! owned messages through its [`Mailbox`](mailbox::Mailbox) and notify it
//! through [`Unparker`](park::Unparker)s of its futex word.
//!
//! # Parts
//!
//! - [`request`]: the state machine of each kind of request. A
//!   [`Request`](request::Request) owns every descriptor, buffer and scratch
//!   allocation that its SQEs reference, builds its next SQE, and splits into
//!   an output and retired resources when it ends.
//! - [`waiter`]: the table of requests, [`Waiters`](waiter::Waiters). A slot
//!   holds a pending request with its observer until the request retires, and
//!   then the result of a local observer until that observer consumes or
//!   releases it. The table owns the kernel's `user_data` tags. It tags each
//!   operation SQE with its slot's identity as it stages it, and reserves the
//!   tags of the control completions. It counts the unfinished requests and the
//!   SQEs in flight.
//! - [`driver`]: the ring's owner. It admits requests, queues their IDs for
//!   staging, waits for durability permits, pushes SQEs, enters the kernel and
//!   reaps CQEs. It keeps at most the storage queue depth of storage SQEs in
//!   flight. Its private children hold the request deadlines and control SQEs,
//!   and it owns the ring's futex wait.
//! - [`sys`]: the kernel interface, private to the engine: ring setup and
//!   memory, the enter calls, and the SQE encoders that requests and the driver
//!   build entries with.
//! - [`deferred`]: [`Deferred`](deferred::Deferred), the batch of wakes, waker
//!   drops, outputs, retired resources and channel sends that are collected
//!   while the worker's state is borrowed and that the worker runs once it is
//!   not, each behind a panic boundary that retains the first failure.
//! - [`park`]: the worker's futex word. Its one [`Parker`](park::Parker) waits
//!   in a thread futex wait and arms the word for the ring wait that the driver
//!   stages, and [`Unparker`](park::Unparker)s notify.
//! - [`mailbox`]: owned messages from other threads (a root wake, a forwarding
//!   channel, a cancellation, or a [`proxy::Message`]), which notify the
//!   worker once per batch.
//! - [`proxy`]: the handoff of a blocking worker's requests to the blocking I/O
//!   worker: [`Message`](proxy::Message), the [`Admission`](proxy::Admission)
//!   and its [`Ticket`](proxy::Ticket), the [`Scope`](proxy::Scope) that keeps
//!   a proxy on the blocking thread while a root lives, and
//!   [`Proxied`](proxy::Proxied), an operation's end of a handed-over request.
//! - [`sockaddr`]: native socket addresses for connect and accept.
//!
//! # A request, from admission to its result
//!
//! ```text
//! adapter (storage, network)
//!   | builds a Request and registers it on the current worker
//!   | (a blocking task's proxy sends it, with its result channel, to the
//!   | blocking I/O worker's mailbox, and that worker admits it)
//!   v
//! Driver::admit --> Waiters::insert (slot, observer)
//!   +-- already due: finished at once with a timeout
//!   +-- durability request: its open's permit first, at once or after a wait
//!   `-- otherwise: its ID joins the ready queue
//!   |
//!   v
//! Driver::service (each turn of the worker)
//!   reap CQEs, expire due deadlines, install new ones, poll permit waits,
//!   stage cancellations, then requests in order:
//!     Waiters::stage (Request::build_sqe, tag, in flight) and push,
//!   enter the kernel and reap again (an idle turn may leave the enter to
//!   Driver::park)
//!   |
//!   v
//! operation CQE --> Waiters::on_completion
//!   +-- more to do: the ID rejoins the ready queue for a follow-up SQE
//!   `-- terminal: Waiters::finish (Request::complete)
//!         result: kept in the slot for a local observer, handed to
//!                 Deferred for a forwarded observer or a detached sync,
//!                 or destroyed there when no observer remains
//!         wake, retired buffers and descriptors: handed to Deferred
//!   |
//!   v
//! the worker runs the Deferred batch outside its borrow, and a local
//! observer consumes its result at its next poll
//! ```
//!
//! Whatever an SQE references stays owned by its slot until that SQE's own CQE
//! is reaped, whatever happens to the observer. A request with no SQE in flight
//! can finish without the kernel, when its deadline expires, when it is
//! cancelled while queued, or when a durability request finds its open clean or
//! already failed. Dropping the observer cancels reads and network operations
//! and lets writes, syncs and resizes finish (see [`driver`]).
//!
//! # Blocking and notification
//!
//! A worker with unfinished requests waits in its ring
//! ([`Driver::park`](driver::Driver::park)), and one without in a thread futex
//! wait ([`Parker::park`](park::Parker::park)), both against the sequence it
//! observed on its word before it last checked for work. Another thread makes a
//! condition visible and then unparks that word: a mailbox batch, a durability
//! permit granted to the driver, the scheduler's claim of an idle pool worker,
//! or, for an idle blocking thread, a blocking task queued in the blocking pool
//! or the blocking pool's closing. A blocking worker has no ring, so it always
//! waits in a thread futex wait. [`park`] describes the word's protocol.
//!
//! # Imports
//!
//! Production code here imports nothing from the scheduler (`sched`), the
//! runtime (`runtime`) or the operation futures (`operation`). Beyond the
//! crate's error and buffer types it uses the three leaf modules at the root,
//! `slab`, `wheel` and `panics`, the storage adapter's leaf module
//! `storage::iouring::open` for an open's durability state, and the
//! classification of direct-read errors that both storage backends share.

pub(super) mod deferred;
pub(super) mod driver;
pub(super) mod mailbox;
pub(super) mod park;
pub(super) mod proxy;
pub(crate) mod request;
pub(crate) mod sockaddr;
mod sys;
pub(super) mod waiter;

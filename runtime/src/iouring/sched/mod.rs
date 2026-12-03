//! Tasks, run queues, worker parking, and sleep timers.
//!
//! - [`task`] owns the ordinary task allocation, runnable and waker. The state
//!   word decides when a wake makes a runnable. [`tasks`] retains registered
//!   tasks so teardown can destroy their futures.
//! - [`queue`] implements bounded run queues with one owner and thieves.
//!   [`queues`] holds their shared ends and the global queue and its mirror.
//! - [`pool`] owns placement and the shutdown barrier. Its
//!   [`Shift`](pool::Shift) handles each worker's pick cadence.
//! - [`idle`] owns worker wake selection and the search and park protocol.
//! - [`timers`] owns sleep registrations, cached bounds and peer rescue.
//! - [`local`] holds the worker's state, including its pool seat, if any,
//!   driver, mailbox, timers and deferred callbacks.
//! - [`sync`] provides the cell used by native and loom builds.
//!
//! # Wakes and placement
//!
//! [`Task::register`](task::Task::register) retains a task before delivering
//! its first runnable. Waking an idle task also delivers a runnable. Wakes
//! during a poll can cause a pending, uncancelled poll to return its runnable
//! to the worker. [`Pool::place`](pool::Pool::place) decides which deliveries
//! can use a worker's run queue, and [`Pool::inject`](pool::Pool::inject)
//! queues work for any worker.
//!
//! # Picking and parking
//!
//! A pool worker's [`Shift`](pool::Shift) picks between its run queue and the
//! global queue. When it has no work to run or service, its
//! [`Searcher`](idle::Searcher) tries to steal. If it takes nothing, it
//! publishes the worker as idle and checks for work once more. [`idle`]
//! explains how that last check pairs with wakes of idle workers to protect
//! global pushes and persistent stealable backlogs. A worker with unfinished
//! I/O uses its ring to wait for activity. Otherwise it can spin or wait on the
//! futex word.
//!
//! # Timers
//!
//! A sleep registers on the worker that first polls it pending. Later polls and
//! drops can act from any thread. Each worker services its own timers, and pool
//! workers can also rescue overdue peer timers. The earlier bound of the sleep
//! timers and installed request deadlines limits an idle wait. [`timers`]
//! describes registration, expiry and rescue.

// The worker tests opt out of the cache domain preference.
#[cfg(not(test))]
mod ccd;
#[cfg(test)]
pub(super) mod ccd;
pub(super) mod idle;
pub(super) mod local;
pub(super) mod pool;

// The worker tests read the run queue's capacity.
#[cfg(not(test))]
mod queue;
#[cfg(test)]
pub(super) mod queue;

mod queues;
mod sync;
pub(super) mod task;
pub(super) mod tasks;
pub(super) mod timers;

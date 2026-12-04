//! The I/O engine: one worker's ring and the requests in flight on it, the
//! callbacks a service pass collects, how the worker's thread blocks, and
//! what other threads hand to it.
//!
//! Production code here imports nothing from the scheduler or the runtime.

pub(super) mod deferred;
pub(super) mod driver;
pub(super) mod mailbox;
pub(super) mod park;
pub(crate) mod request;
pub(crate) mod sockaddr;
mod sys;
pub(super) mod waiter;

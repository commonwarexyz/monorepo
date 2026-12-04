//! The scheduler: tasks, run queues, the pool and its idle protocol, sleep
//! timers, and the state each worker thread owns.

pub(super) mod idle;
pub(super) mod local;
pub(super) mod pool;
// The worker tests read the run queue's capacity.
#[cfg(not(test))]
mod queue;
#[cfg(test)]
pub(super) mod queue;
mod queues;
pub(super) mod sleep;
mod sync;
pub(super) mod task;
pub(super) mod tasks;

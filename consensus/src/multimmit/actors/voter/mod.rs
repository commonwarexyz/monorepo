//! The voter runs the synchronous Multimmit core on a dedicated task.
//!
//! It queues inputs in the core's lanes, executes the capabilities each step returns, and
//! reports activity. The core decides what to sign and when to retire a publication.
//!
//! ```text
//!     ingress, verifier                                  resolver
//!             | observations, verdicts                      | resolutions
//!             v                                             v
//!   +------------------------------ voter task --------------------------------+
//!   |  inputs -> CoreState -> capabilities -> egress, timers                   |
//!   |                                     -> builds, custody, crypto (pooled)  |
//!   +--------+------------------------+------------------------------+---------+
//!            | appends, checkpoints    | own-chain shares             | blocks, anchors,
//!            | ^ durability            | ^ certificates               | choices ^ offers
//!            v |                       v |                            v |
//!   persistence actor             DA recovery task             chain plane, one per
//!   journal and snapshots         (producers only)             producer chain
//! ```
//!
//! Journal acknowledgements enter the core in prefix order through its highest-weight lane.
//! Application work and signing can overlap a pending sync. Publishing a local signature
//! waits for the acknowledgement that covers it.
//!
//! # Lifecycle
//!
//! 1. [`Actor::new`] registers metrics and inbound queues. [`Actor::start`] spawns the voter.
//!    The voter starts persistence and drives the core through the startup or recovery barrier.
//!    It seeds the resolver and submits the first producer wake before reporting ready.
//! 2. Each cycle admits ready inputs and runs at most one unit of machine work before yielding.
//!    The first process generation starts the chain tasks. Later generations reconfigure them.
//! 3. The voter and its child tasks stop on runtime shutdown or when an actor, the application, or
//!    the signing service stops. A task that finds a failure panics with its cause.

mod actor;
mod chain_plane;
mod config;
mod da_recovery;
mod egress;
mod mailbox;
mod persistence;
mod tasks;
mod telemetry;
#[cfg(test)]
mod tests;

pub(crate) use actor::{Actor, Planes, VoterTypes};
#[cfg(any(test, feature = "mocks"))]
pub(crate) use config::validation_parallelism;
pub(crate) use config::{Config, VoterLimits, blocked_counter, validation_capacity};
pub(crate) use mailbox::{
    Completed, Completions, Endpoints, Inspector, Mailbox, Observations, Observed, Resolutions,
};
#[cfg(test)]
pub(crate) use mailbox::{Inbox, Message, Query};
#[cfg(any(test, feature = "mocks"))]
pub(crate) use persistence::Flusher;

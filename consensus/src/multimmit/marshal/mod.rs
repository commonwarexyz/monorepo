//! Durable block custody and ordered delivery for Multimmit.
//!
//! Consensus agrees on block references. Marshal stores complete blocks, reconstructs their
//! order from proofs, and delivers them to the application for acknowledgement.
//!
//! # Lifecycle
//!
//! 1. Call [`open`](fn@open) and attach the returned [`Bridge`] to the network resolver as
//!    both consumer and producer.
//! 2. Get the engine's block broadcaster from [`Service::relay`] before calling [`Service::start`].
//!    Startup returns the [`Mailbox`] and the task's [`Handle`](commonware_runtime::Handle).
//! 3. Use the mailbox as a [`Reporter`](crate::Reporter) for consensus activity. Producers
//!    stage their blocks with [`Mailbox::stage_block`] before broadcasting them.
//! 4. Acknowledge each [`Update`] once the application has durably applied it.
//! 5. To stop the service, abort its handle and await it.
//!
//! Blocks arrive in [`OutputIndex`] order. Each index counts the active chains' emitted heights
//! plus prior outputs on departed chains. [`Update::Boundary`] marks the end of each tip-history
//! record at the same point on every node, even when the record adds no blocks.
//!
//! # What authorizes delivery
//!
//! Consensus reports verified L-QCs and the history record of every leader it can reconstruct.
//! Only a verified L-QC, whose leader's history leads back to a record, makes it part of that
//! history. Marshal follows the records from the delivered cut to the strongest connected,
//! durable L-QC's leader history. It then applies that certificate's final sweep.
//!
//! Placement reports can prompt a fetch. Delivery requires a durable proof, the block body,
//! and the parent links from the authenticated tip down to that block. Local finality alone
//! cannot authorize delivery.
//!
//! # Changing committees
//!
//! Each segment stores one epoch under its signature suite. Register authenticated descriptors
//! in [`epochs::Epochs`] and connect the mailboxes for historical lookups. A returning node can
//! [fetch the selected proof pair by epoch](boundary) even if it missed every live notification.
//!
//! [`handoff::Handoff`] persists that pair. The application must acknowledge the remaining
//! payments in the old chain order and then the epoch boundary before activating the successor.
//! Keep the old segment available until transfer and application custody obligations end.
//!
//! # Structure
//!
//! One task owns the state. Other tasks handle storage, certificate verification, and peer
//! requests. The block store gives custody writes and fetched blocks separate streams over a
//! shared index so a fetch cannot delay a custody write. The proof store holds L-QCs, history
//! records, and cuts. A third store records delivery progress.
//!
//! # State sync and pruning
//!
//! - [`Mailbox::floor_at`] serves the newest floor at or below an output index: an L-QC, its
//!   leader's history record, and the exact last block of every chain once its order is emitted.
//! - [`Mailbox::install_floor`] verifies a newer floor and resumes delivery after it.
//! - `history_wait_seconds` measures time spent waiting for the current missing record. A peer
//!   reporting it pruned leaves the fetch live. Repeated replies can all come from one peer, so
//!   only the application decides when to supply a floor.
//! - [`Mailbox::prune`] drops what the newest floor at or below an index makes obsolete, keeping
//!   that floor servable and every block the engine may still verify.
//!
//! Marshal owns its stores, so its task panics with the cause when one fails. An interrupted
//! operation stops it quietly, and so does an application that is gone.

pub mod boundary;
mod config;
pub mod epochs;
pub mod handoff;
mod input;
mod ledger;
mod mailbox;
mod metrics;
pub mod refresh;
mod relay;
mod service;
mod store;
#[cfg(any(test, feature = "fuzz"))]
mod tests;
#[cfg(feature = "fuzz")]
pub(crate) use tests::{delivery, faulty, live};
mod types;
mod verifier;
mod wire;

pub use crate::multimmit::actors::util::Completion;
pub use config::{Config, ConfigError, Limits};
pub use input::Bridge;
pub use mailbox::Mailbox;
pub use relay::Relay;
#[cfg(test)]
pub(crate) use service::ordering_commitment;
pub use service::{OpenError, Service, open};
pub use types::{
    Custody, Error, Failure, Floor, LqcVerifier, MarshalProgress, OutputIndex, Update,
};
pub use verifier::{InvalidLqc, SchemeVerifier};
pub use wire::Key;

/// Decodes `input` as every marshal request and response a peer may send.
#[cfg(feature = "mocks")]
pub(crate) fn fuzz_wire(input: &[u8]) {
    wire::fuzz::exercise(input);
}

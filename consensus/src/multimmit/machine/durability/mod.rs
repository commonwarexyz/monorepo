//! Durable events, the outbox, snapshots, and replay validation.
//!
//! ```text
//! Stage event n             Journal accepts batch       Journal acknowledges n
//!   |                         |                          |
//!   + apply to DurableState   + forward certificates      + publish signed artifacts
//!   + request signatures                                 + publish the producer's DA certificate
//!   + release other queued publications
//! ```
//!
//! A publication or forward that could expose a local signature also waits for the journal
//! to acknowledge the event that recorded it. The node can request the signature earlier
//! because signing alone keeps it private.
//!
//! # Events
//!
//! Every durable change is a [`DomainEvent`] with the epoch and the next contiguous [`Cursor`].
//! The machine applies an event to [`DurableState`] when it stages it, through the same function
//! replay uses, so live staging and recovery cannot diverge. Each process lifetime starts with a
//! [`Change::GenerationAdvanced`] event. Completions issued under an older generation are stale.
//!
//! # Outbox and obligations
//!
//! The outbox tracks each signing request and publication by a stable [`EffectId`]. Completing
//! a signing request replaces it with a publication in the same event. A publication stays
//! queued until a later durable fact ([`DischargeKind`]) discharges it.
//!
//! After a restart, the machine reissues recovered requests and publications when the journal
//! acknowledges the new generation.
//!
//! # Snapshots
//!
//! A [`Snapshot`] projects [`DurableState`] at an acknowledged cursor with nothing staged. Restore
//! validates it against the profile, and replay applies the journal suffix after its cursor.
//!
//! # Replay
//!
//! Replay checks each event against the restored state before applying it, and rejects any mismatch
//! with a [`ReplayError`]. A [`Change::ViewAdvanced`] carries the retention floor it applied, so
//! replay reproduces the writer's retirements even when the restoring profile retains fewer views.
//! The generation that starts after recovery compacts to the restoring profile's floor.

mod apply;
mod codec;
mod effect;
mod event;
mod ids;
mod outbox;
mod snapshot;
mod state;

pub(crate) use codec::{DomainEventCodecConfig, SnapshotCodecConfig};
pub(crate) use effect::{
    DurableEffect, DurableJob, Proposal, ProposalParent, ProposalPublication, ProposalRequest,
    Publication, Retained, SendRequest, SignEffect, SignRequest, SigningCompletion,
};
pub(crate) use event::{BarrierAck, Change, ChangeKind, DomainEvent, PersistDirective, PersistJob};
pub use event::{ReplayError, TransitionReason};
pub use ids::{BatchId, Cursor, EffectId};
pub(crate) use outbox::{Discharge, DischargeKind, OutboxEntry};
pub(crate) use snapshot::Snapshot;
pub use snapshot::SnapshotReason;
pub(crate) use state::{DurableState, OrdinaryCarry, ProducedCarry};

/// Durable event and snapshot schema version.
///
/// This version is independent of the network wire version.
pub(crate) const DURABILITY_SCHEMA_VERSION: u8 = 2;

//! Synchronous protocol core for one Multimmit committee.
//!
//! [`CoreState`] queues typed [`Input`]s in bounded lanes and feeds them to the reducer's
//! [machine](reducer::machine::Machine). The machine owns all protocol state. Each turn returns
//! [`Capability`] values that the voter executes. The core performs no I/O and reads no clock or
//! randomness, so replaying the same inputs reproduces the same state and capabilities.
//!
//! ```text
//! +-------+   Input    +-----------+   InputPass   +---------+
//! | voter | ---------> | CoreState | ------------> | Machine |
//! +-------+            +-----------+               +---------+
//!     ^                                                 |
//!     |                    capabilities                 |
//!     +-------------------------------------------------+
//! ```
//!
//! # Capability families
//!
//! Each [`Capability`] tells the voter which work to start or stop.
//!
//! - verification: [`Capability::Verify`] batches of decoded peer artifacts and
//!   [`Capability::Quarantine`] participants identified by conflicting verified claims.
//! - journal: [`Capability::Journal`] submits a batch. [`Capability::Acknowledged`] reports which
//!   proofs the resolver may serve and how many nullifications the batch forwarded.
//! - outbox: [`Capability::Released`] starts a signing job or publication. [`Capability::Retire`]
//!   stops retries. The voter can also forward a peer's DA certificate once outside the outbox.
//! - application: [`Capability::Application`] builds, custody, and custody cancellations for the
//!   local producer.
//! - crypto: [`Capability::Crypto`] nullification recovery and V-QC and L-QC aggregation.
//! - timers: [`Capability::Timer`] view timeouts and production deadlines.
//! - chain planes: [`Capability::Validator`] commands for one producer chain's plane and
//!   [`Capability::ChainDa`] commands for the producer's own chain's DA recovery task.
//! - resolver: [`Capability::Retain`] makes a proof available to peers. [`Capability::Resolver`]
//!   requests view proofs and DA certificates, cancels jobs, rejects invalid responses, and
//!   prunes old view proofs.
//!
//! Workers may run capabilities concurrently, but only the machine decides protocol facts.
//! Completions return as inputs tagged with the [`Generation`] that issued them, and the machine
//! ignores completions from an earlier generation. A chain plane's eligible DA-vote run arrives
//! as a [`DaVotesOffer`] with the same generation check. The core applies an offer on arrival,
//! outside the lanes and the core budget, so offers leave the order of other work unchanged.
//!
//! # Durability
//!
//! A change applies to machine state when it is staged, through the same function replay uses.
//! Ordinary signing work can start privately at staging. Exposing a fresh signature and retiring a
//! publication wait for the acknowledgement that covers their event. A checkpoint is cut only at
//! an acknowledged cursor with no staged batch outstanding, and recovery restores it and replays
//! the journal suffix.
//!
//! # Lifecycle
//!
//! 1. Open: [`CoreState::fresh`] starts from an empty store, or [`CoreState::restore`] loads a
//!    [`Snapshot`] and [`CoreState::replay`] applies each journaled [`DomainEvent`] after it.
//! 2. Enter a generation: [`Input::Start`] or [`Input::RecoveryComplete`] stages the next
//!    [`Generation`]. Signing reservations and outbox effects recovered from the journal are
//!    released only once that event is acknowledged. Work staged after it keeps its own gates.
//! 3. Serve: the voter admits inputs with [`CoreState::enqueue`] and [`CoreState::observe`], then
//!    calls [`CoreState::next_action`] and executes the capabilities each turn returns, until the
//!    turn reports [`CoreTurn::Idle`] or [`CoreTurn::YieldRequired`].
//! 4. Checkpoint: at an acknowledged cursor with nothing staged, the machine cuts a [`Snapshot`].
//!    Once stored, it replaces the journal prefix it covers.
//!
//! Start the protocol with [`crate::multimmit::Engine`]. The
//! [state-machine guide](crate::multimmit::docs::state_machine) defines the
//! [terminology](crate::multimmit::docs::state_machine#terminology), transitions, and invariants.
//! The [properties guide](crate::multimmit::docs::properties) links them to tests.

mod accountability;
mod artifact;
mod capability;
mod chain;
#[cfg(any(test, feature = "fuzz"))]
pub(crate) use chain::ChainState;
#[cfg(test)]
pub(crate) use vote_body::VoteBodyProgress;
mod core_state;
mod da;
mod durability;
mod eligibility;
mod finality;
mod input;
mod job;
mod nullified;
mod placement;
mod producer;
mod publication;
mod reducer;
mod resolution;
mod scheduler;
mod signing;
mod util;
mod verification;
mod view;
mod vote_body;

pub(crate) use artifact::{Held, IdentifiedArtifact, VqcKind};
pub(crate) use capability::{
    AppJob, Capabilities, Capability, ChainCommand, CryptoJob, ObservedBlock, ResolverCommand,
    TimerCommand, ValidatorCommand,
};
pub(crate) use core_state::{
    CoreBootstrapError, CoreError, CoreState, CoreTurn, InputTicket, ServicedInput,
    max_lane_artifacts,
};
pub(crate) use da::DaChoice;
#[cfg(test)]
pub(crate) use durability::Change;
#[cfg(any(test, feature = "mocks"))]
pub(crate) use durability::DischargeKind;
pub(crate) use durability::{
    BarrierAck, DomainEvent, DomainEventCodecConfig, DurableEffect, DurableJob, PersistDirective,
    PersistJob, ProducedCarry, ProposalParent, ProposalPublication, Publication, SendRequest,
    SignRequest, SigningCompletion, Snapshot, SnapshotCodecConfig,
};
pub use durability::{BatchId, Cursor, EffectId, ReplayError, SnapshotReason, TransitionReason};
pub(crate) use eligibility::{BlockValidity, ChainEligibility, ValidationCompletion, ValidationId};
pub(crate) use finality::{LqcAggregateCompletion, LqcAggregateJob};
pub(crate) use input::{
    CryptoCompletion, DaVotesOffer, Input, ObservationStatus, PollResult, Rejection, StepError,
    StepStatus,
};
pub use job::Generation;
pub(crate) use job::Issued;
pub(crate) use placement::PlacementHalts;
pub use producer::ProducerProgress;
pub(crate) use producer::{
    BuildCompletion, BuildId, BuildJob, CustodyCancellation, CustodyCompletion, CustodyJob,
    ProductionTimer,
};
#[cfg(any(test, feature = "mocks"))]
pub(crate) use reducer::machine::Machine;
pub use reducer::machine::{ChainProgress, Inspection};
pub(crate) use reducer::{
    MAX_BATCH_BYTES, MAX_BATCH_EVENTS, MAX_INFLIGHT_BARRIERS, MAX_STAGED_BARRIERS,
};
pub(crate) use resolution::{
    CertificateCompletion, CertificateJob, Refusal, ResolutionCompletion, ResolutionJob,
    ViewRequirement,
};
pub(crate) use scheduler::Lane;
pub use verification::JobId;
#[cfg(test)]
pub(crate) use verification::VerificationItem;
#[cfg(test)]
pub(crate) use verification::{Observation, VerificationTicket};
pub(crate) use verification::{Verdict, VerificationCompletion, VerifyJob};
pub(crate) use view::{
    NullificationRecoveryCompletion, NullificationRecoveryJob, ViewTimer, VqcAggregateCompletion,
    VqcAggregateJob,
};
pub(crate) use vote_body::VoteBuild;
#[cfg(test)]
pub(crate) use vote_body::VoteBuildStats;

#[cfg(any(test, feature = "mocks"))]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

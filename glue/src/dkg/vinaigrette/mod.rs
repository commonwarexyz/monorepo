//! Network-attached Distributed Key Generation (DKG), continuous proactive constant-`cpk`
//! epoch resharing, consensus application boundary verification, and epoch-transition
//! orchestration for Classic UOV Vinaigrette.
//!
//! Achieves feature parity with BLS [`crate::dkg`] while leveraging Vinaigrette's constant
//! compact public key (`cpk`) property:
//!
//! - [`ceremony`]: P2P DKG (`run_p2p_dkg`) and proactive constant-`cpk` resharing
//!   (`run_p2p_reshare`) driving the sans-I/O state machines in `commonware-cryptography`.
//! - [`types`]: Compact final-block boundary artifacts (`EpochInfo` carrying `EpochOutcome`,
//!   immutable `cpk_hash`, 3-epoch committee lookahead, `dealer_mask`, quorum
//!   `ReshareCertificate`, and transport `Directory`; `Payload`; `SchemeInfo`).
//! - [`reshare`]: Continuous reshare [`reshare::Actor`], marshal [`reshare::Mailbox`], and
//!   consensus [`reshare::Application`] wrapper enforcing the atomic final-block contract.
//! - [`secret_store`]: Durable [`SecretStore`] trait plus [`InMemorySecretStore`] and
//!   crash-safe [`FileSecretStore`].
//! - [`state_sync`]: Durable [`state_sync::Plan`] persisting state-sync floor material and
//!   per-epoch boundary [`state_sync::Checkpoint`]s outside marshal.
//! - [`orchestrator`]: Epoch-multiplexed presigner [`orchestrator::Actor`] and Simplex
//!   consensus [`orchestrator::EngineActor`].
//!
//! Shared BLS-agnostic infrastructure from [`crate::dkg`] is reused directly:
//! [`ParticipantsProvider`](crate::dkg::ParticipantsProvider),
//! [`Directory`],
//! [`Manager`](crate::dkg::network::Manager),
//! [`Fence`](crate::dkg::fence::Fence) / [`Gate`](crate::dkg::fence::Gate),
//! [`EpochOutcome`](crate::dkg::types::EpochOutcome), and
//! [`SimplexConfig`](crate::dkg::orchestrator::SimplexConfig).

use crate::dkg::network::Directory;
use commonware_consensus::{Block, types::Epoch};
use commonware_cryptography::{PublicKey, Signature, vinaigrette::Params};
use std::future::Future;

pub mod ceremony;
pub mod orchestrator;
pub mod reshare;
pub mod secret_store;
pub mod state_sync;
pub mod types;

#[cfg(test)]
mod tests;

pub use ceremony::{ReshareOutput, encode_dealer_mask, run_p2p_dkg, run_p2p_reshare};
pub use secret_store::{FileSecretStore, InMemorySecretStore, SecretStore};
pub use types::{
    EpochInfo, Payload, ReshareCertificate, SchemeInfo, cpk_hash, max_ack_payload_size,
};

/// A [`Block`] that may carry a Vinaigrette reshare [`Payload`] on epoch final blocks.
pub trait ReshareBlock: Block {
    /// Participant identity public key type carried by epoch boundary artifacts.
    type PublicKey: PublicKey<Signature = Self::Signature>;
    /// Participant identity signature type carried by [`ReshareCertificate`]s.
    type Signature: Signature;
    /// Transport directory type carried by this block's epoch artifacts.
    type Directory: Directory<Self::PublicKey>;

    /// Returns the Vinaigrette reshare [`Payload`] carried by this block, if any.
    fn payload(&self) -> Option<Payload<Self::PublicKey, Self::Signature, Self::Directory>>;
}

/// Installs epoch-scoped Vinaigrette schemes into the consensus
/// [`Provider`](commonware_cryptography::certificate::Provider) (and optionally notifies
/// the presigner [`orchestrator::Mailbox`]).
pub trait Registrar: Send + Sync + 'static {
    /// Classic UOV parameter set.
    type Params: Params;
    /// Participant identity public key type.
    type PublicKey: PublicKey;

    /// Registers the Vinaigrette scheme described by `info` for `epoch`.
    ///
    /// When this future resolves, the consensus provider must return the scheme for `epoch`.
    /// Repeated calls with the same `epoch` and `info` must be idempotent.
    fn register(
        &self,
        epoch: Epoch,
        info: SchemeInfo<Self::Params, Self::PublicKey>,
    ) -> impl Future<Output = ()> + Send;
}

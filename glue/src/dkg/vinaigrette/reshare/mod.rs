//! Continuous proactive constant-`cpk` Vinaigrette resharing for an application chain.
//!
//! Mirrors [`crate::dkg::reshare`] for Classic UOV Vinaigrette:
//! - [`Actor`]: Drives background P2P proactive resharing (`run_p2p_reshare`), collects a
//!   quorum [`ReshareCertificate`](super::types::ReshareCertificate) from the new committee,
//!   promotes or carries forward secret shares atomically on final-block finalization,
//!   registers each epoch's scheme through [`Registrar`](super::Registrar), and advances the
//!   epoch [`Fence`](crate::dkg::fence::Fence).
//! - [`Mailbox`]: Supplies final-block boundary payloads for proposals and verification, and
//!   receives finalized blocks from marshal via [`Reporter`](commonware_consensus::Reporter).
//! - [`Application`]: Wraps a consensus [`Application`](commonware_consensus::Application) to
//!   enforce the Vinaigrette epoch-boundary contract (empty payload on non-final blocks,
//!   verified [`EpochInfo`](super::types::EpochInfo) on each epoch's final block).

mod actor;
mod application;
mod mailbox;

pub use actor::{Actor, Config};
pub use application::{Application, Input};
pub use mailbox::{EpochInfoResponse, Mailbox, Message, VerifyResponse};

#[cfg(test)]
pub(crate) mod actor_test_exports {
    pub(crate) use super::actor::{AckWire, SUBCHANNELS_PER_EPOCH};
}

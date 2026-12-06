//! Network-attached Distributed Key Generation (DKG), proactive constant-`cpk` epoch
//! resharing, and epoch-transition orchestration for Classic UOV Vinaigrette.
//!
//! Mirrors the three-crate separation used by BLS12-381:
//! - `commonware-cryptography` (`vinaigrette::dkg`): Pure sans-I/O cryptographic state machines
//!   ([`DkgParticipant`](commonware_cryptography::vinaigrette::dkg::DkgParticipant),
//!   [`ReshareDealer`](commonware_cryptography::vinaigrette::dkg::ReshareDealer),
//!   [`ResharePlayer`](commonware_cryptography::vinaigrette::dkg::ResharePlayer)).
//! - `commonware-consensus` (`simplex::scheme::vinaigrette`): Single-epoch Simplex scheme,
//!   Return-of-the-MAC vote adapters, MPC presignature factory, and background presigner actor
//!   with zero DKG or epoch-resharing logic.
//! - `commonware-glue` (this module): Networked P2P [`ceremony`] runners driving the sans-I/O
//!   state machines and an [`orchestrator`] actor managing epoch-scoped presigner transitions
//!   across proactive constant-`cpk` reshares.

pub mod ceremony;
pub mod orchestrator;

#[cfg(test)]
mod tests;

pub use ceremony::{run_p2p_dkg, run_p2p_reshare};

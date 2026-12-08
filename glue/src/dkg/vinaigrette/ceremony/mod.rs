//! Network-attached P2P DKG and proactive constant-`cpk` resharing ceremonies for Vinaigrette.

mod dkg;
mod reshare;

pub use dkg::run_p2p_dkg;
#[cfg(test)]
pub(crate) use dkg::{DkgFaultConfig, run_p2p_dkg_with_fault};
#[cfg(test)]
pub(crate) use reshare::{ReshareFaultConfig, run_p2p_reshare_with_fault};
pub use reshare::{ReshareOutput, encode_dealer_mask, run_p2p_reshare};

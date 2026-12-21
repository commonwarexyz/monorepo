//! Finite Multimmit epochs (paper sections 7.4-7.7).
//!
//! Keep one signing history per epoch. The application authenticates membership,
//! transfers boundary data, and runs overlapping engines. A closing L-QC gives a
//! candidate. Only finality in the successor selects that candidate.

pub(crate) mod checkpoint;
pub(crate) mod cut;
#[cfg(all(any(test, feature = "fuzz"), not(target_arch = "wasm32")))]
pub(crate) mod fixtures;
#[cfg(any(test, feature = "mocks"))]
pub(crate) mod fuzz;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod seal;
pub(crate) mod transition;
#[cfg(not(target_arch = "wasm32"))]
pub use seal::{SealConfig, SealLimits, Sealed, seal, seal_for};
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod tests;

pub use checkpoint::{Checkpoint, CheckpointConfig};
pub(crate) use transition::{Adopted, Opening};
pub use transition::{
    Candidate, CandidateVerifier, Error, PriorParticipation, Selected, TailRange,
};

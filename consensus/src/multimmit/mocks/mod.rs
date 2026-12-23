//! Deterministic Multimmit test fixtures.
//!
//! These helpers build one complete epoch committee over any [`Fixture`] suite. The real suites let
//! attached-actor and integration tests exercise production cryptography end to end. The
//! ledger-backed [`Mock`] suite serves protocol tests whose cost real cryptography would dominate.
//! They are test support only and make no attempt to protect key material.

mod attached;
mod body;
pub mod cluster;
mod committee;
#[cfg(any(test, feature = "fuzz"))]
pub(crate) mod faulty;
mod finality;
pub mod keys;
mod recording;
#[cfg(test)]
mod size_probe;
pub mod suite;

pub use attached::{
    MockApplication, MockApplicationBuilder, MockApplicationLog, MockGate, NoopReporter,
    RecordingBlocker,
};
pub use body::MockBody;
pub use committee::{Committee, CommitteeBuilder};
pub use finality::{finality_fact, placement};
pub use keys::{Fixture, FnDsa, MlDsa, Mock};
pub use recording::{RecordingRelay, RecordingReporter};

/// Namespace for committees built without an explicit one.
const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_MOCKS";

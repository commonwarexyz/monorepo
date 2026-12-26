//! The model, one module per role:
//!
//! - [`symbolic`]: the values of a handshake as terms. These are the cryptographic assumptions.
//! - [`instance`]: the honest peers' side, the symbolic instances of the traits of `rules.rs` that the
//!   steps run on: [`instance::Native`], and [`instance::Hashed`], which compares transcripts and
//!   confirmations by their digests under any hash. The claims about single steps run on the
//!   latter.
//! - [`public`]: the signer, keys, signatures and random number generators that the claims run
//!   production's public steps with.
//! - [`trace`]: runs of the steps of `rules.rs`, in which the attacker chooses every action and learns
//!   every message, and the trace that a run records.
//!
//! The claims in [`super::super::claims`] are stated over all of them, with the attacker of
//! [`super::super::claims::attacker`], so an auditor reads all of them.

#[path = "model/instance.rs"]
pub(crate) mod instance;
#[cfg(any(test, feature = "fuzz", lawful))]
#[path = "model/public.rs"]
pub(crate) mod public;
#[path = "model/symbolic.rs"]
pub(crate) mod symbolic;
#[path = "model/trace.rs"]
pub(crate) mod trace;

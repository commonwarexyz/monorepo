//! Find a checkpoint to state-sync from, and serve this node's checkpoint to peers.
//!
//! A node whose executor starts from a checkpoint needs a recent block the validators certified,
//! and a floor to resume its marshal from. It cannot trust any single peer to name them, so the
//! [`Probe`] asks every validator for its newest [`Checkpoint`] and adopts the highest valid one
//! among replies from `f + 1` distinct validators, where `f` is the number of faults the
//! checkpoint scheme tolerates. [`join`](fn@join) drives a joining node through it.
//!
//! # Protocol
//!
//! A sample sends a request to every validator. A validator answers an ordinary request
//! from a cached reply, which can be older than its newest checkpoint until the cache
//! refreshes. It answers a request with a resume bound by reading its source. The reply
//! includes the certificate, the executed block and an optional floor. Only verified
//! checkpoints count toward the sample. The probe can keep a requested floor even if
//! the certificate fails verification. Marshal authenticates the floor at installation.
//!
//! The probe checks committee membership and verifies the certificate for the
//! expected epoch, block digest and checkpoint height. The probe blocks a peer that sends a
//! malformed reply or names a different block. At most one reply counts per peer.
//! After `f + 1` valid replies, the probe selects the highest checkpoint. If too few
//! validators reply, the probe retries the others after `retry_timeout`.
//!
//! # Why the sample is `f + 1`
//!
//! A certificate is self-certifying: any checkpoint that verifies names a block the validators
//! agreed on. A Byzantine peer can still replay an old one to drag a joining node far behind. At
//! most `f` of `f + 1` repliers are faulty, so the selected checkpoint is at least as recent as the
//! honest reply in the sample, which may date from the sample's first request or from that
//! validator's cache.
//!
//! Validators sign the epoch, checkpoint index and block digest. Use a unique checkpoint
//! namespace for each incarnation of the executed chain.
//!
//! # Floors
//!
//! A joiner can request a floor at or below its resume bound while still sampling the
//! newest checkpoints. A validator outside the first `f + 1` replies may be the only one
//! with a usable floor. The probe keeps one floor per validator for the next bounded
//! sample, including replies that arrive between samples. It returns floors by round,
//! newest first. [`Floors::install`](commonware_consensus::marshal::Floors::install)
//! authenticates each floor independently. [`join`](fn@join) limits the resume index
//! to the height the application is certain to reach. Marshal rejects higher floors.
//! If peers pruned intervening inputs during state sync, the joiner keeps looking for
//! a compatible floor until marshal catches up to the base.
//!
//! Once the executor has a base, the joiner asks validators only for floors.
//! It can use a single reply without waiting for a checkpoint sample. Public
//! samples continue independently. Marshal still checks each floor against the
//! first applied height the joiner observed.
//!
//! # Serving
//!
//! The probe builds replies from the newest checkpoint in its [`Source`]. [`Local`] pairs the block
//! and proof from [`Checkpoints`](super::Checkpoints) with a floor from marshal. A node
//! without a certified checkpoint can still answer floor requests.
//!
//! The probe caches an encoded reply for ordinary requests and refreshes it in the
//! background. A bounded checkpoint request limits the floor to both the bound
//! and the block height. A floor-only request uses the bound alone.
//! The probe runs one lookup at a time and queues at most one
//! request per peer. Each validator has a place in the queue. The channel quota limits
//! how often each peer can ask.
//!
//! Upgrade serving validators before using bounded or floor-only requests.
//! A probe that does not recognize the request tag blocks the sender.

mod actor;
pub use actor::{Config, Probe};
mod join;
pub use join::join;
mod mailbox;
pub use mailbox::Mailbox;
mod sample;
mod source;
pub use source::{Local, Source};
mod types;
pub use types::{Checkpoint, Sampled};
mod wire;

#[cfg(test)]
mod tests;

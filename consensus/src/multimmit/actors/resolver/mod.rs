//! Fetch and serve view proofs for one Multimmit epoch.
//!
//! A [`ViewProof`](crate::multimmit::types::ViewProof) shows how a view ended: a V-QC or a
//! nullification of that view, or an L-QC finalizing a view at or above it. The machine asks for
//! an exit to leave a view, or specifically a nullification to validate a skipped view. A floor
//! probe bypasses local exact exits and asks a peer for its view proof. A peer with a covering
//! L-QC always serves it first. The resolver only moves bytes, and the machine verifies and admits
//! every proof.
//!
//! # Request flow
//!
//! 1. The voter forwards a machine-issued resolution job as a [`ResolveRequest`].
//! 2. When a retained proof resolves the view, a codec worker copies it and the job completes
//!    without a fetch.
//! 3. Otherwise the view is fetched from peers through `commonware-resolver`. Each response is
//!    decoded on the codec pool, and every usable proof goes to the voter.
//! 4. The machine settles the job with `Cancel` (the job resolved or became unnecessary) or
//!    `Reject` (the proof failed verification). Only then does the resolver answer the peer
//!    delivery as valid or invalid. An invalid answer makes the fetcher retry elsewhere. No peer is
//!    blocked, because a bad response is not portable proof of a fault.
//!
//! # Serving
//!
//! The voter passes the resolver each proof the machine authenticated. The resolver keeps the
//! highest L-QC as a floor covering every view at or below it. Above that floor and the machine's
//! prune point it keeps both a V-QC and a nullification per view when available. A request for an
//! exit prefers the V-QC. A gap request can only use the nullification or a covering L-QC. Each
//! proof's encoding is cached after its first request.
//!
//! # Relation to Marshal backfill
//!
//! Marshal's backfill actor fetches application-chain data (L-QCs by identity, tip histories, and
//! producer blocks) for block delivery and persists what it completes. This resolver fetches only
//! consensus view proofs by view number, for the voter's machine, and keeps them in memory.

mod actor;
mod config;
mod custody;
mod key;
mod mailbox;
mod metrics;
#[cfg(test)]
mod tests;

pub(crate) use actor::Actor;
pub(crate) use config::Config;
pub(crate) use key::ResolverKey;
#[cfg(any(test, feature = "mocks"))]
pub(crate) use mailbox::Server;
pub(crate) use mailbox::{CertificateRequest, Mailbox, Message, ResolveRequest, Serve};

//! Fetch and serve view proofs and data availability (DA) certificates for one epoch.
//!
//! A [`ViewProof`](crate::multimmit::types::ViewProof) lets a node leave a view or check a gap
//! in a proposal. A DA certificate lets a node catch up when a chain has advanced beyond its
//! last certified height. The resolver checks that a response answers the request. The machine
//! decides whether to admit it after verification.
//!
//! # Request flow
//!
//! The voter submits a [`ResolveRequest`] for a view. A codec worker can copy a retained proof
//! to answer locally. A floor probe looks for a covering L-QC, so it bypasses local V-QCs and
//! nullifications. The resolver asks peers for missing proofs and newer DA certificates.
//!
//! Codec workers decode each response. The resolver rejects unusable responses immediately.
//! For a usable response, it sends the voter one result per waiting job. The first rejection
//! invalidates the delivery. Otherwise the resolver accepts it when the machine cancels the
//! last job, either because it has the proof or because it can proceed without it.
//!
//! A bad response can trigger a retry with another peer. The resolver never blocks the sender
//! because a bad response alone cannot prove a protocol fault to other nodes.
//!
//! # Serving
//!
//! The highest retained L-QC answers every view request at or below its view. Above that floor
//! and the machine's prune point, the resolver keeps both a V-QC and a nullification per view
//! when available. An exit request prefers the V-QC. A gap request requires the nullification.
//!
//! For each chain the resolver serves its highest durable DA certificate only if its height
//! exceeds the request's `after` height. It caches encoded proofs and certificates for reuse
//! across peer requests.
//!
//! # Relation to Marshal backfill
//!
//! This resolver keeps evidence for consensus in memory. Marshal uses a separate channel to
//! fetch L-QCs, tip histories, and complete producer blocks for durable, ordered delivery.

mod actor;
mod config;
mod custody;
mod key;
mod mailbox;
mod metrics;
#[cfg(test)]
mod tests;

pub(crate) use actor::{Actor, usable_certificate};
pub(crate) use config::Config;
pub(crate) use key::ResolverKey;
#[cfg(any(test, feature = "mocks"))]
pub(crate) use mailbox::Server;
pub(crate) use mailbox::{CertificateRequest, Mailbox, Message, ResolveRequest, Serve};

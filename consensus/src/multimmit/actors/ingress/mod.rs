//! Decode and fairly buffer peer traffic for one Multimmit epoch.
//!
//! # Flow
//!
//! 1. Receive: each network plane (data, consensus, certificate) has its own channel. Each frame
//!    is submitted for decoding as soon as it is read, and the strategy's workers bound how many
//!    decodes run at once.
//! 2. Decode: data frames are decoded and identified on the bulk pool, and consensus and
//!    certificate frames on the view-critical pool.
//! 3. Lane: each decoded group joins its plane's lane (one lane per producer chain for data).
//!    Each lane is split into `f + 1` equal peer shares, so faulty peers cannot fill a correct
//!    peer's share. A group that would overflow its lane or share is dropped, and so is a
//!    data-availability vote whose claimed signer is not the sending peer.
//! 4. Cohort: while observation credit remains, each flush forwards one single-plane cohort,
//!    rotating across planes and across producer chains within the data plane.
//! 5. Credit: the voter returns one credit per consumed cohort. Without credit, traffic waits in
//!    the lanes.
//!
//! The actor never blocks a peer, because an undecodable frame is not portable proof of a
//! protocol fault. It also never admits an artifact. The machine admits artifacts when the voter
//! consumes a cohort.
//!
//! The ingress loop also hosts the [`verifier`](super::verifier) and serves it ahead of its own
//! traffic.
//!
//! Deployments must bound each physical channel's backlog and per-peer ingress quota so their
//! aggregate admitted traffic does not exceed the actor's service capacity. Plane rotation only
//! orders service among messages already admitted and does not replace those admission controls.

mod actor;
mod config;
mod lanes;
mod mailbox;
mod metrics;
mod receiver;
#[cfg(test)]
mod tests;

pub(crate) use actor::Actor;
pub(crate) use config::{Config, IngressLimits};
pub(crate) use mailbox::Mailbox;

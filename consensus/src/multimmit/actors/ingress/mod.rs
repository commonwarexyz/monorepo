//! Decode and fairly buffer peer traffic for one Multimmit epoch.
//!
//! # Flow
//!
//! The bulk pool decodes and identifies data messages. The view-critical pool handles consensus
//! and certificate messages. Each plane limits the number of outstanding decodes.
//!
//! Each decoded group goes to its plane's lane, with a separate data lane per producer chain.
//! Ingress drops a group that exceeds the lane limit or the sender's share of it. Each peer can
//! use at most one of `f + 1` shares, so `f` faulty peers cannot fill a lane. Ingress also drops
//! DA votes whose claimed signer differs from the sender.
//!
//! A refreshable scheme can lack the signing evidence a message names. The decode worker finds
//! what is missing, and the group waits outside the decode slots until its sender supplies it.
//!
//! While the voter has observation credit, ingress forwards one batch (cohort) at a time. Each
//! cohort contains one plane's traffic. Planes take turns, as do producer chains within the data
//! plane. The voter returns one credit per artifact it consumes, and at most one verification batch
//! awaits it. Without credit, traffic waits in the lanes.
//!
//! The ingress loop serves the [`verifier`](super::verifier) ahead of incoming traffic. The
//! machine decides which artifacts to admit. Ingress never blocks a peer because an undecodable
//! frame alone cannot prove a protocol fault to other nodes.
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
pub(crate) use receiver::Evidence;

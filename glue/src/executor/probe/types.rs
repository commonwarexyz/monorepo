//! Checkpoints a probe serves and samples.

use commonware_consensus::{
    Block,
    aggregation::{scheme::Scheme, types::Certificate},
};
use commonware_cryptography::Digested;

/// A certified block of an executed chain, and where a node resumes marshal to execute after it.
#[derive(Clone, Debug)]
pub struct Checkpoint<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
{
    /// The certificate over the block's digest.
    pub certificate: Certificate<S, B::Digest>,
    /// The executed block the certificate names.
    pub block: Digested<B>,
    /// The floor its sender resumes marshal from at or below the block, if one is retained.
    /// Nothing checks a peer's floor before marshal installs it, so it may be anything.
    pub floor: Option<F>,
}

/// The newest checkpoint a sample of validators reported, and floors to resume marshal from.
#[derive(Clone, Debug)]
pub struct Sampled<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
{
    /// The certificate over the block's digest.
    pub certificate: Certificate<S, B::Digest>,
    /// The executed block the certificate names.
    pub block: Digested<B>,
    /// Candidate floors, newest round first. Bounded samples include late replies.
    ///
    /// Each comes from a different validator. Marshal verifies each floor before installation.
    pub floors: Vec<F>,
}

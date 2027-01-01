//! What the engine asks the application to build or check.

use super::{Context, LqcProof};
use crate::multimmit::scheme::Scheme;
use commonware_cryptography::Digest;
use std::ops::Deref;

/// The position of a block the application builds or checks.
///
/// It dereferences to the block's [`Context`]. A build request for a payment also carries the L-QC
/// that the context names. Other nodes may hold only other L-QCs of the same leader, so whoever
/// builds the block has to keep this one for them, as marshal does when it stages both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<S: Scheme, D: Digest> {
    context: Context<D>,
    reference: Option<LqcProof<S, D>>,
}

impl<S: Scheme, D: Digest> Request<S, D> {
    /// Requests a build in `context`, with the L-QC it names if it is a payment.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn build(context: Context<D>, reference: Option<LqcProof<S, D>>) -> Self {
        Self { context, reference }
    }

    /// Returns the block's context.
    pub const fn context(&self) -> Context<D> {
        self.context
    }

    /// Takes the L-QC that the block to build names. A request to check a block carries none.
    pub fn into_reference(self) -> Option<LqcProof<S, D>> {
        self.reference
    }
}

/// Requests a check of a block in this context.
impl<S: Scheme, D: Digest> From<Context<D>> for Request<S, D> {
    fn from(context: Context<D>) -> Self {
        Self {
            context,
            reference: None,
        }
    }
}

impl<S: Scheme, D: Digest> Deref for Request<S, D> {
    type Target = Context<D>;

    fn deref(&self) -> &Self::Target {
        &self.context
    }
}

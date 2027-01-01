use super::Variant;
use crate::simplex::{scheme::CertificateVerifier, types::Finalization};
use commonware_cryptography::{Digested, certificate::Scoped};
use commonware_resolver::Outcome;
use commonware_utils::channel::oneshot;

/// A finalized delivery admitted under the requested height's epoch scope.
///
/// The retained scope owns verification even if the provider retires that epoch.
pub(super) struct PendingVerification<S, V: Variant>
where
    S: CertificateVerifier<V::Commitment>,
{
    pub(super) scoped: Scoped<S>,
    pub(super) finalization: Finalization<S, V::Commitment>,
    pub(super) block: Digested<V::ApplicationBlock>,
    pub(super) response: oneshot::Sender<Outcome>,
}

use super::Variant;
use crate::simplex::{
    scheme::CertificateVerifier,
    types::{Finalization, Notarization, Subject},
};
use bytes::Bytes;
use commonware_cryptography::{Digested, certificate::Scoped};
use commonware_resolver::Outcome;
use commonware_utils::channel::oneshot;

/// A resolver delivery whose certificate is parsed and awaits batch verification.
///
/// Each item carries the scope it was admitted under so verification does not
/// depend on the provider still serving that epoch.
pub(super) enum PendingVerification<S, V: Variant>
where
    S: CertificateVerifier<V::Commitment>,
{
    Notarized {
        scoped: Scoped<S>,
        notarization: Notarization<S, V::Commitment>,
        block: Bytes,
        response: oneshot::Sender<Outcome>,
    },
    Finalized {
        scoped: Scoped<S>,
        finalization: Finalization<S, V::Commitment>,
        block: Digested<V::ApplicationBlock>,
        response: oneshot::Sender<Outcome>,
    },
}

impl<S, V: Variant> PendingVerification<S, V>
where
    S: CertificateVerifier<V::Commitment>,
{
    /// Returns the scope the delivery was admitted under.
    pub(super) const fn scoped(&self) -> &Scoped<S> {
        match self {
            Self::Notarized { scoped, .. } | Self::Finalized { scoped, .. } => scoped,
        }
    }

    /// Returns the certificate and what it certifies.
    pub(super) const fn certificate(&self) -> (Subject<'_, V::Commitment>, &S::Certificate) {
        match self {
            Self::Notarized { notarization, .. } => (
                Subject::Notarize {
                    proposal: &notarization.proposal,
                },
                &notarization.certificate,
            ),
            Self::Finalized { finalization, .. } => (
                Subject::Finalize {
                    proposal: &finalization.proposal,
                },
                &finalization.certificate,
            ),
        }
    }

    pub(super) fn response_closed(&self) -> bool {
        match self {
            Self::Notarized { response, .. } | Self::Finalized { response, .. } => {
                response.is_closed()
            }
        }
    }
}

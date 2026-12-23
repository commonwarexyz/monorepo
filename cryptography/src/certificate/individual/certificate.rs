//! Certificates with a signer bitmap and one signature per set bit.

use super::{Bundle, bundle::collect_signatures};
use crate::{
    PublicKey, Signature,
    certificate::{AssemblyError, Attestation, Attester, Signers, Subject},
};
#[cfg(not(feature = "std"))]
use alloc::{sync::Arc, vec::Vec};
use bytes::BufMut;
use commonware_codec::{Buf, CodecFixed, EncodeSize, Error, Read, Write, types::lazy::Lazy};
use commonware_utils::{
    Faults, Widen,
    iter::NonEmpty,
    ordered::{BiMap, Quorum as _, Set},
};
use core::{fmt, num::NonZeroU32};
#[cfg(feature = "std")]
use std::sync::Arc;

/// Immutable payload shared by a [`Certificate`] and its clones.
// One Arc allocation holds both fields because they share a lifetime. Cloning a
// certificate increments just one reference count.
#[derive(PartialEq, Eq, Hash)]
struct Inner<S: CodecFixed<Cfg = ()> + Eq> {
    /// Bitmap of participant indices that contributed signatures.
    signers: Signers,

    /// One signature per set bit, in ascending signer index order.
    bundle: Bundle<S>,
}

/// Certificate carrying a signer bitmap and one signature per signer.
///
/// A certificate is a handle to an immutable payload. Cloning creates a new handle in `O(1)`,
/// and clones share the results of lazy signature decoding. Equality and hashing depend only
/// on the signer bitmap and signatures.
///
/// ```text
///   Certificate -+            +-> signer bitmap
///                +-> payload -+
///   clone -------+            +-> bundle of lazy signatures
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Certificate<S: CodecFixed<Cfg = ()> + Eq> {
    inner: Arc<Inner<S>>,
}

impl<S: CodecFixed<Cfg = ()> + Eq> Certificate<S> {
    /// Returns the bundle if the bitmap spans the committee, the signature and signer
    /// counts match, and the signers meet the quorum required by `F`.
    pub(super) fn bundle_for<F: Faults>(&self, participants: &Set<impl Ord>) -> Option<&Bundle<S>> {
        if self.signers().len() != participants.len() {
            return None;
        }
        let n = NonZeroU32::new(participants.len().try_into().ok()?)?;
        let count = self.signers().count();
        (count == self.signatures().len() && count >= Widen::widen(F::quorum(n)))
            .then_some(&self.inner.bundle)
    }

    /// Pairs signatures with signers in the order of [`Signers::iter`].
    pub fn new(signers: Signers, signatures: Vec<Lazy<S>>) -> Self {
        Self::from_bundle(signers, Bundle::new(signatures))
    }

    /// Assembles a quorum of distinct `participants` in signer index order, without verifying
    /// their signatures.
    pub fn assemble<F, P, T, I>(
        participants: &Set<P>,
        attestations: NonEmpty<I>,
    ) -> Result<Self, AssemblyError>
    where
        F: Faults,
        P: Ord,
        T: Attester<Signature = S>,
        I: Iterator<Item = Attestation<T>>,
    {
        // Require a quorum of distinct signers before sorting.
        let (signers, mut entries) =
            collect_signatures(participants, attestations, |signer, signature| {
                (signer, signature)
            })?;
        let signers = signers.require(participants.quorum::<F>())?;

        // The bitmap determines the order of signatures in the bundle.
        entries.sort_unstable_by_key(|(signer, _)| *signer);
        let signatures = entries
            .into_iter()
            .map(|(_, signature)| Lazy::from(signature))
            .collect();
        Ok(Self::new(signers, signatures))
    }

    fn from_bundle(signers: Signers, bundle: Bundle<S>) -> Self {
        Self {
            inner: Arc::new(Inner { signers, bundle }),
        }
    }

    /// Returns the bitmap of participant indices that contributed signatures.
    pub fn signers(&self) -> &Signers {
        &self.inner.signers
    }

    /// Returns the signatures in signer index order.
    pub fn signatures(&self) -> &[Lazy<S>] {
        self.inner.bundle.signatures()
    }

    /// Bounds the signer bitmap and one signature per participant, saturating at `usize::MAX`.
    pub fn max_encode_size(participants: u32) -> usize {
        crate::certificate::max_individual_certificate_size(participants, S::SIZE)
    }
}

impl<S: Signature> Certificate<S> {
    /// Checks the quorum required by `F` and verifies each signature on `subject`
    /// against the authenticated public keys in participant order.
    pub fn verify<F: Faults, T: Subject>(
        &self,
        participants: &BiMap<impl Ord, impl PublicKey<Signature = S>>,
        namespace: &T::Namespace,
        subject: T,
    ) -> bool {
        // Check the signer count and quorum before decoding signatures.
        let Some(bundle) = self.bundle_for::<F>(participants.keys()) else {
            return false;
        };

        // Prepare the shared subject once for the whole bundle.
        let namespace = subject.namespace(namespace);
        let message = subject.message();
        bundle.verify_each(self.signers().iter(), |signer, signature| {
            participants
                .value(signer.into())
                .is_some_and(|key| key.verify(namespace, &message, signature))
        })
    }
}

// Show signers and signatures as fields of Certificate. A derive would expose the inner field.
impl<S: CodecFixed<Cfg = ()> + Eq + fmt::Debug> fmt::Debug for Certificate<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("signers", self.signers())
            .field("signatures", &self.signatures())
            .finish()
    }
}

#[cfg(feature = "arbitrary")]
impl<S> arbitrary::Arbitrary<'_> for Certificate<S>
where
    S: CodecFixed<Cfg = ()> + Eq + for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let signers = Signers::arbitrary(u)?;
        let signatures = (0..signers.count())
            .map(|_| u.arbitrary::<S>().map(Lazy::from))
            .collect::<arbitrary::Result<Vec<_>>>()?;
        Ok(Self::new(signers, signatures))
    }
}

impl<S: CodecFixed<Cfg = ()> + Eq> Write for Certificate<S> {
    fn write(&self, writer: &mut impl BufMut) {
        self.inner.signers.write(writer);
        self.inner.bundle.write(writer);
    }
}

impl<S: CodecFixed<Cfg = ()> + Eq> EncodeSize for Certificate<S> {
    fn encode_size(&self) -> usize {
        self.inner.signers.encode_size() + self.inner.bundle.encode_size()
    }
}

impl<S: CodecFixed<Cfg = ()> + Eq> Read for Certificate<S> {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, Error> {
        // Decode the signer bitmap and require at least one signer.
        let signers = Signers::read_cfg(reader, participants)?;
        let count = signers.count();
        if count == 0 {
            return Err(Error::Invalid(
                "cryptography::certificate::individual::Certificate",
                "Certificate contains no signers",
            ));
        }

        // Decode the signatures and require a one-to-one match with the signers.
        let bundle = Bundle::read_cfg(reader, participants)?;
        if count != bundle.signatures().len() {
            return Err(Error::Invalid(
                "cryptography::certificate::individual::Certificate",
                "Signers and signatures counts differ",
            ));
        }

        Ok(Self::from_bundle(signers, bundle))
    }
}

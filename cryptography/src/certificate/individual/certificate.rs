//! Certificates with a signer bitmap and one signature per set bit.

use super::Bundle;
use crate::{Signature, certificate::Signers};
#[cfg(not(feature = "std"))]
use alloc::{sync::Arc, vec::Vec};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, Read, Write, types::lazy::Lazy};
use commonware_utils::{
    Faults, Widen,
    ordered::{Quorum, Set},
};
use core::fmt;
#[cfg(feature = "std")]
use std::sync::Arc;

/// Immutable payload shared by a [`Certificate`] and its clones.
// One Arc allocation holds both fields because they share a lifetime. Cloning a
// certificate increments just one reference count.
#[derive(PartialEq, Eq, Hash)]
struct Inner<S: Signature> {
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
pub struct Certificate<S: Signature> {
    inner: Arc<Inner<S>>,
}

impl<S: Signature> Certificate<S> {
    /// Returns the bundle if the bitmap spans the committee, the signature and signer
    /// counts match, and the signers meet the quorum required by `F`.
    pub(super) fn bundle_for<F: Faults>(&self, participants: &Set<impl Ord>) -> Option<&Bundle<S>> {
        if self.signers().len() != participants.len() {
            return None;
        }
        let count = self.signers().count();
        (count == self.signatures().len() && count >= Widen::widen(participants.quorum::<F>()))
            .then_some(&self.inner.bundle)
    }

    /// Pairs signatures with signers in the order of [`Signers::iter`].
    pub fn new(signers: Signers, signatures: Vec<Lazy<S>>) -> Self {
        Self::from_bundle(signers, Bundle::new(signatures))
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
}

// Show signers and signatures as fields of Certificate. A derive would expose the inner field.
impl<S: Signature> fmt::Debug for Certificate<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("signers", self.signers())
            .field("signatures", &self.signatures())
            .finish()
    }
}

#[cfg(feature = "arbitrary")]
impl<S: Signature + for<'a> arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'_> for Certificate<S> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let signers = Signers::arbitrary(u)?;
        let signatures = (0..signers.count())
            .map(|_| u.arbitrary::<S>().map(Lazy::from))
            .collect::<arbitrary::Result<Vec<_>>>()?;
        Ok(Self::new(signers, signatures))
    }
}

impl<S: Signature> Write for Certificate<S> {
    fn write(&self, writer: &mut impl BufMut) {
        self.inner.signers.write(writer);
        self.inner.bundle.write(writer);
    }
}

impl<S: Signature> EncodeSize for Certificate<S> {
    fn encode_size(&self) -> usize {
        self.inner.signers.encode_size() + self.inner.bundle.encode_size()
    }
}

impl<S: Signature> Read for Certificate<S> {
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

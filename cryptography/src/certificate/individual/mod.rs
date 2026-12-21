//! Certificates and bundles that retain one signature per signer.
//!
//! A [`Bundle`] stores one signature per term. The caller supplies the signers and subjects
//! in the same order at verification.
//!
//! A [`Certificate`] contains a signer bitmap followed by a bundle for a single subject.
//! Each set bit corresponds to one signature, in ascending signer index order.
//!
//! [`Generic`] supports any [`Signer`](crate::Signer). Each signature scheme provides a macro
//! that wraps it in a protocol's [`Scheme`](crate::certificate::Scheme) implementation.
//! Schemes whose public keys implement [`BatchVerifier`](crate::BatchVerifier) can verify
//! certificates in batches.

mod bundle;
mod certificate;
#[cfg(feature = "mocks")]
pub mod mocks;
mod scheme;
#[cfg(any(test, feature = "mocks"))]
mod tests;

#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
pub use crate::certificate_tests;
pub use bundle::Bundle;
pub use certificate::Certificate;
pub use scheme::Generic;

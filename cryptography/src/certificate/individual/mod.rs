//! Certificates and bundles that retain one signature per signer.
//!
//! A [`Certificate`] pairs a signer bitmap with one signature per set bit, in signer index order.
//! A `Bundle` keeps signatures in the caller's term order. The caller supplies each term's
//! signer and subject at verification. Both preserve attribution to individual signers.
//!
//! [`Generic`] supports any [`Signer`](crate::Signer). Each signature scheme provides a macro
//! that wraps it in a protocol's [`Scheme`](crate::certificate::Scheme) implementation.
//! Schemes whose public keys implement [`BatchVerifier`](crate::BatchVerifier) can verify
//! certificates in batches.

mod certificate;
#[cfg(feature = "mocks")]
pub mod mocks;
mod scheme;
#[cfg(any(test, feature = "mocks"))]
mod tests;

pub use certificate::Certificate;
pub use scheme::Generic;

commonware_macros::stability_scope!(ALPHA {
    mod bundle;
    pub use bundle::Bundle;
});

#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
pub use crate::certificate_tests;

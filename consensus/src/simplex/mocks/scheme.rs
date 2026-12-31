//! Mock implementation of the [`Scheme`] trait for `simplex` tests.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use commonware_cryptography::{Digest, impl_certificate_mock};
use commonware_utils::{Array, N3f1};

impl_certificate_mock!(Subject<'a, D>, Namespace, N3f1);

impl<
    D: Digest,
    N: Array,
    const ATTRIBUTABLE: bool,
    const BATCHABLE: bool,
    const ALLOW_INVALID: bool,
> CertificateVerifier<D> for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
{
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: crate::simplex::scheme::Transfer = crate::simplex::scheme::Transfer::All;
}

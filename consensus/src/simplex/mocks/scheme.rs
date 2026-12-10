//! Mock implementation of the [`Scheme`] trait for `simplex` tests.

#[commonware_macros::stability(ALPHA)]
use crate::simplex::scheme::Transfer;
use crate::simplex::{
    scheme::{Namespace, Scheme as SimplexScheme},
    types::Subject,
};
use commonware_cryptography::{Digest, PublicKey, impl_certificate_mock};
use commonware_utils::N3f1;

impl_certificate_mock!(Subject<'a, D>, Namespace, N3f1);

impl<
    D: Digest,
    P: PublicKey,
    const ATTRIBUTABLE: bool,
    const BATCHABLE: bool,
    const ALLOW_INVALID: bool,
> SimplexScheme<D> for Scheme<P, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
{
    #[commonware_macros::stability(ALPHA)]
    const TRANSFER: Transfer = Transfer::All;
}

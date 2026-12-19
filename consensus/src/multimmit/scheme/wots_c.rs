//! Multimmit's three roles share one refresh service and one sequence of keys.

use super::{
    Available, DaSubject, Error, Generic, Namespace, NullifyFaults, NullifySubject, OrdinarySubject,
};
use crate::{
    Epochable,
    multimmit::config::Parameters,
    types::Epoch,
    wots_c::{self, Catalog, Protocol, Session},
};
use commonware_cryptography::{Digest, Hasher, Sha256};
use commonware_cryptography_wots_c::consensus::{Epoch2p23Roots16384, EpochConfig};
use commonware_utils::{N5f1, sync::Mutex};
use std::{marker::PhantomData, sync::Arc};

/// Producer, proposal and vote signatures.
#[derive(Clone, Debug)]
pub struct Ordinary;
/// DA votes and receipts.
#[derive(Clone, Debug)]
pub struct Availability;
/// View timeout shares.
#[derive(Clone, Debug)]
pub struct Timeout;

impl wots_c::Role for Ordinary {
    const PROTOCOL: Protocol = Protocol::Multimmit;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = OrdinarySubject;
    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch {
        subject.epoch()
    }
    fn control<D: Digest>(subject: &Self::Subject<'_, D>) -> bool {
        !matches!(subject.0, super::Ordinary::TransactionBlock { .. })
    }
    type Faults = N5f1;
}
impl wots_c::Role for Availability {
    const PROTOCOL: Protocol = Protocol::Multimmit;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = &'a DaSubject;
    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch {
        subject.epoch()
    }
    fn control<D: Digest>(_: &Self::Subject<'_, D>) -> bool {
        false
    }
    type Faults = Available;
}
impl wots_c::Role for Timeout {
    const PROTOCOL: Protocol = Protocol::Multimmit;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = &'a NullifySubject;
    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch {
        subject.epoch()
    }
    type Faults = NullifyFaults;
}

/// Multimmit suite over a registered identity type and forest geometry.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Scheme<P, E = Epoch2p23Roots16384>(PhantomData<(P, E)>);

impl<P, E> Default for Scheme<P, E> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<P: commonware_cryptography::PublicKey, E: EpochConfig> super::Scheme for Scheme<P, E> {
    type Name = P;
    type Ordinary = wots_c::Scheme<P, E, Ordinary>;
    type Da = wots_c::Scheme<P, E, Availability>;
    type Nullify = wots_c::Scheme<P, E, Timeout>;
    fn da_certificate_config(n: usize) -> usize {
        n
    }
    fn nullification_config(n: usize) -> usize {
        n
    }
    fn da_signers(_: &Self::Da, certificate: &super::DaCertificateOf<Self>) -> Option<usize> {
        Some(certificate.signers.count())
    }
    fn producer_evidence(
        ordinary: &Self::Ordinary,
        vote: &commonware_cryptography::certificate::Attestation<Self::Ordinary>,
    ) -> bool {
        // Leave malformed signatures to normal verification.
        vote.signature
            .get()
            .is_none_or(|sig| ordinary.catalog().contains(vote.signer, sig.forest))
    }
    async fn reserve(
        scheme: &Generic<Self>,
        count: usize,
        control: bool,
    ) -> Result<Option<Generic<Self>>, Error> {
        let issuer = scheme
            .ordinary()
            .issuer
            .as_ref()
            .ok_or(Error::VerifierOnly)?;
        let mut keys = issuer
            .reserve(count, control)
            .await
            .map_err(|_| Error::Signature)?;
        keys.reverse();
        let batch = Arc::new(Mutex::new(keys));
        let mut ordinary = scheme.ordinary().clone();
        let mut da = scheme.da().clone();
        let mut nullify = scheme.nullify().clone();
        ordinary.reserved = Some(batch.clone());
        da.reserved = Some(batch.clone());
        nullify.reserved = Some(batch);
        Generic::new(
            scheme.parameters(),
            ordinary,
            da,
            nullify,
            scheme.suite_keys_commitment(),
        )
        .map(Some)
    }

    fn write_suite_id(hasher: &mut Sha256) {
        hasher
            .update(b"wots-c-blake3-w512-slh-sha2-128s-v1")
            .update(&(E::SLOTS as u64).to_be_bytes())
            .update(&(E::NUM_ROOTS as u64).to_be_bytes());
    }
}

impl<P: commonware_cryptography::PublicKey, E: EpochConfig> Scheme<P, E> {
    fn check(parameters: &Parameters, catalog: &Catalog<P, E>) -> Result<(), Error> {
        if parameters.epoch() != catalog.epoch || parameters.namespace() != catalog.namespace {
            return Err(Error::Context);
        }
        Ok(())
    }
    /// Creates a validator, consuming its unique local session.
    pub fn signer(
        parameters: &Arc<Parameters>,
        session: Session<P, E>,
    ) -> Result<Generic<Self>, Error> {
        Self::check(parameters, &session.catalog)?;
        Generic::new(
            parameters,
            wots_c::Scheme::with_session(&session).map_err(|_| Error::Context)?,
            wots_c::Scheme::with_session(&session).map_err(|_| Error::Context)?,
            wots_c::Scheme::with_session(&session).map_err(|_| Error::Context)?,
            session.catalog.commitment(),
        )
    }
    /// Creates a verifier over the same authenticated roster and public archive.
    pub fn verifier(
        parameters: &Arc<Parameters>,
        catalog: Arc<Catalog<P, E>>,
    ) -> Result<Generic<Self>, Error> {
        Self::check(parameters, &catalog)?;
        Generic::new(
            parameters,
            wots_c::Scheme::verifier(catalog.clone()).map_err(|_| Error::Context)?,
            wots_c::Scheme::verifier(catalog.clone()).map_err(|_| Error::Context)?,
            wots_c::Scheme::verifier(catalog.clone()).map_err(|_| Error::Context)?,
            catalog.commitment(),
        )
    }
}

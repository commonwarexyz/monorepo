//! Refreshable WOTS+C signatures for Multimmit.
//!
//! Each participant registers an SLH-DSA authority and an initial forest for
//! one epoch. A single [session](Session) allocates one-time keys across all
//! three roles. The roles sign distinct subjects under separate namespaces.
//! Certificates list one signature per signer and can span multiple forests.
//!
//! # Running a validator
//!
//! Follow the [refresh service lifecycle](crate::wots_c) with
//! [Protocol::Multimmit]. Give [Scheme::signer] the session returned by
//! [Actor::signer](crate::wots_c::Actor::signer). Open the engine with
//! [Engine::open_with_refresh](crate::multimmit::Engine::open_with_refresh)
//! and keep the actor running until the voter stops. Backfill and epoch transitions also need the
//! [Marshal dependency checks](crate::multimmit::marshal::refresh).
//!
//! A durable signing choice can span several forests. While the next forest
//! is under construction, the [control reserve](crate::wots_c::Config::control_reserve)
//! keeps proposals, votes and nullifications moving if the data plane stalls.
//! The reserve buys time. Sustained signing still requires enough preparation
//! throughput to keep up with demand.

use super::{
    Available, DaCertificateOf, DaSubject, Error, Generic, Namespace, NullifyFaults,
    NullifySubject, Ordinary as OrdinaryMessage, OrdinarySubject, Scheme as Suite,
};
use crate::{
    Epochable,
    multimmit::config::Parameters,
    types::Epoch,
    wots_c::{self, Catalog, Protocol, Session},
};
use commonware_cryptography::{Digest, Hasher, PublicKey, Sha256, certificate::Attestation};
use commonware_cryptography_wots_c::{
    TreeLayout, Variant,
    consensus::{EpochConfig, parameters},
};
use commonware_utils::N5f1;
use std::{marker::PhantomData, sync::Arc};

/// Signs transaction blocks, proposals, votes and novotes.
#[derive(Clone, Debug)]
pub struct Ordinary;

/// Signs data-availability votes, including those used for payment receipts.
#[derive(Clone, Debug)]
pub struct Availability;

/// Signs nullification shares on a view timeout.
#[derive(Clone, Debug)]
pub struct Timeout;

impl wots_c::Role for Ordinary {
    const PROTOCOL: Protocol = Protocol::Multimmit;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = OrdinarySubject;
    type Faults = N5f1;

    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch {
        subject.epoch()
    }

    fn control<D: Digest>(subject: &Self::Subject<'_, D>) -> bool {
        !matches!(subject.0, OrdinaryMessage::TransactionBlock { .. })
    }
}

impl wots_c::Role for Availability {
    const PROTOCOL: Protocol = Protocol::Multimmit;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = &'a DaSubject;
    type Faults = Available;

    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch {
        subject.epoch()
    }

    fn control<D: Digest>(_: &Self::Subject<'_, D>) -> bool {
        false
    }
}

impl wots_c::Role for Timeout {
    const PROTOCOL: Protocol = Protocol::Multimmit;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = &'a NullifySubject;
    type Faults = NullifyFaults;

    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch {
        subject.epoch()
    }
}

/// Multimmit suite over participant identity `P`, forest geometry `E` and variant `V`.
///
/// The defaults allocate 8,388,608 leaves per forest and encode each signature
/// in 452 bytes, including the forest ID and authentication path. All peers in
/// the epoch must agree on both parameters before generating registrations.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Scheme<P, E = TreeLayout<16384, 9>, V = wots_c::DefaultVariant>(PhantomData<(P, E, V)>);

impl<P, E, V> Default for Scheme<P, E, V> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Suite for Scheme<P, E, V> {
    type Name = P;
    type Ordinary = wots_c::Scheme<P, E, Ordinary, V>;
    type Da = wots_c::Scheme<P, E, Availability, V>;
    type Nullify = wots_c::Scheme<P, E, Timeout, V>;

    fn validate_roles(scheme: &Generic<Self>) -> Result<(), Error> {
        let ordinary = scheme.ordinary();
        let catalog = ordinary.catalog();
        if !ordinary.shares_context(scheme.da())
            || !ordinary.shares_context(scheme.nullify())
            || scheme.suite_keys_commitment() != catalog.commitment()
            || scheme.parameters().epoch() != catalog.epoch
            || scheme.parameters().namespace() != catalog.namespace
        {
            return Err(Error::Context);
        }
        Ok(())
    }

    fn da_certificate_config(participants: usize) -> usize {
        participants
    }

    fn nullification_config(participants: usize) -> usize {
        participants
    }

    fn da_signers(_: &Self::Da, certificate: &DaCertificateOf<Self>) -> Option<usize> {
        Some(certificate.signers.count())
    }

    fn producer_evidence(ordinary: &Self::Ordinary, vote: &Attestation<Self::Ordinary>) -> bool {
        // Leave malformed signatures to normal verification.
        vote.signature.get().is_none_or(|sig| {
            !matches!(
                ordinary.catalog().check_reference(vote.signer, sig.forest),
                Err(wots_c::Error::Missing(_))
            )
        })
    }

    fn reserve(
        scheme: &Generic<Self>,
        count: usize,
        control: bool,
    ) -> Option<impl Future<Output = Result<Generic<Self>, Error>> + Send + use<P, E, V>> {
        let scheme = scheme.clone();
        Some(async move {
            scheme.me().ok_or(Error::VerifierOnly)?;
            let keys =
                scheme
                    .ordinary()
                    .reserve(count, control)
                    .await
                    .map_err(|error| match error {
                        wots_c::Error::Closed => Error::Stopped,
                        _ => Error::Signature,
                    })?;
            scheme.with_roles(|ordinary, da, nullify| {
                (
                    ordinary.with_reservation(Arc::clone(&keys)),
                    da.with_reservation(Arc::clone(&keys)),
                    nullify.with_reservation(keys),
                )
            })
        })
    }

    fn write_suite_id(hasher: &mut Sha256) {
        // Hashing with the variant's own hasher separates families with equal parameters.
        hasher.update(&V::Hasher::hash(&[
            b"wots-c-slh-sha2-128s-v1",
            &parameters::<V, E>(),
        ]));
    }
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Scheme<P, E, V> {
    /// Binds all three signing roles to the same local session.
    ///
    /// The session's catalog must match the epoch, namespace, protocol and
    /// committee size in `parameters`. Cloning the returned handle shares its
    /// signing authority. Give it to a single engine and use [Self::verifier]
    /// for independent readers.
    pub fn signer(
        parameters: &Arc<Parameters>,
        session: Session<P, E, V>,
    ) -> Result<Generic<Self>, Error> {
        Generic::new(
            parameters,
            wots_c::Scheme::with_session(&session).map_err(|_| Error::Context)?,
            wots_c::Scheme::with_session(&session).map_err(|_| Error::Context)?,
            wots_c::Scheme::with_session(&session).map_err(|_| Error::Context)?,
            session.catalog.commitment(),
        )
    }

    /// Builds a verifier from the authenticated roster and its public archive.
    ///
    /// Use the catalog opened by the local refresh actor for this epoch.
    /// Offline readers must install the manifests named by the artifact
    /// before verification. Use [Generic::references] to collect those IDs.
    pub fn verifier(
        parameters: &Arc<Parameters>,
        catalog: Arc<Catalog<P, E, V>>,
    ) -> Result<Generic<Self>, Error> {
        Generic::new(
            parameters,
            wots_c::Scheme::verifier(catalog.clone()).map_err(|_| Error::Context)?,
            wots_c::Scheme::verifier(catalog.clone()).map_err(|_| Error::Context)?,
            wots_c::Scheme::verifier(catalog.clone()).map_err(|_| Error::Context)?,
            catalog.commitment(),
        )
    }
}

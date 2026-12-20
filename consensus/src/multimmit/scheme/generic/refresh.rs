//! Typed forest dependencies. Reuse transcript expansion so conflicting
//! ballots stay opaque and only designated reports can require DA roots.

use super::{
    Generic,
    checks::{OrdinaryCheck, RoleCheck},
};
use crate::{
    Epochable,
    multimmit::{
        Planes,
        scheme::wots_c::Scheme,
        types::{Anchor, Artifact, ClosingReport, DaCertificate, ViewProof, VoteBody},
        wire::{CertificateMessage, ConsensusMessage, DataMessage, Envelope, EnvelopeConfig},
    },
    wots_c::{Error, Gate, Mailbox, References},
};
use commonware_codec::{Decode, Error as CodecError};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_p2p::Receiver;
use commonware_resolver::p2p::response_value;
use std::sync::Arc;

impl<P: PublicKey, E: EpochConfig, V: Variant> Generic<Scheme<P, E, V>> {
    /// Lists the signing forests needed to verify an artifact under this committee.
    ///
    /// Export the referenced manifests with an archived artifact, or resolve
    /// missing manifests from its supplier before synchronous verification.
    /// Collection checks the structure needed to identify signers. Callers must
    /// still verify the artifact after installing the manifests.
    pub fn references<H: Hasher>(
        &self,
        artifact: &Artifact<Scheme<P, E, V>, H::Digest>,
    ) -> Result<References, Error> {
        let mut refs = References::default();
        self.collect_references::<H>(artifact, &mut refs)?;
        Ok(refs)
    }

    fn collect_references<H: Hasher>(
        &self,
        artifact: &Artifact<Scheme<P, E, V>, H::Digest>,
        refs: &mut References,
    ) -> Result<(), Error> {
        let extracted = self
            .artifact_checks::<H, _>(artifact, &[])
            .ok_or(Error::Invalid)?;
        for check in extracted.checks.ordinary {
            match check {
                OrdinaryCheck::Attestation { attestation, .. } => refs.attestation(attestation)?,
                OrdinaryCheck::Aggregate { terms, aggregate } => {
                    if terms.len() != aggregate.len() {
                        return Err(Error::Invalid);
                    }
                    for (term, sig) in terms.iter().zip(aggregate) {
                        refs.insert(term.signer, sig.get().ok_or(Error::Invalid)?.forest);
                    }
                }
            }
        }
        for check in extracted.checks.da {
            match check {
                RoleCheck::Attestation(_, a) => refs.attestation(a)?,
                RoleCheck::Certificate(_, c) => refs.certificate(c)?,
            }
        }
        for check in extracted.checks.nullify {
            match check {
                RoleCheck::Attestation(_, a) => refs.attestation(a)?,
                RoleCheck::Certificate(_, c) => refs.certificate(c)?,
            }
        }
        // The reducer verifies these anchors as separate dependencies. A
        // standalone proof must be portable even if its leader never arrived.
        let leader = match artifact {
            Artifact::Vqc(qc) => Some(qc.leader()),
            Artifact::Lqc(qc) => Some(qc.leader()),
            _ => None,
        };
        if let Some(leader) = leader {
            for entry in leader.proposals() {
                if let Anchor::Certificate(cert) = entry.anchor() {
                    refs.certificate(cert.certificate())?;
                }
            }
        }
        if let Artifact::Vote(vote) = artifact {
            self.report_references(vote.body(), refs)?;
        }
        if let Some(votes) = extracted.votes {
            for (_, body) in votes.designated {
                self.report_references(&body, refs)?;
            }
        }
        Ok(())
    }

    fn report_references<D: Digest>(
        &self,
        body: &VoteBody<D>,
        refs: &mut References,
    ) -> Result<(), Error> {
        let Some(bytes) = body.reports() else {
            return Ok(());
        };
        let cfg = self.codec_config();
        ClosingReport::<Scheme<P, E, V>, D>::read_chains(
            &mut bytes.clone(),
            cfg,
            self.parameters.payment_windows(),
            |_, _, report| {
                if let Some(cert) = report.base().certificate() {
                    refs.certificate(cert.certificate())
                        .map_err(|_| CodecError::Invalid("Report", "signature count"))?;
                }
                Ok(())
            },
        )
        .map_err(|_| Error::Invalid)
    }

    /// A receiver can resolve evidence only into the catalog its verifier reads.
    pub(crate) fn public_for(&self, mailbox: &Mailbox<P, E, V>) -> Result<Self, Error> {
        if !Arc::ptr_eq(self.ordinary().catalog(), mailbox.catalog()) {
            return Err(Error::Config);
        }
        Scheme::verifier(self.parameters(), Arc::clone(mailbox.catalog()))
            .map_err(|_| Error::Config)
    }

    /// Wraps the four engine receivers so peers can supply missing manifests.
    ///
    /// Pass the returned [Planes] to the engine. Start the refresh actor on a
    /// separate authenticated channel first. The actor and this scheme must
    /// share the same [catalog](crate::wots_c::Catalog). Frames whose evidence
    /// is local pass through immediately. A failed pull drops that frame and
    /// leaves retransmission to the protocol.
    ///
    /// Marshal backfill has its own resolver. Attach [Self::marshal_preflight]
    /// there so that historical proofs can also recover their dependencies.
    pub fn with_refresh<H: Hasher, Sn, R: Receiver<Name = P>>(
        &self,
        mailbox: &Mailbox<P, E, V>,
        planes: Planes<Sn, R>,
    ) -> Result<Planes<Sn, Gate<R, E, V>>, Error> {
        let public = self.public_for(mailbox)?;
        let cfg = self.codec_config();
        let sizes = cfg
            .encoded_bounds::<Scheme<P, E, V>, H::Digest>()
            .ok_or(Error::Config)?;
        let epoch = self.parameters.epoch();
        let envelope = move |max_frame_bytes| EnvelopeConfig {
            epoch,
            max_frame_bytes,
            payload: cfg,
        };
        let data = public.clone();
        let consensus = public.clone();
        let certificates = public.clone();
        Ok(Planes {
            data: (
                planes.data.0,
                mailbox.gate(planes.data.1, move |bytes| {
                    let m = Envelope::<DataMessage<Scheme<P, E, V>, H::Digest>>::decode_cfg(
                        bytes,
                        &envelope(sizes.max_data_frame_bytes()),
                    )
                    .map_err(|_| Error::Invalid)?;
                    data.references::<H>(&m.into_payload().into_artifact())
                }),
            ),
            consensus: (
                planes.consensus.0,
                mailbox.gate(planes.consensus.1, move |bytes| {
                    let m = Envelope::<ConsensusMessage<Scheme<P, E, V>, H::Digest>>::decode_cfg(
                        bytes,
                        &envelope(sizes.max_consensus_frame_bytes()),
                    )
                    .map_err(|_| Error::Invalid)?;
                    let mut refs = References::default();
                    for artifact in m.into_payload().into_artifacts() {
                        consensus.collect_references::<H>(&artifact, &mut refs)?;
                    }
                    Ok(refs)
                }),
            ),
            certificates: (
                planes.certificates.0,
                mailbox.gate(planes.certificates.1, move |bytes| {
                    let m = Envelope::<CertificateMessage<Scheme<P, E, V>, H::Digest>>::decode_cfg(
                        bytes,
                        &envelope(sizes.max_certificate_frame_bytes()),
                    )
                    .map_err(|_| Error::Invalid)?;
                    certificates.references::<H>(&m.into_payload().into_artifact())
                }),
            ),
            resolver: (
                planes.resolver.0,
                mailbox.gate(planes.resolver.1, move |bytes| {
                    let Some(value) = response_value(bytes) else {
                        return Ok(References::default());
                    };
                    if value.len() > sizes.max_artifact_bytes() {
                        return Err(Error::Invalid);
                    }
                    let mut refs = References::default();
                    if let Ok(proof) =
                        ViewProof::<Scheme<P, E, V>, H::Digest>::decode_cfg(value.clone(), &cfg)
                    {
                        refs = public.references::<H>(&proof.into_artifact())?;
                    }
                    if let Ok(cert) =
                        DaCertificate::<Scheme<P, E, V>, H::Digest>::decode_cfg(value, &cfg)
                    {
                        refs.certificate(cert.certificate())?;
                    }
                    Ok(refs)
                }),
            ),
        })
    }
}

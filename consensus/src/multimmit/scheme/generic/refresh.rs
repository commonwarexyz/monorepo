//! Typed forest dependencies. Reuse transcript expansion so conflicting
//! ballots stay opaque and only designated reports can require DA roots.

use super::{
    Generic,
    checks::{OrdinaryCheck, RoleCheck},
};
use crate::{
    Epochable, Viewable as _,
    multimmit::{
        actors::{
            ingress::Evidence,
            resolver::{ResolverKey, usable_certificate},
        },
        machine::ViewRequirement,
        scheme::wots_c::Scheme,
        types::{Anchor, Artifact, DaCertificate, LeaderBlock, ViewProof, VoteBody},
    },
    wots_c::{Certificate, Error, Mailbox, Preflight, References, RepairCheck, Signature},
};
use commonware_codec::{Decode, Error as CodecError, types::lazy::Lazy};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use std::sync::Arc;

/// The evidence checks of broadcasts and of resolver replies.
type Repairs<P, S, D> = (Evidence<P, S, D>, Preflight<P, ResolverKey>);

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
                OrdinaryCheck::Bundle { terms, bundle } => {
                    if terms.len() != bundle.signatures().len() {
                        return Err(Error::Invalid);
                    }
                    for (term, sig) in terms.iter().zip(bundle.signatures()) {
                        refs.insert(term.signer, sig.get().ok_or(Error::Invalid)?.forest)?;
                    }
                }
            }
        }
        for check in extracted.checks.da {
            match check {
                RoleCheck::Attestation(_, a) => refs.attestation(a)?,
                RoleCheck::Certificate(_, c) => {
                    if !self.da().valid_certificate_shape(c) {
                        return Err(Error::Invalid);
                    }
                    refs.certificate(c)?;
                }
            }
        }
        for check in extracted.checks.nullify {
            match check {
                RoleCheck::Attestation(_, a) => refs.attestation(a)?,
                RoleCheck::Certificate(_, c) => {
                    if !self.nullify().valid_certificate_shape(c) {
                        return Err(Error::Invalid);
                    }
                    refs.certificate(c)?;
                }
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
                    self.certified_references(cert, refs)?;
                }
            }
        }
        if let Artifact::Vote(vote) = artifact {
            self.report_references::<H>(vote.body(), refs)?;
        }
        if let Some(votes) = extracted.votes {
            for (_, body) in votes.designated {
                self.report_references::<H>(&body, refs)?;
            }
        }
        Ok(())
    }

    /// Records the forests of the DA certificate `certificate`, after checking that its header
    /// belongs to this epoch and that its signers have the committee's shape.
    ///
    /// Every DA certificate that carries its own header goes through here, whether it arrives in
    /// a leader block, in a closing report or as a resolver reply. One that fails either check
    /// asks its supplier for no manifest.
    fn certified_references<D: Digest>(
        &self,
        certificate: &DaCertificate<Scheme<P, E, V>, D>,
        refs: &mut References,
    ) -> Result<(), Error> {
        if self.ensure_header(certificate.header()).is_err()
            || !self.da().valid_certificate_shape(certificate.certificate())
        {
            return Err(Error::Invalid);
        }
        refs.certificate(certificate.certificate())
    }

    fn report_references<H: Hasher>(
        &self,
        body: &VoteBody<H::Digest>,
        refs: &mut References,
    ) -> Result<(), Error> {
        if !body.valid_phase(self.codec_config()) {
            return Err(Error::Invalid);
        }
        let Some(bytes) = body.reports() else {
            return Ok(());
        };
        self.read_reports::<H::Digest>(bytes, |_, report| {
            let base = report.base();
            if let Some(cert) = base.certificate() {
                self.certified_references(cert, refs)
                    .map_err(|_| CodecError::Invalid("Report", "invalid certificate"))?;
            }
            let mut tip = base.block_ref::<H>();
            for header in report.suffix() {
                if header.parent_ref() != tip || self.ensure_header(header).is_err() {
                    return Err(CodecError::Invalid("ClosingReport", "invalid path"));
                }
                tip = header.block_ref::<H>();
            }
            Ok(())
        })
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

    /// Returns whether the catalog holds every forest the artifact names.
    ///
    /// Reads only the signatures. A forest known under another member needs no
    /// repair, and neither does a malformed signature, so verification judges both.
    pub(crate) fn is_warm<D: Digest>(&self, artifact: &Artifact<Scheme<P, E, V>, D>) -> bool {
        let catalog = self.ordinary().catalog();
        let signed = |signature: &Lazy<Signature<E, V>>| {
            signature.get().is_none_or(|sig| catalog.knows(sig.forest))
        };
        let certified =
            |certificate: &Certificate<E, V>| certificate.signatures().iter().all(signed);
        let anchored = |leader: &LeaderBlock<Scheme<P, E, V>, D>| {
            leader.proposals().iter().all(|entry| match entry.anchor() {
                Anchor::Certificate(cert) => certified(cert.certificate()),
                _ => true,
            })
        };
        // Reports of a closing view carry certificates of their own.
        let closing = |view| self.codec_config().closing(view);
        match artifact {
            Artifact::TransactionBlock(block) => signed(&block.attestation().signature),
            Artifact::DaVote(vote) => signed(&vote.attestation().signature),
            Artifact::DaCertificate(cert) => certified(cert.certificate()),
            Artifact::LeaderBlock(block) => {
                signed(&block.attestation().signature) && anchored(block.block())
            }
            Artifact::Vote(vote) => !closing(vote.view()) && signed(&vote.attestation().signature),
            Artifact::NoVote(vote) => signed(&vote.attestation().signature),
            Artifact::Nullify(vote) => signed(&vote.attestation().signature),
            Artifact::Nullification(cert) => certified(cert.certificate()),
            Artifact::Vqc(cert) => {
                !closing(cert.view())
                    && cert.bundle().signatures().iter().all(signed)
                    && anchored(cert.leader())
            }
            Artifact::Lqc(cert) => {
                !closing(cert.view())
                    && cert.bundle().signatures().iter().all(signed)
                    && anchored(cert.leader())
            }
        }
    }

    /// Builds the evidence checks of the ingress and resolver actors.
    ///
    /// A broadcast is repaired from the peer that sent it. A resolver reply must
    /// first match an outstanding request, which determines the proof type.
    pub(crate) fn repairs<H: Hasher>(
        &self,
        mailbox: &Mailbox<P, E, V>,
    ) -> Repairs<P, Scheme<P, E, V>, H::Digest> {
        // Engine construction bound every role to this catalog. The checks
        // need only public keys, even when the engine has signing authority.
        let public = Scheme::verifier(self.parameters(), Arc::clone(mailbox.catalog()))
            .expect("engine validated the refresh catalog");
        let cfg = self.codec_config();
        let sizes = cfg
            .encoded_bounds::<Scheme<P, E, V>, H::Digest>()
            .expect("validated profile must have encoded protocol bounds");
        let epoch = self.parameters.epoch();
        let evidence: Evidence<P, Scheme<P, E, V>, H::Digest> = {
            let public = public.clone();
            let mailbox = mailbox.clone();
            Arc::new(move |peer, artifact| {
                if public.is_warm(artifact) {
                    return None;
                }
                let refs = public.references::<H>(artifact).ok()?;
                match mailbox.preflight(peer, refs)? {
                    RepairCheck::Pending(repair) => Some(repair),
                    RepairCheck::Invalid => None,
                }
            })
        };
        let mailbox = mailbox.clone();
        let check: Preflight<P, ResolverKey> = Box::new(move |peer, key, value| {
            if value.len() > sizes.max_artifact_bytes() {
                return None;
            }
            let refs = match *key {
                ResolverKey::Certificate { chain, after } => {
                    let cert = DaCertificate::<Scheme<P, E, V>, H::Digest>::decode_cfg(
                        value.clone(),
                        &cfg,
                    )
                    .ok()?;
                    let cert = usable_certificate(epoch, chain, after, cert)?;
                    let mut refs = References::default();
                    public.certified_references(&cert, &mut refs).ok()?;
                    refs
                }
                ResolverKey::View(view) | ResolverKey::Nullification(view) => {
                    let requirement = match key {
                        ResolverKey::Nullification(_) => ViewRequirement::Nullification,
                        _ => ViewRequirement::Exit,
                    };
                    let proof =
                        ViewProof::<Scheme<P, E, V>, H::Digest>::decode_cfg(value.clone(), &cfg)
                            .ok()?;
                    if !requirement.accepts(view, &proof) {
                        return None;
                    }
                    let artifact = proof.into_artifact();
                    if artifact.epoch() != epoch {
                        return None;
                    }
                    public.references::<H>(&artifact).ok()?
                }
            };
            mailbox.preflight(peer, refs)
        });
        (evidence, check)
    }
}

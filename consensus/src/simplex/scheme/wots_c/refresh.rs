//! Simplex votes with independently refreshed WOTS+C forests.
//!
//! The [fixed-tree scheme](super::Scheme) requires a budget for the entire
//! epoch, and the [fallback scheme](super::fallback) signs with a larger
//! stateless key once the tree is spent. Here a validator prepares the next forest while it spends the
//! current one. A signature names its forest, so an archive can verify an
//! older vote after the validator has rotated.
//!
//! Use [Protocol::Simplex] when [provisioning the committee](crate::wots_c).
//! Start the refresh actor on a dedicated channel and pass its mailbox to
//! [Engine::new_with_refresh](crate::simplex::Engine::new_with_refresh).
//! Configure [Scheme::marshal] separately for historical backfill.

use crate::{
    Epochable,
    simplex::{
        marshal::resolver::handler::Key,
        scheme::Namespace,
        types::{Certificate, Finalization, Subject, Vote as Ballot},
    },
    types::Epoch,
    wots_c::{self, Error, Gate, Mailbox, Preflight, Protocol, References, Session},
};
use commonware_codec::{Decode, DecodeExt, Read};
use commonware_cryptography::{Digest, PublicKey};
use commonware_cryptography_wots_c::{TreeLayout, Variant, consensus::EpochConfig};
use commonware_p2p::Receiver;
use commonware_utils::{N3f1, sequence::U64};

/// Role shared by notarize, nullify and finalize.
#[derive(Clone, Debug)]
pub struct Vote;

impl wots_c::Role for Vote {
    const PROTOCOL: Protocol = Protocol::Simplex;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;

    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> Epoch {
        match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.epoch(),
            Subject::Nullify { round } => round.epoch(),
        }
    }
}

/// A refreshable Simplex signer or verifier over participant identity `P`.
///
/// All members select one geometry `E` and variant `V` for the epoch. The
/// defaults provide 131,072 leaves per forest and 484-byte signatures.
pub type Scheme<P, E = TreeLayout<64, 11>, V = wots_c::DefaultVariant> =
    wots_c::Scheme<P, E, Vote, V>;

impl<P: PublicKey, E: EpochConfig, V: Variant> Scheme<P, E, V> {
    /// Consumes the refresh session for one Simplex voter.
    ///
    /// A session from another protocol is rejected. Clones share the same
    /// private cursor. Give independent readers a [Self::verifier] instead.
    pub fn signer(session: Session<P, E, V>) -> Result<Self, Error> {
        Self::with_session(&session)
    }

    /// Resolves a vote's signing forest from its sender before batch verification.
    ///
    /// Use the engine's digest type `D` on both broadcast receivers. Frames with
    /// unknown roots may be overtaken by frames that can already be verified.
    pub(crate) fn votes<D: Digest, R: Receiver<Name = P>>(
        mailbox: &Mailbox<P, E, V>,
        receiver: R,
    ) -> Gate<R, E, V> {
        let catalog = mailbox.catalog().clone();
        mailbox.gate(receiver, move |sender, bytes| {
            let vote = Ballot::<Self, D>::decode(bytes).map_err(|_| Error::Invalid)?;
            if vote.epoch() != catalog.epoch {
                return Err(Error::Invalid);
            }
            let mut refs = References::default();
            let attestation = match &vote {
                Ballot::Notarize(v) => &v.attestation,
                Ballot::Nullify(v) => &v.attestation,
                Ballot::Finalize(v) => &v.attestation,
            };
            // Let the batcher attribute a spoofed vote before fetching any roots.
            if catalog.members.get(usize::from(attestation.signer)) != Some(sender) {
                return Err(Error::Invalid);
            }
            refs.attestation(attestation)?;
            Ok(refs)
        })
    }

    /// Collects each certificate's missing forests and requests them from the
    /// sender. The engine still checks the complete certificate.
    pub(crate) fn certificates<D: Digest, R: Receiver<Name = P>>(
        mailbox: &Mailbox<P, E, V>,
        receiver: R,
    ) -> Gate<R, E, V> {
        let catalog = mailbox.catalog().clone();
        mailbox.gate(receiver, move |_, bytes| {
            let certificate = Certificate::<Self, D>::decode_cfg(bytes, &catalog.members.len())
                .map_err(|_| Error::Invalid)?;
            Self::references_for(&certificate, &catalog)
        })
    }

    /// Checks dependencies only after matching the supplier, request and view.
    pub(crate) fn resolver<D: Digest>(
        mailbox: &Mailbox<P, E, V>,
        terms: crate::types::TermLength,
    ) -> Preflight<P, U64> {
        let mailbox = mailbox.clone();
        Box::new(move |peer, key, value| {
            let catalog = mailbox.catalog();
            let certificate =
                Certificate::<Self, D>::decode_cfg(value.clone(), &catalog.members.len()).ok()?;
            let view = crate::types::View::new(key.into());
            if !crate::simplex::actors::resolver::answers(&certificate, view, terms) {
                return None;
            }
            mailbox.preflight(peer, Self::references_for(&certificate, catalog).ok()?)
        })
    }

    /// Builds a check for certified Marshal responses from this epoch.
    ///
    /// Pass the result to [init_with_preflight](crate::simplex::marshal::resolver::p2p::init_with_preflight).
    /// For multi-epoch backfill, route by the requested height or round before
    /// calling the appropriate committee's check. Raw block responses require
    /// no manifests.
    pub fn marshal<D: Digest>(mailbox: Mailbox<P, E, V>) -> Preflight<P, Key<D>> {
        Box::new(move |peer, key, value| {
            if matches!(key, Key::Block(_)) {
                return None;
            }
            let catalog = mailbox.catalog();
            // Notarization and finalization have the same proposal and
            // certificate prefix. The consumer checks the full typed reply.
            let proof =
                Finalization::<Self, D>::read_cfg(&mut value.clone(), &catalog.members.len())
                    .ok()?;
            if proof.epoch() != catalog.epoch
                || matches!(key, Key::Notarized { round } if *round != proof.round())
            {
                return None;
            }
            let mut refs = References::default();
            refs.valid_certificate::<N3f1, _, _, _>(&catalog.members, &proof.certificate)
                .ok()?;
            mailbox.preflight(peer, refs)
        })
    }

    fn references_for(
        certificate: &Certificate<Self, impl Digest>,
        catalog: &wots_c::Catalog<P, E, V>,
    ) -> Result<References, Error> {
        if certificate.epoch() != catalog.epoch {
            return Err(Error::Invalid);
        }
        let proof = match certificate {
            Certificate::Notarization(c) => &c.certificate,
            Certificate::Nullification(c) => &c.certificate,
            Certificate::Finalization(c) => &c.certificate,
        };
        let mut refs = References::default();
        refs.valid_certificate::<N3f1, _, _, _>(&catalog.members, proof)?;
        Ok(refs)
    }

    /// Collects the forest IDs needed to verify a certificate offline.
    ///
    /// Rejects a different epoch or a mismatch between the signer bitmap
    /// and signature list. The recipient must verify the certificate after
    /// importing the referenced manifests.
    pub fn references(
        certificate: &Certificate<Self, impl Digest>,
        epoch: Epoch,
    ) -> Result<References, Error> {
        if certificate.epoch() != epoch {
            return Err(Error::Invalid);
        }
        let proof = match certificate {
            Certificate::Notarization(c) => &c.certificate,
            Certificate::Nullification(c) => &c.certificate,
            Certificate::Finalization(c) => &c.certificate,
        };
        let mut refs = References::default();
        refs.certificate(proof)?;
        Ok(refs)
    }
}

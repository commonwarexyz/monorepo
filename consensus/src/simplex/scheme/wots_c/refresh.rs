//! Simplex votes with independently refreshed WOTS+C forests.

use crate::{
    Epochable,
    simplex::{
        marshal::resolver::handler::Key,
        scheme::Namespace,
        types::{Certificate, Subject, Vote as Ballot},
    },
    wots_c::{self, Error, Gate, Mailbox, Protocol, References, Session},
};
use commonware_codec::{Decode, DecodeExt, Read};
use commonware_cryptography::{Digest, PublicKey};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{Epoch2p17Roots64, EpochConfig},
};
use commonware_p2p::Receiver;
use commonware_utils::N3f1;

/// Role shared by notarize, nullify and finalize.
#[derive(Clone, Debug)]
pub struct Vote;

impl wots_c::Role for Vote {
    const PROTOCOL: Protocol = Protocol::Simplex;
    type Namespace = Namespace;
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    fn epoch<D: Digest>(subject: &Self::Subject<'_, D>) -> crate::types::Epoch {
        match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.epoch(),
            Subject::Nullify { round } => round.epoch(),
        }
    }
}

/// Opt-in alternative to the fixed-tree [super::Scheme].
pub type Scheme<P, E = Epoch2p17Roots64, V = wots_c::DefaultVariant> =
    wots_c::Scheme<P, E, Vote, V>;

impl<P: PublicKey, E: EpochConfig, V: Variant> Scheme<P, E, V> {
    /// Consumes the local session. Give the returned handle to just one voter.
    pub fn signer(session: Session<P, E, V>) -> Result<Self, wots_c::Error> {
        Self::with_session(&session)
    }

    /// Installs the dependency gate on a Simplex vote channel.
    pub fn votes<D: Digest, R: Receiver<Name = P>>(
        mailbox: &Mailbox<P, E, V>,
        receiver: R,
    ) -> Gate<R, E, V> {
        let epoch = mailbox.catalog().epoch;
        mailbox.gate(receiver, move |bytes| {
            let vote = Ballot::<Self, D>::decode(bytes).map_err(|_| Error::Invalid)?;
            if vote.epoch() != epoch {
                return Err(Error::Invalid);
            }
            let mut refs = References::default();
            let a = match &vote {
                Ballot::Notarize(v) => &v.attestation,
                Ballot::Nullify(v) => &v.attestation,
                Ballot::Finalize(v) => &v.attestation,
            };
            refs.attestation(a)?;
            Ok(refs)
        })
    }

    /// Installs the dependency gate on the certificate channel.
    pub fn certificates<D: Digest, R: Receiver<Name = P>>(
        mailbox: &Mailbox<P, E, V>,
        receiver: R,
    ) -> Gate<R, E, V> {
        let catalog = mailbox.catalog().clone();
        mailbox.gate(receiver, move |bytes| {
            let certificate = Certificate::<Self, D>::decode_cfg(bytes, &catalog.members.len())
                .map_err(|_| Error::Invalid)?;
            Self::references(&certificate, catalog.epoch)
        })
    }
    /// Installs the dependency gate on the Simplex engine resolver channel.
    pub fn resolver<D: Digest, R: Receiver<Name = P>>(
        mailbox: &Mailbox<P, E, V>,
        receiver: R,
    ) -> Gate<R, E, V> {
        let catalog = mailbox.catalog().clone();
        mailbox.gate(receiver, move |bytes| {
            let Some(value) = commonware_resolver::p2p::response_value(bytes) else {
                return Ok(References::default());
            };
            let certificate = Certificate::<Self, D>::decode_cfg(value, &catalog.members.len())
                .map_err(|_| Error::Invalid)?;
            Self::references(&certificate, catalog.epoch)
        })
    }
    /// Resolves certified backfill responses for this epoch. Pass this
    /// callback to `marshal::resolver::p2p::init_with_preflight`. For a
    /// multi-epoch archive, route by the requested height or round.
    pub fn marshal<D: Digest>(
        mailbox: Mailbox<P, E, V>,
    ) -> impl Fn(&P, &Key<D>, &bytes::Bytes) -> Option<futures::future::BoxFuture<'static, bool>>
    {
        move |peer, key, value| {
            if matches!(key, Key::Block(_)) {
                return None;
            }
            let catalog = mailbox.catalog();
            // Notarization and finalization have the same proposal and
            // certificate prefix. The consumer checks the full typed reply.
            let proof = crate::simplex::types::Finalization::<Self, D>::read_cfg(
                &mut value.clone(),
                &catalog.members.len(),
            )
            .ok()?;
            if proof.epoch() != catalog.epoch
                || matches!(key, Key::Notarized { round } if *round != proof.round())
            {
                return None;
            }
            let mut refs = References::default();
            refs.certificate(&proof.certificate).ok()?;
            mailbox.preflight(peer, refs)
        }
    }

    /// References for offline packaging and archival repair.
    pub fn references(
        certificate: &Certificate<Self, impl Digest>,
        epoch: crate::types::Epoch,
    ) -> Result<References, Error> {
        if certificate.epoch() != epoch {
            return Err(Error::Invalid);
        }
        let c = match certificate {
            Certificate::Notarization(c) => &c.certificate,
            Certificate::Nullification(c) => &c.certificate,
            Certificate::Finalization(c) => &c.certificate,
        };
        let mut refs = References::default();
        refs.certificate(c)?;
        Ok(refs)
    }
}

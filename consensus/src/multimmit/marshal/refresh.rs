//! Evidence routing for one native segment and its side of a boundary.
//! Layer the closing and successor gates when both epochs use refreshed keys.

use super::wire::Proof;
use crate::{
    multimmit::{
        scheme::{Generic, wots_c::Scheme},
        types::{Artifact, Lqc},
    },
    wots_c::{Error, Gate, Mailbox, References},
};
use bytes::Bytes;
use commonware_codec::{Decode, RangeCfg};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_cryptography_wots_c::consensus::EpochConfig;
use commonware_p2p::Receiver;
use commonware_resolver::p2p::response_value;
use std::sync::Arc;

/// Which proof of a consecutive pair belongs to this verifier.
#[derive(Clone, Copy, Debug)]
pub enum Side {
    /// The closing epoch's L-QC.
    Closing,
    /// The successor's selection witness.
    Witness,
}

impl<P: PublicKey, E: EpochConfig> Generic<Scheme<P, E>> {
    /// Resolves exact and history-bearing L-QCs before delivery to the
    /// segment's resolver. Block and tip-record responses pass through.
    pub fn marshal_gate<H: Hasher, R: Receiver<Name = P>>(
        &self,
        mailbox: &Mailbox<P, E>,
        receiver: R,
    ) -> Result<Gate<R, E>, Error> {
        let scheme = self.public_for(mailbox)?;
        let codec = scheme.codec_config();
        let max = codec
            .max_proof_bytes::<Scheme<P, E>, H::Digest>()
            .ok_or(Error::Config)?
            .get();
        Ok(mailbox.gate(receiver, move |bytes| {
            let Some(value) = response_value(bytes) else {
                return Ok(References::default());
            };
            if value.len() > max {
                return Ok(References::default());
            }
            let lqc = if let Ok(proof) =
                Proof::<Scheme<P, E>, H::Digest>::decode_cfg(value.clone(), &codec)
            {
                Arc::unwrap_or_clone(proof.lqc)
            } else if let Ok(lqc) = Lqc::decode_cfg(value, &codec) {
                lqc
            } else {
                return Ok(References::default());
            };
            scheme.references::<H>(&Artifact::Lqc(lqc))
        }))
    }

    /// Hydrates this epoch's half of a portable boundary. Install a gate per
    /// refreshed half, with the same trusted size cap as the boundary client.
    pub fn boundary_gate<H: Hasher, R: Receiver<Name = P>>(
        &self,
        mailbox: &Mailbox<P, E>,
        receiver: R,
        side: Side,
        max_pair: usize,
    ) -> Result<Gate<R, E>, Error> {
        let scheme = self.public_for(mailbox)?;
        let codec = scheme.codec_config();
        let max = codec
            .max_artifact_bytes::<Scheme<P, E>, H::Digest>()
            .ok_or(Error::Config)?
            .get();
        Ok(mailbox.gate(receiver, move |bytes| {
            let Some(value) = response_value(bytes) else {
                return Ok(References::default());
            };
            if value.len() > max_pair {
                return Err(Error::Invalid);
            }
            let bounds = (RangeCfg::from(1..=max_pair), RangeCfg::from(1..=max_pair));
            let (closing, witness) =
                <(Bytes, Bytes)>::decode_cfg(value, &bounds).map_err(|_| Error::Invalid)?;
            let half = match side {
                Side::Closing => closing,
                Side::Witness => witness,
            };
            if half.len() > max {
                return Err(Error::Invalid);
            }
            let lqc = Lqc::decode_cfg(half, &codec).map_err(|_| Error::Invalid)?;
            scheme.references::<H>(&Artifact::Lqc(lqc))
        }))
    }

    fn public_for(&self, mailbox: &Mailbox<P, E>) -> Result<Self, Error> {
        if !Arc::ptr_eq(self.ordinary().catalog(), mailbox.catalog()) {
            return Err(Error::Config);
        }
        Scheme::verifier(self.parameters(), mailbox.catalog().clone()).map_err(|_| Error::Config)
    }
}

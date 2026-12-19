//! Evidence routing for one native segment and its side of a boundary.
//! Layer the closing and successor gates when both epochs use refreshed keys.

use super::{
    boundary::Request,
    wire::{Key, Proof, lqc_id},
};
use crate::{
    Epochable,
    multimmit::{
        epoch::Sealed,
        scheme::{Generic, Scheme as Suite, wots_c::Scheme},
        types::{Artifact, Lqc, SignedTransactionBlock},
    },
    wots_c::{Error, Mailbox, Manifest, Preflight, References},
};
use bytes::Bytes;
use commonware_codec::{Decode, DecodeExt, RangeCfg, ReadExt};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_utils::sequence::U64;
use std::sync::Arc;

impl<P: PublicKey, E: EpochConfig, V: Variant> Generic<Scheme<P, E, V>> {
    /// Collect the exact public evidence for this origin's producer envelopes.
    /// Call on each retained origin verifier, including for repeated carries.
    /// Send the descriptors alongside the envelopes and install them before
    /// calling `Epochs::verify_carried`. This requires no private keys.
    pub fn sealed_manifests<D: Digest>(
        &self,
        seal: &Sealed<D>,
    ) -> Result<Vec<Arc<Manifest<E, V>>>, Error> {
        let mut refs = References::default();
        for bytes in seal.signed_blocks() {
            let epoch =
                crate::types::Epoch::read(&mut bytes.clone()).map_err(|_| Error::Invalid)?;
            if epoch != self.epoch() {
                continue;
            }
            let block = SignedTransactionBlock::<Scheme<P, E, V>, D>::decode(bytes.clone())
                .map_err(|_| Error::Invalid)?;
            refs.attestation(block.attestation())?;
        }
        self.ordinary().catalog().export(&refs)
    }

    /// Resolves exact and history-bearing L-QCs before delivery to the
    /// segment's resolver. Block and tip-record responses pass through.
    pub fn marshal_preflight<H: Hasher>(
        &self,
        mailbox: &Mailbox<P, E, V>,
    ) -> Result<Preflight<P, Key<H::Digest>>, Error> {
        let scheme = self.public_for(mailbox)?;
        let mailbox = mailbox.clone();
        let codec = scheme.codec_config();
        let max = codec
            .max_proof_bytes::<Scheme<P, E, V>, H::Digest>()
            .ok_or(Error::Config)?
            .get();
        Ok(Box::new(
            move |source: &P, key: &Key<H::Digest>, value: &Bytes| {
                if value.len() > max {
                    return None;
                }
                let lqc = match key {
                    Key::Blocks { .. } | Key::Records { .. } => return None,
                    Key::Proofs { .. } => {
                        let proof =
                            Proof::<Scheme<P, E, V>, H::Digest>::decode_cfg(value.clone(), &codec)
                                .ok()?;
                        if !proof.matches_history::<H>() {
                            return None;
                        }
                        Arc::unwrap_or_clone(proof.lqc)
                    }
                    Key::Lqc { id } => {
                        if lqc_id::<H>(value) != *id {
                            return None;
                        }
                        Lqc::decode_cfg(value.clone(), &codec).ok()?
                    }
                };
                mailbox.preflight(source, scheme.references::<H>(&Artifact::Lqc(lqc)).ok()?)
            },
        ))
    }

    fn public_for(&self, mailbox: &Mailbox<P, E, V>) -> Result<Self, Error> {
        if !Arc::ptr_eq(self.ordinary().catalog(), mailbox.catalog()) {
            return Err(Error::Config);
        }
        Scheme::verifier(self.parameters(), mailbox.catalog().clone()).map_err(|_| Error::Config)
    }
}

impl<H: Hasher, P: PublicKey, E: EpochConfig, V: Variant, N: Suite>
    Request<'_, H, Scheme<P, E, V>, N>
{
    /// Resolve the closing L-QC under the outgoing committee.
    pub fn closing_preflight(
        &self,
        mailbox: &Mailbox<P, E, V>,
    ) -> Result<Preflight<P, U64>, Error> {
        let scheme = self.current.public_for(mailbox)?;
        let closing = self.closing_limit;
        let witness = self.witness_limit;
        let mailbox = mailbox.clone();
        Ok(Box::new(move |source, key, value| {
            if u64::from(key.clone()) != scheme.parameters().epoch().get() {
                return None;
            }
            let bounds = (RangeCfg::from(1..=closing), RangeCfg::from(1..=witness));
            let (bytes, _) = <(Bytes, Bytes)>::decode_cfg(value.clone(), &bounds).ok()?;
            let proof = Lqc::decode_cfg(bytes, &scheme.codec_config()).ok()?;
            mailbox.preflight(source, scheme.references::<H>(&Artifact::Lqc(proof)).ok()?)
        }))
    }
}

impl<H: Hasher, S: Suite, P: PublicKey, E: EpochConfig, V: Variant>
    Request<'_, H, S, Scheme<P, E, V>>
{
    /// Decode with the successor parameters derived by this request, even
    /// before the returning node has opened the successor epoch.
    pub fn witness_preflight(
        &self,
        mailbox: &Mailbox<P, E, V>,
    ) -> Result<Preflight<P, U64>, Error> {
        let scheme = self.next.public_for(mailbox)?;
        let closing = self.closing_limit;
        let witness = self.witness_limit;
        let mailbox = mailbox.clone();
        Ok(Box::new(move |source, key, value| {
            if u64::from(key.clone()).checked_add(1) != Some(scheme.parameters().epoch().get()) {
                return None;
            }
            let bounds = (RangeCfg::from(1..=closing), RangeCfg::from(1..=witness));
            let (_, bytes) = <(Bytes, Bytes)>::decode_cfg(value.clone(), &bounds).ok()?;
            let proof = Lqc::decode_cfg(bytes, &scheme.codec_config()).ok()?;
            mailbox.preflight(source, scheme.references::<H>(&Artifact::Lqc(proof)).ok()?)
        }))
    }
}

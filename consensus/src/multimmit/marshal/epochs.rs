//! Native proof verification for a Marshal that outlives any one committee.
//!
//! Use the leading signed epoch to choose a decoder. The same route handles
//! original peer bytes and records reopened after a restart. A live engine
//! can keep using its concrete scheme and typed reporter.

use super::{Mailbox, handoff::Handoff, service::ordering_commitment};
use crate::{
    Epochable,
    multimmit::{
        config::Protocol,
        epoch::{Candidate, Error, Selected},
        scheme::{Generic, Scheme},
        types::{
            BlockRef, Body, CertificateId, Lqc, SignedTransactionBlock, TransactionBlockHeader,
            genesis_history,
        },
    },
    types::{Epoch, Round},
};
use bytes::Bytes;
use commonware_codec::{Decode, DecodeExt, Encode, ReadExt};
use commonware_cryptography::{Digest, Hasher, certificate::indexed::Index};
use commonware_parallel::Strategy;
use commonware_storage::Context;
use futures::future::BoxFuture;
use rand_core::CryptoRng;
use std::{collections::BTreeMap, sync::Arc};

/// A verified native L-QC that can cross a scheme boundary without re-encoding.
#[derive(Debug, Clone)]
pub struct Proof<D: Digest> {
    id: CertificateId<D>,
    round: Round,
    bytes: Bytes,
}

impl<D: Digest> Proof<D> {
    /// Original certificate bytes.
    pub const fn bytes(&self) -> &Bytes {
        &self.bytes
    }
    /// Canonical identifier under the native protocol.
    pub const fn id(&self) -> CertificateId<D> {
        self.id
    }
    /// Signed epoch and view.
    pub const fn round(&self) -> Round {
        self.round
    }
}

struct Native<S: Scheme, D: Digest> {
    protocol: Protocol<D>,
    scheme: Generic<S>,
}

// The live stores retain native types. Only the cold, cross-epoch interface
// erases the signature suite and copies the original certificate encoding.
trait Source<D: Digest>: Send + Sync {
    fn certificate(
        &self,
        id: CertificateId<D>,
        fetch: bool,
    ) -> BoxFuture<'_, Result<Option<Bytes>, super::Error>>;
}

impl<H: Hasher, S: Scheme, B: Body<H>> Source<H::Digest> for Mailbox<H, S, B> {
    fn certificate(
        &self,
        id: CertificateId<H::Digest>,
        fetch: bool,
    ) -> BoxFuture<'_, Result<Option<Bytes>, super::Error>> {
        Box::pin(async move {
            if fetch {
                Ok(Some(self.fetch_certificate(id).await?.encode()))
            } else {
                Ok(self.get_certificate(id).await?.map(|proof| proof.encode()))
            }
        })
    }
}

/// Archive operations dispatch once per historical read. Keep all cryptographic
/// operations, including nested evidence verification, on the native type.
trait Reader<H: Hasher, R, T>: Send + Sync {
    fn protocol(&self) -> &Protocol<H::Digest>;
    fn activate(&mut self, active: Protocol<H::Digest>);
    fn read(&self, bytes: Bytes, rng: &mut R, strategy: &T) -> Result<Proof<H::Digest>, Error>;
    fn close(
        &self,
        bytes: Bytes,
        ancestors: &BTreeMap<BlockRef<H::Digest>, TransactionBlockHeader<H::Digest>>,
        rng: &mut R,
        strategy: &T,
    ) -> Result<Arc<Candidate<H::Digest>>, Error>;
    fn select(&self, bytes: Bytes, rng: &mut R, strategy: &T)
    -> Result<Selected<H::Digest>, Error>;
    fn producer(
        &self,
        bytes: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<TransactionBlockHeader<H::Digest>, Error>;
}

impl<S: Scheme, D: Digest> Native<S, D> {
    fn decode(&self, bytes: Bytes) -> Result<Lqc<S, D>, Error> {
        let config = self.protocol.codec_config();
        let bound = config.max_artifact_bytes::<S, D>().ok_or(Error::Overflow)?;
        if bytes.len() > bound.get() {
            return Err(Error::Proof);
        }
        Lqc::decode_cfg(bytes, &config).map_err(|_| Error::Proof)
    }
}

impl<H: Hasher, R: CryptoRng, T: Strategy, S: Scheme> Reader<H, R, T> for Native<S, H::Digest> {
    fn protocol(&self) -> &Protocol<H::Digest> {
        &self.protocol
    }

    fn activate(&mut self, active: Protocol<H::Digest>) {
        self.scheme = self
            .scheme
            .clone()
            .with_parameters(active.parameters().clone());
        self.protocol = active;
    }

    fn read(&self, bytes: Bytes, rng: &mut R, strategy: &T) -> Result<Proof<H::Digest>, Error> {
        let proof = self.decode(bytes.clone())?;
        let id = self
            .scheme
            .verify_standalone_lqc::<H>(rng, &proof, strategy)
            .ok_or(Error::Proof)?;
        if proof.leader().predecessor() != self.protocol.predecessor() {
            return Err(Error::Conflict);
        }
        Ok(Proof {
            id,
            round: proof.leader().round(),
            bytes,
        })
    }

    fn close(
        &self,
        bytes: Bytes,
        ancestors: &BTreeMap<BlockRef<H::Digest>, TransactionBlockHeader<H::Digest>>,
        rng: &mut R,
        strategy: &T,
    ) -> Result<Arc<Candidate<H::Digest>>, Error> {
        Candidate::verify::<H, S>(
            &self.protocol,
            &self.scheme,
            &self.decode(bytes)?,
            ancestors,
            rng,
            strategy,
        )
    }

    fn select(
        &self,
        bytes: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<Selected<H::Digest>, Error> {
        Selected::verify::<H, S>(
            &self.protocol,
            &self.scheme,
            &self.decode(bytes)?,
            rng,
            strategy,
        )
    }

    fn producer(
        &self,
        bytes: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<TransactionBlockHeader<H::Digest>, Error> {
        let block =
            SignedTransactionBlock::<S, H::Digest>::decode(bytes).map_err(|_| Error::Proof)?;
        if block.header().context().origin().is_some()
            || self.protocol.payment_chain(block.header().chain())
            || !self.scheme.verify_transaction_block(rng, &block, strategy)
        {
            return Err(Error::Proof);
        }
        Ok(block.header().clone())
    }
}

struct Route<H: Hasher, R, T> {
    reader: Box<dyn Reader<H, R, T>>,
    source: Option<Box<dyn Source<H::Digest>>>,
}

/// A write-once epoch index for historical proofs. Rebuild it from authenticated
/// committee descriptors before reopening a stream. Any number of epochs may
/// share one suite, each with its own keys and limits.
pub struct Epochs<H: Hasher, R, T> {
    index: Index<Epoch, usize>,
    routes: Vec<Route<H, R, T>>,
}

impl<H: Hasher, R: CryptoRng, T: Strategy> Default for Epochs<H, R, T> {
    fn default() -> Self {
        Self {
            index: Index::new(),
            routes: Vec::new(),
        }
    }
}

impl<H: Hasher, R: CryptoRng, T: Strategy> Epochs<H, R, T> {
    /// Register a trusted verifier. Reject duplicate assignments, even for a
    /// second instance of the same suite.
    pub fn register<S: Scheme>(
        &mut self,
        protocol: Protocol<H::Digest>,
        scheme: Generic<S>,
    ) -> Result<(), Error> {
        if self.index.get(protocol.epoch()).is_some() || !protocol.matches_committee(&scheme) {
            return Err(Error::Configuration);
        }
        self.index.set(protocol.epoch(), self.routes.len());
        self.routes.push(Route {
            reader: Box::new(Native { protocol, scheme }),
            source: None,
        });
        Ok(())
    }

    fn reader(&self, epoch: Epoch) -> Result<&dyn Reader<H, R, T>, Error> {
        self.index
            .get(epoch)
            .map(|i| &*self.routes[i].reader)
            .ok_or(Error::Missing)
    }

    /// Apply an acknowledged boundary to an opening verifier. Its committee
    /// and signature suite stay bound to the original registry entry.
    pub fn activate<E: Context>(
        &mut self,
        epoch: Epoch,
        handoff: &Handoff<E, H::Digest>,
    ) -> Result<Protocol<H::Digest>, Error> {
        let i = self.index.get(epoch).ok_or(Error::Missing)?;
        let reader = &mut self.routes[i].reader;
        let active = handoff.activate(reader.protocol().clone())?;
        reader.activate(active.clone());
        Ok(active)
    }

    /// Connect a live or reopened Marshal segment. Its durable ordering
    /// commitment must match the registered epoch. Reconnecting replaces the
    /// transport handle without changing the verification keys.
    pub fn connect<S: Scheme, B: Body<H>>(
        &mut self,
        epoch: Epoch,
        mailbox: Mailbox<H, S, B>,
    ) -> Result<(), Error> {
        let i = self.index.get(epoch).ok_or(Error::Missing)?;
        let route = &mut self.routes[i];
        let protocol = route.reader.protocol();
        if protocol.opening()
            || ordering_commitment::<H>(protocol, genesis_history::<H>(protocol.genesis()))
                != mailbox.ordering
        {
            return Err(Error::Configuration);
        }
        route.source = Some(Box::new(mailbox));
        Ok(())
    }

    fn source(&self, epoch: Epoch) -> Result<&dyn Source<H::Digest>, super::Error> {
        self.index
            .get(epoch)
            .and_then(|i| self.routes[i].source.as_deref())
            .ok_or(super::Error::Rejected("no Marshal segment for epoch"))
    }

    /// Read a local certificate under its original encoding. The segment
    /// supplies the same authenticated bytes as its typed mailbox.
    pub async fn get_certificate(
        &self,
        epoch: Epoch,
        id: CertificateId<H::Digest>,
    ) -> Result<Option<Bytes>, super::Error> {
        self.source(epoch)?.certificate(id, false).await
    }

    /// Ask the owning segment to retrieve a missing certificate from its
    /// peers, using that epoch's decoder, limits and verification policy.
    pub async fn fetch_certificate(
        &self,
        epoch: Epoch,
        id: CertificateId<H::Digest>,
    ) -> Result<Bytes, super::Error> {
        self.source(epoch)?
            .certificate(id, true)
            .await?
            .ok_or(super::Error::Closed)
    }

    /// Authenticate a peer response or archived L-QC against an exact request.
    pub fn verify(
        &self,
        epoch: Epoch,
        id: CertificateId<H::Digest>,
        bytes: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<Proof<H::Digest>, Error> {
        let round = Round::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        if round.epoch() != epoch {
            return Err(Error::Proof);
        }
        let proof = self.reader(epoch)?.read(bytes, rng, strategy)?;
        if proof.id != id {
            return Err(Error::Proof);
        }
        Ok(proof)
    }

    /// Reconstruct a closing candidate from the original record.
    pub fn close(
        &self,
        bytes: Bytes,
        ancestors: &BTreeMap<BlockRef<H::Digest>, TransactionBlockHeader<H::Digest>>,
        rng: &mut R,
        strategy: &T,
    ) -> Result<Arc<Candidate<H::Digest>>, Error> {
        let round = Round::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        self.reader(round.epoch())?
            .close(bytes, ancestors, rng, strategy)
    }

    /// Resolve selection through the successor's native verifier and held candidate set.
    pub fn select(
        &self,
        bytes: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<Selected<H::Digest>, Error> {
        let round = Round::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        self.reader(round.epoch())?.select(bytes, rng, strategy)
    }

    /// Authenticate the exact L-QC referenced by a signed payment header.
    /// The application executes the returned proof's prefix and checks the
    /// full payment path above it before accepting the transaction.
    pub fn payment_reference(
        &self,
        header: &TransactionBlockHeader<H::Digest>,
        bytes: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<Proof<H::Digest>, Error> {
        let protocol = self.reader(header.epoch())?.protocol();
        let reference = header.context().reference().ok_or(Error::Proof)?;
        let cut = protocol
            .genesis()
            .tip(header.chain())
            .ok_or(Error::Configuration)?;
        if protocol.opening()
            || !protocol.payment_chain(header.chain())
            || header.height() <= cut.height()
            || (header.parent_ref().height() == cut.height() && header.parent_ref() != *cut)
        {
            return Err(Error::Proof);
        }
        self.verify(header.epoch(), reference, bytes, rng, strategy)
    }

    /// Authenticate a carried block against its original producer, then check
    /// that the active slot descends from that exact ordinary chain.
    pub fn verify_carried(
        &self,
        header: &TransactionBlockHeader<H::Digest>,
        original: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<(), Error> {
        let protocol = self.reader(header.epoch())?.protocol();
        let origin = header.context().origin().ok_or(Error::Proof)?;
        if protocol.opening()
            || protocol.payment_chain(header.chain())
            || protocol
                .parameters()
                .origins(header.chain())
                .binary_search(&origin)
                .is_err()
            || self.ordinary(original, rng, strategy)? != header.original()
        {
            return Err(Error::Proof);
        }
        Ok(())
    }

    /// Check the producer's original signature using its original epoch and slot.
    pub fn ordinary(
        &self,
        bytes: Bytes,
        rng: &mut R,
        strategy: &T,
    ) -> Result<TransactionBlockHeader<H::Digest>, Error> {
        let epoch = Epoch::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        self.reader(epoch)?.producer(bytes, rng, strategy)
    }
}

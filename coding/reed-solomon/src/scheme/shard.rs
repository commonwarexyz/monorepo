//! Shard encoding and proof verification.

use super::width;
use crate::Error;
use bytes::{BufMut, Bytes};
use commonware_codec::{Buf, BufsMut, EncodeSize, RangeCfg, Read, ReadExt, Write};
use commonware_coding::Config;
use commonware_cryptography::{Digest, Hasher};
use commonware_storage::bmt;
use commonware_utils::Widen;

/// A shard, its position in the codeword, and its Merkle inclusion proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Shard<D: Digest> {
    pub(super) data: Bytes,
    pub(super) index: u16,
    pub(super) proof: bmt::Proof<D>,
}

impl<D: Digest> Shard<D> {
    /// Reject mismatched indices, tree sizes and partial symbols before hashing.
    pub(super) fn validate(&self, config: &Config, index: u16) -> Result<(), Error> {
        if u32::from(index) >= config.total_shards() || self.index != index {
            return Err(Error::InvalidIndex(index.into()));
        }
        if self.data.is_empty() || !self.data.len().is_multiple_of(2) {
            return Err(Error::InvalidShardSize(self.data.len()));
        }
        if self.proof.leaf_count != config.total_shards() {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }

    /// Bind the cached digest to its root and configuration only after verifying inclusion.
    pub(super) fn verify<H: Hasher<Digest = D>>(
        &self,
        config: &Config,
        root: &D,
        digest: D,
    ) -> Result<CheckedShard<H>, Error> {
        self.proof
            .verify_element_inclusion::<H>(u32::from(self.index), &digest, root)
            .map_err(|_| Error::InvalidProof)?;
        Ok(CheckedShard {
            config: *config,
            root: *root,
            index: self.index,
            data: self.data.clone(),
            digest,
        })
    }
}

impl<D: Digest> Write for Shard<D> {
    fn write(&self, writer: &mut impl BufMut) {
        self.data.write(writer);
        self.index.write(writer);
        self.proof.write(writer);
    }

    fn write_bufs(&self, writer: &mut impl BufsMut) {
        self.data.write_bufs(writer);
        self.index.write(writer);
        self.proof.write_bufs(writer);
    }
}

impl<D: Digest> EncodeSize for Shard<D> {
    fn encode_size(&self) -> usize {
        self.data.encode_size() + self.index.encode_size() + self.proof.encode_size()
    }

    fn encode_inline_size(&self) -> usize {
        self.data.encode_inline_size() + self.index.encode_size() + self.proof.encode_size()
    }
}

impl<D: Digest> Read for Shard<D> {
    /// The coding configuration and maximum payload length in bytes.
    type Cfg = (Config, usize);

    fn read_cfg(
        reader: &mut impl Buf,
        (config, maximum): &Self::Cfg,
    ) -> Result<Self, commonware_codec::Error> {
        // Limit the data to the widest allowed shard and the proof to one leaf's siblings.
        let bound = width(
            (*maximum).min(Widen::widen(u32::MAX)),
            config.minimum_shards.widen(),
        );
        Ok(Self {
            data: Bytes::read_cfg(reader, &RangeCfg::new(..=bound))?,
            index: u16::read(reader)?,
            proof: bmt::Proof::read_cfg(reader, &1)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<D: Digest + for<'a> arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'_> for Shard<D> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            data: u.arbitrary::<Vec<u8>>()?.into(),
            index: u.arbitrary()?,
            proof: u.arbitrary()?,
        })
    }
}

/// A shard checked by `H` for one commitment and configuration. The cached
/// digest is valid only in that context.
pub struct CheckedShard<H: Hasher> {
    pub(super) config: Config,
    pub(super) root: H::Digest,
    pub(super) index: u16,
    pub(super) data: Bytes,
    pub(super) digest: H::Digest,
}

impl<H: Hasher> Clone for CheckedShard<H> {
    fn clone(&self) -> Self {
        Self {
            config: self.config,
            root: self.root,
            index: self.index,
            data: self.data.clone(),
            digest: self.digest,
        }
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::Shard;
    use commonware_codec::conformance::CodecConformance;
    use commonware_cryptography::sha256::Digest;

    commonware_conformance::conformance_tests! {
        CodecConformance<Shard<Digest>>,
    }
}

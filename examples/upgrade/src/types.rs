//! Blocks and the scheme types every module shares.

use crate::config::MlDsaScheme;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt as _, Write,
};
use commonware_consensus::{
    Block as ConsensusBlock, BoundedBlock, Heightable,
    marshal::{core::Mailbox, standard::Standard},
    simplex::scheme::{bls12381_multisig, either},
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Digest as _, Digestible, Hasher as _, Sha256,
    bls12381::primitives::variant::MinSig,
    certificate::{ConstantProvider, Verifier},
    ed25519, sha256,
};
use commonware_runtime::BufMut;

/// Digest of a block.
pub type Digest = sha256::Digest;

/// Name of a node. It stays the same across the upgrade, whatever key the node authenticates with.
pub type PublicKey = ed25519::PublicKey;

/// Certificate scheme of the epochs before the upgrade.
pub type Bls = bls12381_multisig::Scheme<PublicKey, MinSig>;

/// Certificate scheme of the epochs from the upgrade on.
pub type MlDsa = MlDsaScheme<PublicKey>;

/// Scheme marshal runs on. It verifies the certificates of both schemes and never signs.
pub type Scheme = either::Scheme<Bls, MlDsa>;

/// Certificate of either scheme, as marshal stores and serves it.
pub type Certificate =
    either::Certificate<<Bls as Verifier>::Certificate, <MlDsa as Verifier>::Certificate>;

/// Supplies marshal with the scheme of each epoch.
pub type Provider = either::Provider<ConstantProvider<Bls, Epoch>, ConstantProvider<MlDsa, Epoch>>;

/// Mailbox of the marshal that orders the blocks of every epoch.
pub type Marshal = Mailbox<Scheme, Standard<Block>>;

/// Block of the chain. It carries no transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Digest of the block this one extends.
    pub parent: Digest,

    /// Height of the block. Genesis is at height zero.
    pub height: Height,

    /// Time the proposer built the block, in milliseconds since the Unix epoch.
    pub timestamp: u64,
}

impl Block {
    /// Returns the block at `height` that extends `parent`.
    pub const fn new(parent: Digest, height: Height, timestamp: u64) -> Self {
        Self {
            parent,
            height,
            timestamp,
        }
    }

    /// Returns the block every chain starts from.
    pub const fn genesis() -> Self {
        Self::new(Digest::EMPTY, Height::zero(), 0)
    }
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        self.parent.write(buf);
        self.height.write(buf);
        self.timestamp.write(buf);
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.parent.encode_size() + self.height.encode_size() + self.timestamp.encode_size()
    }
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self::new(
            Digest::read(buf)?,
            Height::read(buf)?,
            u64::read(buf)?,
        ))
    }
}

impl BoundedBlock for Block {
    fn max_encode_size(_: &Self::Cfg) -> usize {
        Digest::SIZE + Height::MAX_ENCODE_SIZE + u64::SIZE
    }
}

impl Digestible for Block {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        Sha256::hash(&[
            self.parent.as_ref(),
            &self.height.get().to_be_bytes(),
            &self.timestamp.to_be_bytes(),
        ])
    }
}

impl Heightable for Block {
    fn height(&self) -> Height {
        self.height
    }
}

impl ConsensusBlock for Block {
    fn parent(&self) -> Digest {
        self.parent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};

    /// Checks that a block decodes to itself and that changing its timestamp changes its digest.
    #[test]
    fn block_roundtrip() {
        let block = Block::new(Block::genesis().digest(), Height::new(1), 42);
        let decoded = Block::decode(block.encode()).unwrap();
        assert_eq!(block, decoded);
        assert_eq!(block.encode().len(), block.encode_size());
        assert!(block.encode_size() <= Block::max_encode_size(&()));

        let later = Block::new(block.parent, block.height, 43);
        assert_ne!(block.digest(), later.digest());
    }
}

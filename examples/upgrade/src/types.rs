//! Blocks and the scheme types every module shares.

use crate::config::{FnDsaScheme, MlDsaScheme};
use commonware_codec::{
    Buf, Encode as _, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read,
    ReadExt as _, Write,
};
use commonware_coding::ReedSolomon;
use commonware_consensus::{
    Block as ConsensusBlock, BoundedBlock, CertifiableBlock, Heightable,
    marshal::{
        coding::{
            Coding,
            types::{CodedBlock, coding_config_for_participants},
        },
        core::Mailbox,
        standard::Standard,
    },
    simplex::{scheme::bls12381_multisig, types::Context},
    types::{Epoch, Height, Round, View, coding::Commitment},
};
use commonware_cryptography::{
    Digest as _, Digested, Digestible, Hasher as _, Sha256, bls12381::primitives::variant::MinSig,
    certificate::ConstantProvider, ed25519, sha256,
};
use commonware_parallel::Sequential;
use commonware_runtime::BufMut;
use std::sync::Arc;

/// Digest of a block.
pub type Digest = sha256::Digest;

/// Name of a node. It stays the same across every era, whatever key the node authenticates with.
pub type PublicKey = ed25519::PublicKey;

/// Classical certificate scheme (BLS12-381 multisig).
pub type Bls = bls12381_multisig::Scheme<PublicKey, MinSig>;

/// Post-quantum ML-DSA-65 certificate scheme.
pub type MlDsa = MlDsaScheme<PublicKey>;

/// Post-quantum FN-DSA-512 certificate scheme.
pub type FnDsa = FnDsaScheme<PublicKey>;

/// Flat static-dispatch multi-era verifier generated over all three schemes.
pub mod indexed_scheme {
    use super::{Bls, Epoch, FnDsa, MlDsa};
    use commonware_cryptography::impl_certificate_indexed;

    impl_certificate_indexed!(
        Epoch;
        Classical => Bls,
        MlDsa => MlDsa,
        FnDsa => FnDsa,
    );
}

/// Active cryptographic era of an epoch.
///
/// ```text
///                   Classical                  MlDsa                            FnDsa
///   handshake       SAKE V0, X25519, Ed25519   SAKE V2(0), ML-KEM-768, ML-DSA   SAKE V2(1), ML-KEM-768, FN-DSA
///   records         CUPS V0                    CUPS V1                          CUPS V1
///   certificates    BLS12-381 multisig         ML-DSA-65                        FN-DSA-512
/// ```
pub use indexed_scheme::{Certificate, Kind as Era, Scheme};

impl Era {
    /// All eras supported by this example.
    pub const ALL: [Self; 3] = [Self::Classical, Self::MlDsa, Self::FnDsa];

    /// Encodes this era as a byte for durable storage.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Classical => 0,
            Self::MlDsa => 1,
            Self::FnDsa => 2,
        }
    }

    /// Decodes an era from its stored byte representation.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Classical),
            1 => Some(Self::MlDsa),
            2 => Some(Self::FnDsa),
            _ => None,
        }
    }
}

/// Active marshal block dissemination variant of an epoch.
///
/// ```text
///                   Standard              Coding
///   broadcast       buffered full blocks  erasure-coded shards (Reed-Solomon)
///   payload         32-byte block digest  100-byte coding commitment
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dissemination {
    /// Full-block dissemination via `marshal::standard`.
    Standard,
    /// Erasure-coded shard dissemination via `marshal::coding`.
    Coding,
}

impl Dissemination {
    /// Both dissemination modes supported by this example.
    pub const ALL: [Self; 2] = [Self::Standard, Self::Coding];

    /// Encodes this mode as a byte for durable storage.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Standard => 0,
            Self::Coding => 1,
        }
    }

    /// Decodes a mode from its stored byte representation.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Standard),
            1 => Some(Self::Coding),
            _ => None,
        }
    }
}

/// Supplies marshal with the scheme of each epoch.
pub type Provider = indexed_scheme::Provider<
    ConstantProvider<Bls, Epoch>,
    ConstantProvider<MlDsa, Epoch>,
    ConstantProvider<FnDsa, Epoch>,
>;

/// Erasure coding scheme used by `marshal::coding` epochs.
pub type CodingScheme = ReedSolomon<Sha256>;

/// Consensus commitment of an erasure-coded block.
pub type CodingCommitment = Commitment<CodingBlock, CodingScheme, Sha256>;

/// Consensus context embedded in a [CodingBlock].
pub type CodingContext = Context<CodingCommitment, PublicKey>;

/// Marshal variant for erasure-coded epochs.
pub type CodingVariant = Coding<CodingBlock, CodingScheme, Sha256, PublicKey>;

/// Erasure-coded block handled by `marshal::coding`.
pub type EncodedCodingBlock = CodedBlock<CodingBlock, CodingScheme, Sha256>;

/// Mailbox of the standard marshal.
pub type StandardMarshal = Mailbox<Scheme, Standard<Block>>;

/// Mailbox of the coding marshal.
pub type CodingMarshal = Mailbox<Scheme, CodingVariant>;

/// Block of a `marshal::standard` epoch. It carries no transactions.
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

/// Block of a `marshal::coding` epoch. It embeds its consensus context for certification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodingBlock {
    /// Consensus context embedded for coding certification.
    pub context: CodingContext,

    /// Digest of the block this one extends.
    pub parent: Digest,

    /// Height of the block.
    pub height: Height,

    /// Time the proposer built the block, in milliseconds since the Unix epoch.
    pub timestamp: u64,
}

impl CodingBlock {
    /// Returns the coding block at `height` that extends `parent` in `context`.
    pub const fn new(
        context: CodingContext,
        parent: Digest,
        height: Height,
        timestamp: u64,
    ) -> Self {
        Self {
            context,
            parent,
            height,
            timestamp,
        }
    }

    /// Returns a deterministic local anchor block for `marshal::coding` at `height`, committing
    /// to the finalized boundary `parent` digest and preserving `timestamp`.
    pub async fn encode_anchor(
        parent: Digest,
        height: Height,
        timestamp: u64,
        leader: PublicKey,
        participants: u16,
    ) -> Arc<EncodedCodingBlock> {
        let coding_config = coding_config_for_participants(participants);
        let empty_commitment =
            CodingCommitment::from((Digest::EMPTY, Digest::EMPTY, Digest::EMPTY, coding_config));
        let context = CodingContext {
            round: Round::zero(),
            leader,
            parent: (View::zero(), empty_commitment),
        };
        let block = Self::new(context, parent, height, timestamp);
        let digested = Digested::compute(block, &Sequential).await;
        Arc::new(EncodedCodingBlock::encode(digested, coding_config, &Sequential).await)
    }
}

impl Write for CodingBlock {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
        self.height.write(buf);
        self.timestamp.write(buf);
    }
}

impl EncodeSize for CodingBlock {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + self.timestamp.encode_size()
    }
}

impl Read for CodingBlock {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self::new(
            CodingContext::read(buf)?,
            Digest::read(buf)?,
            Height::read(buf)?,
            u64::read(buf)?,
        ))
    }
}

impl BoundedBlock for CodingBlock {
    fn max_encode_size(_: &Self::Cfg) -> usize {
        Epoch::MAX_ENCODE_SIZE
            + View::MAX_ENCODE_SIZE
            + PublicKey::SIZE
            + View::MAX_ENCODE_SIZE
            + CodingCommitment::SIZE
            + Digest::SIZE
            + Height::MAX_ENCODE_SIZE
            + u64::SIZE
    }
}

impl Digestible for CodingBlock {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        let context = self.context.encode();
        Sha256::hash(&[
            context.as_ref(),
            self.parent.as_ref(),
            &self.height.get().to_be_bytes(),
            &self.timestamp.to_be_bytes(),
        ])
    }
}

impl Heightable for CodingBlock {
    fn height(&self) -> Height {
        self.height
    }
}

impl ConsensusBlock for CodingBlock {
    fn parent(&self) -> Digest {
        self.parent
    }
}

impl CertifiableBlock for CodingBlock {
    type Context = CodingContext;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::DecodeExt as _;
    use commonware_cryptography::Signer as _;
    use commonware_runtime::{Runner as _, deterministic};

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

    /// Checks that a coding block decodes to itself within its declared size bound.
    #[test]
    fn coding_block_roundtrip() {
        deterministic::Runner::default().start(|_| async move {
            let leader = ed25519::PrivateKey::from_seed(0).public_key();
            let anchor = CodingBlock::encode_anchor(
                Block::genesis().digest(),
                Height::new(4),
                100,
                leader,
                4,
            )
            .await;
            let block = anchor.inner().clone();
            let decoded = CodingBlock::decode(block.encode()).unwrap();
            assert_eq!(block, decoded);
            assert_eq!(block.encode().len(), block.encode_size());
            assert!(block.encode_size() <= CodingBlock::max_encode_size(&()));
        });
    }
}

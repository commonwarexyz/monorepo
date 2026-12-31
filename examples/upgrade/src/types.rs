//! Blocks and the scheme types every module shares.

use crate::config::{FnDsaScheme, MlDsaScheme};
use commonware_codec::{
    Buf, Encode as _, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read,
    ReadExt as _, Write,
};
use commonware_coding::ReedSolomon;
use commonware_consensus::{
    Block as ConsensusBlock, BoundedBlock, CertifiableBlock, Heightable,
    simplex::{
        marshal::{
            coding::{
                Coding,
                types::{CodedBlock, coding_config_for_participants},
            },
            core::Mailbox,
            standard::Standard,
        },
        scheme::bls12381_multisig,
        types::Context,
    },
    types::{Epoch, Height, Round, View, coding::Commitment},
};
use commonware_cryptography::{
    Blake3, Digest as _, Digested, Digestible, Hasher as _, Sha256, blake3,
    bls12381::primitives::variant::MinSig, certificate::ConstantProvider, ed25519, sha256,
};
use commonware_parallel::Sequential;
use commonware_runtime::BufMut;
use std::sync::Arc;

/// Digest of a block of a `marshal::standard` epoch, a SHA-256 hash.
pub type Digest = sha256::Digest;

/// Digest of a block of a `marshal::coding` epoch, a BLAKE3 hash.
///
/// The hash of a block changes with the marshal:
///
/// ```text
///   epochs    0 .. A-1             A ..
///   block     Block                CodingBlock
///   digest    Digest (SHA-256)     CodingDigest (BLAKE3)
///   parent    SHA-256 of a Block   BLAKE3 of a CodingBlock. The anchor at A carries the
///                                  SHA-256 digest of the last Block
/// ```
pub type CodingDigest = blake3::Digest;

/// Name of a node. It stays the same across every era, whatever key the node authenticates with.
pub type PublicKey = ed25519::PublicKey;

/// Classical certificate scheme (BLS12-381 multisig).
pub type Bls = bls12381_multisig::Scheme<PublicKey, MinSig>;

/// Post-quantum ML-DSA-65 certificate scheme.
pub type MlDsa = MlDsaScheme<PublicKey>;

/// Post-quantum FN-DSA-512 certificate scheme.
pub type FnDsa = FnDsaScheme<PublicKey>;

/// Flat static-dispatch verifier generated over the committee of every era.
///
/// `FnDsa` and `Rekeyed` are one scheme type over two sets of keys. Their certificates encode
/// alike, so only the epoch tells them apart.
///
/// # Separate verifiers at the handoff
///
/// The BLS multisignature verifier in this example knows the committee. If Standard
/// used only a threshold BLS group key, a shared verifier type could no longer implement
/// `Roster`, even for later epochs. Coding needs the roster to check the shard counts.
///
/// Give each marshal its own indexed type. Coding starts from a local anchor, so its
/// index needs only the committees from epoch `A` onward.
///
/// ```text
///   Standard (before A)                Coding (from A)
///   threshold BLS group key            ML-DSA, FN-DSA, rekeyed FN-DSA
///   last processed block --derive-->   Start::Anchor
/// ```
///
/// Standard takes the peer name type explicitly. Coding gets it from the roster.
///
/// ```
/// use commonware_consensus::simplex::marshal::{core::Mailbox, standard::Standard};
/// use commonware_consensus::{simplex::scheme::bls12381_threshold, types::Epoch};
/// use commonware_cryptography::{
///     bls12381::primitives::variant::MinSig, impl_certificate_indexed,
/// };
/// use commonware_upgrade::types::{Block, CodingVariant, FnDsa, MlDsa, PublicKey};
///
/// mod before {
///     use super::*;
///
///     impl_certificate_indexed!(
///         Epoch;
///         Threshold => bls12381_threshold::standard::CertificateVerifier<MinSig>,
///     );
///
///     impl<D: commonware_cryptography::Digest>
///         commonware_consensus::simplex::scheme::CertificateVerifier<D> for Verifier
///     {
///         #[commonware_macros::stability(ALPHA)]
///         const TRANSFER: commonware_consensus::simplex::scheme::Transfer =
///             commonware_consensus::simplex::scheme::Transfer::All;
///     }
/// }
///
/// mod after {
///     use super::*;
///
///     impl_certificate_indexed!(
///         Epoch;
///         MlDsa => MlDsa,
///         FnDsa => FnDsa,
///         Rekeyed => FnDsa,
///     );
///
///     impl<D: commonware_cryptography::Digest>
///         commonware_consensus::simplex::scheme::CertificateVerifier<D> for Verifier
///     {
///         #[commonware_macros::stability(ALPHA)]
///         const TRANSFER: commonware_consensus::simplex::scheme::Transfer =
///             commonware_consensus::simplex::scheme::Transfer::All;
///     }
/// }
///
/// type StandardMarshal = Mailbox<before::Verifier, Standard<Block>, PublicKey>;
/// type CodingMarshal = Mailbox<after::Verifier, CodingVariant>;
/// # use commonware_consensus::simplex::{marshal::core::CheckPayload, scheme::CertificateVerifier};
/// # fn check<S, V>(_: &Mailbox<S, V, PublicKey>)
/// # where
/// #     S: CertificateVerifier<V::Commitment>,
/// #     V: CheckPayload<S>,
/// # {}
/// # fn main() {
/// #     let _: fn(&StandardMarshal) = check;
/// #     let _: fn(&CodingMarshal) = check;
/// # }
/// ```
pub mod committees {
    use super::{Bls, Epoch, FnDsa, MlDsa};
    use crate::wots;
    use commonware_cryptography::impl_certificate_indexed;

    impl_certificate_indexed!(
        Epoch;
        Classical => Bls,
        MlDsa => MlDsa,
        FnDsa => FnDsa,
        Rekeyed => FnDsa,
        WotsC => wots::Scheme,
    );

    impl<D: commonware_cryptography::Digest>
        commonware_consensus::simplex::scheme::CertificateVerifier<D> for Verifier
    {
        #[commonware_macros::stability(ALPHA)]
        const TRANSFER: commonware_consensus::simplex::scheme::Transfer =
            commonware_consensus::simplex::scheme::Transfer::All;
    }
}

/// Who signs the certificates of an epoch: a certificate scheme over one set of validator keys.
///
/// ```text
///   committee   scheme               keys of the validators
///   Classical   BLS12-381 multisig   BLS12-381
///   MlDsa       ML-DSA-65            ML-DSA-65
///   FnDsa       FN-DSA-512           first FN-DSA-512 keys
///   Rekeyed     FN-DSA-512           second FN-DSA-512 keys
///   WotsC       WOTS+C               per-epoch roots and SLH-DSA fallback keys
/// ```
///
/// The epoch of a certificate selects its committee ([Era::committee]). The bytes of the
/// certificate never do: an `FnDsa` and a `Rekeyed` certificate decode alike, and each verifies
/// only under the keys of its own committee.
pub use committees::{Certificate, Kind as Committee, Verifier};

/// Cryptography of an epoch.
///
/// ```text
///                   Classical    MlDsa        FnDsa        Rekeyed      MlKem1024    WotsC
///   handshake       SAKE V0      SAKE V2 (0)  SAKE V2 (1)  SAKE V2 (1)  SAKE V2 (2)  SAKE V2 (3)
///   key exchange    X25519       ML-KEM-768   ML-KEM-768   ML-KEM-768   ML-KEM-1024  WOTS+C keys
///   handshake key   Ed25519      ML-DSA-65    FN-DSA-512   FN-DSA-512'  FN-DSA-512'  SLH-DSA
///   records         CUPS V0      CUPS V1      CUPS V1      CUPS V1      CUPS V1      SIPS
///   certificates    BLS12-381    ML-DSA-65    FN-DSA-512   FN-DSA-512'  FN-DSA-512'  WOTS+C
///   committee       Classical    MlDsa        FnDsa        Rekeyed      Rekeyed      WotsC
///   dissemination   Standard     Coding       Coding       Coding       Coding       Coding
/// ```
///
/// `FN-DSA-512'` is the second FN-DSA-512 key of each node. `Rekeyed` changes the keys and keeps
/// the handshake of `FnDsa`. `MlKem1024` changes the handshake and keeps the keys of `Rekeyed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Era {
    /// Ed25519 handshakes over X25519 and BLS12-381 certificates.
    Classical,
    /// ML-DSA-65 handshakes over ML-KEM-768 and ML-DSA-65 certificates.
    MlDsa,
    /// FN-DSA-512 handshakes over ML-KEM-768 and FN-DSA-512 certificates.
    FnDsa,
    /// The handshake and certificate scheme of [Self::FnDsa] under a new key of every node.
    Rekeyed,
    /// The keys and certificates of [Self::Rekeyed] with handshakes over ML-KEM-1024.
    MlKem1024,
    /// SLH-DSA identities and WOTS+C for records and consensus votes.
    WotsC,
}

impl Era {
    /// Every era, in the order the network runs them.
    pub const ALL: [Self; 6] = [
        Self::Classical,
        Self::MlDsa,
        Self::FnDsa,
        Self::Rekeyed,
        Self::MlKem1024,
        Self::WotsC,
    ];

    /// Returns the era that follows this one, or `None` for the last.
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::Classical => Some(Self::MlDsa),
            Self::MlDsa => Some(Self::FnDsa),
            Self::FnDsa => Some(Self::Rekeyed),
            Self::Rekeyed => Some(Self::MlKem1024),
            Self::MlKem1024 => Some(Self::WotsC),
            Self::WotsC => None,
        }
    }

    /// Returns the committee that signs the certificates of this era.
    pub const fn committee(self) -> Committee {
        match self {
            Self::Classical => Committee::Classical,
            Self::MlDsa => Committee::MlDsa,
            Self::FnDsa => Committee::FnDsa,
            Self::Rekeyed | Self::MlKem1024 => Committee::Rekeyed,
            Self::WotsC => Committee::WotsC,
        }
    }

    /// Returns the marshal dissemination mode of this era.
    pub const fn dissemination(self) -> Dissemination {
        match self {
            Self::Classical => Dissemination::Standard,
            Self::MlDsa | Self::FnDsa | Self::Rekeyed | Self::MlKem1024 | Self::WotsC => {
                Dissemination::Coding
            }
        }
    }

    /// Encodes this era as a byte for durable storage.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Classical => 0,
            Self::MlDsa => 1,
            Self::FnDsa => 2,
            Self::Rekeyed => 3,
            Self::MlKem1024 => 4,
            Self::WotsC => 5,
        }
    }

    /// Decodes an era from its stored byte representation.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Classical),
            1 => Some(Self::MlDsa),
            2 => Some(Self::FnDsa),
            3 => Some(Self::Rekeyed),
            4 => Some(Self::MlKem1024),
            5 => Some(Self::WotsC),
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

/// The schedule selects one verifier per epoch. Only WOTS+C needs fresh roots each epoch.
pub type Provider = committees::Provider<
    ConstantProvider<Bls, Epoch>,
    ConstantProvider<MlDsa, Epoch>,
    ConstantProvider<FnDsa, Epoch>,
    ConstantProvider<FnDsa, Epoch>,
    crate::wots::Committees,
>;

/// Erasure coding scheme used by `marshal::coding` epochs.
pub type CodingScheme = ReedSolomon<Blake3>;

/// Consensus commitment of an erasure-coded block.
pub type CodingCommitment = Commitment<CodingBlock, CodingScheme, Blake3>;

/// Consensus context embedded in a [CodingBlock].
pub type CodingContext = Context<CodingCommitment, PublicKey>;

/// Marshal variant for erasure-coded epochs.
pub type CodingVariant = Coding<CodingBlock, CodingScheme, Blake3, PublicKey>;

/// Erasure-coded block handled by `marshal::coding`.
pub type EncodedCodingBlock = CodedBlock<CodingBlock, CodingScheme, Blake3>;

/// Mailbox of the standard marshal.
pub type StandardMarshal = Mailbox<Verifier, Standard<Block>>;

/// Mailbox of the coding marshal.
pub type CodingMarshal = Mailbox<Verifier, CodingVariant>;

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
    pub parent: CodingDigest,

    /// Height of the block.
    pub height: Height,

    /// Time the proposer built the block, in milliseconds since the Unix epoch.
    pub timestamp: u64,
}

impl CodingBlock {
    /// Returns the coding block at `height` that extends `parent` in `context`.
    pub const fn new(
        context: CodingContext,
        parent: CodingDigest,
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
    ///
    /// The anchor carries the SHA-256 digest of the last standard block before epoch `A`
    /// as its parent.
    pub async fn encode_anchor(
        parent: Digest,
        height: Height,
        timestamp: u64,
        leader: PublicKey,
        participants: u16,
    ) -> Arc<EncodedCodingBlock> {
        let coding_config = coding_config_for_participants(participants);
        let empty_commitment = CodingCommitment::from((
            CodingDigest::EMPTY,
            CodingDigest::EMPTY,
            CodingDigest::EMPTY,
            coding_config,
        ));
        let context = CodingContext {
            round: Round::zero(),
            leader,
            parent: (View::zero(), empty_commitment),
        };
        let block = Self::new(context, blake3::Digest(parent.0), height, timestamp);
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
            CodingDigest::read(buf)?,
            Height::read(buf)?,
            u64::read(buf)?,
        ))
    }
}

impl BoundedBlock for CodingBlock {
    fn max_encode_size(_: &Self::Cfg) -> usize {
        CodingContext::MAX_ENCODE_SIZE + CodingDigest::SIZE + Height::MAX_ENCODE_SIZE + u64::SIZE
    }
}

impl Digestible for CodingBlock {
    type Digest = CodingDigest;

    fn digest(&self) -> CodingDigest {
        let context = self.context.encode();
        Blake3::hash(&[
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
    fn parent(&self) -> CodingDigest {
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

    /// Checks that every era decodes from its stored byte, that the eras follow each other in
    /// order, and that only the key change starts a new FN-DSA committee.
    #[test]
    fn eras_follow_each_other() {
        for (index, era) in Era::ALL.into_iter().enumerate() {
            assert_eq!(Era::from_u8(era.to_u8()), Some(era));
            assert_eq!(era.next(), Era::ALL.get(index + 1).copied());
        }
        assert_eq!(Era::from_u8(Era::ALL.len() as u8), None);
        assert_eq!(
            Era::ALL.map(Era::committee),
            [
                Committee::Classical,
                Committee::MlDsa,
                Committee::FnDsa,
                Committee::Rekeyed,
                Committee::Rekeyed,
                Committee::WotsC,
            ]
        );
        assert_eq!(
            Era::ALL.map(Era::dissemination),
            [
                Dissemination::Standard,
                Dissemination::Coding,
                Dissemination::Coding,
                Dissemination::Coding,
                Dissemination::Coding,
                Dissemination::Coding,
            ]
        );
    }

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

            // A block whose variable-width fields hold their largest values fills the bound.
            let context = CodingContext {
                round: Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
                leader: block.context.leader.clone(),
                parent: (View::new(u64::MAX), block.context.parent.1),
            };
            let widest = CodingBlock::new(
                context,
                block.parent,
                Height::new(u64::MAX),
                block.timestamp,
            );
            assert_eq!(widest.encode().len(), CodingBlock::max_encode_size(&()));
        });
    }
}

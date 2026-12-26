//! Scalar identifiers used by Multimmit.

use super::bounds::{MAX_U64_VARINT_SIZE, checked_sum};
use crate::{Heightable, multimmit::scheme::Scheme, types::Height};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode, EncodeSize, Error, FixedSize, Read, ReadExt, Write, varint::UInt,
};
use commonware_cryptography::{Digest, Hasher, certificate};
use core::fmt::{self, Display, Formatter};

/// An ordinary signature and its signer, carried alone or as an input to a bundle.
pub type Attestation<S> = certificate::Attestation<<S as Scheme>::Ordinary>;

/// An attributed data-availability signature.
pub type DaAttestation<S> = certificate::Attestation<<S as Scheme>::Da>;

/// An attributed nullification signature.
pub type NullifyAttestation<S> = certificate::Attestation<<S as Scheme>::Nullify>;

/// Implements `Display` and the varint codec for an integer newtype.
macro_rules! impl_numeric_codec {
    ($type:ty, $integer:ty) => {
        impl Display for $type {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
                Display::fmt(&self.0, formatter)
            }
        }

        impl Read for $type {
            type Cfg = ();

            fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, Error> {
                let value: $integer = UInt::read(buf)?.into();
                Ok(Self(value))
            }
        }

        impl Write for $type {
            fn write(&self, buf: &mut impl BufMut) {
                UInt(self.0).write(buf);
            }
        }

        impl EncodeSize for $type {
            fn encode_size(&self) -> usize {
                UInt(self.0).encode_size()
            }
        }
    };
}

/// Identifies one producer chain within an epoch.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChainId(u32);

impl ChainId {
    /// Creates a chain identifier from its zero-based index.
    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    /// Returns the zero-based chain index.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Returns the zero-based chain index as a slice index.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl_numeric_codec!(ChainId, u32);

/// The first entry of a per-chain sequence that does not name its own chain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct MisplacedChain {
    /// Position of the entry in the sequence.
    pub(crate) index: usize,
    /// Chain the entry names.
    pub(crate) actual: ChainId,
}

/// Checks that the entry at position `i` names chain `i`.
pub(crate) fn ensure_canonical_chains(
    chains: impl IntoIterator<Item = ChainId>,
) -> Result<(), MisplacedChain> {
    for (index, actual) in chains.into_iter().enumerate() {
        if u32::try_from(index).map(ChainId::new) != Ok(actual) {
            return Err(MisplacedChain { index, actual });
        }
    }
    Ok(())
}

/// Encodes `value` into a stack buffer (for small payloads) or a reusable scratch buffer and
/// passes the canonical bytes to `f`.
pub(crate) fn with_encoded_bytes<T: Encode, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> R {
    const STACK_LIMIT: usize = 256;
    let size = value.encode_size();
    if size <= STACK_LIMIT {
        let mut stack = [0u8; STACK_LIMIT];
        let mut slice = &mut stack[..size];
        value.write(&mut slice);
        debug_assert!(slice.is_empty());
        return f(&stack[..size]);
    }
    let mut f = Some(f);
    #[cfg(not(target_arch = "wasm32"))]
    {
        use core::cell::RefCell;
        const MAX_RETAINED_SCRATCH: usize = 256 * 1024;
        std::thread_local! {
            static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        let result = SCRATCH.with(|cell| {
            let Ok(mut buf) = cell.try_borrow_mut() else {
                return None;
            };
            buf.clear();
            buf.reserve(size);
            value.write(&mut *buf);
            debug_assert_eq!(buf.len(), size);
            let out = f.take().expect("closure called once")(&buf);
            if buf.capacity() > MAX_RETAINED_SCRATCH {
                *buf = Vec::new();
            }
            Some(out)
        });
        if let Some(out) = result {
            return out;
        }
    }
    let mut buf = Vec::with_capacity(size);
    value.write(&mut buf);
    debug_assert_eq!(buf.len(), size);
    f.take().expect("closure called once")(&buf)
}

/// Returns the digest of `value`'s canonical encoding.
pub(crate) fn canonical_digest<H: Hasher>(value: &impl Encode) -> H::Digest {
    with_encoded_bytes(value, |bytes| H::hash(&[bytes]))
}

/// Identifies a coordinate within one chain proposal.
///
/// The protocol object that carries the position validates its proposal-relative bounds.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Position(u32);

impl Position {
    /// Creates a proposal coordinate.
    pub const fn new(position: u32) -> Self {
        Self(position)
    }

    /// Returns the underlying coordinate.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl_numeric_codec!(Position, u32);

/// Identifies a canonical V-QC or L-QC by the identifier of the certificate as an [`Artifact`].
///
/// [`Artifact`]: super::Artifact
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct CertificateId<D: Digest>(D);

impl<D: Digest> CertificateId<D> {
    /// Creates an identifier from its canonical digest.
    pub const fn new(digest: D) -> Self {
        Self(digest)
    }

    /// Returns the canonical digest.
    pub const fn get(self) -> D {
        self.0
    }
}

impl<D: Digest> Read for CertificateId<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self(D::read(buf)?))
    }
}

impl<D: Digest> Write for CertificateId<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl<D: Digest> FixedSize for CertificateId<D> {
    const SIZE: usize = D::SIZE;
}

/// Refers to one producer block without carrying its application body.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct BlockRef<D: Digest> {
    chain: ChainId,
    height: Height,
    digest: D,
}

impl<D: Digest> BlockRef<D> {
    /// Creates a block reference.
    pub const fn new(chain: ChainId, height: Height, digest: D) -> Self {
        Self {
            chain,
            height,
            digest,
        }
    }

    /// Returns the block's producer chain.
    pub const fn chain(&self) -> ChainId {
        self.chain
    }

    /// Returns the block's chain-local height.
    pub const fn height(&self) -> Height {
        self.height
    }

    /// Returns the canonical producer-header digest.
    pub const fn digest(&self) -> D {
        self.digest
    }

    /// Returns the largest encoding of a block reference.
    pub(super) fn max_encode_size() -> Option<usize> {
        checked_sum(&[5, MAX_U64_VARINT_SIZE, D::SIZE])
    }
}

impl<D: Digest> Heightable for BlockRef<D> {
    fn height(&self) -> Height {
        self.height
    }
}

impl<D: Digest> Read for BlockRef<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self {
            chain: ChainId::read(buf)?,
            height: Height::read(buf)?,
            digest: D::read(buf)?,
        })
    }
}

impl<D: Digest> Write for BlockRef<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.chain.write(buf);
        self.height.write(buf);
        self.digest.write(buf);
    }
}

impl<D: Digest> EncodeSize for BlockRef<D> {
    fn encode_size(&self) -> usize {
        self.chain.encode_size() + self.height.encode_size() + self.digest.encode_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_cryptography::{Hasher, Sha256, sha256::Digest as Sha256Digest};

    #[test]
    fn numeric_codecs_round_trip_boundaries() {
        for value in [0, 1, 127, 128, u32::MAX] {
            let chain = ChainId::new(value);
            assert_eq!(ChainId::decode(chain.encode()).unwrap(), chain);

            let position = Position::new(value);
            assert_eq!(Position::decode(position.encode()).unwrap(), position);
        }
    }

    #[test]
    fn canonical_chains_name_their_own_index() {
        assert_eq!(ensure_canonical_chains([]), Ok(()));
        assert_eq!(ensure_canonical_chains((0..3).map(ChainId::new)), Ok(()));
        assert_eq!(
            ensure_canonical_chains([0, 2, 1].map(ChainId::new)),
            Err(MisplacedChain {
                index: 1,
                actual: ChainId::new(2),
            })
        );
        assert_eq!(
            ensure_canonical_chains([ChainId::new(1)]),
            Err(MisplacedChain {
                index: 0,
                actual: ChainId::new(1),
            })
        );
    }

    #[test]
    fn canonical_digest_hashes_the_encoding() {
        let block = BlockRef::new(ChainId::new(7), Height::new(11), Sha256::hash(&[b"block"]));
        assert_eq!(
            canonical_digest::<Sha256>(&block),
            Sha256::hash(&[block.encode().as_ref()])
        );
    }

    #[test]
    fn numeric_codecs_reject_non_canonical_varints() {
        assert!(ChainId::decode(Copying(&[0x80, 0x00])).is_err());
        assert!(Position::decode(Copying(&[0xff, 0x00])).is_err());
    }

    #[test]
    fn certificate_and_block_reference_round_trip() {
        let certificate = CertificateId::new(Sha256::hash(&[b"certificate"]));
        assert_eq!(
            CertificateId::decode(certificate.encode()).unwrap(),
            certificate
        );
        assert_eq!(
            certificate.encode_size(),
            <CertificateId<Sha256Digest> as FixedSize>::SIZE
        );

        let block = BlockRef::new(ChainId::new(7), Height::new(11), Sha256::hash(&[b"block"]));
        assert_eq!(BlockRef::decode(block.encode()).unwrap(), block);
        assert_eq!(block.chain(), ChainId::new(7));
        assert_eq!(block.height(), Height::new(11));
    }
}

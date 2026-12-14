//! Types used in [aggregation](super).

use crate::{
    Heightable,
    aggregation::scheme,
    types::{Epoch, Height},
};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, MaxEncodeSize, Read, ReadExt, Write,
};
use commonware_cryptography::{
    Digest,
    certificate::{
        AssemblyError, Attestation, Namespace as CertificateNamespace, Scheme, Subject, Verifier,
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{iter::NonEmpty, union};
use rand_core::CryptoRng;

/// Separates checkpoint votes from other uses of the same signing key.
const ACK_SUFFIX: &[u8] = b"_AGG_ACK";

/// Signing namespace for checkpoint votes.
#[derive(Clone, Debug)]
pub struct Namespace(Vec<u8>);

impl CertificateNamespace for Namespace {
    fn derive(namespace: &[u8]) -> Self {
        Self(union(namespace, ACK_SUFFIX))
    }
}

/// Validators sign the epoch, checkpoint index, and digest together.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Item<D: Digest> {
    /// Epoch whose scheme signs this item
    pub epoch: Epoch,
    /// Checkpoint index in the aggregated sequence
    pub height: Height,
    /// Cryptographic digest of the data being aggregated
    pub digest: D,
}

impl<D: Digest> Heightable for Item<D> {
    fn height(&self) -> Height {
        self.height
    }
}

impl<D: Digest> Write for Item<D> {
    fn write(&self, writer: &mut impl BufMut) {
        self.epoch.write(writer);
        self.height.write(writer);
        self.digest.write(writer);
    }
}

impl<D: Digest> Read for Item<D> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let epoch = Epoch::read(reader)?;
        let height = Height::read(reader)?;
        let digest = D::read(reader)?;
        Ok(Self {
            epoch,
            height,
            digest,
        })
    }
}

impl<D: Digest> EncodeSize for Item<D> {
    fn encode_size(&self) -> usize {
        self.epoch.encode_size() + self.height.encode_size() + self.digest.encode_size()
    }
}

impl<D: Digest> MaxEncodeSize for Item<D> {
    const MAX_ENCODE_SIZE: usize = Epoch::MAX_ENCODE_SIZE + Height::MAX_ENCODE_SIZE + D::SIZE;
}

/// The signed message is the encoded item, including its epoch.
impl<D: Digest> Subject for &Item<D> {
    type Namespace = Namespace;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        &derived.0
    }

    fn message(&self) -> Bytes {
        self.encode()
    }
}

#[cfg(feature = "arbitrary")]
impl<D: Digest> arbitrary::Arbitrary<'_> for Item<D>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let epoch = u.arbitrary::<Epoch>()?;
        let height = u.arbitrary::<Height>()?;
        let digest = u.arbitrary::<D>()?;
        Ok(Self {
            epoch,
            height,
            digest,
        })
    }
}

/// A validator's signed vote for one item.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ack<S: Scheme, D: Digest> {
    /// The item being acknowledged
    pub item: Item<D>,
    /// Scheme-specific attestation material
    pub attestation: Attestation<S>,
}

impl<S: Scheme, D: Digest> Ack<S, D> {
    /// Verifies the attestation on this acknowledgment.
    ///
    /// Returns `true` if the attestation is valid for the given namespace and public key.
    /// Domain separation is automatically applied to prevent signature reuse.
    pub fn verify<R>(&self, rng: &mut R, scheme: &S, strategy: &impl Strategy) -> bool
    where
        R: CryptoRng,
        S: scheme::Scheme<D>,
    {
        scheme.verify_attestation::<_, D>(rng, &self.item, &self.attestation, strategy)
    }

    /// Creates a new acknowledgment by signing an item with a validator's key.
    ///
    /// The signature uses domain separation to prevent cross-protocol attacks.
    ///
    /// # Determinism
    ///
    /// Signatures produced by this function are deterministic and safe for consensus.
    pub fn sign(scheme: &S, item: Item<D>) -> Option<Self>
    where
        S: scheme::Scheme<D>,
    {
        let attestation = scheme.sign::<D>(&item)?;
        Some(Self { item, attestation })
    }
}

impl<S: Scheme, D: Digest> Write for Ack<S, D> {
    fn write(&self, writer: &mut impl BufMut) {
        self.item.write(writer);
        self.attestation.write(writer);
    }
}

impl<S: Scheme, D: Digest> Read for Ack<S, D> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let item = Item::read(reader)?;
        let attestation = Attestation::read(reader)?;
        Ok(Self { item, attestation })
    }
}

impl<S: Scheme, D: Digest> EncodeSize for Ack<S, D> {
    fn encode_size(&self) -> usize {
        self.item.encode_size() + self.attestation.encode_size()
    }
}

impl<S: Scheme, D: Digest> MaxEncodeSize for Ack<S, D> {
    const MAX_ENCODE_SIZE: usize = Item::<D>::MAX_ENCODE_SIZE + Attestation::<S>::MAX_ENCODE_SIZE;
}

#[cfg(feature = "arbitrary")]
impl<S: Scheme, D: Digest> arbitrary::Arbitrary<'_> for Ack<S, D>
where
    S::Signature: for<'a> arbitrary::Arbitrary<'a>,
    D: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let item = u.arbitrary::<Item<D>>()?;
        let attestation = Attestation::arbitrary(u)?;
        Ok(Self { item, attestation })
    }
}

/// A recovered certificate for some [Item].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate<S: Verifier, D: Digest> {
    /// The item that was recovered.
    pub item: Item<D>,
    /// The recovered certificate.
    pub certificate: S::Certificate,
}

impl<S: Verifier, D: Digest> Certificate<S, D> {
    /// Recovers a certificate for the first item represented by `acks`.
    ///
    /// The caller must verify each acknowledgment and supply distinct signers.
    /// Votes for other items are ignored.
    pub fn from_acks<'a, I>(
        scheme: &S,
        acks: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> Result<Self, AssemblyError>
    where
        S: scheme::Scheme<D>,
        I: Iterator<Item = &'a Ack<S, D>> + Send,
    {
        let (first, rest) = acks.into_parts();
        let item = first.item.clone();
        let attestations = NonEmpty::new(
            first.attestation.clone(),
            rest.filter(|ack| ack.item == item)
                .map(|ack| ack.attestation.clone()),
        );
        let certificate = scheme.assemble(attestations, strategy)?;

        Ok(Self { item, certificate })
    }

    /// Verifies the signature on the enclosed item.
    ///
    /// The caller must check the expected epoch and height and supply the verifier for that
    /// epoch. A threshold certificate only needs the group key and signing namespace.
    pub fn verify<R: CryptoRng>(
        &self,
        rng: &mut R,
        verifier: &impl for<'a> Verifier<
            Subject<'a, D> = &'a Item<D>,
            Certificate = S::Certificate,
            Faults = S::Faults,
        >,
        strategy: &impl Strategy,
    ) -> bool {
        verifier.verify_certificate::<_, D>(rng, &self.item, &self.certificate, strategy)
    }
}

impl<S: Verifier, D: Digest> Write for Certificate<S, D> {
    fn write(&self, writer: &mut impl BufMut) {
        self.item.write(writer);
        self.certificate.write(writer);
    }
}

impl<S: Verifier, D: Digest> Read for Certificate<S, D> {
    type Cfg = <S::Certificate as Read>::Cfg;

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let item = Item::read(reader)?;
        let certificate = S::Certificate::read_cfg(reader, cfg)?;
        Ok(Self { item, certificate })
    }
}

impl<S: Verifier, D: Digest> EncodeSize for Certificate<S, D> {
    fn encode_size(&self) -> usize {
        self.item.encode_size() + self.certificate.encode_size()
    }
}

#[cfg(feature = "arbitrary")]
impl<S: Verifier, D: Digest> arbitrary::Arbitrary<'_> for Certificate<S, D>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
    S::Certificate: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let item = u.arbitrary::<Item<D>>()?;
        let certificate = u.arbitrary::<S::Certificate>()?;
        Ok(Self { item, certificate })
    }
}

/// The result of comparing verified votes with a local item.
#[derive(Clone, Debug, PartialEq)]
pub enum Activity<S: Scheme, D: Digest> {
    /// A quorum certified the local item.
    Certified(Certificate<S, D>),
    /// Local execution conflicts with another local result, a certificate, or more than `f` signers.
    Diverged(Item<D>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::scheme::{
        Scheme, bls12381_multisig, bls12381_threshold, ed25519, secp256r1,
    };
    use commonware_codec::{Decode as _, DecodeExt, Encode};
    use commonware_cryptography::{
        Hasher, Sha256,
        bls12381::primitives::variant::{MinPk, MinSig},
        certificate::mocks::Fixture,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{TestRng, non_empty, ordered::Quorum as _, test_rng};

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_CODEC_TEST";

    type Sha256Digest = <Sha256 as Hasher>::Digest;

    fn codec<S, V>(
        fixture: impl FnOnce(&mut TestRng, &[u8], u32) -> Fixture<S>,
        verifier: impl FnOnce(&S) -> V,
    ) where
        S: Scheme<Sha256Digest>,
        V: for<'a> Verifier<
                Subject<'a, Sha256Digest> = &'a Item<Sha256Digest>,
                Certificate = S::Certificate,
                Faults = S::Faults,
            >,
    {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, NAMESPACE, 4);
        let schemes = &fixture.schemes;
        let item = Item {
            epoch: Epoch::new(1),
            height: Height::new(100),
            digest: Sha256::hash(&[b"test_item"]),
        };

        let restored_item = Item::decode(item.encode()).unwrap();
        assert_eq!(item, restored_item);
        assert_eq!(item.height(), Height::new(100));

        let ack = Ack::sign(&schemes[0], item.clone()).unwrap();
        let restored_ack: Ack<S, Sha256Digest> = Ack::decode(ack.encode()).unwrap();
        assert_eq!(restored_ack.item, item);
        assert!(restored_ack.verify(&mut rng, &schemes[0], &Sequential));

        let expected = schemes[0].participants().quorum::<S::Faults>();
        let acks: Vec<_> = schemes
            .iter()
            .take(usize::try_from(expected).unwrap())
            .filter_map(|scheme| Ack::sign(scheme, item.clone()))
            .collect();

        let insufficient = &acks[..acks.len() - 1];
        let found = u32::try_from(insufficient.len()).expect("ack count exceeds u32::MAX");
        assert!(matches!(
            Certificate::from_acks(&schemes[0], non_empty![@insufficient], &Sequential),
            Err(AssemblyError::InsufficientAttestations(
                actual_expected,
                actual_found,
            )) if actual_expected == expected && actual_found == found
        ));

        let certificate =
            Certificate::from_acks(&schemes[0], non_empty![@acks.iter()], &Sequential).unwrap();
        let decoded = Certificate::<S, Sha256Digest>::decode_cfg(
            certificate.encode(),
            &schemes[0].certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(decoded.item, item);
        assert_eq!(decoded.encode(), certificate.encode());
        let verifier = verifier(&schemes[0]);
        assert!(decoded.verify(&mut rng, &verifier, &Sequential));

        let mut relabeled = decoded;
        relabeled.item.epoch = Epoch::new(2);
        assert!(!relabeled.verify(&mut rng, &verifier, &Sequential));
    }

    #[test]
    fn test_codec() {
        codec(ed25519::fixture, Clone::clone);
        codec(secp256r1::fixture, Clone::clone);
        codec(bls12381_multisig::fixture::<MinPk, _>, Clone::clone);
        codec(bls12381_multisig::fixture::<MinSig, _>, Clone::clone);
        codec(bls12381_threshold::fixture::<MinPk, _>, |scheme| {
            bls12381_threshold::CertificateVerifier::new(NAMESPACE, *scheme.identity())
        });
        codec(bls12381_threshold::fixture::<MinSig, _>, |scheme| {
            bls12381_threshold::CertificateVerifier::new(NAMESPACE, *scheme.identity())
        });
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::aggregation::scheme::bls12381_threshold;
        use commonware_codec::conformance::CodecConformance;
        use commonware_cryptography::{ed25519::PublicKey, sha256::Digest as Sha256Digest};

        type Scheme = bls12381_threshold::Scheme<PublicKey, MinSig>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Item<Sha256Digest>>,
            CodecConformance<Ack<Scheme, Sha256Digest>>,
            CodecConformance<Certificate<Scheme, Sha256Digest>>,
        }
    }
}

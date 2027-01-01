//! Deterministic key material and epoch configuration for test committees.
//!
//! Everything derives from a seed with no attempt to protect key material.

use super::suite::{self, Ledger};
use crate::{
    multimmit::{
        config::{Parameters, Protocol},
        scheme::{Generic, Scheme, fn_dsa, ml_dsa},
        types::{BlockRef, CertificateId, ChainId, EpochGenesis, PathLimits},
    },
    types::{Epoch, Height},
};
use commonware_codec::{DecodeExt as _, FixedSize as _};
use commonware_cryptography::{
    Hasher, Sha256, Signer,
    certificate::{
        Signers,
        individual::{Bundle, Certificate},
    },
    ed25519,
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_fn_dsa::{Signature, Variant as FnDsaVariant};
use commonware_utils::{
    Participant, TestRng, TryFromIterator as _,
    ordered::{BiMap, Set},
};
use std::sync::Arc;

/// The FN-DSA suite over Ed25519 identities, with the FN-DSA parameter set `V`.
pub type FnDsa<V = commonware_cryptography_fn_dsa::FnDsa512> =
    fn_dsa::Scheme<ed25519::PublicKey, V>;

/// The ML-DSA suite over Ed25519 identities, with the ML-DSA parameter set `V`.
pub type MlDsa<V = commonware_cryptography_ml_dsa::MlDsa65> = ml_dsa::Scheme<ed25519::PublicKey, V>;

/// The ledger-backed mock [`suite`].
pub type Mock = suite::Scheme;

/// A suite whose committees the mocks can deal.
pub trait Fixture: Scheme<Name = ed25519::PublicKey> {
    /// Deals one signer per network key and a verifier, all in identity order.
    ///
    /// `network_keys` must be sorted by public key.
    fn committee(
        rng: &mut TestRng,
        parameters: &Arc<Parameters>,
        network_keys: &[ed25519::PrivateKey],
    ) -> (Vec<Generic<Self>>, Generic<Self>);
}

fn identities(network_keys: &[ed25519::PrivateKey]) -> Set<ed25519::PublicKey> {
    Set::try_from(
        network_keys
            .iter()
            .map(|key| key.public_key())
            .collect::<Vec<_>>(),
    )
    .expect("identities must be unique")
}

/// Derives a signing key for each network identity in participant order.
pub(crate) fn signing_keys<K: Signer>(
    rng: &mut TestRng,
    network_keys: &[ed25519::PrivateKey],
) -> (Vec<K>, BiMap<ed25519::PublicKey, K::PublicKey>) {
    let keys: Vec<K> = network_keys.iter().map(|_| K::random(&mut *rng)).collect();
    let participants = BiMap::try_from_iter(
        identities(network_keys)
            .into_iter()
            .zip(keys.iter().map(|key| key.public_key())),
    )
    .expect("signing keys must be unique");
    (keys, participants)
}

macro_rules! individual_fixture {
    ($suite:ident, $crypto:ident) => {
        impl<V: $crypto::Variant> Fixture for $suite<V> {
            fn committee(
                rng: &mut TestRng,
                parameters: &Arc<Parameters>,
                network_keys: &[ed25519::PrivateKey],
            ) -> (Vec<Generic<Self>>, Generic<Self>) {
                let (keys, participants) =
                    signing_keys::<$crypto::PrivateKey<V>>(rng, network_keys);
                let signers = keys
                    .into_iter()
                    .map(|key| {
                        Self::signer(parameters, participants.clone(), key)
                            .expect("mock committee material must be consistent")
                    })
                    .collect();
                let verifier = Self::verifier(parameters, participants)
                    .expect("mock committee material must be consistent");
                (signers, verifier)
            }
        }
    };
}

individual_fixture!(FnDsa, commonware_cryptography_fn_dsa);
individual_fixture!(MlDsa, commonware_cryptography_ml_dsa);

impl Fixture for Mock {
    fn committee(
        rng: &mut TestRng,
        parameters: &Arc<Parameters>,
        network_keys: &[ed25519::PrivateKey],
    ) -> (Vec<Generic<Self>>, Generic<Self>) {
        let participants = identities(network_keys);
        let ledger = Ledger::dealt(rng, &participants);
        let signers = (0..network_keys.len())
            .map(|index| {
                let me = Participant::new(u32::try_from(index).expect("committee must fit in u32"));
                Self::signer(parameters, participants.clone(), me, &ledger)
                    .expect("mock committee material must be consistent")
            })
            .collect();
        let verifier = Self::verifier(parameters, participants, &ledger)
            .expect("mock committee material must be consistent");
        (signers, verifier)
    }
}

/// Returns a digest of `label` and `marker`.
pub fn digest(label: &[u8], marker: u64) -> Sha256Digest {
    Sha256::hash(&[label, &marker.to_be_bytes()])
}

/// Builds an epoch configuration whose epoch and genesis digests derive from `seed`, with one
/// producer chain per entry of `producers`.
pub fn test_config(
    seed: u64,
    namespace: &[u8],
    participants: u32,
    producers: Vec<Participant>,
    limits: PathLimits,
) -> Protocol<Sha256Digest> {
    let epoch = Epoch::new(seed);
    let chains = u32::try_from(producers.len()).expect("producer count must fit in u32");
    let tips = (0..chains)
        .map(|chain| {
            BlockRef::new(
                ChainId::new(chain),
                Height::zero(),
                digest(b"mock genesis", seed.wrapping_add(u64::from(chain))),
            )
        })
        .collect();
    let genesis = EpochGenesis::new(
        epoch,
        digest(b"mock leader genesis", seed),
        CertificateId::new(digest(b"mock vqc genesis", seed)),
        CertificateId::new(digest(b"mock lqc genesis", seed)),
        tips,
    )
    .expect("mock genesis must be valid");
    Protocol::new(namespace, participants as usize, producers, limits, genesis)
        .expect("mock configuration must be valid")
}

/// Structurally valid signature bytes for codec and state-machine fixtures.
pub(crate) fn signature<V: FnDsaVariant>(marker: u64) -> Signature<V> {
    let mut bytes = vec![0; Signature::<V>::SIZE];
    bytes[..8].copy_from_slice(&marker.to_be_bytes());
    Signature::decode(bytes).unwrap()
}

/// A signature list with one placeholder per transcript term.
pub(crate) fn bundle<V: FnDsaVariant>(marker: u64, terms: usize) -> Bundle<Signature<V>> {
    Bundle::new(vec![signature(marker).into(); terms])
}

/// A certificate listing one placeholder signature per participant.
pub(crate) fn certificate<V: FnDsaVariant>(
    marker: u64,
    participants: usize,
) -> Certificate<Signature<V>> {
    let signers = Signers::new(
        participants.try_into().unwrap(),
        (0..participants).map(Participant::from_usize),
    )
    .unwrap();
    Certificate::new(signers, vec![signature(marker).into(); participants])
}

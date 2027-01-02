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
use std::{
    any::{Any, TypeId},
    cell::RefCell,
    collections::BTreeMap,
    rc::Rc,
    sync::Arc,
};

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

    /// Deals the same committee as [`Fixture::committee`] with a fresh `TestRng::new(seed)`.
    fn seeded_committee(
        seed: u64,
        parameters: &Arc<Parameters>,
        network_keys: &[ed25519::PrivateKey],
    ) -> (Vec<Generic<Self>>, Generic<Self>) {
        Self::committee(&mut TestRng::new(seed), parameters, network_keys)
    }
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
    let participants = participants(network_keys, &keys);
    (keys, participants)
}

/// Maps each network identity to the signing key at its participant index.
fn participants<K: Signer>(
    network_keys: &[ed25519::PrivateKey],
    keys: &[K],
) -> BiMap<ed25519::PublicKey, K::PublicKey> {
    BiMap::try_from_iter(
        identities(network_keys)
            .into_iter()
            .zip(keys.iter().map(|key| key.public_key())),
    )
    .expect("signing keys must be unique")
}

/// Most key sets [`seeded_keys`] keeps per thread.
const SEEDED_KEY_SETS: usize = 16;

/// Most keys in a key set [`seeded_keys`] keeps.
const SEEDED_KEY_SET_SIZE: usize = 16;

/// Identifies a key set by key type, seed and count.
type KeySetId = (TypeId, u64, usize);

thread_local! {
    // Key sets drawn from a fresh `TestRng`.
    static SEEDED_KEYS: RefCell<BTreeMap<KeySetId, Rc<dyn Any>>> =
        const { RefCell::new(BTreeMap::new()) };
}

/// Returns the `count` keys [`signing_keys`] draws from a fresh `TestRng::new(seed)`.
///
/// Key generation dominates the setup of real-suite committees, so each thread keeps up to
/// [`SEEDED_KEY_SETS`] key sets of at most [`SEEDED_KEY_SET_SIZE`] keys and empties the cache when
/// it is full. A larger set is drawn on every call.
fn seeded_keys<K: Signer>(seed: u64, count: usize) -> Vec<K> {
    let draw = || {
        let mut rng = TestRng::new(seed);
        (0..count).map(|_| K::random(&mut rng)).collect::<Vec<K>>()
    };
    if count > SEEDED_KEY_SET_SIZE {
        return draw();
    }
    let id: KeySetId = (TypeId::of::<K>(), seed, count);
    if let Some(keys) = SEEDED_KEYS.with_borrow(|cache| cache.get(&id).cloned()) {
        return keys
            .downcast_ref::<Vec<K>>()
            .expect("cached keys must match their type")
            .clone();
    }
    let keys = draw();
    SEEDED_KEYS.with_borrow_mut(|cache| {
        if cache.len() >= SEEDED_KEY_SETS {
            cache.clear();
        }
        cache.insert(id, Rc::new(keys.clone()));
    });
    keys
}

macro_rules! individual_fixture {
    ($suite:ident, $crypto:ident) => {
        impl<V: $crypto::Variant> $suite<V> {
            fn deal(
                parameters: &Arc<Parameters>,
                participants: BiMap<ed25519::PublicKey, $crypto::PublicKey<V>>,
                keys: Vec<$crypto::PrivateKey<V>>,
            ) -> (Vec<Generic<Self>>, Generic<Self>) {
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

        impl<V: $crypto::Variant> Fixture for $suite<V> {
            fn committee(
                rng: &mut TestRng,
                parameters: &Arc<Parameters>,
                network_keys: &[ed25519::PrivateKey],
            ) -> (Vec<Generic<Self>>, Generic<Self>) {
                let (keys, participants) =
                    signing_keys::<$crypto::PrivateKey<V>>(rng, network_keys);
                Self::deal(parameters, participants, keys)
            }

            fn seeded_committee(
                seed: u64,
                parameters: &Arc<Parameters>,
                network_keys: &[ed25519::PrivateKey],
            ) -> (Vec<Generic<Self>>, Generic<Self>) {
                let keys = seeded_keys::<$crypto::PrivateKey<V>>(seed, network_keys.len());
                Self::deal(parameters, participants(network_keys, &keys), keys)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Epochable as _,
        multimmit::{mocks::Committee, scheme::RoleDigest},
        types::{Round, View},
    };
    use commonware_cryptography_fn_dsa::{FnDsa512, FnDsa1024, PrivateKey as FnDsaKey};
    use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey as MlDsaKey};
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use std::fmt::Debug;

    fn network_keys(seed: u64, count: u64) -> Vec<ed25519::PrivateKey> {
        let mut keys = (0..count)
            .map(|index| ed25519::PrivateKey::from_seed(seed ^ (index + 1)))
            .collect::<Vec<_>>();
        keys.sort_by_key(|key| key.public_key());
        keys
    }

    fn clear_cache() {
        SEEDED_KEYS.with_borrow_mut(BTreeMap::clear);
    }

    fn cached_sets() -> usize {
        SEEDED_KEYS.with_borrow(BTreeMap::len)
    }

    /// Returns the cached key sets. Holding them keeps their allocations distinct from any set
    /// drawn later.
    fn cached_entries() -> Vec<Rc<dyn Any>> {
        SEEDED_KEYS.with_borrow(|cache| cache.values().cloned().collect())
    }

    /// Returns whether the cache still holds exactly the key sets in `entries`.
    fn entries_kept(entries: &[Rc<dyn Any>]) -> bool {
        let current = cached_entries();
        current.len() == entries.len()
            && current
                .iter()
                .zip(entries)
                .all(|(current, kept)| Rc::ptr_eq(current, kept))
    }

    /// Checks that a miss adds one key set, a hit reuses it, and both return the keys
    /// `signing_keys` draws. The cache must have room for one more key set.
    fn assert_seeded_keys_match<K: Signer + Eq + Debug>(seed: u64, count: u64) {
        let network_keys = network_keys(seed, count);
        let (drawn, drawn_participants) = signing_keys::<K>(&mut TestRng::new(seed), &network_keys);
        let sets = cached_sets();
        assert!(sets < SEEDED_KEY_SETS);
        let missed = seeded_keys::<K>(seed, network_keys.len());
        assert_eq!(cached_sets(), sets + 1);
        let entries = cached_entries();
        let hit = seeded_keys::<K>(seed, network_keys.len());
        assert!(entries_kept(&entries));
        for keys in [missed, hit] {
            assert_eq!(participants(&network_keys, &keys), drawn_participants);
            assert_eq!(keys, drawn);
        }
    }

    #[test]
    fn seeded_keys_match_drawn_keys() {
        clear_cache();
        // Key types and counts that share a seed get separate key sets.
        for seed in [0, u64::MAX] {
            for count in [1, 6] {
                assert_seeded_keys_match::<FnDsaKey<FnDsa512>>(seed, count);
                assert_seeded_keys_match::<FnDsaKey<FnDsa1024>>(seed, count);
                assert_seeded_keys_match::<MlDsaKey<MlDsa65>>(seed, count);
            }
        }
    }

    #[test]
    fn seeded_keys_keep_up_to_the_bound_then_empty() {
        type Key = FnDsaKey<FnDsa512>;
        let bound = SEEDED_KEY_SETS as u64;
        clear_cache();
        for seed in 0..bound {
            assert_seeded_keys_match::<Key>(seed, 1);
        }
        let entries = cached_entries();
        for seed in 0..bound {
            seeded_keys::<Key>(seed, 1);
        }
        assert!(entries_kept(&entries));

        let keys = seeded_keys::<Key>(bound, 1);
        assert_eq!(cached_sets(), 1);
        let (drawn, _) = signing_keys::<Key>(&mut TestRng::new(bound), &network_keys(bound, 1));
        assert_eq!(keys, drawn);
        assert_seeded_keys_match::<Key>(0, 1);
    }

    #[test]
    fn seeded_keys_draw_larger_sets_without_caching() {
        type Key = FnDsaKey<FnDsa512>;
        let largest = SEEDED_KEY_SET_SIZE as u64;
        clear_cache();
        assert_seeded_keys_match::<Key>(1, largest);
        let entries = cached_entries();

        let network_keys = network_keys(1, largest + 1);
        let (drawn, _) = signing_keys::<Key>(&mut TestRng::new(1), &network_keys);
        for _ in 0..2 {
            assert_eq!(seeded_keys::<Key>(1, network_keys.len()), drawn);
            assert!(entries_kept(&entries));
        }
        seeded_keys::<Key>(1, SEEDED_KEY_SET_SIZE);
        assert!(entries_kept(&entries));
    }

    /// A dealt scheme's parameters, committee key commitment, own participant and participants.
    fn dealt<S: Fixture>(
        scheme: &Generic<S>,
    ) -> (
        Parameters,
        RoleDigest,
        Option<Participant>,
        Set<ed25519::PublicKey>,
    ) {
        (
            scheme.parameters().as_ref().clone(),
            scheme.suite_keys_commitment(),
            scheme.me(),
            scheme.participants().clone(),
        )
    }

    /// Checks that `seeded_committee` deals what `committee` deals from a fresh `TestRng`, for a
    /// committee and for a second one with other identities, epoch and namespace. The real suites
    /// draw one key set for the first and reuse it for the second; `Mock` uses none.
    fn assert_seeded_committee_matches<S: Fixture>(caches_keys: bool) {
        let seed = 9;
        let committees = [
            Committee::<S>::builder(1, 6).build(),
            Committee::<S>::builder(2, 6)
                .namespace(b"_COMMONWARE_CONSENSUS_MULTIMMIT_MOCKS_KEYS_TEST")
                .build(),
        ];
        clear_cache();
        let mut first_entries: Option<Vec<Rc<dyn Any>>> = None;
        for committee in &committees {
            let parameters = committee.config.parameters();
            let (signers, verifier) =
                S::seeded_committee(seed, parameters, &committee.network_keys);
            if !caches_keys {
                assert_eq!(cached_sets(), 0);
            } else if let Some(entries) = &first_entries {
                assert!(entries_kept(entries));
            } else {
                assert_eq!(cached_sets(), 1);
                first_entries = Some(cached_entries());
            }

            let (drawn_signers, drawn_verifier) =
                S::committee(&mut TestRng::new(seed), parameters, &committee.network_keys);
            assert_eq!(dealt(&verifier), dealt(&drawn_verifier));
            assert_eq!(signers.len(), drawn_signers.len());
            let round = Round::new(parameters.epoch(), View::new(1));
            for (signer, drawn_signer) in signers.iter().zip(&drawn_signers) {
                assert_eq!(dealt(signer), dealt(drawn_signer));
                let novote = signer
                    .sign_novote(round)
                    .expect("every signer holds an ordinary key");
                let drawn_novote = drawn_signer
                    .sign_novote(round)
                    .expect("every signer holds an ordinary key");
                assert_eq!(novote, drawn_novote);
                assert!(verifier.verify_novote(&mut test_rng(), &novote, &Sequential));
                assert!(drawn_verifier.verify_novote(&mut test_rng(), &novote, &Sequential));
            }
        }
    }

    #[test]
    fn seeded_committee_matches_committee() {
        assert_seeded_committee_matches::<FnDsa>(true);
        assert_seeded_committee_matches::<FnDsa<FnDsa1024>>(true);
        assert_seeded_committee_matches::<MlDsa>(true);
        assert_seeded_committee_matches::<Mock>(false);
    }
}

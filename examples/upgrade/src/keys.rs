//! The keys of a node, the nodes of a network, and what each era builds from them.

use crate::{
    config::{
        Era, FnDsaPrivateKey, FnDsaPublicKey, KEM, Kem, MAX_HANDSHAKE_AGE, MlDsaPrivateKey,
        MlDsaPublicKey, NAMESPACE, Plan, SYNCHRONY_BOUND,
    },
    types::{
        Bls, CodingBlock, Committee, Digest, EncodedCodingBlock, FnDsa, MlDsa, Provider, PublicKey,
        committees,
    },
};
use commonware_consensus::types::{Epoch, Height};
use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Sha3_256, Signer as _,
    bls12381::primitives::{
        group::Private,
        ops::compute_public,
        variant::{MinSig, Variant},
    },
    certificate::{ConstantProvider, indexed},
    ed25519,
    handshake::sake::authentication::Authentication,
};
use commonware_cryptography_ml_kem::MlKem1024;
use commonware_cryptography_slh_dsa::{self as slh_dsa, SlhDsaSha2_128f};
use commonware_math::algebra::Random as _;
use commonware_p2p::{Address, AddressedPeerSet, TrackedPeers};
use commonware_parallel::Rayon;
use commonware_stream::{
    Entry as _, SakeSips, cups,
    sake::{self, Sake},
    sips,
};
use commonware_stream_wots_c::Chains;
use commonware_utils::{
    TryFromIterator as _,
    ordered::{BiMap, Map},
};
use rand::{SeedableRng as _, rngs::StdRng};
use std::{hash::Hash, net::SocketAddr, sync::Arc};

/// BLS12-381 key a validator signs classical certificates with.
pub type BlsPublicKey = <MinSig as Variant>::Public;

/// SLH-DSA-SHA2-128f identity that authenticates the WOTS+C chain keys in SAKE.
pub type SlhPublicKey = slh_dsa::PublicKey<SlhDsaSha2_128f>;

/// Signing key for the SLH-DSA stream identity and the consensus fallback.
pub type SlhPrivateKey = slh_dsa::PrivateKey<SlhDsaSha2_128f>;

/// Credentials one peer set assigns to a node.
pub type Suite = sips::Suite;

/// Transport that serves the entries of all six eras.
pub type Handshake = SakeSips<PublicKey, ChaCha20Poly1305, Chains, Rayon>;

/// SAKE V2 scheme byte of the ML-DSA-65 and ML-KEM-768 entry.
const ML_DSA_SCHEME: u8 = 0;

/// SAKE V2 scheme byte of the FN-DSA-512 and ML-KEM-768 entry.
const FN_DSA_SCHEME: u8 = 1;

/// SAKE V2 scheme byte of the FN-DSA-512 and ML-KEM-1024 entry.
const ML_KEM_1024_SCHEME: u8 = 2;

/// SAKE V2 scheme byte of the SLH-DSA and WOTS+C entry.
const WOTS_C_SCHEME: u8 = 3;

/// Long-term keys of one node. WOTS+C vote keys are derived separately for each epoch.
///
/// ```text
///   key           names the node   handshake            certificates
///   Ed25519       always           Classical            -
///   BLS12-381     -                -                    Classical
///   ML-DSA-65     -                MlDsa                MlDsa
///   FN-DSA-512    -                FnDsa                FnDsa
///   FN-DSA-512'   -                Rekeyed, MlKem1024   Rekeyed, MlKem1024
///   SLH-DSA       -                WotsC                WotsC fallback
/// ```
#[derive(Clone)]
pub struct Keys {
    /// Ed25519 key. Its public key is the name of the node.
    pub identity: ed25519::PrivateKey,

    /// BLS12-381 key.
    pub bls: Private,

    /// ML-DSA-65 key.
    pub ml_dsa: MlDsaPrivateKey,

    /// FN-DSA-512 key of [Era::FnDsa].
    pub fn_dsa: FnDsaPrivateKey,

    /// FN-DSA-512 key of [Era::Rekeyed] and [Era::MlKem1024].
    pub rekeyed: FnDsaPrivateKey,

    /// SLH-DSA identity for [Era::WotsC].
    pub slh_dsa: SlhPrivateKey,
}

impl Keys {
    /// Derives the keys of a node from `seed`.
    ///
    /// # Warning
    ///
    /// Anyone who knows the seed knows the keys. Use this only in examples and tests.
    pub fn from_seed(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        Self {
            identity: ed25519::PrivateKey::from_seed(seed),
            bls: Private::random(&mut StdRng::seed_from_u64(seed)),
            ml_dsa: MlDsaPrivateKey::from_seed(seed),
            fn_dsa: FnDsaPrivateKey::random(&mut rng),
            rekeyed: FnDsaPrivateKey::random(&mut rng),
            slh_dsa: SlhPrivateKey::random(&mut rng),
        }
    }

    /// Returns the public keys of the node.
    pub fn identity(&self) -> Identity {
        Identity {
            name: self.identity.public_key(),
            bls: compute_public::<MinSig>(&self.bls),
            ml_dsa: self.ml_dsa.public_key(),
            fn_dsa: self.fn_dsa.public_key(),
            rekeyed: self.rekeyed.public_key(),
            slh_dsa: self.slh_dsa.public_key(),
        }
    }

    /// Registers all SAKE credentials under the same peer name. Handshakes sign on `strategy`, and
    /// SAKE forks it for each configuration.
    ///
    /// ```text
    ///   key           key exchange              transcript   entry (scheme byte)
    ///   Ed25519       X25519                    BLAKE3       SAKE V0
    ///   ML-DSA-65     ML-KEM-768                SHA3-256     SAKE V2 (0)
    ///   FN-DSA-512    ML-KEM-768                SHA3-256     SAKE V2 (1)
    ///   FN-DSA-512'   ML-KEM-768, ML-KEM-1024   SHA3-256     SAKE V2 (1), SAKE V2 (2)
    ///   SLH-DSA       WOTS+C chain keys         BLAKE3       SAKE V2 (3)
    /// ```
    pub fn handshake(&self, strategy: Rayon) -> Handshake {
        // Register both FN-DSA keys before peers begin rotating.
        let identity = sake::Identity::new(self.identity.public_key())
            .with::<Blake3>(self.identity.clone(), sake::X25519)
            .with::<Sha3_256>(self.ml_dsa.clone(), KEM)
            .with::<Sha3_256>(self.fn_dsa.clone(), KEM)
            .with::<Sha3_256>(self.rekeyed.clone(), KEM)
            .with::<Sha3_256>(self.rekeyed.clone(), MlKem1024)
            .with::<Blake3>(self.slh_dsa.clone(), Authentication::<Chains>::default());
        Handshake::new(Sake::new(
            identity,
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
            strategy,
        ))
    }
}

/// Public keys of one node.
#[derive(Clone, Debug)]
pub struct Identity {
    /// Name of the node.
    pub name: PublicKey,

    /// BLS12-381 key.
    pub bls: BlsPublicKey,

    /// ML-DSA-65 key.
    pub ml_dsa: MlDsaPublicKey,

    /// FN-DSA-512 key of [Era::FnDsa].
    pub fn_dsa: FnDsaPublicKey,

    /// FN-DSA-512 key of [Era::Rekeyed] and [Era::MlKem1024].
    pub rekeyed: FnDsaPublicKey,

    /// SLH-DSA identity for [Era::WotsC].
    pub slh_dsa: SlhPublicKey,
}

/// Each peer set registers its members under one entry. The entry fixes the public key type,
/// key exchange, transcript hasher and record protocol for every connection in the set.
///
/// ```text
///   entry         scheme  key type     exchange      transcript   records   eras
///   classical     -       Ed25519      X25519        BLAKE3       CUPS V0   Classical
///   ml_dsa        0       ML-DSA-65    ML-KEM-768    SHA3-256     CUPS V1   MlDsa
///   fn_dsa        1       FN-DSA-512   ML-KEM-768    SHA3-256     CUPS V1   FnDsa, Rekeyed
///   ml_kem_1024   2       FN-DSA-512   ML-KEM-1024   SHA3-256     CUPS V1   MlKem1024
///   wots_c        3       SLH-DSA      WOTS+C keys   BLAKE3       SIPS      WotsC
/// ```
///
/// The scheme byte names an entry and never a key. [Era::Rekeyed] gives every node a new key
/// under the entry of [Era::FnDsa], and [Era::MlKem1024] moves those keys to a new entry.
#[derive(Clone, Debug)]
pub struct Entries {
    classical: sips::Entry<sake::Keyed<PublicKey, sake::X25519>>,
    ml_dsa: sips::Entry<sake::Named<MlDsaPublicKey, Kem, Sha3_256>>,
    fn_dsa: sips::Entry<sake::Named<FnDsaPublicKey, Kem, Sha3_256>>,
    ml_kem_1024: sips::Entry<sake::Named<FnDsaPublicKey, MlKem1024, Sha3_256>>,
    wots_c: sips::Entry<sake::Named<SlhPublicKey, Authentication<Chains>, Blake3>>,
}

impl Entries {
    /// Returns the entries of the registry from `handshake`.
    ///
    /// # Panics
    ///
    /// Panics if `handshake` holds no key for one of the entries.
    pub fn new(handshake: &Handshake) -> Self {
        Self {
            classical: handshake.keyed(sake::X25519, sake::KeyedVersion::V0, cups::Version::V0),
            ml_dsa: handshake.named(KEM, ML_DSA_SCHEME, cups::Version::V1),
            fn_dsa: handshake.named(KEM, FN_DSA_SCHEME, cups::Version::V1),
            ml_kem_1024: handshake.named(MlKem1024, ML_KEM_1024_SCHEME, cups::Version::V1),
            wots_c: handshake.sips(WOTS_C_SCHEME),
        }
    }

    /// Returns the suite that authenticates `identity` in `era`.
    pub fn suite(&self, identity: &Identity, era: Era) -> Suite {
        match era {
            Era::Classical => self.classical.suite(&()),
            Era::MlDsa => self.ml_dsa.suite(&identity.ml_dsa),
            Era::FnDsa => self.fn_dsa.suite(&identity.fn_dsa),
            Era::Rekeyed => self.fn_dsa.suite(&identity.rekeyed),
            Era::MlKem1024 => self.ml_kem_1024.suite(&identity.rekeyed),
            Era::WotsC => self.wots_c.suite(&identity.slh_dsa),
        }
    }
}

/// One node of the network: its public keys and the address peers dial.
#[derive(Clone, Debug)]
pub struct Peer {
    /// Public keys of the node.
    pub identity: Identity,

    /// Address the node is reached at.
    pub address: SocketAddr,
}

/// Certificate schemes of one node, one for each [Committee].
#[derive(Clone)]
pub struct Schemes {
    /// Scheme of [Committee::Classical].
    pub classical: Bls,

    /// Scheme of [Committee::MlDsa].
    pub ml_dsa: MlDsa,

    /// Scheme of [Committee::FnDsa], over the first FN-DSA-512 key of each validator.
    pub fn_dsa: FnDsa,

    /// Scheme of [Committee::Rekeyed], over the second FN-DSA-512 key of each validator.
    pub rekeyed: FnDsa,

    /// Per-epoch signing trees for [Committee::WotsC].
    pub wots_c: crate::wots::Committees,
}

impl Schemes {
    /// Returns the provider marshal and the shard engine verify certificates and resolve local
    /// committee membership with. `schedule` names the committee of each epoch the node has
    /// entered, and the provider serves the verifier of that committee:
    ///
    /// ```text
    ///   certificate of epoch e --> schedule[e] --> Committee --> scheme and keys
    ///
    ///   e in FnDsa               Committee::FnDsa     FN-DSA-512 over the first keys
    ///   e in Rekeyed, MlKem1024  Committee::Rekeyed   FN-DSA-512 over the second keys
    ///   e in WotsC               Committee::WotsC     WOTS+C under the roots for e
    /// ```
    ///
    /// The two FN-DSA committees share one certificate encoding. A certificate decodes as the
    /// committee of its epoch and verifies only under the keys of that committee, so a
    /// certificate of [Era::FnDsa] stays valid after the keys change, and the first keys sign
    /// nothing in a later epoch.
    pub fn provider(&self, schedule: indexed::Index<Epoch, Committee>) -> Provider {
        committees::Provider::new(
            schedule,
            ConstantProvider::new(self.classical.clone()),
            ConstantProvider::new(self.ml_dsa.clone()),
            ConstantProvider::new(self.fn_dsa.clone()),
            ConstantProvider::new(self.rekeyed.clone()),
            self.wots_c.clone(),
        )
    }
}

/// Everything the nodes of one network agree on.
#[derive(Clone, Debug)]
pub struct Network {
    /// When and how the network changes its cryptography.
    pub plan: Plan,

    /// Nodes that vote, in every epoch.
    pub validators: Vec<Peer>,

    /// Nodes that follow the chain without voting.
    pub observers: Vec<Peer>,

    /// Accept connections from observers without dialing them.
    #[cfg(test)]
    pub(crate) secondary_observers: bool,
}

impl Network {
    /// Returns the network whose node at position `seed` derives its keys from `seed` and is
    /// reached at `address(seed)`. The first `validators` positions vote and the next
    /// `observers` follow.
    ///
    /// # Warning
    ///
    /// Anyone who knows a seed knows the keys. Use this only in examples and tests.
    pub fn from_seeds(
        plan: Plan,
        validators: u64,
        observers: u64,
        address: impl Fn(u64) -> SocketAddr,
    ) -> Self {
        let peer = |seed: u64| Peer {
            identity: Keys::from_seed(seed).identity(),
            address: address(seed),
        };
        Self {
            plan,
            validators: (0..validators).map(peer).collect(),
            observers: (validators..validators + observers).map(peer).collect(),
            #[cfg(test)]
            secondary_observers: false,
        }
    }

    /// Returns every node of the network.
    pub fn peers(&self) -> impl Iterator<Item = &Peer> {
        self.validators.iter().chain(&self.observers)
    }

    /// Returns the name of every node of the network.
    pub fn names(&self) -> Vec<PublicKey> {
        self.peers()
            .map(|peer| peer.identity.name.clone())
            .collect()
    }

    /// Returns the peer set of `era`: the address of every node and the suite to connect to
    /// it under.
    ///
    /// By default every node is a primary peer, so a validator can dial an observer that
    /// is behind the network.
    pub fn peer_set(&self, era: Era, entries: &Entries) -> AddressedPeerSet<PublicKey, Suite> {
        let address = |peer: &Peer| Address::Symmetric(peer.address);
        match era {
            Era::Classical => entries.classical.peers(self.map(address)).into(),
            Era::MlDsa => entries
                .ml_dsa
                .peers(self.map(|peer| (address(peer), peer.identity.ml_dsa.clone())))
                .into(),
            Era::FnDsa => entries
                .fn_dsa
                .peers(self.map(|peer| (address(peer), peer.identity.fn_dsa.clone())))
                .into(),
            Era::Rekeyed => entries
                .fn_dsa
                .peers(self.map(|peer| (address(peer), peer.identity.rekeyed.clone())))
                .into(),
            Era::MlKem1024 => entries
                .ml_kem_1024
                .peers(self.map(|peer| (address(peer), peer.identity.rekeyed.clone())))
                .into(),
            Era::WotsC => entries
                .wots_c
                .peers(self.map(|peer| (address(peer), peer.identity.slh_dsa.clone())))
                .into(),
        }
    }

    /// Returns the name of every node with what `value` gives it.
    fn map<V>(&self, value: impl Fn(&Peer) -> V) -> TrackedPeers<Map<PublicKey, V>> {
        let member = |peer: &Peer| (peer.identity.name.clone(), value(peer));
        #[cfg(test)]
        if self.secondary_observers {
            let group = |peers: &[Peer]| {
                Map::try_from_iter(peers.iter().map(member))
                    .expect("every node must have a distinct name")
            };
            return TrackedPeers::new(group(&self.validators), group(&self.observers));
        }
        TrackedPeers::primary(
            Map::try_from_iter(self.peers().map(member))
                .expect("every node must have a distinct name"),
        )
    }

    /// Returns the schemes `keys` votes with. A node whose keys are not those of a validator
    /// gets schemes that only verify.
    pub fn schemes(&self, keys: &Keys) -> Schemes {
        // A network that takes BLS12-381 keys from untrusted parties must check a proof of
        // possession for each before it builds a scheme from them.
        let bls = self.participants(|identity| identity.bls);
        let ml_dsa = self.participants(|identity| identity.ml_dsa.clone());
        let fn_dsa = self.participants(|identity| identity.fn_dsa.clone());
        let rekeyed = self.participants(|identity| identity.rekeyed.clone());
        Schemes {
            classical: Bls::signer(NAMESPACE, bls.clone(), keys.bls.clone())
                .unwrap_or_else(|| Bls::verifier(NAMESPACE, bls)),
            ml_dsa: MlDsa::signer(NAMESPACE, ml_dsa.clone(), keys.ml_dsa.clone())
                .unwrap_or_else(|| MlDsa::verifier(NAMESPACE, ml_dsa)),
            fn_dsa: FnDsa::signer(NAMESPACE, fn_dsa.clone(), keys.fn_dsa.clone())
                .unwrap_or_else(|| FnDsa::verifier(NAMESPACE, fn_dsa)),
            rekeyed: FnDsa::signer(NAMESPACE, rekeyed.clone(), keys.rekeyed.clone())
                .unwrap_or_else(|| FnDsa::verifier(NAMESPACE, rekeyed)),
            wots_c: crate::wots::Committees::new(
                self.participants(|identity| identity.slh_dsa.clone()),
                keys.identity.public_key(),
                keys.slh_dsa.clone(),
            ),
        }
    }

    /// Returns the local anchor the coding marshal installs at `height` for the boundary block
    /// `parent` finalized at `timestamp`.
    ///
    /// The anchor names the smallest validator name as its leader, so every node derives the same
    /// anchor whatever order it lists the validators in.
    pub async fn coding_anchor(
        &self,
        parent: Digest,
        height: Height,
        timestamp: u64,
    ) -> Arc<EncodedCodingBlock> {
        let leader = self
            .validators
            .iter()
            .map(|peer| &peer.identity.name)
            .min()
            .expect("network must have a validator")
            .clone();
        let participants =
            u16::try_from(self.validators.len()).expect("validators must fit in u16");
        CodingBlock::encode_anchor(parent, height, timestamp, leader, participants).await
    }

    /// Returns the key `key` selects for each validator.
    fn participants<K: Eq + Hash>(&self, key: impl Fn(&Identity) -> K) -> BiMap<PublicKey, K> {
        let participants: Vec<_> = self
            .validators
            .iter()
            .map(|peer| (peer.identity.name.clone(), key(&peer.identity)))
            .collect();
        BiMap::try_from(participants).expect("validators must have distinct keys")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{Completed, Connections, Observed, Role};
    use commonware_cryptography::{
        Committable as _, Digest as _,
        certificate::{Provider as _, Roster as _},
    };
    use commonware_p2p::{
        AddressableManager as _, Receiver as _, Recipients, Sender as _, authenticated::lookup,
    };
    use commonware_parallel::rayon::ThreadPoolBuilder;
    use commonware_runtime::{
        Clock as _, Quota, Runner as _, Strategizer as _, Supervisor as _, deterministic,
    };
    use commonware_utils::{NZU32, NZU64, NZUsize};
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };

    /// Returns a network of three validators and one observer, derived from seeds 0 to 3.
    fn network() -> Network {
        let plan = Plan::new(NZU64!(10), [2, 5, 7, 9, 11]);
        Network::from_seeds(plan, 3, 1, |seed| {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000 + seed as u16)
        })
    }

    /// Checks that a validator gets schemes that sign for every committee and an observer gets
    /// schemes that only verify.
    #[test]
    fn validators_sign_and_observers_verify() {
        let network = network();
        let validator = network.schemes(&Keys::from_seed(0));
        assert!(validator.classical.me().is_some());
        assert!(validator.ml_dsa.me().is_some());
        assert!(validator.fn_dsa.me().is_some());
        assert!(validator.rekeyed.me().is_some());

        let observer = network.schemes(&Keys::from_seed(3));
        assert!(observer.classical.me().is_none());
        assert!(observer.ml_dsa.me().is_none());
        assert!(observer.fn_dsa.me().is_none());
        assert!(observer.rekeyed.me().is_none());
    }

    #[test]
    fn wots_c_signer_follows_the_key_registered_for_its_name() {
        let mut network = network();
        let epoch = network.plan.start(Era::WotsC);
        let signer = |network: &Network, keys: &Keys| {
            let committees = network.schemes(keys).wots_c;
            committees.set_boundary(Digest::EMPTY);
            let scheme = committees.verifier(epoch).unwrap();
            scheme.me().and_then(|member| member.signer())
        };

        // A key held by another node cannot sign for this validator.
        let mut keys = Keys::from_seed(0);
        let original = signer(&network, &keys).unwrap();
        keys.slh_dsa = Keys::from_seed(1).slh_dsa;
        assert!(signer(&network, &keys).is_none());

        // Rotate the key without changing the validator's name or position.
        keys.slh_dsa = Keys::from_seed(4).slh_dsa;
        assert!(signer(&network, &keys).is_none());
        network.validators[0].identity.slh_dsa = keys.slh_dsa.public_key();
        assert_eq!(signer(&network, &keys), Some(original));
    }

    /// Checks that the two FN-DSA keys of a node differ, so [Era::Rekeyed] changes the key of
    /// every node.
    #[test]
    fn rekeyed_changes_every_key() {
        for peer in network().peers() {
            assert_ne!(peer.identity.fn_dsa, peer.identity.rekeyed);
        }
    }

    /// Checks that the suites of a node differ, that each maps back to its era, that
    /// [Era::Rekeyed] keeps the scheme byte of [Era::FnDsa] and [Era::MlKem1024] takes a new
    /// one, and that the peer set of every era names every node under its suite of that era.
    #[test]
    fn suites_follow_the_era() {
        let network = network();
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(1))).unwrap();
        let handshake = Keys::from_seed(0).handshake(strategy);
        let entries = Entries::new(&handshake);
        let observed = Observed::new(handshake, &network, Connections::default());
        for peer in network.peers() {
            let suites = Era::ALL.map(|era| entries.suite(&peer.identity, era));
            for (index, suite) in suites.iter().enumerate() {
                assert!(!suites[..index].contains(suite));
                assert_eq!(
                    observed.era(&peer.identity.name, suite),
                    Some(Era::ALL[index])
                );
            }
            let bytes = suites.map(|suite| suite.scheme());
            assert_eq!(bytes, [None, Some(0), Some(1), Some(1), Some(2), Some(3)]);
        }
        for era in Era::ALL {
            let peers = network.peer_set(era, &entries).into_inner();
            assert_eq!(peers.primary.len(), 4);
            for peer in network.peers() {
                let (_, suite) = peers
                    .primary
                    .get_value(&peer.identity.name)
                    .expect("peer set must name every node");
                assert_eq!(*suite, peer.identity.expected_suite(era));
            }
        }
    }

    /// Checks that the coding anchor does not depend on the order the validators are listed in.
    #[test]
    fn coding_anchor_ignores_validator_order() {
        deterministic::Runner::default().start(|_| async move {
            let plan = Plan::new(NZU64!(10), [2, 5, 7, 9, 11]);
            let network = Network::from_seeds(plan, 4, 0, |seed| {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000 + seed as u16)
            });
            let mut reordered = network.clone();
            reordered.validators.reverse();
            let parent = Digest::EMPTY;
            let anchor = network.coding_anchor(parent, Height::new(19), 7).await;
            let reordered = reordered.coding_anchor(parent, Height::new(19), 7).await;
            assert_eq!(anchor.commitment(), reordered.commitment());
        });
    }

    /// A pair with only the ML-DSA entry in common exchanges fresh application data
    /// in both directions, including after the dialer restarts.
    #[test]
    fn ml_dsa_traffic_survives_restart() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
            // Keep the full registry on both nodes. Only the secondary peer can dial.
            let network = network();
            let peers = &network.validators;
            let member = |i: usize| {
                let peer = &peers[i];
                (
                    peer.identity.name.clone(),
                    (
                        Address::Symmetric(peer.address),
                        peer.identity.ml_dsa.clone(),
                    ),
                )
            };
            let set = TrackedPeers::new(
                Map::try_from([member(0)]).unwrap(),
                Map::try_from([member(1)]).unwrap(),
            );
            let connections = Connections::default();
            let launch = |i: usize, run: u8| {
                let handshake = Keys::from_seed(i as u64).handshake(context.strategy(NZUsize!(1)));
                let entry = Entries::new(&handshake).ml_dsa;
                let config = lookup::Config::local(
                    Observed::new(handshake, &network, connections.clone()),
                    NAMESPACE,
                    peers[i].address,
                    NZUsize!(2),
                    64,
                    NZUsize!(16),
                );
                let (mut node, mut oracle) = lookup::Network::new(
                    context
                        .child("node")
                        .with_attribute("index", i)
                        .with_attribute("run", run),
                    config,
                );
                oracle.track(0, entry.peers(set.clone()));
                let (sender, receiver) = node.register(0, Quota::per_second(NZU32!(100)));
                (node.start(), sender, receiver)
            };

            // Each run must deliver distinct bytes before its handshake counts as evidence.
            let (_listener, mut replies, mut requests) = launch(0, 0);
            for run in 0..2 {
                let (dialer, mut sender, mut receiver) = launch(1, run);
                while sender.send(Recipients::All, vec![run, 1], false).is_empty() {
                    context.sleep(Duration::from_millis(50)).await;
                }
                let (from, request) = requests.recv().await.unwrap();
                assert_eq!(from, peers[1].identity.name);
                assert_eq!(request.as_ref(), [run, 1]);
                assert_eq!(
                    replies
                        .send(Recipients::One(from), vec![run, 0], false)
                        .len(),
                    1
                );
                let (from, reply) = receiver.recv().await.unwrap();
                assert_eq!(from, peers[0].identity.name);
                assert_eq!(reply.as_ref(), [run, 0]);

                // Check both roles and the independently specified keys, KEM, hasher and byte.
                for (local, remote, role) in [(0, 1, Role::Listener), (1, 0, Role::Dialer)] {
                    let local = &peers[local].identity;
                    let remote = &peers[remote].identity;
                    let completed = Completed {
                        local: local.name.clone(),
                        peer: remote.name.clone(),
                        role,
                        own: Some(Era::MlDsa),
                        era: Some(Era::MlDsa),
                    };
                    assert_eq!(connections.count(|h| h == &completed), u64::from(run) + 1);
                    assert!(connections.latest().contains(&(
                        local.name.clone(),
                        remote.name.clone(),
                        remote.expected_suite(Era::MlDsa),
                    )));
                }

                // Close the dialer and let the listener release its reservation before rejoining.
                dialer.abort();
                let _ = dialer.await;
                context.sleep(Duration::from_secs(1)).await;
            }
        });
    }
}

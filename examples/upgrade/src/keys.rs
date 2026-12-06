//! The keys of a node, the nodes of a network, and what each era builds from them.

use crate::{
    config::{
        Era, KEM, MAX_HANDSHAKE_AGE, MlDsaPrivateKey, MlDsaPublicKey, NAMESPACE, Plan,
        SYNCHRONY_BOUND,
    },
    types::{Bls, MlDsa, Provider, PublicKey},
};
use commonware_consensus::simplex::scheme::either;
use commonware_cryptography::{
    ChaCha20Poly1305, Signer as _,
    bls12381::primitives::{
        group::Private,
        ops::compute_public,
        variant::{MinSig, Variant},
    },
    certificate::ConstantProvider,
    ed25519,
};
use commonware_math::algebra::Random as _;
use commonware_p2p::Address;
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Multi, multi},
};
use commonware_utils::ordered::{BiMap, Map};
use rand::{SeedableRng as _, rngs::StdRng};
use std::net::SocketAddr;

/// BLS12-381 key a validator signs classical certificates with.
pub type BlsPublicKey = <MinSig as Variant>::Public;

/// How to connect to one peer: the key it must hold, and the handshake and record versions.
pub type Suite = cups::Suite<multi::Suite>;

/// Upgrader that connects to each peer under the [Suite] a peer set registers for it.
pub type Handshake = Cups<Multi<PublicKey>, ChaCha20Poly1305>;

/// Private keys of one node.
///
/// ```text
///   key          names the node    handshake         certificates
///   Ed25519      always            before upgrade    -
///   BLS12-381    -                 -                 before upgrade
///   ML-DSA       -                 after upgrade     after upgrade
/// ```
#[derive(Clone)]
pub struct Keys {
    /// Ed25519 key. Its public key is the name of the node.
    pub identity: ed25519::PrivateKey,

    /// BLS12-381 key.
    pub bls: Private,

    /// ML-DSA key.
    pub ml_dsa: MlDsaPrivateKey,
}

impl Keys {
    /// Derives the three keys of a node from `seed`.
    ///
    /// # Warning
    ///
    /// Anyone who knows the seed knows the keys. Use this only in examples and tests.
    pub fn from_seed(seed: u64) -> Self {
        Self {
            identity: ed25519::PrivateKey::from_seed(seed),
            bls: Private::random(StdRng::seed_from_u64(seed)),
            ml_dsa: MlDsaPrivateKey::from_seed(seed),
        }
    }

    /// Returns the public keys of the node.
    pub fn identity(&self) -> Identity {
        Identity {
            name: self.identity.public_key(),
            bls: compute_public::<MinSig>(&self.bls),
            ml_dsa: self.ml_dsa.public_key(),
        }
    }

    /// Returns the upgrader of the node. It holds one configuration for each [Era] and runs
    /// the one that the suite of a peer selects.
    pub fn handshake(&self) -> Handshake {
        let handshake = Multi::new(
            self.identity.public_key(),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
        )
        .with(self.identity.clone(), sake::X25519, sake::Version::V0)
        .with(self.ml_dsa.clone(), KEM, sake::Version::V2);
        Cups::new(handshake, cups::Version::V1)
    }
}

/// Public keys of one node.
#[derive(Clone, Debug)]
pub struct Identity {
    /// Name of the node.
    pub name: PublicKey,

    /// BLS12-381 key.
    pub bls: BlsPublicKey,

    /// ML-DSA key.
    pub ml_dsa: MlDsaPublicKey,
}

impl Identity {
    /// Returns the suite that peers connect to this node under in `era`.
    pub fn suite(&self, era: Era) -> Suite {
        match era {
            Era::Classical => cups::Suite {
                handshake: multi::Suite::new(
                    self.name.clone(),
                    &sake::X25519,
                    Some(sake::Version::V0),
                ),
                version: Some(cups::Version::V0),
            },
            Era::PostQuantum => cups::Suite {
                handshake: multi::Suite::new(self.ml_dsa.clone(), &KEM, Some(sake::Version::V2)),
                version: Some(cups::Version::V1),
            },
        }
    }
}

/// Returns the era `suite` belongs to. The record version tells the suites of [Identity::suite]
/// apart.
pub const fn era(suite: &Suite) -> Era {
    match suite.version {
        Some(cups::Version::V0) => Era::Classical,
        _ => Era::PostQuantum,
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

/// Certificate schemes of one node, one for each [Era].
#[derive(Clone)]
pub struct Schemes {
    /// Scheme of [Era::Classical].
    pub classical: Bls,

    /// Scheme of [Era::PostQuantum].
    pub post_quantum: MlDsa,
}

/// Everything the nodes of one network agree on.
#[derive(Clone, Debug)]
pub struct Network {
    /// When the network changes its cryptography.
    pub plan: Plan,

    /// Nodes that vote, in every epoch.
    pub validators: Vec<Peer>,

    /// Nodes that follow the chain without voting.
    pub observers: Vec<Peer>,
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
    /// Every node is a primary peer, so every node dials every other. A validator therefore
    /// reaches an observer that is behind the upgrade.
    pub fn peer_set(&self, era: Era) -> Map<PublicKey, (Address, Suite)> {
        let peers: Vec<_> = self
            .peers()
            .map(|peer| {
                let address = Address::Symmetric(peer.address);
                (
                    peer.identity.name.clone(),
                    (address, peer.identity.suite(era)),
                )
            })
            .collect();
        Map::try_from(peers).expect("every node must have a distinct name")
    }

    /// Returns the schemes `keys` votes with. A node whose keys are not those of a validator
    /// gets schemes that only verify.
    pub fn schemes(&self, keys: &Keys) -> Schemes {
        let bls = self.bls_participants();
        let ml_dsa = self.ml_dsa_participants();
        Schemes {
            classical: Bls::signer(NAMESPACE, bls.clone(), keys.bls.clone())
                .unwrap_or_else(|| Bls::verifier(NAMESPACE, bls)),
            post_quantum: MlDsa::signer(NAMESPACE, ml_dsa.clone(), keys.ml_dsa.clone())
                .unwrap_or_else(|| MlDsa::verifier(NAMESPACE, ml_dsa)),
        }
    }

    /// Returns the provider marshal verifies certificates with. `schedule` names the scheme of
    /// each epoch the node has entered.
    pub fn provider(&self, schedule: either::Schedule) -> Provider {
        either::Provider::new(
            schedule,
            ConstantProvider::new(Bls::verifier(NAMESPACE, self.bls_participants())),
            ConstantProvider::new(MlDsa::verifier(NAMESPACE, self.ml_dsa_participants())),
        )
    }

    /// Returns the BLS12-381 key of each validator.
    ///
    /// A network that takes these keys from untrusted parties must check a proof of possession
    /// for each before it builds a scheme from them.
    fn bls_participants(&self) -> BiMap<PublicKey, BlsPublicKey> {
        let participants: Vec<_> = self
            .validators
            .iter()
            .cloned()
            .map(|peer| (peer.identity.name, peer.identity.bls))
            .collect();
        BiMap::try_from(participants).expect("validators must have distinct keys")
    }

    /// Returns the ML-DSA key of each validator.
    fn ml_dsa_participants(&self) -> BiMap<PublicKey, MlDsaPublicKey> {
        let participants: Vec<_> = self
            .validators
            .iter()
            .cloned()
            .map(|peer| (peer.identity.name, peer.identity.ml_dsa))
            .collect();
        BiMap::try_from(participants).expect("validators must have distinct keys")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::types::Epoch;
    use commonware_cryptography::certificate::Scheme as _;
    use commonware_utils::NZU64;
    use std::net::{IpAddr, Ipv4Addr};

    /// Returns a network of three validators and one observer, derived from seeds 0 to 3.
    fn network() -> Network {
        let plan = Plan {
            epoch_length: NZU64!(10),
            upgrade_epoch: Epoch::new(2),
        };
        Network::from_seeds(plan, 3, 1, |seed| {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000 + seed as u16)
        })
    }

    /// Checks that a validator gets schemes that sign in both eras and an observer gets
    /// schemes that only verify.
    #[test]
    fn validators_sign_and_observers_verify() {
        let network = network();
        let validator = network.schemes(&Keys::from_seed(0));
        assert!(validator.classical.me().is_some());
        assert!(validator.post_quantum.me().is_some());

        let observer = network.schemes(&Keys::from_seed(3));
        assert!(observer.classical.me().is_none());
        assert!(observer.post_quantum.me().is_none());
    }

    /// Checks that the two suites of a node differ, that each maps back to its era, and that a
    /// peer set names every node.
    #[test]
    fn suites_follow_the_era() {
        let network = network();
        for peer in network.peers() {
            let classical = peer.identity.suite(Era::Classical);
            let post_quantum = peer.identity.suite(Era::PostQuantum);
            assert!(classical != post_quantum);
            assert_eq!(era(&classical), Era::Classical);
            assert_eq!(era(&post_quantum), Era::PostQuantum);
        }
        assert_eq!(network.peer_set(Era::Classical).len(), 4);
        assert_eq!(network.peer_set(Era::PostQuantum).len(), 4);
    }
}

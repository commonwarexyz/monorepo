//! JSON node and network configuration shared by all subcommands.

use commonware_codec::{DecodeExt as _, Encode};
use commonware_cryptography::{
    Signer,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_formatting::{from_hex, hex};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::{fs, net::SocketAddr, path::Path};

/// Per-node config stored in `node.json`: signer and listen/dial addresses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    #[serde(with = "hex_private_key")]
    pub signer: PrivateKey,
    pub listen: SocketAddr,
    pub dial: SocketAddr,
}

impl NodeConfig {
    /// Read the node config from `node.json` in `node_dir`.
    pub fn load(node_dir: &Path) -> anyhow::Result<Self> {
        read_json(&node_dir.join("node.json"))
    }

    /// Public key of the node's signer.
    pub fn public_key(&self) -> PublicKey {
        self.signer.public_key()
    }

    /// Node config with listen and dial both on localhost at `port`.
    #[cfg(test)]
    pub const fn localhost(signer: PrivateKey, port: u16) -> Self {
        use std::net::{IpAddr, Ipv4Addr};

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        Self {
            signer,
            listen: addr,
            dial: addr,
        }
    }
}

/// Shared network config stored in `network.json`: ordered participants,
/// committee size, and peer dial addresses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(with = "hex_public_keys")]
    pub participants: Vec<PublicKey>,
    pub committee_size: usize,
    pub peers: Vec<PeerConfig>,
}

impl NetworkConfig {
    /// Read the network config from `network.json` in `node_dir`.
    pub fn load(node_dir: &Path) -> anyhow::Result<Self> {
        read_json(&node_dir.join("network.json"))
    }

    /// Check participant and committee size invariants.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.participants.is_empty() {
            anyhow::bail!("participants must not be empty");
        }
        if self.committee_size == 0 {
            anyhow::bail!("committee size must not be zero");
        }
        if self.committee_size > self.participants.len() {
            anyhow::bail!("committee size exceeds participant count");
        }
        Ok(())
    }

    /// Handshake suite shared by bootstrappers and tracked peer sets.
    pub fn suite() -> commonware_stream::SakeCupsSuite {
        commonware_stream::SakeCupsSuite::keyed::<PublicKey, _>(
            commonware_stream::sake::X25519,
            commonware_stream::sake::Version::V1,
            commonware_stream::cups::Version::V1,
        )
    }

    /// Dial addresses and suites for every peer except `local`.
    pub fn bootstrappers(
        &self,
        local: &PublicKey,
    ) -> Vec<
        commonware_p2p::authenticated::discovery::Bootstrapper<
            PublicKey,
            commonware_stream::SakeCupsSuite,
        >,
    > {
        let suite = Self::suite();
        self.peers
            .iter()
            .filter(|peer| &peer.public_key != local)
            .map(|peer| (peer.public_key.clone(), peer.dial.into(), suite.clone()))
            .collect()
    }
}

/// DKG peer manager that registers every epoch peer on a discovery oracle under
/// [`NetworkConfig::suite`].
#[derive(Clone, Debug)]
pub struct DiscoveryManager {
    oracle: commonware_p2p::authenticated::discovery::Oracle<
        PublicKey,
        commonware_stream::SakeCupsSuite,
    >,
    suite: commonware_stream::SakeCupsSuite,
}

impl DiscoveryManager {
    pub fn new(
        oracle: commonware_p2p::authenticated::discovery::Oracle<
            PublicKey,
            commonware_stream::SakeCupsSuite,
        >,
    ) -> Self {
        Self {
            oracle,
            suite: NetworkConfig::suite(),
        }
    }
}

impl commonware_p2p::Provider for DiscoveryManager {
    type Name = PublicKey;

    async fn peer_set(
        &mut self,
        id: u64,
    ) -> Option<commonware_p2p::TrackedPeers<commonware_utils::ordered::Set<Self::Name>>> {
        self.oracle.peer_set(id).await
    }

    async fn subscribe(&mut self) -> commonware_p2p::PeerSetSubscription<Self::Name> {
        self.oracle.subscribe().await
    }
}

impl commonware_p2p::Blocker for DiscoveryManager {
    type Name = PublicKey;

    fn block(&mut self, public_key: Self::Name) -> commonware_actor::Feedback {
        #[allow(
            clippy::disallowed_methods,
            reason = "forwards a block the caller already logged through block!"
        )]
        self.oracle.block(public_key)
    }

    fn blocked(&mut self) -> commonware_p2p::BlockedSubscription<Self::Name> {
        self.oracle.blocked()
    }
}

impl commonware_glue::dkg::network::Manager for DiscoveryManager {
    type Directory = commonware_utils::sequence::Unit;
    type Error = std::convert::Infallible;

    fn track(
        &mut self,
        epoch: commonware_consensus::types::Epoch,
        peers: commonware_p2p::TrackedPeers<commonware_utils::ordered::Set<Self::Name>>,
        _directory: &Self::Directory,
    ) -> Result<(), Self::Error> {
        use commonware_p2p::Manager as _;
        let map = |set: commonware_utils::ordered::Set<PublicKey>| {
            commonware_utils::ordered::Map::from_iter_dedup(
                set.into_iter().map(|k| (k, self.suite.clone())),
            )
        };
        let peers = commonware_p2p::TrackedPeers::new(map(peers.primary), map(peers.secondary));
        let _ = self.oracle.track(epoch.get(), peers);
        Ok(())
    }
}

/// Dial address for one participant.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerConfig {
    #[serde(with = "hex_public_key")]
    pub public_key: PublicKey,
    pub dial: SocketAddr,
}

/// Read a JSON value from `path`.
pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> anyhow::Result<T> {
    let contents = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&contents)?)
}

/// Write `value` to `path` as pretty-printed JSON.
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    let contents = serde_json::to_string_pretty(value)?;
    fs::write(path, contents)?;
    Ok(())
}

/// Serde codec for a hex-encoded [`PrivateKey`].
mod hex_private_key {
    use super::*;

    pub fn serialize<S: Serializer>(value: &PrivateKey, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(&value.encode()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PrivateKey, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let bytes = from_hex(&raw).ok_or_else(|| D::Error::custom("invalid hex"))?;
        PrivateKey::decode(bytes).map_err(D::Error::custom)
    }
}

/// Serde codec for a hex-encoded [`PublicKey`].
mod hex_public_key {
    use super::*;

    pub fn serialize<S: Serializer>(value: &PublicKey, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(&value.encode()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PublicKey, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let bytes = from_hex(&raw).ok_or_else(|| D::Error::custom("invalid hex"))?;
        PublicKey::decode(bytes).map_err(D::Error::custom)
    }
}

/// Serde codec for a list of hex-encoded [`PublicKey`]s.
mod hex_public_keys {
    use super::*;

    pub fn serialize<S: Serializer>(value: &[PublicKey], serializer: S) -> Result<S::Ok, S::Error> {
        let values = value
            .iter()
            .map(|key| hex(&key.encode()))
            .collect::<Vec<_>>();
        values.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<PublicKey>, D::Error> {
        let values = Vec::<String>::deserialize(deserializer)?;
        values
            .into_iter()
            .map(|raw| {
                let bytes = from_hex(&raw).ok_or_else(|| D::Error::custom("invalid hex"))?;
                PublicKey::decode(bytes).map_err(D::Error::custom)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_math::algebra::Random;
    use commonware_utils::test_rng;

    #[test]
    fn config_roundtrip() {
        let mut rng = test_rng();
        let signer = PrivateKey::random(&mut rng);
        let public_key = signer.public_key();
        let node = NodeConfig::localhost(signer, 3000);
        let network = NetworkConfig {
            participants: vec![public_key.clone()],
            committee_size: 1,
            peers: vec![PeerConfig {
                public_key,
                dial: node.dial,
            }],
        };

        let node_encoded = serde_json::to_string(&node).unwrap();
        let node_decoded = serde_json::from_str::<NodeConfig>(&node_encoded).unwrap();
        assert_eq!(node.public_key(), node_decoded.public_key());

        let network_encoded = serde_json::to_string(&network).unwrap();
        let network_decoded = serde_json::from_str::<NetworkConfig>(&network_encoded).unwrap();
        assert_eq!(network.participants, network_decoded.participants);
        assert_eq!(network.committee_size, network_decoded.committee_size);
    }
}

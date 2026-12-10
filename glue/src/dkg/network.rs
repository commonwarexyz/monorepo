//! Transport-neutral peer activation for DKG.
//!
//! DKG peer identities are key-only in every ceremony artifact and wire
//! message. Transports that need more than a public key to dial a peer (like
//! [`commonware_p2p::authenticated::lookup`]) use an epoch-scoped [`Directory`]
//! carried in-band by [`EpochInfo`]: the final block of each epoch embeds the
//! next epoch's directory.
//!
//! Activation never consults application state: [`Manager::track`] receives
//! only an epoch's peer set and the directory embedded in its [`EpochInfo`].
//! See [Peer Activation](crate::dkg#peer-activation) for when each component
//! activates an epoch.
//!
//! [`EpochInfo`]: crate::dkg::types::EpochInfo

use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, MaxEncodeSize, RangeCfg, Read, Write,
};
use commonware_consensus::types::Epoch;
use commonware_p2p::{
    Address, AddressableManager as P2pAddressableManager, Manager as P2pManager, Provider,
    TrackedPeers,
};
use commonware_utils::{
    Array,
    ordered::{Map, Set},
    sequence::Unit,
};
use std::{convert::Infallible, fmt, fmt::Debug};
use thiserror::Error;

/// Epoch-scoped reachability data for DKG participants, carried in-band by
/// [`EpochInfo`](crate::dkg::types::EpochInfo).
///
/// A directory is part of the agreed epoch artifact, so all honest nodes use the
/// same directory for an epoch. It MUST contain exactly the epoch's dealers,
/// players, and next players. Decoding an
/// [`EpochInfo`](crate::dkg::types::EpochInfo) rejects a directory for which
/// [`matches`](Self::matches) returns `false`.
pub trait Directory<N: Array>:
    Clone + Debug + Eq + Send + Sync + 'static + Read + Write + EncodeSize
{
    /// Derives codec configuration for a directory containing exactly `peers`.
    fn codec_config(peers: &Set<N>) -> Self::Cfg;

    /// Returns an upper bound on the encoded size of a directory containing at most `peers` peers.
    fn max_encode_size(peers: usize) -> usize;

    /// Returns whether the directory contains exactly `peers`.
    fn matches(&self, peers: &Set<N>) -> bool;
}

/// Key-only directory for transports that dial by public key alone.
impl<N: Array> Directory<N> for Unit {
    fn codec_config(_: &Set<N>) -> Self::Cfg {}

    fn max_encode_size(_: usize) -> usize {
        Self::MAX_ENCODE_SIZE
    }

    fn matches(&self, _: &Set<N>) -> bool {
        true
    }
}

/// Address directory for transports that dial by [`Address`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addresses<N: Array>(Map<N, Address>);

impl<N: Array> Addresses<N> {
    /// Returns the address recorded for `peer`, if any.
    pub fn get(&self, peer: &N) -> Option<&Address> {
        self.0.get_value(peer)
    }

    /// Returns the inner address map.
    pub fn into_inner(self) -> Map<N, Address> {
        self.0
    }
}

impl<N: Array> From<Map<N, Address>> for Addresses<N> {
    fn from(addresses: Map<N, Address>) -> Self {
        Self(addresses)
    }
}

impl<N: Array> FromIterator<(N, Address)> for Addresses<N> {
    fn from_iter<I: IntoIterator<Item = (N, Address)>>(iter: I) -> Self {
        Self(Map::from_iter_dedup(iter))
    }
}

impl<N: Array> Write for Addresses<N> {
    fn write(&self, writer: &mut impl bytes::BufMut) {
        self.0.write(writer);
    }
}

impl<N: Array> EncodeSize for Addresses<N> {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

impl<N: Array> Read for Addresses<N> {
    /// Number of address entries accepted by the decoder.
    ///
    /// An [`EpochInfo`](crate::dkg::types::EpochInfo) derives an exact bound
    /// from the union of its dealers, players, and next players.
    type Cfg = RangeCfg<usize>;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self(Map::read_cfg(buf, &(*cfg, (), ()))?))
    }
}

impl<N: Array> Directory<N> for Addresses<N> {
    fn codec_config(peers: &Set<N>) -> Self::Cfg {
        RangeCfg::exact(peers.len())
    }

    fn max_encode_size(peers: usize) -> usize {
        Map::<N, Address>::max_encode_size(peers, Address::MAX_ENCODE_SIZE)
    }

    fn matches(&self, peers: &Set<N>) -> bool {
        self.0.keys() == peers
    }
}

#[cfg(feature = "arbitrary")]
impl<N: Array> arbitrary::Arbitrary<'_> for Addresses<N>
where
    N: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self(u.arbitrary()?))
    }
}

/// Activates the peers of a DKG epoch.
pub trait Manager: Provider {
    /// In-band reachability data consumed when activating an epoch.
    type Directory: Directory<Self::Name>;

    /// Error returned when a peer set cannot be activated.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Activates `peers` for `epoch` using the epoch's `directory`.
    fn track(
        &mut self,
        epoch: Epoch,
        peers: TrackedPeers<Set<Self::Name>>,
        directory: &Self::Directory,
    ) -> Result<(), Self::Error>;
}

/// Key-only peer managers ignore the directory and never fail.
///
/// Only managers whose `Suite` is the unit type are covered. A network with
/// real suites implements [`Manager`] itself and registers each peer set under
/// one entry.
impl<M: P2pManager<Suite = ()>> Manager for M {
    type Directory = Unit;
    type Error = Infallible;

    fn track(
        &mut self,
        epoch: Epoch,
        peers: TrackedPeers<Set<Self::Name>>,
        _directory: &Self::Directory,
    ) -> Result<(), Self::Error> {
        let _ = P2pManager::track(self, epoch.get(), peers);
        Ok(())
    }
}

/// Adapts an addressable peer manager to DKG's key-only peer sets.
///
/// [`Manager::track`] resolves each tracked peer through the epoch's
/// [`Addresses`], preserving primary and secondary roles. It returns
/// [`MissingAddress`] without activating any peer if the directory omits a
/// tracked peer.
///
/// It wraps managers whose `Suite` is the unit type, so a network with real
/// suites implements [`Manager`] itself and registers each peer set under one
/// entry.
#[derive(Clone)]
pub struct AddressableManager<M> {
    manager: M,
}

impl<M> AddressableManager<M> {
    /// Wraps an addressable peer manager.
    pub const fn new(manager: M) -> Self {
        Self { manager }
    }
}

impl<M> fmt::Debug for AddressableManager<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressableManager").finish_non_exhaustive()
    }
}

impl<M> Provider for AddressableManager<M>
where
    M: P2pAddressableManager,
{
    type Name = M::Name;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
        self.manager.peer_set(id).await
    }

    async fn subscribe(&mut self) -> commonware_p2p::PeerSetSubscription<Self::Name> {
        self.manager.subscribe().await
    }
}

/// The epoch directory omitted a tracked peer.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("epoch directory omitted peer {0:?}")]
pub struct MissingAddress<N: Array>(pub N);

impl<M> Manager for AddressableManager<M>
where
    M: P2pAddressableManager<Suite = ()>,
{
    type Directory = Addresses<M::Name>;
    type Error = MissingAddress<M::Name>;

    fn track(
        &mut self,
        epoch: Epoch,
        peers: TrackedPeers<Set<Self::Name>>,
        directory: &Self::Directory,
    ) -> Result<(), Self::Error> {
        let primary = resolve(&peers.primary, directory)?;
        let secondary = resolve(&peers.secondary, directory)?;
        let peers = TrackedPeers::new(primary, secondary);

        let _ = self.manager.track(epoch.get(), peers);
        Ok(())
    }
}

fn resolve<N: Array>(
    peers: &Set<N>,
    directory: &Addresses<N>,
) -> Result<Map<N, Address>, MissingAddress<N>> {
    let resolved = peers
        .iter()
        .map(|peer| {
            directory
                .get(peer)
                .cloned()
                .map(|address| (peer.clone(), address))
                .ok_or_else(|| MissingAddress(peer.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Map::from_iter_dedup(resolved))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_actor::Feedback;
    use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519};
    use commonware_macros::test_traced;
    use commonware_p2p::{
        AddressedPeerSet, PeerSet, PeerSetSubscription, Receiver as _, Recipients, Sender as _,
        authenticated::lookup,
    };
    use commonware_runtime::{
        Clock as _, Quota, Runner as _, Spawner as _, Supervisor as _, deterministic,
    };
    use commonware_stream::{
        Entry as _, SakeCups,
        cups::{self, Cups},
        sake::{self, Sake},
    };
    use commonware_utils::{NZU32, NZUsize, channel::mpsc, sync::Mutex};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    type PublicKey = ed25519::PublicKey;
    type Tracked = Arc<Mutex<Vec<(u64, TrackedPeers<Set<PublicKey>>)>>>;
    type AddressableTracked = Arc<Mutex<Vec<(u64, TrackedPeers<Map<PublicKey, Address>>)>>>;

    /// Entry of the legacy protocol: peers named by their Ed25519 keys at SAKE V1 and CUPS V1.
    type Legacy = cups::Entry<sake::Keyed<PublicKey, sake::X25519>>;

    #[derive(Clone, Debug)]
    struct TestManager {
        feedback: Feedback,
        tracked: Tracked,
        addressable: AddressableTracked,
    }

    impl TestManager {
        fn new(feedback: Feedback) -> Self {
            Self {
                feedback,
                tracked: Arc::default(),
                addressable: Arc::default(),
            }
        }
    }

    impl Provider for TestManager {
        type Name = PublicKey;

        async fn peer_set(&mut self, _id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
            None
        }

        async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
            let (_, receiver) = mpsc::unbounded_channel();
            receiver
        }
    }

    impl P2pManager for TestManager {
        type Suite = ();

        fn track<R>(&mut self, id: u64, peers: R) -> Feedback
        where
            R: Into<PeerSet<Self::Name, Self::Suite>> + Send,
        {
            let peers = peers.into().into_inner();
            self.tracked.lock().push((
                id,
                TrackedPeers::new(peers.primary.into_keys(), peers.secondary.into_keys()),
            ));
            self.feedback
        }
    }

    #[derive(Clone, Debug)]
    struct AddressableTestManager(TestManager);

    impl Provider for AddressableTestManager {
        type Name = PublicKey;

        async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
            self.0.peer_set(id).await
        }

        async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
            self.0.subscribe().await
        }
    }

    impl P2pAddressableManager for AddressableTestManager {
        type Suite = ();

        fn track<R>(&mut self, id: u64, peers: R) -> Feedback
        where
            R: Into<AddressedPeerSet<Self::Name, Self::Suite>> + Send,
        {
            let peers = peers.into().into_inner();
            let peers = TrackedPeers::new(
                peers.primary.map_values_into(|_, (addr, ())| addr),
                peers.secondary.map_values_into(|_, (addr, ())| addr),
            );
            self.0.addressable.lock().push((id, peers));
            self.0.feedback
        }

        fn overwrite(&mut self, _peers: Map<Self::Name, Address>) -> Feedback {
            self.0.feedback
        }
    }

    fn key(seed: u8) -> PublicKey {
        ed25519::PrivateKey::from_seed(seed.into()).public_key()
    }

    fn address(port: u16) -> Address {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port).into()
    }

    fn peers() -> (TrackedPeers<Set<PublicKey>>, [PublicKey; 4]) {
        let keys = [key(1), key(2), key(3), key(4)];
        let peers = TrackedPeers::new(
            Set::from_iter_dedup([keys[0].clone(), keys[1].clone()]),
            Set::from_iter_dedup([keys[1].clone(), keys[2].clone()]),
        );
        (peers, keys)
    }

    #[test]
    fn key_only_manager_tracks_peers() {
        let (peers, _) = peers();
        let mut manager = TestManager::new(Feedback::Closed);
        assert_eq!(
            Manager::track(&mut manager, Epoch::new(7), peers.clone(), &Unit),
            Ok(())
        );
        assert_eq!(manager.tracked.lock()[0], (7, peers));
    }

    #[test]
    fn addressable_provider_delegates() {
        deterministic::Runner::default().start(|_| async move {
            let inner = TestManager::new(Feedback::Ok);
            let mut manager = AddressableManager::new(AddressableTestManager(inner));

            assert!(manager.peer_set(7).await.is_none());
            assert!(manager.subscribe().await.is_closed());
        });
    }

    #[test]
    fn key_only_directory_matches_any_peer_set() {
        let (peers, _) = peers();
        assert!(Directory::matches(&Unit, &peers.union()));
    }

    #[test]
    fn addresses_requires_exact_peer_set() {
        let (peers, keys) = peers();
        let directory =
            Addresses::from_iter([(keys[0].clone(), address(1)), (keys[1].clone(), address(2))]);
        assert!(directory.matches(&peers.primary));
        assert!(!directory.matches(&peers.union()));
        assert!(!directory.matches(&Set::from_iter_dedup([keys[0].clone()])));
    }

    #[test]
    fn addressable_mapping_preserves_roles() {
        let (peers, keys) = peers();
        let directory = |offset: u16| {
            Addresses::from_iter([
                (keys[0].clone(), address(offset + 1)),
                (keys[1].clone(), address(offset + 2)),
                (keys[2].clone(), address(offset + 3)),
            ])
        };
        let inner = TestManager::new(Feedback::Ok);
        let tracked = inner.addressable.clone();
        let mut manager = AddressableManager::new(AddressableTestManager(inner));

        Manager::track(&mut manager, Epoch::new(9), peers.clone(), &directory(0)).unwrap();
        Manager::track(&mut manager, Epoch::new(10), peers.clone(), &directory(10)).unwrap();

        let tracked = tracked.lock();
        assert_eq!(tracked.len(), 2);
        assert_eq!(tracked[0].0, 9);
        assert_eq!(tracked[0].1.primary.keys(), &peers.primary);
        assert_eq!(tracked[0].1.secondary.keys(), &peers.secondary);
        assert_eq!(tracked[0].1.primary.get_value(&keys[0]), Some(&address(1)));
        assert_eq!(tracked[0].1.primary.get_value(&keys[1]), Some(&address(2)));
        assert_eq!(
            tracked[0].1.secondary.get_value(&keys[1]),
            Some(&address(2))
        );
        assert_eq!(
            tracked[0].1.secondary.get_value(&keys[2]),
            Some(&address(3))
        );
        assert_eq!(tracked[1].0, 10);
        assert_eq!(tracked[1].1.primary.keys(), &peers.primary);
        assert_eq!(tracked[1].1.secondary.keys(), &peers.secondary);
        assert_eq!(tracked[1].1.primary.get_value(&keys[0]), Some(&address(11)));
        assert_eq!(tracked[1].1.primary.get_value(&keys[1]), Some(&address(12)));
        assert_eq!(
            tracked[1].1.secondary.get_value(&keys[1]),
            Some(&address(12))
        );
        assert_eq!(
            tracked[1].1.secondary.get_value(&keys[2]),
            Some(&address(13))
        );
    }

    #[test]
    fn missing_address_prevents_registration() {
        let (peers, keys) = peers();

        let inner = TestManager::new(Feedback::Ok);
        let tracked = inner.addressable.clone();
        let mut manager = AddressableManager::new(AddressableTestManager(inner));
        let directory = Addresses::from_iter([(keys[0].clone(), address(1))]);
        assert_eq!(
            Manager::track(&mut manager, Epoch::new(1), peers, &directory),
            Err(MissingAddress(keys[1].clone()))
        );
        assert!(tracked.lock().is_empty());
    }

    #[test_traced]
    fn lookup_secondary_dials_primary_and_receives_response() {
        let executor = deterministic::Runner::timed(std::time::Duration::from_secs(10));
        executor.start(|context| async move {
            let dealer_signer = ed25519::PrivateKey::from_seed(10);
            let participant_signer = ed25519::PrivateKey::from_seed(11);
            let dealer_key = dealer_signer.public_key();
            let participant_key = participant_signer.public_key();
            let dealer_socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6100);
            let participant_socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6101);
            let directory = Addresses::from_iter([
                (dealer_key.clone(), Address::Symmetric(dealer_socket)),
                (
                    participant_key.clone(),
                    Address::Asymmetric {
                        ingress: participant_socket.into(),
                        egress: participant_socket,
                    },
                ),
            ]);
            let peers = TrackedPeers::new(
                Set::from_iter_dedup([dealer_key.clone()]),
                Set::from_iter_dedup([participant_key.clone()]),
            );

            let dealer_upgrader = Cups::<_, ChaCha20Poly1305>::new(
                Sake::new(
                    dealer_signer.public_key(),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .with(dealer_signer, sake::X25519),
            );
            let participant_upgrader = Cups::<_, ChaCha20Poly1305>::new(
                Sake::new(
                    participant_signer.public_key(),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .with(participant_signer, sake::X25519),
            );
            let legacy = |upgrader: &SakeCups<PublicKey, ChaCha20Poly1305>| -> Legacy {
                upgrader.keyed(sake::X25519, sake::Legacy::V1, cups::Version::V1)
            };
            let dealer_entry = legacy(&dealer_upgrader);
            let participant_entry = legacy(&participant_upgrader);
            let (mut dealer_network, dealer_oracle) = lookup::Network::new(
                context.child("dealer"),
                lookup::Config::local(
                    dealer_upgrader,
                    b"_COMMONWARE_GLUE_DKG_LOOKUP_TEST",
                    dealer_socket,
                    NZUsize!(2),
                    1024,
                    NZUsize!(1_000),
                ),
            );
            let (mut participant_network, participant_oracle) = lookup::Network::new(
                context.child("participant"),
                lookup::Config::local(
                    participant_upgrader,
                    b"_COMMONWARE_GLUE_DKG_LOOKUP_TEST",
                    participant_socket,
                    NZUsize!(2),
                    1024,
                    NZUsize!(1_000),
                ),
            );
            let (mut dealer_sender, mut dealer_receiver) =
                dealer_network.register(0, Quota::per_second(NZU32!(100)));
            let (mut participant_sender, mut participant_receiver) =
                participant_network.register(0, Quota::per_second(NZU32!(100)));

            #[derive(Clone, Debug)]
            struct FixedSuiteLookup {
                oracle: lookup::Oracle<PublicKey, commonware_stream::SakeCupsSuite>,
                entry: Legacy,
            }
            impl Provider for FixedSuiteLookup {
                type Name = PublicKey;
                async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
                    self.oracle.peer_set(id).await
                }
                async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
                    self.oracle.subscribe().await
                }
            }
            impl P2pAddressableManager for FixedSuiteLookup {
                type Suite = ();
                fn track<R>(&mut self, id: u64, peers: R) -> Feedback
                where
                    R: Into<AddressedPeerSet<Self::Name, ()>> + Send,
                {
                    let peers = peers.into().into_inner();
                    let peers = TrackedPeers::new(
                        peers.primary.map_values_into(|_, (addr, ())| addr),
                        peers.secondary.map_values_into(|_, (addr, ())| addr),
                    );
                    self.oracle.track(id, self.entry.peers(peers))
                }
                fn overwrite(&mut self, peers: Map<Self::Name, Address>) -> Feedback {
                    self.oracle.overwrite(peers)
                }
            }

            let mut dealer_manager = AddressableManager::new(FixedSuiteLookup {
                oracle: dealer_oracle,
                entry: dealer_entry,
            });
            let mut participant_manager = AddressableManager::new(FixedSuiteLookup {
                oracle: participant_oracle,
                entry: participant_entry,
            });
            Manager::track(
                &mut dealer_manager,
                Epoch::new(3),
                peers.clone(),
                &directory,
            )
            .unwrap();
            Manager::track(&mut participant_manager, Epoch::new(3), peers, &directory).unwrap();

            dealer_network.start();
            participant_network.start();

            let request_sender = context.child("request_sender").spawn({
                let dealer_key = dealer_key.clone();
                move |context| async move {
                    loop {
                        participant_sender.send(
                            Recipients::One(dealer_key.clone()),
                            b"request".to_vec(),
                            true,
                        );
                        context.sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            });

            let (sender, request) = dealer_receiver.recv().await.unwrap();
            request_sender.abort();
            assert_eq!(sender, participant_key);
            assert_eq!(request.as_ref(), b"request");

            let response_sender = context.child("response_sender").spawn({
                let participant_key = participant_key.clone();
                move |context| async move {
                    loop {
                        dealer_sender.send(
                            Recipients::One(participant_key.clone()),
                            b"response".to_vec(),
                            true,
                        );
                        context.sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            });

            let (sender, response) = participant_receiver.recv().await.unwrap();
            response_sender.abort();
            assert_eq!(sender, dealer_key);
            assert_eq!(response.as_ref(), b"response");
        });
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;
    use commonware_cryptography::ed25519;

    commonware_conformance::conformance_tests! {
        CodecConformance<Addresses<ed25519::PublicKey>>,
    }
}

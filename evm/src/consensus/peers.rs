//! Install voting and secondary peers from the same finalized epoch.

use crate::EvmError;
use commonware_consensus::types::Epoch;
use commonware_evm_rules::{EpochPeers, ValidatorPeer};
use commonware_p2p::{Address, AddressableManager, TrackedPeers};
use commonware_stream::Entry;
use commonware_utils::{Array, ordered::Map};
use std::net::SocketAddr;

/// Install an epoch's credentials or refresh its addresses after finalization.
/// New sets arrive oldest first. A refresh can revisit any retained set
/// and keeps every name and handshake key fixed.
pub type PeerUpdates<N, P> =
    Box<dyn FnMut(Epoch, &EpochPeers<N, P>) -> Result<(), EvmError> + Send>;

fn address<K>(peer: &ValidatorPeer<K>) -> Address {
    if peer.ingress.ip() == peer.egress {
        Address::Symmetric(peer.ingress)
    } else {
        Address::Asymmetric {
            ingress: peer.ingress.into(),
            egress: SocketAddr::new(peer.egress, peer.ingress.port()),
        }
    }
}

/// Bind one named handshake entry to every peer in a lookup set.
/// A host switching suites may supply its own [`PeerUpdates`] instead.
pub fn lookup_peers<M, E, K>(mut manager: M, entry: E) -> PeerUpdates<M::Name, ValidatorPeer<K>>
where
    M: AddressableManager,
    E: Entry<Key = K, Suite = M::Suite> + Send + 'static,
    K: Array,
{
    let mut tracked = None;
    Box::new(move |epoch, peers| {
        // Overwrite changes both dialing and inbound IP filtering. The
        // immutable handshake suite only changes on a new set index.
        if tracked.is_some_and(|latest| epoch <= latest) {
            let addresses = peers
                .validators
                .iter_pairs()
                .chain(peers.secondaries.iter_pairs())
                .map(|(name, peer)| (name.clone(), address(peer)))
                .collect::<Vec<_>>();
            let addresses = Map::try_from(addresses)
                .map_err(|_| EvmError::Config("duplicate peer name".into()))?;
            if !manager.overwrite(addresses).accepted() {
                return Err(EvmError::Closed);
            }
        } else {
            let bind =
                |_: &M::Name, peer: &ValidatorPeer<K>| (address(peer), peer.network_key.clone());
            let keyed = TrackedPeers::new(
                peers.validators.map_values(bind),
                peers.secondaries.map_values(bind),
            );
            if !manager.track(epoch.get(), entry.peers(keyed)).accepted() {
                return Err(EvmError::Closed);
            }
            tracked = Some(epoch);
        }
        Ok(())
    })
}

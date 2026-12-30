//! Translate finalized validator records into typed P2P peer sets.

use crate::EvmError;
use commonware_consensus::types::Epoch;
use commonware_evm_rules::ValidatorPeer;
use commonware_p2p::{Address, AddressableManager};
use commonware_stream::Entry;
use commonware_utils::{Array, ordered::Map};
use std::net::SocketAddr;

/// Install an epoch's credentials or refresh its addresses after finalization.
/// New sets arrive oldest first. A refresh can revisit any retained set
/// and keeps every name and handshake key fixed.
pub type PeerUpdates<N, P> = Box<dyn FnMut(Epoch, &Map<N, P>) -> Result<(), EvmError> + Send>;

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
            let addresses = peers.map_values(|_, peer| address(peer));
            if !manager.overwrite(addresses).accepted() {
                return Err(EvmError::Closed);
            }
        } else {
            let keyed = peers.map_values(|_, peer| (address(peer), peer.network_key.clone()));
            if !manager.track(epoch.get(), entry.peers(keyed)).accepted() {
                return Err(EvmError::Closed);
            }
            tracked = Some(epoch);
        }
        Ok(())
    })
}

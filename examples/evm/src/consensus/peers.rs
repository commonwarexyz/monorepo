//! Translate finalized validator records into typed P2P peer sets.

use crate::EvmError;
use commonware_consensus::types::Epoch;
use commonware_evm_rules::ValidatorPeer;
use commonware_p2p::{Address, AddressableManager};
use commonware_stream::Entry;
use commonware_utils::{Array, ordered::Map};
use std::net::SocketAddr;

/// Install an epoch's credentials or refresh its addresses after finalization.
/// A repeated epoch keeps every name and key fixed.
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
        let feedback = if tracked == Some(epoch) {
            manager.overwrite(peers.map_values(|_, peer| address(peer)))
        } else {
            if tracked.is_some_and(|previous| epoch < previous) {
                return Err(EvmError::Config("peer epoch went backwards".into()));
            }
            let keyed = peers.map_values(|_, peer| (address(peer), peer.network_key.clone()));
            manager.track(epoch.get(), entry.peers(keyed))
        };
        if !feedback.accepted() {
            return Err(EvmError::Closed);
        }
        tracked = Some(epoch);
        Ok(())
    })
}

//! Simple in-memory broadcast relay for mock applications; not a network.

use bytes::Bytes;
use commonware_cryptography::Digest;
use commonware_p2p::Recipients;
use commonware_utils::{Array, channel::mpsc, sync::Mutex};
use std::collections::{BTreeMap, btree_map::Entry};
use tracing::{error, warn};

/// Relay is a mock for distributing artifacts between applications.
pub struct Relay<D: Digest, N: Array> {
    #[allow(clippy::type_complexity)]
    recipients: Mutex<BTreeMap<N, Vec<mpsc::UnboundedSender<(D, Bytes)>>>>,
}

impl<D: Digest, N: Array> Relay<D, N> {
    /// Creates a new relay.
    pub const fn new() -> Self {
        Self {
            recipients: Mutex::new(BTreeMap::new()),
        }
    }

    /// Deregisters all recipients without clearing the payloads.
    pub fn deregister_all(&self) {
        let mut recipients = self.recipients.lock();
        recipients.clear();
    }

    /// Registers a new recipient that receives all broadcasts.
    pub fn register(&self, name: N) -> mpsc::UnboundedReceiver<(D, Bytes)> {
        let (sender, receiver) = mpsc::unbounded_channel();
        {
            let mut recipients = self.recipients.lock();
            match recipients.entry(name.clone()) {
                Entry::Vacant(vacant) => {
                    vacant.insert(vec![sender]);
                }
                Entry::Occupied(mut occupied) => {
                    warn!(?name, "duplicate registration");
                    occupied.get_mut().push(sender);
                }
            }
        }
        receiver
    }

    /// Broadcasts a payload to selected recipients.
    pub fn broadcast(&self, sender: &N, recipients: Recipients<N>, (payload, data): (D, Bytes)) {
        let channels = {
            let mut channels = Vec::new();
            let registered = self.recipients.lock();
            match recipients {
                Recipients::All | Recipients::AllBut(_) => {
                    for (name, channel) in registered.iter() {
                        if name == sender
                            || matches!(&recipients, Recipients::AllBut(peer) if peer == name)
                        {
                            continue;
                        }
                        channels.push((name.clone(), channel.clone()));
                    }
                }
                Recipients::Some(peers) => {
                    for name in peers {
                        if &name == sender {
                            continue;
                        }
                        if let Some(channel) = registered.get(&name) {
                            channels.push((name, channel.clone()));
                        }
                    }
                }
                Recipients::One(name) => {
                    if name != *sender
                        && let Some(channel) = registered.get(&name)
                    {
                        channels.push((name, channel.clone()));
                    }
                }
            }
            channels
        };
        for (recipient, listeners) in channels {
            for listener in listeners {
                if let Err(e) = listener.send((payload, data.clone())) {
                    error!(?e, ?recipient, "failed to send message to recipient");
                }
            }
        }
    }
}

impl<D: Digest, N: Array> Default for Relay<D, N> {
    fn default() -> Self {
        Self::new()
    }
}

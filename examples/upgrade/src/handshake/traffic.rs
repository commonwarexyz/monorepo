//! Lookup can refuse a connection after the handshake. Only a routed connection reads records.

use super::{Completed, Connections, PublicKey, Role, Suite};
use commonware_runtime::IoBufs;
use commonware_stream::Receiver;
use commonware_utils::channel::watch;
use std::sync::Arc;

type Endpoint = (PublicKey, Suite);
pub(super) type Traffic = watch::Sender<Vec<Arc<Receipt>>>;

/// One end of a connection that has received an authenticated record.
pub(super) struct Receipt {
    local: Endpoint,
    peer: Endpoint,
    role: Role,
}

impl Connections {
    /// Ties the receiver's first successful read to the peers and suites from this handshake.
    pub(super) fn observe<R>(
        &self,
        inner: R,
        completed: &Completed,
        own: &Suite,
        peer: &Suite,
    ) -> ObservedReceiver<R> {
        ObservedReceiver {
            inner,
            traffic: self.0.lock().traffic.clone(),
            receipt: Arc::new(Receipt {
                local: (completed.local.clone(), own.clone()),
                peer: (completed.peer.clone(), peer.clone()),
                role: completed.role,
            }),
            received: false,
        }
    }

    /// Both receivers must still be open and agree on the dialer and both suites.
    pub(crate) async fn wait_for_link(&self, a: Endpoint, b: Endpoint) {
        let mut traffic = self.0.lock().traffic.subscribe();
        traffic
            .wait_for(|active| {
                let received = |local, peer, role| {
                    active
                        .iter()
                        .any(|r| &r.local == local && &r.peer == peer && r.role == role)
                };
                let linked = |dialer, listener| {
                    received(dialer, listener, Role::Dialer)
                        && received(listener, dialer, Role::Listener)
                };
                linked(&a, &b) || linked(&b, &a)
            })
            .await
            .expect("connections held by the waiter");
    }
}

/// Reports the first successful receive until this end of the link closes.
pub struct ObservedReceiver<R> {
    inner: R,
    traffic: Traffic,
    receipt: Arc<Receipt>,
    received: bool,
}

impl<R: Receiver> Receiver for ObservedReceiver<R> {
    type Error = R::Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        let message = self.inner.recv().await?;
        if !self.received {
            self.traffic
                .send_modify(|active| active.push(self.receipt.clone()));
            self.received = true;
        }
        Ok(message)
    }
}

impl<R> Drop for ObservedReceiver<R> {
    fn drop(&mut self) {
        if self.received {
            self.traffic.send_modify(|active| {
                active.retain(|r| !Arc::ptr_eq(r, &self.receipt));
            });
        }
    }
}

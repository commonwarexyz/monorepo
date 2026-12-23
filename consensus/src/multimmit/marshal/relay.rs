//! A consensus [`Relay`](crate::Relay) that broadcasts the blocks marshal holds.
//!
//! When consensus publishes a signed header, it gives the relay the header digest. The relay asks
//! marshal's task to hand the complete block to buffered broadcast. The task reads the block from
//! memory or storage, so the relay keeps no copy, a retry finds the block for as long as custody
//! does, and the application can drop its own.

use commonware_actor::Feedback;
use commonware_cryptography::Digest;
use commonware_utils::{Array, channel::mpsc};
use core::marker::PhantomData;

/// A [`Relay`](crate::Relay) that broadcasts blocks held by marshal to every peer.
///
/// Created by [`Service::relay`](super::Service::relay). A digest marshal does not hold is not
/// broadcast.
#[derive(Clone)]
pub struct Relay<D: Digest, P: Array> {
    publications: mpsc::Sender<D>,
    _peer: PhantomData<P>,
}

impl<D: Digest, P: Array> Relay<D, P> {
    pub(super) const fn new(publications: mpsc::Sender<D>) -> Self {
        Self {
            publications,
            _peer: PhantomData,
        }
    }
}

impl<D: Digest, P: Array> crate::Relay for Relay<D, P> {
    type Digest = D;
    type Name = P;
    type Plan = ();

    fn broadcast(&mut self, digest: D, (): Self::Plan) -> Feedback {
        // Consensus asks again later for what a full queue refuses.
        self.publications
            .try_send(digest)
            .map_or(Feedback::Closed, |()| Feedback::Ok)
    }
}

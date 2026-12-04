use super::Metadata;
use crate::authenticated::lookup::actors::tracker::ingress::Releaser;
use commonware_utils::Array;

/// Reservation for a connection with a peer in the network. This is used to ensure that the peer
/// holds one connection, and one more while that connection is replaced, and that the reservation
/// is released when the peer connection fails or is closed.
#[derive(Debug)]
pub struct Reservation<P: Array> {
    /// Metadata about the reservation.
    metadata: Metadata<P>,

    /// Identifies the reservation among all those the tracker has granted.
    id: u64,

    /// Used to automatically notify the completion of the reservation when it is dropped.
    ///
    /// Stored as an `Option` to avoid unnecessary cloning by `take`ing the value.
    releaser: Option<Releaser<P>>,
}

impl<P: Array> Reservation<P> {
    /// Create a new reservation for a peer.
    pub const fn new(metadata: Metadata<P>, id: u64, releaser: Releaser<P>) -> Self {
        Self {
            metadata,
            id,
            releaser: Some(releaser),
        }
    }

    /// Returns the metadata associated with this reservation.
    pub const fn metadata(&self) -> &Metadata<P> {
        &self.metadata
    }

    /// Returns the identifier of this reservation.
    pub const fn id(&self) -> u64 {
        self.id
    }
}

impl<P: Array> Drop for Reservation<P> {
    fn drop(&mut self) {
        let mut releaser = self
            .releaser
            .take()
            .expect("Reservation::drop called twice");
        releaser.release(self.metadata.clone(), self.id);
    }
}

use super::Metadata;
use crate::authenticated::discovery::actors::tracker::ingress::Releaser;
use commonware_utils::Array;

/// Reservation for a connection with a peer in the network. This is used to ensure that the peer
/// holds one connection, and one more while that connection is replaced, and that the reservation
/// is released when the peer connection fails or is closed.
#[derive(Debug)]
pub struct Reservation<N: Array, S> {
    /// Metadata about the reservation.
    metadata: Metadata<N>,

    /// Identifies the reservation among all those the tracker has granted.
    id: u64,

    /// Used to automatically notify the completion of the reservation when it is dropped.
    ///
    /// Stored as an `Option` to avoid unnecessary cloning by `take`ing the value.
    releaser: Option<Releaser<N, S>>,
}

impl<N: Array, S> Reservation<N, S> {
    /// Create a new reservation for a peer.
    pub const fn new(metadata: Metadata<N>, id: u64, releaser: Releaser<N, S>) -> Self {
        Self {
            metadata,
            id,
            releaser: Some(releaser),
        }
    }

    /// Returns the metadata associated with this reservation.
    pub const fn metadata(&self) -> &Metadata<N> {
        &self.metadata
    }

    /// Returns the identifier of this reservation.
    pub const fn id(&self) -> u64 {
        self.id
    }
}

impl<N: Array, S> Drop for Reservation<N, S> {
    fn drop(&mut self) {
        let mut releaser = self
            .releaser
            .take()
            .expect("Reservation::drop called twice");
        releaser.release(self.metadata.clone(), self.id);
    }
}

use super::Metadata;
use crate::authenticated::lookup::actors::tracker::ingress::Releaser;
use commonware_utils::Array;

/// Reservation for a peer in the network. This is used to ensure that the peer is reserved only
/// once, and that the reservation is released when the peer connection fails or is closed.
#[derive(Debug)]
pub struct Reservation<N: Array> {
    /// Metadata about the reservation.
    metadata: Metadata<N>,

    /// Used to automatically notify the completion of the reservation when it is dropped.
    ///
    /// Stored as an `Option` to avoid unnecessary cloning by `take`ing the value.
    releaser: Option<Releaser<N>>,
}

impl<N: Array> Reservation<N> {
    /// Create a new reservation for a peer.
    pub const fn new(metadata: Metadata<N>, releaser: Releaser<N>) -> Self {
        Self {
            metadata,
            releaser: Some(releaser),
        }
    }

    /// Returns the metadata associated with this reservation.
    pub const fn metadata(&self) -> &Metadata<N> {
        &self.metadata
    }
}

impl<N: Array> Drop for Reservation<N> {
    fn drop(&mut self) {
        let mut releaser = self
            .releaser
            .take()
            .expect("Reservation::drop called twice");
        releaser.release(self.metadata.clone());
    }
}

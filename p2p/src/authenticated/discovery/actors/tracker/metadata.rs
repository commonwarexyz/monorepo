use crate::Ingress;
use commonware_utils::Array;

/// Metadata for a peer connection.
#[derive(Clone, Debug)]
pub enum Metadata<N: Array> {
    /// We are the Dialer.
    ///
    /// Contains:
    /// - The name of the peer.
    /// - The ingress address of the peer.
    /// - The timestamp of the discovered record dialed, or `None` for a bootstrapper address.
    Dialer(N, Ingress, Option<u64>),

    /// We are the Listener.
    ///
    /// Contains:
    /// - The name of the peer.
    Listener(N),
}

impl<N: Array> Metadata<N> {
    /// Get the name of the peer associated with this metadata.
    pub const fn public_key(&self) -> &N {
        match self {
            Self::Dialer(public_key, _, _) => public_key,
            Self::Listener(public_key) => public_key,
        }
    }
}

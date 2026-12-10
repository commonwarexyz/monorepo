use crate::Ingress;
use commonware_utils::Array;

/// Metadata for a peer connection.
#[derive(Clone, Debug)]
pub enum Metadata<N: Array> {
    /// We are the Dialer.
    ///
    /// Contains:
    /// - The public key of the peer.
    /// - The ingress address of the peer.
    Dialer(N, Ingress),

    /// We are the Listener.
    ///
    /// Contains:
    /// - The public key of the peer.
    Listener(N),
}

impl<N: Array> Metadata<N> {
    /// Get the public key of the peer associated with this metadata.
    pub const fn public_key(&self) -> &N {
        match self {
            Self::Dialer(public_key, _) => public_key,
            Self::Listener(public_key) => public_key,
        }
    }
}

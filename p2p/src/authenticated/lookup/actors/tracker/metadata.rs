use commonware_utils::Array;

/// Metadata for a peer connection.
#[derive(Clone, Debug)]
pub enum Metadata<P: Array> {
    /// We are the Dialer.
    Dialer(P),

    /// We are the Listener.
    Listener(P),
}

impl<P: Array> Metadata<P> {
    /// Get the public key of the peer associated with this metadata.
    pub const fn public_key(&self) -> &P {
        match self {
            Self::Dialer(public_key) => public_key,
            Self::Listener(public_key) => public_key,
        }
    }
}

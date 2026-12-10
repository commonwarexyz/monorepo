use commonware_utils::Array;

/// Metadata for a peer connection.
#[derive(Clone, Debug)]
pub enum Metadata<N: Array> {
    /// We are the Dialer.
    Dialer(N),

    /// We are the Listener.
    Listener(N),
}

impl<N: Array> Metadata<N> {
    /// Get the name of the peer associated with this metadata.
    pub const fn name(&self) -> &N {
        match self {
            Self::Dialer(name) => name,
            Self::Listener(name) => name,
        }
    }
}

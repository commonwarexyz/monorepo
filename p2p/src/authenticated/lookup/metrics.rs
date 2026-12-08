use crate::{Channel, authenticated::connection::Label};
use commonware_runtime::telemetry::metrics::EncodeStruct;
use commonware_utils::Array;
use std::fmt;

/// Per-peer label.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeStruct)]
pub struct Peer<N: Array> {
    pub peer: N,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum MessageType {
    Data(u64),
    Ping,
    Invalid,
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data(channel) => write!(f, "data_{channel}"),
            Self::Ping => f.write_str("ping"),
            Self::Invalid => f.write_str("invalid"),
        }
    }
}

/// Per-peer, per-message-type label.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeStruct)]
pub struct Message<N: Array> {
    pub peer: N,
    pub message: MessageType,
}

impl<N: Array> Message<N> {
    fn new(peer: &N, message: MessageType) -> Self {
        Self {
            peer: peer.clone(),
            message,
        }
    }
    pub fn new_data(peer: &N, channel: Channel) -> Self {
        Self::new(peer, MessageType::Data(channel))
    }
    pub fn new_ping(peer: &N) -> Self {
        Self::new(peer, MessageType::Ping)
    }
    pub fn new_invalid(peer: &N) -> Self {
        Self::new(peer, MessageType::Invalid)
    }
}

impl<N: Array> Label<N> for Message<N> {
    fn data(peer: &N, channel: Channel) -> Self {
        Self::new_data(peer, channel)
    }

    fn invalid(peer: &N) -> Self {
        Self::new_invalid(peer)
    }
}

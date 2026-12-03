use crate::{Channel, authenticated::connection::Label};
use commonware_runtime::telemetry::metrics::EncodeStruct;
use commonware_utils::Array;
use std::fmt;

/// Per-peer label.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeStruct)]
pub struct Peer<P: Array> {
    pub peer: P,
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
pub struct Message<P: Array> {
    pub peer: P,
    pub message: MessageType,
}

impl<P: Array> Message<P> {
    fn new(peer: &P, message: MessageType) -> Self {
        Self {
            peer: peer.clone(),
            message,
        }
    }
    pub fn new_data(peer: &P, channel: Channel) -> Self {
        Self::new(peer, MessageType::Data(channel))
    }
    pub fn new_ping(peer: &P) -> Self {
        Self::new(peer, MessageType::Ping)
    }
    pub fn new_invalid(peer: &P) -> Self {
        Self::new(peer, MessageType::Invalid)
    }
}

impl<P: Array> Label<P> for Message<P> {
    fn data(peer: &P, channel: Channel) -> Self {
        Self::new_data(peer, channel)
    }

    fn invalid(peer: &P) -> Self {
        Self::new_invalid(peer)
    }
}

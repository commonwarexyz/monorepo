use crate::Channel;
use commonware_runtime::telemetry::metrics::EncodeLabelSet;
use commonware_utils::Array;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct Message {
    pub origin: String,
    pub recipient: String,
    pub channel: Channel,
}

impl Message {
    pub fn new<N: Array>(origin: &N, recipient: &N, channel: Channel) -> Self {
        Self {
            origin: origin.to_string(),
            recipient: recipient.to_string(),
            channel,
        }
    }
}

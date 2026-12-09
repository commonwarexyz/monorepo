//! Peer

use crate::authenticated::{connection, lookup::metrics};
use commonware_codec::Error as CodecError;
use commonware_runtime::{Clock, Supervisor, telemetry::metrics::CounterFamily};
use commonware_utils::Array;
use std::num::NonZeroUsize;
use thiserror::Error;

mod actor;
pub use actor::Actor;

mod ingress;
pub use ingress::{Mailbox, Message};

pub struct Config<E: Clock + Supervisor, N: Array> {
    pub mailbox_size: NonZeroUsize,
    pub send_batch_size: NonZeroUsize,
    pub ping_frequency: std::time::Duration,
    pub max_message_size: u32,
    pub sent_messages: CounterFamily<metrics::Message<N>>,
    pub received_messages: CounterFamily<metrics::Message<N>>,
    pub rate_limited: CounterFamily<metrics::Message<N>>,
    pub limiters: connection::Limiters<E, N>,
}

#[derive(Error, Debug)]
pub enum Error<S, R> {
    #[error(transparent)]
    Connection(#[from] connection::Error),
    #[error("send failed: {0}")]
    SendFailed(S),
    #[error("receive failed: {0}")]
    ReceiveFailed(R),
    #[error("decode failed: {0}")]
    DecodeFailed(CodecError),
    #[error("unexpected failure: {0}")]
    UnexpectedFailure(commonware_runtime::Error),
}

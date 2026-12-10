//! Peer

use crate::authenticated::{
    connection,
    discovery::{
        Upgrader, metrics,
        types::{self, InfoVerifier},
    },
};
use commonware_codec::Error as CodecError;
use commonware_runtime::{Clock, Supervisor, telemetry::metrics::CounterFamily};
use std::{num::NonZeroUsize, time::Duration};
use thiserror::Error;

mod actor;
pub use actor::Actor;

mod ingress;
pub use ingress::{Mailbox, Message};

pub struct Config<E: Clock + Supervisor, U: Upgrader> {
    pub mailbox_size: NonZeroUsize,
    pub send_batch_size: NonZeroUsize,
    pub gossip_bit_vec_frequency: Duration,
    pub max_message_size: u32,
    pub max_peer_set_size: u64,
    pub peer_gossip_max_count: usize,
    pub info_verifier: InfoVerifier<U>,

    pub sent_messages: CounterFamily<metrics::Message<U::Name>>,
    pub received_messages: CounterFamily<metrics::Message<U::Name>>,
    pub rate_limited: CounterFamily<metrics::Message<U::Name>>,
    pub limiters: connection::Limiters<E, U::Name>,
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
    #[error("types: {0}")]
    Types(types::Error),
    #[error("missing greeting")]
    MissingGreeting,
    #[error("duplicate greeting")]
    DuplicateGreeting,
    #[error("greeting public key mismatch")]
    GreetingMismatch,
}

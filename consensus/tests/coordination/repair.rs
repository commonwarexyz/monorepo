use super::PublicKey;
use bytes::Bytes;
use commonware_p2p::{Receiver, Sender, simulated};
use commonware_resolver::{Consumer, Delivery, Outcome, p2p};
use commonware_runtime::deterministic;
use commonware_utils::{
    NZDuration,
    channel::{mpsc, oneshot},
    sequence::U64,
};
use std::time::Duration;

pub(super) enum Request {
    Produce(U64, oneshot::Sender<Bytes>),
    Deliver(U64, Bytes, oneshot::Sender<Outcome>),
}

#[derive(Clone)]
struct Handler(mpsc::Sender<Request>);

impl p2p::Producer for Handler {
    type Key = U64;

    fn produce(&mut self, key: U64) -> oneshot::Receiver<Bytes> {
        let (reply, receiver) = oneshot::channel();
        let _ = self.0.try_send(Request::Produce(key, reply));
        receiver
    }
}

impl Consumer for Handler {
    type Key = U64;
    type Value = Bytes;
    type Subscriber = ();
    type Outcome = Outcome;

    fn deliver(&mut self, delivery: Delivery<U64, ()>, value: Bytes) -> oneshot::Receiver<Outcome> {
        let (reply, receiver) = oneshot::channel();
        match self.0.try_reserve() {
            Ok(slot) => slot.send(Request::Deliver(delivery.key, value, reply)),
            Err(mpsc::error::TrySendError::Full(())) => {
                // Dropping the verdict would retire the fetch.
                let _ = reply.send(Outcome::Unresolved);
            }
            Err(mpsc::error::TrySendError::Closed(())) => {}
        }
        receiver
    }
}

pub(super) fn start(
    context: deterministic::Context,
    oracle: &simulated::Oracle<PublicKey, deterministic::Context>,
    me: PublicKey,
    network: (
        impl Sender<Name = PublicKey>,
        impl Receiver<Name = PublicKey>,
    ),
) -> (p2p::Mailbox<U64, PublicKey>, mpsc::Receiver<Request>) {
    let mailbox_size = network.1.capacity();
    let (sender, requests) = mpsc::channel(mailbox_size.get());
    let handler = Handler(sender);
    let (engine, resolver) = p2p::Engine::new(
        context,
        p2p::Config {
            peer_provider: oracle.manager(),
            blocker: oracle.control(me.clone()),
            consumer: handler.clone(),
            producer: handler,
            mailbox_size,
            me: Some(me),
            fetch_timeout: NZDuration!(Duration::from_millis(200)),
            fetch_retry_delay: Duration::from_millis(20),
            priority_requests: false,
            priority_responses: false,
        },
    );
    engine.start(network);
    (resolver, requests)
}

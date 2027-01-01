//! The generator listens on its own host. Only the leader can connect.
//! Both ends authenticate the stream before the validators start voting.
//!
//! ```text
//! generator                           leader
//!    | <--------- genesis hash ----------- | trusted mode
//!    | <---------- first block ---------- |
//!    | ---- request id, signed bytes ---> | admission
//!    | <--- request id, verdicts -------- |    (up to 8 in flight)
//!    | <--- 0, height, applied bytes ---- | finalized
//!    | ---- 0, no requests -------------> | all receipts checked
//! ```
//!
//! Request IDs start at one. A reply may overtake an earlier reply or
//! arrive after the same transactions appear in a block. Only the applied
//! bytes retire payments. In trusted mode the generator verifies each offer
//! with its public hints and sends a 32-byte approval beside each transaction.

use super::{
    activity::Window,
    config::{GENERATOR, LEADER, PORT},
    load::{self, Batch, IN_FLIGHT, MAX_BATCH, Payment},
};
use alloy_primitives::{Address, B256, Bytes};
use bytes::Bytes as Raw;
use commonware_codec::{Decode as _, Encode as _, Input, RangeCfg, Read, ReadExt as _};
use commonware_cryptography::Signer as _;
use commonware_deployer::aws::Hosts;
use commonware_evm::{
    FinalizedBlock, NodeHandle, OutboxEvent,
    consensus::wots::{self, Identity, IdentityKey},
    rules::{DEFAULT_CHAIN_ID, KeyType},
    submission::{RelayKey, RelayRequest, VerifiedByRelay},
    types::MAX_TX_BYTES,
};
use commonware_parallel::{Rayon, Strategy};
use commonware_runtime::{
    Clock as _, Listener as _, Network as _, Spawner as _, Supervisor as _, tokio::Context,
};
use commonware_stream::{Entry as _, Receiver, Sender, Upgrader as _, utils::Timeout};
use commonware_utils::{NZDuration, channel::mpsc};
use futures::{Stream, StreamExt as _, stream};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tracing::info;

const NAMESPACE: &[u8] = b"_COMMONWARE_EVM_FLEET_SUBMISSION";
const RELAY_NAMESPACE: &[u8] = b"_COMMONWARE_EVM_FLEET_TRUSTED_SUBMISSION";
const MAX_FRAME: u32 = 8 << 20;

type Applied = (u64, Vec<([u8; 20], Raw)>);

#[derive(Debug, PartialEq)]
enum IncomingBatch {
    Direct(Vec<Raw>),
    Trusted(Vec<(Raw, [u8; 32])>),
}

pub async fn connect(
    ctx: Context,
    hosts: &Hosts,
    signer: IdentityKey,
    peer: Identity,
    strategy: Rayon,
    generator: bool,
    trusted_relay: bool,
) -> (impl Sender, impl Receiver) {
    let namespace = if trusted_relay {
        RELAY_NAMESPACE
    } else {
        NAMESPACE
    };
    let (transport, entry) = wots::transport(
        signer.public_key(),
        signer,
        Duration::from_secs(30),
        Duration::from_secs(60),
        strategy,
    );
    let channel = Timeout::new(transport, NZDuration!(Duration::from_secs(30)));
    // The generator and every validator must have distinct deployment addresses.
    let address = |name: &str| {
        hosts
            .hosts
            .iter()
            .find(|host| host.name == name)
            .expect("submission peer")
            .ip
    };
    let client = address(GENERATOR);
    assert!(
        hosts
            .hosts
            .iter()
            .all(|host| host.name == GENERATOR || host.ip != client),
        "the generator needs a separate host"
    );
    let ip = if generator {
        address(&format!("validator-{LEADER}"))
    } else {
        client
    };
    let suite = entry.suite(&peer);

    // Leave the validator's inbound ports and peer set unchanged.
    if generator {
        let mut listener = ctx
            .bind((Ipv4Addr::UNSPECIFIED, PORT).into())
            .await
            .expect("bind generator");
        loop {
            let (address, sink, stream) = listener.accept().await.expect("accept leader");
            if address.ip() != ip {
                continue;
            }
            let expected = peer.clone();
            let (identity, _, _, sender, receiver) = channel
                .listen(
                    ctx.child("authenticate"),
                    namespace,
                    MAX_FRAME,
                    |claim| async move {
                        if claim == expected {
                            vec![suite].into()
                        } else {
                            Vec::new().into()
                        }
                    },
                    stream,
                    sink,
                )
                .await
                .expect("authenticate leader");
            assert_eq!(identity, peer);
            return (sender, receiver);
        }
    }

    // The generator can still be signing its input when the leader boots.
    let (sink, stream) = loop {
        if let Ok(connection) = ctx.dial(SocketAddr::new(ip, PORT)).await {
            break connection;
        }
        ctx.sleep(Duration::from_secs(1)).await;
    };
    let (_, sender, receiver) = channel
        .dial(
            ctx.child("authenticate"),
            namespace,
            MAX_FRAME,
            peer,
            suite,
            None,
            stream,
            sink,
        )
        .await
        .expect("authenticate generator");
    (sender, receiver)
}

fn raw_range() -> RangeCfg<usize> {
    RangeCfg::from(1..=MAX_TX_BYTES)
}

fn request<T: Read>(
    frame: impl Input,
    entry: T::Cfg,
) -> Result<(u64, Vec<T>), commonware_codec::Error> {
    let (id, rows) =
        <(u64, Vec<T>)>::decode_cfg(frame, &((), (RangeCfg::from(..=MAX_BATCH), entry)))?;
    if (id == 0) != rows.is_empty() {
        return Err(commonware_codec::Error::Invalid(
            "request",
            "invalid end of input",
        ));
    }
    Ok((id, rows))
}

// A buffered consumer can poll again before yielding the final frame.
// Retire the receiver as soon as the generator sends that frame.
fn requests(rx: impl Receiver, trusted_relay: bool) -> impl Stream<Item = (u64, IncomingBatch)> {
    stream::unfold(Some(rx), move |rx| async move {
        let mut rx = rx?;
        let frame = rx.recv().await.expect("generator frame");
        let (id, batch) = if trusted_relay {
            let (id, entries) = request(frame, (raw_range(), ())).expect("approved batch");
            (id, IncomingBatch::Trusted(entries))
        } else {
            let (id, raws) = request(frame, raw_range()).expect("signed batch");
            (id, IncomingBatch::Direct(raws))
        };
        let next = (id != 0).then_some(rx);
        Some(((id, batch), next))
    })
}

/// The validator admits requests against its own current state.
pub struct Server<S> {
    tx: S,
    replies: mpsc::Receiver<(u64, Vec<bool>)>,
}

impl<S: Sender> Server<S> {
    pub async fn new(
        ctx: Context,
        (mut tx, rx): (S, impl Receiver),
        node: NodeHandle<Context, Rayon>,
        strategy: Rayon,
        trusted_relay: bool,
    ) -> Self {
        if trusted_relay {
            tx.send(node.state().genesis_hash().0.encode())
                .await
                .expect("send genesis hash");
        }

        // Keep receiving and checking batches while the leader sends receipts.
        // A single reader owns the stream for the lifetime of the connection.
        let (out, replies) = mpsc::channel(IN_FLIGHT);
        ctx.spawn(move |ctx| async move {
            let batches = requests(rx, trusted_relay)
                .map(move |(id, batch)| {
                    let node = node.clone();
                    let strategy = strategy.clone();
                    let worker = ctx.child("batch");
                    async move {
                        if id == 0 {
                            return (id, Vec::new());
                        }
                        worker
                            .spawn(move |_| async move {
                                let results = match batch {
                                    IncomingBatch::Direct(raws) => {
                                        let raws = raws.into_iter().map(Bytes::from).collect();
                                        node.submit_batch(raws, &strategy).await
                                    }
                                    IncomingBatch::Trusted(entries) => {
                                        let entries = entries
                                            .into_iter()
                                            .map(|(raw, approval)| {
                                                (
                                                    Bytes::from(raw),
                                                    VerifiedByRelay(B256::from(approval)),
                                                )
                                            })
                                            .collect();
                                        node.submit_relayed_batch(entries, &strategy).await
                                    }
                                };
                                (id, load::accepted(results))
                            })
                            .await
                            .expect("admission worker")
                    }
                })
                .buffer_unordered(IN_FLIGHT);
            let mut batches = std::pin::pin!(batches);
            while let Some(reply) = batches.next().await {
                out.send(reply).await.expect("submission response");
            }
        });
        Self { tx, replies }
    }

    pub async fn next(
        &mut self,
        blocks: &mut mpsc::UnboundedReceiver<OutboxEvent>,
    ) -> Option<OutboxEvent> {
        loop {
            commonware_macros::select! {
                result = self.replies.recv() => {
                    let reply = result.expect("submission response");
                    assert_ne!(reply.0, 0, "generator ended before final receipt");
                    self.tx.send(reply.encode()).await.expect("send verdicts");
                },
                event = blocks.recv() => return event,
            }
        }
    }

    pub async fn applied(&mut self, block: &FinalizedBlock, validators: &HashSet<Address>) {
        // Return the actual signed bytes so the generator checks its own
        // per-wallet order without a second copy of the queues on the leader.
        let mut rows = Vec::new();
        assert_eq!(block.senders.len(), block.transactions.len());
        for (sender, raw) in block.senders.iter().zip(&block.transactions) {
            if validators.contains(sender) {
                continue;
            }
            rows.push((sender.into_array(), raw.0.clone()));
            if rows.len() == MAX_BATCH {
                self.tx
                    .send((0u64, block.number(), rows.as_slice()).encode())
                    .await
                    .expect("send receipts");
                rows.clear();
            }
        }
        if !rows.is_empty() || block.number() == 1 {
            self.tx
                .send((0u64, block.number(), rows).encode())
                .await
                .expect("send receipts");
        }
    }

    pub async fn finish(mut self) {
        loop {
            let reply = self.replies.recv().await.expect("generator completion");
            if reply.0 == 0 {
                return;
            }
            self.tx
                .send(reply.encode())
                .await
                .expect("send last verdicts");
        }
    }
}

enum Outbound {
    Encoded(Raw),
    Check(u64, Vec<Payment>),
}

fn approve(id: u64, genesis: B256, payments: Vec<Payment>, strategy: &impl Strategy) -> Raw {
    let requests = payments
        .into_iter()
        .map(|Payment { raw, public }| RelayRequest {
            raw,
            keys: public
                .map(|public| RelayKey {
                    kind: KeyType::WotsC,
                    public,
                })
                .into_iter()
                .collect(),
        })
        .collect::<Vec<_>>();
    let verdicts = VerifiedByRelay::verify_batch(DEFAULT_CHAIN_ID, genesis, &requests, strategy);
    assert_eq!(verdicts.len(), requests.len());
    let entries = requests
        .into_iter()
        .zip(verdicts)
        .map(|(request, verdict)| {
            let VerifiedByRelay(approval) = verdict.expect("verify offered payment");
            (request.raw.0, approval.0)
        })
        .collect::<Vec<_>>();
    (id, entries).encode()
}

/// Keep draining receipts while the writer verifies and sends the next batch.
pub async fn generate(
    ctx: Context,
    (mut tx, mut rx): (impl Sender, impl Receiver),
    window: Window,
    expected: usize,
    strategy: impl Strategy,
    trusted_relay: bool,
) {
    let genesis = if trusted_relay {
        let frame = rx.recv().await.expect("genesis frame");
        Some(B256::from(
            <[u8; 32]>::decode_cfg(frame, &()).expect("genesis hash"),
        ))
    } else {
        None
    };
    let (out, mut frames) = mpsc::channel(IN_FLIGHT);
    let writer = async move {
        while let Some(frame) = frames.recv().await {
            let frame = match frame {
                Outbound::Encoded(frame) => frame,
                Outbound::Check(id, payments) => {
                    let genesis = genesis.expect("authenticated genesis");
                    strategy
                        .spawn(payments.len(), move |strategy| {
                            approve(id, genesis, payments, &strategy)
                        })
                        .await
                }
            };
            tx.send(frame).await.expect("send signed batch");
        }
    };
    let driver = drive(out, rx, window, expected, trusted_relay);
    if trusted_relay {
        // The strategy can run a small job inline. Keep that work off the receipt task.
        let writer = ctx.child("relay").spawn(move |_| writer);
        futures::future::try_join(writer, async {
            driver.await;
            Ok(())
        })
        .await
        .expect("relay writer");
    } else {
        futures::future::join(writer, driver).await;
    }
    info!(total = expected, "generator complete");
}

async fn drive(
    tx: mpsc::Sender<Outbound>,
    mut rx: impl Receiver,
    mut window: Window,
    expected: usize,
    trusted_relay: bool,
) {
    let mut pending = HashMap::new();
    let mut groups = Vec::new().into_iter();
    let mut next_id = 1u64;
    let mut height = 0;
    let mut total = 0;
    loop {
        // Refill every free request slot. A wallet awaiting a verdict stays
        // out of later batches even when its receipt has already arrived.
        if height != 0 && pending.is_empty() && window.drained() {
            break;
        }
        while height != 0 && pending.len() < IN_FLIGHT {
            if groups.len() == 0 {
                let ready = window.release(std::iter::empty());
                groups = load::groups(ready).into_iter();
            }
            let Some(group) = groups.next() else { break };
            let Batch { payments, replies } = Batch::new(group);
            assert!((1..=MAX_BATCH).contains(&payments.len()));
            let frame = if trusted_relay {
                Outbound::Check(next_id, payments)
            } else {
                let raws = payments
                    .into_iter()
                    .map(|payment| payment.raw.0)
                    .collect::<Vec<_>>();
                Outbound::Encoded((next_id, raws).encode())
            };
            tx.try_send(frame).expect("one slot per open request");
            pending.insert(next_id, replies);
            next_id += 1;
        }

        // Receive either a checked block or a reply to one of the open requests.
        let mut frame = rx.recv().await.expect("leader frame");
        let id = u64::read(&mut frame).expect("request id");
        if id != 0 {
            let replies = pending.remove(&id).expect("outstanding request");
            let accepted = Vec::<bool>::decode_cfg(frame, &(RangeCfg::from(1..=MAX_BATCH), ()))
                .expect("verdicts");
            replies.apply(accepted, &mut window);
            continue;
        }
        let (number, rows) = Applied::decode_cfg(
            frame,
            &((), (RangeCfg::from(..=MAX_BATCH), ((), raw_range()))),
        )
        .expect("applied transactions");
        assert!(if height == 0 {
            number == 1 && rows.is_empty()
        } else {
            number >= height && !rows.is_empty()
        });
        height = number;
        total += rows.len();
        assert!(total <= expected);
        let rows = rows
            .into_iter()
            .map(|(a, raw)| (Address::from(a), Bytes::from(raw)))
            .collect::<Vec<_>>();
        window.acknowledge(rows.iter().map(|(a, raw)| (a, raw)));
    }

    // Both sides wait for all verdicts and every exact applied transaction.
    assert_eq!(total, expected);
    tx.try_send(Outbound::Encoded((0u64, Vec::<Raw>::new()).encode()))
        .expect("no open requests");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::wallet, load::prepare_payment, workload::Call};
    use commonware_cryptography::Secret;
    use commonware_parallel::Sequential;
    use commonware_runtime::{IoBufs, Runner as _, deterministic};
    use std::io;

    struct Incoming(mpsc::Receiver<Raw>);

    impl Receiver for Incoming {
        type Error = io::Error;

        async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
            Ok(self.0.recv().await.expect("test frame").into())
        }
    }

    async fn direct_request(batches: &mut mpsc::Receiver<Outbound>) -> (u64, Vec<Raw>) {
        let Outbound::Encoded(frame) = batches.recv().await.unwrap() else {
            panic!("direct request");
        };
        request(frame, raw_range()).unwrap()
    }

    #[test]
    fn completion_is_the_last_frame_even_when_the_generator_closes() {
        deterministic::Runner::timed(Duration::from_secs(1)).start(|_| async move {
            // The generator can close as soon as it sends the completion frame.
            let (tx, rx) = mpsc::channel(1);
            tx.send((0u64, Vec::<Raw>::new()).encode()).await.unwrap();
            drop(tx);

            // The buffer tries to fill every free slot before yielding a reply.
            let mut replies = std::pin::pin!(
                requests(Incoming(rx), false)
                    .map(futures::future::ready)
                    .buffer_unordered(IN_FLIGHT)
            );
            assert_eq!(
                replies.next().await,
                Some((0, IncomingBatch::Direct(Vec::new())))
            );
            assert_eq!(replies.next().await, None);
        });
    }

    #[test]
    fn only_an_empty_batch_can_end_the_run() {
        let read = |frame| request::<Raw>(frame, raw_range());
        let raw = Raw::from_static(b"signed");
        assert!(read((0u64, vec![raw.clone()]).encode()).is_err());
        assert!(read((1u64, Vec::<Raw>::new()).encode()).is_err());
        assert!(read((1u64, vec![raw; MAX_BATCH + 1]).encode()).is_err());
        assert!(read((1u64, vec![Raw::new()]).encode()).is_err());
        let mut trailing = (0u64, Vec::<Raw>::new()).encode().to_vec();
        trailing.push(0);
        assert!(read(trailing.into()).is_err());
    }

    #[test]
    fn approved_batches_require_one_complete_verdict_per_raw() {
        let read = |frame| request::<(Raw, [u8; 32])>(frame, (raw_range(), ()));
        let raw = Raw::from_static(b"signed");
        let row = (raw.clone(), [9u8; 32]);
        let frame = (1u64, vec![row.clone()]).encode();
        assert_eq!(read(frame.clone()).unwrap(), (1, vec![row.clone()]));
        assert!(request::<Raw>(frame.clone(), raw_range()).is_err());
        assert!(read((1u64, vec![raw]).encode()).is_err());
        assert!(read(frame.slice(..frame.len() - 1)).is_err());
        let mut trailing = frame.to_vec();
        trailing.push(0);
        assert!(read(trailing.into()).is_err());
        assert!(read((0u64, vec![row.clone()]).encode()).is_err());
        assert!(read((1u64, vec![row; MAX_BATCH + 1]).encode()).is_err());
        assert!(read((1u64, vec![(Raw::new(), [9u8; 32])]).encode()).is_err());
        assert_eq!(
            read((0u64, Vec::<Raw>::new()).encode()).unwrap(),
            (0, vec![])
        );
    }

    #[test]
    fn relay_approves_exact_signed_bytes_for_the_pinned_genesis() {
        let wallet = wallet(&Secret::new([7; 32]), 0);
        let payments = [
            prepare_payment(&wallet, Call::opening(wallet.address()), 0, 1, true),
            prepare_payment(&wallet, Call::transfer(Address::repeat_byte(4)), 1, 1, true),
        ];
        let read = |genesis| {
            let frame = approve(1, genesis, payments.to_vec(), &Sequential);
            request::<(Raw, [u8; 32])>(frame, (raw_range(), ())).unwrap()
        };
        let (id, entries) = read(B256::repeat_byte(1));
        let (_, other_chain) = read(B256::repeat_byte(2));
        assert_eq!(id, 1);
        assert_eq!(entries.len(), payments.len());
        for (((raw, verdict), (_, other_verdict)), payment) in
            entries.iter().zip(other_chain).zip(payments)
        {
            assert_eq!(raw, &payment.raw.0);
            assert_ne!(verdict, &other_verdict);
        }
    }

    #[test]
    fn each_wallet_resumes_as_soon_as_its_own_verdict_arrives() {
        deterministic::Runner::timed(Duration::from_secs(1)).start(|_| async move {
            // One wallet spills into its own request.
            let senders = (0..=MAX_BATCH as u64)
                .map(|n| Address::from_word(alloy_primitives::U256::from(n).into()))
                .collect::<Vec<_>>();
            let queues = senders
                .iter()
                .map(|a| {
                    [
                        Bytes::copy_from_slice(a.as_slice()),
                        Bytes::from([a.as_slice(), b"second"].concat()),
                    ]
                    .map(|raw| Payment { raw, public: None })
                    .into()
                })
                .collect();
            let window = Window::uniform(&senders, queues);
            let (to_leader, mut batches) = mpsc::channel(IN_FLIGHT);
            let (to_client, verdicts) = mpsc::channel(1);
            let client = drive(
                to_leader,
                Incoming(verdicts),
                window,
                senders.len() * 2,
                false,
            );

            // Both sets of receipts arrive before either admission reply.
            let leader = async move {
                to_client
                    .send((0u64, 1u64, Vec::<([u8; 20], Raw)>::new()).encode())
                    .await
                    .unwrap();
                let (large, a) = direct_request(&mut batches).await;
                let (small, b) = direct_request(&mut batches).await;
                assert_eq!((a.len(), b.len()), (MAX_BATCH, 1));
                let rows = |start: usize, raws: Vec<Raw>| {
                    senders[start..]
                        .iter()
                        .zip(raws)
                        .map(|(sender, raw)| (sender.into_array(), raw))
                        .collect::<Vec<_>>()
                };
                to_client
                    .send((0u64, 2u64, rows(0, a)).encode())
                    .await
                    .unwrap();
                to_client
                    .send((0u64, 2u64, rows(MAX_BATCH, b)).encode())
                    .await
                    .unwrap();

                // Hold the first reply until the last wallet sends its next payment.
                to_client.send((small, vec![true]).encode()).await.unwrap();
                let (next, b) = direct_request(&mut batches).await;
                assert_eq!(b.len(), 1);
                assert_eq!(
                    b[0].as_ref(),
                    [senders[MAX_BATCH].as_slice(), b"second"].concat()
                );
                to_client
                    .send((0u64, 3u64, rows(MAX_BATCH, b)).encode())
                    .await
                    .unwrap();
                to_client.send((next, vec![true]).encode()).await.unwrap();

                // The other wallets become eligible together, exactly once.
                to_client
                    .send((large, vec![true; MAX_BATCH]).encode())
                    .await
                    .unwrap();
                let (next, a) = direct_request(&mut batches).await;
                assert_eq!(a.len(), MAX_BATCH);
                to_client
                    .send((next, vec![true; MAX_BATCH]).encode())
                    .await
                    .unwrap();
                to_client
                    .send((0u64, 3u64, rows(0, a)).encode())
                    .await
                    .unwrap();
                assert_eq!(direct_request(&mut batches).await, (0, Vec::new()));
            };
            futures::future::join(client, leader).await;
        });
    }
}

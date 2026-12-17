#![no_main]

//! Exercises WOTS+C handshakes and authenticated records in both directions with bounded
//! framing, packing, and fault scenarios.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{EncodeSize as _, FixedSize as _, varint::UInt};
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_cryptography_wots_c::{
    ChainedSignature, Variant, WotsCBlake3W16, WotsCBlake3W256Balanced,
};
use commonware_runtime::{
    Clock as _, Error as RuntimeError, IoBuf, IoBufs, Runner as _, Supervisor as _, deterministic,
    mocks,
};
use commonware_stream::{
    Admission, Receiver as _, Sender as _, Upgrader as _,
    utils::{Timeout, TimeoutError},
};
use commonware_stream_wots_c::{Config, Error, WotsC};
use commonware_utils::{FuzzRng, NZDuration, sync::Mutex};
use futures::join;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{sync::Arc, time::Duration};

const MAX_INPUT_BYTES: usize = 256;
const STREAM_BYTES: usize = 256;
const MAX_NAMESPACE_LEN: usize = 16;
const MAX_PAYLOAD_LEN: usize = 96;
const MIN_MESSAGE_SIZE: u32 = 96;
const MAX_MESSAGE_SIZE: u32 = 160;
const TIMEOUT_SECS: u64 = 8;
const SYNCHRONY_BOUND_SECS: u64 = 2;
const STALE_SYN_SECS: u64 = 4;
const MULTI_CHUNK_PART_SIZE: usize = 8;

#[derive(Clone, Copy, Debug)]
enum Scenario {
    Clean,
    MultiChunk,
    TooLarge,
    Tamper,
    Replay,
    ShortFrame,
    BadVarint,
    LargeFrame,
    Syn,
    SynAck,
    Ack,
    Bouncer,
    WrongPeer,
    WrongNamespace,
    Timestamp,
    SenderClosed,
}

#[derive(Debug)]
struct FuzzInput {
    entropy: Vec<u8>,
    variant: bool,
    scenario: Scenario,
    direction: bool,
    offset: u16,
    mask: u8,
    identity_seed: u64,
    namespace: Vec<u8>,
    dialer_limit: u32,
    listener_limit: u32,
    first: Vec<u8>,
    second: Vec<u8>,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    Ok(u.bytes(len)?.to_vec())
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let entropy = u.bytes(u.len().min(MAX_INPUT_BYTES))?.to_vec();
        let mut selector = Unstructured::new(&entropy);
        let scenario = match selector.int_in_range(0..=15u8)? {
            0 => Scenario::Clean,
            1 => Scenario::MultiChunk,
            2 => Scenario::TooLarge,
            3 => Scenario::Tamper,
            4 => Scenario::Replay,
            5 => Scenario::ShortFrame,
            6 => Scenario::BadVarint,
            7 => Scenario::LargeFrame,
            8 => Scenario::Syn,
            9 => Scenario::SynAck,
            10 => Scenario::Ack,
            11 => Scenario::Bouncer,
            12 => Scenario::WrongPeer,
            13 => Scenario::WrongNamespace,
            14 => Scenario::Timestamp,
            _ => Scenario::SenderClosed,
        };
        let mut stream = selector.take_rest().to_vec();
        if stream.len() < STREAM_BYTES {
            let mut tail = vec![0; STREAM_BYTES - stream.len()];
            FuzzRng::new(entropy.clone()).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let mut u = Unstructured::new(&stream);
        Ok(Self {
            entropy,
            scenario,
            variant: u.arbitrary()?,
            direction: u.arbitrary()?,
            offset: u.arbitrary()?,
            mask: u.arbitrary::<u8>()?.max(1),
            identity_seed: u.arbitrary()?,
            namespace: bounded_bytes(&mut u, MAX_NAMESPACE_LEN)?,
            dialer_limit: u.int_in_range(MIN_MESSAGE_SIZE..=MAX_MESSAGE_SIZE)?,
            listener_limit: u.int_in_range(MIN_MESSAGE_SIZE..=MAX_MESSAGE_SIZE)?,
            first: bounded_bytes(&mut u, MAX_PAYLOAD_LEN)?,
            second: bounded_bytes(&mut u, MAX_PAYLOAD_LEN)?,
        })
    }
}

#[derive(Clone, Copy)]
enum Injection {
    Tamper(usize, u8),
    Replay,
    ShortFrame,
    BadVarint,
    LargeFrame,
}

#[derive(Default)]
struct Control {
    sends: usize,
    handshake_sends: usize,
    handshake_flip: Option<usize>,
    handshake_mask: u8,
    handshake_offset: usize,
    next: Option<Injection>,
    previous: Option<Vec<u8>>,
}

struct Wire {
    sink: mocks::Sink,
    control: Arc<Mutex<Control>>,
}

impl commonware_runtime::Sink for Wire {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        let mut raw = bufs.into().coalesce().as_ref().to_vec();
        {
            let mut control = self.control.lock();
            control.sends += 1;
            if control.handshake_flip == Some(control.sends) {
                let at = control.handshake_offset % raw.len();
                raw[at] ^= control.handshake_mask;
            }
            if let Some(injection) = control.next.take() {
                let honest = raw.clone();
                raw = match injection {
                    Injection::Tamper(index, mask) => {
                        let prefix_len =
                            raw.iter().take_while(|byte| **byte & 0x80 != 0).count() + 1;
                        let target = prefix_len + index % (raw.len() - prefix_len);
                        raw[target] ^= mask;
                        raw
                    }
                    Injection::Replay => control.previous.clone().expect("baseline record exists"),
                    Injection::ShortFrame => vec![1, 0],
                    Injection::BadVarint => vec![0xff; 5],
                    Injection::LargeFrame => vec![0xff, 0xff, 0xff, 0xff, 0x0f],
                };
                control.previous = Some(honest);
            } else if control.sends > control.handshake_sends {
                control.previous = Some(raw.clone());
            }
        }
        self.sink.send(raw).await
    }
}

fn received(bufs: IoBufs, expected: &[u8]) {
    assert_eq!(bufs.coalesce().as_ref(), expected);
}

fn run<V: Variant>(input: FuzzInput) {
    let runner = deterministic::Runner::new(
        deterministic::Config::new().with_rng(FuzzRng::new(input.entropy.clone())),
    );
    runner.start(|context| async move {
        let dialer_key = PrivateKey::from_seed(input.identity_seed);
        let listener_key = PrivateKey::from_seed(input.identity_seed.wrapping_add(1));
        let dialer_name = dialer_key.public_key();
        let listener_name = listener_key.public_key();
        let config = Config {
            synchrony_bound: Duration::from_secs(SYNCHRONY_BOUND_SECS),
        };
        let dialer = Timeout::new(
            WotsC::<_, V>::new(dialer_key, config.clone()),
            NZDuration!(Duration::from_secs(TIMEOUT_SECS)),
        );
        let listener = Timeout::new(
            WotsC::<_, V>::new(listener_key, config),
            NZDuration!(Duration::from_secs(TIMEOUT_SECS)),
        );
        assert_eq!(dialer.name(), dialer_name);
        assert!(WotsC::<PrivateKey, V>::pairs(&(), &()));
        let (dialer_sink, listener_stream) = mocks::Channel::init();
        let (listener_sink, dialer_stream) = mocks::Channel::init();
        let d_control = Arc::new(Mutex::new(Control {
            handshake_sends: 2,
            handshake_mask: input.mask,
            handshake_offset: usize::from(input.offset),
            ..Control::default()
        }));
        let l_control = Arc::new(Mutex::new(Control {
            handshake_sends: 1,
            handshake_mask: input.mask,
            handshake_offset: usize::from(input.offset),
            ..Control::default()
        }));
        d_control.lock().handshake_flip = match input.scenario {
            Scenario::Syn => Some(1),
            Scenario::Ack => Some(2),
            _ => None,
        };
        l_control.lock().handshake_flip = if matches!(input.scenario, Scenario::SynAck) {
            Some(1)
        } else {
            None
        };
        let dialer_wire = Wire {
            sink: dialer_sink,
            control: d_control.clone(),
        };
        let listener_wire = Wire {
            sink: listener_sink,
            control: l_control.clone(),
        };
        let peer = if matches!(input.scenario, Scenario::WrongPeer) {
            PrivateKey::from_seed(input.identity_seed.wrapping_add(2)).public_key()
        } else {
            listener_name
        };
        let mut listener_namespace = input.namespace.clone();
        if matches!(input.scenario, Scenario::WrongNamespace) {
            listener_namespace.push(input.mask);
        }
        let reject = matches!(input.scenario, Scenario::Bouncer);
        let listener_context = context.child("listener");
        let (dialed, listened) = join!(
            dialer.dial(
                context.child("dialer"),
                &input.namespace,
                input.dialer_limit,
                peer,
                (),
                None,
                dialer_stream,
                dialer_wire
            ),
            async {
                if matches!(input.scenario, Scenario::Timestamp) {
                    listener_context
                        .sleep(Duration::from_secs(STALE_SYN_SECS))
                        .await;
                }
                listener
                    .listen(
                        listener_context,
                        &listener_namespace,
                        input.listener_limit,
                        move |_| async move {
                            if reject {
                                Admission::from(Vec::new())
                            } else {
                                Admission::from(vec![()])
                            }
                        },
                        listener_stream,
                        listener_wire,
                    )
                    .await
            },
        );
        match input.scenario {
            Scenario::Syn => {
                assert!(matches!(
                    listened,
                    Err(TimeoutError::Upgrade(
                        Error::InvalidHandshakeFrame
                            | Error::InvalidTimestamp
                            | Error::InvalidHandshakeSignature
                    ))
                ));
                assert!(dialed.is_err());
                return;
            }
            Scenario::WrongPeer | Scenario::WrongNamespace => {
                assert!(matches!(
                    listened,
                    Err(TimeoutError::Upgrade(Error::InvalidHandshakeSignature))
                ));
                assert!(dialed.is_err());
                return;
            }
            Scenario::SynAck => {
                assert!(matches!(
                    dialed,
                    Err(TimeoutError::Upgrade(
                        Error::InvalidTimestamp | Error::InvalidHandshakeSignature
                    ))
                ));
                assert!(listened.is_err());
                return;
            }
            Scenario::Ack => {
                assert!(dialed.is_ok());
                assert!(matches!(
                    listened,
                    Err(TimeoutError::Upgrade(Error::InvalidHandshakeSignature))
                ));
                return;
            }
            Scenario::Bouncer => {
                assert!(matches!(
                    listened,
                    Err(TimeoutError::Upgrade(Error::PeerRejected))
                ));
                assert!(dialed.is_err());
                return;
            }
            Scenario::Timestamp => {
                assert!(matches!(
                    listened,
                    Err(TimeoutError::Upgrade(Error::InvalidTimestamp))
                ));
                assert!(dialed.is_err());
                return;
            }
            _ => {}
        }
        let ((), mut d_sender, mut d_receiver) = dialed.expect("honest dial succeeds");
        let (name, (), (), mut l_sender, mut l_receiver) =
            listened.expect("honest listen succeeds");
        assert_eq!(name, dialer_name);

        d_sender
            .send(input.first.clone())
            .await
            .expect("baseline D2L send");
        received(
            l_receiver.recv().await.expect("baseline D2L recv"),
            &input.first,
        );
        l_sender
            .send(input.second.clone())
            .await
            .expect("baseline L2D send");
        received(
            d_receiver.recv().await.expect("baseline L2D recv"),
            &input.second,
        );

        let limit = if input.direction {
            input.listener_limit
        } else {
            input.dialer_limit
        };
        let peer_limit = if input.direction {
            input.dialer_limit
        } else {
            input.listener_limit
        };
        let control = if input.direction {
            l_control
        } else {
            d_control
        };
        match input.scenario {
            Scenario::Clean => {
                // Three entries exceed the smaller peer packing limit, so this batch spans records.
                let len = usize::try_from(limit / 2 + 1).unwrap();
                let messages = [vec![], vec![input.mask; len], vec![input.mask; len]];
                if input.direction {
                    l_sender.send_many(messages.clone()).await.unwrap();
                    for msg in &messages {
                        received(d_receiver.recv().await.unwrap(), msg);
                    }
                    l_sender.send_many(Vec::<Vec<u8>>::new()).await.unwrap();
                } else {
                    d_sender.send_many(messages.clone()).await.unwrap();
                    for msg in &messages {
                        received(l_receiver.recv().await.unwrap(), msg);
                    }
                    d_sender.send_many(Vec::<Vec<u8>>::new()).await.unwrap();
                }
            }
            Scenario::MultiChunk => {
                let part = vec![input.mask; MULTI_CHUNK_PART_SIZE];
                let chunks = IoBufs::from([
                    IoBuf::from(part.clone()),
                    IoBuf::from(part.clone()),
                    IoBuf::from(part.clone()),
                    IoBuf::from(part.clone()),
                ]);
                let expected = part.repeat(4);
                if input.direction {
                    l_sender.send(chunks).await.unwrap();
                    received(d_receiver.recv().await.unwrap(), &expected);
                } else {
                    d_sender.send(chunks).await.unwrap();
                    received(l_receiver.recv().await.unwrap(), &expected);
                }
            }
            Scenario::TooLarge => {
                let oversized = vec![input.mask; limit as usize + 1];
                if input.direction {
                    assert!(matches!(
                        l_sender.send(oversized.clone()).await,
                        Err(Error::SendTooLarge(len)) if len == oversized.len()
                    ));
                    assert!(matches!(
                        l_sender.send_many([vec![], oversized.clone()]).await,
                        Err(Error::SendTooLarge(len)) if len == oversized.len()
                    ));
                    l_sender.send(Vec::<u8>::new()).await.unwrap();
                    received(d_receiver.recv().await.unwrap(), &[]);
                    if limit > peer_limit {
                        let len = peer_limit + 1;
                        l_sender.send(vec![input.mask; len as usize]).await.unwrap();
                        assert!(matches!(
                            d_receiver.recv().await,
                            Err(Error::RecvTooLarge(got))
                                if got == UInt(len).encode_size() + len as usize
                        ));
                        assert!(matches!(d_receiver.recv().await, Err(Error::StreamClosed)));
                    }
                } else {
                    assert!(matches!(
                        d_sender.send(oversized.clone()).await,
                        Err(Error::SendTooLarge(len)) if len == oversized.len()
                    ));
                    assert!(matches!(
                        d_sender.send_many([vec![], oversized.clone()]).await,
                        Err(Error::SendTooLarge(len)) if len == oversized.len()
                    ));
                    d_sender.send(Vec::<u8>::new()).await.unwrap();
                    received(l_receiver.recv().await.unwrap(), &[]);
                    if limit > peer_limit {
                        let len = peer_limit + 1;
                        d_sender.send(vec![input.mask; len as usize]).await.unwrap();
                        assert!(matches!(
                            l_receiver.recv().await,
                            Err(Error::RecvTooLarge(got))
                                if got == UInt(len).encode_size() + len as usize
                        ));
                        assert!(matches!(l_receiver.recv().await, Err(Error::StreamClosed)));
                    }
                }
            }
            Scenario::SenderClosed => {
                if input.direction {
                    drop(d_receiver);
                    assert!(matches!(
                        l_sender.send(vec![input.mask]).await,
                        Err(Error::SendFailed(_))
                    ));
                    assert!(matches!(
                        l_sender.send(Vec::<u8>::new()).await,
                        Err(Error::StreamClosed)
                    ));
                    assert!(matches!(
                        l_sender.send_many([Vec::<u8>::new()]).await,
                        Err(Error::StreamClosed)
                    ));
                    l_sender.send_many(Vec::<Vec<u8>>::new()).await.unwrap();
                    d_sender.send(vec![input.mask]).await.unwrap();
                    received(l_receiver.recv().await.unwrap(), &[input.mask]);
                } else {
                    drop(l_receiver);
                    assert!(matches!(
                        d_sender.send(vec![input.mask]).await,
                        Err(Error::SendFailed(_))
                    ));
                    assert!(matches!(
                        d_sender.send(Vec::<u8>::new()).await,
                        Err(Error::StreamClosed)
                    ));
                    assert!(matches!(
                        d_sender.send_many([Vec::<u8>::new()]).await,
                        Err(Error::StreamClosed)
                    ));
                    d_sender.send_many(Vec::<Vec<u8>>::new()).await.unwrap();
                    l_sender.send(vec![input.mask]).await.unwrap();
                    received(d_receiver.recv().await.unwrap(), &[input.mask]);
                }
            }
            Scenario::Tamper
            | Scenario::Replay
            | Scenario::ShortFrame
            | Scenario::BadVarint
            | Scenario::LargeFrame => {
                let injection = match input.scenario {
                    Scenario::Tamper => Injection::Tamper(usize::from(input.offset), input.mask),
                    Scenario::Replay => Injection::Replay,
                    Scenario::ShortFrame => Injection::ShortFrame,
                    Scenario::BadVarint => Injection::BadVarint,
                    Scenario::LargeFrame => Injection::LargeFrame,
                    _ => unreachable!(),
                };
                control.lock().next = Some(injection);
                let observed = if input.direction {
                    l_sender.send(vec![input.mask]).await.unwrap();
                    d_receiver.recv().await
                } else {
                    d_sender.send(vec![input.mask]).await.unwrap();
                    l_receiver.recv().await
                };
                match input.scenario {
                    Scenario::ShortFrame => {
                        assert!(matches!(observed, Err(Error::MalformedRecord)))
                    }
                    Scenario::BadVarint => assert!(matches!(observed, Err(Error::InvalidVarint))),
                    Scenario::LargeFrame => {
                        assert!(matches!(
                            observed,
                            Err(Error::RecvTooLarge(len))
                                if len == u32::MAX as usize - ChainedSignature::<V>::SIZE
                        ))
                    }
                    _ => assert!(matches!(observed, Err(Error::AuthenticationFailed))),
                }
                if input.direction {
                    assert!(matches!(d_receiver.recv().await, Err(Error::StreamClosed)));
                    d_sender.send(Vec::<u8>::new()).await.unwrap();
                    received(l_receiver.recv().await.unwrap(), &[]);
                } else {
                    assert!(matches!(l_receiver.recv().await, Err(Error::StreamClosed)));
                    l_sender.send(Vec::<u8>::new()).await.unwrap();
                    received(d_receiver.recv().await.unwrap(), &[]);
                }
            }
            _ => unreachable!(),
        }
    });
}

fn fuzz(input: FuzzInput) {
    if input.variant {
        run::<WotsCBlake3W256Balanced>(input);
    } else {
        run::<WotsCBlake3W16>(input);
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

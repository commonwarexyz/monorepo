#![no_main]

//! Exercises SAKE V2 handshakes with the WOTS+C authentication exchange and the SIPS records
//! that follow, in both directions, with bounded framing, packing, and fault scenarios.
//!
//! Every input first connects without a change and exchanges a record each way. A handshake
//! scenario then connects again on the same keys, suites, namespace and limits with exactly one
//! change, so its rejection comes from that change. A record scenario continues on the first
//! connection.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{
    Copying, DecodeExt as _, Encode as _, EncodeSize as _, FixedSize as _, varint::UInt,
};
use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Signer as _,
    ed25519::{PrivateKey, PublicKey},
    handshake::sake::{Error as HandshakeError, authentication::Authentication},
    transcript::Summary,
};
use commonware_cryptography_wots_c::{
    ChainedSignature, Variant, WotsCBlake3W16, WotsCBlake3W256Balanced,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Error as RuntimeError, IoBuf, IoBufs, Runner as _, Supervisor as _, deterministic,
    mocks, reschedule,
};
use commonware_stream::{
    Admission, Entry as _, Receiver as _, SakeSips, Sender as _, Upgrader as _,
    sake::{self, Identity, Sake},
    sips::{Error, Half, HalfError},
    utils::{Timeout, TimeoutError},
};
use commonware_stream_wots_c::Chains;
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
const MAX_HANDSHAKE_AGE_SECS: u64 = 2;
const STALE_SYN_SECS: u64 = 4;
const MULTI_CHUNK_PART_SIZE: usize = 8;

/// The V2 scheme byte of the SIPS entry both peers register.
const SCHEME: u8 = 1;

/// Frames each side sends before its first record: the dialer's claim, `Syn` and `Ack`, and the
/// listener's `SynAck`.
const DIALER_HANDSHAKE_SENDS: usize = 3;
const LISTENER_HANDSHAKE_SENDS: usize = 1;

/// Bytes of a `Syn` or `SynAck` body before its offer: the sender's timestamp.
const TIME_LEN: usize = u64::SIZE;

/// Scenarios a first input byte below [TOP_SCENARIO_BYTE] picks by its remainder.
const REMAINDER_SCENARIOS: u8 = 16;

/// The lowest first input byte that picks Claim (even) or Reorder (odd). What a lower byte picks
/// depends only on its remainder, not on how many scenarios the top bytes pick.
const TOP_SCENARIO_BYTE: u8 = 240;
const _: () = assert!(TOP_SCENARIO_BYTE.is_multiple_of(REMAINDER_SCENARIOS));

type Upgrader<V> = SakeSips<PublicKey, ChaCha20Poly1305, Chains<V>>;

/// What one connection gives: the dial and listen results, the wire controls of the dialer and
/// the listener, and the name the bouncer received.
type Connection<T, U> = (
    Result<T, TimeoutError<sake::Error>>,
    Result<U, TimeoutError<sake::Error>>,
    Arc<Mutex<Control>>,
    Arc<Mutex<Control>>,
    Option<PublicKey>,
);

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
    Claim,
    Reorder,
}

impl Scenario {
    /// Whether the scenario changes the handshake instead of the records.
    const fn changes_handshake(self) -> bool {
        matches!(
            self,
            Self::Claim
                | Self::Syn
                | Self::SynAck
                | Self::Ack
                | Self::Bouncer
                | Self::WrongPeer
                | Self::WrongNamespace
                | Self::Timestamp
        )
    }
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
        let byte: u8 = selector.arbitrary()?;
        let scenario = if byte >= TOP_SCENARIO_BYTE {
            if byte.is_multiple_of(2) {
                Scenario::Claim
            } else {
                Scenario::Reorder
            }
        } else {
            match byte % REMAINDER_SCENARIOS {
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
            }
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
    /// Holds this record back and delivers it after the next one, in a later poll.
    Hold,
}

/// A changed handshake frame: the offset of the changed byte within the frame body (after the
/// length prefix) and the body as sent.
struct Flipped {
    at: usize,
    body: Vec<u8>,
}

#[derive(Default)]
struct Control {
    sends: usize,
    handshake_sends: usize,
    handshake_flip: Option<usize>,
    handshake_mask: u8,
    handshake_offset: usize,
    flipped: Option<Flipped>,
    next: Option<Injection>,
    previous: Option<Vec<u8>>,
    held: Option<Vec<u8>>,
}

struct Wire {
    sink: mocks::Sink,
    control: Arc<Mutex<Control>>,
}

/// Returns the length of the frame length prefix that starts `raw`.
fn prefix_len(raw: &[u8]) -> usize {
    raw.iter().take_while(|byte| **byte & 0x80 != 0).count() + 1
}

impl commonware_runtime::Sink for Wire {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        let mut raw = bufs.into().coalesce().as_ref().to_vec();
        let held = {
            let mut control = self.control.lock();
            control.sends += 1;
            if control.handshake_flip == Some(control.sends) {
                // Change one byte of the body and leave the length prefix intact.
                let prefix = prefix_len(&raw);
                let at = control.handshake_offset % (raw.len() - prefix);
                raw[prefix + at] ^= control.handshake_mask;
                control.flipped = Some(Flipped {
                    at,
                    body: raw[prefix..].to_vec(),
                });
            }
            if let Some(injection) = control.next.take() {
                let honest = raw.clone();
                raw = match injection {
                    Injection::Tamper(index, mask) => {
                        let prefix = prefix_len(&raw);
                        let target = prefix + index % (raw.len() - prefix);
                        raw[target] ^= mask;
                        raw
                    }
                    Injection::Replay => control.previous.clone().expect("baseline record exists"),
                    Injection::ShortFrame => vec![1, 0],
                    Injection::BadVarint => vec![0xff; 5],
                    Injection::LargeFrame => vec![0xff, 0xff, 0xff, 0xff, 0x0f],
                    Injection::Hold => {
                        control.held = Some(honest);
                        return Ok(());
                    }
                };
                control.previous = Some(honest);
            } else if control.sends > control.handshake_sends {
                control.previous = Some(raw.clone());
            }
            control.held.take()
        };
        self.sink.send(raw).await?;
        if let Some(held) = held {
            // Release at most one record per poll.
            reschedule().await;
            self.sink.send(held).await?;
        }
        Ok(())
    }
}

fn received(bufs: IoBufs, expected: &[u8]) {
    assert_eq!(bufs.coalesce().as_ref(), expected);
}

/// Returns a node named by the public key of `key` that signs SAKE with `key` and SIPS records
/// with WOTS+C chains of `V`.
fn upgrader<V: Variant>(key: PrivateKey) -> Upgrader<V> {
    let identity =
        Identity::new(key.public_key()).with::<Blake3>(key, Authentication::<Chains<V>>::default());
    Upgrader::<V>::new(Sake::new(
        identity,
        Duration::from_secs(SYNCHRONY_BOUND_SECS),
        Duration::from_secs(MAX_HANDSHAKE_AGE_SECS),
        Sequential,
    ))
}

/// Whether `result` failed the handshake with `expected`.
fn failed<T>(
    result: &Result<T, TimeoutError<sake::Error>>,
    expected: impl FnOnce(&HandshakeError) -> bool,
) -> bool {
    matches!(
        result,
        Err(TimeoutError::Upgrade(sake::Error::HandshakeError(err))) if expected(err)
    )
}

/// Whether a changed byte of a signed `Syn` or `SynAck` body at `at` fails the check of the
/// receiving peer: the timestamp window or the signature for a timestamp byte, the signature for
/// any other byte.
fn rejects_offer(err: &HandshakeError, at: usize) -> bool {
    match err {
        HandshakeError::InvalidSignature => true,
        HandshakeError::InvalidTimestamp(..) => at < TIME_LEN,
        _ => false,
    }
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
        let other_name = PrivateKey::from_seed(input.identity_seed.wrapping_add(2)).public_key();
        let dialer_node = upgrader::<V>(dialer_key);
        let listener_node = upgrader::<V>(listener_key);

        // Both nodes register the same entry. A suite names the key of its node.
        let entry = dialer_node.sips::<PublicKey, Blake3>(SCHEME);
        let dialer_suite = entry.suite(&dialer_name);
        let listener_suite = entry.suite(&listener_name);
        assert!(Upgrader::<V>::pairs(&dialer_suite, &listener_suite));

        let dialer = Timeout::new(dialer_node, NZDuration!(Duration::from_secs(TIMEOUT_SECS)));
        let listener = Timeout::new(
            listener_node,
            NZDuration!(Duration::from_secs(TIMEOUT_SECS)),
        );
        assert_eq!(dialer.name(), dialer_name);

        // Connects over fresh channels with at most one change and returns both results, the
        // wire controls of the dialer and the listener, and the name the bouncer received.
        let connect = async |change: Option<Scenario>, label: &'static str| {
            let scope = context.child(label);
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();
            let control = |handshake_sends, handshake_flip| {
                Arc::new(Mutex::new(Control {
                    handshake_sends,
                    handshake_flip,
                    handshake_mask: input.mask,
                    handshake_offset: usize::from(input.offset),
                    ..Control::default()
                }))
            };
            let d_control = control(
                DIALER_HANDSHAKE_SENDS,
                match change {
                    Some(Scenario::Claim) => Some(1),
                    Some(Scenario::Syn) => Some(2),
                    Some(Scenario::Ack) => Some(3),
                    _ => None,
                },
            );
            let l_control = control(
                LISTENER_HANDSHAKE_SENDS,
                matches!(change, Some(Scenario::SynAck)).then_some(1),
            );
            let peer = if matches!(change, Some(Scenario::WrongPeer)) {
                other_name.clone()
            } else {
                listener_name.clone()
            };
            let mut listener_namespace = input.namespace.clone();
            if matches!(change, Some(Scenario::WrongNamespace)) {
                listener_namespace.push(input.mask);
            }
            let admission = if matches!(change, Some(Scenario::Bouncer)) {
                Admission::from(Vec::new())
            } else {
                Admission::from(vec![dialer_suite.clone()])
            };
            let seen = Arc::new(Mutex::new(None::<PublicKey>));
            let bouncer = {
                let seen = seen.clone();
                move |name| {
                    *seen.lock() = Some(name);
                    async move { admission }
                }
            };
            let listener_context = scope.child("listener");
            let (dialed, listened) = join!(
                dialer.clone().dial(
                    scope.child("dialer"),
                    &input.namespace,
                    input.dialer_limit,
                    peer,
                    listener_suite.clone(),
                    None,
                    dialer_stream,
                    Wire {
                        sink: dialer_sink,
                        control: d_control.clone(),
                    },
                ),
                async {
                    if matches!(change, Some(Scenario::Timestamp)) {
                        listener_context
                            .sleep(Duration::from_secs(STALE_SYN_SECS))
                            .await;
                    }
                    listener
                        .clone()
                        .listen(
                            listener_context,
                            &listener_namespace,
                            input.listener_limit,
                            bouncer,
                            listener_stream,
                            Wire {
                                sink: listener_sink,
                                control: l_control.clone(),
                            },
                        )
                        .await
                },
            );
            let seen = seen.lock().take();
            (dialed, listened, d_control, l_control, seen)
        };

        // The connection without a change succeeds, and both peers report the suites the dialer
        // selected.
        let (dialed, listened, d_control, l_control, seen) = connect(None, "unchanged").await;
        assert_eq!(seen.as_ref(), Some(&dialer_name));
        let (own, d_tx, d_rx) = dialed.expect("honest dial succeeds");
        let (name, remote, local, l_tx, l_rx) = listened.expect("honest listen succeeds");
        assert_eq!(name, dialer_name);
        assert_eq!(own, dialer_suite);
        assert_eq!(remote, dialer_suite);
        assert_eq!(local, listener_suite);
        for suite in [&own, &remote, &local] {
            assert_eq!(suite.scheme(), Some(SCHEME));
            assert_eq!(AsRef::<sake::Suite>::as_ref(suite).scheme(), Some(SCHEME));
        }
        assert!(matches!(
            (&d_tx, &d_rx, &l_tx, &l_rx),
            (Half::Sips(_), Half::Sips(_), Half::Sips(_), Half::Sips(_))
        ));

        // Records go through the halves the upgrader returns.
        let (mut d_tx, mut d_rx, mut l_tx, mut l_rx) = (d_tx, d_rx, l_tx, l_rx);
        d_tx.send(input.first.clone())
            .await
            .expect("baseline D2L send");
        received(l_rx.recv().await.expect("baseline D2L recv"), &input.first);
        l_tx.send(input.second.clone())
            .await
            .expect("baseline L2D send");
        received(d_rx.recv().await.expect("baseline L2D recv"), &input.second);

        if input.scenario.changes_handshake() {
            check_change(
                input.scenario,
                input.mask,
                &dialer_name,
                connect(Some(input.scenario), "changed").await,
            );
            return;
        }

        // A record scenario sends from one peer to the other, and the other direction shows the
        // connection outlives the fault.
        let (mut tx, rx, mut back_tx, mut back_rx, control, limit, peer_limit) = if input.direction
        {
            (
                l_tx,
                d_rx,
                d_tx,
                l_rx,
                l_control,
                input.listener_limit,
                input.dialer_limit,
            )
        } else {
            (
                d_tx,
                l_rx,
                l_tx,
                d_rx,
                d_control,
                input.dialer_limit,
                input.listener_limit,
            )
        };
        let mut rx = rx;
        match input.scenario {
            Scenario::Clean => {
                // Three entries exceed the smaller peer packing limit, so this batch spans records.
                // The two long entries differ, so a swap inside the batch changes what arrives.
                let len = usize::try_from(limit / 2 + 1).unwrap();
                let messages = [vec![], vec![input.mask; len], vec![!input.mask; len]];
                tx.send_many(messages.clone()).await.unwrap();
                for msg in &messages {
                    received(rx.recv().await.unwrap(), msg);
                }
                // An empty batch sends nothing, so the next message arrives next.
                tx.send_many(Vec::<Vec<u8>>::new()).await.unwrap();
                tx.send(vec![input.mask]).await.unwrap();
                received(rx.recv().await.unwrap(), &[input.mask]);
            }
            Scenario::MultiChunk => {
                let part = vec![input.mask; MULTI_CHUNK_PART_SIZE];
                let chunks = IoBufs::from([
                    IoBuf::from(part.clone()),
                    IoBuf::from(part.clone()),
                    IoBuf::from(part.clone()),
                    IoBuf::from(part.clone()),
                ]);
                tx.send(chunks).await.unwrap();
                received(rx.recv().await.unwrap(), &part.repeat(4));
            }
            Scenario::TooLarge => {
                let oversized = vec![input.mask; limit as usize + 1];
                assert!(matches!(
                    tx.send(oversized.clone()).await,
                    Err(HalfError::Sips(Error::SendTooLarge(len))) if len == oversized.len()
                ));
                // The first entry fits, so a batch that wrote it before its check would deliver it
                // ahead of the empty message below.
                assert!(matches!(
                    tx.send_many([vec![input.mask], oversized.clone()]).await,
                    Err(HalfError::Sips(Error::SendTooLarge(len))) if len == oversized.len()
                ));
                tx.send(Vec::<u8>::new()).await.unwrap();
                received(rx.recv().await.unwrap(), &[]);
                if limit > peer_limit {
                    let len = peer_limit + 1;
                    tx.send(vec![input.mask; len as usize]).await.unwrap();
                    assert!(matches!(
                        rx.recv().await,
                        Err(HalfError::Sips(Error::RecvTooLarge(got)))
                            if got == UInt(len).encode_size() + len as usize
                    ));
                    assert!(matches!(
                        rx.recv().await,
                        Err(HalfError::Sips(Error::StreamClosed))
                    ));
                }
            }
            Scenario::SenderClosed => {
                drop(rx);
                assert!(matches!(
                    tx.send(vec![input.mask]).await,
                    Err(HalfError::Sips(Error::SendFailed(_)))
                ));
                assert!(matches!(
                    tx.send(Vec::<u8>::new()).await,
                    Err(HalfError::Sips(Error::StreamClosed))
                ));
                assert!(matches!(
                    tx.send_many([Vec::<u8>::new()]).await,
                    Err(HalfError::Sips(Error::StreamClosed))
                ));
                tx.send_many(Vec::<Vec<u8>>::new()).await.unwrap();
                back_tx.send(vec![input.mask]).await.unwrap();
                received(back_rx.recv().await.unwrap(), &[input.mask]);
            }
            Scenario::Tamper
            | Scenario::Replay
            | Scenario::ShortFrame
            | Scenario::BadVarint
            | Scenario::LargeFrame
            | Scenario::Reorder => {
                let injection = match input.scenario {
                    Scenario::Tamper => Injection::Tamper(usize::from(input.offset), input.mask),
                    Scenario::Replay => Injection::Replay,
                    Scenario::ShortFrame => Injection::ShortFrame,
                    Scenario::BadVarint => Injection::BadVarint,
                    Scenario::LargeFrame => Injection::LargeFrame,
                    Scenario::Reorder => Injection::Hold,
                    _ => unreachable!(),
                };
                control.lock().next = Some(injection);
                tx.send(vec![input.mask]).await.unwrap();
                if matches!(input.scenario, Scenario::Reorder) {
                    // The wire delivers this record ahead of the held one.
                    tx.send(vec![!input.mask]).await.unwrap();
                }
                let observed = rx.recv().await;
                match input.scenario {
                    Scenario::ShortFrame => {
                        assert!(matches!(
                            observed,
                            Err(HalfError::Sips(Error::MalformedRecord))
                        ))
                    }
                    Scenario::BadVarint => {
                        assert!(matches!(
                            observed,
                            Err(HalfError::Sips(Error::InvalidVarint))
                        ))
                    }
                    Scenario::LargeFrame => {
                        assert!(matches!(
                            observed,
                            Err(HalfError::Sips(Error::RecvTooLarge(len)))
                                if len == u32::MAX as usize - ChainedSignature::<V>::SIZE
                        ))
                    }
                    _ => assert!(matches!(
                        observed,
                        Err(HalfError::Sips(Error::VerifyFailed))
                    )),
                }
                assert!(matches!(
                    rx.recv().await,
                    Err(HalfError::Sips(Error::StreamClosed))
                ));
                back_tx.send(Vec::<u8>::new()).await.unwrap();
                received(back_rx.recv().await.unwrap(), &[]);
            }
            _ => unreachable!(),
        }
    });
}

/// Checks a connection made with the one handshake change of `scenario`, where `dialer_name` is
/// the name the dialer claims unchanged.
fn check_change<T, U>(
    scenario: Scenario,
    mask: u8,
    dialer_name: &PublicKey,
    (dialed, listened, d_control, l_control, seen): Connection<T, U>,
) {
    // Every change but one in the claim's name leaves the name the bouncer receives.
    if !matches!(scenario, Scenario::Claim) {
        assert_eq!(seen.as_ref(), Some(dialer_name));
    }
    match scenario {
        Scenario::Claim => {
            // The claim is a name, the scheme byte, the hash of the dialer's key and the hash of
            // the key the dialer dials. The listener checks each field before it reads the `Syn`.
            let Flipped { at, body } = d_control.lock().flipped.take().expect("claim sent");
            let name = PublicKey::SIZE;
            let dialer_hash = name + u8::SIZE;
            let listener_hash = dialer_hash + Summary::SIZE;
            assert_eq!(body.len(), listener_hash + Summary::SIZE);
            if at < name {
                match PublicKey::decode(Copying(&body[..name])) {
                    // A changed name that decodes reaches the bouncer, and the `Syn` signature
                    // does not verify under it.
                    Ok(changed) => {
                        assert_eq!(seen, Some(changed));
                        assert!(failed(&listened, |err| matches!(
                            err,
                            HandshakeError::InvalidSignature
                        )));
                    }
                    Err(_) => {
                        assert_eq!(seen, None);
                        assert!(matches!(
                            listened,
                            Err(TimeoutError::Upgrade(sake::Error::UnableToDecode(_)))
                        ));
                    }
                }
            } else {
                assert_eq!(seen.as_ref(), Some(dialer_name));
                if at < dialer_hash {
                    assert!(matches!(
                        listened,
                        Err(TimeoutError::Upgrade(sake::Error::UnacceptedScheme(Some(scheme))))
                            if scheme == SCHEME ^ mask
                    ));
                } else if at < listener_hash {
                    assert!(matches!(
                        listened,
                        Err(TimeoutError::Upgrade(sake::Error::UnacceptedKey))
                    ));
                } else {
                    assert!(matches!(
                        listened,
                        Err(TimeoutError::Upgrade(sake::Error::UnheldKey))
                    ));
                }
            }
            assert!(dialed.is_err());
        }
        Scenario::Syn => {
            let Flipped { at, .. } = d_control.lock().flipped.take().expect("Syn sent");
            assert!(failed(&listened, |err| rejects_offer(err, at)));
            assert!(dialed.is_err());
        }
        Scenario::WrongPeer | Scenario::WrongNamespace => {
            assert!(failed(&listened, |err| matches!(
                err,
                HandshakeError::InvalidSignature
            )));
            assert!(dialed.is_err());
        }
        Scenario::SynAck => {
            let Flipped { at, .. } = l_control.lock().flipped.take().expect("SynAck sent");
            assert!(failed(&dialed, |err| rejects_offer(err, at)));
            assert!(listened.is_err());
        }
        Scenario::Ack => {
            assert!(dialed.is_ok());
            assert!(failed(&listened, |err| matches!(
                err,
                HandshakeError::InvalidConfirmation
            )));
        }
        Scenario::Bouncer => {
            assert!(matches!(
                &listened,
                Err(TimeoutError::Upgrade(sake::Error::PeerRejected(name)))
                    if *name == dialer_name.encode().to_vec()
            ));
            assert!(dialed.is_err());
        }
        Scenario::Timestamp => {
            assert!(failed(&listened, |err| matches!(
                err,
                HandshakeError::InvalidTimestamp(time, window) if !window.contains(time)
            )));
            assert!(dialed.is_err());
        }
        _ => unreachable!("only handshake changes reach this check"),
    }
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

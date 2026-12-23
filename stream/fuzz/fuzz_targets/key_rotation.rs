#![no_main]

//! Connects two peers that each hold several keys, under the suites a network moves between
//! when its peer sets change keys or protocols.
//!
//! The dialer dials one suite of the listener with an own suite or the handshake's choice of
//! key. The listener's bouncer admits a list of pairs, as a tracker admits the pairs of the
//! sets it tracks for the claimed name. A model of the documented selection rules predicts, for
//! every connection, whether the dialer fails before its claim, the listener refuses before it
//! answers, or both connect, and with which suites. Connections stay open together, as an old
//! link stays open until its replacement takes over, and a record of one connection injected
//! into another must never be delivered.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Signer as _, ed25519, secp256r1::standard as secp256r1,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Sink as _, Spawner as _, Stream as _, Supervisor as _, deterministic,
    mocks,
};
use commonware_stream::{
    Admission, Entry as _, SakeCups, SakeCupsSuite, Upgrader,
    cups::{self, Cups},
    sake::{self, Identity, Sake, X25519},
    utils::{
        Timeout,
        codec::{recv_frame, send_frame},
    },
};
use commonware_utils::NZDuration;
use libfuzzer_sys::fuzz_target;
use std::{num::NonZeroU8, time::Duration};

const NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_FUZZ_KEY_ROTATION";
const MAX_MESSAGE_SIZE: u32 = 256;
const MAX_HANDSHAKE_FRAME_SIZE: u32 = 4096;
const KEYS: u8 = 3;
const MAX_OPERATIONS: usize = 15;
const MAX_ADMITTED: usize = 4;
const MAX_LIVE: usize = 3;
const SYNCHRONY_BOUND: Duration = Duration::from_secs(1);
const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(1);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);
const STALL: Duration = Duration::from_millis(100);

/// Handshake frames in the order they cross the wire: the claim, the `Syn`, the `SynAck` and the
/// `Ack`.
const CLAIM: u8 = 0;
const SYN_ACK: u8 = 2;
const ACK: u8 = 3;

type Name = ed25519::PublicKey;
type Handshake = SakeCups<Name, ChaCha20Poly1305>;
type Sender = <Handshake as Upgrader>::Sender<mocks::Stream, mocks::Sink>;
type Receiver = <Handshake as Upgrader>::Receiver<mocks::Stream, mocks::Sink>;

/// Configuration of a key: its signature scheme, each over X25519.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Config {
    Ed25519,
    Secp256r1,
}

/// The application's protocol registry. Each protocol has its own SAKE suite kind and record
/// version, so two suites pair exactly when one protocol made them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
enum Protocol {
    Ed25519Scheme0,
    Ed25519Scheme1,
    Secp256r1Scheme2,
    KeyedV1,
    KeyedV0,
}

impl Protocol {
    const fn config(self) -> Config {
        match self {
            Self::Secp256r1Scheme2 => Config::Secp256r1,
            _ => Config::Ed25519,
        }
    }

    const fn legacy(self) -> Option<sake::KeyedVersion> {
        match self {
            Self::KeyedV0 => Some(sake::KeyedVersion::V0),
            Self::KeyedV1 => Some(sake::KeyedVersion::V1),
            _ => None,
        }
    }

    const fn records(self) -> cups::Version {
        match self {
            Self::Ed25519Scheme1 | Self::KeyedV0 => cups::Version::V0,
            _ => cups::Version::V1,
        }
    }
}

/// A party that holds keys. The impostor claims the name of the peer it pretends to be and
/// holds keys of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Dialer,
    Listener,
    Impostor,
    Registry,
}

fn seed(owner: Owner, config: Config, index: u8) -> u64 {
    1_000 * (owner as u64 + 1) + 10 * config as u64 + u64::from(index)
}

fn ed25519_signer(owner: Owner, index: u8) -> ed25519::PrivateKey {
    ed25519::PrivateKey::from_seed(seed(owner, Config::Ed25519, index))
}

fn secp256r1_signer(owner: Owner, index: u8) -> secp256r1::PrivateKey {
    secp256r1::PrivateKey::from_seed(seed(owner, Config::Secp256r1, index))
}

/// Name of the honest peer `owner`: the Ed25519 public key of its key 0, so keyed suites can
/// name it too.
fn name(owner: Owner) -> Name {
    ed25519_signer(owner, 0).public_key()
}

/// The keys a party holds, by configuration and index.
#[derive(Clone, Copy, Debug)]
struct Held {
    ed25519: u8,
    secp256r1: u8,
}

impl Held {
    fn has(self, config: Config, index: u8) -> bool {
        let mask = match config {
            Config::Ed25519 => self.ed25519,
            Config::Secp256r1 => self.secp256r1,
        };
        mask & (1 << index) != 0
    }

    /// The default signer of a configuration is the one added last, and keys are added by
    /// index.
    fn newest(self, config: Config) -> Option<u8> {
        (0..KEYS).rev().find(|&index| self.has(config, index))
    }
}

impl<'a> Arbitrary<'a> for Held {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let mask = (1u8 << KEYS) - 1;

        // Zero input bytes hold Ed25519 key 0 and no secp256r1 key.
        Ok(Self {
            ed25519: (u8::arbitrary(u)? & mask) ^ 1,
            secp256r1: u8::arbitrary(u)? & mask,
        })
    }
}

/// Which side of a connection an impostor plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
enum Impostor {
    None,
    Dialer,
    Listener,
}

/// A pair the listener's bouncer admits for the dialer's name.
#[derive(Clone, Copy, Debug)]
enum Admit {
    /// The pair the honest dialer dials under. `open` leaves the listener's key open.
    Dialed { open: bool },

    /// The pair of another protocol or key, as a set the dialer has not learned or has evicted
    /// registers it.
    Other {
        protocol: Protocol,
        dialer_key: u8,
        listener_key: Option<u8>,
    },
}

impl<'a> Arbitrary<'a> for Admit {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=3)? {
            0 => Self::Dialed { open: false },
            1 => Self::Dialed { open: true },
            _ => Self::Other {
                protocol: u.arbitrary()?,
                dialer_key: u.int_in_range(0..=KEYS - 1)?,
                listener_key: if u.arbitrary()? {
                    Some(u.int_in_range(0..=KEYS - 1)?)
                } else {
                    None
                },
            },
        })
    }
}

/// One byte of one handshake frame flipped on the wire.
#[derive(Clone, Copy, Debug)]
struct Tamper {
    frame: u8,
    index: u16,
    mask: NonZeroU8,
}

#[derive(Debug)]
struct Connect {
    impostor: Impostor,
    protocol: Protocol,
    listener_key: u8,
    own: Option<u8>,
    admitted: Vec<Admit>,
    tamper: Option<Tamper>,
    lengths: [u16; 2],
}

impl<'a> Arbitrary<'a> for Connect {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let impostor = u.arbitrary()?;
        let protocol = u.arbitrary()?;
        let listener_key = u.int_in_range(0..=KEYS - 1)?;
        let own = if u.arbitrary()? {
            Some(u.int_in_range(0..=KEYS - 1)?)
        } else {
            None
        };
        let count = u.int_in_range(1..=MAX_ADMITTED)?;
        let admitted = (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        let tamper = if u.int_in_range(0..=7u8)? == 7 {
            Some(Tamper {
                frame: u.int_in_range(CLAIM..=ACK)?,
                index: u.arbitrary()?,
                mask: NonZeroU8::new(u8::arbitrary(u)?).unwrap_or(NonZeroU8::MIN),
            })
        } else {
            None
        };
        let lengths = [length(u)?, length(u)?];
        Ok(Self {
            impostor,
            protocol,
            listener_key,
            own,
            admitted,
            tamper,
            lengths,
        })
    }
}

fn length(u: &mut Unstructured<'_>) -> arbitrary::Result<u16> {
    u.int_in_range(0..=MAX_MESSAGE_SIZE as u16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
enum Direction {
    DialerToListener,
    ListenerToDialer,
}

#[derive(Debug)]
enum Operation {
    /// Sends one message over a live connection.
    Send {
        link: u8,
        direction: Direction,
        length: u16,
    },

    /// Connects again, with a new choice of suites.
    Connect(Connect),

    /// Delivers a record, then injects a copy into another live connection.
    Splice {
        from: u8,
        to: u8,
        direction: Direction,
        length: u16,
    },

    /// Delivers a record, then delivers it again.
    Replay {
        link: u8,
        direction: Direction,
        length: u16,
    },
}

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=3)? {
            0 => Self::Send {
                link: u.arbitrary()?,
                direction: u.arbitrary()?,
                length: length(u)?,
            },
            1 => Self::Connect(u.arbitrary()?),
            2 => Self::Splice {
                from: u.arbitrary()?,
                to: u.arbitrary()?,
                direction: u.arbitrary()?,
                length: length(u)?,
            },
            _ => Self::Replay {
                link: u.arbitrary()?,
                direction: u.arbitrary()?,
                length: length(u)?,
            },
        })
    }
}

#[derive(Debug)]
pub struct FuzzInput {
    dialer: Held,
    listener: Held,
    impostor: Held,
    first: Connect,
    operations: Vec<Operation>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let dialer = u.arbitrary()?;
        let listener = u.arbitrary()?;
        let impostor = u.arbitrary()?;
        let first = u.arbitrary()?;
        let count = u.int_in_range(0..=MAX_OPERATIONS)?;
        let operations = (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            dialer,
            listener,
            impostor,
            first,
            operations,
        })
    }
}

/// Builds the handshake of `owner` under `name`, with its held keys added by index.
fn upgrader(owner: Owner, name: Name, held: Held) -> Handshake {
    let mut identity = Identity::new(name);
    for index in 0..KEYS {
        if held.has(Config::Ed25519, index) {
            identity = identity.with::<Blake3>(ed25519_signer(owner, index), X25519);
        }
    }
    for index in 0..KEYS {
        if held.has(Config::Secp256r1, index) {
            identity = identity.with::<Blake3>(secp256r1_signer(owner, index), X25519);
        }
    }
    Cups::new(Sake::new(
        identity,
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    ))
}

/// Makes the suites peer sets register: the entries of a handshake that holds every
/// configuration.
struct Registry(Handshake);

impl Registry {
    fn new() -> Self {
        let held = Held {
            ed25519: 1,
            secp256r1: 1,
        };
        Self(upgrader(Owner::Registry, name(Owner::Registry), held))
    }

    /// Returns the suite `protocol` gives key `index` of the honest peer `owner`. A keyed suite
    /// carries no key.
    fn suite(&self, protocol: Protocol, owner: Owner, index: u8) -> SakeCupsSuite {
        let records = protocol.records();
        match protocol {
            Protocol::Ed25519Scheme0 | Protocol::Ed25519Scheme1 => {
                let scheme = if protocol == Protocol::Ed25519Scheme0 {
                    0
                } else {
                    1
                };
                self.0
                    .named::<ed25519::PublicKey, _, Blake3>(X25519, scheme, records)
                    .suite(&ed25519_signer(owner, index).public_key())
            }
            Protocol::Secp256r1Scheme2 => self
                .0
                .named::<secp256r1::PublicKey, _, Blake3>(X25519, 2, records)
                .suite(&secp256r1_signer(owner, index).public_key()),
            Protocol::KeyedV0 | Protocol::KeyedV1 => self
                .0
                .keyed::<ed25519::PublicKey, _, Blake3>(
                    X25519,
                    protocol.legacy().expect("keyed protocol"),
                    records,
                )
                .suite(&()),
        }
    }
}

/// One end of a connection: its handshake, the keys it holds, and their owner.
struct Party<'a> {
    handshake: &'a Handshake,
    held: Held,
    owner: Owner,
}

/// The parties of a run, each with the keys it was started with.
struct Parties {
    dialer: (Handshake, Held),
    listener: (Handshake, Held),
    impostor_dialer: (Handshake, Held),
    impostor_listener: (Handshake, Held),
}

impl Parties {
    fn new(input: &FuzzInput) -> Self {
        let dialer = name(Owner::Dialer);
        let listener = name(Owner::Listener);
        Self {
            dialer: (
                upgrader(Owner::Dialer, dialer.clone(), input.dialer),
                input.dialer,
            ),
            listener: (
                upgrader(Owner::Listener, listener.clone(), input.listener),
                input.listener,
            ),
            impostor_dialer: (
                upgrader(Owner::Impostor, dialer, input.impostor),
                input.impostor,
            ),
            impostor_listener: (
                upgrader(Owner::Impostor, listener, input.impostor),
                input.impostor,
            ),
        }
    }

    /// Returns the dialing and the listening party, each with the owner of its keys.
    fn of(&self, impostor: Impostor) -> (Party<'_>, Party<'_>) {
        fn party((handshake, held): &(Handshake, Held), owner: Owner) -> Party<'_> {
            Party {
                handshake,
                held: *held,
                owner,
            }
        }
        match impostor {
            Impostor::None => (
                party(&self.dialer, Owner::Dialer),
                party(&self.listener, Owner::Listener),
            ),
            Impostor::Dialer => (
                party(&self.impostor_dialer, Owner::Impostor),
                party(&self.listener, Owner::Listener),
            ),
            Impostor::Listener => (
                party(&self.dialer, Owner::Dialer),
                party(&self.impostor_listener, Owner::Impostor),
            ),
        }
    }
}

/// An admitted pair resolved to its protocol, the honest dialer's key it names, and the key of
/// the listener it requires, if any.
#[derive(Clone, Copy, Debug)]
struct Resolved {
    protocol: Protocol,
    dialer_key: u8,
    listener_key: Option<u8>,
}

impl Connect {
    /// The key the honest dialer signs with under this connection's choice.
    fn honest_key(&self, held: Held) -> u8 {
        self.own
            .or_else(|| held.newest(self.protocol.config()))
            .unwrap_or(0)
    }

    fn resolve(&self, admit: Admit, dialer: Held) -> Resolved {
        match admit {
            Admit::Dialed { open } => Resolved {
                protocol: self.protocol,
                dialer_key: self.honest_key(dialer),
                listener_key: (!open).then_some(self.listener_key),
            },
            Admit::Other {
                protocol,
                dialer_key,
                listener_key,
            } => Resolved {
                protocol,
                dialer_key,
                listener_key,
            },
        }
    }
}

/// What the documented selection rules predict for one connection.
#[derive(Debug, PartialEq, Eq)]
enum Expected {
    /// The dialer holds no key for its choice and sends nothing.
    DialerFails,

    /// The listener refuses the claim before it answers.
    ListenerRefuses,

    /// Both connect; the dialer signs with its key `signer` and the listener authenticates it
    /// under the admitted pair at `admitted`.
    Connects { signer: u8, admitted: usize },
}

fn expect(
    connect: &Connect,
    admitted: &[Resolved],
    (dialer, dialer_held): (Owner, Held),
    (listener, listener_held): (Owner, Held),
) -> Expected {
    let config = connect.protocol.config();

    // A dial resolves its configuration and signer before writing its claim. A legacy suite
    // signs with the key the dialer's name encodes, which only the honest dialer holds.
    if dialer_held.newest(config).is_none() {
        return Expected::DialerFails;
    }
    let honest = dialer == Owner::Dialer;
    let signer = match (connect.protocol.legacy(), connect.own) {
        (Some(_), _) if honest && dialer_held.has(Config::Ed25519, 0) => 0,
        (None, Some(own)) if honest && dialer_held.has(config, own) => own,
        (None, None) => dialer_held.newest(config).expect("configuration is held"),
        _ => return Expected::DialerFails,
    };

    // The impostor's keys are never registered, and it holds no key of the honest listener.
    let honest_listener = listener == Owner::Listener;
    let found = match connect.protocol.legacy() {
        // A legacy claim carries no scheme. The listener answers under the key its name
        // encodes, with the first admitted legacy pair whose version verifies the Syn.
        Some(version) => {
            if !honest_listener || !listener_held.has(Config::Ed25519, 0) {
                return Expected::ListenerRefuses;
            }
            admitted
                .iter()
                .position(|pair| pair.protocol.legacy() == Some(version))
        }

        // A V2 claim names the scheme byte and both keys. The listener takes the first pair of
        // that scheme naming the dialer's signer and the key the dialer dialed or none, and
        // must hold the key the dialer dialed.
        None => {
            let position = admitted.iter().position(|pair| {
                pair.protocol == connect.protocol
                    && honest
                    && pair.dialer_key == signer
                    && pair
                        .listener_key
                        .is_none_or(|key| key == connect.listener_key)
            });
            if position.is_some()
                && !(honest_listener && listener_held.has(config, connect.listener_key))
            {
                return Expected::ListenerRefuses;
            }
            position
        }
    };
    match found {
        Some(admitted) if honest => Expected::Connects { signer, admitted },
        _ => Expected::ListenerRefuses,
    }
}

/// The four wire ends between a dialer and a listener.
struct Wire {
    from_dialer: mocks::Stream,
    to_listener: mocks::Sink,
    from_listener: mocks::Stream,
    to_dialer: mocks::Sink,
}

impl Wire {
    fn direction(&mut self, direction: Direction) -> (&mut mocks::Stream, &mut mocks::Sink) {
        match direction {
            Direction::DialerToListener => (&mut self.from_dialer, &mut self.to_listener),
            Direction::ListenerToDialer => (&mut self.from_listener, &mut self.to_dialer),
        }
    }
}

/// How far the handshake frames crossed the wire.
#[derive(Default)]
struct Relayed {
    claim: bool,
    answer: bool,
    tampered: bool,
}

/// Forwards the four handshake frames, flipping one byte if asked, and returns the wire once
/// the handshake is over.
async fn relay(mut wire: Wire, tamper: Option<Tamper>) -> (Relayed, Option<Wire>) {
    let mut relayed = Relayed::default();
    for frame in CLAIM..=ACK {
        let direction = if frame == SYN_ACK {
            Direction::ListenerToDialer
        } else {
            Direction::DialerToListener
        };
        let (from, to) = wire.direction(direction);
        let Ok(bytes) = recv_frame(from, MAX_HANDSHAKE_FRAME_SIZE).await else {
            return (relayed, None);
        };
        match frame {
            CLAIM => relayed.claim = true,
            SYN_ACK => relayed.answer = true,
            _ => {}
        }
        let mut bytes: Vec<u8> = bytes.coalesce().into();
        if let Some(tamper) = tamper.filter(|tamper| tamper.frame == frame)
            && !bytes.is_empty()
        {
            let index = usize::from(tamper.index) % bytes.len();
            bytes[index] ^= tamper.mask.get();
            relayed.tampered = true;
        }
        if send_frame(to, bytes, MAX_HANDSHAKE_FRAME_SIZE)
            .await
            .is_err()
        {
            return (relayed, None);
        }
    }
    (relayed, Some(wire))
}

/// A live connection with the halves of both ends and the wire between them.
struct Link {
    records: cups::Version,
    dialer: (Sender, Receiver),
    listener: (Sender, Receiver),
    wire: Wire,
    healthy: [bool; 2],
}

impl Link {
    fn ends(
        &mut self,
        direction: Direction,
    ) -> (
        &mut Sender,
        &mut Receiver,
        &mut mocks::Stream,
        &mut mocks::Sink,
    ) {
        let (from, to) = self.wire.direction(direction);
        match direction {
            Direction::DialerToListener => (&mut self.dialer.0, &mut self.listener.1, from, to),
            Direction::ListenerToDialer => (&mut self.listener.0, &mut self.dialer.1, from, to),
        }
    }

    /// Sends `message`, delivers its record, checks the receiver returns it, and returns the
    /// record.
    async fn transfer(&mut self, direction: Direction, message: &[u8]) -> Vec<u8> {
        let records = self.records;
        let (sender, receiver, from, to) = self.ends(direction);
        sender.send(message.to_vec()).await.expect("send failed");
        let record: Vec<u8> = from
            .recv(records.record_len::<ChaCha20Poly1305>(message.len()))
            .await
            .expect("record not sent")
            .coalesce()
            .into();
        to.send(record.clone()).await.expect("record not delivered");
        let delivered = receiver.recv().await.expect("record rejected");
        assert_eq!(
            delivered.coalesce(),
            message,
            "delivered message differs from the one sent"
        );
        record
    }

    /// Injects `record` into the receiver of `direction`, which must not deliver it. The
    /// direction is discarded afterwards, as after any receive error or cancellation.
    async fn reject(
        &mut self,
        context: &deterministic::Context,
        direction: Direction,
        record: Vec<u8>,
    ) {
        {
            let (_, receiver, _, to) = self.ends(direction);
            to.send(record).await.expect("record not injected");
            commonware_macros::select! {
                result = receiver.recv() => {
                    assert!(result.is_err(), "a foreign record was delivered");
                },
                _ = context.sleep(STALL) => {},
            }
        }
        self.healthy[direction as usize] = false;
    }
}

/// Returns a message of `length` bytes that differs from the ones before it.
fn message(sequence: &mut u8, length: u16) -> Vec<u8> {
    *sequence = sequence.wrapping_add(1);
    vec![*sequence; usize::from(length)]
}

/// What the dialer returns: its own suite and its halves.
type Dialed = (SakeCupsSuite, Sender, Receiver);

/// What the listener returns: the peer, its suite, the own suite and the halves.
type Listened = (Name, SakeCupsSuite, SakeCupsSuite, Sender, Receiver);

/// One handshake between two parties over a relayed wire.
struct Attempt {
    relayed: Relayed,
    wire: Option<Wire>,
    dialed: Option<Dialed>,
    listened: Option<Listened>,
}

/// Runs one handshake in which `dialer` dials `dialed` with `own` and `listener` admits
/// `admission` for the dialer's name, flipping one byte of the wire if asked.
async fn attempt(
    context: &deterministic::Context,
    dialer: &Party<'_>,
    listener: &Party<'_>,
    dialed: &SakeCupsSuite,
    own: Option<SakeCupsSuite>,
    admission: &[(SakeCupsSuite, Option<SakeCupsSuite>)],
    tamper: Option<Tamper>,
) -> Attempt {
    let (dialer_sink, from_dialer) = mocks::Channel::init();
    let (to_listener, listener_stream) = mocks::Channel::init();
    let (listener_sink, from_listener) = mocks::Channel::init();
    let (to_dialer, dialer_stream) = mocks::Channel::init();
    let wire = Wire {
        from_dialer,
        to_listener,
        from_listener,
        to_dialer,
    };

    let timeout = NZDuration!(HANDSHAKE_TIMEOUT);
    let dial = Timeout::new(dialer.handshake.clone(), timeout);
    let listen = Timeout::new(listener.handshake.clone(), timeout);
    let (listener_name, dialed_suite) = (name(Owner::Listener), dialed.clone());
    let dialing = context.child("dialer").spawn(move |context| async move {
        dial.dial(
            context,
            NAMESPACE,
            MAX_MESSAGE_SIZE,
            listener_name,
            dialed_suite,
            own,
            dialer_stream,
            dialer_sink,
        )
        .await
    });
    let bouncer_admission = admission.to_vec();
    let listening = context.child("listener").spawn(move |context| async move {
        listen
            .listen(
                context,
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                move |claimed| async move {
                    if claimed == name(Owner::Dialer) {
                        Admission::new(bouncer_admission)
                    } else {
                        Admission::new(Vec::new())
                    }
                },
                listener_stream,
                listener_sink,
            )
            .await
    });
    let relaying = context.child("relay").spawn(move |_| relay(wire, tamper));

    let (relayed, wire) = relaying.await.expect("relay task failed");
    Attempt {
        relayed,
        wire,
        dialed: dialing.await.expect("dialer task failed").ok(),
        listened: listening.await.expect("listener task failed").ok(),
    }
}

async fn connect(
    context: &deterministic::Context,
    parties: &Parties,
    registry: &Registry,
    connect: &Connect,
    sequence: &mut u8,
) -> Option<Link> {
    let (dialer, listener) = parties.of(connect.impostor);
    let honest_held = parties.dialer.1;

    // The suites both ends hold: the dialer's suite for the listener, its own suite if it
    // chose one, and the pairs the listener admits for the dialer's name.
    let dialed = registry.suite(connect.protocol, Owner::Listener, connect.listener_key);
    let own = connect
        .own
        .map(|key| registry.suite(connect.protocol, Owner::Dialer, key));
    let resolved: Vec<_> = connect
        .admitted
        .iter()
        .map(|admit| connect.resolve(*admit, honest_held))
        .collect();
    let admission: Vec<_> = resolved
        .iter()
        .map(|pair| {
            let peer = registry.suite(pair.protocol, Owner::Dialer, pair.dialer_key);
            let own = pair
                .listener_key
                .map(|key| registry.suite(pair.protocol, Owner::Listener, key));
            (peer, own)
        })
        .collect();

    // Suites pair exactly when one protocol made them.
    for ((peer, _), pair) in admission.iter().zip(&resolved) {
        assert_eq!(
            Handshake::pairs(&dialed, peer),
            pair.protocol == connect.protocol,
            "pairs disagrees with the registry"
        );
    }

    let expected = expect(
        connect,
        &resolved,
        (dialer.owner, dialer.held),
        (listener.owner, listener.held),
    );

    let Attempt {
        relayed,
        wire,
        dialed: dialed_result,
        listened,
    } = attempt(
        context,
        &dialer,
        &listener,
        &dialed,
        own.clone(),
        &admission,
        None,
    )
    .await;
    let (signer, admitted) = match expected {
        Expected::DialerFails => {
            assert!(!relayed.claim, "a dialer without the key sent its claim");
            assert!(dialed_result.is_none() && listened.is_none());
            return None;
        }
        Expected::ListenerRefuses => {
            assert!(relayed.claim, "the dialer sent no claim");
            assert!(!relayed.answer, "the listener answered a refused claim");
            assert!(dialed_result.is_none() && listened.is_none());
            return None;
        }
        Expected::Connects { signer, admitted } => (signer, admitted),
    };
    let (dialer_own, dialer_sender, dialer_receiver) =
        dialed_result.expect("dialer failed an admitted pair");
    let (peer, peer_suite, listener_own, listener_sender, listener_receiver) =
        listened.expect("listener refused an admitted pair");

    // Both ends agree on the two keys and the record version of the connection.
    assert_eq!(peer, name(Owner::Dialer), "listener admitted another name");
    assert_eq!(
        dialer_own,
        registry.suite(connect.protocol, Owner::Dialer, signer),
        "dialer reports another own suite"
    );
    assert_eq!(
        peer_suite, admission[admitted].0,
        "listener took another pair"
    );
    assert_eq!(
        peer_suite, dialer_own,
        "ends disagree on the dialer's suite"
    );
    assert_eq!(
        listener_own, dialed,
        "ends disagree on the listener's suite"
    );

    let mut link = Link {
        records: connect.protocol.records(),
        dialer: (dialer_sender, dialer_receiver),
        listener: (listener_sender, listener_receiver),
        wire: wire.expect("relay kept the wire"),
        healthy: [true; 2],
    };
    for (direction, length) in [Direction::DialerToListener, Direction::ListenerToDialer]
        .into_iter()
        .zip(connect.lengths)
    {
        link.transfer(direction, &message(sequence, length)).await;
    }

    // The same setup with one byte flipped on the wire leaves at most one end connected. The
    // attempt above, which connected, is its honest control.
    if let Some(tamper) = connect.tamper {
        let tampered = attempt(
            context,
            &dialer,
            &listener,
            &dialed,
            own,
            &admission,
            Some(tamper),
        )
        .await;
        assert!(
            tampered.relayed.tampered,
            "the corruption was not forwarded"
        );
        assert!(
            tampered.dialed.is_none() || tampered.listened.is_none(),
            "both ends connected over a corrupted handshake"
        );
    }
    Some(link)
}

/// Returns the live link at `index` if its `direction` still carries records.
fn pick(live: &mut [Link], index: u8, direction: Direction) -> Option<&mut Link> {
    if live.is_empty() {
        return None;
    }
    let count = live.len();
    let link = &mut live[usize::from(index) % count];
    link.healthy[direction as usize].then_some(link)
}

fn fuzz(input: FuzzInput) {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let parties = Parties::new(&input);
        let registry = Registry::new();
        let mut sequence = 0u8;
        let mut live: Vec<Link> = Vec::new();

        if let Some(link) =
            connect(&context, &parties, &registry, &input.first, &mut sequence).await
        {
            live.push(link);
        }
        for operation in &input.operations {
            match operation {
                Operation::Send {
                    link,
                    direction,
                    length,
                } => {
                    if let Some(link) = pick(&mut live, *link, *direction) {
                        link.transfer(*direction, &message(&mut sequence, *length))
                            .await;
                    }
                }
                Operation::Connect(spec) => {
                    let Some(link) =
                        connect(&context, &parties, &registry, spec, &mut sequence).await
                    else {
                        continue;
                    };

                    // The oldest link closes once the newest ones replace it.
                    live.push(link);
                    if live.len() > MAX_LIVE {
                        live.remove(0);
                    }
                }
                Operation::Splice {
                    from,
                    to,
                    direction,
                    length,
                } => {
                    if live.len() < 2 {
                        continue;
                    }
                    let from = usize::from(*from) % live.len();
                    let to = (from + 1 + usize::from(*to) % (live.len() - 1)) % live.len();
                    let healthy = |link: &Link| link.healthy[*direction as usize];
                    if !healthy(&live[from]) || !healthy(&live[to]) {
                        continue;
                    }
                    let record = live[from]
                        .transfer(*direction, &message(&mut sequence, *length))
                        .await;
                    live[to].reject(&context, *direction, record).await;
                }
                Operation::Replay {
                    link,
                    direction,
                    length,
                } => {
                    if let Some(link) = pick(&mut live, *link, *direction) {
                        let record = link
                            .transfer(*direction, &message(&mut sequence, *length))
                            .await;
                        link.reject(&context, *direction, record).await;
                    }
                }
            }
        }
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

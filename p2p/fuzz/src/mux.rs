//! Fuzz the subchannel multiplexer ([Muxer]) of two peers over an in-memory wire.
//!
//! Each peer wraps its end of the wire in a [Muxer], built through one of the five builder paths
//! and driven by [Muxer::start] or [Muxer::run]. The operations register, cancel and drop
//! subchannels, clone a peer's [MuxHandle], send through [SubSender] and [GlobalSender] (each send
//! chooses what the inner sender answers), inject raw frames (a valid or non-canonical prefix, a
//! truncated or arbitrary prefix, longer than any sender writes), read subchannels and the backup
//! channel, drop the backup channel, close a peer's inner receiver, and drop a peer's handles and
//! receivers. After the last operation the runtime stops.
//!
//! The wire loses and reorders nothing, and after each operation the harness waits until every
//! running muxer has read every frame. The muxer handles control messages before frames, so a
//! registration or a dropped receiver takes effect before any frame sent after it. A model of
//! each muxer therefore predicts every result exactly. The harness reads a receiver or the backup
//! channel until the model expects nothing more before it drops it, so every queued message is
//! compared:
//!
//! - `FRAME`: a sender writes one frame for each send whose check passes: the subchannel as a
//!   canonical varint followed by the unchanged payload, at most [prefixed] of the payload long.
//! - `PARSE`: [parse] accepts exactly the frames whose prefix is a canonical varint `u64`, and
//!   returns that subchannel and the rest of the frame.
//! - `ROUTE`: a subchannel receiver yields, in order and unchanged, each frame for its subchannel
//!   that arrived while it held fewer than [Receiver::capacity] messages, with the frame's sender,
//!   and nothing else. A frame for a subchannel without a route goes to the backup channel under
//!   the same rule, if the muxer has one and it is open. A frame with a malformed prefix goes
//!   nowhere.
//! - `REGISTER`: a registration fails with `AlreadyRegistered` while the subchannel has a receiver
//!   and with `Closed` after the muxer stopped, and succeeds otherwise. A dropped receiver frees
//!   its subchannel. A registration cancelled after its request was sent leaves a route without a
//!   receiver until a frame for that subchannel arrives, and that frame is dropped. While such a
//!   route exists, a registration may succeed or fail with `AlreadyRegistered`.
//! - `SEND`: senders pass the priority flag to the inner sender and return its recipients. A
//!   checked send returns the inner sender's feedback (`Ok`, `Backoff`, `Closed` or `Rejected`),
//!   a failed check returns the inner sender's retry time, an unchecked subchannel send returns
//!   the recipients only when the feedback is accepted, and an unchecked global send returns
//!   `Rejected` when the check fails.
//! - `EXIT`: the muxer returns the inner receiver's error when that receiver closes, and `Ok` when
//!   every clone of its handle and every receiver is dropped or the runtime stops. Its subchannel
//!   receivers then yield their queued messages and fail, and its backup channel yields its queued
//!   messages and ends.

use arbitrary::{Arbitrary, Unstructured};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::varint::MAX_U64_VARINT_SIZE;
use commonware_p2p::{
    Channel, CheckedSender, LimitedSender, Message, Receiver, Recipients, Sender as _,
    utils::mux::{
        Builder as _, Error, GlobalSender, MuxHandle, Muxer, SubReceiver, SubSender, parse,
        prefixed,
    },
};
use commonware_runtime::{
    Handle, IoBuf, IoBufs, Runner, Spawner as _, Supervisor as _, deterministic, poll_once,
    reschedule,
};
use commonware_utils::{FuzzRng, channel::mpsc, sequence::U64, sync::Mutex};
use rand::Rng as _;
use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

/// Peers on the wire, each with its own muxer.
const PEERS: usize = 2;
/// Names that may send an injected frame: the peers and as many names outside the wire.
const NAMES: u64 = 2 * PEERS as u64;
const MAX_OPERATIONS: usize = 64;
/// Largest capacity of a peer's inner receiver, and so of each of its subchannels.
const MAX_CAPACITY: usize = 4;
/// Most messages one send operation sends, enough to fill any subchannel twice over.
const MAX_COPIES: u8 = 2 * MAX_CAPACITY as u8 + 1;
/// Most messages one read operation reads.
const MAX_READS: u8 = MAX_COPIES;
/// Most handles of a peer the harness holds at once: the original [MuxHandle] and its clones.
const MAX_HANDLES: usize = 2;
/// Largest frame a sender writes: senders send at most this less the longest prefix.
const MAX_FRAME: usize = 1024;
const MAX_PAYLOAD: usize = MAX_FRAME - MAX_U64_VARINT_SIZE;
/// Longest tiny payload.
const MAX_TINY: usize = 3;
/// Injected frames may be longer than any sender writes.
const MAX_INJECTED: usize = 2 * MAX_FRAME;
/// Bytes of an arbitrary injected prefix, enough for an over-long varint.
const RAW_PREFIX: usize = MAX_U64_VARINT_SIZE + 2;
/// Bytes the scenario is read from. The input's bytes come first and seed the rest.
const STREAM_BYTES: usize = 2048;
/// Reschedules the harness waits for the muxers to read every frame.
const MAX_SETTLE: usize = 1024;

const CONTINUATION: u8 = 0x80;
const DATA_BITS: u8 = 0x7f;
/// A `sub` of a send or an injected frame with this bit set names one of [SUBCHANNELS], even when
/// the receiving peer holds receivers.
const PICK_ANY: u8 = 0x80;

/// The subchannels the operations use: few, so operations meet on them, with prefixes of 1, 2,
/// 3, 5 and 10 bytes.
const SUBCHANNELS: [Channel; 8] = [0, 1, 2, 127, 128, 16_384, 1 << 32, u64::MAX];

type Name = U64;

fn name(index: usize) -> Name {
    U64::new(index as u64)
}

const fn peer(index: u8) -> usize {
    index as usize % PEERS
}

const fn other(peer: usize) -> usize {
    (peer + 1) % PEERS
}

const fn subchannel(index: u8) -> Channel {
    SUBCHANNELS[index as usize % SUBCHANNELS.len()]
}

/// The `index`-th of `held`, if `held` is not empty.
fn pick(held: &[Channel], index: u8) -> Option<Channel> {
    (!held.is_empty()).then(|| held[usize::from(index) % held.len()])
}

/// One of `held` when the [PICK_ANY] bit of `index` is clear and `held` is not empty, otherwise
/// one of [SUBCHANNELS].
fn aim(held: &[Channel], index: u8) -> Channel {
    pick(held, index)
        .filter(|_| index & PICK_ANY == 0)
        .unwrap_or_else(|| subchannel(index))
}

/// Encodes `value` as a canonical LEB128 varint.
fn encode_prefix(mut value: u64) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(MAX_U64_VARINT_SIZE);
    while value > u64::from(DATA_BITS) {
        prefix.push(value as u8 | CONTINUATION);
        value >>= 7;
    }
    prefix.push(value as u8);
    prefix
}

/// Decodes a canonical LEB128 `u64` at the start of `frame` and returns it with the rest of the
/// frame. A canonical varint has at most ten bytes, ends with a byte without the continuation
/// bit that is not zero unless it is the only byte, and sets no bit above the 64th.
fn decode_prefix(frame: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (index, &byte) in frame.iter().enumerate().take(MAX_U64_VARINT_SIZE) {
        if index == MAX_U64_VARINT_SIZE - 1 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & DATA_BITS) << (7 * index);
        if byte & CONTINUATION == 0 {
            if index > 0 && byte == 0 {
                return None;
            }
            return Some((value, &frame[index + 1..]));
        }
    }
    None
}

/// How a peer builds its muxer.
#[derive(Clone, Copy, Debug, Arbitrary)]
enum Build {
    /// [Muxer::new].
    Plain,
    Backup,
    GlobalSender,
    BackupThenGlobalSender,
    GlobalSenderThenBackup,
}

#[derive(Clone, Copy, Debug)]
struct PeerConfig {
    /// Capacity of the peer's inner receiver.
    capacity: usize,
    build: Build,
    /// Drive the muxer with [Muxer::run] in a spawned task instead of [Muxer::start].
    run: bool,
}

impl<'a> Arbitrary<'a> for PeerConfig {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            capacity: u.int_in_range(1..=MAX_CAPACITY)?,
            build: u.arbitrary()?,
            run: u.arbitrary()?,
        })
    }
}

/// Recipients of a send from one peer.
#[derive(Clone, Copy, Debug)]
enum Target {
    Other,
    All,
    AllButOther,
    /// Both peers, listed.
    Both,
    /// A name outside the wire.
    Outside,
}

impl<'a> Arbitrary<'a> for Target {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // Weights out of 16: most sends reach the other peer.
        Ok(match u.int_in_range(0..=15u8)? {
            0..=7 => Self::Other,
            8..=10 => Self::All,
            11..=13 => Self::Both,
            14 => Self::AllButOther,
            _ => Self::Outside,
        })
    }
}

impl Target {
    fn recipients(self, from: usize) -> Recipients<Name> {
        match self {
            Self::Other => Recipients::One(name(other(from))),
            Self::All => Recipients::All,
            Self::AllButOther => Recipients::AllBut(name(other(from))),
            Self::Both => Recipients::Some((0..PEERS).map(name).collect()),
            Self::Outside => Recipients::One(name(PEERS)),
        }
    }

    /// The peers the wire delivers to: it never delivers to the sender or outside the wire.
    fn reached(self, from: usize) -> Vec<usize> {
        match self {
            Self::Other | Self::All | Self::Both => vec![other(from)],
            Self::AllButOther | Self::Outside => Vec::new(),
        }
    }
}

/// Length of a payload: tiny half the time, so empty and one-byte payloads are common.
#[derive(Clone, Copy, Debug, Arbitrary)]
enum Size {
    Tiny(u8),
    Any(u16),
}

impl Size {
    fn len(self, max: usize) -> usize {
        match self {
            Self::Tiny(len) => len as usize % (MAX_TINY + 1),
            Self::Any(len) => len as usize % (max + 1),
        }
    }
}

/// What the inner sender of the sending peer answers to one send.
#[derive(Clone, Copy, Debug)]
enum Answer {
    Ok,
    Backoff,
    Closed,
    Rejected,
    /// The check fails.
    Limited,
}

impl<'a> Arbitrary<'a> for Answer {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // Weights out of 16: most sends are accepted.
        Ok(match u.int_in_range(0..=15u8)? {
            0..=10 => Self::Ok,
            11 => Self::Backoff,
            12 => Self::Closed,
            13 => Self::Rejected,
            _ => Self::Limited,
        })
    }
}

/// One message of a send operation.
#[derive(Clone, Copy, Debug, Arbitrary)]
struct Outgoing {
    target: Target,
    size: Size,
    /// Check the recipients first and send through the [CheckedSender].
    checked: bool,
    priority: bool,
    answer: Answer,
}

/// A frame injected into a peer's inner receiver.
#[derive(Clone, Debug, Arbitrary)]
enum Frame {
    /// The canonical prefix of a subchannel, then a payload.
    Valid { sub: u8, size: Size },
    /// The canonical prefix of a subchannel with one more, zero, byte, then a payload.
    NonCanonical { sub: u8, size: Size },
    /// Up to ten bytes that all continue the varint, and nothing after them.
    Truncated { len: u8 },
    /// Up to [RAW_PREFIX] arbitrary bytes, then a payload.
    Raw {
        prefix: [u8; RAW_PREFIX],
        len: u8,
        size: Size,
    },
}

impl Frame {
    /// The frame's bytes, with `subchannel` choosing the subchannel of a `sub` and `payload` making
    /// a payload.
    fn bytes(
        self,
        subchannel: impl FnOnce(u8) -> Channel,
        payload: impl FnOnce(Size) -> Vec<u8>,
    ) -> Vec<u8> {
        let (mut frame, size) = match self {
            Self::Valid { sub, size } => (encode_prefix(subchannel(sub)), size),
            Self::NonCanonical { sub, size } => {
                let mut prefix = encode_prefix(subchannel(sub));
                *prefix.last_mut().expect("a prefix has a byte") |= CONTINUATION;
                prefix.push(0);
                (prefix, size)
            }
            Self::Truncated { len } => {
                return vec![u8::MAX; 1 + len as usize % MAX_U64_VARINT_SIZE];
            }
            Self::Raw { prefix, len, size } => {
                (prefix[..len as usize % (RAW_PREFIX + 1)].to_vec(), size)
            }
        };
        frame.extend(payload(size));
        frame
    }
}

/// Operations. A `sub` of a send or an injected frame with the [PICK_ANY] bit clear names one of
/// the receiving peer's subchannels when it holds any; every other `sub` of a send, a frame or a
/// registration names one of [SUBCHANNELS]. A `sub` of a read or a dropped receiver names one of
/// the subchannels the peer holds a receiver for.
#[derive(Clone, Debug)]
enum Operation {
    /// Register a subchannel through the peer's newest [MuxHandle].
    Register { peer: u8, sub: u8 },
    /// Send a registration request and drop it before the muxer answers.
    CancelRegister { peer: u8, sub: u8 },
    /// Clone the peer's [MuxHandle], up to [MAX_HANDLES] handles.
    CloneHandle { peer: u8 },
    /// Read the peer's receiver of a subchannel empty and drop it.
    DropReceiver { peer: u8, sub: u8 },
    /// Send 1 to [MAX_COPIES] messages through the peer's [SubSender] of a subchannel, registering
    /// the subchannel first if the peer has no sender for it.
    Send {
        peer: u8,
        sub: u8,
        outgoing: Outgoing,
        copies: u8,
    },
    /// Send one message through the peer's [GlobalSender], or its [SubSender] if it has none.
    SendGlobal {
        peer: u8,
        sub: u8,
        outgoing: Outgoing,
    },
    /// Put a frame into the peer's inner receiver, as sent by one of [NAMES].
    Inject { peer: u8, from: u8, frame: Frame },
    /// Read 1 to [MAX_READS] messages from the peer's receiver of a subchannel.
    Recv { peer: u8, sub: u8, reads: u8 },
    /// Read 1 to [MAX_READS] messages from the peer's backup channel.
    RecvBackup { peer: u8, reads: u8 },
    /// Read the peer's backup channel empty and drop it.
    DropBackup { peer: u8 },
    /// Close the peer's inner receiver.
    Close { peer: u8 },
    /// Read every receiver of the peer's subchannels empty, drop them, and drop the peer's newest
    /// [MuxHandle].
    Shutdown { peer: u8 },
}

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // Weights out of 128, a divisor of 256, so each weight is exact. `Close` and `Shutdown`
        // end a muxer, so they are rare, and they sit in the middle of the range: libFuzzer favors
        // the bytes 0x00 and 0xff, which choose `Register` and `Recv`.
        Ok(match u.int_in_range(0..=127u8)? {
            0..=18 => Self::Register {
                peer: u.arbitrary()?,
                sub: u.arbitrary()?,
            },
            19..=22 => Self::CancelRegister {
                peer: u.arbitrary()?,
                sub: u.arbitrary()?,
            },
            23..=24 => Self::CloneHandle {
                peer: u.arbitrary()?,
            },
            25..=29 => Self::DropReceiver {
                peer: u.arbitrary()?,
                sub: u.arbitrary()?,
            },
            30..=55 => Self::Send {
                peer: u.arbitrary()?,
                sub: u.arbitrary()?,
                outgoing: u.arbitrary()?,
                copies: u.arbitrary()?,
            },
            56..=67 => Self::SendGlobal {
                peer: u.arbitrary()?,
                sub: u.arbitrary()?,
                outgoing: u.arbitrary()?,
            },
            68 => Self::Close {
                peer: u.arbitrary()?,
            },
            69 => Self::Shutdown {
                peer: u.arbitrary()?,
            },
            70..=89 => Self::Inject {
                peer: u.arbitrary()?,
                from: u.arbitrary()?,
                frame: u.arbitrary()?,
            },
            90..=98 => Self::RecvBackup {
                peer: u.arbitrary()?,
                reads: u.arbitrary()?,
            },
            99..=101 => Self::DropBackup {
                peer: u.arbitrary()?,
            },
            _ => Self::Recv {
                peer: u.arbitrary()?,
                sub: u.arbitrary()?,
                reads: u.arbitrary()?,
            },
        })
    }
}

/// Input generated by the fuzzer for the muxer target.
#[derive(Debug)]
pub struct FuzzInput {
    seed: u64,
    peers: [PeerConfig; PEERS],
    /// Length is in the range [1, MAX_OPERATIONS].
    operations: Vec<Operation>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The scenario is read from a fixed-size stream: the input's own bytes, then bytes the
        // input seeds, so a short input still runs a whole scenario.
        let input = u.bytes(u.len().min(STREAM_BYTES))?;
        let mut stream = vec![0; STREAM_BYTES];
        FuzzRng::new(input.to_vec()).fill_bytes(&mut stream);
        stream[..input.len()].copy_from_slice(input);

        let mut u = Unstructured::new(&stream);
        let seed = u.arbitrary()?;
        let peers = [u.arbitrary()?, u.arbitrary()?];
        let count = u.int_in_range(1..=MAX_OPERATIONS)?;
        let operations = (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            seed,
            peers,
            operations,
        })
    }
}

/// A fault planted in the wire, so tests can show that the checks fire. Fuzzing plants none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plant {
    /// Lose the first frame with a valid prefix.
    Drop,
    /// Move the first frame with a valid prefix to the subchannel whose lowest bit differs.
    Misroute,
    /// Flip the last byte of the first frame with a valid prefix and a payload.
    Corrupt,
}

/// What a peer's inner sender does with a check and the send after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    /// The check fails with this retry time.
    Limited(SystemTime),
    /// The check passes, and the send returns this feedback. The wire delivers the frame only
    /// when the feedback is accepted.
    Sent(Unreliable<Feedback>),
}

impl Reply {
    const fn delivers(self) -> bool {
        matches!(self, Self::Sent(feedback) if feedback.accepted())
    }
}

/// In-memory links between the peers. Each peer's inbox is the queue its inner receiver reads.
#[derive(Debug)]
struct Wire {
    /// `None` once the peer's inner receiver is closed.
    inboxes: [Mutex<Option<mpsc::UnboundedSender<Message<Name>>>>; PEERS],
    /// Frames in each inbox that its muxer has not read yet.
    pending: [AtomicUsize; PEERS],
    /// What each peer's inner sender does next.
    replies: [Mutex<Reply>; PEERS],
    /// Frames senders wrote since the harness last took them, with their priority flag.
    written: Mutex<Vec<(IoBuf, bool)>>,
    plant: Mutex<Option<Plant>>,
}

impl Wire {
    fn new(plant: Option<Plant>) -> Self {
        Self {
            inboxes: Default::default(),
            pending: Default::default(),
            replies: std::array::from_fn(|_| {
                Mutex::new(Reply::Sent(Unreliable::new(Feedback::Ok)))
            }),
            written: Mutex::new(Vec::new()),
            plant: Mutex::new(plant),
        }
    }

    /// Puts a frame into a peer's inbox, unless its inner receiver is closed or dropped.
    fn deliver(&self, to: usize, from: Name, frame: IoBuf) {
        let Some(frame) = self.tamper(frame) else {
            return;
        };
        if let Some(inbox) = self.inboxes[to].lock().as_ref()
            && inbox.send((from, frame)).is_ok()
        {
            self.pending[to].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn tamper(&self, frame: IoBuf) -> Option<IoBuf> {
        let mut plant = self.plant.lock();
        let Some(kind) = *plant else {
            return Some(frame);
        };
        let Some((subchannel, payload)) = decode_prefix(frame.as_ref()) else {
            return Some(frame);
        };
        if kind == Plant::Corrupt && payload.is_empty() {
            return Some(frame);
        }
        *plant = None;
        match kind {
            Plant::Drop => None,
            Plant::Misroute => {
                let mut moved = encode_prefix(subchannel ^ 1);
                moved.extend_from_slice(payload);
                Some(IoBuf::from(moved))
            }
            Plant::Corrupt => {
                let mut corrupted = frame.as_ref().to_vec();
                *corrupted.last_mut().expect("the payload is not empty") ^= 1;
                Some(IoBuf::from(corrupted))
            }
        }
    }
}

/// A peer's inner sender. It answers as [Wire::replies] says, writes down each frame it is given
/// for the harness, and delivers an accepted frame to every recipient that is a peer other than
/// itself.
#[derive(Clone, Debug)]
struct WireSender {
    wire: Arc<Wire>,
    peer: usize,
}

struct WireChecked {
    wire: Arc<Wire>,
    peer: usize,
    recipients: Vec<usize>,
    feedback: Unreliable<Feedback>,
}

impl LimitedSender for WireSender {
    type Name = Name;
    type Checked<'a>
        = WireChecked
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let feedback = match *self.wire.replies[self.peer].lock() {
            Reply::Limited(retry) => return Err(retry),
            Reply::Sent(feedback) => feedback,
        };
        let recipients = (0..PEERS)
            .filter(|&to| {
                let to_name = name(to);
                to != self.peer
                    && match &recipients {
                        Recipients::All => true,
                        Recipients::AllBut(excluded) => *excluded != to_name,
                        Recipients::Some(listed) => listed.contains(&to_name),
                        Recipients::One(recipient) => *recipient == to_name,
                    }
            })
            .collect();
        Ok(WireChecked {
            wire: self.wire.clone(),
            peer: self.peer,
            recipients,
            feedback,
        })
    }
}

impl CheckedSender for WireChecked {
    type Name = Name;

    fn recipients(&self) -> Vec<Self::Name> {
        self.recipients.iter().copied().map(name).collect()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let frame = message.into().coalesce();
        self.wire.written.lock().push((frame.clone(), priority));
        if self.feedback.accepted() {
            for &to in &self.recipients {
                self.wire.deliver(to, name(self.peer), frame.clone());
            }
        }
        self.feedback
    }
}

/// A peer's inner receiver: it reads the peer's inbox and fails once the inbox is closed.
#[derive(Debug)]
struct WireReceiver {
    wire: Arc<Wire>,
    peer: usize,
    inbox: mpsc::UnboundedReceiver<Message<Name>>,
    capacity: NonZeroUsize,
}

impl Receiver for WireReceiver {
    type Error = Error;
    type Name = Name;

    async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
        let message = self.inbox.recv().await.ok_or(Error::RecvFailed)?;
        self.wire.pending[self.peer].fetch_sub(1, Ordering::Relaxed);
        Ok(message)
    }

    fn capacity(&self) -> NonZeroUsize {
        self.capacity
    }
}

/// A message as a receiver yields it.
type Delivery = (Name, Vec<u8>);

/// A route of the model.
enum Route {
    /// A route with a receiver, and the messages queued for it.
    Live(VecDeque<Delivery>),
    /// A route a cancelled registration left, without a receiver.
    Stale,
}

struct Backup {
    open: bool,
    queue: VecDeque<(Channel, Delivery)>,
}

/// What a peer's muxer holds.
struct Model {
    capacity: usize,
    running: bool,
    inbox_open: bool,
    routes: BTreeMap<Channel, Route>,
    backup: Option<Backup>,
}

impl Model {
    /// Routes a frame the muxer reads.
    fn arrive(&mut self, from: Name, frame: &[u8]) {
        if !self.running || !self.inbox_open {
            return;
        }
        let Some((subchannel, payload)) = decode_prefix(frame) else {
            return;
        };
        let delivery = (from, payload.to_vec());
        match self.routes.get_mut(&subchannel) {
            Some(Route::Live(queue)) => {
                if queue.len() < self.capacity {
                    queue.push_back(delivery);
                }
            }
            Some(Route::Stale) => {
                self.routes.remove(&subchannel);
            }
            None => {
                if let Some(backup) = &mut self.backup
                    && backup.open
                    && backup.queue.len() < self.capacity
                {
                    backup.queue.push_back((subchannel, delivery));
                }
            }
        }
    }
}

struct Peer {
    /// Clones of the peer's handle, newest last. Empty once `Shutdown` dropped them all.
    handles: Vec<MuxHandle<WireSender>>,
    /// `None` once the muxer returned.
    task: Option<Handle<Result<(), Error>>>,
    senders: BTreeMap<Channel, SubSender<WireSender>>,
    receivers: BTreeMap<Channel, SubReceiver<Name>>,
    backup: Option<mpsc::Receiver<(Channel, Message<Name>)>>,
    global: Option<GlobalSender<WireSender>>,
    model: Model,
}

impl Peer {
    fn start(
        context: &deterministic::Context,
        wire: &Arc<Wire>,
        index: usize,
        config: PeerConfig,
    ) -> Self {
        let (inbox_tx, inbox) = mpsc::unbounded_channel();
        *wire.inboxes[index].lock() = Some(inbox_tx);
        let sender = WireSender {
            wire: wire.clone(),
            peer: index,
        };
        let receiver = WireReceiver {
            wire: wire.clone(),
            peer: index,
            inbox,
            capacity: NonZeroUsize::new(config.capacity).expect("capacity is at least one"),
        };

        let context = context.child("peer").with_attribute("id", index);
        let mux_context = context.child("mux");
        let (mux, handle, backup, global) = match config.build {
            Build::Plain => {
                let (mux, handle) = Muxer::new(mux_context, sender, receiver);
                (mux, handle, None, None)
            }
            Build::Backup => {
                let (mux, handle, backup) = Muxer::builder(mux_context, sender, receiver)
                    .with_backup()
                    .build();
                (mux, handle, Some(backup), None)
            }
            Build::GlobalSender => {
                let (mux, handle, global) = Muxer::builder(mux_context, sender, receiver)
                    .with_global_sender()
                    .build();
                (mux, handle, None, Some(global))
            }
            Build::BackupThenGlobalSender => {
                let (mux, handle, backup, global) = Muxer::builder(mux_context, sender, receiver)
                    .with_backup()
                    .with_global_sender()
                    .build();
                (mux, handle, Some(backup), Some(global))
            }
            Build::GlobalSenderThenBackup => {
                let (mux, handle, backup, global) = Muxer::builder(mux_context, sender, receiver)
                    .with_global_sender()
                    .with_backup()
                    .build();
                (mux, handle, Some(backup), Some(global))
            }
        };
        let task = if config.run {
            context.child("run").spawn(move |_| mux.run())
        } else {
            mux.start()
        };

        Self {
            handles: vec![handle],
            task: Some(task),
            senders: BTreeMap::new(),
            receivers: BTreeMap::new(),
            model: Model {
                capacity: config.capacity,
                running: true,
                inbox_open: true,
                routes: BTreeMap::new(),
                backup: backup.as_ref().map(|_| Backup {
                    open: true,
                    queue: VecDeque::new(),
                }),
            },
            backup,
            global,
        }
    }

    /// Reads one message from a subchannel receiver and checks it against the model. Returns
    /// whether a message was expected.
    fn read(&mut self, subchannel: Channel) -> bool {
        let receiver = self
            .receivers
            .get_mut(&subchannel)
            .expect("the harness holds the receiver");
        let Some(Route::Live(queue)) = self.model.routes.get_mut(&subchannel) else {
            unreachable!("a held receiver has a live route");
        };
        let actual = poll_once(receiver.recv());
        if let Some(expected) = queue.pop_front() {
            match actual {
                Some(Ok(message)) => assert!(
                    (&message.0, message.1.as_ref()) == (&expected.0, expected.1.as_slice()),
                    "ROUTE mismatch on subchannel {subchannel}: got {message:?}, expected {expected:?}"
                ),
                other => {
                    panic!(
                        "ROUTE missing on subchannel {subchannel}: got {other:?}, expected {expected:?}"
                    )
                }
            }
            return true;
        }
        if self.model.running {
            assert!(
                actual.is_none(),
                "ROUTE unexpected on subchannel {subchannel}: {actual:?}"
            );
        } else {
            assert!(
                matches!(actual, Some(Err(Error::RecvFailed))),
                "EXIT: receiver of subchannel {subchannel} after its muxer returned: {actual:?}"
            );
        }
        false
    }

    /// Reads one message from the backup channel and checks it against the model. Returns
    /// whether a message was expected.
    fn read_backup(&mut self) -> bool {
        let Some(receiver) = self.backup.as_mut() else {
            return false;
        };
        let queue = &mut self
            .model
            .backup
            .as_mut()
            .expect("a held backup channel is in the model")
            .queue;
        let actual = poll_once(receiver.recv());
        if let Some((subchannel, expected)) = queue.pop_front() {
            match actual {
                Some(Some((got, message))) => assert!(
                    got == subchannel
                        && (&message.0, message.1.as_ref()) == (&expected.0, expected.1.as_slice()),
                    "ROUTE mismatch on the backup channel: got {got} {message:?}, expected {subchannel} {expected:?}"
                ),
                other => panic!(
                    "ROUTE missing on the backup channel: got {other:?}, expected {subchannel} {expected:?}"
                ),
            }
            return true;
        }
        if self.model.running {
            assert!(
                actual.is_none(),
                "ROUTE unexpected on the backup channel: {actual:?}"
            );
        } else {
            assert!(
                matches!(actual, Some(None)),
                "EXIT: backup channel after its muxer returned: {actual:?}"
            );
        }
        false
    }

    /// The subchannels the harness holds a receiver for.
    fn held(&self) -> Vec<Channel> {
        self.receivers.keys().copied().collect()
    }

    /// Reads every receiver until its model queue is empty, then checks that nothing else is
    /// there.
    fn drain(&mut self) {
        for subchannel in self.held() {
            while self.read(subchannel) {}
        }
        while self.read_backup() {}
    }

    /// Waits for the muxer to return and checks how it returned.
    async fn exit(&mut self, closed: bool) {
        let result = self.task.take().expect("a running muxer has a task").await;
        if closed {
            assert!(
                matches!(result, Ok(Err(Error::RecvFailed))),
                "EXIT: muxer with a closed inner receiver returned {result:?}"
            );
        } else {
            assert!(
                matches!(result, Ok(Ok(()))),
                "EXIT: muxer returned {result:?}"
            );
        }
        self.model.running = false;
    }
}

struct Harness {
    context: deterministic::Context,
    wire: Arc<Wire>,
    peers: Vec<Peer>,
    /// Run sequence number at the start of each payload: payloads of four bytes or more are all
    /// different, while shorter ones can repeat.
    sequence: u32,
}

impl Harness {
    fn payload(&mut self, size: Size, max: usize) -> Vec<u8> {
        let sequence = self.sequence.to_le_bytes();
        self.sequence = self.sequence.wrapping_add(1);
        (0..size.len(max))
            .map(|i| sequence.get(i).copied().unwrap_or(i as u8))
            .collect()
    }

    /// Lets the muxers run until each running muxer has read every frame in its inbox.
    async fn settle(&self) {
        for _ in 0..MAX_SETTLE {
            let idle = self.peers.iter().enumerate().all(|(index, peer)| {
                !peer.model.running || self.wire.pending[index].load(Ordering::Relaxed) == 0
            });
            if idle {
                return;
            }
            reschedule().await;
        }
        panic!("ROUTE stalled: a running muxer left frames unread");
    }

    /// Registers a subchannel and checks the result. Returns whether it was registered.
    async fn register(&mut self, peer: usize, subchannel: Channel) -> bool {
        let state = &mut self.peers[peer];
        let Some(handle) = state.handles.last_mut() else {
            return false;
        };
        let result = handle.register(subchannel).await;
        let model = &mut state.model;
        if !model.running {
            assert!(
                matches!(result, Err(Error::Closed)),
                "REGISTER: subchannel {subchannel} after the muxer returned: {result:?}"
            );
            return false;
        }
        match (model.routes.get(&subchannel), result) {
            (None | Some(Route::Stale), Ok((sender, receiver))) => {
                assert_eq!(
                    receiver.capacity().get(),
                    model.capacity,
                    "REGISTER: capacity of subchannel {subchannel}"
                );
                model
                    .routes
                    .insert(subchannel, Route::Live(VecDeque::new()));
                state.senders.insert(subchannel, sender);
                state.receivers.insert(subchannel, receiver);
                true
            }
            (Some(Route::Live(_) | Route::Stale), Err(Error::AlreadyRegistered(rejected)))
                if rejected == subchannel =>
            {
                false
            }
            (route, result) => panic!(
                "REGISTER: subchannel {subchannel} with {} returned {result:?}",
                match route {
                    None => "no route",
                    Some(Route::Live(_)) => "a receiver",
                    Some(Route::Stale) => "a cancelled registration",
                }
            ),
        }
    }

    async fn cancel_register(&mut self, peer: usize, subchannel: Channel) {
        let state = &mut self.peers[peer];
        let Some(handle) = state.handles.last_mut() else {
            return;
        };
        let polled = poll_once(handle.register(subchannel));
        if !state.model.running {
            assert!(
                matches!(polled, Some(Err(Error::Closed))),
                "REGISTER: subchannel {subchannel} after the muxer returned: {polled:?}"
            );
            return;
        }
        assert!(
            polled.is_none(),
            "REGISTER: subchannel {subchannel} answered before the muxer ran: {polled:?}"
        );
        state.model.routes.entry(subchannel).or_insert(Route::Stale);
    }

    fn clone_handle(&mut self, peer: usize) {
        let handles = &mut self.peers[peer].handles;
        if !handles.is_empty() && handles.len() < MAX_HANDLES {
            handles.push(handles[0].clone());
        }
    }

    /// Sets what the inner sender of `from` answers to the next send, and returns it.
    fn answer(&self, from: usize, answer: Answer) -> Reply {
        let reply = match answer {
            Answer::Ok => Reply::Sent(Unreliable::new(Feedback::Ok)),
            Answer::Backoff => Reply::Sent(Unreliable::new(Feedback::Backoff)),
            Answer::Closed => Reply::Sent(Unreliable::new(Feedback::Closed)),
            Answer::Rejected => Reply::Sent(Unreliable::Rejected),
            Answer::Limited => {
                Reply::Limited(SystemTime::UNIX_EPOCH + Duration::from_secs(self.sequence.into()))
            }
        };
        *self.wire.replies[from].lock() = reply;
        reply
    }

    /// Checks the frame a send wrote and, when the inner sender accepted it, routes it in the
    /// model.
    fn written(
        &mut self,
        from: usize,
        subchannel: Channel,
        payload: &[u8],
        outgoing: Outgoing,
        reply: Reply,
    ) {
        let written = std::mem::take(&mut *self.wire.written.lock());
        let [(frame, priority)] = written.as_slice() else {
            panic!("FRAME: one send wrote {} frames", written.len());
        };
        assert_eq!(
            *priority, outgoing.priority,
            "SEND: priority of a frame for subchannel {subchannel}"
        );
        let frame = frame.as_ref();
        assert!(
            frame.len() <= prefixed(payload.len()),
            "FRAME: {} bytes for a payload of {}",
            frame.len(),
            payload.len()
        );
        assert_eq!(
            decode_prefix(frame),
            Some((subchannel, payload)),
            "FRAME: frame for subchannel {subchannel}"
        );
        if reply.delivers() {
            for to in outgoing.target.reached(from) {
                self.peers[to].model.arrive(name(from), frame);
            }
        }
    }

    async fn send(&mut self, from: usize, subchannel: Channel, outgoing: Outgoing, copies: u8) {
        if !self.peers[from].senders.contains_key(&subchannel)
            && !self.register(from, subchannel).await
        {
            return;
        }
        let reached: Vec<Name> = outgoing
            .target
            .reached(from)
            .into_iter()
            .map(name)
            .collect();
        for _ in 0..=copies % MAX_COPIES {
            let payload = self.payload(outgoing.size, MAX_PAYLOAD);
            let reply = self.answer(from, outgoing.answer);
            let recipients = outgoing.target.recipients(from);
            let sender = self.peers[from]
                .senders
                .get_mut(&subchannel)
                .expect("the sender was registered");
            if outgoing.checked {
                match sender.check(recipients) {
                    Err(retry) => {
                        assert_eq!(
                            Reply::Limited(retry),
                            reply,
                            "SEND: failed check of a subchannel sender"
                        );
                        continue;
                    }
                    Ok(checked) => {
                        let Reply::Sent(feedback) = reply else {
                            panic!("SEND: check of a subchannel sender passed: {reply:?}");
                        };
                        assert_eq!(
                            checked.recipients(),
                            reached,
                            "SEND: recipients of a subchannel sender"
                        );
                        assert_eq!(
                            checked.send(payload.clone(), outgoing.priority),
                            feedback,
                            "SEND: feedback of a subchannel sender"
                        );
                    }
                }
            } else {
                let sent = sender.send(recipients, payload.clone(), outgoing.priority);
                let expected = if reply.delivers() {
                    reached.clone()
                } else {
                    Vec::new()
                };
                assert_eq!(
                    sent, expected,
                    "SEND: recipients of a subchannel send, {reply:?}"
                );
                if matches!(reply, Reply::Limited(_)) {
                    continue;
                }
            }
            self.written(from, subchannel, &payload, outgoing, reply);
        }
    }

    async fn send_global(&mut self, from: usize, subchannel: Channel, outgoing: Outgoing) {
        if self.peers[from].global.is_none() {
            return self.send(from, subchannel, outgoing, 0).await;
        }
        let payload = self.payload(outgoing.size, MAX_PAYLOAD);
        let reply = self.answer(from, outgoing.answer);
        let recipients = outgoing.target.recipients(from);
        let global = self.peers[from].global.as_mut().expect("checked above");
        if outgoing.checked {
            match global.check(recipients) {
                Err(retry) => {
                    assert_eq!(
                        Reply::Limited(retry),
                        reply,
                        "SEND: failed check of the global sender"
                    );
                    return;
                }
                Ok(checked) => {
                    let Reply::Sent(feedback) = reply else {
                        panic!("SEND: check of the global sender passed: {reply:?}");
                    };
                    assert_eq!(
                        checked.recipients(),
                        outgoing
                            .target
                            .reached(from)
                            .into_iter()
                            .map(name)
                            .collect::<Vec<_>>(),
                        "SEND: recipients of the global sender"
                    );
                    assert_eq!(
                        checked
                            .with_subchannel(subchannel)
                            .send(payload.clone(), outgoing.priority),
                        feedback,
                        "SEND: feedback of the global sender"
                    );
                }
            }
        } else {
            let feedback = global.send(subchannel, recipients, payload.clone(), outgoing.priority);
            match reply {
                Reply::Limited(_) => {
                    assert_eq!(
                        feedback,
                        Unreliable::Rejected,
                        "SEND: global send whose check failed"
                    );
                    return;
                }
                Reply::Sent(expected) => {
                    assert_eq!(feedback, expected, "SEND: feedback of a global send");
                }
            }
        }
        self.written(from, subchannel, &payload, outgoing, reply);
    }

    fn inject(&mut self, to: usize, from: u8, frame: Frame) {
        let held = self.peers[to].held();
        let frame = frame.bytes(
            |sub| aim(&held, sub),
            |size| self.payload(size, MAX_INJECTED),
        );
        let expected = decode_prefix(&frame);
        match (parse(IoBuf::from(frame.clone())), expected) {
            (Ok((subchannel, rest)), Some(expected)) => assert!(
                (subchannel, rest.as_ref()) == expected,
                "PARSE: {frame:?} gave {subchannel} and {rest:?}, expected {expected:?}"
            ),
            (Err(_), None) => {}
            (parsed, expected) => {
                panic!("PARSE: {frame:?} gave {parsed:?}, expected {expected:?}")
            }
        }
        let from = U64::new(u64::from(from) % NAMES);
        self.wire
            .deliver(to, from.clone(), IoBuf::from(frame.clone()));
        self.peers[to].model.arrive(from, &frame);
    }

    fn drop_receiver(&mut self, peer: usize, sub: u8) {
        let state = &mut self.peers[peer];
        let Some(subchannel) = pick(&state.held(), sub) else {
            return;
        };
        while state.read(subchannel) {}
        state.receivers.remove(&subchannel);
        state.model.routes.remove(&subchannel);
    }

    fn drop_backup(&mut self, peer: usize) {
        let state = &mut self.peers[peer];
        if state.backup.is_none() {
            return;
        }
        while state.read_backup() {}
        state.backup = None;
        state
            .model
            .backup
            .as_mut()
            .expect("the model has a backup")
            .open = false;
    }

    async fn close(&mut self, peer: usize) {
        drop(self.wire.inboxes[peer].lock().take());
        let state = &mut self.peers[peer];
        state.model.inbox_open = false;
        if state.model.running {
            state.exit(true).await;
        }
    }

    async fn shutdown(&mut self, peer: usize) {
        let state = &mut self.peers[peer];
        if state.handles.pop().is_none() {
            return;
        }
        for subchannel in state.held() {
            while state.read(subchannel) {}
        }
        state.receivers.clear();
        state
            .model
            .routes
            .retain(|_, route| matches!(route, Route::Stale));
        // A remaining clone of the handle keeps the muxer running.
        if state.handles.is_empty() && state.model.running {
            state.exit(false).await;
        }
    }

    async fn apply(&mut self, operation: Operation) {
        match operation {
            Operation::Register { peer: index, sub } => {
                self.register(peer(index), subchannel(sub)).await;
            }
            Operation::CancelRegister { peer: index, sub } => {
                self.cancel_register(peer(index), subchannel(sub)).await;
            }
            Operation::CloneHandle { peer: index } => self.clone_handle(peer(index)),
            Operation::DropReceiver { peer: index, sub } => self.drop_receiver(peer(index), sub),
            Operation::Send {
                peer: index,
                sub,
                outgoing,
                copies,
            } => {
                let from = peer(index);
                let subchannel = aim(&self.peers[other(from)].held(), sub);
                self.send(from, subchannel, outgoing, copies).await;
            }
            Operation::SendGlobal {
                peer: index,
                sub,
                outgoing,
            } => {
                let from = peer(index);
                let subchannel = aim(&self.peers[other(from)].held(), sub);
                self.send_global(from, subchannel, outgoing).await;
            }
            Operation::Inject {
                peer: index,
                from,
                frame,
            } => self.inject(peer(index), from, frame),
            Operation::Recv {
                peer: index,
                sub,
                reads,
            } => {
                let state = &mut self.peers[peer(index)];
                if let Some(subchannel) = pick(&state.held(), sub) {
                    for _ in 0..=reads % MAX_READS {
                        if !state.read(subchannel) {
                            break;
                        }
                    }
                }
            }
            Operation::RecvBackup { peer: index, reads } => {
                let state = &mut self.peers[peer(index)];
                for _ in 0..=reads % MAX_READS {
                    if !state.read_backup() {
                        break;
                    }
                }
            }
            Operation::DropBackup { peer: index } => self.drop_backup(peer(index)),
            Operation::Close { peer: index } => self.close(peer(index)).await,
            Operation::Shutdown { peer: index } => self.shutdown(peer(index)).await,
        }
        self.settle().await;
    }

    /// Reads everything the model expects, stops the runtime, and checks that every muxer
    /// returned and every receiver then fails.
    async fn finish(mut self) -> String {
        for state in &mut self.peers {
            state.drain();
        }
        self.context
            .child("stop")
            .stop(0, None)
            .await
            .expect("stop has no timeout");
        for state in &mut self.peers {
            if state.model.running {
                state.exit(false).await;
            }
            state.drain();
        }
        self.context.auditor().state()
    }
}

/// Fuzzing entry point.
pub fn fuzz(input: FuzzInput) {
    run(input, None);
}

/// Runs `input` with `plant` (none when fuzzing) and returns the runtime's audit state.
pub fn run(input: FuzzInput, plant: Option<Plant>) -> String {
    let executor = deterministic::Runner::seeded(input.seed);
    executor.start(|context| async move {
        let wire = Arc::new(Wire::new(plant));
        let peers = input
            .peers
            .iter()
            .enumerate()
            .map(|(index, &config)| Peer::start(&context, &wire, index, config))
            .collect();
        let mut harness = Harness {
            context,
            wire,
            peers,
            sequence: 0,
        };
        for operation in input.operations {
            harness.apply(operation).await;
        }
        harness.finish().await
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const CONFIG: PeerConfig = PeerConfig {
        capacity: 2,
        build: Build::BackupThenGlobalSender,
        run: false,
    };

    fn program(operations: Vec<Operation>) -> FuzzInput {
        FuzzInput {
            seed: 0,
            peers: [CONFIG; PEERS],
            operations,
        }
    }

    fn decoded(data: &[u8]) -> FuzzInput {
        FuzzInput::arbitrary(&mut Unstructured::new(data)).expect("every input decodes")
    }

    /// Peer 1 registers subchannel 0, peer 0 sends one three-byte message on it, and peer 1
    /// runs `read`.
    fn one_message(read: Operation) -> FuzzInput {
        program(vec![
            Operation::Register { peer: 1, sub: 0 },
            Operation::Send {
                peer: 0,
                sub: 0,
                outgoing: Outgoing {
                    target: Target::Other,
                    size: Size::Tiny(3),
                    checked: false,
                    priority: false,
                    answer: Answer::Ok,
                },
                copies: 0,
            },
            read,
        ])
    }

    const RECV: Operation = Operation::Recv {
        peer: 1,
        sub: 0,
        reads: 0,
    };

    const RECV_BACKUP: Operation = Operation::RecvBackup { peer: 1, reads: 0 };

    fn panic_message(input: FuzzInput, plant: Plant) -> String {
        let payload = catch_unwind(AssertUnwindSafe(|| run(input, Some(plant))))
            .expect_err("the planted fault is caught");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .expect("the panic carries a message")
    }

    #[test]
    fn prefix_round_trips() {
        for value in SUBCHANNELS.into_iter().chain([129, u64::MAX >> 1, 1 << 63]) {
            let prefix = encode_prefix(value);
            assert!(prefix.len() <= MAX_U64_VARINT_SIZE);
            let mut frame = prefix.clone();
            frame.push(7);
            assert_eq!(decode_prefix(&frame), Some((value, &[7][..])));
        }
    }

    #[test]
    fn prefix_rejects_malformed_varints() {
        let mut eleven = vec![CONTINUATION; MAX_U64_VARINT_SIZE];
        eleven.push(1);
        let mut overflow = vec![u8::MAX; MAX_U64_VARINT_SIZE - 1];
        overflow.push(2);
        for frame in [
            &[][..],
            &[CONTINUATION],
            &[CONTINUATION, 0],
            &[CONTINUATION | 1, CONTINUATION, 0],
            &eleven,
            &overflow,
        ] {
            assert_eq!(decode_prefix(frame), None, "{frame:?}");
        }
    }

    #[test]
    fn planted_drop_is_caught() {
        run(one_message(RECV), None);
        assert!(panic_message(one_message(RECV), Plant::Drop).starts_with("ROUTE missing"));
    }

    #[test]
    fn planted_misroute_is_caught() {
        run(one_message(RECV), None);
        assert!(panic_message(one_message(RECV), Plant::Misroute).starts_with("ROUTE missing"));
        run(one_message(RECV_BACKUP), None);
        assert!(
            panic_message(one_message(RECV_BACKUP), Plant::Misroute)
                .starts_with("ROUTE unexpected")
        );
    }

    #[test]
    fn planted_corruption_is_caught() {
        run(one_message(RECV), None);
        assert!(panic_message(one_message(RECV), Plant::Corrupt).starts_with("ROUTE mismatch"));
    }

    #[test]
    fn runs_repeat() {
        for data in [&[][..], &[1, 2, 3], &[0x2a; 300]] {
            assert_eq!(run(decoded(data), None), run(decoded(data), None));
        }
    }

    /// `[0x2a; 300]` decodes to 23 sends, then reads, a handle clone, registrations and more sends.
    #[test]
    fn small_inputs_do_not_panic() {
        for data in [&[][..], &[0], &[0xff], &[7; 16], &[0x2a; 300]] {
            run(decoded(data), None);
        }
    }
}

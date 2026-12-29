//! Channel cuts for the composable input format: the isolation of single role
//! channels of Simplex validators. [`ChannelCutExt`] draws a run's
//! [`ChannelCutPlan`] (`specs/composable-fuzz-input-format.md`, Section 3.15);
//! a [`ChannelCutGate`] applies it to the receivers of the honest engines
//! ([`ChannelCutReceiver`]) and to the block relay.
//!
//! A Simplex validator of the block-relay runners disseminates over four
//! routes, each a [`Channel`]: its votes and the leader's proposal
//! ([`Channel::Pending`], P2P channel 0), certificates ([`Channel::Recovered`],
//! P2P channel 1), certificate backfill ([`Channel::Resolver`], P2P channel 2)
//! and full blocks ([`Channel::BlockRelay`], the block relay's prepare, propose
//! and forward broadcasts). A plan cuts a strict non-empty subset of them, so a
//! validator can receive a proposal without its block, or a block without its
//! proposal. A runner whose engines run without the block relay cuts the
//! projection of the plan onto the three P2P channels
//! ([`ChannelCutPlan::for_p2p_only`]).
//!
//! A Marshal validator disseminates over five P2P channels: the three engine
//! channels (P2P channels 3, 4 and 5 there), marshal's broadcast of full
//! blocks, or of shards on the coding stack ([`Channel::BlockRelay`], P2P
//! channel 2), and marshal's block backfill ([`Channel::MarshalBackfill`], P2P
//! channel 1). [`ChannelCutPlan::draw_marshal`] draws a plan that cuts a strict
//! non-empty subset of these five.
//!
//! A plan has one of three modes:
//!
//! - [`ChannelCutMode::Off`]: no cut; the run keeps every check.
//! - [`ChannelCutMode::Temporary`]: a runner with a fault phase holds the cut
//!   from the onset until GST on the runtime's clock
//!   ([`ChannelCutGate::activate_until`]), so what a clog releases at GST
//!   passes it whichever task runs first then, and heals it before the
//!   network; its run keeps every check but the quiet-run check. The chaos
//!   runner heals it with its finishing heals and keeps its liveness gate. A
//!   trusted continuation has no GST, never heals it, and checks safety only.
//! - [`ChannelCutMode::Persistent`]: the cut holds for the whole run, so
//!   progress is not promised and the run checks safety only.
//!
//! A cut drops what it cuts: a dropped message or block is never delivered,
//! also after the heal.

use crate::{
    fault_budget::{self, Fault},
    framing::{ConfigExtension, Draft},
};
use commonware_p2p::{Message, Receiver};
use commonware_runtime::{Clock as _, Supervisor as _, deterministic};
use commonware_utils::{Array, FuzzRng};
use rand::RngExt as _;
use std::{
    collections::BTreeSet,
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::SystemTime,
};

/// The fallback tag of [`ChannelCutExt`].
pub const CHANNEL_CUT_TAG: u8 = 0x21;

/// A dissemination route of a Simplex validator. The P2P channel numbers are
/// those of the Simplex runners; a Marshal validator has the engine channels
/// on 3, 4 and 5 (see the module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// Votes, the leader's proposal included (P2P channel 0).
    Pending,
    /// Notarization, nullification and finalization certificates (P2P
    /// channel 1).
    Recovered,
    /// Certificate backfill requests and responses (P2P channel 2).
    Resolver,
    /// Full blocks of the block relay: its prepare, propose and forward
    /// broadcasts. On a Marshal validator: marshal's broadcast channel, which
    /// carries full blocks, or shards on the coding stack.
    BlockRelay,
    /// Marshal's block backfill requests and responses; only Marshal
    /// validators have it.
    MarshalBackfill,
}

impl Channel {
    /// Every channel, in mask bit order.
    pub const ALL: [Self; 5] = [
        Self::Pending,
        Self::Recovered,
        Self::Resolver,
        Self::BlockRelay,
        Self::MarshalBackfill,
    ];

    /// The channel's bit in a [`ChannelMask`].
    pub const fn bit(self) -> u8 {
        match self {
            Self::Pending => ChannelMask::PENDING.0,
            Self::Recovered => ChannelMask::RECOVERED.0,
            Self::Resolver => ChannelMask::RESOLVER.0,
            Self::BlockRelay => ChannelMask::BLOCK_RELAY.0,
            Self::MarshalBackfill => ChannelMask::MARSHAL_BACKFILL.0,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Recovered => "recovered",
            Self::Resolver => "resolver",
            Self::BlockRelay => "block_relay",
            Self::MarshalBackfill => "backfill",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Pending => 0,
            Self::Recovered => 1,
            Self::Resolver => 2,
            Self::BlockRelay => 3,
            Self::MarshalBackfill => 4,
        }
    }
}

/// A set of [`Channel`]s, one bit each.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelMask(u8);

impl ChannelMask {
    /// No channel.
    pub const EMPTY: Self = Self(0);
    /// [`Channel::Pending`].
    pub const PENDING: Self = Self(0b0001);
    /// [`Channel::Recovered`].
    pub const RECOVERED: Self = Self(0b0010);
    /// [`Channel::Resolver`].
    pub const RESOLVER: Self = Self(0b0100);
    /// [`Channel::BlockRelay`].
    pub const BLOCK_RELAY: Self = Self(0b1000);
    /// [`Channel::MarshalBackfill`].
    pub const MARSHAL_BACKFILL: Self = Self(0b1_0000);
    /// The three P2P channels of a Simplex validator.
    pub const P2P: Self = Self(0b0111);

    /// The mask of the low five bits of `bits`.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0b1_1111)
    }

    /// The mask's bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether the mask holds `channel`.
    pub const fn contains(self, channel: Channel) -> bool {
        self.0 & channel.bit() != 0
    }

    /// The mask the four-bit channel selector picks: `0` and `8` the block
    /// relay, `4` and `15` the resolver, and every other value itself, so
    /// every value picks one, two or three of the four channels.
    pub const fn select(selector: u8) -> Self {
        match selector & 0b1111 {
            0 | 8 => Self::BLOCK_RELAY,
            15 => Self::RESOLVER,
            bits => Self(bits),
        }
    }

    /// The mask the five-bit channel selector of a Marshal plan picks: `0`
    /// the block relay (a proposal arrives without its block or shards), `31`
    /// the block relay and the backfill (votes and certificates arrive without
    /// any block transport), and every other value itself, so every value
    /// picks a strict non-empty subset of the five channels and every such
    /// subset is picked.
    pub const fn select_marshal(selector: u8) -> Self {
        match selector & 0b1_1111 {
            0 => Self::BLOCK_RELAY,
            0b1_1111 => Self(Self::BLOCK_RELAY.0 | Self::MARSHAL_BACKFILL.0),
            bits => Self(bits),
        }
    }

    /// The mask without [`Channel::BlockRelay`], kept a strict non-empty
    /// subset of the three P2P channels: a block-relay-only mask becomes the
    /// resolver, and the mask of all three P2P channels becomes pending and
    /// recovered.
    pub const fn for_p2p_only(self) -> Self {
        match self.0 & Self::P2P.0 {
            0 => Self::RESOLVER,
            0b0111 => Self(Self::PENDING.0 | Self::RECOVERED.0),
            bits => Self(bits),
        }
    }
}

/// How long the cut of a plan holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelCutMode {
    /// No cut: mode selector `0..=3`.
    Off,
    /// From the fault onset to GST: mode selector `4..=6`.
    Temporary,
    /// For the whole run: mode selector `7`.
    Persistent,
}

/// Which messages of the targets a cut drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// What a target receives and what it sends.
    Bidirectional,
    /// What a target receives.
    Inbound,
    /// What a target sends.
    Outbound,
}

/// Which participants a cut targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// One honest participant.
    SingleHonest,
    /// Two honest participants, or every honest one when there are fewer.
    PairHonest,
    /// Half of the honest participants, at least one.
    HalfHonest,
    /// Every participant, the Byzantine ones included.
    All,
}

/// The channel cut of a run (see the module documentation). The default plan
/// is [`ChannelCutPlan::OFF`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelCutPlan {
    /// How long the cut holds.
    pub mode: ChannelCutMode,
    /// The channels it cuts.
    pub channels: ChannelMask,
    /// Which messages of the targets it drops.
    pub direction: Direction,
    /// Which participants it targets.
    pub scope: Scope,
    /// Where the targets start ([`Self::targets`]).
    pub peer_select: u8,
}

impl Default for ChannelCutPlan {
    fn default() -> Self {
        Self::OFF
    }
}

impl ChannelCutPlan {
    /// The plan of [`ChannelCutMode::Off`]: no cut.
    pub const OFF: Self = Self {
        mode: ChannelCutMode::Off,
        channels: ChannelMask::EMPTY,
        direction: Direction::Bidirectional,
        scope: Scope::SingleHonest,
        peer_select: 0,
    };

    /// Whether the plan is the default one: no cut.
    pub fn is_mild(&self) -> bool {
        *self == Self::OFF
    }

    /// Whether the plan cuts a channel.
    pub const fn is_active(&self) -> bool {
        matches!(
            self.mode,
            ChannelCutMode::Temporary | ChannelCutMode::Persistent
        )
    }

    /// Whether the cut ends at GST.
    pub const fn is_temporary(&self) -> bool {
        matches!(self.mode, ChannelCutMode::Temporary)
    }

    /// Whether the cut holds for the whole run.
    pub const fn is_persistent(&self) -> bool {
        matches!(self.mode, ChannelCutMode::Persistent)
    }

    /// Whether the run may promise progress: every plan but a persistent one.
    pub const fn is_liveness_safe(&self) -> bool {
        !self.is_persistent()
    }

    /// The plan with a persistent cut made temporary; every other plan
    /// unchanged.
    pub const fn liveness_safe(self) -> Self {
        match self.mode {
            ChannelCutMode::Persistent => Self {
                mode: ChannelCutMode::Temporary,
                ..self
            },
            _ => self,
        }
    }

    /// Whether the plan cuts the block relay.
    pub const fn cuts_block_relay(&self) -> bool {
        self.is_active() && self.channels.contains(Channel::BlockRelay)
    }

    /// The plan with its channels projected onto the three P2P channels
    /// ([`ChannelMask::for_p2p_only`]), for a runner without the block
    /// relay; the default plan stays the default plan.
    pub const fn for_p2p_only(&self) -> Self {
        if !self.is_active() {
            return *self;
        }
        Self {
            channels: self.channels.for_p2p_only(),
            ..*self
        }
    }

    /// The plan of a Marshal run of `mode`, `channels`, `direction`, `scope`
    /// and `peer_select`; a mode of [`ChannelCutMode::Off`] gives
    /// [`Self::OFF`].
    pub const fn from_marshal_parts(
        mode: ChannelCutMode,
        channels: ChannelMask,
        direction: Direction,
        scope: Scope,
        peer_select: u8,
    ) -> Self {
        if matches!(mode, ChannelCutMode::Off) {
            return Self::OFF;
        }
        Self {
            mode,
            channels,
            direction,
            scope,
            peer_select,
        }
    }

    /// The plan of a Marshal run: two bytes of `stream` in the layout of
    /// [`ChannelCutExt`], except that the channel selector takes five bits,
    /// the slack bit of byte 0 included, and picks the channels with
    /// [`ChannelMask::select_marshal`]. So a plan is off with odds 1/2,
    /// temporary with odds 3/8 and persistent with odds 1/8.
    pub fn draw_marshal(stream: &mut FuzzRng) -> Self {
        Self::marshal_of([stream.random::<u8>(), stream.random::<u8>()])
    }

    /// The Marshal plan of the two bytes `raw` ([`Self::draw_marshal`]).
    const fn marshal_of(raw: [u8; 2]) -> Self {
        let plan = ChannelCutExt { raw }.resolve();
        if !plan.is_active() {
            return plan;
        }
        Self {
            channels: ChannelMask::select_marshal(raw[0] >> 3),
            ..plan
        }
    }

    /// The indices of the participants the cut targets, in a committee of
    /// `n` whose first `faults` are Byzantine; empty for a plan without a
    /// cut. The first one is honest participant `faults + peer_select %
    /// correct`. [`Scope::SingleHonest`] targets it, [`Scope::PairHonest`] it
    /// and the next honest one, [`Scope::HalfHonest`] half of the honest ones
    /// (at least one) from it on, each wrapping among the honest, and
    /// [`Scope::All`] every participant.
    pub fn targets(&self, n: usize, faults: usize) -> Vec<usize> {
        if !self.is_active() || n == 0 {
            return Vec::new();
        }
        let correct = n.saturating_sub(faults);
        if correct == 0 {
            return match self.scope {
                Scope::All => (0..n).collect(),
                _ => Vec::new(),
            };
        }
        let first = usize::from(self.peer_select) % correct;
        let honest = |offset: usize| faults + (first + offset) % correct;
        match self.scope {
            Scope::SingleHonest => vec![honest(0)],
            Scope::PairHonest => (0..correct.min(2)).map(honest).collect(),
            Scope::HalfHonest => (0..(correct / 2).max(1)).map(honest).collect(),
            Scope::All => (0..n).collect(),
        }
    }
}

/// The channel cut vector: `channel_cut=default`, or the mode, the channels,
/// the direction and the scope, as
/// `channel_cut=temp[ch=block_relay,dir=out,scope=single(1)]` or
/// `channel_cut=persistent[ch=pending+recovered+block_relay,dir=in,scope=all]`.
/// The number of a scope is the plan's start selector. It holds no space.
impl fmt::Display for ChannelCutPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self.mode {
            ChannelCutMode::Off => return f.write_str("channel_cut=default"),
            ChannelCutMode::Temporary => "temp",
            ChannelCutMode::Persistent => "persistent",
        };
        write!(f, "channel_cut={mode}[ch=")?;
        let mut first = true;
        for channel in Channel::ALL {
            if self.channels.contains(channel) {
                if !first {
                    f.write_str("+")?;
                }
                f.write_str(channel.name())?;
                first = false;
            }
        }
        let direction = match self.direction {
            Direction::Bidirectional => "both",
            Direction::Inbound => "in",
            Direction::Outbound => "out",
        };
        write!(f, ",dir={direction},scope=")?;
        let select = self.peer_select;
        match self.scope {
            Scope::SingleHonest => write!(f, "single({select})")?,
            Scope::PairHonest => write!(f, "pair({select})")?,
            Scope::HalfHonest => write!(f, "half({select})")?,
            Scope::All => f.write_str("all")?,
        }
        f.write_str("]")
    }
}

/// The channel cut of a run (2 bytes), kept raw:
///
/// ```text
/// Byte 0: [ mode (3b: 0..2) | channels (4b: 3..6) | slack (1b: 7) ]
/// Byte 1: [ direction (2b: 0..1) | scope (2b: 2..3) | peer select (3b: 4..6) | slack (1b: 7) ]
/// ```
///
/// The mode selector picks [`ChannelCutMode`]: `0..=3` off, `4..=6`
/// temporary, `7` persistent. The channel selector picks the channels
/// ([`ChannelMask::select`]). The direction selector picks
/// [`Direction::Bidirectional`] for `0..=1`, [`Direction::Inbound`] for `2`
/// and [`Direction::Outbound`] for `3`; the scope selector picks [`Scope`] in
/// declaration order. An off plan ignores every other field. The all-zero
/// bytes are off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelCutExt {
    /// The two wire bytes.
    pub raw: [u8; 2],
}

impl ChannelCutExt {
    /// The mode the bytes select.
    pub const fn mode(&self) -> ChannelCutMode {
        match self.raw[0] & 0x07 {
            0..=3 => ChannelCutMode::Off,
            4..=6 => ChannelCutMode::Temporary,
            _ => ChannelCutMode::Persistent,
        }
    }

    /// The plan the bytes select.
    pub const fn resolve(&self) -> ChannelCutPlan {
        let mode = self.mode();
        if matches!(mode, ChannelCutMode::Off) {
            return ChannelCutPlan::OFF;
        }
        let (first, second) = (self.raw[0], self.raw[1]);
        let direction = match second & 0x03 {
            0 | 1 => Direction::Bidirectional,
            2 => Direction::Inbound,
            _ => Direction::Outbound,
        };
        let scope = match (second >> 2) & 0x03 {
            0 => Scope::SingleHonest,
            1 => Scope::PairHonest,
            2 => Scope::HalfHonest,
            _ => Scope::All,
        };
        ChannelCutPlan {
            mode,
            channels: ChannelMask::select(first >> 3),
            direction,
            scope,
            peer_select: (second >> 4) & 0x07,
        }
    }
}

impl ConfigExtension for ChannelCutExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = CHANNEL_CUT_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            raw: bytes[..Self::LEN]
                .try_into()
                .expect("two channel cut bytes"),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[..Self::LEN].copy_from_slice(&self.raw);
    }

    fn fill(&self, draft: &mut Draft) {
        draft.channel_cut = self.resolve();
    }
}

/// The cut of one run, shared by the receivers of its honest engines and its
/// block relay filter. It drops nothing until [`Self::activate`] and nothing
/// after [`Self::heal`], nor from the GST of [`Self::activate_until`] on.
#[derive(Debug)]
pub struct ChannelCutGate<P> {
    active: AtomicBool,
    gst: OnceLock<Gst>,
    targets: BTreeSet<P>,
    channels: ChannelMask,
    direction: Direction,
    nodes: usize,
    dropped: [AtomicUsize; Channel::ALL.len()],
}

impl<P: Ord + Clone> ChannelCutGate<P> {
    /// The gate of `plan` over `participants`, whose first `faults` are
    /// Byzantine: it targets [`ChannelCutPlan::targets`] and cuts the plan's
    /// channels. The gate of a plan without a cut never drops.
    pub fn new(plan: &ChannelCutPlan, participants: &[P], faults: usize) -> Self {
        let targets = plan
            .targets(participants.len(), faults)
            .into_iter()
            .map(|index| participants[index].clone())
            .collect();
        Self {
            active: AtomicBool::new(false),
            gst: OnceLock::new(),
            targets,
            channels: if plan.is_active() {
                plan.channels
            } else {
                ChannelMask::EMPTY
            },
            direction: plan.direction,
            nodes: participants.len(),
            dropped: Default::default(),
        }
    }

    /// Starts the cut.
    pub fn activate(&self) {
        self.active.store(true, Ordering::Relaxed);
    }

    /// Starts the cut until `gst` on the clock of `context`: from `gst` on it
    /// drops nothing, also before [`Self::heal`] runs, so a message read at
    /// GST passes whichever task the runtime polls first then.
    ///
    /// # Panics
    ///
    /// Panics if the cut already has a GST.
    pub fn activate_until(&self, context: &deterministic::Context, gst: SystemTime) {
        let clock = context.child("channel_cut");
        assert!(
            self.gst.set(Gst { clock, at: gst }).is_ok(),
            "a channel cut has one GST"
        );
        self.activate();
    }

    /// Ends the cut and records in an armed fault budget that no participant
    /// is [`Fault::ChannelCut`] any longer.
    pub fn heal(&self) {
        self.active.store(false, Ordering::Relaxed);
        for node in 0..self.nodes {
            fault_budget::healed(node, Fault::ChannelCut);
        }
    }

    /// Whether the cut holds: it is active and its GST, if any, has not come.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
            && self
                .gst
                .get()
                .is_none_or(|gst| gst.clock.current() < gst.at)
    }

    /// Whether the cut drops what `origin` sends `me` on `channel`, and counts
    /// a drop: while it holds and cuts `channel`, a bidirectional cut drops
    /// what a target receives or sends, an inbound one what a target receives
    /// and an outbound one what a target sends.
    pub fn drops(&self, me: &P, channel: Channel, origin: &P) -> bool {
        if !self.channels.contains(channel) || !self.is_active() {
            return false;
        }
        let cut = match self.direction {
            Direction::Bidirectional => self.targets.contains(me) || self.targets.contains(origin),
            Direction::Inbound => self.targets.contains(me),
            Direction::Outbound => self.targets.contains(origin),
        };
        if cut {
            self.dropped[channel.index()].fetch_add(1, Ordering::Relaxed);
        }
        cut
    }

    /// How many messages and blocks the cut dropped.
    pub fn dropped(&self) -> usize {
        Channel::ALL
            .iter()
            .map(|channel| self.dropped_on(*channel))
            .sum()
    }

    /// How many messages or blocks the cut dropped on `channel`.
    pub fn dropped_on(&self, channel: Channel) -> usize {
        self.dropped[channel.index()].load(Ordering::Relaxed)
    }
}

/// The GST of a temporary cut and the clock that reads it.
struct Gst {
    clock: deterministic::Context,
    at: SystemTime,
}

impl fmt::Debug for Gst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gst").field("at", &self.at).finish()
    }
}

/// A receiver of node `me` on one P2P channel that discards every message its
/// gate drops ([`ChannelCutGate::drops`]) and passes the rest on unchanged.
pub struct ChannelCutReceiver<P: Array, R> {
    inner: R,
    gate: Arc<ChannelCutGate<P>>,
    me: P,
    channel: Channel,
}

impl<P: Array, R> ChannelCutReceiver<P, R> {
    /// Wraps `inner`, the receiver of `me` on `channel`.
    pub const fn new(inner: R, gate: Arc<ChannelCutGate<P>>, me: P, channel: Channel) -> Self {
        Self {
            inner,
            gate,
            me,
            channel,
        }
    }
}

impl<P: Array, R> fmt::Debug for ChannelCutReceiver<P, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelCutReceiver")
            .field("channel", &self.channel)
            .finish()
    }
}

impl<P: Array, R: Receiver<Name = P>> Receiver for ChannelCutReceiver<P, R> {
    type Error = R::Error;
    type Name = P;

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }

    async fn recv(&mut self) -> Result<Message<P>, Self::Error> {
        loop {
            let (origin, payload) = self.inner.recv().await?;
            if !self.gate.drops(&self.me, self.channel, &origin) {
                return Ok((origin, payload));
            }
        }
    }
}

/// The pending, recovered and resolver channels of a node, one sender and one
/// receiver each.
pub type Channels<S, R> = ((S, R), (S, R), (S, R));

/// The channels of node `me` with each receiver behind `gate`
/// ([`ChannelCutReceiver`]); the senders are unchanged.
pub fn wrap<P: Array, S, R>(
    gate: &Arc<ChannelCutGate<P>>,
    me: &P,
    (pending, recovered, resolver): Channels<S, R>,
) -> Channels<S, ChannelCutReceiver<P, R>> {
    let wrap = |(sender, receiver): (S, R), channel| {
        (
            sender,
            ChannelCutReceiver::new(receiver, gate.clone(), me.clone(), channel),
        )
    };
    (
        wrap(pending, Channel::Pending),
        wrap(recovered, Channel::Recovered),
        wrap(resolver, Channel::Resolver),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Configuration;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{IoBuf, Runner as _, deterministic};
    use std::{collections::VecDeque, time::Duration};

    fn ext(first: u8, second: u8) -> ChannelCutExt {
        ChannelCutExt::decode(&[first, second])
    }

    /// The byte 0 of a plan of `mode` and `channels` selectors.
    const fn first(mode: u8, channels: u8) -> u8 {
        mode | channels << 3
    }

    /// The byte 1 of a plan of `direction`, `scope` and `select` selectors.
    const fn second(direction: u8, scope: u8, select: u8) -> u8 {
        direction | scope << 2 | select << 4
    }

    #[test]
    fn the_empty_and_the_zero_bytes_are_off() {
        assert_eq!(
            ChannelCutExt::decode(&[0; 2]),
            ChannelCutExt::mild_default()
        );
        let plan = ChannelCutExt::mild_default().resolve();
        assert_eq!(plan, ChannelCutPlan::OFF);
        assert_eq!(ChannelCutPlan::default(), ChannelCutPlan::OFF);
        assert!(plan.is_mild() && plan.is_liveness_safe());
        assert!(!plan.is_active() && !plan.cuts_block_relay());
        assert!(plan.targets(4, 1).is_empty());
        assert_eq!(plan.for_p2p_only(), plan);
        for mode in 0..=3 {
            let plan = ext(first(mode, 0x0f) | 0x80, 0xff).resolve();
            assert_eq!(plan, ChannelCutPlan::OFF, "{mode}");
        }
    }

    #[test]
    fn every_byte_string_round_trips() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                let ext = ext(a, b);
                let mut out = [0; 2];
                ext.encode(&mut out);
                assert_eq!(out, [a, b]);
                assert_eq!(ChannelCutExt::decode(&out), ext);
            }
        }
    }

    #[test]
    fn the_mode_selector_splits_as_specified() {
        let modes: Vec<_> = (0..8).map(|mode| ext(mode, 0).mode()).collect();
        assert_eq!(
            modes,
            [
                ChannelCutMode::Off,
                ChannelCutMode::Off,
                ChannelCutMode::Off,
                ChannelCutMode::Off,
                ChannelCutMode::Temporary,
                ChannelCutMode::Temporary,
                ChannelCutMode::Temporary,
                ChannelCutMode::Persistent,
            ]
        );
    }

    /// Each channel selector picks its mask from the table of the format, a
    /// strict non-empty subset of the four channels; the slack bits change
    /// nothing; the block relay is cut with pending open on 5 of the 16
    /// values, and pending with the block relay open on 4.
    #[test]
    fn every_channel_selector_cuts_a_strict_subset() {
        let expected = [
            0b1000, 0b0001, 0b0010, 0b0011, 0b0100, 0b0101, 0b0110, 0b0111, 0b1000, 0b1001, 0b1010,
            0b1011, 0b1100, 0b1101, 0b1110, 0b0100,
        ];
        let mut block_without_pending = 0;
        let mut pending_without_block = 0;
        for selector in 0..16u8 {
            let plan = ext(first(4, selector), 0).resolve();
            let mask = plan.channels;
            assert_eq!(mask.bits(), expected[usize::from(selector)], "{selector}");
            assert!((1..=14).contains(&mask.bits()), "{selector}");
            assert_eq!(ext(first(4, selector) | 0x80, 0x80).resolve(), plan);
            let block = mask.contains(Channel::BlockRelay);
            let pending = mask.contains(Channel::Pending);
            block_without_pending += usize::from(block && !pending);
            pending_without_block += usize::from(pending && !block);
            assert_eq!(plan.cuts_block_relay(), block);
        }
        assert_eq!((block_without_pending, pending_without_block), (5, 4));
    }

    /// The projection maps every active mask to a strict non-empty subset of
    /// the three P2P channels, as the table of the format says, and keeps
    /// every other field.
    #[test]
    fn the_p2p_projection_cuts_a_strict_p2p_subset() {
        for selector in 0..16u8 {
            let plan = ext(first(7, selector), second(3, 2, 5)).resolve();
            let projected = plan.for_p2p_only();
            let mask = plan.channels.bits();
            let expected = match mask & 0b0111 {
                0 => 0b0100,
                0b0111 => 0b0011,
                bits => bits,
            };
            assert_eq!(projected.channels.bits(), expected, "{selector}");
            assert!((1..=6).contains(&projected.channels.bits()), "{selector}");
            assert!(!projected.cuts_block_relay());
            assert_eq!(
                ChannelCutPlan {
                    channels: plan.channels,
                    ..projected
                },
                plan
            );
        }
    }

    /// Every field of an active plan comes from its selector, and only a
    /// persistent plan is not liveness-safe.
    #[test]
    fn every_selector_picks_its_field() {
        let directions = [
            Direction::Bidirectional,
            Direction::Bidirectional,
            Direction::Inbound,
            Direction::Outbound,
        ];
        let scopes = [
            Scope::SingleHonest,
            Scope::PairHonest,
            Scope::HalfHonest,
            Scope::All,
        ];
        for (mode, expected) in [
            (4, ChannelCutMode::Temporary),
            (5, ChannelCutMode::Temporary),
            (6, ChannelCutMode::Temporary),
            (7, ChannelCutMode::Persistent),
        ] {
            for direction in 0..4u8 {
                for scope in 0..4u8 {
                    for select in 0..8u8 {
                        let plan = ext(first(mode, 3), second(direction, scope, select)).resolve();
                        assert_eq!(plan.mode, expected);
                        assert_eq!(plan.direction, directions[usize::from(direction)]);
                        assert_eq!(plan.scope, scopes[usize::from(scope)]);
                        assert_eq!(plan.peer_select, select);
                        assert!(plan.is_active() && !plan.is_mild());
                        assert_eq!(plan.is_temporary(), mode != 7);
                        assert_eq!(plan.is_persistent(), mode == 7);
                        assert_eq!(plan.is_liveness_safe(), mode != 7);
                    }
                }
            }
        }
    }

    /// The targets of every active plan in every committee of four to seven
    /// nodes: distinct participants, honest ones for the single, pair and half
    /// scopes, starting at honest participant `faults + select % correct`,
    /// and everyone for the all scope.
    #[test]
    fn the_targets_follow_the_scope() {
        for n in 4..=7u32 {
            for faults in 0..n {
                let configuration = Configuration::new(n, faults, n - faults);
                let (n, faults) = (n as usize, faults as usize);
                let correct = n - faults;
                for scope in 0..4u8 {
                    for select in 0..8u8 {
                        let plan = ext(first(4, 1), second(0, scope, select)).resolve();
                        let targets = plan.targets(n, faults);
                        let distinct: BTreeSet<usize> = targets.iter().copied().collect();
                        assert_eq!(distinct.len(), targets.len(), "{plan} {configuration:?}");
                        assert!(targets.iter().all(|target| *target < n));
                        let start = faults + usize::from(select) % correct;
                        let honest = targets.iter().all(|target| *target >= faults);
                        match plan.scope {
                            Scope::SingleHonest => {
                                assert!(honest);
                                assert_eq!(targets, [start]);
                            }
                            Scope::PairHonest => {
                                assert!(honest && targets.len() == correct.min(2));
                                assert_eq!(targets[0], start);
                            }
                            Scope::HalfHonest => {
                                assert!(honest && targets.len() == (correct / 2).max(1));
                                assert_eq!(targets[0], start);
                            }
                            Scope::All => assert_eq!(targets, (0..n).collect::<Vec<_>>()),
                        }
                    }
                }
            }
        }
        let all = ext(first(4, 1), second(0, 3, 0)).resolve();
        assert_eq!(all.targets(4, 4), [0, 1, 2, 3]);
        assert!(
            ext(first(4, 1), second(0, 0, 0))
                .resolve()
                .targets(4, 4)
                .is_empty()
        );
    }

    #[test]
    fn the_channel_cut_vector_names_the_mode_and_the_cut() {
        assert_eq!(ChannelCutPlan::OFF.to_string(), "channel_cut=default");
        let temporary = ext(first(4, 8), second(3, 0, 1)).resolve();
        assert_eq!(
            temporary.to_string(),
            "channel_cut=temp[ch=block_relay,dir=out,scope=single(1)]"
        );
        let persistent = ext(first(7, 11), second(2, 3, 0)).resolve();
        assert_eq!(
            persistent.to_string(),
            "channel_cut=persistent[ch=pending+recovered+block_relay,dir=in,scope=all]"
        );
        let half = ext(first(5, 6), second(1, 2, 4)).resolve();
        assert_eq!(
            half.to_string(),
            "channel_cut=temp[ch=recovered+resolver,dir=both,scope=half(4)]"
        );
        for a in 0..=u8::MAX {
            for b in [0, 0x5a, 0xa5, 0xff] {
                let plan = ext(a, b).resolve();
                assert!(!plan.to_string().contains(' '), "{plan}");
            }
        }
    }

    /// The truth table of [`ChannelCutGate::drops`] for a cut of node 1 on
    /// every channel mask and direction: before the activation and after the
    /// heal nothing drops; while the cut holds, a message drops exactly when
    /// its channel is cut and the direction names its receiving or sending
    /// target; each drop is counted on its channel.
    #[test]
    fn the_gate_drops_what_its_direction_names() {
        let nodes = [10u8, 11, 12, 13];
        for selector in 0..16u8 {
            for direction in 0..4u8 {
                let plan = ext(first(4, selector), second(direction, 0, 1)).resolve();
                assert_eq!(plan.targets(4, 0), [1]);
                let gate = ChannelCutGate::new(&plan, &nodes, 0);
                for me in nodes {
                    for origin in nodes {
                        for channel in Channel::ALL {
                            assert!(!gate.drops(&me, channel, &origin));
                        }
                    }
                }
                gate.activate();
                assert!(gate.is_active());
                let mut expected = [0usize; Channel::ALL.len()];
                for me in nodes {
                    for origin in nodes {
                        for channel in Channel::ALL {
                            let (to, from) = (me == 11, origin == 11);
                            let named = match plan.direction {
                                Direction::Bidirectional => to || from,
                                Direction::Inbound => to,
                                Direction::Outbound => from,
                            };
                            let drop = plan.channels.contains(channel) && named;
                            assert_eq!(
                                gate.drops(&me, channel, &origin),
                                drop,
                                "{plan} {me}<-{origin} {channel:?}"
                            );
                            expected[channel.index()] += usize::from(drop);
                        }
                    }
                }
                for channel in Channel::ALL {
                    assert_eq!(gate.dropped_on(channel), expected[channel.index()]);
                }
                assert_eq!(gate.dropped(), expected.iter().sum::<usize>());
                assert!(gate.dropped() > 0, "{plan}");
                gate.heal();
                assert!(!gate.is_active());
                for me in nodes {
                    for origin in nodes {
                        for channel in Channel::ALL {
                            assert!(!gate.drops(&me, channel, &origin));
                        }
                    }
                }
            }
        }
        let off = ChannelCutGate::new(&ChannelCutPlan::OFF, &nodes, 0);
        off.activate();
        assert!(!off.drops(&nodes[0], Channel::Pending, &nodes[1]));
        assert_eq!(off.dropped(), 0);
    }

    /// A cut activated until its GST holds until just before it and drops
    /// nothing from it on, before its heal too.
    #[test]
    fn a_cut_activated_until_its_gst_ends_there() {
        let nodes = [10u8, 11, 12, 13];
        // Outbound pending cut of node 1 (scope single, select 1).
        let plan = ext(first(4, 1), second(3, 0, 1)).resolve();
        deterministic::Runner::default().start(|context| async move {
            let gate = ChannelCutGate::new(&plan, &nodes, 0);
            let cut =
                |gate: &ChannelCutGate<u8>| gate.drops(&nodes[0], Channel::Pending, &nodes[1]);
            let gst = context.current() + Duration::from_secs(1);
            gate.activate_until(&context, gst);
            assert!(gate.is_active() && cut(&gate));
            context.sleep_until(gst - Duration::from_millis(1)).await;
            assert!(context.current() < gst);
            assert!(gate.is_active() && cut(&gate));
            context.sleep_until(gst).await;
            assert!(!gate.is_active() && !cut(&gate));
            gate.heal();
            assert!(!gate.is_active() && !cut(&gate));
        });
    }

    /// The backfill channel has the fifth bit and its own name, and the
    /// four-bit Simplex selector never picks it.
    #[test]
    fn the_backfill_channel_has_the_fifth_bit() {
        assert_eq!(Channel::MarshalBackfill.bit(), 0b1_0000);
        assert_eq!(ChannelMask::MARSHAL_BACKFILL.bits(), 0b1_0000);
        assert!(ChannelMask::MARSHAL_BACKFILL.contains(Channel::MarshalBackfill));
        assert_eq!(ChannelMask::from_bits(0xff).bits(), 0b1_1111);
        let bits: u8 = Channel::ALL.iter().map(|channel| channel.bit()).sum();
        assert_eq!(bits, 0b1_1111);
        for selector in 0..=u8::MAX {
            assert!(!ChannelMask::select(selector).contains(Channel::MarshalBackfill));
        }
        let plan = ChannelCutPlan::from_marshal_parts(
            ChannelCutMode::Temporary,
            ChannelMask::select_marshal(31),
            Direction::Inbound,
            Scope::SingleHonest,
            1,
        );
        assert_eq!(
            plan.to_string(),
            "channel_cut=temp[ch=block_relay+backfill,dir=in,scope=single(1)]"
        );
        let all_but_relay = ChannelCutPlan {
            channels: ChannelMask::from_bits(0b1_0111),
            mode: ChannelCutMode::Persistent,
            ..plan
        };
        assert_eq!(
            all_but_relay.to_string(),
            "channel_cut=persistent[ch=pending+recovered+resolver+backfill,dir=in,scope=single(1)]"
        );
    }

    /// The five-bit Marshal selector picks each of the 30 strict non-empty
    /// subsets of the five channels: `1..=30` themselves, `0` the block relay
    /// and `31` the block relay and the backfill; the three high bits change
    /// nothing.
    #[test]
    fn the_marshal_selector_picks_every_strict_subset() {
        let mut picked = BTreeSet::new();
        for selector in 0..=u8::MAX {
            let mask = ChannelMask::select_marshal(selector);
            assert!((1..=30).contains(&mask.bits()), "{selector}");
            assert_eq!(mask, ChannelMask::select_marshal(selector & 0b1_1111));
            let expected = match selector & 0b1_1111 {
                0 => 0b0_1000,
                31 => 0b1_1000,
                bits => bits,
            };
            assert_eq!(mask.bits(), expected, "{selector}");
            picked.insert(mask.bits());
        }
        assert_eq!(picked, (1..=30).collect::<BTreeSet<u8>>());
    }

    /// Every pair of bytes gives the plan of the Simplex layout with the
    /// channels of the five-bit Marshal selector, the slack bit of byte 0
    /// included; an off mode gives the default plan.
    #[test]
    fn the_marshal_layout_widens_only_the_channel_selector() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                let plan = ChannelCutPlan::marshal_of([a, b]);
                let simplex = ext(a, b).resolve();
                if simplex.is_active() {
                    assert_eq!(plan.channels, ChannelMask::select_marshal(a >> 3));
                    assert_eq!(
                        plan,
                        ChannelCutPlan {
                            channels: plan.channels,
                            ..simplex
                        }
                    );
                    assert_eq!(
                        plan,
                        ChannelCutPlan::from_marshal_parts(
                            simplex.mode,
                            plan.channels,
                            simplex.direction,
                            simplex.scope,
                            simplex.peer_select,
                        )
                    );
                } else {
                    assert_eq!(plan, ChannelCutPlan::OFF);
                }
            }
        }
        assert_eq!(
            ChannelCutPlan::from_marshal_parts(
                ChannelCutMode::Off,
                ChannelMask::RESOLVER,
                Direction::Outbound,
                Scope::All,
                3,
            ),
            ChannelCutPlan::OFF
        );
    }

    /// The draws of 256 streams give every mode, direction and scope, and
    /// cuts that hold the backfill.
    #[test]
    fn marshal_draws_reach_every_mode_direction_and_scope() {
        let mut modes = Vec::new();
        let mut directions = Vec::new();
        let mut scopes = Vec::new();
        let mut backfill = false;
        for byte in 0..=u8::MAX {
            let plan = ChannelCutPlan::draw_marshal(&mut FuzzRng::new(vec![byte; 4]));
            if !modes.contains(&plan.mode) {
                modes.push(plan.mode);
            }
            if !plan.is_active() {
                assert_eq!(plan, ChannelCutPlan::OFF);
                continue;
            }
            if !directions.contains(&plan.direction) {
                directions.push(plan.direction);
            }
            if !scopes.contains(&plan.scope) {
                scopes.push(plan.scope);
            }
            backfill |= plan.channels.contains(Channel::MarshalBackfill);
        }
        assert_eq!((modes.len(), directions.len(), scopes.len()), (3, 3, 4));
        assert!(backfill);
    }

    /// The truth table of [`ChannelCutGate::drops`] for the Marshal plans of
    /// node 1 on every five-bit selector and direction: while the cut holds, a
    /// message drops exactly when its channel is cut and the direction names
    /// its receiving or sending target, the backfill included; each drop is
    /// counted on its channel; after the heal nothing drops.
    #[test]
    fn the_gate_drops_marshal_channels() {
        let nodes = [10u8, 11, 12, 13];
        let directions = [
            Direction::Bidirectional,
            Direction::Inbound,
            Direction::Outbound,
        ];
        for selector in 0..32u8 {
            for direction in directions {
                let plan = ChannelCutPlan::from_marshal_parts(
                    ChannelCutMode::Temporary,
                    ChannelMask::select_marshal(selector),
                    direction,
                    Scope::SingleHonest,
                    1,
                );
                let gate = ChannelCutGate::new(&plan, &nodes, 0);
                gate.activate();
                let mut expected = [0usize; Channel::ALL.len()];
                for me in nodes {
                    for origin in nodes {
                        for channel in Channel::ALL {
                            let (to, from) = (me == 11, origin == 11);
                            let named = match direction {
                                Direction::Bidirectional => to || from,
                                Direction::Inbound => to,
                                Direction::Outbound => from,
                            };
                            let drop = plan.channels.contains(channel) && named;
                            assert_eq!(
                                gate.drops(&me, channel, &origin),
                                drop,
                                "{plan} {me}<-{origin} {channel:?}"
                            );
                            expected[channel.index()] += usize::from(drop);
                        }
                    }
                }
                for channel in Channel::ALL {
                    assert_eq!(gate.dropped_on(channel), expected[channel.index()]);
                }
                assert_eq!(
                    gate.dropped_on(Channel::MarshalBackfill) > 0,
                    plan.channels.contains(Channel::MarshalBackfill),
                    "{plan}"
                );
                gate.heal();
                for channel in Channel::ALL {
                    assert!(!gate.drops(&nodes[0], channel, &nodes[1]));
                }
            }
        }
    }

    /// The gate of a plan of the all scope targets the Byzantine participants
    /// too: an outbound cut drops what they send an honest one.
    #[test]
    fn the_all_scope_cuts_the_byzantine_participants_too() {
        let nodes = [10u8, 11, 12, 13];
        let plan = ext(first(4, 1), second(3, 3, 0)).resolve();
        let gate = ChannelCutGate::new(&plan, &nodes, 1);
        gate.activate();
        assert!(gate.drops(&nodes[2], Channel::Pending, &nodes[0]));
        let single = ext(first(4, 1), second(3, 0, 0)).resolve();
        let gate = ChannelCutGate::new(&single, &nodes, 1);
        gate.activate();
        assert!(!gate.drops(&nodes[2], Channel::Pending, &nodes[0]));
        assert!(gate.drops(&nodes[2], Channel::Pending, &nodes[1]));
    }

    /// A receiver of scripted messages, then an error.
    #[derive(Debug)]
    struct Scripted(VecDeque<Message<ed25519::PublicKey>>);

    #[derive(Debug)]
    struct Closed;

    impl fmt::Display for Closed {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("closed")
        }
    }

    impl std::error::Error for Closed {}

    impl Receiver for Scripted {
        type Error = Closed;
        type Name = ed25519::PublicKey;

        fn capacity(&self) -> NonZeroUsize {
            NonZeroUsize::new(7).unwrap()
        }

        async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
            self.0.pop_front().ok_or(Closed)
        }
    }

    /// A wrapped receiver skips what its gate drops and passes the rest on in
    /// order, unchanged, until its inner receiver fails; it keeps the inner
    /// capacity. An inbound cut of the receiving node on another channel
    /// drops nothing.
    #[test]
    fn a_wrapped_receiver_skips_what_the_gate_drops() {
        let keys: Vec<ed25519::PublicKey> = (0..4u64)
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect();
        let script = || {
            Scripted(
                [1, 2, 1, 3, 1]
                    .iter()
                    .enumerate()
                    .map(|(at, from)| (keys[*from].clone(), IoBuf::from(vec![at as u8])))
                    .collect(),
            )
        };
        let received = |gate: Arc<ChannelCutGate<ed25519::PublicKey>>, channel| {
            let mut receiver = ChannelCutReceiver::new(script(), gate, keys[0].clone(), channel);
            assert_eq!(receiver.capacity().get(), 7);
            deterministic::Runner::default().start(|_| async move {
                let mut received = Vec::new();
                while let Ok((origin, payload)) = receiver.recv().await {
                    received.push((origin, payload.as_ref()[0]));
                }
                received
            })
        };
        // Outbound pending cut of node 1 (scope single, select 1).
        let plan = ext(first(4, 1), second(3, 0, 1)).resolve();
        let gate = Arc::new(ChannelCutGate::new(&plan, &keys, 0));
        gate.activate();
        assert_eq!(
            received(gate.clone(), Channel::Pending),
            [(keys[2].clone(), 1), (keys[3].clone(), 3)]
        );
        assert_eq!(gate.dropped_on(Channel::Pending), 3);
        assert_eq!(received(gate.clone(), Channel::Recovered).len(), 5);
        gate.heal();
        assert_eq!(received(gate, Channel::Pending).len(), 5);

        let (pending, recovered, resolver) = wrap(
            &Arc::new(ChannelCutGate::new(&plan, &keys, 0)),
            &keys[0],
            (((), script()), ((), script()), ((), script())),
        );
        assert_eq!(
            [pending.1.channel, recovered.1.channel, resolver.1.channel],
            [Channel::Pending, Channel::Recovered, Channel::Resolver]
        );
    }
}

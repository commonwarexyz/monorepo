//! In-memory sockets with simulated delays, outages, and bandwidth limits.
//!
//! [Network::new] creates an isolated, zero-delay network with the given [Config].
//! Clones share listeners and connections. For multiple hosts, set the buffer sizes
//! on [crate::deterministic::Config] and use [crate::deterministic::Runner::orchestrate].
//! Each host gets its own sockets and [crate::deterministic::World::network] controls their links.
//!
//! Each direction has its own send window. Pulling bytes into the local read buffer
//! frees space in the window, even when the reader fetches more than the caller requested.
//!
//! ```text
//!   send -> [ queued -> transmitting -> in transit -> arrived ] --pull--> reader -> recv
//!           |<--------------- send_window_size -------------->|             |
//!                                                                           +-> peek
//! ```
//!
//! At each timestamp, transmissions and arrivals settle before deadlines. A topology cut
//! leaves arrived bytes readable. A host crash revokes its handles and clears its pipes.
//! User wakers run outside the fabric lock.

mod handles;
mod oracle;
#[cfg(test)]
mod tests;

use super::scheduler::{Delivery, Item, Priority, Scheduler};
use crate::{
    Error,
    deterministic::{AuditHasher, Auditor, BoxDynRng, Revocation, SocketTask},
    utils::wake_all,
};
use bytes::{Bytes, BytesMut};
use commonware_utils::{
    DurationExt as _, NZUsize, SystemTimeExt as _,
    sync::{Mutex, MutexGuard},
};
pub use handles::{Listener, Network, Sink, Stream};
pub use oracle::{Behavior, Link, NetworkError, Oracle, Statistics};
use rand::Rng as _;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    mem,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    ops::Range,
    sync::Arc,
    task::{Wake, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Range of ephemeral ports assigned to dialers.
const EPHEMERAL_PORT_RANGE: Range<u16> = 32768..61000;

/// Range of ports automatically assigned when binding port `0`.
///
/// Kept above both low/registered ports (`1..32768`) and dialer ephemeral ports
/// (`32768..61000`) so auto-bound listeners do not collide with sequential explicit binds.
const AUTO_BIND_PORT_RANGE: Range<u16> = EPHEMERAL_PORT_RANGE.end..u16::MAX;

const DEFAULT_SEND_WINDOW_SIZE: usize = 64 * 1024;

// Bound staging and receive chunks independently of the configured window.
const MAX_CHUNK_SIZE: usize = 64 * 1024;

/// Buffer sizes for each direction of every connection. Both default to 64 KiB.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Target size of the local read buffer in bytes, including the requested bytes.
    /// Larger reads still return the full request. One byte disables read-ahead on nonempty reads.
    pub read_buffer_size: NonZeroUsize,
    /// Maximum bytes accepted from a writer before the reader must pull more data.
    pub send_window_size: NonZeroUsize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            read_buffer_size: NZUsize!(64 * 1024),
            send_window_size: NZUsize!(DEFAULT_SEND_WINDOW_SIZE),
        }
    }
}

/// Checkpoint snapshot of configured network topology, limits, and timeouts.
///
/// Captures administrative network configuration only (never live sockets, pipes, or in-flight
/// bytes) so recovering from a `Checkpoint` preserves reachability, partitions, and shaping.
#[derive(Debug)]
pub(crate) struct NetworkCheckpoint {
    config: Config,
    default_link: Option<Link>,
    links: BTreeMap<(IpAddr, IpAddr), Link>,
    partitions: BTreeSet<(IpAddr, IpAddr)>,
    offline: BTreeSet<IpAddr>,
    bandwidth_caps: BTreeMap<IpAddr, (Option<usize>, Option<usize>)>,
    connect_timeout: Option<Duration>,
    read_write_timeout: Option<Duration>,
}

impl NetworkCheckpoint {
    pub(crate) const fn new(
        config: Config,
        connect_timeout: Option<Duration>,
        read_write_timeout: Option<Duration>,
    ) -> Self {
        Self {
            config,
            default_link: Some(Link::ZERO),
            links: BTreeMap::new(),
            partitions: BTreeSet::new(),
            offline: BTreeSet::new(),
            bandwidth_caps: BTreeMap::new(),
            connect_timeout,
            read_write_timeout,
        }
    }
}

/// Samples a non-negative one-way latency from `link` using the executor's seeded RNG.
fn sample_latency(link: Link, runtime: Option<&FabricRuntime>) -> Duration {
    if link.jitter.is_zero() {
        return link.latency;
    }
    let runtime = runtime.expect("only an attached network can configure jitter");

    // Box-Muller takes exactly two draws, even with a scripted random source.
    let (u1, u2) = {
        let mut guard = runtime.rng.lock();
        let a = (guard.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        let b = (guard.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);

        // A zero draw must have a finite logarithm.
        (a.max(f64::MIN_POSITIVE), b)
    };
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();

    // Keep the mean exact even when the jitter is smaller than its floating-point spacing.
    let offset = (link.jitter.as_nanos() as f64 * z).round() as i128;
    Duration::from_nanos_saturating(link.latency.as_nanos().saturating_add_signed(offset))
}

/// Make a waiting task ready under the same lock that publishes the socket result.
/// Other wakers can call back into the network and must run after unlock.
///
/// ```text
/// worker     lock -> publish -> queue task -> unlock -> callbacks
/// executor                                     lock -> check ready -> skip if idle
/// ```
enum Waiter {
    Task(SocketTask),
    Callback(Waker),
}

impl Waiter {
    fn notify(self) -> Option<Waker> {
        match self {
            Self::Task(task) => {
                task.schedule();
                None
            }
            Self::Callback(waker) => Some(waker),
        }
    }
}

/// A binding owns its pending connections and the waiter for the next accept.
///
/// ```text
///   dial -> [dialer address, listener sink, listener stream] -> accept
/// ```
struct ListenerEntry {
    /// A stale drop or accept cannot act on a later binding at the same address.
    id: u64,
    /// Revocation flag of the owning host incarnation.
    owner_revoked: Arc<Revocation>,
    incoming: VecDeque<(SocketAddr, Sink, Stream)>,
    accept_waker: Option<Waiter>,
}

impl ListenerEntry {
    fn is_live(&self, id: u64) -> bool {
        self.id == id && !self.owner_revoked.is_set()
    }
}

/// The round trip selects a listener at event time. A subsequent cut or listener
/// replacement can still refuse the connection before the dialer collects it.
///
/// ```text
/// blackholed <-> handshake -> ready(listener id) -> connected
///      |             |              |
///      +-------------+              +--> refused on cut or replacement
///                    v
///              timeout or refusal
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
enum DialOutcome {
    Handshake(SystemTime),
    Blackholed,
    Ready(u64),
    Failed,
    TimedOut,
}

struct PendingDial {
    local_ip: IpAddr,
    remote: SocketAddr,
    outcome: DialOutcome,
    deadline: Option<SystemTime>,
    waker: Option<Waiter>,
}

impl PendingDial {
    fn timer(&self) -> Option<SystemTime> {
        match self.outcome {
            DialOutcome::Handshake(at) => {
                Some(self.deadline.map_or(at, |deadline| at.min(deadline)))
            }
            DialOutcome::Blackholed => self.deadline,
            _ => None,
        }
    }

    fn finish(&mut self, outcome: DialOutcome, wakers: &mut Vec<Waker>) {
        self.outcome = outcome;
        if let Some(waker) = self.waker.take().and_then(Waiter::notify) {
            wakers.push(waker);
        }
    }
}

/// Bytes a call still needs from the pipe or space it still needs in the send window.
#[derive(Clone, Copy)]
enum IoWaitTarget {
    Recv(usize),
    Send(u128),
}

impl IoWaitTarget {
    const fn blocked(self, pipe: &Pipe, window: NonZeroUsize) -> bool {
        if pipe.failed {
            return false;
        }
        match self {
            Self::Recv(needed) => !pipe.no_more_arrivals() && pipe.recv_buf_len < needed,
            Self::Send(needed) => needed > pipe.send_capacity(window) as u128,
        }
    }
}

/// A later arrival or cut cannot undo a timeout observed at the deadline.
struct IoDeadlineWaiter {
    pipe_id: u64,
    target: IoWaitTarget,
    timed_out: bool,
}

/// A half can retire a queued callback even after a cut removes its pipe.
#[derive(Default)]
struct Readiness {
    slot: Option<Arc<Notification>>,
}

#[derive(Default)]
struct Notification {
    waker: Mutex<Option<Waiter>>,
}

impl Readiness {
    // The half can still cancel an unclaimed wake after a cut removes the pipe.
    fn replace(&mut self, owner: &mut Self, waker: Waiter) -> Option<Waiter> {
        let slot = self.slot.get_or_insert_default();
        owner.slot.get_or_insert_with(|| slot.clone());
        slot.waker.lock().replace(waker)
    }

    // Release a canceled operation's callback even if a notification is queued.
    fn retire(&self) -> Option<Waiter> {
        self.slot.as_ref()?.waker.lock().take()
    }

    fn notification(&self) -> Option<Waker> {
        self.slot.as_ref()?.notification()
    }
}

impl Notification {
    fn notification(self: &Arc<Self>) -> Option<Waker> {
        let mut waiter = self.waker.lock();
        match waiter.as_ref()? {
            Waiter::Task(_) => waiter.take().and_then(Waiter::notify),
            Waiter::Callback(_) => Some(self.clone().into()),
        }
    }
}

impl Wake for Notification {
    fn wake(self: Arc<Self>) {
        // A delayed callback cannot claim a new task's registration after unlock.
        let pending = self
            .waker
            .lock()
            .take_if(|w| matches!(w, Waiter::Callback(_)));
        if let Some(Waiter::Callback(waker)) = pending {
            waker.wake();
        }
    }
}

/// One directional byte stream inside a connection.
///
/// On resume, bytes that finished propagation during a blackhole become readable first.
/// Writes accepted during the blackhole then join the scheduler behind any older transfers.
///
/// ```text
/// oldest -> recv_buf -> held_arrivals -> scheduler -> blackholed -> newest
/// ```
struct Pipe {
    /// ID of the dialer's port reservation, shared by both directions.
    reservation: u64,
    /// Host that writes to this pipe.
    from: IpAddr,
    /// Host that reads from this pipe.
    to: IpAddr,
    /// Bytes charged to the send window until the reader pulls them into its local buffer.
    in_flight_bytes: usize,
    /// Chunks ready for the reader to pull in arrival order.
    recv_buf: VecDeque<BytesMut>,
    /// Total bytes in `recv_buf`, used to check whether a read can finish.
    recv_buf_len: usize,
    /// Chunks that arrived during a blackhole and can be delivered as soon as it ends.
    held_arrivals: VecDeque<Bytes>,
    /// Writes accepted during a blackhole that still need transmission and propagation.
    blackholed: VecDeque<Bytes>,
    /// The writer has closed, but previously accepted bytes can still arrive.
    sink_closed: bool,
    /// The link was cut. Only bytes already delivered remain readable.
    failed: bool,
    /// Waiter for space in the send window.
    send_waker: Readiness,
    /// Waiter for more bytes or the end of the stream.
    recv_waker: Readiness,
}

impl Pipe {
    const fn new(reservation: u64, from: IpAddr, to: IpAddr) -> Self {
        Self {
            reservation,
            from,
            to,
            in_flight_bytes: 0,
            recv_buf: VecDeque::new(),
            recv_buf_len: 0,
            held_arrivals: VecDeque::new(),
            blackholed: VecDeque::new(),
            sink_closed: false,
            failed: false,
            send_waker: Readiness { slot: None },
            recv_waker: Readiness { slot: None },
        }
    }

    const fn send_capacity(&self, window: NonZeroUsize) -> usize {
        window.get() - self.in_flight_bytes
    }

    fn deliver(&mut self, bytes: Bytes, stats: &mut Statistics, wakers: &mut Vec<Waker>) {
        stats.deliveries += 1;
        stats.bytes += bytes.len() as u64;
        self.recv_buf_len += bytes.len();

        // Once a write has arrived, only byte order matters. Pack short writes
        // together and move full chunks into the queue without copying them.
        if let Some(tail) = self.recv_buf.back_mut()
            && tail.len() + bytes.len() <= MAX_CHUNK_SIZE
        {
            tail.extend_from_slice(&bytes);
        } else {
            self.recv_buf.push_back(bytes.into());
        }
        if let Some(waker) = self.recv_waker.notification() {
            wakers.push(waker);
        }
    }

    /// Once every accepted byte has arrived, a closed writer cannot satisfy
    /// a read that needs more than the buffered prefix.
    const fn no_more_arrivals(&self) -> bool {
        self.sink_closed && self.in_flight_bytes == self.recv_buf_len
    }

    /// Stops future traffic and discards undelivered chunks while keeping
    /// bytes already delivered into `recv_buf` drainable before returning `RecvFailed`.
    fn cut(&mut self) -> (Option<Waker>, Option<Waker>) {
        self.failed = true;
        self.held_arrivals.clear();
        self.blackholed.clear();
        self.in_flight_bytes = self.recv_buf_len;
        (
            self.send_waker.notification(),
            self.recv_waker.notification(),
        )
    }
}

/// A dialer owns its local port while it holds a half and a direction can still carry data.
/// Each direction ends on the first of a cut or its reader closing.
///
/// ```text
///     two live pipes -> one live pipe -> free
///           |                |
///           +--- last dialer half drops --> free
/// ```
struct Reservation {
    local_ip: IpAddr,
    remote: SocketAddr,
    port: u16,
    live_pipes: u8,
}

/// Run-scoped executor handles held by the fabric until teardown retires the run.
struct FabricRuntime {
    /// The only thread that can move virtual time.
    poller: std::thread::ThreadId,
    time: Arc<Mutex<SystemTime>>,
    rng: Arc<Mutex<BoxDynRng>>,
    auditor: Arc<Auditor>,
}

/// Mutable state shared across all hosts and `Oracle` handles in one runtime run.
struct FabricInner {
    config: Config,
    /// Monotonic counter for network resources and notification batches.
    next_id: u64,
    /// Optional connect timeout for `Network::dial`.
    connect_timeout: Option<Duration>,
    /// Optional read/write timeout bounding `Sink::send` and `Stream::recv`.
    read_write_timeout: Option<Duration>,
    /// Present while attached to a running deterministic executor. Cleared on teardown.
    runtime: Option<FabricRuntime>,
    /// Active bound listeners keyed by concrete local socket address.
    listeners: BTreeMap<SocketAddr, ListenerEntry>,
    /// Rolling cursor per IP for `bind(:0)` port selection.
    next_bind_port: BTreeMap<IpAddr, u16>,
    /// Rolling cursor per local IP for dialer ephemeral port selection.
    next_ephemeral_port: BTreeMap<IpAddr, u16>,
    /// Currently allocated ephemeral ports per `(local_ip, remote_socket)` pair.
    ephemeral_in_use: BTreeMap<(IpAddr, SocketAddr), BTreeSet<u16>>,
    /// A lease from an earlier incarnation cannot release a reused port.
    reservations: BTreeMap<u64, Reservation>,
    /// Live directional byte streams keyed by pipe ID.
    pipes: BTreeMap<u64, Pipe>,
    /// Fallback link applied when no explicit `(src, dst)` link is configured.
    default_link: Option<Link>,
    /// Explicit unidirectional link overrides keyed by `(src, dst)`.
    links: BTreeMap<(IpAddr, IpAddr), Link>,
    /// Active directed partition blocks inserted in symmetric pairs.
    partitions: BTreeSet<(IpAddr, IpAddr)>,
    /// Host IPs currently marked offline.
    offline: BTreeSet<IpAddr>,
    scheduler: Scheduler<IpAddr, Bytes>,
    /// Ordered timer queue for dial handshakes, connect timeouts, and read/write deadlines.
    deadlines: BTreeSet<(SystemTime, u64)>,
    /// Waiters for pending `Sink::send` and `Stream::recv` deadlines keyed by waiter ID.
    io_deadlines: BTreeMap<u64, IoDeadlineWaiter>,
    /// Pending `Network::dial` attempts keyed by unique waiter ID.
    pending_dials: BTreeMap<u64, PendingDial>,
    /// A worker claims one callback at a time. The clock can take the rest of each batch.
    notifying: BTreeMap<u64, std::vec::IntoIter<Waker>>,
    /// Cumulative network activity counters.
    stats: Statistics,
}

impl Default for FabricInner {
    fn default() -> Self {
        Self {
            config: Config::default(),
            next_id: 0,
            connect_timeout: None,
            read_write_timeout: None,
            runtime: None,
            listeners: BTreeMap::new(),
            next_bind_port: BTreeMap::new(),
            next_ephemeral_port: BTreeMap::new(),
            ephemeral_in_use: BTreeMap::new(),
            reservations: BTreeMap::new(),
            pipes: BTreeMap::new(),
            default_link: Some(Link::ZERO),
            links: BTreeMap::new(),
            partitions: BTreeSet::new(),
            offline: BTreeSet::new(),
            scheduler: Scheduler::new(),
            deadlines: BTreeSet::new(),
            io_deadlines: BTreeMap::new(),
            pending_dials: BTreeMap::new(),
            notifying: BTreeMap::new(),
            stats: Statistics::default(),
        }
    }
}

impl FabricInner {
    fn now(&self) -> SystemTime {
        self.runtime
            .as_ref()
            .map_or(UNIX_EPOCH, |rt| *rt.time.lock())
    }

    fn audit(&self, label: &'static [u8], payload: impl FnOnce(&mut AuditHasher)) {
        if let Some(rt) = &self.runtime {
            rt.auditor.event(label, payload);
        }
    }

    const fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).expect("network id overflow");
        id
    }

    /// Computes a connect deadline when attached to a simulated clock and `connect_timeout` is set.
    fn connect_deadline(&self, now: SystemTime) -> Option<SystemTime> {
        self.connect_timeout.map(|d| now.saturating_add_ext(d))
    }

    /// Resolves the effective link for `(from, to)`, returning `None` if either endpoint is
    /// offline, the pair is partitioned, or no link applies.
    fn effective_link(&self, from: IpAddr, to: IpAddr) -> Option<Link> {
        if self.offline.contains(&from) || self.offline.contains(&to) {
            return None;
        }
        if self.partitions.contains(&(from, to)) {
            return None;
        }
        self.links.get(&(from, to)).copied().or(self.default_link)
    }

    fn next_event(&self) -> Option<SystemTime> {
        self.scheduler
            .next()
            .into_iter()
            .chain(self.deadlines.first().map(|(at, _)| *at))
            .min()
    }

    /// Settle arrivals before same-instant deadlines, even when an executor cycle
    /// steps over several different event times.
    fn drive(&mut self, now: SystemTime, wakers: &mut Vec<Waker>) {
        while let Some(at) = self.next_event().filter(|&at| at <= now) {
            // Transmission frees bandwidth before propagation releases the bytes.
            self.scheduler.advance(at);
            while let Some((from, to, id, bytes)) = self.scheduler.pop_arrival(at) {
                let held = self
                    .effective_link(from, to)
                    .is_some_and(|l| l.behavior == Behavior::Blackhole);
                let pipe = self
                    .pipes
                    .get_mut(&id)
                    .expect("an arrival belongs to a live pipe");
                if held {
                    self.stats.blackholes += 1;
                    pipe.held_arrivals.push_back(bytes);
                } else {
                    pipe.deliver(bytes, &mut self.stats, wakers);
                }
            }

            // Settle deadlines after arrivals at the same instant. Removing a pipe
            // already publishes its terminal wake.
            while let Some(&(deadline, id)) = self.deadlines.first() {
                if deadline != at {
                    break;
                }
                self.deadlines.pop_first();
                if let Some(waiter) = self.io_deadlines.get_mut(&id) {
                    if let Some(pipe) = self.pipes.get(&waiter.pipe_id) {
                        waiter.timed_out =
                            waiter.target.blocked(pipe, self.config.send_window_size);
                        let ready = match waiter.target {
                            IoWaitTarget::Recv(_) => &pipe.recv_waker,
                            IoWaitTarget::Send(_) => &pipe.send_waker,
                        };
                        wakers.extend(ready.notification());
                    }
                } else {
                    self.settle_dial(id, at, wakers);
                }
            }
        }
    }

    fn release_reservation(&mut self, id: u64) {
        if let Some(port) = self.reservations.remove(&id) {
            self.release_ephemeral_port(port.local_ip, port.remote, port.port);
        }
    }

    fn end_direction(&mut self, id: u64) {
        let Some(port) = self.reservations.get_mut(&id) else {
            return;
        };
        port.live_pipes -= 1;
        if port.live_pipes == 0 {
            self.release_reservation(id);
        }
    }

    fn listener_outcome(&self, addr: SocketAddr) -> DialOutcome {
        self.listeners
            .get(&addr)
            .map_or(DialOutcome::Failed, |listener| {
                DialOutcome::Ready(listener.id)
            })
    }

    /// Start a round trip as soon as both directions deliver. A live change in latency
    /// leaves an already sampled round trip intact.
    fn handshake(
        &self,
        now: SystemTime,
        local: IpAddr,
        remote: SocketAddr,
        pending: Option<SystemTime>,
        link: impl Fn(IpAddr, IpAddr) -> Option<Link>,
    ) -> DialOutcome {
        let (Some(forward), Some(reverse)) = (link(local, remote.ip()), link(remote.ip(), local))
        else {
            return DialOutcome::Failed;
        };
        match (forward.behavior, reverse.behavior) {
            (Behavior::Fail, _) | (_, Behavior::Fail) => return DialOutcome::Failed,
            (Behavior::Blackhole, _) | (_, Behavior::Blackhole) => return DialOutcome::Blackholed,
            (Behavior::Deliver, Behavior::Deliver) => {}
        }

        // The listener is selected when the round trip ends.
        if let Some(at) = pending {
            return DialOutcome::Handshake(at);
        }
        let rtt = sample_latency(forward, self.runtime.as_ref())
            .saturating_add(sample_latency(reverse, self.runtime.as_ref()));
        let ready = now.saturating_add_ext(rtt);
        if ready <= now {
            self.listener_outcome(remote)
        } else {
            DialOutcome::Handshake(ready)
        }
    }

    fn settle_dial(&mut self, id: u64, at: SystemTime, wakers: &mut Vec<Waker>) {
        let dial = &self.pending_dials[&id];
        let outcome = match dial.outcome {
            DialOutcome::Handshake(ready) if ready == at => self.listener_outcome(dial.remote),
            _ => DialOutcome::TimedOut,
        };
        self.pending_dials
            .get_mut(&id)
            .unwrap()
            .finish(outcome, wakers);
    }

    /// Sample round trips against the proposed links before changing any live timer.
    fn dial_changes(
        &self,
        now: SystemTime,
        link: impl Fn(IpAddr, IpAddr) -> Option<Link>,
    ) -> Vec<(u64, DialOutcome)> {
        self.pending_dials
            .iter()
            .filter_map(|(&id, dial)| {
                let pending = match dial.outcome {
                    DialOutcome::Blackholed => None,
                    DialOutcome::Handshake(at) => Some(at),
                    _ => return None,
                };
                let next = self.handshake(now, dial.local_ip, dial.remote, pending, &link);
                (next != dial.outcome).then_some((id, next))
            })
            .collect()
    }

    /// Reschedule the affected timers without waking unrelated dialers.
    fn refresh_dials(&mut self, changes: Vec<(u64, DialOutcome)>, wakers: &mut Vec<Waker>) {
        for (id, next) in changes {
            let dial = self.pending_dials.get_mut(&id).unwrap();
            if let Some(at) = dial.timer() {
                self.deadlines.remove(&(at, id));
            }
            dial.outcome = next;
            match next {
                DialOutcome::Blackholed => self.stats.blackholes += 1,
                DialOutcome::Handshake(_) => {}
                _ => dial.finish(next, wakers),
            }
            if let Some(at) = dial.timer() {
                self.deadlines.insert((at, id));
            }
        }
    }

    /// End traffic on matching links after delivering every byte due by the cut.
    /// A pending dial needs both directions, so either direction can break it.
    fn cut_links_where<F>(&mut self, now: SystemTime, predicate: F, wakers: &mut Vec<Waker>)
    where
        F: Fn(&BTreeMap<(IpAddr, IpAddr), Link>, IpAddr, IpAddr) -> bool,
    {
        self.scheduler
            .disconnect_where(now, |from, to| predicate(&self.links, *from, *to));

        // Only the first cut of a direction can release its share of the port.
        let mut ended = Vec::new();
        for pipe in self.pipes.values_mut() {
            if !pipe.failed && predicate(&self.links, pipe.from, pipe.to) {
                ended.push(pipe.reservation);
                let (send, recv) = pipe.cut();
                wakers.extend(send);
                wakers.extend(recv);
            }
        }
        self.stats.failures += ended.len() as u64;
        for id in ended {
            self.end_direction(id);
        }

        // A cut invalidates a ready dial even if the link heals before the next poll.
        for (&id, dial) in &mut self.pending_dials {
            let local = dial.local_ip;
            let remote = dial.remote.ip();
            if matches!(dial.outcome, DialOutcome::Failed | DialOutcome::TimedOut)
                || !(predicate(&self.links, local, remote) || predicate(&self.links, remote, local))
            {
                continue;
            }
            if let Some(at) = dial.timer() {
                self.deadlines.remove(&(at, id));
            }
            dial.finish(DialOutcome::Failed, wakers);
        }
    }

    /// Change an explicit link or the default. A missing or failed link has no work to resume.
    fn set_link(
        &mut self,
        pair: Option<(IpAddr, IpAddr)>,
        next: Option<Link>,
        now: SystemTime,
        wakers: &mut Vec<Waker>,
    ) {
        // A live link either enters a blackhole, leaves one, or cuts traffic.
        let previous = pair
            .and_then(|key| self.links.get(&key).copied())
            .or(self.default_link);
        let changed = previous.is_some_and(|old| {
            old.behavior != Behavior::Fail && next.is_none_or(|new| new.behavior != old.behavior)
        });
        let transition = next.filter(|link| changed && link.behavior != Behavior::Fail);

        // A scripted draw can panic. Finish sampling before changing the link or
        // releasing traffic, so a charged byte always has a queue or an arrival.
        //
        //   sample held writes -> sample dials -> install link -> release traffic
        let mut held = BTreeMap::<_, Vec<_>>::new();
        let mut delays = Vec::new();
        let mut dials = Vec::new();
        if let Some(link) = transition {
            let affected =
                |key| pair.map_or_else(|| !self.links.contains_key(&key), |pair| pair == key);
            if link.behavior == Behavior::Deliver {
                for (&id, pipe) in &self.pipes {
                    if pipe.blackholed.is_empty() && pipe.held_arrivals.is_empty() {
                        continue;
                    }
                    let key = (pipe.from, pipe.to);
                    if affected(key) {
                        held.entry(key).or_default().push(id);
                        if !link.jitter.is_zero() {
                            delays.extend(
                                pipe.blackholed
                                    .iter()
                                    .map(|_| sample_latency(link, self.runtime.as_ref())),
                            );
                        }
                    }
                }
            }
            dials = self.dial_changes(now, |from, to| {
                let old = self.effective_link(from, to)?;
                Some(if affected((from, to)) { link } else { old })
            });
        }

        // Removing an explicit link cuts that direction even if a default remains.
        match (pair, next) {
            (None, _) => self.default_link = next,
            (Some(key), Some(link)) => {
                self.links.insert(key, link);
            }
            (Some(key), None) => {
                self.links.remove(&key);
            }
        }
        if let Some(link) = transition {
            self.resume_blackholed(held, link.latency, delays, now, wakers);
            self.refresh_dials(dials, wakers);
        } else if changed {
            self.cut_links_where(
                now,
                |links, from, to| {
                    pair.map_or_else(|| !links.contains_key(&(from, to)), |key| key == (from, to))
                },
                wakers,
            );
        }
    }

    /// Assign the samples in link order, then pipe order, then write order.
    fn resume_blackholed(
        &mut self,
        held: BTreeMap<(IpAddr, IpAddr), Vec<u64>>,
        latency: Duration,
        delays: Vec<Duration>,
        now: SystemTime,
        wakers: &mut Vec<Waker>,
    ) {
        let mut delays = delays.into_iter();

        // Release bytes that already crossed the link before admitting held writes.
        for ((from, to), ids) in held {
            for pipe_id in ids {
                let pipe = self.pipes.get_mut(&pipe_id).expect("held pipe is live");
                while let Some(bytes) = pipe.held_arrivals.pop_front() {
                    pipe.deliver(bytes, &mut self.stats, wakers);
                }

                // Held writes still owe both bandwidth and propagation.
                for bytes in pipe.blackholed.drain(..) {
                    let _ = self.scheduler.enqueue(
                        now,
                        from,
                        to,
                        Item {
                            tag: pipe_id,
                            payload: bytes,
                            latency: delays.next().unwrap_or(latency),
                            delivery: Delivery::Deliver,
                            priority: Priority::Low,
                        },
                    );
                }
            }
            self.drive(now, wakers);
        }
    }

    /// Allocates a free port on `base` (preserving IPv6 scope/flowinfo) for a `bind(:0)` call.
    fn allocate_bind_port(&mut self, base: SocketAddr) -> Result<u16, Error> {
        let ip = base.ip();
        let count = (AUTO_BIND_PORT_RANGE.end - AUTO_BIND_PORT_RANGE.start) as usize;
        let start = *self
            .next_bind_port
            .get(&ip)
            .unwrap_or(&AUTO_BIND_PORT_RANGE.start);
        for offset in 0..count {
            let port = AUTO_BIND_PORT_RANGE.start
                + (((start - AUTO_BIND_PORT_RANGE.start) as usize + offset) % count) as u16;
            let mut candidate = base;
            candidate.set_port(port);
            if !self.listeners.contains_key(&candidate) {
                let next = AUTO_BIND_PORT_RANGE.start
                    + (((port - AUTO_BIND_PORT_RANGE.start) as usize + 1) % count) as u16;
                self.next_bind_port.insert(ip, next);
                return Ok(port);
            }
        }
        Err(Error::BindFailed)
    }

    /// Allocates an ephemeral port on `local_ip` for dialing `remote`.
    fn allocate_ephemeral_port(
        &mut self,
        local_ip: IpAddr,
        remote: SocketAddr,
    ) -> Result<u16, Error> {
        let count = (EPHEMERAL_PORT_RANGE.end - EPHEMERAL_PORT_RANGE.start) as usize;
        let start = *self
            .next_ephemeral_port
            .get(&local_ip)
            .unwrap_or(&EPHEMERAL_PORT_RANGE.start);
        let in_use = self.ephemeral_in_use.entry((local_ip, remote)).or_default();
        for offset in 0..count {
            let port = EPHEMERAL_PORT_RANGE.start
                + (((start - EPHEMERAL_PORT_RANGE.start) as usize + offset) % count) as u16;
            if in_use.insert(port) {
                let next = EPHEMERAL_PORT_RANGE.start
                    + (((port - EPHEMERAL_PORT_RANGE.start) as usize + 1) % count) as u16;
                self.next_ephemeral_port.insert(local_ip, next);
                return Ok(port);
            }
        }
        Err(Error::ConnectionFailed)
    }

    /// Releases an ephemeral port once the dialer side ends or is forcibly torn down.
    fn release_ephemeral_port(&mut self, local_ip: IpAddr, remote: SocketAddr, port: u16) {
        if let Some(in_use) = self.ephemeral_in_use.get_mut(&(local_ip, remote)) {
            in_use.remove(&port);
            if in_use.is_empty() {
                self.ephemeral_in_use.remove(&(local_ip, remote));
            }
        }
    }
}

/// Shared network fabric connecting all deterministic hosts.
#[derive(Default)]
pub(crate) struct Fabric {
    inner: Mutex<FabricInner>,
    // One executor polls one task at a time. A scoped worker can borrow its waker.
    polling: Mutex<Option<(Waker, SocketTask)>>,
}

impl Fabric {
    pub(crate) fn set_task(&self, waker: Waker, task: SocketTask) {
        *self.polling.lock() = Some((waker, task));
    }

    fn waiter(&self, waker: &Waker) -> Waiter {
        if let Some((native, task)) = self.polling.lock().as_ref()
            && native.will_wake(waker)
        {
            return Waiter::Task(task.clone());
        }
        Waiter::Callback(waker.clone())
    }

    pub(crate) fn oracle(self: &Arc<Self>) -> Oracle {
        Oracle {
            fabric: self.clone(),
        }
    }

    pub(crate) fn restore(
        time: Arc<Mutex<SystemTime>>,
        rng: Arc<Mutex<BoxDynRng>>,
        auditor: Arc<Auditor>,
        cp: NetworkCheckpoint,
    ) -> Self {
        let now = *time.lock();
        let mut inner = FabricInner {
            config: cp.config,
            runtime: Some(FabricRuntime {
                poller: std::thread::current().id(),
                time,
                rng,
                auditor,
            }),
            default_link: cp.default_link,
            links: cp.links,
            partitions: cp.partitions,
            offline: cp.offline,
            connect_timeout: cp.connect_timeout,
            read_write_timeout: cp.read_write_timeout,
            ..FabricInner::default()
        };
        for (ip, (egress, ingress)) in cp.bandwidth_caps {
            let _ = inner.scheduler.limit(now, &ip, egress, ingress);
        }
        Self {
            inner: Mutex::new(inner),
            polling: Mutex::default(),
        }
    }

    /// Collect due events and any notifications still waiting behind a worker callback.
    /// An idle executor must dispatch those notifications before skipping time.
    ///
    /// ```text
    /// worker     publish X, Y -> claim X -> wake X ...
    /// executor                                claim Y -> wake Y -> check ready tasks
    /// ```
    pub(crate) fn advance_time(
        &self,
        advance: impl FnOnce(Option<SystemTime>) -> Result<SystemTime, &'static str>,
    ) -> Result<(SystemTime, impl Iterator<Item = Waker>), &'static str> {
        // Keep the schedule and unclaimed callbacks stable through the clock decision.
        let mut inner = self.inner.lock();
        let next = if inner.notifying.is_empty() {
            inner.next_event()
        } else {
            Some(inner.now())
        };
        let now = advance(next)?;

        // Only the executor dispatches the events made due by this clock step.
        let pending = mem::take(&mut inner.notifying);
        let mut wakers = Vec::new();
        if next.is_some_and(|at| at <= now) {
            inner.drive(now, &mut wakers);
        }
        drop(inner);
        Ok((now, pending.into_values().flatten().chain(wakers)))
    }

    /// Publish a change and its notifications together. Callbacks can reenter the fabric.
    fn change<T>(&self, apply: impl FnOnce(&mut FabricInner, &mut Vec<Waker>) -> T) -> T {
        let mut wakers = Vec::new();
        let mut inner = self.inner.lock();
        let result = apply(&mut inner, &mut wakers);
        self.dispatch(inner, wakers);
        result
    }

    /// Publish worker callbacks before releasing the lock. The poller dispatches its
    /// own callbacks directly because it cannot skip time until they return.
    fn dispatch(&self, mut inner: MutexGuard<'_, FabricInner>, mut wakers: Vec<Waker>) {
        // Keep batches separate so a reentrant command never runs its caller's callbacks.
        let batch = if !wakers.is_empty()
            && inner
                .runtime
                .as_ref()
                .is_some_and(|r| r.poller != std::thread::current().id())
        {
            let id = inner.next_id();
            inner
                .notifying
                .insert(id, mem::take(&mut wakers).into_iter());
            Some(id)
        } else {
            None
        };
        drop(inner);

        // The executor can take any callback still in the batch.
        #[cfg(test)]
        tests::after_publish();
        let Some(id) = batch else {
            wake_all(wakers);
            return;
        };

        // Taking a callback transfers it to the worker. Waiting for it to finish
        // could deadlock a callback that needs simulated time to advance.
        wake_all(std::iter::from_fn(|| {
            let mut inner = self.inner.lock();
            let waker = inner.notifying.get_mut(&id)?.next();
            if waker.is_none() {
                inner.notifying.remove(&id);
            }
            drop(inner);

            #[cfg(test)]
            if waker.is_some() {
                tests::after_claim();
            }
            waker
        }));
    }

    /// Detach the saved topology before running any teardown callbacks.
    pub(crate) fn retire(&self) -> (NetworkCheckpoint, impl Iterator<Item = Waker> + use<>) {
        // Old handles can read final statistics but can no longer reach the executor.
        self.polling.lock().take();
        let retired = {
            let mut inner = self.inner.lock();
            let retired = mem::take(&mut *inner);
            inner.stats = retired.stats;
            inner.stats.failures += retired.pipes.values().filter(|p| !p.failed).count() as u64;
            retired
        };

        // Only retirement and host revocation can remove a binding with a live accept.
        // Its owner cannot drop the listener until the accept borrow has ended.
        let accepts = retired
            .listeners
            .into_values()
            .filter_map(|entry| entry.accept_waker.and_then(Waiter::notify));
        let streams = retired.pipes.into_values().flat_map(|pipe| {
            [
                pipe.send_waker.notification(),
                pipe.recv_waker.notification(),
            ]
            .into_iter()
            .flatten()
        });
        let dials = retired
            .pending_dials
            .into_values()
            .filter_map(|dial| dial.waker.and_then(Waiter::notify));
        let notifications = retired
            .notifying
            .into_values()
            .flatten()
            .chain(accepts)
            .chain(streams)
            .chain(dials);

        // Discard pending transfers and move the topology into the checkpoint.
        let bandwidth_caps = retired
            .scheduler
            .limits()
            .map(|(&ip, egress, ingress)| (ip, (egress, ingress)))
            .collect();
        let checkpoint = NetworkCheckpoint {
            config: retired.config,
            default_link: retired.default_link,
            links: retired.links,
            partitions: retired.partitions,
            offline: retired.offline,
            bandwidth_caps,
            connect_timeout: retired.connect_timeout,
            read_write_timeout: retired.read_write_timeout,
        };
        (checkpoint, notifications)
    }

    /// Tears down listeners, pipes, pending dials, and ephemeral ports owned by any revoked
    /// incarnation on `ip`.
    pub(crate) fn revoke_host(&self, ip: IpAddr) {
        let mut dropped_listeners = Vec::new();
        let mut dropped_pipes = Vec::new();
        self.change(|inner, wakers| {
            // Claim accept notifications before dropping listeners and their queued sockets.
            for (_, mut entry) in inner.listeners.extract_if(.., |addr, _| addr.ip() == ip) {
                wakers.extend(entry.accept_waker.take().and_then(Waiter::notify));
                dropped_listeners.push(entry);
            }

            // A crash cuts both directions and discards the buffers at both ends.
            let now = inner.now();
            inner.cut_links_where(now, |_, from, to| from == ip || to == ip, wakers);

            // The dialer can release its port before the listener drains its last bytes.
            // Find every surviving pipe by endpoint, including pipes already cut.
            dropped_pipes.extend(
                inner
                    .pipes
                    .extract_if(.., |_, p| p.from == ip || p.to == ip)
                    .map(|(_, p)| p),
            );
        });
        drop((dropped_listeners, dropped_pipes));
    }
}

//! Deterministic in-memory network with simulated links, faults, timeouts, and bandwidth caps.
//!
//! Hosts on the same executor share one fabric. All links use the runtime scheduler.
//!
//! ```text
//!   World -> Oracle -> Fabric
//!                        |
//!   send -> bandwidth -> propagation -> receive buffer -> recv
//!             ^                               |
//!             +------- free capacity <--------+
//! ```
//!
//! At each timestamp, transmissions and arrivals settle before deadlines. A topology cut
//! leaves arrived bytes readable. A host crash revokes its handles and clears its pipes.
//! User wakers run outside the fabric lock.

use crate::{
    Error, IoBufs,
    deterministic::{AuditHasher, Auditor, BoxDynRng, Revocation},
    network::scheduler::{Delivery, Item, Priority, Scheduler},
};
use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use commonware_utils::{DurationExt as _, SystemTimeExt as _, sync::Mutex};
use rand::Rng as _;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::poll_fn,
    mem,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::Range,
    sync::Arc,
    task::{Poll, Wake, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Range of ephemeral ports assigned to dialers.
const EPHEMERAL_PORT_RANGE: Range<u16> = 32768..61000;

/// Range of ports automatically assigned when binding port `0`.
///
/// Kept above both low/registered ports (`1..32768`) and dialer ephemeral ports
/// (`32768..61000`) so auto-bound listeners do not collide with sequential explicit binds.
const AUTO_BIND_PORT_RANGE: Range<u16> = EPHEMERAL_PORT_RANGE.end..u16::MAX;

/// Default per-direction stream buffer size (64 KiB).
const DEFAULT_BUFFER_SIZE: usize = 64 * 1024;

/// Errors returned by deterministic network topology operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkError {
    /// A directed link already exists between the two IPs.
    #[error("link already exists")]
    LinkExists,
    /// No explicit directed link exists between the two IPs.
    #[error("link missing")]
    LinkMissing,
}

/// Forwarding behavior for a directed link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Behavior {
    /// Deliver bytes after transmission delay plus latency/jitter.
    #[default]
    Deliver,
    /// Fail active streams and refuse new dials across this link.
    Fail,
    /// Hold dials and buffer sent or in-flight bytes without delivering until changed to
    /// [`Behavior::Deliver`] or failed.
    Blackhole,
}

/// Unidirectional link configuration between two IP addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// Mean one-way propagation latency.
    pub latency: Duration,
    /// Standard deviation of Gaussian jitter added to latency (clamped at zero).
    pub jitter: Duration,
    /// Forwarding behavior on this link.
    pub behavior: Behavior,
}

impl Default for Link {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Link {
    /// Zero-latency, zero-jitter delivering link.
    pub const ZERO: Self = Self {
        latency: Duration::ZERO,
        jitter: Duration::ZERO,
        behavior: Behavior::Deliver,
    };

    /// Creates a delivering link with the given one-way latency and zero jitter.
    pub const fn new(latency: Duration) -> Self {
        Self {
            latency,
            jitter: Duration::ZERO,
            behavior: Behavior::Deliver,
        }
    }

    /// Sets Gaussian jitter standard deviation on this link.
    pub const fn with_jitter(mut self, jitter: Duration) -> Self {
        self.jitter = jitter;
        self
    }

    /// Sets the forwarding behavior on this link.
    pub const fn with_behavior(mut self, behavior: Behavior) -> Self {
        self.behavior = behavior;
        self
    }
}

/// Cumulative counters for deterministic network operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Statistics {
    /// Total ordered chunks delivered into pipe receive buffers.
    pub deliveries: u64,
    /// Total payload bytes delivered into pipe receive buffers.
    pub bytes: u64,
    /// Refusals and timeouts returned to dialers, plus the first failure of each pipe.
    /// Cancelling a dial or using a revoked network does not count as a refusal.
    pub failures: u64,
    /// Total dials parked and chunks held by `Behavior::Blackhole` links.
    pub blackholes: u64,
}

/// Checkpoint snapshot of configured network topology, limits, and timeouts.
///
/// Captures administrative network configuration only (never live sockets, pipes, or in-flight
/// bytes) so recovering from a `Checkpoint` preserves reachability, partitions, and shaping.
#[derive(Debug)]
pub(crate) struct NetworkCheckpoint {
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
        connect_timeout: Option<Duration>,
        read_write_timeout: Option<Duration>,
    ) -> Self {
        Self {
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
    accept_waker: Readiness,
}

impl ListenerEntry {
    fn is_live(&self, id: u64) -> bool {
        self.id == id && !self.owner_revoked.is_set()
    }
}

impl Drop for ListenerEntry {
    fn drop(&mut self) {
        // The fabric releases bindings outside its lock. A crash must wake a pending
        // accept even if a dialer is still notifying the previous one.
        if let Some(waker) = self.accept_waker.notification() {
            waker.wake();
        }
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
    waker: Option<Waker>,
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
        if let Some(waker) = self.waker.take() {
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
    const fn blocked(self, pipe: &Pipe) -> bool {
        if pipe.failed {
            return false;
        }
        match self {
            Self::Recv(needed) => !pipe.no_more_arrivals() && pipe.recv_buf_len < needed,
            Self::Send(needed) => needed > (DEFAULT_BUFFER_SIZE - pipe.in_flight_bytes) as u128,
        }
    }
}

/// A later arrival or cut cannot undo a timeout observed at the deadline.
struct IoDeadlineWaiter {
    pipe_id: u64,
    target: IoWaitTarget,
    timed_out: bool,
}

/// A worker can pause in another socket's callback before dispatching a batch.
/// Keep one registration reachable until a notification actually runs.
///
/// ```text
///   worker releases partial data ----+
///                                    +--> take registered waker --> wake
///   last byte or deadline -----------+
/// ```
struct Readiness {
    slot: Option<Arc<Notification>>,
}

#[derive(Default)]
struct Notification {
    waker: Mutex<Option<Waker>>,
}

impl Readiness {
    fn replace(&mut self, waker: Waker) -> Option<Waker> {
        let slot = self.slot.get_or_insert_default();
        slot.waker.lock().replace(waker)
    }

    // Only the waiting operation can retire its registration. Peer closure
    // must leave it available to notifications the clock already collected.
    fn retire(&self) -> Option<Waker> {
        self.slot.as_ref()?.waker.lock().take()
    }

    fn notification(&self) -> Option<Waker> {
        let slot = self.slot.as_ref()?;
        slot.waker.lock().is_some().then(|| slot.clone().into())
    }
}

impl Wake for Notification {
    fn wake(self: Arc<Self>) {
        let pending = self.waker.lock().take();
        if let Some(waker) = pending {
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
    reservation: u64,
    from: IpAddr,
    to: IpAddr,
    /// Bytes accepted by Sink::send that have not yet been pulled into Stream's local buffer.
    in_flight_bytes: usize,
    /// Arrived chunks ready for Stream::recv without an intermediate flat copy.
    recv_buf: VecDeque<Bytes>,
    /// Total unread byte length currently stored in `recv_buf`.
    recv_buf_len: usize,
    /// Already-transmitted chunks intercepted at arrival while link behavior is `Blackhole`.
    held_arrivals: VecDeque<Bytes>,
    /// Unsent writes held while link behavior is `Behavior::Blackhole`.
    blackholed: VecDeque<Bytes>,
    sink_closed: bool,
    failed: bool,
    send_waker: Readiness,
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

    fn deliver(&mut self, bytes: Bytes, stats: &mut Statistics, wakers: &mut Vec<Waker>) {
        stats.deliveries += 1;
        stats.bytes += bytes.len() as u64;
        self.recv_buf_len += bytes.len();
        self.recv_buf.push_back(bytes);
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
    time: Arc<Mutex<SystemTime>>,
    rng: Arc<Mutex<BoxDynRng>>,
    auditor: Arc<Auditor>,
}

/// Mutable state shared across all hosts and `Oracle` handles in one runtime run.
struct FabricInner {
    /// Monotonic counter for listener, connection, pipe, and timer waiter IDs.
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
    /// Cumulative network activity counters.
    stats: Statistics,
}

impl Default for FabricInner {
    fn default() -> Self {
        Self {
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

            // A timer can still claim a wake queued behind another callback.
            while let Some(&(deadline, id)) = self.deadlines.first() {
                if deadline != at {
                    break;
                }
                self.deadlines.pop_first();
                if let Some(waiter) = self.io_deadlines.get_mut(&id) {
                    let Some(pipe) = self.pipes.get(&waiter.pipe_id) else {
                        continue;
                    };
                    waiter.timed_out = waiter.target.blocked(pipe);
                    let waker = match waiter.target {
                        IoWaitTarget::Recv(_) => pipe.recv_waker.notification(),
                        IoWaitTarget::Send(_) => pipe.send_waker.notification(),
                    };
                    if let Some(waker) = waker {
                        wakers.push(waker);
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
    ) -> DialOutcome {
        let (Some(forward), Some(reverse)) = (
            self.effective_link(local, remote.ip()),
            self.effective_link(remote.ip(), local),
        ) else {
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

    /// Record transitions into and out of a blackhole at the link change's timestamp.
    fn refresh_dials(&mut self, now: SystemTime, wakers: &mut Vec<Waker>) {
        let changes: Vec<_> = self
            .pending_dials
            .iter()
            .filter_map(|(&id, dial)| {
                let pending = match dial.outcome {
                    DialOutcome::Blackholed => None,
                    DialOutcome::Handshake(at) => Some(at),
                    _ => return None,
                };
                let next = self.handshake(now, dial.local_ip, dial.remote, pending);
                (next != dial.outcome).then_some((id, next))
            })
            .collect();

        // Reschedule the affected timers without waking unrelated dialers.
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

    /// Apply the effect of a behavior change to existing pipes and dials.
    /// A missing or failed link has no surviving work to resume.
    fn change_behavior(
        &mut self,
        pair: Option<(IpAddr, IpAddr)>,
        previous: Option<Link>,
        next: Option<Link>,
        now: SystemTime,
        wakers: &mut Vec<Waker>,
    ) {
        let Some(old) = previous else {
            return;
        };
        if old.behavior == Behavior::Fail || next.is_some_and(|l| l.behavior == old.behavior) {
            return;
        }

        // A live link either enters or leaves a blackhole. A cut also ends
        // pending dials, so it needs no further handshake processing.
        if let Some(link) = next.filter(|l| l.behavior != Behavior::Fail) {
            if link.behavior == Behavior::Deliver {
                self.resume_blackholed(pair, link, now, wakers);
            }
            self.refresh_dials(now, wakers);
        } else if let Some((src, dst)) = pair {
            self.cut_links_where(now, |_, from, to| from == src && to == dst, wakers);
        } else {
            self.cut_links_where(
                now,
                |links, from, to| !links.contains_key(&(from, to)),
                wakers,
            );
        }
    }

    /// Resume one explicit link, or all pipes governed by the default link.
    fn resume_blackholed(
        &mut self,
        pair: Option<(IpAddr, IpAddr)>,
        link: Link,
        now: SystemTime,
        wakers: &mut Vec<Waker>,
    ) {
        // Group held work once. Sample jitter in link order, then pipe order.
        let mut held = BTreeMap::<_, Vec<_>>::new();
        for (&id, pipe) in &self.pipes {
            if pipe.blackholed.is_empty() && pipe.held_arrivals.is_empty() {
                continue;
            }
            let key = (pipe.from, pipe.to);
            if pair.map_or_else(|| !self.links.contains_key(&key), |pair| pair == key) {
                held.entry(key).or_default().push(id);
            }
        }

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
                            latency: sample_latency(link, self.runtime.as_ref()),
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
}

impl Fabric {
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
            runtime: Some(FabricRuntime { time, rng, auditor }),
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
        }
    }

    /// The executor owns every wake due when the clock moves. A worker cannot
    /// take one and pause before notifying the task that lets the run proceed.
    ///
    /// ```text
    ///   lock -> choose time -> publish -> collect due wakes -> unlock -> wake
    /// ```
    pub(crate) fn advance_time(
        &self,
        advance: impl FnOnce(Option<SystemTime>) -> Result<SystemTime, &'static str>,
    ) -> Result<SystemTime, &'static str> {
        self.change(|inner, wakers| {
            let next = inner.next_event();
            let now = advance(next)?;
            if next.is_some_and(|at| at <= now) {
                inner.drive(now, wakers);
            }
            Ok(now)
        })
    }

    /// A wake can issue another command, so finish the change before notifying anyone.
    fn change<T>(&self, apply: impl FnOnce(&mut FabricInner, &mut Vec<Waker>) -> T) -> T {
        let mut wakers = Vec::new();
        let result = apply(&mut self.inner.lock(), &mut wakers);
        for waker in wakers {
            waker.wake();
        }
        result
    }

    /// Detach live sockets and return only the configuration needed for recovery.
    pub(crate) fn retire(&self) -> NetworkCheckpoint {
        // Old handles can read final statistics but can no longer reach the executor.
        let retired = {
            let mut inner = self.inner.lock();
            let retired = mem::take(&mut *inner);
            inner.stats = retired.stats;
            inner.stats.failures += retired.pipes.values().filter(|p| !p.failed).count() as u64;
            retired
        };

        // Listeners and wakers may reenter the fabric from their destructors.
        drop(retired.listeners);
        for pipe in retired.pipes.into_values() {
            if let Some(waker) = pipe.send_waker.notification() {
                waker.wake();
            }
            if let Some(waker) = pipe.recv_waker.notification() {
                waker.wake();
            }
        }
        for dial in retired.pending_dials.into_values() {
            if let Some(waker) = dial.waker {
                waker.wake();
            }
        }

        // Discard pending transfers and move the topology into the checkpoint.
        let bandwidth_caps = retired
            .scheduler
            .limits()
            .map(|(&ip, egress, ingress)| (ip, (egress, ingress)))
            .collect();
        NetworkCheckpoint {
            default_link: retired.default_link,
            links: retired.links,
            partitions: retired.partitions,
            offline: retired.offline,
            bandwidth_caps,
            connect_timeout: retired.connect_timeout,
            read_write_timeout: retired.read_write_timeout,
        }
    }

    /// Tears down listeners, pipes, pending dials, and ephemeral ports owned by any revoked
    /// incarnation on `ip`.
    pub(crate) fn revoke_host(&self, ip: IpAddr) {
        let mut wakers = Vec::new();
        let mut dropped_listeners = Vec::new();
        let mut dropped_pipes = Vec::new();
        {
            let mut inner = self.inner.lock();

            // A crash cuts both directions before discarding the host's receive buffers.
            let now = inner.now();
            inner.cut_links_where(now, |_, from, to| from == ip || to == ip, &mut wakers);

            // Listener destruction may wake acceptors, so detach under the fabric lock.
            dropped_listeners.extend(
                inner
                    .listeners
                    .extract_if(.., |addr, _| addr.ip() == ip)
                    .map(|(_, entry)| entry),
            );

            // The dialer can release its port before the listener drains its last bytes.
            // Find every surviving pipe by endpoint, including pipes already cut.
            dropped_pipes.extend(
                inner
                    .pipes
                    .extract_if(.., |_, p| p.from == ip || p.to == ip)
                    .map(|(_, p)| p),
            );
        }
        drop((dropped_listeners, dropped_pipes));
        for waker in wakers {
            waker.wake();
        }
    }
}

/// Controller for links, partitions, online status, and bandwidth caps in the deterministic network.
#[derive(Clone)]
pub struct Oracle {
    fabric: Arc<Fabric>,
}

impl Oracle {
    fn change<T>(
        &self,
        retired: T,
        apply: impl FnOnce(&mut FabricInner, SystemTime, &mut Vec<Waker>) -> T,
    ) -> T {
        self.fabric.change(|inner, wakers| {
            if inner.runtime.is_none() {
                return retired;
            }
            let now = inner.now();
            apply(inner, now, wakers)
        })
    }

    /// Sets the default link applied to IP pairs that have no explicit link configured.
    ///
    /// The runtime starts with `Some(Link::ZERO)` so unconfigured tests communicate with zero
    /// latency and unlimited bandwidth. Pass `None` to require explicit [`Self::add_link`] calls.
    pub fn set_default_link(&self, link: Option<Link>) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_set_default_link", |h| {
                h.update([u8::from(link.is_some())]);
                if let Some(l) = link {
                    h.update(l.latency.as_nanos().to_be_bytes());
                    h.update(l.jitter.as_nanos().to_be_bytes());
                    h.update([l.behavior as u8]);
                }
            });

            let previous = mem::replace(&mut inner.default_link, link);
            inner.change_behavior(None, previous, link, now, wakers);
        })
    }

    /// Adds a directed link from `src` to `dst`.
    ///
    /// Returns [`NetworkError::LinkExists`] if an explicit link already exists for `(src, dst)`.
    /// Returns `Ok(())` as a no-op after the run ends.
    pub fn add_link(&self, src: IpAddr, dst: IpAddr, link: Link) -> Result<(), NetworkError> {
        self.apply_link_change(src, dst, link, false)
    }

    /// Updates an existing directed link from `src` to `dst` in place.
    ///
    /// Preserves active connections and in-flight byte ordering when behavior remains
    /// [`Behavior::Deliver`], wakes held traffic when moving from [`Behavior::Blackhole`] to
    /// [`Behavior::Deliver`], and cuts active pipes on `(src, dst)` when set to [`Behavior::Fail`].
    /// Returns `Ok(())` as a no-op after the run ends.
    pub fn update_link(&self, src: IpAddr, dst: IpAddr, link: Link) -> Result<(), NetworkError> {
        self.apply_link_change(src, dst, link, true)
    }

    fn apply_link_change(
        &self,
        src: IpAddr,
        dst: IpAddr,
        link: Link,
        must_exist: bool,
    ) -> Result<(), NetworkError> {
        self.change(Ok(()), |inner, now, wakers| {
            let label: &'static [u8] = if must_exist {
                b"net_update_link"
            } else {
                b"net_add_link"
            };
            inner.audit(label, |h| {
                h.update(src.to_string().as_bytes());
                h.update(dst.to_string().as_bytes());
                h.update(link.latency.as_nanos().to_be_bytes());
                h.update(link.jitter.as_nanos().to_be_bytes());
                h.update([link.behavior as u8]);
            });

            let exists = inner.links.contains_key(&(src, dst));
            if must_exist && !exists {
                Err(NetworkError::LinkMissing)
            } else if !must_exist && exists {
                Err(NetworkError::LinkExists)
            } else {
                let previous = inner.links.insert((src, dst), link).or(inner.default_link);
                inner.change_behavior(Some((src, dst)), previous, Some(link), now, wakers);
                Ok(())
            }
        })
    }

    /// Removes the directed link from `src` to `dst`, settling events due by `now` first,
    /// cutting active pipes on `(src, dst)`, and discarding undelivered in-flight bytes.
    /// Returns `Ok(())` as a no-op after the run ends.
    pub fn remove_link(&self, src: IpAddr, dst: IpAddr) -> Result<(), NetworkError> {
        self.change(Ok(()), |inner, now, wakers| {
            inner.audit(b"net_remove_link", |h| {
                h.update(src.to_string().as_bytes());
                h.update(dst.to_string().as_bytes());
            });
            let pair = (src, dst);
            let previous = inner.links.remove(&pair).ok_or(NetworkError::LinkMissing)?;
            inner.change_behavior(Some(pair), Some(previous), None, now, wakers);
            Ok(())
        })
    }

    /// Partitions `a` and `b` bidirectionally without removing their configured links.
    pub fn partition(&self, a: IpAddr, b: IpAddr) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_partition", |h| {
                h.update(a.to_string().as_bytes());
                h.update(b.to_string().as_bytes());
            });
            inner.partitions.insert((a, b));
            inner.partitions.insert((b, a));
            inner.cut_links_where(
                now,
                |_, from, to| (from == a && to == b) || (from == b && to == a),
                wakers,
            );
        })
    }

    /// Heals a bidirectional partition between `a` and `b`.
    pub fn heal(&self, a: IpAddr, b: IpAddr) {
        self.change((), |inner, _, _| {
            inner.audit(b"net_heal", |h| {
                h.update(a.to_string().as_bytes());
                h.update(b.to_string().as_bytes());
            });
            inner.partitions.remove(&(a, b));
            inner.partitions.remove(&(b, a));
        })
    }

    /// Sets whether `ip` is reachable on the network. Going offline cuts active pipes and
    /// refuses new dials to or from `ip` while keeping bound listeners intact so going back
    /// online restores reachability without restarting the host.
    pub fn set_online(&self, ip: IpAddr, online: bool) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_set_online", |h| {
                h.update(ip.to_string().as_bytes());
                h.update([u8::from(online)]);
            });
            if online {
                inner.offline.remove(&ip);
            } else {
                inner.offline.insert(ip);
                inner.cut_links_where(now, |_, from, to| from == ip || to == ip, wakers);
            }
        })
    }

    /// Configures max-min fair egress and ingress bandwidth caps (bytes/sec) for `ip`.
    ///
    /// Pass `None` to remove a cap. Already-due transfers settle at their own timestamps first.
    pub fn limit_bandwidth(&self, ip: IpAddr, egress: Option<usize>, ingress: Option<usize>) {
        self.change((), |inner, now, wakers| {
            inner.audit(b"net_limit_bandwidth", |h| {
                h.update(ip.to_string().as_bytes());
                h.update([u8::from(egress.is_some())]);
                if let Some(e) = egress {
                    h.update(e.to_be_bytes());
                }
                h.update([u8::from(ingress.is_some())]);
                if let Some(i) = ingress {
                    h.update(i.to_be_bytes());
                }
            });
            inner.scheduler.limit(now, &ip, egress, ingress);
            inner.drive(now, wakers);
        })
    }

    /// Returns a snapshot of cumulative fabric statistics.
    pub fn statistics(&self) -> Statistics {
        self.fabric.inner.lock().stats
    }
}

/// Only the dialer's two halves share this lease. A terminal pair frees the port sooner.
struct PortLease {
    fabric: Arc<Fabric>,
    id: u64,
}

impl Drop for PortLease {
    fn drop(&mut self) {
        self.fabric.inner.lock().release_reservation(self.id);
    }
}

/// Disarms an I/O deadline on completion or cancellation.
struct DeadlineGuard<'a> {
    fabric: &'a Fabric,
    armed: Option<(SystemTime, u64)>,
}

impl<'a> DeadlineGuard<'a> {
    // Start the timer before copying or waking can release control. Only the
    // caller can consume its half's bytes or credit, so a ready call needs no timer.
    fn start(fabric: &'a Fabric, pipe_id: u64, target: IoWaitTarget) -> Self {
        let mut inner = fabric.inner.lock();
        let armed = if let Some(timeout) = inner.read_write_timeout
            && inner
                .pipes
                .get(&pipe_id)
                .is_some_and(|pipe| target.blocked(pipe))
        {
            // At the clock limit an already blocked call expires at admission.
            let now = inner.now();
            let deadline = now.saturating_add_ext(timeout);
            let id = inner.next_id();
            if deadline > now {
                inner.deadlines.insert((deadline, id));
            }
            inner.io_deadlines.insert(
                id,
                IoDeadlineWaiter {
                    pipe_id,
                    target,
                    timed_out: deadline <= now,
                },
            );
            Some((deadline, id))
        } else {
            None
        };
        Self { fabric, armed }
    }

    // Publish the remainder in the same critical section as the pipe credit change.
    fn update(&self, inner: &mut FabricInner, target: IoWaitTarget) {
        if let Some((_, id)) = self.armed {
            inner
                .io_deadlines
                .get_mut(&id)
                .expect("a live operation owns its timer")
                .target = target;
        }
    }

    fn is_timed_out(&self, inner: &FabricInner) -> bool {
        self.armed
            .is_some_and(|(_, id)| inner.io_deadlines.get(&id).is_some_and(|w| w.timed_out))
    }
}

impl Drop for DeadlineGuard<'_> {
    fn drop(&mut self) {
        if let Some((ts, id)) = self.armed.take() {
            let mut inner = self.fabric.inner.lock();
            inner.deadlines.remove(&(ts, id));
            inner.io_deadlines.remove(&id);
        }
    }
}

/// Ensures a pending dial cleans up its timer and waker slot if completed or cancelled, dropping
/// any stored waker strictly outside the fabric mutex.
struct DialWaiterGuard<'a> {
    fabric: &'a Fabric,
    waiter_id: Option<u64>,
}

impl Drop for DialWaiterGuard<'_> {
    fn drop(&mut self) {
        let Some(id) = self.waiter_id else { return };
        let removed = {
            let mut inner = self.fabric.inner.lock();
            let removed = inner.pending_dials.remove(&id);
            if let Some(at) = removed.as_ref().and_then(PendingDial::timer) {
                inner.deadlines.remove(&(at, id));
            }
            removed
        };
        drop(removed);
    }
}

/// The send future owns the writer until it succeeds. Dropping the future
/// closes that direction and releases its waiter even if the caller keeps the sink.
pub struct Sink(Option<Writer>);

struct Writer {
    fabric: Arc<Fabric>,
    pipe_id: u64,
    owner_revoked: Arc<Revocation>,
    _lease: Option<Arc<PortLease>>,
}

impl Drop for Writer {
    fn drop(&mut self) {
        // The reader sees EOF after the last outstanding byte.
        let (retired, reader) = {
            let mut inner = self.fabric.inner.lock();
            let Some(pipe) = inner.pipes.get_mut(&self.pipe_id) else {
                return;
            };
            pipe.sink_closed = true;
            let reader = if pipe.no_more_arrivals() {
                pipe.recv_waker.notification()
            } else {
                None
            };
            (pipe.send_waker.retire(), reader)
        };

        // Notify the reader before the canceled writer's destructor can block.
        if let Some(waker) = reader {
            waker.wake();
        }
        drop(retired);
    }
}

impl crate::Sink for Sink {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), Error> {
        let writer = self.0.take().ok_or(Error::Closed)?;
        writer.send(bufs.into()).await?;
        self.0 = Some(writer);
        Ok(())
    }
}

impl Writer {
    async fn send(&self, mut remaining: IoBufs) -> Result<(), Error> {
        if self.owner_revoked.is_set() {
            return Err(Error::SendFailed);
        }

        // Recheck after the last buffer owner drops, even for an empty write.
        if !remaining.has_remaining() {
            drop(remaining);
            let inner = self.fabric.inner.lock();
            if self.owner_revoked.is_set()
                || inner.pipes.get(&self.pipe_id).is_none_or(|p| p.failed)
            {
                return Err(Error::SendFailed);
            }
            return Ok(());
        }

        // Sum once, including repeated references to the same bytes. The total
        // can exceed usize even though each individual buffer fits.
        let mut unsent: u128 = remaining.iter().map(|buf| buf.len() as u128).sum();
        let deadline = DeadlineGuard::start(&self.fabric, self.pipe_id, IoWaitTarget::Send(unsent));
        let mut staged = Bytes::new();
        while unsent != 0 {
            // Stage only the available credit, or one window when blocked. Advancing
            // the caller's buffers can run a destructor that reenters the fabric.
            if staged.is_empty() {
                let avail = {
                    let inner = self.fabric.inner.lock();
                    if deadline.is_timed_out(&inner) {
                        return Err(Error::Timeout);
                    }
                    let pipe = inner
                        .pipes
                        .get(&self.pipe_id)
                        .filter(|p| !p.failed)
                        .ok_or(Error::SendFailed)?;
                    let free = DEFAULT_BUFFER_SIZE - pipe.in_flight_bytes;
                    if free > 0 { free } else { DEFAULT_BUFFER_SIZE }
                };
                let copy_len = unsent.min(avail as u128) as usize;
                let mut owned = BytesMut::with_capacity(copy_len);
                let mut left = copy_len;
                while left > 0 {
                    let slice = remaining.chunk();
                    let n = left.min(slice.len());
                    owned.put_slice(&slice[..n]);
                    remaining.advance(n);
                    left -= n;
                }
                staged = owned.freeze();
            }

            // Credit can change during the copy. Debit only the bytes the pipe accepts.
            poll_fn(|cx| {
                let cx_waker = cx.waker().clone();
                let mut wakers = Vec::new();
                let mut retired = None;
                let poll = {
                    let mut inner = self.fabric.inner.lock();
                    if self.owner_revoked.is_set() {
                        Poll::Ready(Err(Error::SendFailed))
                    } else {
                        match inner.pipes.get(&self.pipe_id) {
                            _ if deadline.is_timed_out(&inner) => Poll::Ready(Err(Error::Timeout)),
                            None => Poll::Ready(Err(Error::SendFailed)),
                            Some(pipe) if pipe.failed => Poll::Ready(Err(Error::SendFailed)),
                            Some(pipe) => {
                                let from = pipe.from;
                                let to = pipe.to;
                                let in_flight = pipe.in_flight_bytes;
                                let link = inner.effective_link(from, to).expect(
                                    "live pipe must have an active Deliver or Blackhole link",
                                );
                                debug_assert_ne!(link.behavior, Behavior::Fail);

                                // A full window needs a pull, a cut or the call deadline to wake it.
                                if in_flight >= DEFAULT_BUFFER_SIZE {
                                    let pipe = inner.pipes.get_mut(&self.pipe_id).unwrap();
                                    retired = pipe.send_waker.replace(cx_waker);
                                    Poll::Pending
                                } else {
                                    retired = pipe.send_waker.retire();
                                    let take_len =
                                        staged.len().min(DEFAULT_BUFFER_SIZE - in_flight);
                                    let chunk_bytes = staged.split_to(take_len);
                                    inner.pipes.get_mut(&self.pipe_id).unwrap().in_flight_bytes +=
                                        take_len;
                                    unsent -= take_len as u128;
                                    if unsent != 0 {
                                        deadline.update(&mut inner, IoWaitTarget::Send(unsent));
                                    }
                                    if link.behavior == Behavior::Blackhole {
                                        inner.stats.blackholes += 1;
                                        inner
                                            .pipes
                                            .get_mut(&self.pipe_id)
                                            .unwrap()
                                            .blackholed
                                            .push_back(chunk_bytes);
                                    } else {
                                        let now = inner.now();
                                        let latency = sample_latency(link, inner.runtime.as_ref());
                                        let _ = inner.scheduler.enqueue(
                                            now,
                                            from,
                                            to,
                                            Item {
                                                tag: self.pipe_id,
                                                payload: chunk_bytes,
                                                latency,
                                                delivery: Delivery::Deliver,
                                                priority: Priority::Low,
                                            },
                                        );
                                        inner.drive(now, &mut wakers);
                                    }
                                    Poll::Ready(Ok(()))
                                }
                            }
                        }
                    }
                };
                for waker in wakers {
                    waker.wake();
                }
                drop(retired);
                poll
            })
            .await?;
        }
        Ok(())
    }
}

/// A pending read owns the reader. Only a successful read returns it to the stream.
pub struct Stream(Option<Reader>);

struct Reader {
    fabric: Arc<Fabric>,
    pipe_id: u64,
    buffer: BytesMut,
    owner_revoked: Arc<Revocation>,
    _lease: Option<Arc<PortLease>>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut wakers = Vec::new();
        let pipe = {
            // Once the reader is gone the pipe can never make progress.
            let mut inner = self.fabric.inner.lock();
            let pipe = inner.pipes.remove(&self.pipe_id);

            // A cut already released its direction and discarded its scheduled work.
            if let Some(pipe) = &pipe
                && !pipe.failed
            {
                let now = inner.now();
                inner.end_direction(pipe.reservation);
                inner
                    .scheduler
                    .cancel(now, &pipe.from, &pipe.to, self.pipe_id);
                if let Some(waker) = pipe.send_waker.notification() {
                    wakers.push(waker);
                }
                inner.drive(now, &mut wakers);
            }
            pipe
        };

        // Disarm the canceled read, but notify the writer before running
        // the retired waker's destructor. Both callbacks can use the network.
        let retired = pipe.and_then(|pipe| pipe.recv_waker.retire());
        for waker in wakers {
            waker.wake();
        }
        drop(retired);
    }
}

impl crate::Stream for Stream {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, Error> {
        let mut reader = self.0.take().ok_or(Error::Closed)?;
        let data = reader.recv(len).await?;
        self.0 = Some(reader);
        Ok(data)
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        let Some(reader) = &self.0 else {
            return &[];
        };
        if reader.owner_revoked.is_set() {
            return &[];
        }
        &reader.buffer[..max_len.min(reader.buffer.len())]
    }
}

impl Reader {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, Error> {
        let deadline = DeadlineGuard::start(
            &self.fabric,
            self.pipe_id,
            IoWaitTarget::Recv(len.saturating_sub(self.buffer.len())),
        );

        poll_fn(|cx| {
            let cx_waker = cx.waker().clone();
            let mut writer = None;
            let mut retired = None;
            let poll = {
                let mut inner = self.fabric.inner.lock();
                // A later delivery cannot undo an expired deadline.
                if self.owner_revoked.is_set() {
                    Poll::Ready(Err(Error::RecvFailed))
                } else if deadline.is_timed_out(&inner) {
                    Poll::Ready(Err(Error::Timeout))
                } else if let Some(pipe) = inner.pipes.get_mut(&self.pipe_id) {
                    // Pull arrived bytes into the local read buffer and release sender backpressure
                    let target = len.max(DEFAULT_BUFFER_SIZE);
                    let mut need = target.saturating_sub(self.buffer.len());
                    let mut pulled_total = 0usize;
                    while need > 0 {
                        let Some(front) = pipe.recv_buf.front_mut() else {
                            break;
                        };
                        if front.len() <= need {
                            let chunk = pipe.recv_buf.pop_front().unwrap();
                            let n = chunk.len();
                            self.buffer.extend_from_slice(&chunk);
                            pipe.recv_buf_len -= n;
                            need -= n;
                            pulled_total += n;
                        } else {
                            let part = front.split_to(need);
                            self.buffer.extend_from_slice(&part);
                            pipe.recv_buf_len -= need;
                            pulled_total += need;
                            need = 0;
                        }
                    }
                    if pulled_total > 0 {
                        pipe.in_flight_bytes -= pulled_total;
                        writer = pipe.send_waker.notification();
                    }

                    // Return exact requested length, report failure/EOF/timeout, or park
                    if self.buffer.len() >= len {
                        retired = pipe.recv_waker.retire();
                        let data = self.buffer.split_to(len).freeze();
                        Poll::Ready(Ok(IoBufs::from(data)))
                    } else if pipe.failed || pipe.no_more_arrivals() {
                        Poll::Ready(Err(Error::RecvFailed))
                    } else {
                        retired = pipe.recv_waker.replace(cx_waker);
                        if pulled_total > 0 {
                            deadline
                                .update(&mut inner, IoWaitTarget::Recv(len - self.buffer.len()));
                        }
                        Poll::Pending
                    }
                } else if self.buffer.len() >= len {
                    let data = self.buffer.split_to(len).freeze();
                    Poll::Ready(Ok(IoBufs::from(data)))
                } else {
                    Poll::Ready(Err(Error::RecvFailed))
                }
            };
            if let Some(waker) = writer {
                waker.wake();
            }
            drop(retired);
            poll
        })
        .await
    }
}

/// Implementation of [crate::Listener] for a deterministic [Network].
pub struct Listener {
    fabric: Arc<Fabric>,
    id: u64,
    address: SocketAddr,
}

impl Drop for Listener {
    fn drop(&mut self) {
        let removed = {
            let mut inner = self.fabric.inner.lock();
            if inner
                .listeners
                .get(&self.address)
                .is_some_and(|entry| entry.id == self.id)
            {
                inner.listeners.remove(&self.address)
            } else {
                None
            }
        };
        drop(removed);
    }
}

impl crate::Listener for Listener {
    type Sink = Sink;
    type Stream = Stream;

    async fn accept(&mut self) -> Result<(SocketAddr, Self::Sink, Self::Stream), Error> {
        poll_fn(|cx| {
            let waker = cx.waker().clone();
            let (poll, retired) = {
                let mut inner = self.fabric.inner.lock();
                let Some(entry) = inner
                    .listeners
                    .get_mut(&self.address)
                    .filter(|entry| entry.is_live(self.id))
                else {
                    return Poll::Ready(Err(Error::ReadFailed));
                };

                // Accept or register for the next dial before the binding can be removed.
                match entry.incoming.pop_front() {
                    Some(peer) => (Poll::Ready(Ok(peer)), entry.accept_waker.retire()),
                    None => (Poll::Pending, entry.accept_waker.replace(waker)),
                }
            };

            // Replacing a waker can release a callback that uses this network.
            drop(retired);
            poll
        })
        .await
    }

    fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        Ok(self.address)
    }
}

/// Deterministic implementation of [crate::Network].
///
/// Supports multi-headed per-IP hosts, reusable ephemeral ports, unidirectional links with
/// latency/jitter/blackhole/failure behavior, handshake RTT, configurable connect and read/write
/// timeouts, partitions, online status, and max-min fair bandwidth caps.
#[derive(Clone)]
pub struct Network {
    fabric: Arc<Fabric>,
    ip: IpAddr,
    revoked: Arc<Revocation>,
    /// Single-host simulations may bind multiple local addresses.
    single: bool,
}

impl Default for Network {
    fn default() -> Self {
        Self::new(
            Arc::new(Fabric::default()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Arc::new(Revocation::default()),
            true,
        )
    }
}

impl Network {
    pub(crate) const fn new(
        fabric: Arc<Fabric>,
        ip: IpAddr,
        revoked: Arc<Revocation>,
        single: bool,
    ) -> Self {
        Self {
            fabric,
            ip,
            revoked,
            single,
        }
    }

    fn is_active(&self) -> bool {
        !self.revoked.is_set()
    }

    fn resolve_bind_ip(&self, requested: IpAddr) -> Result<IpAddr, Error> {
        if self.single {
            Ok(requested)
        } else if requested == self.ip
            || (requested.is_unspecified() && requested.is_ipv4() == self.ip.is_ipv4())
        {
            Ok(self.ip)
        } else {
            Err(Error::BindFailed)
        }
    }

    /// Establishes both directional pipes and connection leases for a ready dial attempt.
    fn establish_connection(
        &self,
        inner: &mut FabricInner,
        socket: SocketAddr,
        listener_id: u64,
    ) -> Result<(Sink, Stream, Option<Waker>), Error> {
        let local_ip = self.ip;
        let remote_ip = socket.ip();
        let Some(listener) = inner
            .listeners
            .get(&socket)
            .filter(|entry| entry.is_live(listener_id))
        else {
            inner.stats.failures += 1;
            return Err(Error::ConnectionFailed);
        };
        let listener_revoked = listener.owner_revoked.clone();
        let port = match inner.allocate_ephemeral_port(local_ip, socket) {
            Ok(port) => port,
            Err(err) => {
                inner.stats.failures += 1;
                return Err(err);
            }
        };
        // Only this reservation can return the port, even if old halves outlive a restart.
        let id = inner.next_id();
        let d2l_pipe = inner.next_id();
        let l2d_pipe = inner.next_id();
        inner
            .pipes
            .insert(d2l_pipe, Pipe::new(id, local_ip, remote_ip));
        inner
            .pipes
            .insert(l2d_pipe, Pipe::new(id, remote_ip, local_ip));
        inner.reservations.insert(
            id,
            Reservation {
                local_ip,
                remote: socket,
                port,
                live_pipes: 2,
            },
        );

        // A listener may continue to drain bytes after both dialer halves have gone.
        let lease = Arc::new(PortLease {
            fabric: self.fabric.clone(),
            id,
        });
        let listener_sink = Sink(Some(Writer {
            fabric: self.fabric.clone(),
            pipe_id: l2d_pipe,
            owner_revoked: listener_revoked.clone(),
            _lease: None,
        }));
        let listener_stream = Stream(Some(Reader {
            fabric: self.fabric.clone(),
            pipe_id: d2l_pipe,
            buffer: BytesMut::new(),
            owner_revoked: listener_revoked,
            _lease: None,
        }));
        let dialer_sink = Sink(Some(Writer {
            fabric: self.fabric.clone(),
            pipe_id: d2l_pipe,
            owner_revoked: self.revoked.clone(),
            _lease: Some(lease.clone()),
        }));
        let dialer_stream = Stream(Some(Reader {
            fabric: self.fabric.clone(),
            pipe_id: l2d_pipe,
            buffer: BytesMut::new(),
            owner_revoked: self.revoked.clone(),
            _lease: Some(lease),
        }));

        // Publish the connection before unlocking. The dialer keeps a notification
        // without retaining the binding that owns the next accept.
        let listener = inner.listeners.get_mut(&socket).expect("validated binding");
        listener.incoming.push_back((
            SocketAddr::new(local_ip, port),
            listener_sink,
            listener_stream,
        ));
        Ok((
            dialer_sink,
            dialer_stream,
            listener.accept_waker.notification(),
        ))
    }
}

impl crate::Network for Network {
    type Listener = Listener;

    async fn bind(&self, socket: SocketAddr) -> Result<Self::Listener, Error> {
        let bind_ip = self.resolve_bind_ip(socket.ip())?;

        // Reserve the ephemeral range for dialers on the local dialing IP
        if bind_ip == self.ip && EPHEMERAL_PORT_RANGE.contains(&socket.port()) {
            return Err(Error::BindFailed);
        }

        let mut address = socket;
        address.set_ip(bind_ip);

        self.fabric.change(|inner, _| {
            // Allocate a port for `:0` and reject address collisions.
            if !self.is_active() {
                return Err(Error::BindFailed);
            }
            let port = if socket.port() == 0 {
                inner.allocate_bind_port(address)?
            } else {
                socket.port()
            };
            address.set_port(port);
            if inner.listeners.contains_key(&address) {
                return Err(Error::BindFailed);
            }

            // Identify this binding independently of later uses of the same address.
            let id = inner.next_id();
            inner.listeners.insert(
                address,
                ListenerEntry {
                    id,
                    owner_revoked: self.revoked.clone(),
                    incoming: VecDeque::new(),
                    accept_waker: Readiness { slot: None },
                },
            );
            Ok(Listener {
                fabric: self.fabric.clone(),
                id,
                address,
            })
        })
    }

    async fn dial(&self, socket: SocketAddr) -> Result<(Sink, Stream), Error> {
        let mut guard = DialWaiterGuard {
            fabric: &self.fabric,
            waiter_id: None,
        };

        poll_fn(|cx| {
            if !self.is_active() {
                return Poll::Ready(Err(Error::ConnectionFailed));
            }
            let cx_waker = cx.waker().clone();
            let mut retired = None;
            let poll = 'lock: {
                let mut inner = self.fabric.inner.lock();
                if !self.is_active() {
                    break 'lock Poll::Ready(Err(Error::ConnectionFailed));
                }

                // The first poll starts the dial. Later polls reuse its recorded state.
                let now = inner.now();
                let outcome = guard.waiter_id.map_or_else(
                    || inner.handshake(now, self.ip, socket, None),
                    |id| inner.pending_dials[&id].outcome,
                );
                match outcome {
                    DialOutcome::Ready(listener_id) => {
                        Poll::Ready(self.establish_connection(&mut inner, socket, listener_id))
                    }
                    DialOutcome::Failed | DialOutcome::TimedOut => {
                        inner.stats.failures += 1;
                        let err = if outcome == DialOutcome::TimedOut {
                            Error::Timeout
                        } else {
                            Error::ConnectionFailed
                        };
                        Poll::Ready(Err(err))
                    }
                    DialOutcome::Handshake(_) | DialOutcome::Blackholed => {
                        // Repeated polls only replace the waker. A link change or timer owns progress.
                        if let Some(id) = guard.waiter_id {
                            let dial = inner.pending_dials.get_mut(&id).unwrap();
                            retired = dial.waker.replace(cx_waker);
                        } else {
                            // A handshake that can finish now has already won the tie.
                            let deadline = inner.connect_deadline(now);
                            if deadline.is_some_and(|at| at <= now) {
                                inner.stats.failures += 1;
                                break 'lock Poll::Ready(Err(Error::Timeout));
                            }
                            if outcome == DialOutcome::Blackholed {
                                inner.stats.blackholes += 1;
                            }
                            let id = inner.next_id();
                            let dial = PendingDial {
                                local_ip: self.ip,
                                remote: socket,
                                outcome,
                                deadline,
                                waker: Some(cx_waker),
                            };
                            if let Some(at) = dial.timer() {
                                inner.deadlines.insert((at, id));
                            }
                            inner.pending_dials.insert(id, dial);
                            guard.waiter_id = Some(id);
                        }
                        Poll::Pending
                    }
                }
            };

            // Waking the listener and dropping the old dial waker can reenter the fabric.
            drop(retired);
            poll.map_ok(|(sink, stream, accept)| {
                if let Some(waker) = accept {
                    waker.wake();
                }
                (sink, stream)
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::{Behavior, Link, NetworkError, Oracle, Revocation};
    use crate::{
        Clock, Error, IoBuf, Listener as _, Network as _, Runner, Sink as _, Spawner, Stream as _,
        Supervisor as _,
        deterministic::{Config as DeterministicConfig, Runner as DeterministicRunner},
        network::{deterministic as DeterministicNetwork, tests},
    };
    use bytes::Bytes;
    use commonware_macros::test_group;
    use commonware_utils::{NZDuration, SystemTimeExt as _};
    use futures::{
        FutureExt as _,
        future::join,
        task::{ArcWake, waker},
    };
    use rand::Rng as _;
    use rstest::rstest;
    use std::{
        collections::HashSet,
        future::{Future as _, poll_fn},
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Context as TaskContext,
        time::{Duration, SystemTime},
    };

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_trait<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner + Clock,
    {
        runner.start(|context| async move {
            tests::test_network_trait(context, DeterministicNetwork::Network::default).await;
        });
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    #[test_group("slow")]
    fn test_stress_trait<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner + Clock,
    {
        runner.start(|context| async move {
            tests::stress_test_network_trait(context, DeterministicNetwork::Network::default).await;
        });
    }

    #[test]
    fn issue_6082_regression_ephemeral_ports_reused_after_close() {
        let runner = DeterministicRunner::default();
        runner.start(|_| async move {
            let network = DeterministicNetwork::Network::default();
            let mut listener = network
                .bind(SocketAddr::from(([127, 0, 0, 1], 8080)))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();

            // Hold one live connection so its port must never be reallocated across wrap-around.
            let pinned_client = network.dial(addr).await.unwrap();
            let (pinned_peer, pinned_l_sink, pinned_l_stream) = listener.accept().await.unwrap();
            let pinned_port = pinned_peer.port();
            assert!(super::EPHEMERAL_PORT_RANGE.contains(&pinned_port));

            let span =
                (super::EPHEMERAL_PORT_RANGE.end - super::EPHEMERAL_PORT_RANGE.start) as usize;
            let mut seen = HashSet::with_capacity(span);
            let mut reused = 0usize;
            for _ in 0..(span + 100) {
                let (sink, stream) = network.dial(addr).await.unwrap();
                let (peer, l_sink, l_stream) = listener.accept().await.unwrap();
                let port = peer.port();
                assert!(super::EPHEMERAL_PORT_RANGE.contains(&port));
                assert_ne!(port, pinned_port);
                if !seen.insert(port) {
                    reused += 1;
                }
                drop((sink, stream, l_sink, l_stream));
            }
            assert_eq!(seen.len(), span - 1);
            assert!(reused >= 100);
            drop((pinned_client, pinned_l_sink, pinned_l_stream));
        });
    }

    #[test]
    fn test_port_zero_binds_distinct_ports_and_rebinds_after_drop() {
        let runner = DeterministicRunner::default();
        runner.start(|_| async move {
            let network = DeterministicNetwork::Network::default();
            let l1 = network
                .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .unwrap();
            let l2 = network
                .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .unwrap();
            let a1 = l1.local_addr().unwrap();
            let a2 = l2.local_addr().unwrap();
            assert_ne!(a1.port(), 0);
            assert_ne!(a2.port(), 0);
            assert_ne!(a1.port(), a2.port());

            drop(l1);
            let l1_rebound = network.bind(a1).await.unwrap();
            assert_eq!(l1_rebound.local_addr().unwrap(), a1);
        });
    }

    #[test]
    fn test_ipv6_scope_id_preserved_on_bind_and_dial() {
        let runner = DeterministicRunner::default();
        runner.start(|_| async move {
            let network = DeterministicNetwork::Network::default();
            let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
            let s2 = SocketAddr::V6(SocketAddrV6::new(ip, 8000, 0, 2));
            let s3 = SocketAddr::V6(SocketAddrV6::new(ip, 8000, 0, 3));

            let mut l2 = network.bind(s2).await.unwrap();
            let _l3 = network.bind(s3).await.unwrap();
            assert_eq!(l2.local_addr().unwrap(), s2);

            let (mut c_sink, _c_stream) = network.dial(s2).await.unwrap();
            let (_, _s_sink, mut s_stream) = l2.accept().await.unwrap();
            c_sink.send(IoBuf::from(b"ok")).await.unwrap();
            assert_eq!(s_stream.recv(2).await.unwrap().coalesce(), b"ok");
        });
    }

    #[test]
    fn test_host_ip_isolation_revocation_and_port_release() {
        let runner = DeterministicRunner::default();
        runner.start(|_| async move {
            let fabric = Arc::new(DeterministicNetwork::Fabric::default());
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
            let ip_v6 = IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1));
            let rev_a1 = Arc::new(Revocation::default());
            let rev_b = Arc::new(Revocation::default());
            let rev_v6 = Arc::new(Revocation::default());
            let host_a =
                DeterministicNetwork::Network::new(fabric.clone(), ip_a, rev_a1.clone(), false);
            let host_b = DeterministicNetwork::Network::new(fabric.clone(), ip_b, rev_b, false);
            let host_v6 = DeterministicNetwork::Network::new(fabric.clone(), ip_v6, rev_v6, false);

            assert!(matches!(
                host_a.bind(SocketAddr::new(ip_b, 9000)).await,
                Err(Error::BindFailed)
            ));
            assert!(matches!(
                host_a
                    .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9000))
                    .await,
                Err(Error::BindFailed)
            ));

            let mut listener_a = host_a
                .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9000))
                .await
                .unwrap();
            assert_eq!(
                listener_a.local_addr().unwrap(),
                SocketAddr::new(ip_a, 9000)
            );
            let listener_v6 = host_v6
                .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9000))
                .await
                .unwrap();
            assert_eq!(
                listener_v6.local_addr().unwrap(),
                SocketAddr::new(ip_v6, 9000)
            );

            let (mut b_sink, mut b_stream) =
                host_b.dial(SocketAddr::new(ip_a, 9000)).await.unwrap();
            let (peer_addr, mut a_sink, mut a_stream) = listener_a.accept().await.unwrap();
            assert_eq!(peer_addr.ip(), ip_b);

            b_sink.send(IoBuf::from(b"hi")).await.unwrap();
            assert_eq!(a_stream.recv(1).await.unwrap().coalesce(), b"h");
            assert_eq!(a_stream.peek(1), b"i");
            let _queued = host_b.dial(SocketAddr::new(ip_a, 9000)).await.unwrap();
            assert!(!fabric.inner.lock().ephemeral_in_use.is_empty());

            rev_a1.set(&Default::default());
            fabric.revoke_host(ip_a);
            assert!(fabric.inner.lock().ephemeral_in_use.is_empty());
            assert!(matches!(listener_a.accept().await, Err(Error::ReadFailed)));
            assert!(a_stream.peek(1).is_empty());
            assert!(matches!(a_stream.recv(1).await, Err(Error::RecvFailed)));
            assert!(matches!(
                b_sink.send(IoBuf::from(b"x")).await,
                Err(Error::SendFailed)
            ));
            assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));
            assert!(matches!(
                a_sink.send(IoBuf::from(b"x")).await,
                Err(Error::SendFailed)
            ));
            assert!(matches!(
                host_b.dial(SocketAddr::new(ip_a, 9000)).await,
                Err(Error::ConnectionFailed)
            ));
            assert!(matches!(
                host_a.bind(SocketAddr::new(ip_a, 7000)).await,
                Err(Error::BindFailed)
            ));
            assert!(matches!(
                host_a.dial(SocketAddr::new(ip_b, 9000)).await,
                Err(Error::ConnectionFailed)
            ));
        });
    }

    #[test]
    fn test_simulated_pipelined_latency_and_bandwidth() {
        DeterministicRunner::seeded(11).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();

            let oracle = context.network();
            oracle.set_default_link(None);
            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8000)).await.unwrap();
            assert!(matches!(
                c_a.dial(SocketAddr::new(ip_b, 8000)).await,
                Err(Error::ConnectionFailed)
            ));

            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(100)))
                .unwrap();
            assert_eq!(
                oracle.add_link(ip_a, ip_b, Link::ZERO),
                Err(NetworkError::LinkExists)
            );
            oracle
                .add_link(ip_b, ip_a, Link::new(Duration::from_millis(50)))
                .unwrap();
            oracle.limit_bandwidth(ip_a, Some(1000), None);

            let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8000)).await.unwrap();
            let (_, _, mut b_stream) = listener.accept().await.unwrap();

            let t0 = context.current();
            a_sink.send(IoBuf::from(vec![1u8; 500])).await.unwrap();
            a_sink.send(IoBuf::from(vec![2u8; 500])).await.unwrap();
            assert_eq!(context.current(), t0);

            let first = b_stream.recv(500).await.unwrap();
            assert_eq!(first.coalesce().as_ref(), vec![1u8; 500].as_slice());
            assert_eq!(
                context.current().duration_since(t0).unwrap(),
                Duration::from_millis(600)
            );

            let second = b_stream.recv(500).await.unwrap();
            assert_eq!(second.coalesce().as_ref(), vec![2u8; 500].as_slice());
            assert_eq!(
                context.current().duration_since(t0).unwrap(),
                Duration::from_millis(1100)
            );
        });
    }

    #[test]
    fn test_simulated_update_remove_partition_blackhole_and_clean_eof() {
        DeterministicRunner::seeded(22).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            oracle.set_default_link(None);
            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(100)))
                .unwrap();
            oracle
                .add_link(ip_b, ip_a, Link::new(Duration::from_millis(100)))
                .unwrap();

            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8001)).await.unwrap();
            let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8001)).await.unwrap();
            let (_, _, mut b_stream) = listener.accept().await.unwrap();

            // Clean Sink::drop lets already-sent bytes finish traversing latency before EOF.
            a_sink.send(IoBuf::from(b"tail")).await.unwrap();
            drop(a_sink);
            assert_eq!(b_stream.recv(4).await.unwrap().coalesce(), b"tail");
            assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));

            // Blackhole holds traffic, then update_link(Deliver) resumes it cleanly.
            oracle
                .update_link(
                    ip_a,
                    ip_b,
                    Link::new(Duration::from_millis(20)).with_behavior(Behavior::Blackhole),
                )
                .unwrap();
            let c_a_dial = h_a.context();
            let dial_task = h_a
                .context()
                .child("dialer")
                .spawn(move |_| async move { c_a_dial.dial(SocketAddr::new(ip_b, 8001)).await });
            context.sleep(Duration::from_millis(50)).await;
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_millis(20)))
                .unwrap();
            let (mut a_sink2, _) = dial_task.await.unwrap().unwrap();
            let (_, _, mut b_stream2) = listener.accept().await.unwrap();
            a_sink2.send(IoBuf::from(b"ok")).await.unwrap();
            assert_eq!(b_stream2.recv(2).await.unwrap().coalesce(), b"ok");

            // remove_link discards undelivered in-flight data and fails the pipe.
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_secs(5)))
                .unwrap();
            a_sink2.send(IoBuf::from(b"cut")).await.unwrap();
            context.sleep(Duration::from_millis(100)).await;
            oracle.remove_link(ip_a, ip_b).unwrap();
            assert_eq!(
                oracle.remove_link(ip_a, ip_b),
                Err(NetworkError::LinkMissing)
            );
            assert!(matches!(b_stream2.recv(3).await, Err(Error::RecvFailed)));
            assert!(matches!(
                a_sink2.send(IoBuf::from(b"x")).await,
                Err(Error::SendFailed)
            ));

            // Drop earlier connection halves so only the fresh connection below is active.
            drop((b_stream, a_sink2, b_stream2));

            // Partition disconnects active connections without erasing link configs, and
            // repeating partition does not recount already-failed pipes.
            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
                .unwrap();
            let (mut a_sink3, _a_stream3) = c_a.dial(SocketAddr::new(ip_b, 8001)).await.unwrap();
            let (_, _b_sink3, mut b_stream3) = listener.accept().await.unwrap();
            let failures_before = oracle.statistics().failures;
            oracle.partition(ip_a, ip_b);
            let failures_after_one = oracle.statistics().failures;
            assert_eq!(failures_after_one, failures_before + 2);
            oracle.partition(ip_a, ip_b);
            assert_eq!(oracle.statistics().failures, failures_after_one);
            assert!(matches!(b_stream3.recv(1).await, Err(Error::RecvFailed)));
            assert!(matches!(
                a_sink3.send(IoBuf::from(b"x")).await,
                Err(Error::SendFailed)
            ));
            assert!(matches!(
                c_a.dial(SocketAddr::new(ip_b, 8001)).await,
                Err(Error::ConnectionFailed)
            ));
            oracle.heal(ip_a, ip_b);
            let (mut a_sink4, _) = c_a.dial(SocketAddr::new(ip_b, 8001)).await.unwrap();
            let (_, _, mut b_stream4) = listener.accept().await.unwrap();
            a_sink4.send(IoBuf::from(b"healed")).await.unwrap();
            assert_eq!(b_stream4.recv(6).await.unwrap().coalesce(), b"healed");
        });
    }

    #[test]
    fn test_stream_order_preserved_on_equal_arrival_after_link_update() {
        DeterministicRunner::seeded(33).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_secs(1)))
                .unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
            oracle.limit_bandwidth(ip_a, Some(1), None);

            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8002)).await.unwrap();
            let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8002)).await.unwrap();
            let (_, _, mut b_stream) = listener.accept().await.unwrap();

            // Send X (1s tx + 1s latency -> t=2s), then lower latency to 0 and send Y (tx t=1..2s -> t=2s).
            a_sink.send(IoBuf::from(b"X")).await.unwrap();
            oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
            a_sink.send(IoBuf::from(b"Y")).await.unwrap();

            let received = b_stream.recv(2).await.unwrap().coalesce();
            assert_eq!(received.as_ref(), b"XY");
        });
    }

    #[test]
    fn test_ready_sleeper_not_skipped_past_by_future_network_event() {
        DeterministicRunner::timed(Duration::from_millis(100)).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();
            oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8003)).await.unwrap();
            let (mut a_sink, _a_stream) = c_a.dial(SocketAddr::new(ip_b, 8003)).await.unwrap();
            let (_, _b_sink, _b_stream) = listener.accept().await.unwrap();

            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_secs(1)))
                .unwrap();
            a_sink.send(IoBuf::from(b"z")).await.unwrap();
            let t0 = context.current();
            context.sleep(Duration::from_millis(1)).await;
            assert_eq!(
                context.current().duration_since(t0).unwrap(),
                Duration::from_millis(1)
            );
        });
    }

    #[test]
    fn test_blackholed_dials_do_not_multiply_wakeups_or_leak() {
        DeterministicRunner::timed(Duration::from_secs(5)).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 2));
            let ip_c = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 3));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a1 = h_a.context();
            let c_a2 = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();
            oracle
                .add_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Blackhole))
                .unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
            let _listener = c_b.bind(SocketAddr::new(ip_b, 8004)).await.unwrap();

            let polls = Arc::new(AtomicUsize::new(0));
            let polls_clone = polls.clone();
            let dialer = h_a
                .context()
                .child("blackholed")
                .spawn(move |_| async move {
                    let d1 = c_a1.dial(SocketAddr::new(ip_b, 8004));
                    let d2 = c_a2.dial(SocketAddr::new(ip_b, 8004));
                    let mut joined = Box::pin(join(d1, d2));
                    poll_fn(|cx| {
                        polls_clone.fetch_add(1, Ordering::Relaxed);
                        joined.as_mut().poll(cx)
                    })
                    .await
                });

            // An unrelated link update must not wake either parked dial.
            oracle.add_link(ip_a, ip_c, Link::ZERO).unwrap();
            for i in 1..=20u64 {
                context.sleep(Duration::from_millis(10)).await;
                oracle
                    .update_link(ip_a, ip_c, Link::new(Duration::from_millis(i)))
                    .unwrap();
            }
            assert!(
                polls.load(Ordering::Relaxed) < 100,
                "blackholed dials multiplied wakeups: {}",
                polls.load(Ordering::Relaxed)
            );
            dialer.abort();
            let _ = dialer.await;
            let inner = oracle.fabric.inner.lock();
            assert!(inner.pending_dials.is_empty());
            assert!(inner.deadlines.is_empty());
        });
    }

    #[test]
    fn test_reentrant_bytes_owner_drop_does_not_deadlock_fabric() {
        struct StatsOnDrop {
            data: Vec<u8>,
            oracle: super::Oracle,
        }
        impl AsRef<[u8]> for StatsOnDrop {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        impl Drop for StatsOnDrop {
            fn drop(&mut self) {
                let _ = self.oracle.statistics();
            }
        }

        DeterministicRunner::timed(Duration::from_secs(5)).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();
            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
                .unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8005)).await.unwrap();
            let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8005)).await.unwrap();
            let (_, _, mut b_stream) = listener.accept().await.unwrap();

            let payload = Bytes::from_owner(StatsOnDrop {
                data: b"safe".to_vec(),
                oracle: oracle.clone(),
            });
            a_sink.send(payload).await.unwrap();
            assert_eq!(b_stream.recv(4).await.unwrap().coalesce(), b"safe");
        });
    }

    #[test]
    fn test_default_link_resumes_only_inherited_directions() {
        DeterministicRunner::default().start_multi(|world| async move {
            // Two dialers share a listener. One direction has an explicit override.
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let c = world.host(IpAddr::from([10, 0, 0, 3])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut ab, mut ba) = a.dial(addr).await.unwrap();
            let (_, mut to_a, mut from_a) = listener.accept().await.unwrap();
            let (mut cb, _) = c.dial(addr).await.unwrap();
            let (_, _, mut from_c) = listener.accept().await.unwrap();

            // A change in the default must release both inherited directions together.
            let oracle = world.network();
            let blocked = Link::ZERO.with_behavior(Behavior::Blackhole);
            oracle.set_default_link(Some(blocked));
            oracle.add_link(c.ip(), b.ip(), blocked).unwrap();
            ab.send(b"a").await.unwrap();
            to_a.send(b"b").await.unwrap();
            cb.send(b"c").await.unwrap();
            assert_eq!(oracle.statistics().bytes, 0);
            oracle.set_default_link(Some(Link::ZERO));
            assert_eq!(oracle.statistics().bytes, 2);
            assert_eq!(from_a.recv(1).await.unwrap().coalesce(), b"a");
            assert_eq!(ba.recv(1).await.unwrap().coalesce(), b"b");

            // The explicit override keeps holding its own bytes until it changes.
            oracle.update_link(c.ip(), b.ip(), Link::ZERO).unwrap();
            assert_eq!(from_c.recv(1).await.unwrap().coalesce(), b"c");
        });
    }

    #[test]
    fn test_set_default_link_none_clears_orphan_deliveries_and_fifo_history() {
        DeterministicRunner::timed(Duration::from_secs(30)).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            // Keep the old connection halves alive across set_default_link(None) so the cut alone must clear the link's
            // pending arrivals.
            oracle.set_default_link(Some(Link::new(Duration::from_secs(4))));
            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8006)).await.unwrap();
            let (mut a_sink, _a_stream) = c_a.dial(SocketAddr::new(ip_b, 8006)).await.unwrap();
            let (_, _b_sink, mut b_stream) = listener.accept().await.unwrap();
            a_sink.send(IoBuf::from(b"X")).await.unwrap();

            oracle.set_default_link(None);
            assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));

            oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

            let t0 = context.current();
            let (mut a_sink2, _) = c_a.dial(SocketAddr::new(ip_b, 8006)).await.unwrap();
            let (_, _, mut b_stream2) = listener.accept().await.unwrap();
            a_sink2.send(IoBuf::from(b"Y")).await.unwrap();
            assert_eq!(b_stream2.recv(1).await.unwrap().coalesce(), b"Y");
            assert_eq!(context.current(), t0);
        });
    }

    #[test]
    fn test_retired_oracle_does_not_mutate_checkpoint_and_bandwidth_audit_distinct() {
        // 1. Stale Oracle and jitter-enabled Sink surviving start_and_recover must not mutate
        //    checkpoint RNG or auditor compared with a control recovery.
        let run_and_recover = |poll_stale: bool| {
            let ((stale_oracle, mut stale_sink), checkpoint) = DeterministicRunner::seeded(9)
                .start_multi_and_recover(|context| async move {
                    let oracle = context.network();
                    let addr = SocketAddr::from(([127, 0, 0, 1], 8099));
                    oracle
                        .add_link(
                            addr.ip(),
                            addr.ip(),
                            Link::new(Duration::from_millis(5))
                                .with_jitter(Duration::from_millis(2)),
                        )
                        .unwrap();
                    let local = context.host(addr.ip()).context();
                    let mut l = local.bind(addr).await.unwrap();
                    let (sink, _stream) = local.dial(addr).await.unwrap();
                    let _ = l.accept().await.unwrap();
                    (oracle, sink)
                });
            if poll_stale {
                let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 7, 1));
                let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 7, 2));
                let _ = stale_oracle.add_link(ip_a, ip_b, Link::new(Duration::from_millis(5)));
                stale_oracle.limit_bandwidth(ip_a, Some(100), None);
                let _ = stale_sink.send(IoBuf::from(b"late")).now_or_never();
            }
            let audit_before = checkpoint.auditor().state();
            let draw = DeterministicRunner::from(checkpoint)
                .start_multi(|mut context| async move { context.next_u64() });
            (audit_before, draw)
        };
        assert_eq!(run_and_recover(false), run_and_recover(true));

        // 2. limit_bandwidth(None) vs limit_bandwidth(Some(usize::MAX)) have distinct audit digests.
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 7, 1));
        let run = |egress: Option<usize>| {
            DeterministicRunner::seeded(9).start_multi(|context| async move {
                context.network().limit_bandwidth(ip_a, egress, None);
                context.auditor().state()
            })
        };
        assert_ne!(run(None), run(Some(usize::MAX)));
    }

    #[test]
    fn test_remove_link_preserves_arrived_prefix_and_partition_releases_ephemeral_ports() {
        DeterministicRunner::timed(Duration::from_secs(10)).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 8, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 8, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            oracle.set_default_link(None);
            oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8008)).await.unwrap();
            let (mut a_sink, _a_stream) = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
            let (_, _b_sink, mut b_stream) = listener.accept().await.unwrap();

            // Send arrived prefix on Link::ZERO, then raise latency and send an in-flight suffix.
            a_sink.send(IoBuf::from(b"due")).await.unwrap();
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_secs(5)))
                .unwrap();
            a_sink.send(IoBuf::from(b"cut")).await.unwrap();
            oracle.remove_link(ip_a, ip_b).unwrap();

            // Only the prefix that reached the receive buffer remains readable.
            assert_eq!(b_stream.recv(3).await.unwrap().coalesce(), b"due");
            assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));

            // Bidirectional partition releases ephemeral ports even while failed handles stay held.
            oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
            let mut retained = Vec::new();
            for _ in 0..8 {
                let conn = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
                let accepted = listener.accept().await.unwrap();
                oracle.partition(ip_a, ip_b);
                oracle.heal(ip_a, ip_b);
                retained.push((conn, accepted));
            }
            assert!(oracle.fabric.inner.lock().ephemeral_in_use.is_empty());
            drop(retained);

            // Two closed readers leave no usable direction even if a stale sink survives.
            let (stale, reader) = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
            let (_, writer, peer_reader) = listener.accept().await.unwrap();
            drop((reader, writer, peer_reader));
            assert!(oracle.fabric.inner.lock().ephemeral_in_use.is_empty());
            drop(stale);

            // Once EOF poisons the last reader, keeping it cannot reserve the port.
            let (tx, mut rx) = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
            let (_, mut writer, peer_reader) = listener.accept().await.unwrap();
            writer.send(b"x").await.unwrap();
            drop((writer, peer_reader, tx));
            assert_eq!(rx.recv(1).await.unwrap().coalesce(), b"x");
            assert!(matches!(rx.recv(1).await, Err(Error::RecvFailed)));
            assert!(oracle.fabric.inner.lock().ephemeral_in_use.is_empty());
            drop(rx);
        });
    }

    #[test]
    fn test_fail_behavior_jitter_ingress_cap_backpressure_and_set_online() {
        // 1. Seeded jitter preserves byte ordering and deterministic auditor state.
        let run_jitter = || {
            DeterministicRunner::seeded(41).start_multi(|context| async move {
                let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 1));
                let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 2));
                let h_a = context.host(ip_a);
                let h_b = context.host(ip_b);
                let c_a = h_a.context();
                let c_b = h_b.context();
                let oracle = context.network();
                oracle
                    .add_link(
                        ip_a,
                        ip_b,
                        Link::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(10)),
                    )
                    .unwrap();
                oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

                let mut l = c_b.bind(SocketAddr::new(ip_b, 8009)).await.unwrap();
                let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8009)).await.unwrap();
                let (_, _, mut r) = l.accept().await.unwrap();
                for i in 0..16u8 {
                    s.send(IoBuf::from(vec![i; 4])).await.unwrap();
                }
                let got = r.recv(64).await.unwrap().coalesce();
                for i in 0..16u8 {
                    assert_eq!(&got.as_ref()[i as usize * 4..(i as usize + 1) * 4], &[i; 4]);
                }
                context.auditor().state()
            })
        };
        assert_eq!(run_jitter(), run_jitter());

        // 2. Behavior::Fail, set_online(false/true), ingress bandwidth cap, and >64 KiB
        //    backpressure over a latency link.
        DeterministicRunner::timed(Duration::from_secs(30)).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 10));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 11));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
                .unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
            let mut l = c_b.bind(SocketAddr::new(ip_b, 8010)).await.unwrap();
            let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8010)).await.unwrap();
            let (_, _, mut r) = l.accept().await.unwrap();

            // Behavior::Fail cuts active pipes and refuses new dials until switched back to Deliver.
            oracle
                .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Fail))
                .unwrap();
            assert!(matches!(
                s.send(IoBuf::from(b"x")).await,
                Err(Error::SendFailed)
            ));
            assert!(matches!(r.recv(1).await, Err(Error::RecvFailed)));
            assert!(matches!(
                c_a.dial(SocketAddr::new(ip_b, 8010)).await,
                Err(Error::ConnectionFailed)
            ));
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
                .unwrap();

            // set_online(false) cuts connections and blocks dials while keeping listener bound.
            let (mut s2, _) = c_a.dial(SocketAddr::new(ip_b, 8010)).await.unwrap();
            let (_, _, mut r2) = l.accept().await.unwrap();
            oracle.set_online(ip_b, false);
            assert!(matches!(
                s2.send(IoBuf::from(b"x")).await,
                Err(Error::SendFailed)
            ));
            assert!(matches!(r2.recv(1).await, Err(Error::RecvFailed)));
            assert!(matches!(
                c_a.dial(SocketAddr::new(ip_b, 8010)).await,
                Err(Error::ConnectionFailed)
            ));
            oracle.set_online(ip_b, true);

            // Reconnects to the same listener, enforces ingress cap, and applies >64 KiB backpressure.
            oracle.limit_bandwidth(ip_b, None, Some(64 * 1024));
            let (mut s3, _) = c_a.dial(SocketAddr::new(ip_b, 8010)).await.unwrap();
            let (_, _, mut r3) = l.accept().await.unwrap();
            let payload = vec![0xABu8; super::DEFAULT_BUFFER_SIZE * 2];
            let t0 = context.current();
            let send_task = h_a.context().child("sender").spawn({
                let payload = payload.clone();
                move |_| async move { s3.send(IoBuf::from(payload)).await.unwrap() }
            });
            let received = r3.recv(payload.len()).await.unwrap().coalesce();
            send_task.await.unwrap();
            assert_eq!(received.as_ref(), payload.as_slice());
            // 128 KiB at 64 KiB/s ingress takes at least 2 seconds + 10ms propagation.
            assert!(context.current().duration_since(t0).unwrap() >= Duration::from_millis(2010));
        });
    }

    #[test]
    fn test_dial_rtt_connect_timeout_and_fail_then_deliver_during_blackhole() {
        let cfg = DeterministicConfig::default()
            .with_seed(51)
            .with_connect_timeout(Some(NZDuration!(Duration::from_millis(500))))
            .with_read_write_timeout(Some(NZDuration!(Duration::from_secs(5))));
        DeterministicRunner::new(cfg).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            // 1. dial() models forward + reverse propagation RTT (120ms + 80ms = 200ms).
            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(120)))
                .unwrap();
            oracle
                .add_link(ip_b, ip_a, Link::new(Duration::from_millis(80)))
                .unwrap();
            let mut l = c_b.bind(SocketAddr::new(ip_b, 8020)).await.unwrap();
            let t0 = context.current();
            let (_s, _r) = c_a.dial(SocketAddr::new(ip_b, 8020)).await.unwrap();
            let _ = l.accept().await.unwrap();
            assert_eq!(
                context.current().duration_since(t0).unwrap(),
                Duration::from_millis(200)
            );

            // 2. Blackholed dial times out at connect_timeout (500ms) with Error::Timeout.
            oracle
                .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Blackhole))
                .unwrap();
            let t1 = context.current();
            let err = c_a.dial(SocketAddr::new(ip_b, 8020)).await.err().unwrap();
            assert!(
                matches!(err, Error::Timeout),
                "expected Timeout, got {err:?}"
            );
            assert_eq!(
                context.current().duration_since(t1).unwrap(),
                Duration::from_millis(500)
            );

            // 3. Fail -> Deliver toggle while a dial is parked in Blackhole must not lose the failure.
            let c_a2 = h_a.context();
            let parked = h_a
                .context()
                .child("parked_dial")
                .spawn(move |_| async move { c_a2.dial(SocketAddr::new(ip_b, 8020)).await });
            context.sleep(Duration::from_millis(20)).await;
            oracle
                .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Fail))
                .unwrap();
            oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
            assert!(matches!(
                parked.await.unwrap(),
                Err(Error::ConnectionFailed)
            ));
        });
    }

    #[rstest]
    #[case::late_credit(5)]
    #[case::early_credit(1)]
    fn test_send_deadline_during_buffer_copy(
        #[case] drain_ms: u64,
        #[values(false, true)] parked: bool,
    ) {
        struct Pause(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

        impl AsRef<[u8]> for Pause {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }

        impl Drop for Pause {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
                self.1.recv().unwrap();
            }
        }

        let cfg = DeterministicConfig::default()
            .with_read_write_timeout(Some(NZDuration!(Duration::from_millis(2))));
        DeterministicRunner::new(cfg).start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut tx, _) = a.dial(addr).await.unwrap();
            let (_, _, mut rx) = listener.accept().await.unwrap();

            // Start with an empty window or force one pending poll. In both
            // cases the sender can submit a full window at time zero.
            let window = super::DEFAULT_BUFFER_SIZE;
            if parked {
                tx.send(vec![0u8; window]).await.unwrap();
            }
            let expected = world.network().statistics().bytes + window as u64;
            let (entered, entering) = std::sync::mpsc::channel();
            let (release, released) = std::sync::mpsc::channel();
            let mut send = Box::pin(async move {
                let bufs = [
                    IoBuf::from(vec![0u8; window]),
                    IoBuf::from(Bytes::from_owner(Pause(entered, released))),
                    IoBuf::from(b"y"),
                ];
                let sent = tx.send(bufs).await;
                (sent, tx)
            });
            if parked {
                assert!(send.as_mut().now_or_never().is_none());
                rx.recv(window).await.unwrap();
            }

            // Dropping the second buffer pauses the worker after the prefix
            // has filled the window and before either suffix byte is submitted.
            let worker = std::thread::spawn(move || send.now_or_never().unwrap());
            entering.recv().unwrap();
            assert_eq!(world.network().statistics().bytes, expected);

            // Resume the copy at 5 ms. Only the time at which credit returns varies.
            let resume = world.current() + Duration::from_millis(5);
            world.sleep(Duration::from_millis(drain_ms)).await;
            rx.recv(window).await.unwrap();
            world.sleep_until(resume).await;
            release.send(()).unwrap();
            let (sent, mut tx) = worker.join().unwrap();
            if drain_ms == 1 {
                sent.unwrap();
                assert_eq!(rx.recv(2).await.unwrap().coalesce(), b"xy");
            } else {
                assert!(matches!(sent, Err(Error::Timeout)));
                assert!(matches!(tx.send(b"again").await, Err(Error::Closed)));
                assert_eq!(world.network().statistics().bytes, expected);
            }
        });
    }

    #[test]
    fn test_read_write_timeout_on_stalled_send_and_recv() {
        let cfg = DeterministicConfig::default()
            .with_seed(52)
            .with_read_write_timeout(Some(NZDuration!(Duration::from_millis(300))));
        DeterministicRunner::new(cfg).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 11, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 11, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();

            let mut l = c_b.bind(SocketAddr::new(ip_b, 8021)).await.unwrap();
            let (mut a_sink, mut a_stream) = c_a.dial(SocketAddr::new(ip_b, 8021)).await.unwrap();
            let (_, mut b_sink, mut b_stream) = l.accept().await.unwrap();

            // 1. Stalled recv on a partial prefix times out at 300ms and poisons the stream,
            //    while the opposite direction stays open.
            a_sink.send(IoBuf::from(b"hi")).await.unwrap();
            let t0 = context.current();
            assert!(matches!(b_stream.recv(4).await, Err(Error::Timeout)));
            assert_eq!(
                context.current().duration_since(t0).unwrap(),
                Duration::from_millis(300)
            );
            assert!(matches!(b_stream.recv(1).await, Err(Error::Closed)));
            b_sink.send(IoBuf::from(b"ok")).await.unwrap();
            assert_eq!(a_stream.recv(2).await.unwrap().coalesce(), b"ok");

            // 2. Stalled send exceeding the 64 KiB backpressure window times out at 300ms and
            //    closes the sink.
            let (mut a_sink2, _) = c_a.dial(SocketAddr::new(ip_b, 8021)).await.unwrap();
            let (_, _, _b_stream2) = l.accept().await.unwrap();
            let t1 = context.current();
            let oversized = vec![0x42u8; super::DEFAULT_BUFFER_SIZE + 1];
            assert!(matches!(
                a_sink2.send(IoBuf::from(oversized)).await,
                Err(Error::Timeout)
            ));
            assert_eq!(
                context.current().duration_since(t1).unwrap(),
                Duration::from_millis(300)
            );
            assert!(matches!(
                a_sink2.send(IoBuf::from(b"x")).await,
                Err(Error::Closed)
            ));
        });
    }

    #[test]
    fn test_checkpoint_preserves_network_topology_and_revokes_streams() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2));
        let ip_c = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 3));

        let (stale_stream, checkpoint) =
            DeterministicRunner::seeded(53).start_multi_and_recover(|context| async move {
                let _h_a = context.host(ip_a);
                let _h_b = context.host(ip_b);
                let h_c = context.host(ip_c);
                let oracle = context.network();
                // Only the orchestration handle controls topology. A host crash leaves it intact.
                h_c.crash();
                oracle.set_default_link(None);
                oracle
                    .add_link(ip_a, ip_b, Link::new(Duration::from_millis(25)))
                    .unwrap();
                oracle
                    .add_link(ip_b, ip_a, Link::new(Duration::from_millis(25)))
                    .unwrap();
                oracle.add_link(ip_a, ip_c, Link::ZERO).unwrap();
                oracle.add_link(ip_c, ip_a, Link::ZERO).unwrap();
                oracle.add_link(ip_b, ip_c, Link::ZERO).unwrap();
                oracle.add_link(ip_c, ip_b, Link::ZERO).unwrap();
                oracle.limit_bandwidth(ip_a, Some(10_000), None);
                oracle.partition(ip_a, ip_c);
                oracle.set_online(ip_c, false);

                // Leave 1 byte in a loopback stream's local read-ahead buffer across retire().
                let addr = SocketAddr::from(([127, 0, 0, 1], 8022));
                oracle.add_link(addr.ip(), addr.ip(), Link::ZERO).unwrap();
                let local = context.host(addr.ip()).context();
                let mut l = local.bind(addr).await.unwrap();
                let (mut s, _) = local.dial(addr).await.unwrap();
                let (_, _, mut r) = l.accept().await.unwrap();
                s.send(IoBuf::from(b"hi")).await.unwrap();
                assert_eq!(r.recv(1).await.unwrap().coalesce(), b"h");
                assert_eq!(r.peek(1), b"i");
                r
            });

        // After retire(), surviving Stream cannot read or peek locally buffered bytes.
        assert!(stale_stream.peek(1).is_empty());
        let mut stale_stream = stale_stream;
        assert!(matches!(
            stale_stream.recv(1).now_or_never(),
            Some(Err(Error::RecvFailed))
        ));

        // Recovered run inherits links, latency, bandwidth cap, partition, and offline state.
        DeterministicRunner::from(checkpoint).start_multi(|context| async move {
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let h_c = context.host(ip_c);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let c_c = h_c.context();
            let oracle = context.network();

            let mut lb = c_b.bind(SocketAddr::new(ip_b, 8023)).await.unwrap();
            let mut lc = c_c.bind(SocketAddr::new(ip_c, 8023)).await.unwrap();
            // B and C have links and no partition, so only the offline flag can prevent dialing.
            assert!(matches!(
                c_b.dial(SocketAddr::new(ip_c, 8023)).await,
                Err(Error::ConnectionFailed)
            ));
            // Bringing ip_c online restores ip_b <-> ip_c while ip_a <-> ip_c stays partitioned.
            oracle.set_online(ip_c, true);
            let (s_bc, _) = c_b.dial(SocketAddr::new(ip_c, 8023)).await.unwrap();
            let _ = lc.accept().await.unwrap();
            drop(s_bc);
            assert!(matches!(
                c_a.dial(SocketAddr::new(ip_c, 8023)).await,
                Err(Error::ConnectionFailed)
            ));
            // Healing the saved partition restores ip_a <-> ip_c.
            oracle.heal(ip_a, ip_c);
            let (s_ac, _) = c_a.dial(SocketAddr::new(ip_c, 8023)).await.unwrap();
            let _ = lc.accept().await.unwrap();
            drop(s_ac);
            // ip_a <-> ip_b still has 25ms+25ms RTT and 10 KB/s egress cap on ip_a.
            let t0 = context.current();
            let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8023)).await.unwrap();
            let (_, _, mut r) = lb.accept().await.unwrap();
            assert_eq!(
                context.current().duration_since(t0).unwrap(),
                Duration::from_millis(50)
            );
            let t1 = context.current();
            s.send(IoBuf::from(vec![0x11u8; 1000])).await.unwrap();
            assert_eq!(r.recv(1000).await.unwrap().coalesce().len(), 1000);
            assert_eq!(
                context.current().duration_since(t1).unwrap(),
                Duration::from_millis(125)
            );
        });
    }

    #[rstest]
    #[case::timed(DeterministicConfig::default())]
    #[case::unbounded(DeterministicConfig::default().with_read_write_timeout(None))]
    fn test_cancel_releases_socket_waiters(#[case] config: DeterministicConfig) {
        struct Waiter {
            _signal: crate::signal::Signal,
        }
        impl ArcWake for Waiter {
            fn wake_by_ref(_: &Arc<Self>) {}
        }

        DeterministicRunner::new(config).start_multi(|world| async move {
            // Keep both sockets alive after canceling a blocked write and an idle read.
            let a = world.host(IpAddr::from([10, 0, 0, 1]));
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut tx, mut rx) = a.context().dial(addr).await.unwrap();
            let peer = listener.accept().await.unwrap();
            {
                let wake = waker(Arc::new(Waiter {
                    _signal: a.context().stopped(),
                }));
                let mut cx = TaskContext::from_waker(&wake);
                let mut send = Box::pin(tx.send(vec![0; super::DEFAULT_BUFFER_SIZE + 1]));
                assert!(send.as_mut().poll(&mut cx).is_pending());
                let mut recv = Box::pin(rx.recv(1));
                assert!(recv.as_mut().poll(&mut cx).is_pending());
            }

            // Neither parked waker may keep the last shutdown subscription alive.
            assert!(matches!(
                a.context().stop(7, None).now_or_never(),
                Some(Ok(()))
            ));
            drop((tx, rx, peer));
        });
    }

    #[test]
    fn test_stream_drop_and_custom_waker_drop_and_blackhole_inflight() {
        // 1. Custom Wake whose Drop calls oracle.statistics() must not deadlock on repoll,
        //    cancelled read, or dropping Sink with in-flight bytes before Stream.
        struct StatsWake {
            oracle: Oracle,
        }
        impl ArcWake for StatsWake {
            fn wake_by_ref(_: &Arc<Self>) {}
        }
        impl Drop for StatsWake {
            fn drop(&mut self) {
                let _ = self.oracle.statistics();
            }
        }

        DeterministicRunner::seeded(54).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 13, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(50)))
                .unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

            let mut l = c_b.bind(SocketAddr::new(ip_b, 8024)).await.unwrap();
            let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8024)).await.unwrap();
            let (_, _, mut r) = l.accept().await.unwrap();

            // Send delayed bytes and drop Sink first so pipe.recv_waker stays stored on Pipe.
            s.send(IoBuf::from(b"xy")).await.unwrap();
            drop(s);
            {
                let mut recv_fut = Box::pin(r.recv(4));
                let w1 = waker(Arc::new(StatsWake {
                    oracle: oracle.clone(),
                }));
                let mut cx1 = TaskContext::from_waker(&w1);
                assert!(recv_fut.as_mut().poll(&mut cx1).is_pending());
                drop(w1);
                let w2 = waker(Arc::new(StatsWake {
                    oracle: oracle.clone(),
                }));
                let mut cx2 = TaskContext::from_waker(&w2);
                assert!(recv_fut.as_mut().poll(&mut cx2).is_pending());
                drop(w2);
            }
            // Canceling a pending read poisons that half.
            assert!(matches!(r.recv(1).await, Err(Error::Closed)));

            // Closing a reader cancels bytes still in propagation, even after a late wake.
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_secs(5)))
                .unwrap();
            oracle.limit_bandwidth(ip_a, Some(1000), None);
            let (mut s2, _) = c_a.dial(SocketAddr::new(ip_b, 8024)).await.unwrap();
            let (_, _, r2) = l.accept().await.unwrap();
            s2.send(IoBuf::from(vec![0xAAu8; 100])).await.unwrap();
            context.sleep(Duration::from_millis(150)).await;
            drop(r2);
            drop(s2);
            assert!(oracle.fabric.inner.lock().scheduler.next().is_none());

            // 3. Repeated Blackhole toggles preserve exact FIFO byte order across held arrivals,
            //    still-in-flight chunks, and unsent writes accepted during Blackhole.
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_millis(50)))
                .unwrap();
            oracle.limit_bandwidth(ip_a, None, None);
            let (mut s3, _) = c_a.dial(SocketAddr::new(ip_b, 8024)).await.unwrap();
            let (_, _, mut r3) = l.accept().await.unwrap();

            // Send A due at +50ms, then wait 30ms and send B due at +80ms.
            s3.send(IoBuf::from(b"AA")).await.unwrap();
            context.sleep(Duration::from_millis(30)).await;
            s3.send(IoBuf::from(b"BB")).await.unwrap();

            // At 60 ms, A has arrived during the blackhole and B is still in flight.
            //
            // ms    0          30           50       60       80
            //       send A     send B       hold A   send C   B due
            //                  |---- blackhole --------|
            oracle
                .update_link(
                    ip_a,
                    ip_b,
                    Link::new(Duration::from_millis(50)).with_behavior(Behavior::Blackhole),
                )
                .unwrap();
            context.sleep(Duration::from_millis(30)).await;
            s3.send(IoBuf::from(b"CC")).await.unwrap();

            // Resuming at zero latency must keep C behind B across a second blackhole.
            oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
            oracle
                .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Blackhole))
                .unwrap();
            s3.send(IoBuf::from(b"DD")).await.unwrap();
            oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();

            let received = r3.recv(8).await.unwrap().coalesce();
            assert_eq!(received.as_ref(), b"AABBCCDD");
            assert!(oracle.statistics().blackholes >= 3);
        });
    }

    fn coarse_runner() -> DeterministicRunner {
        let timeout = NZDuration!(Duration::from_millis(2));
        DeterministicRunner::new(
            DeterministicConfig::default()
                .with_cycle(NZDuration!(Duration::from_millis(10)))
                .with_connect_timeout(Some(timeout))
                .with_read_write_timeout(Some(timeout)),
        )
    }

    #[cfg(not(feature = "external"))]
    #[test]
    fn test_jitter_preserves_a_deadline_below_the_mean() {
        // At 2^32 seconds a floating-point time loses the entire 400 ns margin.
        // Even the largest jitter sample here is smaller than 40 ns.
        let deadline = Duration::from_secs(1 << 32);
        let config =
            DeterministicConfig::default().with_connect_timeout(Some(NZDuration!(deadline)));
        DeterministicRunner::new(config).start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let link = Link::new(deadline + Duration::from_nanos(400))
                .with_jitter(Duration::from_nanos(1));
            world.network().add_link(a.ip(), b.ip(), link).unwrap();

            assert!(matches!(a.dial(addr).await, Err(Error::Timeout)));
            assert!(listener.accept().now_or_never().is_none());
        });
    }

    #[test]
    fn test_deadlines_survive_the_clock_limit() {
        let tick = Duration::from_millis(1);
        let end = SystemTime::limit();
        let cfg = DeterministicConfig::default()
            .with_cycle(NZDuration!(tick))
            .with_start_time(end - tick);
        DeterministicRunner::new(cfg).start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut tx, mut rx) = a.dial(addr).await.unwrap();
            let _peer = listener.accept().await.unwrap();

            // No configured deadline fits in the last tick. All three calls must still expire.
            world
                .network()
                .add_link(
                    a.ip(),
                    b.ip(),
                    Link::ZERO.with_behavior(Behavior::Blackhole),
                )
                .unwrap();
            let send = tx.send(vec![0u8; super::DEFAULT_BUFFER_SIZE + 1]);
            let (dial, (sent, received)) = join(a.dial(addr), join(send, rx.recv(1))).await;
            assert!(matches!(dial, Err(Error::Timeout)));
            assert!(matches!(sent, Err(Error::Timeout)));
            assert!(matches!(received, Err(Error::Timeout)));
            assert_eq!(world.current(), end);

            // At the last instant a new dial has no later tick on which to settle.
            let blocked = a.dial(addr).now_or_never();
            world
                .network()
                .update_link(a.ip(), b.ip(), Link::new(tick))
                .unwrap();
            let ready = a.dial(addr).now_or_never();
            assert!(matches!(blocked, Some(Err(Error::Timeout))));
            let (mut tx, mut rx) = ready.unwrap().unwrap();

            // The same instant is the whole budget for a new blocked read or write.
            let oversized = tx.send(vec![0u8; super::DEFAULT_BUFFER_SIZE + 1]);
            assert!(matches!(
                oversized.now_or_never(),
                Some(Err(Error::Timeout))
            ));
            assert!(matches!(
                rx.recv(1).now_or_never(),
                Some(Err(Error::Timeout))
            ));
        });
    }

    #[test]
    fn test_dial_cannot_reach_a_late_listener() {
        coarse_runner().start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            world
                .network()
                .add_link(a.ip(), b.ip(), Link::new(Duration::from_millis(1)))
                .unwrap();

            // The round trip ends at 1 ms. Bind at 10 ms before polling the dial again.
            let mut dial = Box::pin(a.dial(addr));
            assert!(dial.as_mut().now_or_never().is_none());
            world.sleep(Duration::from_millis(10)).await;
            let mut listener = b.bind(addr).await.unwrap();
            assert!(matches!(dial.await, Err(Error::ConnectionFailed)));
            assert!(listener.accept().now_or_never().is_none());

            // Only an attempt made against the new listener can connect.
            let _client = a.dial(addr).await.unwrap();
            listener.accept().await.unwrap();
        });
    }

    #[test]
    fn test_dial_starts_round_trip_when_blackhole_clears() {
        coarse_runner().start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let oracle = world.network();
            oracle
                .add_link(
                    a.ip(),
                    b.ip(),
                    Link::ZERO.with_behavior(Behavior::Blackhole),
                )
                .unwrap();

            // The link opens at 0 ms. The round trip fits before the 2 ms deadline.
            let mut dial = Box::pin(a.dial(addr));
            assert!(dial.as_mut().now_or_never().is_none());
            oracle
                .update_link(a.ip(), b.ip(), Link::new(Duration::from_millis(1)))
                .unwrap();

            // A late poll must see the outcome from 1 ms.
            world.sleep(Duration::from_millis(10)).await;
            let _client = dial.await.unwrap();
            listener.accept().await.unwrap();
        });
    }

    #[rstest]
    #[case::dial(true)]
    #[case::write(false)]
    fn test_timeout_precedes_later_cut(#[case] connecting: bool) {
        coarse_runner().start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut sink, _recv) = a.dial(addr).await.unwrap();
            let _server = listener.accept().await.unwrap();

            // Neither a new handshake nor a full-window write can finish.
            let oracle = world.network();
            oracle
                .add_link(
                    a.ip(),
                    b.ip(),
                    Link::ZERO.with_behavior(Behavior::Blackhole),
                )
                .unwrap();
            let mut operation = Box::pin(async {
                if connecting {
                    a.dial(addr).await.map(drop)
                } else {
                    sink.send(IoBuf::from(vec![0; super::DEFAULT_BUFFER_SIZE + 1]))
                        .await
                }
            });
            assert!(operation.as_mut().now_or_never().is_none());

            // The deadline expires at 2 ms. Partition the link before polling again.
            world.sleep(Duration::from_millis(10)).await;
            oracle.partition(a.ip(), b.ip());
            let result = operation.await;
            assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
        });
    }

    #[test]
    fn test_cancel_releases_already_transmitted_sibling() {
        DeterministicRunner::default().start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut first, _first_reverse) = a.dial(addr).await.unwrap();
            let (_, _tx1, first_rx) = listener.accept().await.unwrap();
            let (mut other, _other_reverse) = a.dial(addr).await.unwrap();
            let (_, _tx2, mut receiver) = listener.accept().await.unwrap();

            // Both streams have left the sender. Only the live predecessor can delay Y.
            //
            //   0 s            1 s         3 s       4 s                  120 s
            //   X sent --------------------X canceled                     (due)
            //   Y sent --------> held -----> read
            //   Z sent ------------------------------> read
            let net = world.network();
            let start = world.current();
            net.add_link(a.ip(), b.ip(), Link::new(Duration::from_secs(120)))
                .unwrap();
            first.send(IoBuf::from(b"x")).await.unwrap();
            net.update_link(a.ip(), b.ip(), Link::new(Duration::from_secs(1)))
                .unwrap();
            other.send(IoBuf::from(b"y")).await.unwrap();
            net.update_link(a.ip(), b.ip(), Link::new(Duration::from_secs(4)))
                .unwrap();
            other.send(IoBuf::from(b"z")).await.unwrap();

            // Before cancellation Y must still wait. Afterwards Z still owes its own latency.
            world.sleep(Duration::from_secs(3)).await;
            let mut read = Box::pin(receiver.recv(1));
            assert!(read.as_mut().now_or_never().is_none());
            drop(first_rx);
            assert_eq!(read.now_or_never().unwrap().unwrap().coalesce(), b"y");
            assert_eq!(receiver.recv(1).await.unwrap().coalesce(), b"z");
            assert_eq!(world.current(), start + Duration::from_secs(4));
        });
    }

    struct WakeCount(AtomicUsize);

    impl ArcWake for WakeCount {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct PauseWake(std::sync::mpsc::Sender<()>, std::sync::Barrier);

    impl ArcWake for PauseWake {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.send(()).unwrap();
            this.1.wait();
        }
    }

    #[test]
    fn test_crash_wakes_accept_during_an_earlier_dial() {
        DeterministicRunner::default().start_multi(|world| async move {
            // Stop the dialer in the first accept's wake after it queues the connection.
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2]));
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.context().bind(addr).await.unwrap();
            let (entered, entering) = std::sync::mpsc::channel();
            let pause = Arc::new(PauseWake(entered, std::sync::Barrier::new(2)));
            let mut first = Box::pin(listener.accept());
            assert!(
                first
                    .as_mut()
                    .poll(&mut TaskContext::from_waker(&waker(pause.clone())))
                    .is_pending()
            );
            let worker = std::thread::spawn(move || a.dial(addr).now_or_never().unwrap());
            entering.recv().unwrap();
            let _peer = first.now_or_never().unwrap().unwrap();

            // The next accept must observe the crash before the dialer returns.
            let count = Arc::new(WakeCount(AtomicUsize::new(0)));
            let mut next = Box::pin(listener.accept());
            assert!(
                next.as_mut()
                    .poll(&mut TaskContext::from_waker(&waker(count.clone())))
                    .is_pending()
            );
            b.crash();
            let wakes = count.0.load(Ordering::Relaxed);
            let closed = matches!(next.now_or_never(), Some(Err(Error::ReadFailed)));

            // Release the worker only after recording both observations.
            pause.1.wait();
            worker.join().unwrap().unwrap();
            assert_ne!(wakes, 0);
            assert!(closed);
        });
    }

    #[rstest]
    #[case::cancel_first(1)]
    #[case::deadline_first(2)]
    fn test_send_deadline_wakes_during_peer_cancellation(#[case] cancel_ms: u64) {
        struct Cancel(Arc<std::sync::Barrier>);

        impl ArcWake for Cancel {
            fn wake_by_ref(this: &Arc<Self>) {
                this.0.wait();
                this.0.wait();
            }
        }

        struct PausedReader(Arc<std::sync::Barrier>);

        impl ArcWake for PausedReader {
            fn wake_by_ref(_: &Arc<Self>) {}
        }

        impl Drop for PausedReader {
            fn drop(&mut self) {
                self.0.wait();
                self.0.wait();
            }
        }

        let ms = Duration::from_millis;
        let config = DeterministicConfig::default()
            .with_connect_timeout(Some(NZDuration!(ms(cancel_ms))))
            .with_read_write_timeout(Some(NZDuration!(ms(2))));
        DeterministicRunner::new(config).start_multi(|world| async move {
            // The dial callback cancels the read before or during dispatch of the send deadline.
            //
            //                    0 ms            1 ms           2 ms
            //   cancel first     dial, send      cancel read    send deadline
            //   deadline first   dial, send                     both due -> cancel read
            let start_time = world.current();
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut tx, _) = a.dial(addr).await.unwrap();
            let (_, _, mut rx) = listener.accept().await.unwrap();
            let target = IpAddr::from([10, 0, 0, 3]);
            let net = world.network();
            net.add_link(
                a.ip(),
                target,
                Link::ZERO.with_behavior(Behavior::Blackhole),
            )
            .unwrap();
            net.add_link(a.ip(), b.ip(), Link::new(ms(20))).unwrap();
            let gate = Arc::new(std::sync::Barrier::new(2));
            let cancel = waker(Arc::new(Cancel(gate.clone())));
            let mut dial = Box::pin(a.dial(SocketAddr::new(target, 8080)));
            assert!(
                dial.as_mut()
                    .poll(&mut TaskContext::from_waker(&cancel))
                    .is_pending()
            );
            let count = Arc::new(WakeCount(AtomicUsize::new(0)));
            let wake = waker(count.clone());
            let mut send = Box::pin(tx.send(vec![0; super::DEFAULT_BUFFER_SIZE + 1]));
            assert!(
                send.as_mut()
                    .poll(&mut TaskContext::from_waker(&wake))
                    .is_pending()
            );

            // Pause the worker in the reader's waker destructor after it removes the pipe.
            world.sleep_until(start_time + ms(cancel_ms - 1)).await;
            let start = gate.clone();
            let worker = std::thread::spawn(move || {
                let mut read = Box::pin(rx.recv(1));
                let wake = waker(Arc::new(PausedReader(start.clone())));
                assert!(
                    read.as_mut()
                        .poll(&mut TaskContext::from_waker(&wake))
                        .is_pending()
                );
                drop(wake);
                start.wait();
                start.wait();
                drop(read);
            });
            gate.wait();

            // The send must be notified even if destroying the reader's waker blocks.
            world.sleep_until(start_time + ms(2)).await;
            let wakes = count.0.load(Ordering::Relaxed);
            gate.wait();
            worker.join().unwrap();
            assert!(wakes > 0);
            if cancel_ms == 1 {
                assert!(matches!(send.now_or_never(), Some(Err(Error::SendFailed))));
            } else {
                assert!(matches!(send.now_or_never(), Some(Err(Error::Timeout))));
            }
        });
    }

    #[rstest]
    #[case::arrival(true, false)]
    #[case::deadline(false, false)]
    #[case::eof(false, true)]
    fn test_sibling_wakes_during_cancel(#[case] second_byte: bool, #[case] close: bool) {
        let ms = Duration::from_millis;
        let config = DeterministicConfig::default()
            .with_read_write_timeout((!close).then(|| NZDuration!(ms(2))));
        DeterministicRunner::new(config).start_multi(|world| async move {
            // A full window on X delays Y's bytes on the same link.
            //
            //              0 ms            1 ms          2 ms          20 ms
            //   X          cancel ------------------------------------- due
            //   Y          first byte      second byte   read deadline
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut first, _) = a.dial(addr).await.unwrap();
            let (_, _, first_rx) = listener.accept().await.unwrap();
            let (mut other, _) = a.dial(addr).await.unwrap();
            let (_, _, mut receiver) = listener.accept().await.unwrap();
            let net = world.network();
            net.add_link(a.ip(), b.ip(), Link::new(ms(20))).unwrap();
            let (entered, entering) = std::sync::mpsc::channel();
            let pause = Arc::new(PauseWake(entered, std::sync::Barrier::new(2)));
            let mut send = Box::pin(first.send(vec![0; super::DEFAULT_BUFFER_SIZE + 1]));
            assert!(
                send.as_mut()
                    .poll(&mut TaskContext::from_waker(&waker(pause.clone())))
                    .is_pending()
            );

            // Park Y before cancellation releases its first byte.
            net.update_link(a.ip(), b.ip(), Link::ZERO).unwrap();
            other.send(b"a").await.unwrap();
            if second_byte {
                net.update_link(a.ip(), b.ip(), Link::new(ms(1))).unwrap();
                other.send(b"b").await.unwrap();
            }
            let count = Arc::new(WakeCount(AtomicUsize::new(0)));
            let mut read = Box::pin(receiver.recv(2));
            assert!(
                read.as_mut()
                    .poll(&mut TaskContext::from_waker(&waker(count.clone())))
                    .is_pending()
            );

            // The last byte, deadline or EOF can finish Y while the worker is notifying X.
            let worker = std::thread::spawn(move || drop(first_rx));
            entering.recv().unwrap();
            if close {
                drop(other);
            } else {
                world.sleep(ms(if second_byte { 1 } else { 2 })).await;
            }
            let wakes = count.0.load(Ordering::Relaxed);
            pause.1.wait();
            worker.join().unwrap();
            assert!(wakes > 0);
            if second_byte {
                assert_eq!(read.await.unwrap().coalesce(), b"ab");
            } else if close {
                assert!(matches!(read.await, Err(Error::RecvFailed)));
            } else {
                assert!(matches!(read.await, Err(Error::Timeout)));
            }
        });
    }

    #[rstest]
    #[case::redial(false)]
    #[case::live_sibling(true)]
    fn test_discarded_chunk_does_not_delay_another_stream(#[case] sibling: bool) {
        DeterministicRunner::default().start_multi(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let mut listener = b.bind(addr).await.unwrap();
            let (mut tx, _reverse_rx) = a.dial(addr).await.unwrap();
            let (_, _reverse_tx, rx) = listener.accept().await.unwrap();
            let other = if sibling {
                Some(a.dial(addr).await.unwrap())
            } else {
                None
            };

            // Discard the only in-flight chunk while the reverse halves remain open.
            let oracle = world.network();
            oracle
                .add_link(a.ip(), b.ip(), Link::new(Duration::from_secs(120)))
                .unwrap();
            tx.send(IoBuf::from(b"x")).await.unwrap();
            drop((rx, tx));
            oracle.update_link(a.ip(), b.ip(), Link::ZERO).unwrap();

            // The remaining direction has no earlier bytes to wait for.
            let (mut tx, _rx) = match other {
                Some(pair) => pair,
                None => a.dial(addr).await.unwrap(),
            };
            let (_, _tx, mut rx) = listener.accept().await.unwrap();
            tx.send(IoBuf::from(b"y")).await.unwrap();
            assert_eq!(rx.recv(1).now_or_never().unwrap().unwrap().coalesce(), b"y");
        });
    }

    #[test]
    fn test_coarse_cycle_deadlines_and_poisoned_peek() {
        // With a 10ms executor cycle and 2ms timeouts, strictly earlier 2ms deadlines must beat
        // 5ms arrivals/handshakes, while 1ms and exact 2ms ties still succeed.
        let cfg = DeterministicConfig::default()
            .with_seed(55)
            .with_cycle(NZDuration!(Duration::from_millis(10)))
            .with_connect_timeout(Some(NZDuration!(Duration::from_millis(2))))
            .with_read_write_timeout(Some(NZDuration!(Duration::from_millis(2))));

        DeterministicRunner::new(cfg).start_multi(|context| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 14, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 14, 2));
            let h_a = context.host(ip_a);
            let h_b = context.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = context.network();

            let mut listener = c_b.bind(SocketAddr::new(ip_b, 8025)).await.unwrap();

            // A 5 ms round trip exceeds the 2 ms deadline even on a 10 ms cycle.
            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(5)))
                .unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
            assert!(matches!(
                c_a.dial(SocketAddr::new(ip_b, 8025)).await,
                Err(Error::Timeout)
            ));

            // Exact tie (2ms RTT == 2ms connect_timeout) succeeds.
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_millis(2)))
                .unwrap();
            let (mut s_tie, _) = c_a.dial(SocketAddr::new(ip_b, 8025)).await.unwrap();
            let (_, _, mut r_tie) = listener.accept().await.unwrap();

            // An arrival exactly at the 2 ms receive deadline wins.
            s_tie.send(IoBuf::from(b"ok")).await.unwrap();
            assert_eq!(r_tie.recv(2).await.unwrap().coalesce().as_ref(), b"ok");

            // 5ms arrival after 2ms read_write_timeout must fail with Timeout, and peek on a
            // poisoned/timed-out stream must expose no partial prefix.
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_millis(1)))
                .unwrap();
            s_tie.send(IoBuf::from(b"hi")).await.unwrap();
            oracle
                .update_link(ip_a, ip_b, Link::new(Duration::from_millis(5)))
                .unwrap();
            s_tie.send(IoBuf::from(b"!!")).await.unwrap();
            // First 2 bytes arrive at 1ms, remaining 2 bytes arrive at 5ms (> 2ms timeout).
            assert!(matches!(r_tie.recv(4).await, Err(Error::Timeout)));
            assert!(r_tie.peek(4).is_empty());

            // 3. Cancelled recv also hides partial buffered bytes from peek.
            oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
            let (mut s_can, _) = c_a.dial(SocketAddr::new(ip_b, 8025)).await.unwrap();
            let (_, _, mut r_can) = listener.accept().await.unwrap();
            s_can.send(IoBuf::from(b"part")).await.unwrap();
            assert!(r_can.recv(8).now_or_never().is_none());
            assert!(r_can.peek(8).is_empty());
        });
    }
}

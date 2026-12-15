//! Socket handles and the guards that release ports, timers and waiters on cancellation.

use super::{
    Behavior, Config, DialOutcome, EPHEMERAL_PORT_RANGE, Fabric, FabricInner, IoDeadlineWaiter,
    IoWaitTarget, ListenerEntry, PendingDial, Pipe, Reservation, sample_latency,
};
use crate::{
    Error, IoBufs,
    deterministic::Revocation,
    network::simulated::scheduler::{Delivery, Item, Priority},
};
use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use commonware_utils::{SystemTimeExt as _, sync::Mutex};
use std::{
    collections::VecDeque,
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    task::{Poll, Waker},
    time::SystemTime,
};

// Bound each allocation even when a large window admits many chunks in one poll.
const MAX_CHUNK_SIZE: usize = 64 * 1024;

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
        let window = inner.config.send_window_size;
        let armed = if let Some(timeout) = inner.read_write_timeout
            && let Some(pipe) = inner.pipes.get_mut(&pipe_id)
            && target.blocked(pipe, window)
        {
            // Share the pipe's registration without keeping a canceled operation alive.
            let ready = match target {
                IoWaitTarget::Recv(_) => &mut pipe.recv_waker,
                IoWaitTarget::Send(_) => &mut pipe.send_waker,
            };
            let notification = Arc::downgrade(ready.slot.get_or_insert_default());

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
                    notification,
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
/// closes that direction and clears any waiter still registered on the pipe.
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
            // Stage one chunk outside the lock. Advancing the caller's buffers can
            // run a destructor that reenters the fabric.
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
                    let window = inner.config.send_window_size;
                    let free = pipe.send_capacity(window);
                    if free > 0 { free } else { window.get() }
                };
                let copy_len = unsent.min(avail.min(MAX_CHUNK_SIZE) as u128) as usize;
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
                                let free = pipe.send_capacity(inner.config.send_window_size);
                                let link = inner.effective_link(from, to).expect(
                                    "live pipe must have an active Deliver or Blackhole link",
                                );
                                debug_assert_ne!(link.behavior, Behavior::Fail);

                                // A full window needs a pull, a cut or the call deadline to wake it.
                                if free == 0 {
                                    let pipe = inner.pipes.get_mut(&self.pipe_id).unwrap();
                                    retired = pipe.send_waker.replace(cx_waker);
                                    Poll::Pending
                                } else {
                                    retired = pipe.send_waker.retire();
                                    let take_len = staged.len().min(free);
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
                let target = len.max(inner.config.read_buffer_size.get());

                // A later delivery cannot undo an expired deadline.
                if self.owner_revoked.is_set() {
                    Poll::Ready(Err(Error::RecvFailed))
                } else if deadline.is_timed_out(&inner) {
                    Poll::Ready(Err(Error::Timeout))
                } else if let Some(pipe) = inner.pipes.get_mut(&self.pipe_id) {
                    // Pull arrived bytes into the local read buffer and release sender backpressure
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
                    Some(peer) => (Poll::Ready(Ok(peer)), None),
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

/// One host's sockets on a shared fabric with link faults and bandwidth limits.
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
        Self::new(Config::default())
    }
}

impl Network {
    /// Creates an isolated network with zero propagation delay and no bandwidth caps.
    pub fn new(config: Config) -> Self {
        Self::for_host(
            Arc::new(Fabric {
                inner: Mutex::new(FabricInner {
                    config,
                    ..FabricInner::default()
                }),
            }),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Arc::new(Revocation::default()),
            true,
        )
    }

    pub(crate) const fn for_host(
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

        // Queue the connection and take the waiter together. The next accept can
        // register even while this dialer is still waking the previous caller.
        let listener = inner.listeners.get_mut(&socket).expect("validated binding");
        listener.incoming.push_back((
            SocketAddr::new(local_ip, port),
            listener_sink,
            listener_stream,
        ));
        Ok((dialer_sink, dialer_stream, listener.accept_waker.take()))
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
                    accept_waker: None,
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

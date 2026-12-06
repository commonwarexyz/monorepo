//! Validator-side authenticated user session server.
//!
//! Enforces accept-rate and concurrent-connection bounds before reading any byte of the handshake
//! prelude, then upgrades each connection via SAKE V1 (ML-KEM-768 + ML-DSA-65) over CUPS V1
//! (ChaCha20-Poly1305) under [`crate::SESSION_NAMESPACE`] with a handshake deadline.

use crate::{
    SESSION_NAMESPACE,
    checker::Mailbox as CheckerMailbox,
    pool::{InsertResult, SharedPool},
    session::{
        DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_HANDSHAKE_AGE, DEFAULT_SYNCHRONY_BOUND,
        SessionUpgrader, build_upgrader, session_suite,
        wire::{Rejection, Request, Response},
    },
    types::{Account, AccountState, ValidatorKey},
};
use commonware_codec::{Copying, Decode, EncodeSize as _, MaxEncodeSize, Write as _};
use commonware_consensus::types::{Epoch, View};
use commonware_cryptography::{
    Digestible as _,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::{select, select_loop};
use commonware_runtime::{
    Clock, ContextCell, Handle, IoBufMut, Listener, Network, Quota, RateLimiter, SinkOf, Spawner,
    StreamOf, spawn_cell,
};
use commonware_stream::Upgrader;
use commonware_utils::{
    Participant,
    channel::{mpsc, oneshot},
    concurrency::{Limiter, Reservation},
    non_empty_vec,
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tracing::debug;
use zeroize::Zeroize as _;

/// Asynchronous reader of applied account state used to answer [`Request::Account`].
pub trait AccountReader: Send + Sync + 'static {
    /// Returns the applied state of `account` (default zeros when absent).
    fn read_account(
        &self,
        account: Account,
    ) -> Pin<Box<dyn Future<Output = AccountState> + Send + '_>>;
}

/// Stateless admission hook consulted during the SAKE handshake before authentication completes.
pub trait AdmissionPolicy: Clone + Send + Sync + 'static {
    /// Returns `true` if the claimed user public key is allowed to open a session.
    fn admit(&self, key: &ValidatorKey) -> bool;
}

/// Demo-only admission policy that admits every ML-DSA-65 user key.
///
/// A production deployment should restrict which user keys may open sessions.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdmitAll;

impl AdmissionPolicy for AdmitAll {
    fn admit(&self, _: &ValidatorKey) -> bool {
        true
    }
}

/// Configuration for the validator session [`Server`].
#[derive(Clone)]
pub struct Config<P: AdmissionPolicy = AdmitAll> {
    /// Socket address to bind for incoming user sessions.
    pub address: SocketAddr,
    /// Validator participant index in the committee.
    pub validator_index: Participant,
    /// Total number of validators in the committee.
    pub participants: usize,
    /// Configured MAC tag length in bits (`1..=256`).
    pub tag_bits: u32,
    /// Validator's ML-DSA-65 signing key.
    pub signer: MlDsaPrivateKey<MlDsa65>,
    /// Stateless peer admission policy.
    pub policy: P,
    /// Maximum number of concurrent connections (handshaking plus established).
    pub max_connections: NonZeroU32,
    /// Rate limit for newly accepted connections before any prelude byte is read.
    pub accept_rate: Quota,
    /// Clock skew tolerated during SAKE handshakes.
    pub synchrony_bound: Duration,
    /// Maximum age accepted for SAKE handshake messages.
    pub max_handshake_age: Duration,
    /// Deadline for completing a session handshake.
    pub handshake_timeout: Duration,
    /// Maximum plaintext bytes allowed in one user request.
    ///
    /// Must not exceed the underlying CUPS frame limit. Outbound responses always use at least
    /// `Response::MAX_ENCODE_SIZE` on the CUPS channel while inbound requests remain bounded to
    /// this value.
    pub max_request_size: u32,
    /// Per-session request rate limit.
    pub request_rate: Quota,
    /// Maximum idle duration without a request before closing a session.
    pub idle_timeout: Duration,
    /// Maximum duration allowed for writing a response or notice before closing a session.
    pub write_timeout: Duration,
    /// Maximum number of queued asynchronous notices per session. Further notices are dropped.
    pub notice_queue_size: NonZeroUsize,
}

impl Config<AdmitAll> {
    /// Creates a configuration with standard handshake defaults and [`AdmitAll`].
    pub fn default_with(
        address: SocketAddr,
        validator_index: Participant,
        participants: usize,
        tag_bits: u32,
        signer: MlDsaPrivateKey<MlDsa65>,
    ) -> Self {
        let max_req =
            Request::max_encode_size(participants, tag_bits).max(Response::MAX_ENCODE_SIZE) as u32;
        Self {
            address,
            validator_index,
            participants,
            tag_bits,
            signer,
            policy: AdmitAll,
            max_connections: NonZeroU32::new(128).unwrap(),
            accept_rate: Quota::per_second(NonZeroU32::new(64).unwrap()),
            synchrony_bound: DEFAULT_SYNCHRONY_BOUND,
            max_handshake_age: DEFAULT_MAX_HANDSHAKE_AGE,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_request_size: max_req,
            request_rate: Quota::per_second(NonZeroU32::new(32).unwrap()),
            idle_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(5),
            notice_queue_size: NonZeroUsize::new(64).unwrap(),
        }
    }
}
/// Single-slot coalescing notifier for pushed consensus views.
///
/// A newer view overwrites any unsent older view so a slow session receives the latest view
/// without building a backlog or consuming slots in the epoch notice queue.
struct ViewSlot {
    pending: Mutex<Option<View>>,
    wake_tx: mpsc::Sender<()>,
}

impl ViewSlot {
    fn new() -> (Arc<Self>, mpsc::Receiver<()>) {
        let (wake_tx, wake_rx) = mpsc::channel(1);
        (
            Arc::new(Self {
                pending: Mutex::new(None),
                wake_tx,
            }),
            wake_rx,
        )
    }

    fn push(&self, view: View) -> bool {
        *self.pending.lock() = Some(view);
        !matches!(
            self.wake_tx.try_send(()),
            Err(mpsc::error::TrySendError::Closed(_))
        )
    }

    fn take(&self) -> Option<View> {
        self.pending.lock().take()
    }
}

struct SessionHandle {
    notice_tx: mpsc::Sender<Response>,
    close_tx: Option<oneshot::Sender<()>>,
    view_slot: Arc<ViewSlot>,
    view_subscribed: bool,
}

type RegisteredSession = (
    u64,
    Epoch,
    mpsc::Receiver<Response>,
    Arc<ViewSlot>,
    mpsc::Receiver<()>,
    oneshot::Receiver<()>,
);

struct Sessions {
    current_epoch: Epoch,
    current_view: View,
    next_id: u64,
    next_conn_id: u64,
    closed: bool,
    by_id: HashMap<u64, SessionHandle>,
    conn_tasks: HashMap<u64, Handle<()>>,
    account_reader: Option<Arc<dyn AccountReader>>,
}

impl Sessions {
    fn new(initial_epoch: Epoch) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_view: View::zero(),
            next_id: 0,
            next_conn_id: 0,
            closed: false,
            by_id: HashMap::new(),
            conn_tasks: HashMap::new(),
            account_reader: None,
        }
    }

    fn register(&mut self, queue_cap: NonZeroUsize) -> Option<RegisteredSession> {
        if self.closed {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let (notice_tx, notice_rx) = mpsc::channel(queue_cap.get());
        let (close_tx, close_rx) = oneshot::channel();
        let (view_slot, view_wake_rx) = ViewSlot::new();
        self.by_id.insert(
            id,
            SessionHandle {
                notice_tx,
                close_tx: Some(close_tx),
                view_slot: Arc::clone(&view_slot),
                view_subscribed: false,
            },
        );
        Some((
            id,
            self.current_epoch,
            notice_rx,
            view_slot,
            view_wake_rx,
            close_rx,
        ))
    }

    fn subscribe_views(&mut self, id: u64) {
        let current = self.current_view;
        let closed = self.by_id.get_mut(&id).is_some_and(|handle| {
            handle.view_subscribed = true;
            !handle.view_slot.push(current)
        });
        if closed {
            self.unregister(id);
        }
    }

    fn unregister(&mut self, id: u64) {
        if let Some(mut handle) = self.by_id.remove(&id) {
            let _ = handle.close_tx.take();
        }
    }

    fn push_to(&mut self, response: &Response) {
        let mut drop_ids = Vec::new();
        for (&id, handle) in &self.by_id {
            // Best-effort notices drop on a full queue without closing the session.
            // A stalled reader is closed by the writer's write deadline instead.
            if matches!(
                handle.notice_tx.try_send(response.clone()),
                Err(mpsc::error::TrySendError::Closed(_))
            ) {
                drop_ids.push(id);
            }
        }
        for id in drop_ids {
            self.unregister(id);
        }
    }

    fn push_view(&mut self, view: View) {
        if view <= self.current_view {
            return;
        }
        self.current_view = view;
        let mut drop_ids = Vec::new();
        for (&id, handle) in &self.by_id {
            if handle.view_subscribed && !handle.view_slot.push(view) {
                drop_ids.push(id);
            }
        }
        for id in drop_ids {
            self.unregister(id);
        }
    }

    fn close_all(&mut self) {
        self.closed = true;
        self.account_reader = None;
        self.by_id.clear();
    }

    fn take_conn_tasks(&mut self) -> Vec<Handle<()>> {
        self.conn_tasks.drain().map(|(_, handle)| handle).collect()
    }
}

/// Non-blocking handle for pushing epoch and view notices to connected user sessions.
#[derive(Clone)]
pub struct Mailbox {
    local_addr: SocketAddr,
    sessions: Arc<Mutex<Sessions>>,
}

impl Mailbox {
    /// Returns the socket address the server bound.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Closes all currently registered sessions, detaches the account reader, and rejects new
    /// registrations.
    pub fn close_all(&self) {
        self.sessions.lock().close_all();
    }

    /// Closes all sessions, detaches the account reader, and waits for all spawned connection
    /// tasks to terminate so no session task retains a database read handle during shutdown.
    pub async fn shutdown(&self) {
        let tasks = {
            let mut sessions = self.sessions.lock();
            sessions.close_all();
            sessions.take_conn_tasks()
        };
        for handle in &tasks {
            handle.abort();
        }
        for handle in tasks {
            let _ = handle.await;
        }
    }

    /// Installs the applied-state reader used to answer [`Request::Account`].
    pub fn set_account_reader(&self, reader: Arc<dyn AccountReader>) {
        self.sessions.lock().account_reader = Some(reader);
    }

    /// Updates the reported tip epoch and pushes `Response::Epoch` to all connected sessions
    /// when `current` advances.
    ///
    /// Never blocks. If a session's bounded notice queue is full, the notice is dropped and
    /// the session remains open.
    pub fn epoch_changed(&self, current: Epoch) {
        let mut sessions = self.sessions.lock();
        if current <= sessions.current_epoch {
            return;
        }
        sessions.current_epoch = current;
        sessions.push_to(&Response::Epoch { current });
    }

    /// Updates the validator's highest observed consensus view and notifies subscribed sessions
    /// when `view` rises.
    ///
    /// Never blocks. Pending unsent views for a session are replaced by the latest view.
    pub fn view_changed(&self, view: View) {
        self.sessions.lock().push_view(view);
    }

    /// Returns the number of currently authenticated, established sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.lock().by_id.len()
    }
}
struct SharedConfig<P: AdmissionPolicy> {
    validator_index: Participant,
    participants: usize,
    tag_bits: u32,
    policy: P,
    upgrader: SessionUpgrader,
    max_request_size: u32,
    request_rate: Quota,
    idle_timeout: Duration,
    write_timeout: Duration,
    notice_queue_size: NonZeroUsize,
}

/// Actor listening for authenticated user sessions and serving `Online`, `Submit`, `Account`, and `Views`.
pub struct Server<E: Spawner + Clock + Network + CryptoRng, P: AdmissionPolicy = AdmitAll> {
    context: ContextCell<E>,
    listener: E::Listener,
    shared: Arc<SharedConfig<P>>,
    checker: CheckerMailbox,
    pool: SharedPool,
    sessions: Arc<Mutex<Sessions>>,
    conn_limiter: Limiter,
    accept_limiter: RateLimiter<E>,
}

impl<E: Spawner + Clock + Network + CryptoRng, P: AdmissionPolicy> Server<E, P> {
    /// Binds the TCP listener and initializes the session server.
    ///
    /// # Panics
    ///
    /// Panics if `config.max_request_size` exceeds the underlying CUPS maximum frame size.
    pub async fn init(
        context: E,
        config: Config<P>,
        checker: CheckerMailbox,
        pool: SharedPool,
    ) -> Result<(Self, Mailbox), commonware_runtime::Error> {
        assert!(
            config.max_request_size <= <SessionUpgrader as Upgrader>::MAX_SIZE,
            "max_request_size exceeds CUPS frame limit"
        );
        let listener = context.bind(config.address).await?;
        let local_addr = listener
            .local_addr()
            .expect("bound listener has local address");
        let Ok(initial_epoch) = checker.tip().await else {
            return Err(commonware_runtime::Error::Closed);
        };
        let sessions = Arc::new(Mutex::new(Sessions::new(initial_epoch)));
        let upgrader = build_upgrader(
            config.signer,
            config.synchrony_bound,
            config.max_handshake_age,
            config.handshake_timeout,
        );
        let shared = Arc::new(SharedConfig {
            validator_index: config.validator_index,
            participants: config.participants,
            tag_bits: config.tag_bits,
            policy: config.policy,
            upgrader,
            max_request_size: config.max_request_size,
            request_rate: config.request_rate,
            idle_timeout: config.idle_timeout,
            write_timeout: config.write_timeout,
            notice_queue_size: config.notice_queue_size,
        });
        let accept_limiter =
            RateLimiter::direct_with_clock(config.accept_rate, context.child("accept_rate"));
        let mailbox = Mailbox {
            local_addr,
            sessions: Arc::clone(&sessions),
        };
        let server = Self {
            context: ContextCell::new(context),
            listener,
            shared,
            checker,
            pool,
            sessions,
            conn_limiter: Limiter::new(config.max_connections),
            accept_limiter,
        };
        Ok((server, mailbox))
    }

    /// Spawns the session server accept loop.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        select_loop! {
            self.context,
            on_stopped => {
                self.sessions.lock().close_all();
                debug!("session server stopped");
            },
            accepted = self.listener.accept() => {
                let Ok((peer_addr, sink, stream)) = accepted else {
                    debug!("session listener closed");
                    break;
                };
                // Enforce accept rate and concurrent cap before reading any prelude byte.
                if self.accept_limiter.check().is_err() {
                    debug!(%peer_addr, "accept rate exceeded");
                    continue;
                }
                let Some(permit) = self.conn_limiter.try_acquire() else {
                    debug!(%peer_addr, "max concurrent connections reached");
                    continue;
                };
                let conn_id = {
                    let mut st = self.sessions.lock();
                    if st.closed {
                        break;
                    }
                    let id = st.next_conn_id;
                    st.next_conn_id = st.next_conn_id.wrapping_add(1);
                    id
                };
                let shared = Arc::clone(&self.shared);
                let checker = self.checker.clone();
                let pool = self.pool.clone();
                let sessions = Arc::clone(&self.sessions);
                let sessions_cleanup = Arc::clone(&self.sessions);
                let handle = self.context.child("session").spawn(move |ctx| async move {
                    handle_connection(ctx, permit, shared, checker, pool, sessions, sink, stream).await;
                    sessions_cleanup.lock().conn_tasks.remove(&conn_id);
                });
                let mut st = self.sessions.lock();
                if st.closed {
                    drop(st);
                    handle.abort();
                } else {
                    st.conn_tasks.insert(conn_id, handle);
                }
            },
        }
        self.sessions.lock().close_all();
    }
}
#[allow(clippy::too_many_arguments)]
async fn handle_connection<E: Spawner + Clock + Network + CryptoRng, P: AdmissionPolicy>(
    context: E,
    _permit: Reservation,
    shared: Arc<SharedConfig<P>>,
    checker: CheckerMailbox,
    pool: SharedPool,
    sessions: Arc<Mutex<Sessions>>,
    sink: SinkOf<E>,
    stream: StreamOf<E>,
) {
    // Authenticate peer under SAKE V1 + CUPS V1 with the configured deadline and policy.
    // Box the handshake future so steady-state session tasks do not retain ML-DSA/ML-KEM
    // handshake state in their generator frames.
    let policy = shared.policy.clone();
    let upgraded = Box::pin(
        shared.upgrader.clone().listen(
            context.child("handshake"),
            SESSION_NAMESPACE,
            shared
                .max_request_size
                .max(Response::MAX_ENCODE_SIZE as u32),
            move |claimed_key: ValidatorKey| async move {
                if policy.admit(&claimed_key) {
                    Some(non_empty_vec![session_suite()])
                } else {
                    None
                }
            },
            stream,
            sink,
        ),
    )
    .await;
    let Ok((peer_key, _suite, mut sender, mut receiver)) = upgraded else {
        debug!("session handshake failed or timed out");
        return;
    };

    // Register the authenticated session and immediately report the current tip epoch.
    // If shutdown began during the handshake, refuse registration and exit immediately.
    let account = Account::from_public_key(&peer_key);
    let Some((session_id, initial_epoch, notice_rx, view_slot, view_wake_rx, mut close_rx)) =
        sessions.lock().register(shared.notice_queue_size)
    else {
        return;
    };

    let request_limiter =
        RateLimiter::direct_with_clock(shared.request_rate, context.child("req_rate"));
    if !send_response(
        &context,
        &mut sender,
        &Response::Epoch {
            current: initial_epoch,
        },
        shared.write_timeout,
    )
    .await
    {
        sessions.lock().unregister(session_id);
        return;
    }

    // Run a dedicated writer task so neither CUPS sender nor receiver is canceled mid-I/O.
    let (reply_tx, reply_rx) = mpsc::channel::<(Response, bool)>(4);
    let write_timeout = shared.write_timeout;
    let sessions_w = Arc::clone(&sessions);
    let writer = context.child("writer").spawn(move |wctx| async move {
        run_writer(
            &wctx,
            &mut sender,
            reply_rx,
            notice_rx,
            view_slot,
            view_wake_rx,
            write_timeout,
            session_id,
            &sessions_w,
        )
        .await;
    });

    // Reader loop owns receiver exclusively. Keep recv() pinned across lazy idle timer
    // re-arms so it is only dropped when closing the session.
    let mut idle_deadline = context.current() + shared.idle_timeout;
    let mut idle_sleep = Box::pin(context.sleep_until(idle_deadline));
    loop {
        let frame = {
            let mut recv_fut = std::pin::pin!(receiver.recv());
            loop {
                select! {
                    _ = context.stopped() => break None,
                    _ = &mut close_rx => break None,
                    _ = &mut idle_sleep => {
                        if context.current() < idle_deadline {
                            idle_sleep = Box::pin(context.sleep_until(idle_deadline));
                            continue;
                        }
                        debug!(%account, "session idle timeout");
                        break None;
                    },
                    frame = &mut recv_fut => break Some(frame),
                }
            }
        };
        let Some(Ok(bufs)) = frame else {
            break;
        };
        let raw = bufs.coalesce();
        if raw.len() > shared.max_request_size as usize {
            debug!(%account, len = raw.len(), "session request exceeded max_request_size");
            break;
        }
        let (req, quota_cost) = match charge_and_decode_request(
            raw.as_ref(),
            &request_limiter,
            shared.participants,
            shared.tag_bits,
        ) {
            FrameCheck::Ok(req, quota_cost) => (req, quota_cost),
            FrameCheck::Malformed => {
                debug!(%account, "malformed session request");
                break;
            }
            FrameCheck::RateExceeded(quota_cost) => {
                debug!(%account, quota_cost, "session request rate exceeded");
                break;
            }
        };
        idle_deadline = context.current() + shared.idle_timeout;
        let (resp, close_after) = match req {
            Request::Online { epoch } => match checker.key(epoch, account).await {
                Ok(Some(key)) => (Response::Online { epoch, key }, false),
                Ok(None) => (Response::Unavailable { epoch }, false),
                Err(_) => (Response::Unavailable { epoch }, true),
            },
            Request::Submit(submission) => {
                let epoch = submission.transaction.epoch;
                let digest = submission.transaction.digest();
                handle_submit(account, digest, submission, &shared, &checker, &pool)
                    .await
                    .map_or_else(
                        || (Response::Unavailable { epoch }, true),
                        |result| (Response::Submitted { digest, result }, false),
                    )
            }
            Request::SubmitBatch(submissions) => {
                debug_assert_eq!(submissions.len(), quota_cost);
                handle_submit_batch(account, submissions, &shared, &checker, &pool).await
            }
            Request::Account => {
                let reader = sessions.lock().account_reader.clone();
                match reader {
                    Some(reader) => {
                        let state = select! {
                            _ = context.stopped() => break,
                            _ = &mut close_rx => break,
                            state = reader.read_account(account) => state,
                        };
                        (Response::Account(Some(state)), false)
                    }
                    None => (Response::Account(None), false),
                }
            }
            Request::Views => {
                sessions.lock().subscribe_views(session_id);
                continue;
            }
        };
        if reply_tx.send((resp, close_after)).await.is_err() || close_after {
            break;
        }
    }

    drop(reply_tx);
    let closing = sessions.lock().closed;
    sessions.lock().unregister(session_id);
    if closing {
        writer.abort();
    }
    let _ = writer.await;
}

async fn handle_submit<P: AdmissionPolicy>(
    session_account: Account,
    digest: Sha256Digest,
    submission: crate::types::Submission,
    shared: &SharedConfig<P>,
    checker: &CheckerMailbox,
    pool: &SharedPool,
) -> Option<Result<(), Rejection>> {
    // Cheapest checks first: account ownership, tag count and width, open epoch and own tag, pool.
    if submission.transaction.account != session_account {
        return Some(Err(Rejection::AccountMismatch));
    }
    if submission.tags.len() != shared.participants || submission.tags.bits() != shared.tag_bits {
        return Some(Err(Rejection::BadTagCount));
    }
    let Some(own_tag) = submission.tags.get(shared.validator_index.get() as usize) else {
        return Some(Err(Rejection::BadTagCount));
    };
    let epoch = submission.transaction.epoch;
    match checker
        .own_tag(
            epoch,
            session_account,
            digest,
            shared.validator_index,
            own_tag,
        )
        .await
    {
        Err(_) => return None,
        Ok(None) => return Some(Err(Rejection::EpochNotOpen)),
        Ok(Some(false)) => return Some(Err(Rejection::BadOwnTag)),
        Ok(Some(true)) => {}
    }
    Some(match pool.insert_with_digest(digest, submission) {
        InsertResult::Inserted | InsertResult::Duplicate => Ok(()),
        InsertResult::Full => Err(Rejection::PoolFull),
    })
}

async fn handle_submit_batch<P: AdmissionPolicy>(
    session_account: Account,
    submissions: Vec<crate::types::Submission>,
    shared: &SharedConfig<P>,
    checker: &CheckerMailbox,
    pool: &SharedPool,
) -> (Response, bool) {
    let mut results: Vec<(Sha256Digest, Option<Result<(), Rejection>>)> =
        Vec::with_capacity(submissions.len());
    let mut ready_indices: Vec<usize> = Vec::with_capacity(submissions.len());
    let mut ready_items: Vec<(Sha256Digest, crate::types::Submission)> =
        Vec::with_capacity(submissions.len());

    for submission in submissions {
        let digest = submission.transaction.digest();
        if submission.transaction.account != session_account {
            results.push((digest, Some(Err(Rejection::AccountMismatch))));
            continue;
        }
        if submission.tags.len() != shared.participants || submission.tags.bits() != shared.tag_bits
        {
            results.push((digest, Some(Err(Rejection::BadTagCount))));
            continue;
        }
        let Some(own_tag) = submission.tags.get(shared.validator_index.get() as usize) else {
            results.push((digest, Some(Err(Rejection::BadTagCount))));
            continue;
        };
        let epoch = submission.transaction.epoch;
        match checker
            .own_tag(
                epoch,
                session_account,
                digest,
                shared.validator_index,
                own_tag,
            )
            .await
        {
            Err(_) => return (Response::Unavailable { epoch }, true),
            Ok(None) => results.push((digest, Some(Err(Rejection::EpochNotOpen)))),
            Ok(Some(false)) => results.push((digest, Some(Err(Rejection::BadOwnTag)))),
            Ok(Some(true)) => {
                ready_indices.push(results.len());
                results.push((digest, None));
                ready_items.push((digest, submission));
            }
        }
    }

    if !ready_items.is_empty() {
        let inserted = pool.insert_batch_with_digests(ready_items);
        for (slot_idx, res) in ready_indices.into_iter().zip(inserted) {
            let outcome = match res {
                InsertResult::Inserted | InsertResult::Duplicate => Ok(()),
                InsertResult::Full => Err(Rejection::PoolFull),
            };
            results[slot_idx].1 = Some(outcome);
        }
    }

    let final_results = results
        .into_iter()
        .map(|(digest, res)| (digest, res.expect("every batch entry must resolve")))
        .collect();
    (Response::SubmittedBatch(final_results), false)
}

#[allow(clippy::too_many_arguments)]
async fn run_writer<C: Clock, S: commonware_stream::Sender>(
    clock: &C,
    sender: &mut S,
    mut reply_rx: mpsc::Receiver<(Response, bool)>,
    mut notice_rx: mpsc::Receiver<Response>,
    view_slot: Arc<ViewSlot>,
    mut view_wake_rx: mpsc::Receiver<()>,
    write_timeout: Duration,
    session_id: u64,
    sessions: &Mutex<Sessions>,
) {
    loop {
        let (resp, close_after) = select! {
            reply = reply_rx.recv() => {
                let Some(pair) = reply else { break; };
                pair
            },
            notice = notice_rx.recv() => {
                let Some(resp) = notice else { break; };
                (resp, false)
            },
            wake = view_wake_rx.recv() => {
                let Some(()) = wake else { break; };
                let Some(view) = view_slot.take() else { continue; };
                (Response::View { view }, false)
            },
        };
        if !send_response(clock, sender, &resp, write_timeout).await || close_after {
            break;
        }
    }
    sessions.lock().unregister(session_id);
}

async fn send_response<C: Clock, S: commonware_stream::Sender>(
    clock: &C,
    sender: &mut S,
    response: &Response,
    write_timeout: Duration,
) -> bool {
    send_response_inner(clock, sender, response, write_timeout)
        .await
        .0
}

enum FrameCheck {
    Ok(Request, usize),
    Malformed,
    RateExceeded(usize),
}

/// Peeks quota cost, charges `limiter` once per request or batched submission before decoding,
/// and decodes `raw` only when the full cost fits the remaining quota.
fn charge_and_decode_request<C: Clock>(
    raw: &[u8],
    limiter: &RateLimiter<C>,
    participants: usize,
    tag_bits: u32,
) -> FrameCheck {
    let Some(quota_cost) = Request::peek_quota_cost(raw) else {
        return FrameCheck::Malformed;
    };
    for _ in 0..quota_cost {
        if limiter.check().is_err() {
            return FrameCheck::RateExceeded(quota_cost);
        }
    }
    match Request::decode_cfg(Copying(raw), &(participants, tag_bits)) {
        Ok(req) => FrameCheck::Ok(req, quota_cost),
        Err(_) => FrameCheck::Malformed,
    }
}

async fn send_response_inner<C: Clock, S: commonware_stream::Sender>(
    clock: &C,
    sender: &mut S,
    response: &Response,
    write_timeout: Duration,
) -> (bool, bool) {
    // Encode into an owned IoBuf and zeroize it after send so Response::Online key bytes do not
    // linger in heap memory. Scope the pinned send future so its clone of `shared` drops before
    // `try_into_mut`, including when `write_timeout` fires.
    let mut buf = IoBufMut::with_capacity(response.encode_size());
    response.write(&mut buf);
    let shared = buf.freeze();
    let ok = {
        let mut send_fut = std::pin::pin!(sender.send(shared.clone()));
        if let Some(res) = std::future::poll_fn(|cx| match send_fut.as_mut().poll(cx) {
            std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await
        {
            res.is_ok()
        } else {
            select! {
                res = &mut send_fut => res.is_ok(),
                _ = clock.sleep(write_timeout) => false,
            }
        }
    };
    let zeroized = if let Ok(mut owned) = shared.try_into_mut() {
        owned.as_mut().zeroize();
        true
    } else {
        false
    };
    (ok, zeroized)
}
#[cfg(test)]
#[allow(clippy::large_futures)]
mod tests {
    use super::*;
    use crate::{
        checker::{Checker, Config as CheckerConfig},
        tag::{Binding, Tag, Tags},
        types::{Submission, Transaction},
    };
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZU32, NZUsize, test_rng};
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn checker_cfg(prefix: &str, tag_bits: u32) -> CheckerConfig {
        CheckerConfig {
            partition_prefix: prefix.into(),
            binding: Binding::Proposer,
            tag_bits,
            page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
            mailbox_size: NZUsize!(64),
        }
    }

    async fn raw_dial(
        context: &deterministic::Context,
        user_sk: MlDsaPrivateKey<MlDsa65>,
        val_pk: ValidatorKey,
        target: SocketAddr,
        max_msg_size: u32,
    ) -> Result<
        (
            <SessionUpgrader as commonware_stream::Upgrader>::Sender<
                StreamOf<deterministic::Context>,
                SinkOf<deterministic::Context>,
            >,
            <SessionUpgrader as commonware_stream::Upgrader>::Receiver<
                StreamOf<deterministic::Context>,
                SinkOf<deterministic::Context>,
            >,
        ),
        String,
    > {
        let (sink, stream) = context.dial(target).await.map_err(|e| e.to_string())?;
        let upgrader = build_upgrader(
            user_sk,
            DEFAULT_SYNCHRONY_BOUND,
            DEFAULT_MAX_HANDSHAKE_AGE,
            Duration::from_secs(2),
        );
        upgrader
            .dial(
                context.child("dial"),
                SESSION_NAMESPACE,
                max_msg_size,
                val_pk,
                session_suite(),
                stream,
                sink,
            )
            .await
            .map_err(|e| e.to_string())
    }

    async fn recv_resp(
        rx: &mut <SessionUpgrader as commonware_stream::Upgrader>::Receiver<
            StreamOf<deterministic::Context>,
            SinkOf<deterministic::Context>,
        >,
    ) -> Option<Response> {
        let bufs = rx.recv().await.ok()?;
        Response::decode(Copying(bufs.coalesce().as_ref())).ok()
    }

    #[derive(Clone)]
    struct DenyAll;
    impl AdmissionPolicy for DenyAll {
        fn admit(&self, _: &ValidatorKey) -> bool {
            false
        }
    }

    #[test]
    fn handshake_identity_isolation_online_restart_and_epoch_window() {
        let mut rng = test_rng();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let val_pk = val_sk.public_key();
        let wrong_pk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng).public_key();
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let max_size = Request::max_encode_size(6, 64) as u32;

        let runner = deterministic::Runner::seeded(41);
        let (alice_k0, checkpoint) = runner.start_and_recover({
            let val_sk = val_sk.clone();
            let val_pk = val_pk.clone();
            let alice_sk = alice_sk.clone();
            move |context| async move {
                let (checker, checker_mb) =
                    Checker::init(context.child("chk"), checker_cfg("sess", 64)).await;
                let _ch = checker.start();
                let pool = SharedPool::new(4, 16);
                let cfg = Config::default_with(addr(10_001), Participant::new(0), 6, 64, val_sk.clone());
                let (server, server_mb) =
                    Server::init(context.child("srv"), cfg, checker_mb.clone(), pool).await.unwrap();
                let _sh = server.start();

                // Wrong validator key is refused by SAKE.
                assert!(raw_dial(&context, alice_sk.clone(), wrong_pk, addr(10_001), max_size).await.is_err());

                // Admission policy rejecting keys refuses the handshake.
                let deny_cfg = Config {
                    address: addr(10_002),
                    validator_index: Participant::new(0),
                    participants: 6,
                    tag_bits: 64,
                    signer: val_sk,
                    policy: DenyAll,
                    max_connections: NZU32!(8),
                    accept_rate: Quota::per_second(NZU32!(64)),
                    synchrony_bound: DEFAULT_SYNCHRONY_BOUND,
                    max_handshake_age: DEFAULT_MAX_HANDSHAKE_AGE,
                    handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
                    max_request_size: max_size,
                    request_rate: Quota::per_second(NZU32!(64)),
                    idle_timeout: Duration::from_secs(30),
                    write_timeout: Duration::from_secs(5),
                    notice_queue_size: NZUsize!(16),
                };
                let (deny_srv, _) =
                    Server::init(context.child("deny"), deny_cfg, checker_mb.clone(), SharedPool::new(4, 16)).await.unwrap();
                let _dh = deny_srv.start();
                assert!(raw_dial(&context, alice_sk.clone(), val_pk.clone(), addr(10_002), max_size).await.is_err());

                // Alice and Bob each receive only their own account's key.
                let (mut a_tx, mut a_rx) = raw_dial(&context, alice_sk.clone(), val_pk.clone(), addr(10_001), max_size).await.unwrap();
                assert!(matches!(recv_resp(&mut a_rx).await, Some(Response::Epoch { current }) if current == Epoch::zero()));
                a_tx.send(Request::Online { epoch: Epoch::zero() }.encode()).await.unwrap();
                let Response::Online { epoch, key: a_k0 } = recv_resp(&mut a_rx).await.unwrap() else { panic!("expected Online"); };
                assert_eq!(epoch, Epoch::zero());
                assert_eq!(a_k0.as_bytes(), checker_mb.key(Epoch::zero(), alice).await.unwrap().unwrap().as_bytes());

                let (mut b_tx, mut b_rx) = raw_dial(&context, bob_sk, val_pk.clone(), addr(10_001), max_size).await.unwrap();
                assert!(matches!(recv_resp(&mut b_rx).await, Some(Response::Epoch { current }) if current == Epoch::zero()));
                b_tx.send(Request::Online { epoch: Epoch::zero() }.encode()).await.unwrap();
                let Response::Online { key: b_k0, .. } = recv_resp(&mut b_rx).await.unwrap() else { panic!("expected Online"); };
                assert_eq!(b_k0.as_bytes(), checker_mb.key(Epoch::zero(), bob).await.unwrap().unwrap().as_bytes());
                assert_ne!(a_k0.as_bytes(), b_k0.as_bytes());

                // Second session for Alice returns the exact same key.
                let (mut a2_tx, mut a2_rx) = raw_dial(&context, alice_sk.clone(), val_pk.clone(), addr(10_001), max_size).await.unwrap();
                assert!(matches!(recv_resp(&mut a2_rx).await, Some(Response::Epoch { .. })));
                a2_tx.send(Request::Online { epoch: Epoch::zero() }.encode()).await.unwrap();
                let Response::Online { key: a_k0_again, .. } = recv_resp(&mut a2_rx).await.unwrap() else { panic!("expected Online"); };
                assert_eq!(a_k0_again.as_bytes(), a_k0.as_bytes());

                // Epoch 2 is Unavailable when tip = 0, then becomes Online after raise(1).
                a_tx.send(Request::Online { epoch: Epoch::new(2) }.encode()).await.unwrap();
                assert!(matches!(recv_resp(&mut a_rx).await, Some(Response::Unavailable { epoch }) if epoch == Epoch::new(2)));
                assert!(checker_mb.raise(Epoch::new(1)).await.unwrap());
                server_mb.epoch_changed(Epoch::new(1));
                assert!(matches!(recv_resp(&mut a_rx).await, Some(Response::Epoch { current }) if current == Epoch::new(1)));
                a_tx.send(Request::Online { epoch: Epoch::new(2) }.encode()).await.unwrap();
                assert!(matches!(recv_resp(&mut a_rx).await, Some(Response::Online { epoch, .. }) if epoch == Epoch::new(2)));

                // Request::Account answers Account(None) before a database reader is attached.
                a_tx.send(Request::Account.encode()).await.unwrap();
                assert!(matches!(recv_resp(&mut a_rx).await, Some(Response::Account(None))));

                // Once attached, Request::Account answers only the session's own account state.
                struct MapReader(HashMap<Account, AccountState>);
                impl AccountReader for MapReader {
                    fn read_account(&self, account: Account) -> Pin<Box<dyn Future<Output = AccountState> + Send + '_>> {
                        let state = self.0.get(&account).copied().unwrap_or_default();
                        Box::pin(async move { state })
                    }
                }
                let mut states = HashMap::new();
                states.insert(
                    alice,
                    AccountState {
                        balance: 777,
                        nonce: 4,
                        bitmap: 0,
                    },
                );
                server_mb.set_account_reader(Arc::new(MapReader(states)));
                a_tx.send(Request::Account.encode()).await.unwrap();
                assert!(matches!(
                    recv_resp(&mut a_rx).await,
                    Some(Response::Account(Some(AccountState {
                        balance: 777,
                        nonce: 4,
                        bitmap: 0,
                    })))
                ));
                // Bob is absent from the map and reads as default zeros (cannot see Alice's state).
                b_tx.send(Request::Account.encode()).await.unwrap();
                // Drain Bob's Epoch(1) notice before the Account reply.
                loop {
                    match recv_resp(&mut b_rx).await.unwrap() {
                        Response::Epoch { .. } => continue,
                        Response::Account(Some(state)) => {
                            assert_eq!(state, AccountState::default());
                            break;
                        }
                        other => panic!("unexpected response for Bob: {other:?}"),
                    }
                }
                a_k0
            }
        });

        // Restart Checker and Server from storage on a fresh port: key for epoch 0 is unchanged.
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let (checker, checker_mb) =
                Checker::init(context.child("chk_r"), checker_cfg("sess", 64)).await;
            let _ch = checker.start();
            let cfg = Config::default_with(addr(10_003), Participant::new(0), 6, 64, val_sk);
            let (server, _) =
                Server::init(context.child("srv_r"), cfg, checker_mb.clone(), SharedPool::new(4, 16)).await.unwrap();
            let _sh = server.start();
            let (mut tx, mut rx) = raw_dial(&context, alice_sk, val_pk, addr(10_003), max_size).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Epoch { current }) if current == Epoch::new(1)));
            tx.send(Request::Online { epoch: Epoch::zero() }.encode()).await.unwrap();
            let Response::Online { key, .. } = recv_resp(&mut rx).await.unwrap() else { panic!("expected Online"); };
            assert_eq!(key.as_bytes(), alice_k0.as_bytes());

            // Raising tip to 2 moves floor to 1: epoch 0 (< floor) is Unavailable.
            assert!(checker_mb.raise(Epoch::new(2)).await.unwrap());
            tx.send(Request::Online { epoch: Epoch::zero() }.encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Unavailable { epoch }) if epoch == Epoch::zero()));

            // After close_all, a late handshake cannot register a new session.
            let mut late = Sessions::new(Epoch::zero());
            late.close_all();
            assert!(late.register(NZUsize!(2)).is_none());
        });
    }
    #[test]
    fn submit_all_rejections_zero_side_effect_own_tag_and_acceptance() {
        let mut rng = test_rng();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let val_pk = val_sk.public_key();
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let max_size = Request::max_encode_size(6, 64) as u32;

        deterministic::Runner::seeded(43).start(move |context| async move {
            let (checker, checker_mb) =
                Checker::init(context.child("chk"), checker_cfg("sub", 64)).await;
            let checker_h = checker.start();
            // Pool cap = 1 so the second valid submission hits PoolFull.
            let pool = SharedPool::new(1, 1);
            let cfg = Config::default_with(addr(10_101), Participant::new(0), 6, 64, val_sk);
            let (server, _) =
                Server::init(context.child("srv"), cfg, checker_mb.clone(), pool.clone()).await.unwrap();
            let _sh = server.start();

            let (mut tx, mut rx) = raw_dial(&context, alice_sk, val_pk.clone(), addr(10_101), max_size).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Epoch { .. })));
            tx.send(Request::Online { epoch: Epoch::zero() }.encode()).await.unwrap();
            let Response::Online { key, .. } = recv_resp(&mut rx).await.unwrap() else { panic!("expected Online"); };

            let make_tags = |count: usize, own: Tag| {
                let mut tags = Tags::new(64);
                for i in 0..count {
                    let zero = Tag::zero();
                    tags.push(if i == 0 { &own } else { &zero });
                }
                tags
            };

            // AccountMismatch.
            let wrong_acct = Transaction { account: bob, epoch: Epoch::zero(), nonce: 0, to: alice, amount: 1 };
            tx.send(Request::Submit(Submission { transaction: wrong_acct, tags: make_tags(6, Tag::zero()) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Submitted { result: Err(Rejection::AccountMismatch), .. })));

            // BadTagCount (5 instead of 6).
            let base_tx = Transaction { account: alice, epoch: Epoch::zero(), nonce: 0, to: bob, amount: 10 };
            tx.send(Request::Submit(Submission { transaction: base_tx, tags: make_tags(5, Tag::zero()) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Submitted { result: Err(Rejection::BadTagCount), .. })));

            // EpochNotOpen (epoch 2 when tip = 0).
            let future_tx = Transaction { account: alice, epoch: Epoch::new(2), nonce: 0, to: bob, amount: 10 };
            tx.send(Request::Submit(Submission { transaction: future_tx, tags: make_tags(6, Tag::zero()) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Submitted { result: Err(Rejection::EpochNotOpen), .. })));

            // BadOwnTag leaves no rejection in Checker, so valid retry succeeds and checks yes.
            let d0 = base_tx.digest();
            let good_tag = key.tag(Binding::Proposer, Epoch::zero(), Participant::new(0), &d0, 64);
            let bad_tag = if good_tag == Tag::zero() {
                key.tag(Binding::Proposer, Epoch::zero(), Participant::new(1), &d0, 64)
            } else {
                Tag::zero()
            };
            tx.send(Request::Submit(Submission { transaction: base_tx, tags: make_tags(6, bad_tag) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Submitted { digest, result: Err(Rejection::BadOwnTag) }) if digest == d0));
            assert_eq!(checker_mb.check_block(Participant::new(0), vec![(Epoch::zero(), alice, d0, good_tag)]).await.unwrap(), vec![true]);

            // The same transaction with the right tag is accepted, and a duplicate returns Ok
            // without filling another slot.
            tx.send(Request::Submit(Submission { transaction: base_tx, tags: make_tags(6, good_tag) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Submitted { digest, result: Ok(()) }) if digest == d0));
            assert!(pool.contains(&d0));
            tx.send(Request::Submit(Submission { transaction: base_tx, tags: make_tags(6, good_tag) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Submitted { digest, result: Ok(()) }) if digest == d0));

            // PoolFull when cap = 1 is reached.
            let tx2 = Transaction { account: alice, epoch: Epoch::zero(), nonce: 1, to: bob, amount: 5 };
            let d1 = tx2.digest();
            let tag1 = key.tag(Binding::Proposer, Epoch::zero(), Participant::new(0), &d1, 64);
            tx.send(Request::Submit(Submission { transaction: tx2, tags: make_tags(6, tag1) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut rx).await, Some(Response::Submitted { digest, result: Err(Rejection::PoolFull) }) if digest == d1));
            assert!(pool.contains(&d0));
            assert!(!pool.contains(&d1));

            // Epoch below floor returns EpochNotOpen even without Online on a fresh session.
            assert!(checker_mb.raise(Epoch::new(2)).await.unwrap());
            let (mut b_tx, mut b_rx) = raw_dial(&context, bob_sk, val_pk, addr(10_101), max_size).await.unwrap();
            assert!(matches!(recv_resp(&mut b_rx).await, Some(Response::Epoch { .. })));
            let stale_tx = Transaction { account: bob, epoch: Epoch::zero(), nonce: 0, to: alice, amount: 1 };
            b_tx.send(Request::Submit(Submission { transaction: stale_tx, tags: make_tags(6, Tag::zero()) }).encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut b_rx).await, Some(Response::Submitted { result: Err(Rejection::EpochNotOpen), .. })));

            // Stopped Checker replies Unavailable and closes the session.
            checker_h.abort();
            let _ = checker_h.await;
            b_tx.send(Request::Online { epoch: Epoch::new(2) }.encode()).await.unwrap();
            assert!(matches!(recv_resp(&mut b_rx).await, Some(Response::Unavailable { .. })));
            assert!(recv_resp(&mut b_rx).await.is_none());
        });
    }
    #[test]
    fn server_enforces_all_connection_rate_size_deadline_and_slow_reader_bounds() {
        let mut rng = test_rng();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let val_pk = val_sk.public_key();
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let max_size = Request::max_encode_size(6, 64) as u32;

        deterministic::Runner::seeded(47).start(move |context| async move {
            let (checker, checker_mb) =
                Checker::init(context.child("chk"), checker_cfg("bounds", 64)).await;
            let _ch = checker.start();

            // Connection cap (max_connections = 2) and idle deadline (500ms).
            let mut cfg =
                Config::default_with(addr(10_201), Participant::new(0), 6, 64, val_sk.clone());
            cfg.max_connections = NZU32!(2);
            cfg.idle_timeout = Duration::from_millis(500);
            cfg.notice_queue_size = NZUsize!(2);
            let (srv, srv_mb) = Server::init(
                context.child("srv_a"),
                cfg,
                checker_mb.clone(),
                SharedPool::new(4, 16),
            )
            .await
            .unwrap();
            let _h = srv.start();

            let (_tx1, mut rx1) = raw_dial(
                &context,
                alice_sk.clone(),
                val_pk.clone(),
                addr(10_201),
                max_size,
            )
            .await
            .unwrap();
            assert!(recv_resp(&mut rx1).await.is_some());
            let (mut tx2, mut rx2) = raw_dial(
                &context,
                bob_sk.clone(),
                val_pk.clone(),
                addr(10_201),
                max_size,
            )
            .await
            .unwrap();
            assert!(recv_resp(&mut rx2).await.is_some());
            // 3rd connection is refused before handshake completes.
            assert!(
                raw_dial(
                    &context,
                    alice_sk.clone(),
                    val_pk.clone(),
                    addr(10_201),
                    max_size
                )
                .await
                .is_err()
            );

            // Overflowing the bounded notice queue drops excess epoch notices without closing
            // alice, and bob stays responsive.
            for e in 1..=8u64 {
                srv_mb.epoch_changed(Epoch::new(e));
            }
            context.sleep(Duration::from_millis(20)).await;
            assert_eq!(srv_mb.session_count(), 2);
            // Alice still receives the notices that fit in the queue.
            assert!(matches!(
                recv_resp(&mut rx1).await,
                Some(Response::Epoch { .. })
            ));
            tx2.send(
                Request::Online {
                    epoch: Epoch::zero(),
                }
                .encode(),
            )
            .await
            .unwrap();
            loop {
                match recv_resp(&mut rx2).await {
                    Some(Response::Epoch { .. }) => continue,
                    Some(Response::Online { .. }) => break,
                    other => panic!("expected Online for bob, got {other:?}"),
                }
            }

            // Idle deadline closes both sessions after 500ms of silence.
            context.sleep(Duration::from_millis(600)).await;
            assert_eq!(srv_mb.session_count(), 0);
            assert!(recv_resp(&mut rx2).await.is_none());

            // Accept rate (1/sec) isolated with max_connections = 4 so cap cannot trigger.
            let mut cfg_rate =
                Config::default_with(addr(10_202), Participant::new(0), 6, 64, val_sk.clone());
            cfg_rate.max_connections = NZU32!(4);
            cfg_rate.accept_rate = Quota::per_second(NZU32!(1));
            let (srv_rate, _) = Server::init(
                context.child("srv_rate"),
                cfg_rate,
                checker_mb.clone(),
                SharedPool::new(4, 16),
            )
            .await
            .unwrap();
            let _hr = srv_rate.start();
            let (_tx_r1, mut rx_r1) = raw_dial(
                &context,
                alice_sk.clone(),
                val_pk.clone(),
                addr(10_202),
                max_size,
            )
            .await
            .unwrap();
            assert!(recv_resp(&mut rx_r1).await.is_some());
            // An immediate second dial fails only on accept_rate (3 connection slots stay free).
            assert!(
                raw_dial(
                    &context,
                    bob_sk.clone(),
                    val_pk.clone(),
                    addr(10_202),
                    max_size
                )
                .await
                .is_err()
            );
            context.sleep(Duration::from_millis(1100)).await;
            let (_tx_r2, mut rx_r2) = raw_dial(
                &context,
                bob_sk.clone(),
                val_pk.clone(),
                addr(10_202),
                max_size,
            )
            .await
            .unwrap();
            assert!(recv_resp(&mut rx_r2).await.is_some());

            // Handshake deadline (200ms) isolated with generous accept_rate.
            let mut cfg_hs =
                Config::default_with(addr(10_204), Participant::new(0), 6, 64, val_sk.clone());
            cfg_hs.max_connections = NZU32!(1);
            cfg_hs.accept_rate = Quota::per_second(NZU32!(64));
            cfg_hs.handshake_timeout = Duration::from_millis(200);
            let (srv_hs, _) = Server::init(
                context.child("srv_hs"),
                cfg_hs,
                checker_mb.clone(),
                SharedPool::new(4, 16),
            )
            .await
            .unwrap();
            let _hhs = srv_hs.start();
            let _stalled = context.dial(addr(10_204)).await.unwrap();
            context.sleep(Duration::from_millis(20)).await;
            assert!(
                raw_dial(
                    &context,
                    alice_sk.clone(),
                    val_pk.clone(),
                    addr(10_204),
                    max_size
                )
                .await
                .is_err()
            );
            context.sleep(Duration::from_millis(250)).await;
            let (_tx_ok, mut rx_ok) = raw_dial(
                &context,
                alice_sk.clone(),
                val_pk.clone(),
                addr(10_204),
                max_size,
            )
            .await
            .unwrap();
            assert!(recv_resp(&mut rx_ok).await.is_some());

            // Oversized request, clamped minimum frame size, and per-session request rate (2/sec).
            let mut cfg_c = Config::default_with(addr(10_203), Participant::new(0), 6, 64, val_sk);
            cfg_c.max_request_size = 64;
            cfg_c.request_rate = Quota::per_second(NZU32!(2));
            let (srv_c, _) = Server::init(
                context.child("srv_c"),
                cfg_c,
                checker_mb,
                SharedPool::new(4, 16),
            )
            .await
            .unwrap();
            let _hc = srv_c.start();

            let (mut tx_big, mut rx_big) = raw_dial(
                &context,
                alice_sk.clone(),
                val_pk.clone(),
                addr(10_203),
                256,
            )
            .await
            .unwrap();
            assert!(recv_resp(&mut rx_big).await.is_some());
            tx_big.send(vec![0u8; 128]).await.unwrap();
            assert!(recv_resp(&mut rx_big).await.is_none());

            let (mut tx_fast, mut rx_fast) = raw_dial(&context, bob_sk, val_pk, addr(10_203), 64)
                .await
                .unwrap();
            assert!(recv_resp(&mut rx_fast).await.is_some());
            for _ in 0..3 {
                let _ = tx_fast
                    .send(
                        Request::Online {
                            epoch: Epoch::zero(),
                        }
                        .encode(),
                    )
                    .await;
            }
            let mut responses = 0usize;
            while recv_resp(&mut rx_fast).await.is_some() {
                responses += 1;
            }
            assert_eq!(responses, 2);

            // Write deadline closes a stalled session writer and unregisters it.
            struct StalledSender;
            impl commonware_stream::Sender for StalledSender {
                type Error = commonware_runtime::Error;
                async fn send(
                    &mut self,
                    _msg: impl Into<commonware_runtime::IoBufs> + Send,
                ) -> Result<(), Self::Error> {
                    std::future::pending().await
                }
            }
            let sessions_w = Mutex::new(Sessions::new(Epoch::zero()));
            let (sid, _, notice_rx, view_slot, view_wake_rx, _close_rx) = sessions_w
                .lock()
                .register(NZUsize!(2))
                .expect("open session registry");
            let (reply_tx, reply_rx) = mpsc::channel(2);
            reply_tx
                .try_send((
                    Response::Epoch {
                        current: Epoch::zero(),
                    },
                    false,
                ))
                .unwrap();
            let start = context.current();
            let mut stalled = StalledSender;
            run_writer(
                &context,
                &mut stalled,
                reply_rx,
                notice_rx,
                view_slot,
                view_wake_rx,
                Duration::from_millis(120),
                sid,
                &sessions_w,
            )
            .await;
            let elapsed = context.current().duration_since(start).unwrap_or_default();
            assert!(elapsed >= Duration::from_millis(120));
            assert!(sessions_w.lock().by_id.is_empty());
        });
    }

    #[test]
    fn view_stream_subscribe_push_coalescing_and_unsubscribed_isolation() {
        let mut rng = test_rng();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let val_pk = val_sk.public_key();
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let max_size = Request::max_encode_size(6, 64) as u32;

        deterministic::Runner::seeded(49).start(move |context| async move {
            let (checker, checker_mb) =
                Checker::init(context.child("chk"), checker_cfg("vstream", 64)).await;
            let _ch = checker.start();
            let cfg = Config::default_with(addr(10_301), Participant::new(0), 6, 64, val_sk);
            let (server, srv_mb) = Server::init(
                context.child("srv"),
                cfg,
                checker_mb,
                SharedPool::new(4, 16),
            )
            .await
            .unwrap();
            let _sh = server.start();

            // Advance view before Alice subscribes so subscribe immediately delivers View(3).
            srv_mb.view_changed(View::new(3));

            let (mut a_tx, mut a_rx) =
                raw_dial(&context, alice_sk, val_pk.clone(), addr(10_301), max_size)
                    .await
                    .unwrap();
            let (mut b_tx, mut b_rx) = raw_dial(&context, bob_sk, val_pk, addr(10_301), max_size)
                .await
                .unwrap();
            assert!(matches!(
                recv_resp(&mut a_rx).await,
                Some(Response::Epoch { .. })
            ));
            assert!(matches!(
                recv_resp(&mut b_rx).await,
                Some(Response::Epoch { .. })
            ));

            // Only Alice subscribes to view updates.
            a_tx.send(Request::Views.encode()).await.unwrap();
            assert!(matches!(
                recv_resp(&mut a_rx).await,
                Some(Response::View { view }) if view == View::new(3)
            ));

            // Non-increasing views do not push. A rising view pushes only to subscribed Alice.
            srv_mb.view_changed(View::new(2));
            srv_mb.view_changed(View::new(3));
            srv_mb.view_changed(View::new(7));
            assert!(matches!(
                recv_resp(&mut a_rx).await,
                Some(Response::View { view }) if view == View::new(7)
            ));

            // Unsubscribed Bob receives no view frames ahead of his Account reply.
            b_tx.send(Request::Account.encode()).await.unwrap();
            assert!(matches!(
                recv_resp(&mut b_rx).await,
                Some(Response::Account(None))
            ));

            // Coalescing under a stalled writer: 50 view updates while blocked collapse to the
            // latest view without filling or dropping notices in the epoch notice queue.
            struct GatedSender {
                first_started: Option<oneshot::Sender<()>>,
                release: Option<oneshot::Receiver<()>>,
                sent: Arc<Mutex<Vec<Response>>>,
            }
            impl commonware_stream::Sender for GatedSender {
                type Error = commonware_runtime::Error;
                async fn send(
                    &mut self,
                    msg: impl Into<commonware_runtime::IoBufs> + Send,
                ) -> Result<(), Self::Error> {
                    let raw = msg.into().coalesce();
                    let resp = Response::decode(Copying(raw.as_ref())).unwrap();
                    self.sent.lock().push(resp);
                    if let Some(tx) = self.first_started.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release.take() {
                        let _ = rx.await;
                    }
                    Ok(())
                }
            }

            let sessions_c = Arc::new(Mutex::new(Sessions::new(Epoch::zero())));
            let (sid, _, notice_rx, view_slot, view_wake_rx, _close_rx) = sessions_c
                .lock()
                .register(NZUsize!(2))
                .expect("open session registry");
            sessions_c.lock().subscribe_views(sid);

            let (reply_tx, reply_rx) = mpsc::channel(2);
            let (first_tx, first_rx) = oneshot::channel();
            let (rel_tx, rel_rx) = oneshot::channel();
            let sent = Arc::new(Mutex::new(Vec::new()));
            let mut gated_sender = GatedSender {
                first_started: Some(first_tx),
                release: Some(rel_rx),
                sent: Arc::clone(&sent),
            };
            let sessions_w = Arc::clone(&sessions_c);
            let writer_h = context.child("coal_writer").spawn(move |wctx| async move {
                run_writer(
                    &wctx,
                    &mut gated_sender,
                    reply_rx,
                    notice_rx,
                    view_slot,
                    view_wake_rx,
                    Duration::from_secs(5),
                    sid,
                    &sessions_w,
                )
                .await;
            });

            // Wait until the initial View(0) send blocks in GatedSender.
            first_rx.await.unwrap();

            // Push 50 rising views and 2 epoch notices while the writer is stalled.
            for v in 1..=50u64 {
                sessions_c.lock().push_view(View::new(v));
            }
            sessions_c.lock().push_to(&Response::Epoch {
                current: Epoch::new(1),
            });
            sessions_c.lock().push_to(&Response::Epoch {
                current: Epoch::new(2),
            });

            // Release the writer, let it drain pending notices and the coalesced view, then close.
            let _ = rel_tx.send(());
            context.sleep(Duration::from_millis(20)).await;
            drop(reply_tx);
            writer_h.await.unwrap();

            let frames = sent.lock().clone();
            let views: Vec<u64> = frames
                .iter()
                .filter_map(|r| match r {
                    Response::View { view } => Some(view.get()),
                    _ => None,
                })
                .collect();
            let epochs: Vec<u64> = frames
                .iter()
                .filter_map(|r| match r {
                    Response::Epoch { current } => Some(current.get()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                views,
                vec![0, 50],
                "stalled writer must coalesce intermediate views to the latest view"
            );
            assert_eq!(
                epochs,
                vec![1, 2],
                "view updates must never consume or drop epoch notice queue slots"
            );
        });
    }

    #[test]
    fn submit_batch_mixed_outcomes_and_pre_decode_rate_limit() {
        let mut rng = test_rng();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let val_pk = val_sk.public_key();
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());
        let other_acct = Account::from_bytes([0xee; 32]);
        let to = Account::from_bytes([0x99; 32]);
        let p0 = Participant::new(0);

        deterministic::Runner::seeded(404).start(move |context| async move {
            let (checker, checker_mb) =
                Checker::init(context.child("chk"), checker_cfg("batch_srv", 64)).await;
            let _chk_h = checker.start();
            let pool = SharedPool::new(1, 4);
            let mut cfg = Config::default_with(addr(10_301), p0, 6, 64, val_sk);
            cfg.request_rate = Quota::per_second(NZU32!(6));
            let max_msg = cfg.max_request_size.max(Response::MAX_ENCODE_SIZE as u32);
            let (srv, _mb) =
                Server::init(context.child("srv"), cfg, checker_mb.clone(), pool.clone())
                    .await
                    .unwrap();
            let _srv_h = srv.start();

            let (mut tx, mut rx) = raw_dial(
                &context,
                user_sk.clone(),
                val_pk.clone(),
                addr(10_301),
                max_msg,
            )
            .await
            .unwrap();
            assert!(matches!(
                recv_resp(&mut rx).await,
                Some(Response::Epoch { .. })
            ));
            let key = checker_mb
                .key(Epoch::zero(), user_acct)
                .await
                .unwrap()
                .unwrap();

            let make_good = |nonce: u64| {
                let txn = Transaction {
                    account: user_acct,
                    epoch: Epoch::zero(),
                    nonce,
                    to,
                    amount: 5,
                };
                let tag = key.tag(Binding::Proposer, Epoch::zero(), p0, &txn.digest(), 64);
                let mut tags = Tags::new(64);
                for _ in 0..6 {
                    tags.push(&tag);
                }
                Submission {
                    transaction: txn,
                    tags,
                }
            };
            let s_ok = make_good(0);
            let s_pool_full = make_good(1);
            let mut s_bad_acct = make_good(2);
            s_bad_acct.transaction.account = other_acct;
            let mut s_bad_tag = make_good(3);
            s_bad_tag.tags = Tags::from_tags(64, std::iter::repeat_n(Tag::zero(), 6));
            let mut s_closed_epoch = make_good(4);
            s_closed_epoch.transaction.epoch = Epoch::new(9);
            let mut s_bad_count = make_good(5);
            s_bad_count.tags = Tags::new(64);

            let batch = vec![
                s_ok.clone(),
                s_pool_full.clone(),
                s_bad_acct.clone(),
                s_bad_tag.clone(),
                s_closed_epoch.clone(),
                s_bad_count.clone(),
            ];
            let expected_digests: Vec<Sha256Digest> =
                batch.iter().map(|s| s.transaction.digest()).collect();
            tx.send(Request::SubmitBatch(batch).encode()).await.unwrap();
            match recv_resp(&mut rx).await {
                Some(Response::SubmittedBatch(res)) => {
                    assert_eq!(
                        res,
                        vec![
                            (expected_digests[0], Ok(())),
                            (expected_digests[1], Err(Rejection::PoolFull)),
                            (expected_digests[2], Err(Rejection::AccountMismatch)),
                            (expected_digests[3], Err(Rejection::BadOwnTag)),
                            (expected_digests[4], Err(Rejection::EpochNotOpen)),
                            (expected_digests[5], Err(Rejection::BadTagCount)),
                        ]
                    );
                }
                other => panic!("expected SubmittedBatch, got {other:?}"),
            }
            assert_eq!(pool.len(), 1);

            // All 6 tokens were charged by the 6-item batch, so a subsequent valid request must
            // be refused for quota (closes the session without a reply).
            tx.send(Request::Account.encode()).await.unwrap();
            assert!(recv_resp(&mut rx).await.is_none());
        });
    }

    #[test]
    fn submit_batch_over_remaining_quota_refused_before_decode() {
        let mut rng = test_rng();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let val_pk = val_sk.public_key();
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());
        let to = Account::from_bytes([0x99; 32]);
        let p0 = Participant::new(0);

        deterministic::Runner::seeded(405).start(move |context| async move {
            // Direct check: 2-item batch prefix with truncated body against 1 remaining token must
            // fail with RateExceeded before Request::decode_cfg runs (not Malformed).
            let limiter = RateLimiter::direct_with_clock(Quota::per_second(NZU32!(2)), context.child("lim"));
            assert!(matches!(
                charge_and_decode_request(Request::Account.encode().as_ref(), &limiter, 6, 64),
                FrameCheck::Ok(Request::Account, 1)
            ));
            assert!(matches!(
                charge_and_decode_request(&[4u8, 2u8], &limiter, 6, 64),
                FrameCheck::RateExceeded(2)
            ));

            // End-to-end server check: after consuming 1 of 2 tokens with a valid Account query,
            // a valid 2-item batch is refused for quota and leaves the pool empty.
            let (checker, checker_mb) =
                Checker::init(context.child("chk"), checker_cfg("batch_quota2", 64)).await;
            let _chk_h = checker.start();
            let pool = SharedPool::new(4, 16);
            let mut cfg = Config::default_with(addr(10_302), p0, 6, 64, val_sk);
            cfg.request_rate = Quota::per_second(NZU32!(2));
            let max_msg = cfg.max_request_size.max(Response::MAX_ENCODE_SIZE as u32);
            let (srv, _mb) =
                Server::init(context.child("srv"), cfg, checker_mb.clone(), pool.clone())
                    .await
                    .unwrap();
            let _srv_h = srv.start();

            let (mut tx, mut rx) = raw_dial(
                &context,
                user_sk.clone(),
                val_pk.clone(),
                addr(10_302),
                max_msg,
            )
            .await
            .unwrap();
            assert!(matches!(
                recv_resp(&mut rx).await,
                Some(Response::Epoch { .. })
            ));
            let key = checker_mb
                .key(Epoch::zero(), user_acct)
                .await
                .unwrap()
                .unwrap();

            // Consume 1 of 2 tokens with a valid Account request.
            tx.send(Request::Account.encode()).await.unwrap();
            assert!(matches!(
                recv_resp(&mut rx).await,
                Some(Response::Account(None))
            ));

            // Now only 1 token remains; a valid 2-item batch must be refused and leave pool empty.
            let make_good = |nonce: u64| {
                let txn = Transaction {
                    account: user_acct,
                    epoch: Epoch::zero(),
                    nonce,
                    to,
                    amount: 5,
                };
                let tag = key.tag(Binding::Proposer, Epoch::zero(), p0, &txn.digest(), 64);
                let mut tags = Tags::new(64);
                for _ in 0..6 {
                    tags.push(&tag);
                }
                Submission {
                    transaction: txn,
                    tags,
                }
            };
            let batch = vec![make_good(0), make_good(1)];
            tx.send(Request::SubmitBatch(batch).encode()).await.unwrap();
            assert!(recv_resp(&mut rx).await.is_none());
            assert!(pool.is_empty());
        });
    }

    #[test]
    fn send_response_zeroizes_buffer_on_write_timeout() {
        struct PendingSender;
        impl commonware_stream::Sender for PendingSender {
            type Error = std::io::Error;
            async fn send(
                &mut self,
                msg: impl Into<commonware_runtime::IoBufs> + Send,
            ) -> Result<(), Self::Error> {
                let _held = msg.into();
                std::future::pending::<()>().await;
                Ok(())
            }
        }

        deterministic::Runner::seeded(505).start(|context| async move {
            let mut sender = PendingSender;
            let resp = Response::Online {
                epoch: Epoch::zero(),
                key: crate::tag::TagKey::new([0x42; 32]),
            };
            let (ok, zeroized) =
                send_response_inner(&context, &mut sender, &resp, Duration::from_millis(10)).await;
            assert!(!ok, "stalled send must time out");
            assert!(
                zeroized,
                "Response::Online buffer must be zeroized even when send times out"
            );
        });
    }
}

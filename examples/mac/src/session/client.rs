//! User-side authenticated session client.
//!
//! Maintains one reconnecting connection task per validator, automatically fetches epoch MAC
//! keys for each reported epoch and the next one, chooses the tagging epoch under the
//! `(f + 1, 4f + 1)` threshold rule, constructs per-validator authenticators, submits to a
//! chosen proposer, and confirms execution through an optional [`BlockStream`] and the
//! `Request::Account` nonce bound.

use crate::{
    SESSION_NAMESPACE,
    publish::{BlockStream, ExowareStore, PublishedBlock, Store, StreamConfig},
    report::Report,
    session::{
        DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_HANDSHAKE_AGE, DEFAULT_SYNCHRONY_BOUND,
        SessionUpgrader, build_upgrader, session_suite,
        wire::{Rejection, Request, Response},
    },
    tag::{Binding, MAX_TAG_BITS, Tag, TagKey, Tags},
    types::{Account, AccountState, Submission, Transaction, ValidatorKey},
};
use commonware_codec::{Copying, DecodeExt as _, Encode, MaxEncodeSize};
use commonware_consensus::types::{Epoch, EpochDelta};
use commonware_cryptography::{
    Digestible as _, Signer as _,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::{select, select_loop};
use commonware_runtime::{Clock, ContextCell, Handle, Network, Spawner, spawn_cell};
use commonware_stream::Upgrader as _;
use commonware_utils::{
    Faults, N5f1, Participant,
    channel::{fallible::OneshotExt as _, mpsc, oneshot},
    ordered::Set,
    sync::Mutex,
};
use futures::{StreamExt as _, stream::FuturesUnordered};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    future::Future,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use thiserror::Error;
use tracing::{debug, info, warn};
use zeroize::Zeroize as _;

/// Maximum number of submitted transactions whose observed stream outcome is retained.
const MAX_TRACKED_TXS: usize = 1024;

/// Initial backoff before restarting the live `BlockStream` after an unrecoverable error.
const STREAM_RESTART_INITIAL: Duration = Duration::from_millis(100);

/// Maximum backoff before restarting the live `BlockStream`.
const STREAM_RESTART_MAX: Duration = Duration::from_secs(5);

/// Maximum number of pipelined `Request::Account` queries in flight on one connection.
const MAX_INFLIGHT_ACCOUNT: usize = 32;

/// Number of `Request::Account` polls after an accepted block reports a transaction dropped
/// before returning [`ClientError::NotConfirmed`] early.
const DROPPED_ACCOUNT_POLLS: usize = 3;

/// Delay between post-`Dropped` account polls.
const DROPPED_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Fallback horizon when adding a large `Duration` to `SystemTime` overflows.
const SATURATING_DEADLINE_HORIZON: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

fn add_deadline_saturating(base: SystemTime, dur: Duration) -> SystemTime {
    base.checked_add(dur).unwrap_or_else(|| {
        base.checked_add(SATURATING_DEADLINE_HORIZON)
            .unwrap_or(base)
    })
}

/// Static identity and address of one committee validator.
#[derive(Clone, Debug)]
pub struct Validator {
    /// Participant index in `0..n`.
    pub index: Participant,
    /// Validator's ML-DSA-65 public key.
    pub key: ValidatorKey,
    /// Session server TCP address.
    pub address: SocketAddr,
}

/// Errors returned by [`Client`] submission helpers.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Unknown validator participant index.
    #[error("unknown validator {0}")]
    UnknownValidator(Participant),
    /// No established session to the target validator.
    #[error("validator {0} is not connected")]
    Disconnected(Participant),
    /// Timed out waiting for a validator reply.
    #[error("request to validator {0} timed out")]
    Timeout(Participant),
    /// The transfer was not confirmed as applied before returning.
    ///
    /// This is an observation and not an outcome. The transfer stays valid and a proposer that
    /// holds it can still have it applied until its epoch expires or the account's nonce is
    /// spent on another transfer.
    #[error(
        "transfer not confirmed (observed_dropped={observed_dropped}, observed_nonce={observed_nonce:?})"
    )]
    NotConfirmed {
        /// Last transaction built for this transfer.
        transaction: Transaction,
        /// Whether an accepted block reported this transaction as dropped without applied.
        observed_dropped: bool,
        /// Highest account nonce reported by at least `f + 1` distinct validators, if known.
        observed_nonce: Option<u64>,
    },
    /// Client has been shut down.
    #[error("client stopped")]
    Stopped,
}

/// Configuration for a user [`Client`].
#[derive(Clone)]
pub struct Config {
    /// User's ML-DSA-65 signing key.
    pub signer: MlDsaPrivateKey<MlDsa65>,
    /// Committee validators in participant order `0..n`.
    pub validators: Vec<Validator>,
    /// Tag binding mode.
    pub binding: Binding,
    /// Tag length in bits (`1..=256`).
    pub tag_bits: u32,
    /// Clock skew tolerated during SAKE handshakes.
    pub synchrony_bound: Duration,
    /// Maximum age accepted for SAKE handshake messages.
    pub max_handshake_age: Duration,
    /// Deadline for each dial plus handshake attempt.
    pub handshake_timeout: Duration,
    /// Timeout for awaiting `Response::Submitted` replies, connection writes, `Request::Account`
    /// refreshes, and the last-attempt refresh reservation.
    pub request_timeout: Duration,
    /// Initial reconnect backoff after a failed dial or disconnect.
    pub reconnect_initial: Duration,
    /// Maximum reconnect backoff.
    pub reconnect_max: Duration,
    /// Maximum transactions per block accepted by the optional `BlockStream`.
    pub max_transactions: usize,
}

impl Config {
    /// Creates a configuration with standard handshake and reconnect defaults.
    pub const fn default_with(
        signer: MlDsaPrivateKey<MlDsa65>,
        validators: Vec<Validator>,
        binding: Binding,
        tag_bits: u32,
    ) -> Self {
        Self {
            signer,
            validators,
            binding,
            tag_bits,
            synchrony_bound: DEFAULT_SYNCHRONY_BOUND,
            max_handshake_age: DEFAULT_MAX_HANDSHAKE_AGE,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            request_timeout: Duration::from_secs(5),
            reconnect_initial: Duration::from_millis(50),
            reconnect_max: Duration::from_secs(2),
            max_transactions: Report::MAX_ENTRIES,
        }
    }
}
enum ConnCmd {
    Submit {
        submission: Submission,
        reply: oneshot::Sender<Result<Result<(), Rejection>, ClientError>>,
    },
    Account {
        reply: oneshot::Sender<Option<AccountState>>,
    },
    Reconnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrackedOutcome {
    Pending,
    Dropped,
    Applied,
}

struct ClientState {
    addresses: HashMap<Participant, SocketAddr>,
    reported_epochs: HashMap<Participant, Epoch>,
    account_states: HashMap<Participant, AccountState>,
    keys: BTreeMap<Epoch, HashMap<Participant, TagKey>>,
    active_conns: BTreeMap<Participant, mpsc::UnboundedSender<ConnCmd>>,
    tracked_order: VecDeque<Transaction>,
    tracked_txs: HashMap<Transaction, TrackedOutcome>,
    state_version: u64,
    state_waiters: Vec<oneshot::Sender<()>>,
    stopped: bool,
}

impl ClientState {
    fn new(validators: &[Validator]) -> Self {
        let addresses = validators.iter().map(|v| (v.index, v.address)).collect();
        Self {
            addresses,
            reported_epochs: HashMap::new(),
            account_states: HashMap::new(),
            keys: BTreeMap::new(),
            active_conns: BTreeMap::new(),
            tracked_order: VecDeque::new(),
            tracked_txs: HashMap::new(),
            state_version: 0,
            state_waiters: Vec::new(),
            stopped: false,
        }
    }

    fn notify_state(&mut self) {
        self.state_version = self.state_version.wrapping_add(1);
        for waiter in self.state_waiters.drain(..) {
            waiter.send_lossy(());
        }
    }

    // Resets a prior Dropped observation for tx to Pending at the start of a new submission call.
    // Applied stays final.
    fn reset_stale_dropped(&mut self, tx: &Transaction) {
        if let Some(status) = self.tracked_txs.get_mut(tx)
            && *status == TrackedOutcome::Dropped
        {
            *status = TrackedOutcome::Pending;
        }
    }

    fn mark_stopped(&mut self) {
        self.stopped = true;
        self.active_conns.clear();
        self.notify_state();
    }

    // Drops and zeroizes keys below chosen_epoch - 1 globally, and for val_idx below its
    // own reported epoch floor so expired keys never accumulate in RAM.
    fn prune_keys(&mut self, participants: usize, val_idx: Participant, val_epoch: Option<Epoch>) {
        if let Some(cur) = val_epoch {
            let val_floor = cur.saturating_sub(EpochDelta::new(1));
            self.keys.retain(|&epoch, map| {
                if epoch < val_floor {
                    map.remove(&val_idx);
                }
                !map.is_empty()
            });
        }
        if let Some(chosen) = self.choose_epoch(participants) {
            let keep_floor = chosen.saturating_sub(EpochDelta::new(1));
            self.keys.retain(|&epoch, _| epoch >= keep_floor);
        }
    }

    // Registers a submitted transaction up to MAX_TRACKED_TXS, evicting the oldest if full.
    fn track_submission(&mut self, tx: Transaction) {
        if self.tracked_txs.contains_key(&tx) {
            return;
        }
        while self.tracked_txs.len() >= MAX_TRACKED_TXS {
            if let Some(oldest) = self.tracked_order.pop_front() {
                self.tracked_txs.remove(&oldest);
            } else {
                break;
            }
        }
        self.tracked_order.push_back(tx);
        self.tracked_txs.insert(tx, TrackedOutcome::Pending);
    }

    // Returns the (f + 1)-th highest account nonce reported across distinct validators.
    // Because at most f validators are Byzantine and honest nonces only increase, this is a
    // true lower bound on the account's applied nonce.
    fn established_nonce(&self, participants: usize) -> Option<u64> {
        let threshold = f_plus_one(participants);
        if self.account_states.len() < threshold {
            return None;
        }
        let mut nonces: Vec<u64> = self.account_states.values().map(|s| s.nonce).collect();
        nonces.sort_unstable_by(|a, b| b.cmp(a));
        Some(nonces[threshold - 1])
    }

    // Records outcomes from an accepted PublishedBlock (already verified by f + 1 validators)
    // for tracked transactions compared by whole value. Applied is final and never replaced by
    // Dropped within a block or across blocks.
    fn record_block(&mut self, block: &PublishedBlock) {
        let mut changed = false;
        for &(tx, applied) in &block.transactions {
            let Some(status) = self.tracked_txs.get_mut(&tx) else {
                continue;
            };
            if *status == TrackedOutcome::Applied {
                continue;
            }
            if applied {
                *status = TrackedOutcome::Applied;
                changed = true;
            } else if *status == TrackedOutcome::Pending {
                *status = TrackedOutcome::Dropped;
                changed = true;
            }
        }
        if changed {
            self.notify_state();
        }
    }

    fn choose_epoch(&self, participants: usize) -> Option<Epoch> {
        let min_reporters = f_plus_one(participants);
        let min_keys = four_f_plus_one(participants);
        self.keys.iter().rev().find_map(|(&epoch, key_map)| {
            if key_map.len() < min_keys {
                return None;
            }
            let reporters = self
                .reported_epochs
                .values()
                .filter(|&&cur| cur >= epoch)
                .count();
            (reporters >= min_reporters).then_some(epoch)
        })
    }
}

/// User-side session client managing connections to all committee validators.
pub struct Client<E: Clock> {
    clock: Arc<E>,
    account: Account,
    validators: Arc<Vec<Validator>>,
    binding: Binding,
    tag_bits: u32,
    request_timeout: Duration,
    state: Arc<Mutex<ClientState>>,
}

impl<E: Clock> Clone for Client<E> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            account: self.account,
            validators: Arc::clone(&self.validators),
            binding: self.binding,
            tag_bits: self.tag_bits,
            request_timeout: self.request_timeout,
            state: Arc::clone(&self.state),
        }
    }
}

/// Running background task group for a [`Client`].
pub struct Runner<E: Spawner + Clock + Network + CryptoRng, S: Store = ExowareStore> {
    context: ContextCell<E>,
    config: Config,
    store: Option<S>,
    state: Arc<Mutex<ClientState>>,
}

fn f_plus_one(participants: usize) -> usize {
    N5f1::max_faults(participants) as usize + 1
}

fn four_f_plus_one(participants: usize) -> usize {
    4 * N5f1::max_faults(participants) as usize + 1
}

impl<E: Spawner + Clock + Network + CryptoRng> Runner<E, ExowareStore> {
    /// Creates a user [`Client`] and its background [`Runner`] without an execution block store.
    ///
    /// # Panics
    ///
    /// Panics if `config.validators` has fewer than 6 validators, does not carry sequential
    /// `0..n` participant indices, contains duplicate public keys, or has `tag_bits` outside
    /// `1..=256`.
    pub fn new(context: E, config: Config) -> (Client<E>, Self) {
        Self::with_store(context, config, None)
    }
}

impl<E: Spawner + Clock + Network + CryptoRng, S: Store> Runner<E, S> {
    /// Creates a user [`Client`] and its background [`Runner`] with an optional execution block
    /// store.
    ///
    /// When `store` is `Some`, validator public keys must be in ascending key order so committee
    /// participant indices match the store's validator keys.
    ///
    /// # Panics
    ///
    /// Panics if `config.validators` violates committee invariants or `tag_bits` is outside
    /// `1..=256`.
    pub fn with_store(context: E, config: Config, store: Option<S>) -> (Client<E>, Self) {
        assert!(
            config.validators.len() >= 6,
            "N5f1 committee requires at least 6 validators"
        );
        assert!(
            (1..=MAX_TAG_BITS).contains(&config.tag_bits),
            "tag_bits must be in 1..={MAX_TAG_BITS}"
        );
        let mut seen_keys = HashSet::with_capacity(config.validators.len());
        for (i, v) in config.validators.iter().enumerate() {
            let expected = Participant::new(u32::try_from(i).expect("validator count fits u32"));
            assert_eq!(
                v.index, expected,
                "validators must be ordered with sequential indices 0..n"
            );
            assert!(
                seen_keys.insert(v.key.clone()),
                "validator public keys must be unique"
            );
        }
        if store.is_some() {
            assert!(
                config.validators.windows(2).all(|w| w[0].key < w[1].key),
                "validators must be sorted by public key when a store is configured"
            );
        }
        let account = Account::from_public_key(&config.signer.public_key());
        let state = Arc::new(Mutex::new(ClientState::new(&config.validators)));
        let client = Client {
            clock: Arc::new(context.child("client_clock")),
            account,
            validators: Arc::new(config.validators.clone()),
            binding: config.binding,
            tag_bits: config.tag_bits,
            request_timeout: config.request_timeout,
            state: Arc::clone(&state),
        };
        let runner = Self {
            context: ContextCell::new(context),
            config,
            store,
            state,
        };
        (client, runner)
    }

    /// Spawns one reconnecting connection task per validator and, when configured, the live
    /// [`BlockStream`] task.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(self) {
        let upgrader = build_upgrader(
            self.config.signer,
            self.config.synchrony_bound,
            self.config.max_handshake_age,
            self.config.handshake_timeout,
        );
        let max_msg_size =
            Request::max_encode_size(self.config.validators.len(), self.config.tag_bits)
                .max(Response::MAX_ENCODE_SIZE) as u32;
        let participants = self.config.validators.len();
        let participant_keys: Set<ValidatorKey> = self
            .config
            .validators
            .iter()
            .map(|v| v.key.clone())
            .collect::<Vec<_>>()
            .try_into()
            .expect("unique validator keys");
        let max_transactions = self.config.max_transactions;

        let mut handles = Vec::with_capacity(participants + 1);
        for validator in self.config.validators {
            let upgrader = upgrader.clone();
            let state = Arc::clone(&self.state);
            let handshake_timeout = self.config.handshake_timeout;
            let write_timeout = self.config.request_timeout;
            let reconnect_initial = self.config.reconnect_initial;
            let reconnect_max = self.config.reconnect_max;
            let h = self
                .context
                .child("validator_conn")
                .spawn(move |ctx| async move {
                    run_validator_connection(
                        ctx,
                        validator,
                        participants,
                        upgrader,
                        max_msg_size,
                        handshake_timeout,
                        write_timeout,
                        reconnect_initial,
                        reconnect_max,
                        state,
                    )
                    .await;
                });
            handles.push(h);
        }

        if let Some(store) = self.store {
            let state = Arc::clone(&self.state);
            let h = self
                .context
                .child("block_stream")
                .spawn(move |ctx| async move {
                    run_block_stream(ctx, store, participant_keys, max_transactions, state).await;
                });
            handles.push(h);
        }

        select_loop! {
            self.context,
            on_stopped => {
                self.state.lock().mark_stopped();
                for h in handles {
                    h.abort();
                }
            },
            _ = self.context.sleep(Duration::from_secs(3600)) => {},
        }
    }
}
impl<E: Clock> Client<E> {
    /// Returns this user's account address.
    pub const fn account(&self) -> Account {
        self.account
    }

    /// Returns the largest epoch reported as current or later by at least `f + 1` validators
    /// for which this client holds keys from at least `4f + 1` validators.
    pub fn choose_epoch(&self) -> Option<Epoch> {
        self.state.lock().choose_epoch(self.validators.len())
    }

    /// Returns the stored MAC key for `(validator, epoch)`, if obtained.
    pub fn key(&self, validator: Participant, epoch: Epoch) -> Option<TagKey> {
        self.state
            .lock()
            .keys
            .get(&epoch)
            .and_then(|m| m.get(&validator))
            .cloned()
    }

    /// Returns the latest tip epoch reported by `validator`, if any.
    pub fn reported_epoch(&self, validator: Participant) -> Option<Epoch> {
        self.state.lock().reported_epochs.get(&validator).copied()
    }

    /// Returns how many validators currently have an established session.
    pub fn connected_count(&self) -> usize {
        self.state.lock().active_conns.len()
    }

    /// Updates the dial address of `validator` and triggers a reconnect if connected.
    pub fn set_validator_address(&self, validator: Participant, address: SocketAddr) {
        let mut st = self.state.lock();
        st.addresses.insert(validator, address);
        if let Some(tx) = st.active_conns.get(&validator) {
            let _ = tx.send(ConnCmd::Reconnect);
        }
    }

    /// Waits for the next client state update (connections, epochs, keys, account state, or
    /// accepted block outcomes), or returns immediately once stopped.
    ///
    /// Registers the waiter before the returned future is polled so updates firing before the
    /// first poll are not lost.
    pub fn wait_for_state_change(&self) -> impl Future<Output = ()> + Send + 'static {
        let rx = {
            let mut st = self.state.lock();
            if st.stopped {
                None
            } else {
                let (tx, rx) = oneshot::channel();
                st.state_waiters.push(tx);
                Some(rx)
            }
        };
        async move {
            if let Some(rx) = rx {
                let _ = rx.await;
            }
        }
    }

    /// Registers a waiter unless stopped or `state_version` already advanced past `seen_version`.
    fn wait_for_state_change_since(
        &self,
        seen_version: u64,
    ) -> impl Future<Output = ()> + Send + 'static {
        let rx = {
            let mut st = self.state.lock();
            if st.stopped || st.state_version != seen_version {
                None
            } else {
                let (tx, rx) = oneshot::channel();
                st.state_waiters.push(tx);
                Some(rx)
            }
        };
        async move {
            if let Some(rx) = rx {
                let _ = rx.await;
            }
        }
    }

    /// Reads stopped, applied, dropped, and the state version under one lock.
    fn snapshot_tx_wait(&self, tx: &Transaction) -> (bool, bool, bool, u64) {
        let n = self.validators.len();
        let st = self.state.lock();
        let tracked = st.tracked_txs.get(tx).copied();
        let applied = tracked == Some(TrackedOutcome::Applied)
            || st
                .established_nonce(n)
                .is_some_and(|nonce| nonce > tx.nonce);
        let dropped = tracked == Some(TrackedOutcome::Dropped);
        (st.stopped, applied, dropped, st.state_version)
    }

    /// Builds a [`Submission`] for `transaction` targeted at `proposer`.
    ///
    /// Returns `None` unless the client holds keys for `transaction.epoch` from at least
    /// `4f + 1` validators. Validators without a key receive a zero tag.
    pub fn build_submission(
        &self,
        transaction: Transaction,
        proposer: Participant,
    ) -> Option<Submission> {
        let min_keys = four_f_plus_one(self.validators.len());
        let st = self.state.lock();
        let epoch_keys = st.keys.get(&transaction.epoch)?;
        if epoch_keys.len() < min_keys {
            return None;
        }
        let digest = transaction.digest();
        let mut tags = Tags::new(self.tag_bits);
        for v in self.validators.iter() {
            let tag = epoch_keys.get(&v.index).map_or_else(Tag::zero, |key| {
                key.tag(
                    self.binding,
                    transaction.epoch,
                    proposer,
                    &digest,
                    self.tag_bits,
                )
            });
            tags.push(&tag);
        }
        Some(Submission { transaction, tags })
    }

    /// Submits `submission` over `proposer`'s active session and awaits its `Submitted` reply.
    pub async fn submit(
        &self,
        proposer: Participant,
        submission: Submission,
    ) -> Result<Result<(), Rejection>, ClientError> {
        if !self.validators.iter().any(|v| v.index == proposer) {
            return Err(ClientError::UnknownValidator(proposer));
        }
        let tx = submission.transaction;
        let conn = {
            let mut st = self.state.lock();
            let conn = st
                .active_conns
                .get(&proposer)
                .cloned()
                .ok_or(ClientError::Disconnected(proposer))?;
            st.track_submission(tx);
            conn
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if conn
            .send(ConnCmd::Submit {
                submission,
                reply: reply_tx,
            })
            .is_err()
        {
            return Err(ClientError::Disconnected(proposer));
        }
        select! {
            res = reply_rx => res.unwrap_or(Err(ClientError::Disconnected(proposer))),
            _ = self.clock.sleep(self.request_timeout) => Err(ClientError::Timeout(proposer)),
        }
    }

    /// Returns `true` once the client's chosen epoch is at least two epochs past `epoch`.
    fn is_epoch_expired(&self, epoch: Epoch) -> bool {
        self.choose_epoch()
            .is_some_and(|e| e.get() >= epoch.get().saturating_add(2))
    }

    /// Returns the `(f + 1)`-th highest account nonce reported across distinct validators.
    pub fn established_nonce(&self) -> Option<u64> {
        self.state.lock().established_nonce(self.validators.len())
    }

    /// Sends a fresh `Request::Account` to every currently connected validator and waits until
    /// `n - f` fresh `Some(AccountState)` replies arrive, `request_timeout` elapses, or
    /// `deadline_cap` is reached.
    async fn fetch_fresh_accounts(&self, deadline_cap: Option<SystemTime>) {
        let now = self.clock.current();
        if deadline_cap.is_some_and(|cap| now >= cap) {
            return;
        }
        let n = self.validators.len();
        let quorum = n - N5f1::max_faults(n) as usize;
        let conns: Vec<(Participant, mpsc::UnboundedSender<ConnCmd>)> = {
            let st = self.state.lock();
            st.active_conns
                .iter()
                .map(|(&idx, tx)| (idx, tx.clone()))
                .collect()
        };
        let mut pending_rxs = FuturesUnordered::new();
        for (idx, tx) in conns {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx.send(ConnCmd::Account { reply: reply_tx }).is_ok() {
                pending_rxs.push(async move { (idx, reply_rx.await) });
            }
        }
        let timeout_at = add_deadline_saturating(now, self.request_timeout);
        let deadline = deadline_cap.map_or(timeout_at, |cap| timeout_at.min(cap));
        let mut fresh_ok = 0usize;
        while !pending_rxs.is_empty() && fresh_ok < quorum {
            select! {
                _ = self.clock.sleep_until(deadline) => break,
                res = pending_rxs.next() => {
                    let Some((_, reply)) = res else { break; };
                    if matches!(reply, Ok(Some(_))) {
                        fresh_ok += 1;
                    }
                },
            }
        }
    }

    /// Queries all currently connected validators for the client's applied account state and
    /// returns the established `(f + 1)`-th highest nonce, or `None` if fewer than `f + 1`
    /// validators have reported account state.
    pub async fn query_account(&self) -> Option<u64> {
        self.fetch_fresh_accounts(None).await;
        self.established_nonce()
    }

    /// Positive rule: applied iff an accepted block marked `tx` Applied or `f + 1` validators
    /// reported an account nonce strictly above `tx.nonce`.
    pub(crate) fn is_applied(&self, tx: &Transaction) -> bool {
        let n = self.validators.len();
        let st = self.state.lock();
        if st.tracked_txs.get(tx) == Some(&TrackedOutcome::Applied) {
            return true;
        }
        st.established_nonce(n)
            .is_some_and(|nonce| nonce > tx.nonce)
    }

    /// Returns whether an accepted block marked `tx` Dropped (without Applied).
    fn is_dropped_observed(&self, tx: &Transaction) -> bool {
        self.state.lock().tracked_txs.get(tx) == Some(&TrackedOutcome::Dropped)
    }

    /// Polls account state a bounded number of times after an accepted block reports `tx` as
    /// Dropped so execution lag or a missed stream frame can still confirm through the nonce rule,
    /// then stops early with [`ClientError::NotConfirmed`].
    async fn poll_after_dropped(
        &self,
        tx: Transaction,
        overall_deadline: SystemTime,
    ) -> Result<Transaction, ClientError> {
        for poll in 0..DROPPED_ACCOUNT_POLLS {
            if self.state.lock().stopped {
                return Err(ClientError::Stopped);
            }
            if self.clock.current() >= overall_deadline {
                break;
            }
            self.fetch_fresh_accounts(Some(overall_deadline)).await;
            if self.is_applied(&tx) {
                return Ok(tx);
            }
            if poll + 1 == DROPPED_ACCOUNT_POLLS || self.clock.current() >= overall_deadline {
                break;
            }
            let next_poll = add_deadline_saturating(self.clock.current(), DROPPED_POLL_INTERVAL)
                .min(overall_deadline);
            loop {
                let (stopped, applied, _, seen_version) = self.snapshot_tx_wait(&tx);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if applied {
                    return Ok(tx);
                }
                select! {
                    _ = self.clock.sleep_until(next_poll) => break,
                    _ = self.wait_for_state_change_since(seen_version) => {},
                }
            }
        }
        if self.state.lock().stopped {
            return Err(ClientError::Stopped);
        }
        if self.is_applied(&tx) {
            return Ok(tx);
        }
        Err(ClientError::NotConfirmed {
            transaction: tx,
            observed_dropped: true,
            observed_nonce: self.established_nonce(),
        })
    }

    /// Submits a transfer and retries across validators until the positive rule fires (an accepted
    /// block marks the transaction Applied or `f + 1` validators report an account nonce strictly
    /// above `nonce`), stopping early after an accepted block reports Dropped and bounded account
    /// polls do not confirm application, or when `deadline` passes.
    ///
    /// Precondition: the user issues at most one distinct transfer per account nonce.
    pub async fn submit_until_applied(
        &self,
        to: Account,
        nonce: u64,
        amount: u64,
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Transaction, ClientError> {
        self.submit_until_applied_from(0, to, nonce, amount, resubmit_timeout, deadline)
            .await
    }

    /// Submits a transfer starting from proposer index `start_proposer` and rotating across
    /// validators on admission rejection or `resubmit_timeout` until the positive rule confirms
    /// application, an accepted Dropped plus bounded account polls stop early, or `deadline`
    /// passes.
    ///
    /// Precondition: the user issues at most one distinct transfer per account nonce.
    pub async fn submit_until_applied_from(
        &self,
        start_proposer: usize,
        to: Account,
        nonce: u64,
        amount: u64,
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Transaction, ClientError> {
        let n = self.validators.len();
        let mut cursor = start_proposer % n;
        let mut current: Option<Transaction> = None;
        let start_time = self.clock.current();
        let overall_deadline = add_deadline_saturating(start_time, deadline);

        let not_confirmed = |current: Option<Transaction>| {
            let (transaction, observed_dropped) = current.map_or_else(
                || {
                    (
                        Transaction {
                            account: self.account,
                            epoch: self.choose_epoch().unwrap_or(Epoch::zero()),
                            nonce,
                            to,
                            amount,
                        },
                        false,
                    )
                },
                |tx| (tx, self.is_dropped_observed(&tx)),
            );
            ClientError::NotConfirmed {
                transaction,
                observed_dropped,
                observed_nonce: self.established_nonce(),
            }
        };

        loop {
            if self.state.lock().stopped {
                return Err(ClientError::Stopped);
            }
            if let Some(tx) = current
                && self.is_applied(&tx)
            {
                return Ok(tx);
            }
            if self.clock.current() >= overall_deadline {
                return Err(not_confirmed(current));
            }
            let tx = match current {
                Some(tx) => tx,
                None => {
                    let epoch = loop {
                        let (stopped, chosen, seen_version) = {
                            let st = self.state.lock();
                            (st.stopped, st.choose_epoch(n), st.state_version)
                        };
                        if stopped {
                            return Err(ClientError::Stopped);
                        }
                        if let Some(e) = chosen {
                            break e;
                        }
                        if self.clock.current() >= overall_deadline {
                            return Err(not_confirmed(None));
                        }
                        select! {
                            _ = self.clock.sleep_until(overall_deadline) => {
                                return Err(not_confirmed(None));
                            },
                            _ = self.wait_for_state_change_since(seen_version) => {},
                        }
                    };
                    let tx = Transaction {
                        account: self.account,
                        epoch,
                        nonce,
                        to,
                        amount,
                    };
                    self.state.lock().reset_stale_dropped(&tx);
                    current = Some(tx);
                    tx
                }
            };

            let proposer = self.validators[cursor % n].index;
            let seen_before_build = self.state.lock().state_version;
            let Some(submission) = self.build_submission(tx, proposer) else {
                current = None;
                select! {
                    _ = self.clock.sleep_until(overall_deadline) => {
                        return Err(not_confirmed(None));
                    },
                    _ = self.wait_for_state_change_since(seen_before_build) => {},
                }
                continue;
            };

            // Any single validator's rejection proves nothing about the transaction. Rotate to
            // another validator with backoff and re-tag if the epoch moved on.
            let submit_res = select! {
                _ = self.clock.sleep_until(overall_deadline) => {
                    if self.is_applied(&tx) {
                        return Ok(tx);
                    }
                    return Err(not_confirmed(current));
                },
                res = self.submit(proposer, submission) => res,
            };
            match submit_res {
                Ok(Ok(())) => {}
                Ok(Err(Rejection::EpochNotOpen)) => {
                    current = None;
                    cursor = cursor.wrapping_add(1);
                    let wake = self
                        .clock
                        .current()
                        .checked_add(Duration::from_millis(50))
                        .map_or(overall_deadline, |t| t.min(overall_deadline));
                    self.clock.sleep_until(wake).await;
                    continue;
                }
                Ok(Err(_)) | Err(ClientError::Disconnected(_) | ClientError::Timeout(_)) => {
                    cursor = cursor.wrapping_add(1);
                    if self.is_epoch_expired(tx.epoch) {
                        current = None;
                    }
                    let wake = self
                        .clock
                        .current()
                        .checked_add(Duration::from_millis(50))
                        .map_or(overall_deadline, |t| t.min(overall_deadline));
                    self.clock.sleep_until(wake).await;
                    continue;
                }
                Err(err) => return Err(err),
            }

            if self.is_applied(&tx) {
                return Ok(tx);
            }
            if self.is_dropped_observed(&tx) {
                return self.poll_after_dropped(tx, overall_deadline).await;
            }

            let now = self.clock.current();
            let Some(time_left) = overall_deadline
                .duration_since(now)
                .ok()
                .filter(|d| !d.is_zero())
            else {
                if self.is_applied(&tx) {
                    return Ok(tx);
                }
                return Err(not_confirmed(current));
            };

            if resubmit_timeout.is_zero() || resubmit_timeout >= time_left {
                // Last attempt reserves time for one final account refresh before overall_deadline,
                // checks the positive rule, waits until overall_deadline, and never resubmits.
                let reserve = self.request_timeout.min(time_left / 2);
                let refresh_at = overall_deadline.checked_sub(reserve).unwrap_or(now);
                loop {
                    let (stopped, applied, dropped, seen_version) = self.snapshot_tx_wait(&tx);
                    if stopped {
                        return Err(ClientError::Stopped);
                    }
                    if applied {
                        return Ok(tx);
                    }
                    if dropped {
                        return self.poll_after_dropped(tx, overall_deadline).await;
                    }
                    select! {
                        _ = self.clock.sleep_until(refresh_at) => break,
                        _ = self.wait_for_state_change_since(seen_version) => {},
                    }
                }
                self.fetch_fresh_accounts(Some(overall_deadline)).await;
                loop {
                    let (stopped, applied, _, seen_version) = self.snapshot_tx_wait(&tx);
                    if stopped {
                        return Err(ClientError::Stopped);
                    }
                    if applied {
                        return Ok(tx);
                    }
                    if self.clock.current() >= overall_deadline {
                        break;
                    }
                    select! {
                        _ = self.clock.sleep_until(overall_deadline) => break,
                        _ = self.wait_for_state_change_since(seen_version) => {},
                    }
                }
                let (stopped, applied, _, _) = self.snapshot_tx_wait(&tx);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if applied {
                    return Ok(tx);
                }
                return Err(not_confirmed(current));
            }

            let attempt_deadline =
                add_deadline_saturating(now, resubmit_timeout).min(overall_deadline);
            loop {
                let (stopped, applied, dropped, seen_version) = self.snapshot_tx_wait(&tx);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if applied {
                    return Ok(tx);
                }
                if dropped {
                    return self.poll_after_dropped(tx, overall_deadline).await;
                }
                select! {
                    _ = self.clock.sleep_until(attempt_deadline) => {
                        self.fetch_fresh_accounts(Some(overall_deadline)).await;
                        let (stopped, applied, dropped, _) = self.snapshot_tx_wait(&tx);
                        if stopped {
                            return Err(ClientError::Stopped);
                        }
                        if applied {
                            return Ok(tx);
                        }
                        if dropped {
                            return self.poll_after_dropped(tx, overall_deadline).await;
                        }
                        if self.clock.current() >= overall_deadline {
                            return Err(not_confirmed(current));
                        }
                        cursor = cursor.wrapping_add(1);
                        if self.is_epoch_expired(tx.epoch) {
                            current = None;
                        }
                        break;
                    },
                    _ = self.wait_for_state_change_since(seen_version) => {},
                }
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
async fn run_validator_connection<E: Spawner + Clock + Network + CryptoRng>(
    context: E,
    validator: Validator,
    participants: usize,
    upgrader: SessionUpgrader,
    max_msg_size: u32,
    handshake_timeout: Duration,
    write_timeout: Duration,
    reconnect_initial: Duration,
    reconnect_max: Duration,
    state: Arc<Mutex<ClientState>>,
) {
    let mut backoff = reconnect_initial;
    loop {
        let address = state
            .lock()
            .addresses
            .get(&validator.index)
            .copied()
            .unwrap_or(validator.address);

        // Bound dial plus SAKE/CUPS handshake under a single handshake_timeout deadline.
        let hs_deadline = add_deadline_saturating(context.current(), handshake_timeout);
        let upgraded = select! {
            _ = context.sleep_until(hs_deadline) => None,
            res = async {
                let (sink, stream) = context.dial(address).await.ok()?;
                upgrader
                    .clone()
                    .dial(
                        context.child("handshake"),
                        SESSION_NAMESPACE,
                        max_msg_size,
                        validator.key.clone(),
                        session_suite(),
                        stream,
                        sink,
                    )
                    .await
                    .ok()
            } => res,
        };
        let Some((mut sender, mut receiver)) = upgraded else {
            debug!(index = %validator.index, "client dial or handshake failed");
            context.sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(reconnect_max);
            continue;
        };

        backoff = reconnect_initial;
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        {
            let mut st = state.lock();
            st.active_conns.insert(validator.index, cmd_tx);
            st.notify_state();
        }

        // Split reader and writer tasks so CUPS receiver and sender are never canceled mid-I/O.
        // Online requests live in a 2-slot queue polled AFTER ConnCmd so inbound Epoch frames
        // can never grow memory or starve Submit/Account/Reconnect commands.
        type SubmitReply = oneshot::Sender<Result<Result<(), Rejection>, ClientError>>;
        let pending: Arc<Mutex<HashMap<Sha256Digest, VecDeque<SubmitReply>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_account: Arc<Mutex<VecDeque<oneshot::Sender<Option<AccountState>>>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let online_queue: Arc<Mutex<VecDeque<Epoch>>> = Arc::new(Mutex::new(VecDeque::new()));
        let (online_wake_tx, mut online_wake_rx) = mpsc::channel::<()>(1);
        let online_wake_w = online_wake_tx.clone();
        let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<()>();
        let pending_w = Arc::clone(&pending);
        let pending_acct_w = Arc::clone(&pending_account);
        let online_w = Arc::clone(&online_queue);
        let val_idx = validator.index;
        let writer = context.child("writer").spawn(move |wctx| async move {
            loop {
                let encoded = select! {
                    // Poll user commands first so inbound Epoch floods never starve them.
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else { break; };
                        match cmd {
                            ConnCmd::Reconnect => break,
                            ConnCmd::Submit { submission, reply } => {
                                let digest = submission.transaction.digest();
                                let mut map = pending_w.lock();
                                map.retain(|_, q| {
                                    q.retain(|w| !w.is_closed());
                                    !q.is_empty()
                                });
                                map.entry(digest).or_default().push_back(reply);
                                Request::Submit(submission).encode()
                            }
                            ConnCmd::Account { reply } => {
                                // Keep strict 1-to-1 FIFO correspondence between sent
                                // Request::Account frames and received Response::Account
                                // replies so a closed waiter never shifts a stale reply
                                // onto a later post-Dropped query.
                                let mut q = pending_acct_w.lock();
                                if q.len() >= MAX_INFLIGHT_ACCOUNT {
                                    reply.send_lossy(None);
                                    continue;
                                }
                                q.push_back(reply);
                                Request::Account.encode()
                            }
                        }
                    },
                    wake = online_wake_rx.recv() => {
                        let Some(()) = wake else { break; };
                        let Some(epoch) = online_w.lock().pop_front() else {
                            continue;
                        };
                        Request::Online { epoch }.encode()
                    },
                };
                let sent = select! {
                    res = sender.send(encoded) => res.is_ok(),
                    _ = wctx.sleep(write_timeout) => false,
                };
                if !sent {
                    break;
                }
                if !online_w.lock().is_empty() {
                    let _ = online_wake_w.try_send(());
                }
            }
            writer_done_tx.send_lossy(());
        });

        let mut last_epoch: Option<Epoch> = None;
        let mut requested_epochs: BTreeSet<Epoch> = BTreeSet::new();
        loop {
            let frame = select! {
                _ = &mut writer_done_rx => break,
                frame = receiver.recv() => frame,
            };
            let Ok(bufs) = frame else {
                break;
            };
            let raw = bufs.coalesce();
            let decoded = Response::decode(Copying(raw.as_ref()));
            // Zeroize the decrypted wire buffer so Response::Online key bytes do not linger.
            if let Ok(mut owned) = raw.try_into_mut() {
                owned.as_mut().zeroize();
            }
            let Ok(resp) = decoded else {
                break;
            };
            match resp {
                Response::Epoch { current } => {
                    // Ignore duplicate or decreasing epochs after the initial report.
                    if last_epoch.is_some_and(|prev| current <= prev) {
                        continue;
                    }
                    last_epoch = Some(current);
                    let next = current.saturating_add(EpochDelta::new(1));
                    requested_epochs.clear();
                    requested_epochs.insert(current);
                    requested_epochs.insert(next);
                    {
                        let mut st = state.lock();
                        st.reported_epochs.insert(val_idx, current);
                        st.prune_keys(participants, val_idx, Some(current));
                        st.notify_state();
                    }
                    // Replace the bounded 2-slot online request queue with [current, next].
                    {
                        let mut q = online_queue.lock();
                        q.clear();
                        q.push_back(current);
                        if next != current {
                            q.push_back(next);
                        }
                    }
                    let _ = online_wake_tx.try_send(());
                }
                Response::Online { epoch, key } => {
                    // Accept only epochs this connection actually requested, never overwriting.
                    if !requested_epochs.remove(&epoch) {
                        continue;
                    }
                    let mut st = state.lock();
                    st.keys
                        .entry(epoch)
                        .or_default()
                        .entry(val_idx)
                        .or_insert(key);
                    st.prune_keys(participants, val_idx, last_epoch);
                    st.notify_state();
                }
                Response::Unavailable { .. } => {}
                Response::Submitted { digest, result } => {
                    let mut map = pending.lock();
                    if let Some(queue) = map.get_mut(&digest) {
                        if let Some(waiter) = queue.pop_front() {
                            waiter.send_lossy(Ok(result));
                        }
                        if queue.is_empty() {
                            map.remove(&digest);
                        }
                    }
                }
                Response::Account(maybe_acct) => {
                    if let Some(acct) = maybe_acct {
                        // Store only the latest reply per validator (bounded to n entries).
                        let mut st = state.lock();
                        st.account_states.insert(val_idx, acct);
                        st.notify_state();
                    }
                    if let Some(waiter) = pending_account.lock().pop_front() {
                        waiter.send_lossy(maybe_acct);
                    }
                }
            }
        }

        // Tear down writer, fail any in-flight requests, and schedule a reconnect.
        drop(online_wake_tx);
        state.lock().active_conns.remove(&val_idx);
        writer.abort();
        let _ = writer.await;
        for (_, mut queue) in pending.lock().drain() {
            while let Some(waiter) = queue.pop_front() {
                waiter.send_lossy(Err(ClientError::Disconnected(val_idx)));
            }
        }
        for waiter in pending_account.lock().drain(..) {
            waiter.send_lossy(None);
        }
        context.sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(reconnect_max);
    }
}

async fn run_block_stream<E: Clock + Spawner, S: Store>(
    context: E,
    store: S,
    participants: Set<ValidatorKey>,
    max_transactions: usize,
    state: Arc<Mutex<ClientState>>,
) {
    let mut backoff = STREAM_RESTART_INITIAL;
    loop {
        let mut stream = BlockStream::new(
            store.clone(),
            context.child("stream"),
            participants.clone(),
            max_transactions,
            None,
            StreamConfig::default(),
        );
        loop {
            let next = select! {
                _ = context.stopped() => return,
                res = stream.next() => res,
            };
            match next {
                Ok(block) => {
                    backoff = STREAM_RESTART_INITIAL;
                    info!(
                        height = %block.height,
                        executed = %block.executed,
                        transactions = block.transactions.len(),
                        "accepted block"
                    );
                    state.lock().record_block(&block);
                }
                Err(err) => {
                    warn!(%err, "block stream exited with error, restarting live reader");
                    break;
                }
            }
        }
        let delay = backoff;
        backoff = delay.saturating_mul(2).min(STREAM_RESTART_MAX);
        select! {
            _ = context.stopped() => return,
            _ = context.sleep(delay) => {},
        }
    }
}

#[cfg(test)]
#[allow(clippy::large_futures, clippy::needless_range_loop)]
mod tests {
    use super::*;
    use crate::{
        checker::{Checker, Config as CheckerConfig, Mailbox as CheckerMailbox},
        pool::SharedPool,
        publish::{PublishedBlock, SignedBlock, StoreError, encode_key, memory::MemoryStore},
        session::server::{Config as ServerConfig, Mailbox as ServerMailbox, Server},
    };
    use bytes::Bytes;
    use commonware_codec::Decode as _;
    use commonware_consensus::types::Height;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{
        Listener as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZUsize, test_rng};
    use std::net::{IpAddr, Ipv4Addr};

    fn sorted_committee(
        n: usize,
        base_port: u16,
        rng: &mut impl rand_core::CryptoRng,
    ) -> (Vec<MlDsaPrivateKey<MlDsa65>>, Vec<Validator>) {
        let mut pairs: Vec<(ValidatorKey, MlDsaPrivateKey<MlDsa65>)> = (0..n)
            .map(|_| {
                let sk = MlDsaPrivateKey::<MlDsa65>::random(&mut *rng);
                (sk.public_key(), sk)
            })
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let validators = pairs
            .iter()
            .enumerate()
            .map(|(i, (pk, _))| Validator {
                index: Participant::new(i as u32),
                key: pk.clone(),
                address: addr(base_port + i as u16),
            })
            .collect();
        let sks = pairs.into_iter().map(|(_, sk)| sk).collect();
        (sks, validators)
    }

    async fn publish_record(
        store: &MemoryStore,
        signers: &[MlDsaPrivateKey<MlDsa65>],
        validator_indices: &[usize],
        height: u64,
        transactions: Vec<(Transaction, bool)>,
    ) {
        let block = PublishedBlock {
            height: Height::new(height),
            executed: Sha256Digest::from([height as u8; 32]),
            transactions,
        };
        let entries: Vec<(Bytes, Bytes)> = validator_indices
            .iter()
            .map(|&idx| {
                let key = Bytes::copy_from_slice(&encode_key(
                    Participant::new(idx as u32),
                    Height::new(height),
                ));
                let val = SignedBlock::sign(block.clone(), &signers[idx]).encode();
                (key, val)
            })
            .collect();
        store.put(entries).await.unwrap();
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn checker_cfg(prefix: &str, binding: Binding, tag_bits: u32) -> CheckerConfig {
        CheckerConfig {
            partition_prefix: prefix.into(),
            binding,
            tag_bits,
            page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
            mailbox_size: NZUsize!(64),
        }
    }

    struct ValidatorNode {
        checker: CheckerMailbox,
        server: ServerMailbox,
        pool: SharedPool,
        checker_h: Handle<()>,
        server_h: Handle<()>,
    }

    async fn spawn_validator(
        context: &deterministic::Context,
        index: u32,
        n: usize,
        tag_bits: u32,
        port: u16,
        prefix: &str,
        sk: MlDsaPrivateKey<MlDsa65>,
    ) -> ValidatorNode {
        let (checker, checker_mb) = Checker::init(
            context.child("chk"),
            checker_cfg(&format!("{prefix}_{index}"), Binding::Proposer, tag_bits),
        )
        .await;
        let checker_h = checker.start();
        let pool = SharedPool::new(16, 64);
        let cfg = ServerConfig::default_with(addr(port), Participant::new(index), n, tag_bits, sk);
        let (srv, server_mb) =
            Server::init(context.child("srv"), cfg, checker_mb.clone(), pool.clone())
                .await
                .unwrap();
        let server_h = srv.start();
        ValidatorNode {
            checker: checker_mb,
            server: server_mb,
            pool,
            checker_h,
            server_h,
        }
    }

    #[test]
    fn client_4f_vs_4f1_zero_tags_and_auto_online_on_epoch_notice() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let val_sks: Vec<_> = (0..n)
            .map(|_| MlDsaPrivateKey::<MlDsa65>::random(&mut rng))
            .collect();
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let base_port = 11_000u16;
        let validators: Vec<Validator> = val_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| Validator {
                index: Participant::new(i as u32),
                key: sk.public_key(),
                address: addr(base_port + i as u16),
            })
            .collect();

        deterministic::Runner::seeded(53).start(move |context| async move {
            // Start only 4f = 4 of 6 validators: client must not tag yet.
            let mut nodes = Vec::new();
            for i in 0..4usize {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        base_port + i as u16,
                        "c4f",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }

            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            cfg.reconnect_max = Duration::from_millis(100);
            let (client, runner) = Runner::new(context.child("client"), cfg);
            let _rh = runner.start();

            // Wait until all 4 online validators have delivered epoch 0 keys.
            while (0..4u32).any(|i| client.key(Participant::new(i), Epoch::zero()).is_none()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(client.choose_epoch(), None);
            let tx0 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 0,
                to: Account::from_bytes([9u8; 32]),
                amount: 10,
            };
            assert!(client.build_submission(tx0, Participant::new(0)).is_none());

            // Bring the 5th validator (4f + 1) online: client reconnects and tags.
            nodes.push(
                spawn_validator(
                    &context,
                    4,
                    n,
                    tag_bits,
                    base_port + 4,
                    "c4f",
                    val_sks[4].clone(),
                )
                .await,
            );
            while client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            let sub = client.build_submission(tx0, Participant::new(0)).unwrap();
            assert_eq!(sub.tags.len(), n);
            // Offline validator 5 gets a zero tag. Online validators 0..5 verify true.
            assert_eq!(sub.tags.get(5).unwrap(), Tag::zero());
            let d0 = tx0.digest();
            for (i, node) in nodes.iter().enumerate() {
                assert_eq!(
                    node.checker
                        .own_tag(
                            Epoch::zero(),
                            client.account(),
                            d0,
                            Participant::new(0),
                            sub.tags.get(i).unwrap()
                        )
                        .await
                        .unwrap(),
                    Some(true)
                );
            }

            // Raising tips to epoch 2 causes client to come online automatically via Epoch notices.
            for node in &nodes {
                assert!(node.checker.raise(Epoch::new(2)).await.unwrap());
                node.server.epoch_changed(Epoch::new(2));
            }
            while client.choose_epoch() != Some(Epoch::new(2)) {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert!(client.key(Participant::new(0), Epoch::new(3)).is_some());
        });
    }
    #[test]
    fn client_epoch_choice_resists_f_liars_and_submit_until_applied_resubmits() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 11_100u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);

        deterministic::Runner::seeded(59).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        base_port + i as u16,
                        "liar",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }

            // f = 1 Byzantine validator lies about a far-future epoch (100).
            assert!(nodes[5].checker.raise(Epoch::new(100)).await.unwrap());
            nodes[5].server.epoch_changed(Epoch::new(100));

            let store = MemoryStore::new();
            let cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            // Wait until all 5 honest validators delivered BOTH epoch 0 and epoch 1 keys,
            // so liar resistance truly depends on the f + 1 reporter threshold.
            while client.connected_count() < n
                || (0..5u32).any(|i| {
                    client.key(Participant::new(i), Epoch::zero()).is_none()
                        || client.key(Participant::new(i), Epoch::new(1)).is_none()
                })
            {
                context.sleep(Duration::from_millis(10)).await;
            }
            // Epoch choice ignores the single liar (epoch 100) and chooses epoch 0.
            assert_eq!(
                client.reported_epoch(Participant::new(5)),
                Some(Epoch::new(100))
            );
            assert_eq!(client.choose_epoch(), Some(Epoch::zero()));

            // Drive submit_until_applied: 1 Byzantine signed record ignored, timeout rotates to v1,
            // then f + 1 = 2 agreeing signed records establish Applied.
            let to = Account::from_bytes([7u8; 32]);
            let driver = client.clone();
            let handle = context.child("submitter").spawn(move |_| async move {
                driver
                    .submit_until_applied(
                        to,
                        0,
                        50,
                        Duration::from_millis(300),
                        Duration::from_secs(5),
                    )
                    .await
            });

            while nodes[0].pool.is_empty() {
                context.sleep(Duration::from_millis(10)).await;
            }
            let tx0 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 50,
            };
            let d0 = tx0.digest();
            assert!(nodes[0].pool.contains(&d0));

            // One Byzantine validator signing Applied must not confirm tx0.
            publish_record(&store, &val_sks, &[5], 1, vec![(tx0, true)]).await;
            context.sleep(Duration::from_millis(40)).await;
            assert!(!client.is_applied(&tx0));

            // Stay silent past resubmit_timeout at v0 so client moves to v1.
            while nodes[1].pool.is_empty() {
                context.sleep(Duration::from_millis(20)).await;
            }
            assert!(nodes[1].pool.contains(&d0));

            // Now v1 signs the identical record so f + 1 = 2 distinct validators establish Applied.
            publish_record(&store, &val_sks, &[1], 1, vec![(tx0, true)]).await;
            let applied = handle.await.unwrap().unwrap();
            assert_eq!(applied, tx0);

            // Expiry re-tagging: start submit at epoch 0, advance all honest validators to epoch 2.
            let driver2 = client.clone();
            let handle2 = context.child("submitter2").spawn(move |_| async move {
                driver2
                    .submit_until_applied(
                        to,
                        1,
                        25,
                        Duration::from_millis(300),
                        Duration::from_secs(5),
                    )
                    .await
            });
            let tx1_old = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 25,
            };
            while !nodes[0].pool.contains(&tx1_old.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes[..5] {
                assert!(node.checker.raise(Epoch::new(2)).await.unwrap());
                node.server.epoch_changed(Epoch::new(2));
            }
            let tx1_new = Transaction {
                epoch: Epoch::new(2),
                ..tx1_old
            };
            let d1_new = tx1_new.digest();
            assert_ne!(d1_new, tx1_old.digest());
            while !nodes.iter().any(|node| node.pool.contains(&d1_new)) {
                context.sleep(Duration::from_millis(20)).await;
            }
            // One validator signing Applied does not resolve. A second agreeing validator does.
            publish_record(&store, &val_sks, &[1], 2, vec![(tx1_new, true)]).await;
            context.sleep(Duration::from_millis(40)).await;
            assert!(!client.is_applied(&tx1_new));
            publish_record(&store, &val_sks, &[2], 2, vec![(tx1_new, true)]).await;
            let applied2 = handle2.await.unwrap().unwrap();
            assert_eq!(applied2, tx1_new);
        });
    }

    #[test]
    fn client_epoch_not_open_backoff_dropped_address_update_and_stop() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 11_200u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);

        deterministic::Runner::seeded(67).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        base_port + i as u16,
                        "eno",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }
            // Validator 0 sits at epoch 10, so it answers EpochNotOpen to every epoch 0 submission.
            assert!(nodes[0].checker.raise(Epoch::new(10)).await.unwrap());
            nodes[0].server.epoch_changed(Epoch::new(10));

            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            cfg.reconnect_max = Duration::from_millis(100);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let runner_h = runner.start();

            while client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // EpochNotOpen at v0 backs off and moves to v1 instead of spinning.
            let to = Account::from_bytes([8u8; 32]);
            let c1 = client.clone();
            let h1 = context.child("sub_eno").spawn(move |_| async move {
                c1.submit_until_applied(
                    to,
                    0,
                    10,
                    Duration::from_millis(300),
                    Duration::from_secs(5),
                )
                .await
            });
            let tx0 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            while !nodes[1].pool.contains(&tx0.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert!(nodes[0].pool.is_empty());
            publish_record(&store, &val_sks, &[1, 2], 1, vec![(tx0, true)]).await;
            assert_eq!(h1.await.unwrap().unwrap(), tx0);

            // Accepted Dropped stops early (well before the 30s deadline) after bounded account
            // polls with NotConfirmed carrying what was observed.
            let started = context.current();
            let c2 = client.clone();
            let h2 = context.child("sub_drop").spawn(move |_| async move {
                c2.submit_until_applied(to, 1, 999, Duration::from_secs(5), Duration::from_secs(30))
                    .await
            });
            let tx1 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 999,
            };
            while !nodes[1].pool.contains(&tx1.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(&store, &val_sks, &[1, 2], 2, vec![(tx1, false)]).await;
            assert!(matches!(
                h2.await.unwrap(),
                Err(ClientError::NotConfirmed {
                    transaction,
                    observed_dropped: true,
                    observed_nonce: None,
                }) if transaction == tx1
            ));
            assert!(
                context.current().duration_since(started).unwrap() < Duration::from_secs(20),
                "Dropped early stop must return well before the 30s deadline"
            );

            // set_validator_address reconnects to a restarted validator on a fresh port.
            let new_port = base_port + 50;
            let restarted = spawn_validator(
                &context,
                5,
                n,
                tag_bits,
                new_port,
                "eno_re",
                val_sks[5].clone(),
            )
            .await;
            assert!(restarted.checker.raise(Epoch::new(4)).await.unwrap());
            restarted.server.epoch_changed(Epoch::new(4));
            client.set_validator_address(Participant::new(5), addr(new_port));
            while client.reported_epoch(Participant::new(5)) != Some(Epoch::new(4)) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Stopping the Runner ends wait_for_state_change and submit_until_applied with Stopped.
            let c3 = client.clone();
            let h3 = context.child("sub_stop").spawn(move |_| async move {
                c3.submit_until_applied(to, 2, 1, Duration::from_secs(10), Duration::from_secs(30))
                    .await
            });
            context.sleep(Duration::from_millis(30)).await;
            context.stop(0, None).await.unwrap();
            runner_h.await.unwrap();
            client.wait_for_state_change().await;
            assert!(matches!(h3.await.unwrap(), Err(ClientError::Stopped)));
        });
    }

    #[test]
    fn client_resists_byzantine_floods_prunes_keys_and_rotates_on_all_rejections() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 11_300u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);

        deterministic::Runner::seeded(71).start(move |context| async move {
            // Honest validators v1..v5.
            let mut honest = Vec::new();
            for i in 1..n {
                honest.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        base_port + i as u16,
                        "byz_cli",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }

            // Mock Byzantine validator v0 floods unsolicited Online and Epoch frames and
            // answers Submit with every Rejection variant in turn.
            let byz_sk = val_sks[0].clone();
            let max_msg =
                Request::max_encode_size(n, tag_bits).max(Response::MAX_ENCODE_SIZE) as u32;
            let mut listener = context.bind(addr(base_port)).await.unwrap();
            let _byz_h = context.child("byz_v0").spawn(move |bctx| async move {
                let upgrader = build_upgrader(
                    byz_sk,
                    DEFAULT_SYNCHRONY_BOUND,
                    DEFAULT_MAX_HANDSHAKE_AGE,
                    DEFAULT_HANDSHAKE_TIMEOUT,
                );
                let (_, sink, stream) = listener.accept().await.unwrap();
                let (_, _, mut tx, mut rx) = upgrader
                    .listen(
                        bctx.child("hs"),
                        SESSION_NAMESPACE,
                        max_msg,
                        |_| async { Some(commonware_utils::non_empty_vec![session_suite()]) },
                        stream,
                        sink,
                    )
                    .await
                    .unwrap();

                // Initial Epoch(0).
                tx.send(
                    Response::Epoch {
                        current: Epoch::zero(),
                    }
                    .encode(),
                )
                .await
                .unwrap();
                // Flood 120 unsolicited Online epochs and 120 duplicate Epochs.
                for k in 10..130u64 {
                    tx.send(
                        Response::Online {
                            epoch: Epoch::new(k),
                            key: TagKey::new([k as u8; 32]),
                        }
                        .encode(),
                    )
                    .await
                    .unwrap();
                }
                for _ in 0..120 {
                    tx.send(
                        Response::Epoch {
                            current: Epoch::zero(),
                        }
                        .encode(),
                    )
                    .await
                    .unwrap();
                }

                // Serve Online(0/1) normally, then return every Rejection variant on Submit.
                let rejections = [
                    Rejection::AccountMismatch,
                    Rejection::BadTagCount,
                    Rejection::EpochNotOpen,
                    Rejection::BadOwnTag,
                    Rejection::PoolFull,
                ];
                let mut rej_idx = 0usize;
                while let Ok(bufs) = rx.recv().await {
                    let raw = bufs.coalesce();
                    let req = Request::decode_cfg(Copying(raw.as_ref()), &(n, tag_bits)).unwrap();
                    match req {
                        Request::Online { epoch } => {
                            let key = TagKey::new([42u8; 32]);
                            tx.send(Response::Online { epoch, key }.encode())
                                .await
                                .unwrap();
                        }
                        Request::Submit(sub) => {
                            let rej = rejections[rej_idx % rejections.len()];
                            rej_idx += 1;
                            tx.send(
                                Response::Submitted {
                                    digest: sub.transaction.digest(),
                                    result: Err(rej),
                                }
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::Account => {
                            tx.send(
                                Response::Account(Some(AccountState {
                                    balance: u64::MAX,
                                    nonce: u64::MAX,
                                }))
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                    }
                }
            });

            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            cfg.reconnect_max = Duration::from_millis(100);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            while client.connected_count() < n
                || client.key(Participant::new(0), Epoch::zero()).is_none()
                || client.choose_epoch() != Some(Epoch::zero())
            {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Unsolicited Online floods did not grow client state.
            assert!(client.key(Participant::new(0), Epoch::new(10)).is_none());
            assert!(client.key(Participant::new(0), Epoch::new(129)).is_none());
            {
                let st = client.state.lock();
                assert!(
                    st.keys.len() <= 2,
                    "unsolicited Online epochs leaked into keys"
                );
                assert!(st.tracked_txs.is_empty());
            }

            // Every Rejection variant from Byzantine v0 causes submit_until_applied to rotate
            // to honest v1 (index 0 in honest[]) instead of aborting or starving.
            let to = Account::from_bytes([5u8; 32]);
            for nonce in 0..5u64 {
                let c = client.clone();
                let h = context.child("sub_rej").spawn(move |_| async move {
                    c.submit_until_applied(
                        to,
                        nonce,
                        10,
                        Duration::from_secs(2),
                        Duration::from_secs(10),
                    )
                    .await
                });
                let tx = Transaction {
                    account: client.account(),
                    epoch: Epoch::zero(),
                    nonce,
                    to,
                    amount: 10,
                };
                while !honest[0].pool.contains(&tx.digest()) {
                    context.sleep(Duration::from_millis(10)).await;
                }
                publish_record(&store, &val_sks, &[1, 2], nonce + 1, vec![(tx, true)]).await;
                assert_eq!(h.await.unwrap().unwrap(), tx);
            }

            // Accepted blocks carrying untracked transactions or transactions that differ from
            // a tracked transaction in one field do not grow tracked_txs or mark it applied.
            let tracked_pending = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 50,
                to,
                amount: 10,
            };
            let sub_pending = client
                .build_submission(tracked_pending, Participant::new(1))
                .unwrap();
            assert_eq!(
                client
                    .submit(Participant::new(1), sub_pending)
                    .await
                    .unwrap(),
                Ok(())
            );
            let tracked_before = client.state.lock().tracked_txs.len();
            let untracked_other = Transaction {
                account: Account::from_bytes([99u8; 32]),
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let untracked_same_acct = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 51,
                to,
                amount: 10,
            };
            let one_field_diff = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 50,
                to,
                amount: 11,
            };
            publish_record(
                &store,
                &val_sks,
                &[1, 2],
                6,
                vec![
                    (untracked_other, true),
                    (untracked_same_acct, true),
                    (one_field_diff, true),
                    (one_field_diff, false),
                ],
            )
            .await;
            context.sleep(Duration::from_millis(30)).await;
            {
                let st = client.state.lock();
                assert_eq!(st.tracked_txs.len(), tracked_before);
                assert!(!st.tracked_txs.contains_key(&untracked_other));
                assert!(!st.tracked_txs.contains_key(&untracked_same_acct));
                assert!(!st.tracked_txs.contains_key(&one_field_diff));
                assert_eq!(
                    st.tracked_txs.get(&tracked_pending),
                    Some(&TrackedOutcome::Pending)
                );
            }
            assert!(!client.is_applied(&tracked_pending));

            // Advancing honest validators to epoch 3 prunes and drops expired keys (< 2).
            for node in &honest {
                assert!(node.checker.raise(Epoch::new(3)).await.unwrap());
                node.server.epoch_changed(Epoch::new(3));
            }
            while client.choose_epoch() != Some(Epoch::new(3)) {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert!(client.key(Participant::new(1), Epoch::zero()).is_none());
            assert!(client.key(Participant::new(1), Epoch::new(1)).is_none());
            assert!(client.key(Participant::new(0), Epoch::zero()).is_none());
            assert!(client.key(Participant::new(1), Epoch::new(3)).is_some());
        });
    }

    #[test]
    fn client_account_nonce_resolves_replay_traces_and_resists_byzantine_lies() {
        use crate::session::server::AccountReader;
        use std::{future::Future, pin::Pin};

        struct MutableReader(Arc<Mutex<AccountState>>);
        impl AccountReader for MutableReader {
            fn read_account(
                &self,
                _account: Account,
            ) -> Pin<Box<dyn Future<Output = AccountState> + Send + '_>> {
                let state = *self.0.lock();
                Box::pin(async move { state })
            }
        }

        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let (val_sks, validators) = sorted_committee(n, 13_100, &mut rng);

        deterministic::Runner::seeded(87).start(move |context| async move {
            let mut nodes = Vec::new();
            let mut states = Vec::new();
            for (i, sk) in val_sks.iter().enumerate() {
                let node = spawn_validator(
                    &context,
                    i as u32,
                    n,
                    tag_bits,
                    13_100 + i as u16,
                    "cl_acct",
                    sk.clone(),
                )
                .await;
                let st = Arc::new(Mutex::new(AccountState {
                    balance: 100,
                    nonce: 0,
                }));
                node.server
                    .set_account_reader(Arc::new(MutableReader(Arc::clone(&st))));
                nodes.push(node);
                states.push(st);
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            cfg.reconnect_max = Duration::from_millis(100);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let to = Account::from_bytes([8u8; 32]);

            // Byzantine v0 (f = 1) reporting nonce u64::MAX does not make nonce 0 look applied.
            *states[0].lock() = AccountState {
                balance: 0,
                nonce: u64::MAX,
            };
            assert_eq!(client.query_account().await, Some(0));
            assert_eq!(client.established_nonce(), Some(0));

            // Applied record missed, replay emits Dropped on stream while honest applied
            // nonce advanced to 1 -> Account query confirms Ok(tx). Byzantine v0 lies nonce = 0.
            *states[0].lock() = AccountState {
                balance: 100,
                nonce: 0,
            };
            let c_a = client.clone();
            let h_a = context.child("trace_a").spawn(move |_| async move {
                c_a.submit_until_applied(to, 0, 50, Duration::from_secs(5), Duration::from_secs(30))
                    .await
            });
            let tx_a = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 50,
            };
            while !nodes[0].pool.contains(&tx_a.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for st in &states[1..] {
                *st.lock() = AccountState {
                    balance: 50,
                    nonce: 1,
                };
            }
            // Only 1 validator signs Applied (< f + 1), then f + 1 sign Dropped on height 2.
            publish_record(&store, &val_sks, &[1], 1, vec![(tx_a, true)]).await;
            publish_record(&store, &val_sks, &[0, 1], 2, vec![(tx_a, false)]).await;
            assert_eq!(h_a.await.unwrap().unwrap(), tx_a);
            assert_eq!(client.established_nonce(), Some(1));

            // Overdraw (amount 100 > balance 50) at nonce 1 settles Dropped while nonce
            // stays 1 and Byzantine v0 lies u64::MAX -> stops early with NotConfirmed carrying
            // observed_dropped = true and observed_nonce = Some(1). Later funds arrive and
            // proposer replays tx -> honest nonce becomes 2 -> next call confirms applied.
            *states[0].lock() = AccountState {
                balance: 50,
                nonce: u64::MAX,
            };
            let c_c_start = context.current();
            let c_c = client.clone();
            let h_c = context.child("trace_c").spawn(move |_| async move {
                c_c.submit_until_applied(
                    to,
                    1,
                    100,
                    Duration::from_secs(5),
                    Duration::from_secs(30),
                )
                .await
            });
            let tx_c = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 100,
            };
            while !nodes[0].pool.contains(&tx_c.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(&store, &val_sks, &[0, 1, 2], 3, vec![(tx_c, false)]).await;
            assert!(matches!(
                h_c.await.unwrap(),
                Err(ClientError::NotConfirmed {
                    transaction: t,
                    observed_dropped: true,
                    observed_nonce: Some(1),
                }) if t == tx_c
            ));
            assert!(
                context.current().duration_since(c_c_start).unwrap() < Duration::from_secs(5),
                "overdraw with accepted Dropped must stop early before resubmit_timeout and deadline"
            );
            for st in &states[1..] {
                *st.lock() = AccountState {
                    balance: 50,
                    nonce: 2,
                };
            }
            assert_eq!(client.query_account().await, Some(2));
            let tx_c_again = client
                .submit_until_applied(
                    to,
                    1,
                    100,
                    Duration::from_millis(80),
                    Duration::from_millis(300),
                )
                .await
                .unwrap();
            assert_eq!(tx_c_again, tx_c);

            // Deadline without Dropped: timeout rotates across validators and stops at deadline
            // with NotConfirmed { observed_dropped: false, observed_nonce: Some(2) }.
            *states[0].lock() = AccountState {
                balance: 50,
                nonce: 2,
            };
            let c_dl = client.clone();
            let h_dl = context.child("deadline").spawn(move |_| async move {
                c_dl.submit_until_applied(
                    to,
                    9,
                    10,
                    Duration::from_millis(80),
                    Duration::from_millis(220),
                )
                .await
            });
            let tx_dl = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 9,
                to,
                amount: 10,
            };
            while !nodes[1].pool.contains(&tx_dl.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert!(matches!(
                h_dl.await.unwrap(),
                Err(ClientError::NotConfirmed {
                    transaction: t,
                    observed_dropped: false,
                    observed_nonce: Some(2),
                }) if t == tx_dl
            ));
        });
    }

    #[test]
    fn client_runner_validates_committee_config() {
        let mut rng = test_rng();
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let valid: Vec<Validator> = (0..6u32)
            .map(|i| Validator {
                index: Participant::new(i),
                key: MlDsaPrivateKey::<MlDsa65>::random(&mut rng).public_key(),
                address: addr(13_200 + i as u16),
            })
            .collect();

        // Fewer than 6 validators panics.
        let short = valid[..5].to_vec();
        let sk1 = user_sk.clone();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                deterministic::Runner::seeded(91).start(move |ctx| async move {
                    let _ =
                        Runner::new(ctx, Config::default_with(sk1, short, Binding::Proposer, 64));
                });
            }))
            .is_err()
        );

        // Non-sequential indices panic.
        let mut bad_idx = valid.clone();
        bad_idx[5].index = Participant::new(9);
        let sk2 = user_sk.clone();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                deterministic::Runner::seeded(92).start(move |ctx| async move {
                    let _ = Runner::new(
                        ctx,
                        Config::default_with(sk2, bad_idx, Binding::Proposer, 64),
                    );
                });
            }))
            .is_err()
        );

        // Duplicate validator public key panics.
        let mut dup_key = valid;
        dup_key[5].key = dup_key[0].key.clone();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                deterministic::Runner::seeded(93).start(move |ctx| async move {
                    let _ = Runner::new(
                        ctx,
                        Config::default_with(user_sk, dup_key, Binding::Proposer, 64),
                    );
                });
            }))
            .is_err()
        );
    }

    #[test]
    fn client_lag_crash_rollback_sequential_timeout_and_pipelined_unavailable() {
        use crate::session::server::AccountReader;
        use std::{future::Future, pin::Pin};

        struct MutableReader<C: Clock> {
            clock: Arc<C>,
            state: Arc<Mutex<(AccountState, Duration)>>,
        }
        impl<C: Clock> AccountReader for MutableReader<C> {
            fn read_account(
                &self,
                _: Account,
            ) -> Pin<Box<dyn Future<Output = AccountState> + Send + '_>> {
                let (state, delay) = *self.state.lock();
                let clock = Arc::clone(&self.clock);
                Box::pin(async move {
                    if !delay.is_zero() {
                        clock.sleep(delay).await;
                    }
                    state
                })
            }
        }

        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let (val_sks, validators) = sorted_committee(n, 13_300, &mut rng);

        deterministic::Runner::seeded(97).start(move |context| async move {
            let mut nodes = Vec::new();
            let mut states = Vec::new();
            for (i, sk) in val_sks.iter().enumerate() {
                let node = spawn_validator(
                    &context,
                    i as u32,
                    n,
                    tag_bits,
                    13_300 + i as u16,
                    "cl_lag",
                    sk.clone(),
                )
                .await;
                let st = Arc::new(Mutex::new((
                    AccountState {
                        balance: 100,
                        nonce: 0,
                    },
                    Duration::ZERO,
                )));
                node.server.set_account_reader(Arc::new(MutableReader {
                    clock: Arc::new(context.child("mr")),
                    state: Arc::clone(&st),
                }));
                nodes.push(node);
                states.push(st);
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(
                user_sk.clone(),
                validators.clone(),
                Binding::Proposer,
                tag_bits,
            );
            cfg.request_timeout = Duration::from_millis(60);
            cfg.reconnect_initial = Duration::from_millis(20);
            cfg.reconnect_max = Duration::from_millis(100);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();
            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            let to = Account::from_bytes([6u8; 32]);

            // Populate cached account_states with pre-Dropped nonce = 0 on all 6 validators.
            assert_eq!(client.query_account().await, Some(0));

            // Execution lag within ack_window. Honest v1 has moved to nonce 1 but delays
            // its Account reply past request_timeout (150ms > 60ms), while honest v2..v5 lag at
            // nonce 0 and Byzantine v0 reports nonce 0. Both v0 and v1 sign Dropped. Bounded
            // post-Dropped polls wait long enough for v1's delayed nonce 1 and v2 catching up,
            // so the positive rule returns Ok.
            let c1 = client.clone();
            let h1 = context.child("lag_tx0").spawn(move |_| async move {
                c1.submit_until_applied(
                    to,
                    0,
                    10,
                    Duration::from_millis(300),
                    Duration::from_secs(10),
                )
                .await
            });
            let tx0 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            while !nodes[0].pool.contains(&tx0.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            *states[1].lock() = (
                AccountState {
                    balance: 90,
                    nonce: 1,
                },
                Duration::from_millis(150),
            );
            publish_record(&store, &val_sks, &[0, 1], 1, vec![(tx0, false)]).await;
            context.sleep(Duration::from_millis(120)).await;
            *states[2].lock() = (
                AccountState {
                    balance: 90,
                    nonce: 1,
                },
                Duration::ZERO,
            );
            assert_eq!(h1.await.unwrap().unwrap(), tx0);

            // Validator crash-rollback + reconnect after signing Dropped. Honest v1
            // signs Dropped after applying tx_rb (nonce 1) in memory, then crashes before its
            // durability barrier completes, restarts at an older durable state (nonce 0), and
            // reconnects while v2..v5 lag at nonce 1. The client stops early with NotConfirmed
            // (an observation, never claiming failure), and once honest validators catch up to
            // nonce 2 the next call returns Ok(tx_rb).
            *states[1].lock() = (
                AccountState {
                    balance: 80,
                    nonce: 2,
                },
                Duration::ZERO,
            );
            let c_rb = client.clone();
            let h_rb = context.child("rb_tx1").spawn(move |_| async move {
                c_rb.submit_until_applied(
                    to,
                    1,
                    10,
                    Duration::from_secs(5),
                    Duration::from_secs(30),
                )
                .await
            });
            let tx_rb = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 10,
            };
            while !nodes[0].pool.contains(&tx_rb.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(&store, &val_sks, &[1], 2, vec![(tx_rb, false)]).await;
            context.sleep(Duration::from_millis(20)).await;
            // Crash v1 and restart it with the same Checker storage but older durable QMDB
            // state (nonce 0) on a fresh port.
            let old_v1 = nodes.remove(1);
            old_v1.server_h.abort();
            let _ = old_v1.server_h.await;
            old_v1.server.shutdown().await;
            old_v1.checker_h.abort();
            let _ = old_v1.checker_h.await;
            let rb_port = 13_350u16;
            let restarted_v1 = spawn_validator(
                &context,
                1,
                n,
                tag_bits,
                rb_port,
                "cl_lag",
                val_sks[1].clone(),
            )
            .await;
            let rb_state = Arc::new(Mutex::new((
                AccountState {
                    balance: 100,
                    nonce: 0,
                },
                Duration::ZERO,
            )));
            restarted_v1
                .server
                .set_account_reader(Arc::new(MutableReader {
                    clock: Arc::new(context.child("mr_rb")),
                    state: Arc::clone(&rb_state),
                }));
            nodes.insert(1, restarted_v1);
            states[1] = rb_state;
            client.set_validator_address(Participant::new(1), addr(rb_port));
            while client.connected_count() < n {
                context.sleep(Duration::from_millis(10)).await;
            }
            // Now Byzantine v0 also signs height 2 Dropped while reconnected v1 answers nonce 0.
            publish_record(&store, &val_sks, &[0], 2, vec![(tx_rb, false)]).await;
            assert!(matches!(
                h_rb.await.unwrap(),
                Err(ClientError::NotConfirmed {
                    transaction: t,
                    observed_dropped: true,
                    observed_nonce: Some(0),
                }) if t == tx_rb
            ));
            // Once honest validators catch up to nonce 2, the next call confirms tx_rb applied.
            for st in &states[1..] {
                *st.lock() = (
                    AccountState {
                        balance: 80,
                        nonce: 2,
                    },
                    Duration::ZERO,
                );
            }
            assert_eq!(client.query_account().await, Some(2));
            assert_eq!(
                client
                    .submit_until_applied(
                        to,
                        1,
                        10,
                        Duration::from_millis(80),
                        Duration::from_millis(300),
                    )
                    .await
                    .unwrap(),
                tx_rb
            );

            // Sequential nonce + 1 transfer while honest v3..v5 are 1 block behind
            // (nonce 1) and Byzantine v0 censors until resubmit_timeout. Timeout rotates to v1
            // and succeeds instead of aborting.
            for st in &states[3..] {
                *st.lock() = (
                    AccountState {
                        balance: 90,
                        nonce: 1,
                    },
                    Duration::ZERO,
                );
            }
            let c2 = client.clone();
            let h2 = context.child("seq_tx2").spawn(move |_| async move {
                c2.submit_until_applied(
                    to,
                    2,
                    10,
                    Duration::from_millis(150),
                    Duration::from_secs(10),
                )
                .await
            });
            let tx2 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 2,
                to,
                amount: 10,
            };
            while !nodes[1].pool.contains(&tx2.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(&store, &val_sks, &[1, 2], 3, vec![(tx2, true)]).await;
            assert_eq!(h2.await.unwrap().unwrap(), tx2);

            // Pipelined Online Unavailable + Account reply in flight together on one
            // connection reach the right waiters (Unavailable never pops pending_account).
            let p_base = 13_400u16;
            let mut p_vals = Vec::new();
            let mut p_honest = Vec::new();
            for (i, sk) in val_sks.iter().enumerate() {
                p_vals.push(Validator {
                    index: Participant::new(i as u32),
                    key: sk.public_key(),
                    address: addr(p_base + i as u16),
                });
                if i > 0 {
                    let node = spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        p_base + i as u16,
                        "cl_pipe",
                        sk.clone(),
                    )
                    .await;
                    if i > 1 {
                        // Leave v1 with no reader (returns Account(None)) so quorum=5 requires v0.
                        node.server.set_account_reader(Arc::new(MutableReader {
                            clock: Arc::new(context.child("pmr")),
                            state: Arc::new(Mutex::new((
                                AccountState {
                                    balance: 42,
                                    nonce: 7,
                                },
                                Duration::ZERO,
                            ))),
                        }));
                    }
                    p_honest.push(node);
                }
            }
            // Mock v0 holds the Online(epoch=1) Unavailable until Request::Account arrives,
            // then sends both back-to-back so Online Unavailable and Account are in flight
            // together on the same connection.
            let mut listener = context.bind(addr(p_base)).await.unwrap();
            let v0_sk = val_sks[0].clone();
            let max_msg =
                Request::max_encode_size(n, tag_bits).max(Response::MAX_ENCODE_SIZE) as u32;
            let _mock_v0 = context.child("pipe_v0").spawn(move |mctx| async move {
                let up = build_upgrader(
                    v0_sk,
                    DEFAULT_SYNCHRONY_BOUND,
                    DEFAULT_MAX_HANDSHAKE_AGE,
                    DEFAULT_HANDSHAKE_TIMEOUT,
                );
                let (_, sink, stream) = listener.accept().await.unwrap();
                let (_, _, mut tx, mut rx) = up
                    .listen(
                        mctx.child("hs"),
                        SESSION_NAMESPACE,
                        max_msg,
                        |_| async { Some(commonware_utils::non_empty_vec![session_suite()]) },
                        stream,
                        sink,
                    )
                    .await
                    .unwrap();
                tx.send(
                    Response::Epoch {
                        current: Epoch::zero(),
                    }
                    .encode(),
                )
                .await
                .unwrap();
                let mut deferred_unavail: Option<Epoch> = None;
                while let Ok(bufs) = rx.recv().await {
                    let raw = bufs.coalesce();
                    let req = Request::decode_cfg(Copying(raw.as_ref()), &(n, tag_bits)).unwrap();
                    match req {
                        Request::Online { epoch } if epoch == Epoch::zero() => {
                            tx.send(
                                Response::Online {
                                    epoch,
                                    key: TagKey::new([9u8; 32]),
                                }
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::Online { epoch } => {
                            deferred_unavail = Some(epoch);
                        }
                        Request::Account => {
                            let ep = deferred_unavail.take().unwrap_or(Epoch::new(1));
                            tx.send(Response::Unavailable { epoch: ep }.encode())
                                .await
                                .unwrap();
                            tx.send(
                                Response::Account(Some(AccountState {
                                    balance: 42,
                                    nonce: 7,
                                }))
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::Submit(sub) => {
                            tx.send(
                                Response::Submitted {
                                    digest: sub.transaction.digest(),
                                    result: Ok(()),
                                }
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                    }
                }
            });
            let mut p_cfg = Config::default_with(user_sk, p_vals, Binding::Proposer, tag_bits);
            p_cfg.reconnect_initial = Duration::from_millis(20);
            let (p_client, p_runner) = Runner::new(context.child("p_client"), p_cfg);
            let _prh = p_runner.start();
            while p_client.connected_count() < n {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(p_client.query_account().await, Some(7));
            // v0 itself populated its AccountState despite the interleaved Unavailable.
            assert_eq!(
                p_client
                    .state
                    .lock()
                    .account_states
                    .get(&Participant::new(0))
                    .copied(),
                Some(AccountState {
                    balance: 42,
                    nonce: 7
                }),
            );
        });
    }

    #[test]
    fn client_applied_is_final_within_and_across_blocks_and_restarts_after_evicted() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 13_500u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);

        deterministic::Runner::seeded(101).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        base_port + i as u16,
                        "cl_fin",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            cfg.reconnect_max = Duration::from_millis(100);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // A single block listing the same tx as Applied then Dropped must resolve Applied.
            let to = Account::from_bytes([4u8; 32]);
            let c1 = client.clone();
            let h1 = context.child("sub_dup").spawn(move |_| async move {
                c1.submit_until_applied(to, 0, 10, Duration::from_secs(2), Duration::from_secs(10))
                    .await
            });
            let tx0 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            while !nodes[0].pool.contains(&tx0.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(
                &store,
                &val_sks,
                &[0, 1],
                1,
                vec![(tx0, true), (tx0, false)],
            )
            .await;
            assert_eq!(h1.await.unwrap().unwrap(), tx0);
            assert!(client.is_applied(&tx0));
            assert!(!client.is_dropped_observed(&tx0));

            // A later block marking tx0 Dropped never replaces Applied.
            publish_record(&store, &val_sks, &[0, 1], 2, vec![(tx0, false)]).await;
            context.sleep(Duration::from_millis(30)).await;
            assert!(client.is_applied(&tx0));
            assert!(!client.is_dropped_observed(&tx0));

            // Inject Evicted { oldest_retained: None } into the active stream so BlockStream
            // exits with an error: the client must back off and restart a fresh live reader.
            store.fail_next_stream_next(StoreError::Evicted {
                oldest_retained: None,
            });
            context.sleep(Duration::from_millis(200)).await;

            let c2 = client.clone();
            let h2 = context.child("sub_after_evict").spawn(move |_| async move {
                c2.submit_until_applied(to, 1, 15, Duration::from_secs(2), Duration::from_secs(10))
                    .await
            });
            let tx1 = Transaction {
                account: client.account(),
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 15,
            };
            while !nodes[0].pool.contains(&tx1.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(&store, &val_sks, &[0, 1], 3, vec![(tx1, true)]).await;
            assert_eq!(h2.await.unwrap().unwrap(), tx1);
        });
    }

    #[test]
    fn client_deadline_never_overshoots_and_last_attempt_confirms_without_store() {
        use crate::session::server::AccountReader;
        use std::{future::Future, pin::Pin};

        struct SlowReader<C: Clock> {
            clock: Arc<C>,
            state: Arc<Mutex<(AccountState, Duration)>>,
        }
        impl<C: Clock> AccountReader for SlowReader<C> {
            fn read_account(
                &self,
                _: Account,
            ) -> Pin<Box<dyn Future<Output = AccountState> + Send + '_>> {
                let (state, delay) = *self.state.lock();
                let clock = Arc::clone(&self.clock);
                Box::pin(async move {
                    if !delay.is_zero() {
                        clock.sleep(delay).await;
                    }
                    state
                })
            }
        }

        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 13_600u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);

        deterministic::Runner::seeded(103).start(move |context| async move {
            let mut nodes = Vec::new();
            let mut states = Vec::new();
            for (i, sk) in val_sks.iter().enumerate() {
                let node = spawn_validator(
                    &context,
                    i as u32,
                    n,
                    tag_bits,
                    base_port + i as u16,
                    "cl_dl",
                    sk.clone(),
                )
                .await;
                let st = Arc::new(Mutex::new((
                    AccountState {
                        balance: 100,
                        nonce: 0,
                    },
                    Duration::from_secs(2),
                )));
                node.server.set_account_reader(Arc::new(SlowReader {
                    clock: Arc::new(context.child("sr")),
                    state: Arc::clone(&st),
                }));
                nodes.push(node);
                states.push(st);
            }

            // No store configured: confirmation relies purely on Request::Account nonces.
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.request_timeout = Duration::from_millis(500);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) = Runner::new(context.child("client"), cfg);
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let to = Account::from_bytes([9u8; 32]);

            // request_timeout (500ms) and reader delay (2s) both exceed overall deadline
            // (200ms). Refresh is capped at overall_deadline and the last attempt never resubmits.
            let started = context.current();
            let res = client
                .submit_until_applied(
                    to,
                    0,
                    10,
                    Duration::from_secs(1),
                    Duration::from_millis(200),
                )
                .await;
            let elapsed = context.current().duration_since(started).unwrap();
            assert!(matches!(res, Err(ClientError::NotConfirmed { .. })));
            assert!(
                elapsed <= Duration::from_millis(210),
                "submit_until_applied overshot overall deadline: {elapsed:?}"
            );
            assert!(
                nodes[1].pool.is_empty(),
                "last attempt must never resubmit to a second validator"
            );

            // Let the slow in-flight Request::Account handlers above finish on the servers
            // before the next case.
            context.sleep(Duration::from_secs(2)).await;

            // Without a store, the last attempt reserves time for one final account
            // refresh before overall_deadline so the nonce rule still confirms application.
            states[0].lock().1 = Duration::ZERO;
            for st in &states[1..] {
                *st.lock() = (
                    AccountState {
                        balance: 80,
                        nonce: 2,
                    },
                    Duration::ZERO,
                );
            }
            let started2 = context.current();
            let confirmed = client
                .submit_until_applied(
                    to,
                    1,
                    10,
                    Duration::from_secs(1),
                    Duration::from_millis(300),
                )
                .await
                .unwrap();
            let elapsed2 = context.current().duration_since(started2).unwrap();
            assert_eq!(confirmed.nonce, 1);
            assert!(
                elapsed2 < Duration::from_millis(300),
                "last attempt refresh should confirm before deadline, took {elapsed2:?}"
            );
            assert!(nodes[1].pool.is_empty());

            // Fast-reply last attempt with request_timeout (100ms) < deadline (300ms) / 2.
            // Nonce stays 0 so refresh runs at t = 200ms, returns immediately, then
            // waits until overall_deadline (300ms) without resubmitting to a second validator.
            let mut fast_cfg = Config::default_with(
                MlDsaPrivateKey::<MlDsa65>::random(test_rng()),
                client.validators.as_ref().clone(),
                Binding::Proposer,
                tag_bits,
            );
            fast_cfg.request_timeout = Duration::from_millis(100);
            fast_cfg.reconnect_initial = Duration::from_millis(20);
            let (fast_client, fast_runner) = Runner::new(context.child("fast_client"), fast_cfg);
            let _frh = fast_runner.start();
            while fast_client.connected_count() < n
                || fast_client.choose_epoch() != Some(Epoch::zero())
            {
                context.sleep(Duration::from_millis(10)).await;
            }
            for st in &states {
                *st.lock() = (
                    AccountState {
                        balance: 100,
                        nonce: 0,
                    },
                    Duration::ZERO,
                );
            }
            let started3a = context.current();
            let res3a = fast_client
                .submit_until_applied(
                    to,
                    0,
                    10,
                    Duration::from_secs(1),
                    Duration::from_millis(300),
                )
                .await;
            let elapsed3a = context.current().duration_since(started3a).unwrap();
            assert!(matches!(
                res3a,
                Err(ClientError::NotConfirmed {
                    observed_dropped: false,
                    observed_nonce: Some(0),
                    ..
                })
            ));
            assert!(
                elapsed3a >= Duration::from_millis(290) && elapsed3a <= Duration::from_millis(310),
                "fast-reply last attempt must wait until overall_deadline after refresh, took {elapsed3a:?}"
            );
            assert!(
                nodes[1].pool.is_empty(),
                "fast-reply last attempt must never resubmit to a second validator"
            );

            // Honest nonces advance at t = 50ms, and the last attempt's scheduled
            // refresh fires at overall_deadline - min(request_timeout, time_left / 2) = 200ms.
            let bump_states: Vec<_> = states[1..].to_vec();
            let _bump = context.child("bump_nonce").spawn(move |bctx| async move {
                bctx.sleep(Duration::from_millis(50)).await;
                for st in bump_states {
                    *st.lock() = (
                        AccountState {
                            balance: 80,
                            nonce: 2,
                        },
                        Duration::ZERO,
                    );
                }
            });
            let started3b = context.current();
            let confirmed3b = fast_client
                .submit_until_applied(
                    to,
                    1,
                    10,
                    Duration::from_secs(1),
                    Duration::from_millis(300),
                )
                .await
                .unwrap();
            let elapsed3b = context.current().duration_since(started3b).unwrap();
            assert_eq!(confirmed3b.nonce, 1);
            assert!(
                elapsed3b >= Duration::from_millis(190) && elapsed3b < Duration::from_millis(250),
                "last attempt refresh must fire at refresh_at (~200ms), took {elapsed3b:?}"
            );
            assert!(nodes[1].pool.is_empty());

            // Cap on a non-last attempt where resubmit_timeout (100ms) < deadline (200ms)
            // and request_timeout (500ms) + slow readers (2s) exceed overall_deadline.
            for st in &states {
                *st.lock() = (
                    AccountState {
                        balance: 100,
                        nonce: 0,
                    },
                    Duration::from_secs(2),
                );
            }
            let started4 = context.current();
            let res4 = client
                .submit_until_applied(
                    to,
                    5,
                    10,
                    Duration::from_millis(100),
                    Duration::from_millis(200),
                )
                .await;
            let elapsed4 = context.current().duration_since(started4).unwrap();
            assert!(matches!(res4, Err(ClientError::NotConfirmed { .. })));
            assert!(
                elapsed4 <= Duration::from_millis(210),
                "non-last attempt refresh overshot overall_deadline: {elapsed4:?}"
            );
        });
    }

    #[test]
    fn client_wait_for_state_change_does_not_lose_wakeup_before_poll() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let (val_sks, validators) = sorted_committee(n, 16_300, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(107).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        validators[i].address.port(),
                        "cl_wake",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let tx = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to: Account::from_bytes([11u8; 32]),
                amount: 10,
            };
            let sub = client.build_submission(tx, Participant::new(0)).unwrap();
            assert_eq!(
                client.submit(Participant::new(0), sub).await.unwrap(),
                Ok(())
            );
            assert!(!client.is_applied(&tx));

            // Create wait future before record_block fires. Delivering Applied before the first
            // poll must not lose the wakeup.
            let wait = client.wait_for_state_change();
            publish_record(&store, &val_sks, &[0, 1], 1, vec![(tx, true)]).await;
            context.sleep(Duration::from_millis(20)).await;
            assert!(client.is_applied(&tx));

            let woke = select! {
                _ = context.sleep(Duration::from_millis(50)) => false,
                _ = wait => true,
            };
            assert!(
                woke,
                "wait_for_state_change lost wakeup fired before first poll"
            );
        });
    }

    #[test]
    fn client_zero_resubmit_timeout_uses_last_attempt_path() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let (val_sks, validators) = sorted_committee(n, 16_350, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);

        deterministic::Runner::seeded(109).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        validators[i].address.port(),
                        "cl_zero_rt",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.request_timeout = Duration::from_millis(100);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) = Runner::new(context.child("client"), cfg);
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let to = Account::from_bytes([12u8; 32]);
            let started = context.current();
            let res = client
                .submit_until_applied(to, 0, 10, Duration::ZERO, Duration::from_millis(300))
                .await;
            let elapsed = context.current().duration_since(started).unwrap();
            assert!(matches!(res, Err(ClientError::NotConfirmed { .. })));
            assert!(
                nodes[1].pool.is_empty(),
                "zero resubmit_timeout must take the last-attempt path and never resubmit"
            );
            assert!(
                elapsed >= Duration::from_millis(290),
                "zero resubmit_timeout must wait until overall deadline, elapsed {elapsed:?}"
            );
        });
    }

    #[test]
    fn client_stale_dropped_resets_on_new_submit_call() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let (val_sks, validators) = sorted_committee(n, 16_400, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(113).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        validators[i].address.port(),
                        "cl_stale_drop",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let to = Account::from_bytes([13u8; 32]);
            let tx = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };

            // Call 1 observes Dropped and returns NotConfirmed.
            let store1 = store.clone();
            let sks1 = val_sks.clone();
            context.child("drop_pub").spawn(move |c| async move {
                c.sleep(Duration::from_millis(20)).await;
                publish_record(&store1, &sks1, &[0, 1], 1, vec![(tx, false)]).await;
            });
            let res1 = client
                .submit_until_applied(to, 0, 10, Duration::from_secs(2), Duration::from_secs(10))
                .await;
            assert!(matches!(
                res1,
                Err(ClientError::NotConfirmed {
                    observed_dropped: true,
                    ..
                })
            ));

            // Clear executed tx from v0's pool as execution does.
            nodes[0].pool.on_executed(Height::new(1), [tx.digest()]);

            // Call 2 retries the identical transaction. Applied arrives at 500ms (past the 200ms
            // post-Dropped poll window). Stale Dropped must not abort Call 2 early.
            let store2 = store.clone();
            let sks2 = val_sks.clone();
            context.child("apply_pub").spawn(move |c| async move {
                c.sleep(Duration::from_millis(500)).await;
                publish_record(&store2, &sks2, &[0, 1], 2, vec![(tx, true)]).await;
            });
            let confirmed = client
                .submit_until_applied(to, 0, 10, Duration::from_secs(2), Duration::from_secs(10))
                .await
                .expect("retry after stale Dropped must wait and confirm Applied");
            assert_eq!(confirmed, tx);

            // Applied stays final on any later call for the same transaction.
            let again = client
                .submit_until_applied(to, 0, 10, Duration::from_secs(2), Duration::from_secs(10))
                .await
                .expect("Applied must remain final");
            assert_eq!(again, tx);
        });
    }

    #[test]
    fn client_duration_max_deadline_saturates_instead_of_expiring() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let (val_sks, validators) = sorted_committee(n, 16_450, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(127).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                nodes.push(
                    spawn_validator(
                        &context,
                        i as u32,
                        n,
                        tag_bits,
                        validators[i].address.port(),
                        "cl_dur_max",
                        val_sks[i].clone(),
                    )
                    .await,
                );
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let to = Account::from_bytes([14u8; 32]);
            let tx = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let store_p = store.clone();
            let sks_p = val_sks.clone();
            context.child("pub_max").spawn(move |c| async move {
                c.sleep(Duration::from_millis(50)).await;
                publish_record(&store_p, &sks_p, &[0, 1], 1, vec![(tx, true)]).await;
            });

            let confirmed = client
                .submit_until_applied(to, 0, 10, Duration::from_secs(1), Duration::MAX)
                .await
                .expect("Duration::MAX deadline must saturate instead of expiring immediately");
            assert_eq!(confirmed, tx);
        });
    }

    #[test]
    fn client_wait_for_state_change_since_wakes_on_concurrent_record_block() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let (_val_sks, validators) = sorted_committee(n, 16_700, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(111).start(move |context| async move {
            let cfg = Config::default_with(user_sk, validators, Binding::Proposer, tag_bits);
            let (client, _runner) = Runner::new(context.child("client"), cfg);
            let tx = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to: Account::from_bytes([15u8; 32]),
                amount: 10,
            };
            client.state.lock().track_submission(tx);

            // Caller inspects state under the lock, releases it, then a block arrives before
            // the waiter registers. wait_for_state_change_since must resolve immediately.
            let (stopped, applied, dropped, seen_version) = client.snapshot_tx_wait(&tx);
            assert!(!stopped && !applied && !dropped);

            client.state.lock().record_block(&PublishedBlock {
                height: Height::new(1),
                executed: Sha256Digest::from([7u8; 32]),
                transactions: vec![(tx, true)],
            });

            let woke = select! {
                _ = client.wait_for_state_change_since(seen_version) => true,
                _ = context.sleep(Duration::from_millis(50)) => false,
            };
            assert!(
                woke,
                "wait_for_state_change_since lost wakeup after state_version advanced"
            );
            assert!(client.is_applied(&tx));
        });
    }
}

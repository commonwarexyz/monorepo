//! User-side authenticated session client.
//!
//! Maintains one reconnecting connection task per validator, automatically fetches epoch MAC
//! keys for each reported epoch and the next one, chooses the tagging epoch under the
//! `(f + 1, 4f + 1)` threshold rule, constructs per-validator authenticators, submits to
//! upcoming leaders (or a chosen proposer under proposer binding), and confirms execution
//! through an optional [`BlockStream`] and `Request::Account` state queries.

use crate::{
    SESSION_NAMESPACE,
    publish::{BlockStream, ExowareStore, PublishedBlock, Store, StreamConfig},
    report::Report,
    session::{
        DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_HANDSHAKE_AGE, DEFAULT_SYNCHRONY_BOUND,
        SessionUpgrader, build_upgrader, session_suite,
        wire::{MAX_SUBMIT_BATCH, Rejection, Request, Response},
    },
    tag::{Binding, MAX_TAG_BITS, Tag, TagKey, Tags},
    types::{Account, AccountState, ConsensusScheme, Submission, Transaction, ValidatorKey},
};
use bytes::Bytes;
use commonware_codec::{Copying, DecodeExt as _, Encode, MaxEncodeSize};
use commonware_consensus::{
    simplex::elector::{Config as ElectorConfig, Elector as _, RoundRobin, RoundRobinElector},
    types::{Epoch, EpochDelta, Round, View},
};
use commonware_cryptography::{
    Digestible as _, Signer as _,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    sha256::{Digest as Sha256Digest, Sha256},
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
use futures::{StreamExt as _, future::join_all, stream::FuturesUnordered};
use rand_core::{CryptoRng, Rng};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};
use thiserror::Error;
use tracing::{debug, info, warn};
use zeroize::Zeroize as _;

/// Default number of upcoming leaders targeted per transfer under [`Binding::None`].
pub const DEFAULT_UNBOUND_FANOUT: usize = 3;

/// Receiver for a single queued submission's validator admission reply.
pub type SubmitReplyReceiver = oneshot::Receiver<Result<Result<(), Rejection>, ClientError>>;

/// Builds the round-robin leader elector matching the validators' Simplex configuration.
pub fn committee_elector(participants: &Set<ValidatorKey>) -> RoundRobinElector<ConsensusScheme> {
    <RoundRobin<Sha256> as ElectorConfig<ConsensusScheme>>::build(
        crate::validator::committee_elector_config(),
        participants,
    )
}

/// Maximum number of submitted transactions whose observed stream outcome is retained.
const MAX_TRACKED_TXS: usize = 1024;

/// Initial backoff before restarting the live `BlockStream` after an unrecoverable error.
const STREAM_RESTART_INITIAL: Duration = Duration::from_millis(100);

/// Maximum backoff before restarting the live `BlockStream`.
const STREAM_RESTART_MAX: Duration = Duration::from_secs(5);

/// Maximum number of pipelined `Request::Account` queries in flight on one connection.
const MAX_INFLIGHT_ACCOUNT: usize = 32;

/// Maximum number of pipelined `Request::Submit` queries in flight on one connection.
///
/// Bounds per-connection waiter memory against a validator that reads submits and never replies.
/// Additional submits beyond this cap fail immediately with `ClientError::Timeout` without
/// writing to the wire so `pending` stays 1-to-1 with written frames.
const MAX_INFLIGHT_SUBMIT: usize = 1024;

/// Minimum wait from `attempt_start` before retrying an unadmitted attempt.
const RETRY_FLOOR: Duration = Duration::from_millis(50);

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
        /// `(f + 1)`-th highest base (lowest-unconsumed) account nonce reported by distinct
        /// validators, if known.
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
    /// Number of upcoming leaders targeted per submission under [`Binding::None`].
    ///
    /// Defaults to [`DEFAULT_UNBOUND_FANOUT`] for unbound tags and `1` for proposer-bound tags.
    /// Accounts accept any unconsumed nonce in `base..=base + 64` in any order, so a leader in a
    /// later target set that orders a later in-window nonce first applies it without dropping it.
    pub fanout: usize,
    /// Whether each validator session subscribes to pushed consensus view updates via
    /// `Request::Views`. Defaults to `true`.
    pub subscribe_views: bool,
    /// Maximum idle time on a session before the client sends a keepalive request (`None`
    /// disables keepalives). Each session adds per-session jitter so `n` sessions do not fire
    /// together. Defaults to `Some(20s)`.
    pub keepalive_interval: Option<Duration>,
}

impl Config {
    /// Creates a configuration with standard handshake and reconnect defaults.
    pub const fn default_with(
        signer: MlDsaPrivateKey<MlDsa65>,
        validators: Vec<Validator>,
        binding: Binding,
        tag_bits: u32,
    ) -> Self {
        let fanout = match binding {
            Binding::None => DEFAULT_UNBOUND_FANOUT,
            Binding::Proposer => 1,
        };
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
            fanout,
            subscribe_views: true,
            keepalive_interval: Some(Duration::from_secs(20)),
        }
    }
}
enum ConnCmd {
    Submit {
        digest: Sha256Digest,
        encoded: Bytes,
        reply: oneshot::Sender<Result<Result<(), Rejection>, ClientError>>,
    },
    SubmitBatch {
        items: Vec<(Sha256Digest, SubmitReply)>,
        encoded: Bytes,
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
    reported_views: HashMap<Participant, View>,
    account_states: HashMap<Participant, AccountState>,
    keys: BTreeMap<Epoch, HashMap<Participant, TagKey>>,
    cached_epoch_keys: Option<(Epoch, Arc<Vec<Option<TagKey>>>)>,
    cached_chosen_epoch: Arc<AtomicU64>,
    active_conns: BTreeMap<Participant, mpsc::UnboundedSender<ConnCmd>>,
    tracked_order: VecDeque<Transaction>,
    tracked_txs: HashMap<Transaction, TrackedOutcome>,
    state_version: u64,
    state_waiters: Vec<oneshot::Sender<()>>,
    stopped: bool,
}

const CHOSEN_EPOCH_NONE: u64 = 0;
const CHOSEN_EPOCH_FALLBACK: u64 = u64::MAX;

const fn encode_chosen_epoch(chosen: Option<Epoch>) -> u64 {
    let Some(ep) = chosen else {
        return CHOSEN_EPOCH_NONE;
    };
    match ep.get().checked_add(1) {
        Some(v) if v != CHOSEN_EPOCH_FALLBACK => v,
        _ => CHOSEN_EPOCH_FALLBACK,
    }
}

impl ClientState {
    fn new(cached_chosen_epoch: Arc<AtomicU64>) -> Self {
        Self {
            addresses: HashMap::new(),
            reported_epochs: HashMap::new(),
            reported_views: HashMap::new(),
            account_states: HashMap::new(),
            keys: BTreeMap::new(),
            cached_epoch_keys: None,
            cached_chosen_epoch,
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
        let chosen = self.choose_epoch(participants);
        if let Some(chosen) = chosen {
            let keep_floor = chosen.saturating_sub(EpochDelta::new(1));
            self.keys.retain(|&epoch, _| epoch >= keep_floor);
        }
        self.cached_epoch_keys = None;
        self.cached_chosen_epoch
            .store(encode_chosen_epoch(chosen), Ordering::Release);
    }

    fn epoch_keys_arc(
        &mut self,
        epoch: Epoch,
        validators: &[Validator],
        min_keys: usize,
    ) -> Option<Arc<Vec<Option<TagKey>>>> {
        if let Some((cached_ep, ref keys)) = self.cached_epoch_keys
            && cached_ep == epoch
        {
            return Some(Arc::clone(keys));
        }
        let epoch_keys = self.keys.get(&epoch)?;
        if epoch_keys.len() < min_keys {
            return None;
        }
        let ordered = Arc::new(
            validators
                .iter()
                .map(|v| epoch_keys.get(&v.index).cloned())
                .collect::<Vec<_>>(),
        );
        self.cached_epoch_keys = Some((epoch, Arc::clone(&ordered)));
        Some(ordered)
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

    // Returns the (f + 1)-th highest lowest-unconsumed account nonce (base) reported across
    // distinct validators. Because at most f validators are Byzantine and honest bases only
    // advance over consumed nonces, this is a true lower bound on the account's contiguous base.
    fn established_nonce(&self, participants: usize) -> Option<u64> {
        let threshold = f_plus_one(participants);
        if self.account_states.len() < threshold {
            return None;
        }
        let mut nonces: Vec<u64> = self.account_states.values().map(|s| s.nonce).collect();
        nonces.sort_unstable_by(|a, b| b.cmp(a));
        Some(nonces[threshold - 1])
    }

    // Returns true once at least f + 1 distinct validators report an AccountState where nonce is
    // consumed (below base or marked in the 64-slot bitmap). Because base only advances over
    // consumed nonces and at most f validators are Byzantine, this holds only after a transfer
    // with that nonce applied on chain.
    fn is_nonce_consumed(&self, participants: usize, nonce: u64) -> bool {
        let threshold = f_plus_one(participants);
        self.account_states
            .values()
            .filter(|state| state.consumed(nonce))
            .count()
            >= threshold
    }

    // Returns the (f + 1)-th highest consensus view pushed across distinct validators.
    // Because at most f validators are Byzantine, this never exceeds the highest view reported
    // by a correct validator.
    fn established_view(&self, participants: usize) -> Option<View> {
        let threshold = f_plus_one(participants);
        if self.reported_views.len() < threshold {
            return None;
        }
        let mut views: Vec<u64> = self.reported_views.values().map(|v| v.get()).collect();
        views.sort_unstable_by(|a, b| b.cmp(a));
        Some(View::new(views[threshold - 1]))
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
    elector: Arc<RoundRobinElector<ConsensusScheme>>,
    binding: Binding,
    tag_bits: u32,
    fanout: usize,
    request_timeout: Duration,
    cached_chosen_epoch: Arc<AtomicU64>,
    state: Arc<Mutex<ClientState>>,
}

impl<E: Clock> Clone for Client<E> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            account: self.account,
            validators: Arc::clone(&self.validators),
            elector: Arc::clone(&self.elector),
            binding: self.binding,
            tag_bits: self.tag_bits,
            fanout: self.fanout,
            request_timeout: self.request_timeout,
            cached_chosen_epoch: Arc::clone(&self.cached_chosen_epoch),
            state: Arc::clone(&self.state),
        }
    }
}

/// Running background task group for a [`Client`].
pub struct Runner<E: Spawner + Clock + Network + CryptoRng, S: Store = ExowareStore> {
    context: ContextCell<E>,
    config: Config,
    validators: Arc<Vec<Validator>>,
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

    /// Creates a user [`Client`] and its background [`Runner`] sharing a pre-validated validator
    /// list across multiple clients without cloning committee public keys per client.
    pub fn with_shared_validators(
        context: E,
        mut config: Config,
        validators: Arc<Vec<Validator>>,
    ) -> (Client<E>, Self) {
        config.validators.clear();
        Self::build(context, config, validators, None)
    }
}

impl<E: Spawner + Clock + Network + CryptoRng, S: Store> Runner<E, S> {
    /// Creates a user [`Client`] and its background [`Runner`] with an optional execution block
    /// store.
    ///
    /// Validator public keys must be in ascending key order so participant indices match the
    /// round-robin leader elector, MAC tag positions, and published block store records.
    ///
    /// # Panics
    ///
    /// Panics if `config.validators` violates committee invariants or `tag_bits` is outside
    /// `1..=256`.
    pub fn with_store(context: E, mut config: Config, store: Option<S>) -> (Client<E>, Self) {
        let validators = Arc::new(std::mem::take(&mut config.validators));
        Self::build(context, config, validators, store)
    }

    fn build(
        context: E,
        config: Config,
        validators: Arc<Vec<Validator>>,
        store: Option<S>,
    ) -> (Client<E>, Self) {
        assert!(
            validators.len() >= 6,
            "N5f1 committee requires at least 6 validators"
        );
        assert!(
            (1..=MAX_TAG_BITS).contains(&config.tag_bits),
            "tag_bits must be in 1..={MAX_TAG_BITS}"
        );
        assert!(config.fanout >= 1, "fanout must be at least 1");
        let mut seen_keys = HashSet::with_capacity(validators.len());
        for (i, v) in validators.iter().enumerate() {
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
                validators.windows(2).all(|w| w[0].key < w[1].key),
                "validators must be sorted by public key when a store is configured"
            );
        }
        let participant_keys: Set<ValidatorKey> = validators
            .iter()
            .map(|v| v.key.clone())
            .collect::<Vec<_>>()
            .try_into()
            .expect("unique validator keys");
        let elector = Arc::new(committee_elector(&participant_keys));
        let account = Account::from_public_key(&config.signer.public_key());
        let cached_chosen_epoch = Arc::new(AtomicU64::new(CHOSEN_EPOCH_NONE));
        let state = Arc::new(Mutex::new(ClientState::new(Arc::clone(
            &cached_chosen_epoch,
        ))));
        let client = Client {
            clock: Arc::new(context.child("client_clock")),
            account,
            validators: Arc::clone(&validators),
            elector,
            binding: config.binding,
            tag_bits: config.tag_bits,
            fanout: config.fanout,
            request_timeout: config.request_timeout,
            cached_chosen_epoch,
            state: Arc::clone(&state),
        };
        let runner = Self {
            context: ContextCell::new(context),
            config,
            validators,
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
        let upgrader = Arc::new(build_upgrader(
            self.config.signer,
            self.config.synchrony_bound,
            self.config.max_handshake_age,
            self.config.handshake_timeout,
        ));
        let participants = self.validators.len();
        let max_msg_size = Request::max_encode_size(participants, self.config.tag_bits)
            .max(Response::MAX_ENCODE_SIZE) as u32;
        let max_transactions = self.config.max_transactions;

        let mut handles = Vec::with_capacity(participants + 1);
        let subscribe_views = self.config.subscribe_views;
        let keepalive_interval = self.config.keepalive_interval.filter(|d| !d.is_zero());
        for val_pos in 0..participants {
            let validators = Arc::clone(&self.validators);
            let upgrader = Arc::clone(&upgrader);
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
                        validators,
                        val_pos,
                        upgrader,
                        max_msg_size,
                        handshake_timeout,
                        write_timeout,
                        reconnect_initial,
                        reconnect_max,
                        subscribe_views,
                        keepalive_interval,
                        state,
                    )
                    .await;
                });
            handles.push(h);
        }

        if let Some(store) = self.store {
            let participant_keys: Set<ValidatorKey> = self
                .validators
                .iter()
                .map(|v| v.key.clone())
                .collect::<Vec<_>>()
                .try_into()
                .expect("unique validator keys");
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
        match self.cached_chosen_epoch.load(Ordering::Acquire) {
            CHOSEN_EPOCH_NONE => None,
            CHOSEN_EPOCH_FALLBACK => self.state.lock().choose_epoch(self.validators.len()),
            encoded => Some(Epoch::new(encoded - 1)),
        }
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

    /// Returns the tag binding mode configured for this client.
    pub const fn binding(&self) -> Binding {
        self.binding
    }

    /// Returns the tag bit length configured for this client.
    pub const fn tag_bits(&self) -> u32 {
        self.tag_bits
    }

    /// Returns the configured upcoming-leader fanout.
    pub const fn fanout(&self) -> usize {
        self.fanout
    }

    /// Returns the latest tip epoch reported by `validator`, if any.
    pub fn reported_epoch(&self, validator: Participant) -> Option<Epoch> {
        self.state.lock().reported_epochs.get(&validator).copied()
    }

    /// Returns the latest consensus view pushed by `validator`, if any.
    pub fn reported_view(&self, validator: Participant) -> Option<View> {
        self.state.lock().reported_views.get(&validator).copied()
    }

    /// Returns the `(f + 1)`-th highest consensus view pushed across distinct validators.
    pub fn established_view(&self) -> Option<View> {
        self.state.lock().established_view(self.validators.len())
    }

    /// Returns the leader elected for `view` under the validators' round-robin elector.
    pub fn leader_for_view(&self, view: View) -> Participant {
        self.elector.elect(Round::new(Epoch::zero(), view), ())
    }

    /// Selects target validators for a submission given the current view estimate.
    ///
    /// With [`Binding::None`], targets the leaders of views `v + 1 ..= v + fanout` when
    /// `current_view` is `Some(v)`, or falls back to `f + 1` validators spread evenly across
    /// the committee when `current_view` is `None`. With [`Binding::Proposer`], tags bind to
    /// one proposer, so this returns a single target (`v + 1` if known, else validator `0`).
    pub fn select_targets(&self, current_view: Option<View>, fanout: usize) -> Vec<Participant> {
        let n = self.validators.len();
        if self.binding == Binding::Proposer {
            return current_view.map_or_else(
                || vec![self.validators[0].index],
                |v| vec![self.leader_for_view(View::new(v.get().saturating_add(1)))],
            );
        }
        current_view.map_or_else(
            || {
                let count = f_plus_one(n);
                (0..count)
                    .map(|i| self.validators[(i * n) / count].index)
                    .collect()
            },
            |v| {
                let count = fanout.clamp(1, n);
                let mut targets = Vec::with_capacity(count);
                for offset in 1..=(count as u64) {
                    let leader = self.leader_for_view(View::new(v.get().saturating_add(offset)));
                    if !targets.contains(&leader) {
                        targets.push(leader);
                    }
                }
                targets
            },
        )
    }

    /// Submits `submission` concurrently over the active sessions to every validator in
    /// `targets`, returning replies in target order.
    pub async fn submit_to_targets(
        &self,
        targets: &[Participant],
        submission: Submission,
    ) -> Vec<(Participant, Result<Result<(), Rejection>, ClientError>)> {
        let futs = targets.iter().map(|&target| {
            let sub = submission.clone();
            async move { (target, self.submit(target, sub).await) }
        });
        join_all(futs).await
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
    #[cfg(test)]
    fn snapshot_tx_wait(&self, tx: &Transaction) -> (bool, bool, bool, u64) {
        let (stopped, applied_tx, dropped, version) =
            self.snapshot_submitted_wait(std::slice::from_ref(tx));
        (stopped, applied_tx.is_some(), dropped, version)
    }

    /// Reads stopped, the first applied transaction among `submitted`, whether the latest
    /// transaction was observed dropped while none applied, and the state version under one lock.
    fn snapshot_submitted_wait(
        &self,
        submitted: &[Transaction],
    ) -> (bool, Option<Transaction>, bool, u64) {
        let n = self.validators.len();
        let st = self.state.lock();
        let applied = submitted
            .iter()
            .copied()
            .find(|tx| st.tracked_txs.get(tx) == Some(&TrackedOutcome::Applied))
            .or_else(|| {
                let latest = submitted.last().copied()?;
                st.is_nonce_consumed(n, latest.nonce).then_some(latest)
            });
        let dropped = applied.is_none()
            && submitted
                .last()
                .is_some_and(|tx| st.tracked_txs.get(tx) == Some(&TrackedOutcome::Dropped));
        (st.stopped, applied, dropped, st.state_version)
    }

    /// Returns whichever transaction in `submitted` is confirmed applied, if any.
    fn any_applied(&self, submitted: &[Transaction]) -> Option<Transaction> {
        self.snapshot_submitted_wait(submitted).1
    }

    /// Builds a [`Submission`] for `transaction` targeted at `proposer`.
    ///
    /// Returns `None` unless the client holds keys for `transaction.epoch` from at least
    /// `4f + 1` validators. Validators without a key receive a zero tag.
    fn build_tags_with_digest(
        &self,
        epoch_keys: &[Option<TagKey>],
        epoch: Epoch,
        proposer: Participant,
        digest: &Sha256Digest,
    ) -> Tags {
        let binding = self.binding;
        let tag_bits = self.tag_bits;
        Tags::from_tags(
            tag_bits,
            epoch_keys.iter().map(|maybe_key| {
                maybe_key.as_ref().map_or_else(Tag::zero, |key| {
                    key.tag(binding, epoch, proposer, digest, tag_bits)
                })
            }),
        )
    }

    pub fn build_submission(
        &self,
        transaction: Transaction,
        proposer: Participant,
    ) -> Option<Submission> {
        let min_keys = four_f_plus_one(self.validators.len());
        let epoch_keys =
            self.state
                .lock()
                .epoch_keys_arc(transaction.epoch, &self.validators, min_keys)?;
        let digest = transaction.digest();
        let tags = self.build_tags_with_digest(&epoch_keys, transaction.epoch, proposer, &digest);
        Some(Submission { transaction, tags })
    }

    /// Enqueues `submission` onto `proposer`'s active session without waiting for the reply.
    ///
    /// Returning `Err` guarantees the frame was never queued onto the connection. Once `Ok` is
    /// returned, the connection writer sends the frame even if the returned receiver is dropped,
    /// unless the connection drops or reaches the in-flight submit cap.
    pub fn enqueue_submit(
        &self,
        proposer: Participant,
        submission: Submission,
    ) -> Result<SubmitReplyReceiver, ClientError> {
        let tx = submission.transaction;
        let digest = tx.digest();
        let encoded: Bytes = Request::Submit(submission).encode();
        let conn = {
            let mut st = self.state.lock();
            let conn = st.active_conns.get(&proposer).cloned().ok_or_else(|| {
                if self.validators.iter().any(|v| v.index == proposer) {
                    ClientError::Disconnected(proposer)
                } else {
                    ClientError::UnknownValidator(proposer)
                }
            })?;
            st.track_submission(tx);
            conn
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if conn
            .send(ConnCmd::Submit {
                digest,
                encoded,
                reply: reply_tx,
            })
            .is_err()
        {
            return Err(ClientError::Disconnected(proposer));
        }
        Ok(reply_rx)
    }

    /// Submits `submission` over `proposer`'s active session and awaits its `Submitted` reply.
    pub async fn submit(
        &self,
        proposer: Participant,
        submission: Submission,
    ) -> Result<Result<(), Rejection>, ClientError> {
        let reply_rx = self.enqueue_submit(proposer, submission)?;
        select! {
            res = reply_rx => res.unwrap_or(Err(ClientError::Disconnected(proposer))),
            _ = self.clock.sleep(self.request_timeout) => Err(ClientError::Timeout(proposer)),
        }
    }

    /// Enqueues `1..=MAX_SUBMIT_BATCH` submissions onto `proposer`'s active session in one
    /// wire frame (`Request::Submit` for a single item, `Request::SubmitBatch` for multiple).
    ///
    /// # Panics
    ///
    /// Panics if `submissions` is empty or exceeds [`MAX_SUBMIT_BATCH`].
    pub fn enqueue_submit_batch(
        &self,
        proposer: Participant,
        mut submissions: Vec<Submission>,
    ) -> Result<Vec<SubmitReplyReceiver>, ClientError> {
        assert!(
            (1..=MAX_SUBMIT_BATCH).contains(&submissions.len()),
            "submit batch length must be in 1..={MAX_SUBMIT_BATCH}"
        );
        if submissions.len() == 1 {
            return Ok(vec![self.enqueue_submit(proposer, submissions.remove(0))?]);
        }
        let txs: Vec<Transaction> = submissions.iter().map(|s| s.transaction).collect();
        let digests: Vec<Sha256Digest> = txs.iter().map(|tx| tx.digest()).collect();
        let encoded: Bytes = Request::SubmitBatch(submissions).encode();
        let conn = {
            let mut st = self.state.lock();
            let conn = st.active_conns.get(&proposer).cloned().ok_or_else(|| {
                if self.validators.iter().any(|v| v.index == proposer) {
                    ClientError::Disconnected(proposer)
                } else {
                    ClientError::UnknownValidator(proposer)
                }
            })?;
            for tx in txs {
                st.track_submission(tx);
            }
            conn
        };
        let mut cmd_items = Vec::with_capacity(digests.len());
        let mut receivers = Vec::with_capacity(digests.len());
        for digest in digests {
            let (reply_tx, reply_rx) = oneshot::channel();
            cmd_items.push((digest, reply_tx));
            receivers.push(reply_rx);
        }
        if conn
            .send(ConnCmd::SubmitBatch {
                items: cmd_items,
                encoded,
            })
            .is_err()
        {
            return Err(ClientError::Disconnected(proposer));
        }
        Ok(receivers)
    }

    /// Submits `1..=MAX_SUBMIT_BATCH` submissions over `proposer`'s active session in one
    /// frame and awaits all per-submission replies under `request_timeout`.
    ///
    /// # Panics
    ///
    /// Panics if `submissions` is empty or exceeds [`MAX_SUBMIT_BATCH`].
    pub async fn submit_batch(
        &self,
        proposer: Participant,
        submissions: Vec<Submission>,
    ) -> Result<Vec<Result<(), Rejection>>, ClientError> {
        let receivers = self.enqueue_submit_batch(proposer, submissions)?;
        let deadline = add_deadline_saturating(self.clock.current(), self.request_timeout);
        let mut results = Vec::with_capacity(receivers.len());
        for rx in receivers {
            let res = select! {
                res = rx => res.unwrap_or(Err(ClientError::Disconnected(proposer))),
                _ = self.clock.sleep_until(deadline) => Err(ClientError::Timeout(proposer)),
            }?;
            results.push(res);
        }
        Ok(results)
    }

    /// Submits `(to, nonce, amount)` transfers in batches of up to [`MAX_SUBMIT_BATCH`] per
    /// frame and waits until every transfer is confirmed applied.
    pub async fn submit_batch_until_applied(
        &self,
        transfers: &[(Account, u64, u64)],
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Vec<Transaction>, ClientError> {
        self.submit_batch_until_applied_inner(None, transfers, resubmit_timeout, deadline)
            .await
    }

    /// Like [`Self::submit_batch_until_applied`], starting with `start_proposer` and rotating by
    /// one validator per resubmit.
    pub async fn submit_batch_until_applied_from(
        &self,
        start_proposer: usize,
        transfers: &[(Account, u64, u64)],
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Vec<Transaction>, ClientError> {
        self.submit_batch_until_applied_inner(
            Some(start_proposer),
            transfers,
            resubmit_timeout,
            deadline,
        )
        .await
    }

    async fn submit_batch_until_applied_inner(
        &self,
        pinned_start: Option<usize>,
        transfers: &[(Account, u64, u64)],
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Vec<Transaction>, ClientError> {
        if transfers.is_empty() {
            return Ok(Vec::new());
        }
        let overall_deadline = add_deadline_saturating(self.clock.current(), deadline);
        let mut all_applied = Vec::with_capacity(transfers.len());
        for chunk in transfers.chunks(MAX_SUBMIT_BATCH) {
            if chunk.len() == 1 {
                let (to, nonce, amount) = chunk[0];
                let remaining = overall_deadline
                    .duration_since(self.clock.current())
                    .unwrap_or(Duration::ZERO);
                let tx = self
                    .submit_until_applied_inner(
                        pinned_start,
                        to,
                        nonce,
                        amount,
                        resubmit_timeout,
                        remaining,
                    )
                    .await?;
                all_applied.push(tx);
                continue;
            }
            let chunk_applied = self
                .submit_chunk_until_applied(pinned_start, chunk, resubmit_timeout, overall_deadline)
                .await?;
            all_applied.extend(chunk_applied);
        }
        Ok(all_applied)
    }

    async fn submit_chunk_until_applied(
        &self,
        pinned_start: Option<usize>,
        chunk: &[(Account, u64, u64)],
        resubmit_timeout: Duration,
        overall_deadline: SystemTime,
    ) -> Result<Vec<Transaction>, ClientError> {
        let n = self.validators.len();
        let mut confirmed: Vec<Option<Transaction>> = vec![None; chunk.len()];
        let mut submitted: Vec<Vec<Transaction>> = vec![Vec::new(); chunk.len()];
        let mut current: Vec<Option<Transaction>> = vec![None; chunk.len()];
        let mut cursor = pinned_start.unwrap_or(0);
        let mut view_shift = 0usize;
        let mut last_target_view: Option<View> = None;

        let not_confirmed = |submitted: &[Vec<Transaction>], confirmed: &[Option<Transaction>]| {
            let idx = confirmed.iter().position(Option::is_none).unwrap_or(0);
            let (to, nonce, amount) = chunk[idx];
            let transaction = submitted[idx].last().copied().unwrap_or(Transaction {
                account: self.account,
                epoch: Epoch::zero(),
                nonce,
                to,
                amount,
            });
            let observed_dropped = submitted[idx]
                .last()
                .is_some_and(|tx| self.is_dropped_observed(tx));
            ClientError::NotConfirmed {
                transaction,
                observed_dropped,
                observed_nonce: self.established_nonce(),
            }
        };

        let refresh_confirmed = |confirmed: &mut [Option<Transaction>],
                                 submitted: &[Vec<Transaction>]|
         -> (bool, bool, u64) {
            let mut stopped = false;
            let mut seen_version = 0u64;
            let mut all_done = true;
            for i in 0..chunk.len() {
                if confirmed[i].is_some() {
                    continue;
                }
                let (st, applied, _dropped, ver) = self.snapshot_submitted_wait(&submitted[i]);
                stopped |= st;
                seen_version = ver;
                if let Some(tx) = applied {
                    confirmed[i] = Some(tx);
                } else {
                    all_done = false;
                }
            }
            (stopped, all_done, seen_version)
        };

        loop {
            let (stopped, all_done, _) = refresh_confirmed(&mut confirmed, &submitted);
            if stopped {
                return Err(ClientError::Stopped);
            }
            if all_done {
                return Ok(confirmed.into_iter().map(Option::unwrap).collect());
            }
            if self.clock.current() >= overall_deadline {
                self.fetch_fresh_accounts(Some(overall_deadline)).await;
                let (stopped, all_done, _) = refresh_confirmed(&mut confirmed, &submitted);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if all_done {
                    return Ok(confirmed.into_iter().map(Option::unwrap).collect());
                }
                return Err(not_confirmed(&submitted, &confirmed));
            }

            // Pick one active epoch for any unconfirmed transfer needing tagging.
            let needs_epoch = confirmed
                .iter()
                .enumerate()
                .any(|(i, c)| c.is_none() && current[i].is_none());
            if needs_epoch {
                let epoch = loop {
                    let (chosen, seen_version) = {
                        let st = self.state.lock();
                        (st.choose_epoch(n), st.state_version)
                    };
                    if let Some(e) = chosen {
                        break e;
                    }
                    if self.clock.current() >= overall_deadline {
                        return Err(not_confirmed(&submitted, &confirmed));
                    }
                    select! {
                        _ = self.clock.sleep_until(overall_deadline) => {
                            let (_, all_done, _) = refresh_confirmed(&mut confirmed, &submitted);
                            if all_done {
                                return Ok(confirmed.into_iter().map(Option::unwrap).collect());
                            }
                            return Err(not_confirmed(&submitted, &confirmed));
                        },
                        _ = self.wait_for_state_change_since(seen_version) => {},
                    }
                };
                for i in 0..chunk.len() {
                    if confirmed[i].is_some() || current[i].is_some() {
                        continue;
                    }
                    let (to, nonce, amount) = chunk[i];
                    let tx = Transaction {
                        account: self.account,
                        epoch,
                        nonce,
                        to,
                        amount,
                    };
                    if !submitted[i].contains(&tx) {
                        self.state.lock().reset_stale_dropped(&tx);
                        submitted[i].push(tx);
                    }
                    current[i] = Some(tx);
                }
            }

            let targets: Vec<Participant> = if pinned_start.is_some() {
                vec![self.validators[cursor % n].index]
            } else {
                let live_view = self.established_view().filter(|&v| v > View::zero());
                live_view.map_or_else(
                    || {
                        if self.binding == Binding::Proposer {
                            vec![self.validators[cursor % n].index]
                        } else {
                            self.select_targets(None, self.fanout)
                                .into_iter()
                                .map(|p| {
                                    let shifted = (p.get() as usize + cursor) % n;
                                    self.validators[shifted].index
                                })
                                .collect()
                        }
                    },
                    |v| {
                        if last_target_view.is_some_and(|prev| v > prev) {
                            view_shift = 0;
                        }
                        last_target_view = Some(v);
                        let base = View::new(v.get().saturating_add(view_shift as u64));
                        self.select_targets(Some(base), self.fanout)
                    },
                )
            };
            let proposer = targets[0];
            let mut subs = Vec::new();
            let mut missing_keys = false;
            for i in 0..chunk.len() {
                if confirmed[i].is_some() {
                    continue;
                }
                let tx = current[i].expect("unconfirmed slot has current tx");
                let Some(sub) = self.build_submission(tx, proposer) else {
                    current[i] = None;
                    missing_keys = true;
                    continue;
                };
                subs.push(sub);
            }
            if missing_keys || subs.is_empty() {
                continue;
            }

            let attempt_start = self.clock.current();
            let attempt_deadline = if resubmit_timeout.is_zero() {
                overall_deadline
            } else {
                add_deadline_saturating(attempt_start, resubmit_timeout).min(overall_deadline)
            };
            for &target in &targets {
                let _ = self.enqueue_submit_batch(target, subs.clone());
            }

            loop {
                let (stopped, all_done, seen_version) =
                    refresh_confirmed(&mut confirmed, &submitted);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if all_done {
                    return Ok(confirmed.into_iter().map(Option::unwrap).collect());
                }
                select! {
                    _ = self.clock.sleep_until(attempt_deadline) => {
                        self.fetch_fresh_accounts(Some(overall_deadline)).await;
                        let (stopped, all_done, _) = refresh_confirmed(&mut confirmed, &submitted);
                        if stopped {
                            return Err(ClientError::Stopped);
                        }
                        if all_done {
                            return Ok(confirmed.into_iter().map(Option::unwrap).collect());
                        }
                        if self.clock.current() >= overall_deadline {
                            return Err(not_confirmed(&submitted, &confirmed));
                        }
                        let step = if self.binding == Binding::Proposer || pinned_start.is_some() {
                            1
                        } else {
                            self.fanout.clamp(1, n)
                        };
                        cursor = cursor.wrapping_add(1);
                        view_shift = view_shift.wrapping_add(step);
                        for slot in &mut current {
                            if let Some(tx) = *slot
                                && self.is_epoch_expired(tx.epoch)
                            {
                                *slot = None;
                            }
                        }
                        break;
                    },
                    _ = self.wait_for_state_change_since(seen_version) => {},
                }
            }
        }
    }

    /// Returns `true` once the client's chosen epoch is at least two epochs past `epoch`.
    fn is_epoch_expired(&self, epoch: Epoch) -> bool {
        self.choose_epoch()
            .is_some_and(|e| e.get() >= epoch.get().saturating_add(2))
    }

    /// Returns the `(f + 1)`-th highest lowest-unconsumed account nonce (`base`) reported across
    /// distinct validators.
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
    /// returns the established `(f + 1)`-th highest lowest-unconsumed nonce (`base`), or `None`
    /// if fewer than `f + 1` validators have reported account state.
    pub async fn query_account(&self) -> Option<u64> {
        self.fetch_fresh_accounts(None).await;
        self.established_nonce()
    }

    /// Returns true if at least `f + 1` distinct cached validator states report
    /// `consumed(nonce)`.
    #[cfg(test)]
    pub(crate) fn is_nonce_consumed(&self, nonce: u64) -> bool {
        self.state
            .lock()
            .is_nonce_consumed(self.validators.len(), nonce)
    }

    /// Positive rule: applied iff an accepted block marked `tx` Applied or `f + 1` distinct
    /// validators reported an account state with `consumed(tx.nonce)`.
    #[cfg(test)]
    pub(crate) fn is_applied(&self, tx: &Transaction) -> bool {
        let n = self.validators.len();
        let st = self.state.lock();
        if st.tracked_txs.get(tx) == Some(&TrackedOutcome::Applied) {
            return true;
        }
        st.is_nonce_consumed(n, tx.nonce)
    }

    /// Returns whether an accepted block marked `tx` Dropped (without Applied).
    fn is_dropped_observed(&self, tx: &Transaction) -> bool {
        self.state.lock().tracked_txs.get(tx) == Some(&TrackedOutcome::Dropped)
    }

    /// Polls account state a bounded number of times after an accepted block reports the latest
    /// transaction as Dropped so execution lag or a missed stream frame can still confirm through
    /// the nonce rule or an earlier re-tagged copy, then stops early with
    /// [`ClientError::NotConfirmed`].
    async fn poll_after_dropped(
        &self,
        submitted: &[Transaction],
        overall_deadline: SystemTime,
    ) -> Result<Transaction, ClientError> {
        for poll in 0..DROPPED_ACCOUNT_POLLS {
            let (stopped, applied, _, _) = self.snapshot_submitted_wait(submitted);
            if stopped {
                return Err(ClientError::Stopped);
            }
            if let Some(tx) = applied {
                return Ok(tx);
            }
            if self.clock.current() >= overall_deadline {
                break;
            }
            self.fetch_fresh_accounts(Some(overall_deadline)).await;
            if let Some(tx) = self.any_applied(submitted) {
                return Ok(tx);
            }
            if poll + 1 == DROPPED_ACCOUNT_POLLS || self.clock.current() >= overall_deadline {
                break;
            }
            let next_poll = add_deadline_saturating(self.clock.current(), DROPPED_POLL_INTERVAL)
                .min(overall_deadline);
            loop {
                let (stopped, applied, _, seen_version) = self.snapshot_submitted_wait(submitted);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if let Some(tx) = applied {
                    return Ok(tx);
                }
                select! {
                    _ = self.clock.sleep_until(next_poll) => break,
                    _ = self.wait_for_state_change_since(seen_version) => {},
                }
            }
        }
        let (stopped, applied, _, _) = self.snapshot_submitted_wait(submitted);
        if stopped {
            return Err(ClientError::Stopped);
        }
        if let Some(tx) = applied {
            return Ok(tx);
        }
        Err(ClientError::NotConfirmed {
            transaction: *submitted
                .last()
                .expect("poll_after_dropped requires a transaction"),
            observed_dropped: true,
            observed_nonce: self.established_nonce(),
        })
    }

    /// Submits a transfer to the next `fanout` upcoming leaders (derived from the streamed
    /// consensus view estimate, or `f + 1` evenly spaced validators before a view is known)
    /// and retries on `resubmit_timeout` until the positive rule fires (an accepted block marks
    /// the transaction Applied or `f + 1` distinct validators report an account state with
    /// `consumed(nonce)`), stopping early after an accepted block reports Dropped and bounded
    /// account polls do not confirm application, or when `deadline` passes.
    ///
    /// Precondition: the user issues at most one distinct transfer per account nonce and keeps
    /// pipelined nonces at most 64 beyond the lowest unconfirmed nonce (nonces beyond
    /// `base + 64` settle Dropped without changing account state).
    pub async fn submit_until_applied(
        &self,
        to: Account,
        nonce: u64,
        amount: u64,
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Transaction, ClientError> {
        self.submit_until_applied_inner(None, to, nonce, amount, resubmit_timeout, deadline)
            .await
    }

    /// Submits a transfer starting from proposer index `start_proposer` and rotating across
    /// single validators on admission rejection or `resubmit_timeout` until the positive rule
    /// confirms application, an accepted Dropped plus bounded account polls stop early, or
    /// `deadline` passes.
    ///
    /// Precondition: the user issues at most one distinct transfer per account nonce and keeps
    /// pipelined nonces at most 64 beyond the lowest unconfirmed nonce.
    pub async fn submit_until_applied_from(
        &self,
        start_proposer: usize,
        to: Account,
        nonce: u64,
        amount: u64,
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Transaction, ClientError> {
        self.submit_until_applied_inner(
            Some(start_proposer),
            to,
            nonce,
            amount,
            resubmit_timeout,
            deadline,
        )
        .await
    }

    async fn submit_until_applied_inner(
        &self,
        pinned_start: Option<usize>,
        to: Account,
        nonce: u64,
        amount: u64,
        resubmit_timeout: Duration,
        deadline: Duration,
    ) -> Result<Transaction, ClientError> {
        let n = self.validators.len();
        let mut cursor = pinned_start.unwrap_or(0) % n;
        let mut last_target_view: Option<View> = None;
        let mut view_shift: usize = 0;
        let mut current: Option<Transaction> = None;
        let mut submitted: Vec<Transaction> = Vec::new();
        let start_time = self.clock.current();
        let overall_deadline = add_deadline_saturating(start_time, deadline);

        let not_confirmed = |submitted: &[Transaction]| {
            let (transaction, observed_dropped) = submitted.last().copied().map_or_else(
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
                |tx| (tx, submitted.iter().any(|t| self.is_dropped_observed(t))),
            );
            ClientError::NotConfirmed {
                transaction,
                observed_dropped,
                observed_nonce: self.established_nonce(),
            }
        };

        // Retry rule: every iteration that ends without an admission waits until at least
        // RETRY_FLOOR past attempt_start (capped by overall_deadline), or awaits a state change
        // when no open epoch has 4f + 1 keys.
        loop {
            let (stopped, applied, dropped, _) = self.snapshot_submitted_wait(&submitted);
            if stopped {
                return Err(ClientError::Stopped);
            }
            if let Some(tx) = applied {
                return Ok(tx);
            }
            if dropped {
                return self.poll_after_dropped(&submitted, overall_deadline).await;
            }
            if self.clock.current() >= overall_deadline {
                return Err(not_confirmed(&submitted));
            }
            let tx = match current {
                Some(tx) => tx,
                None => {
                    let epoch = loop {
                        let (stopped, applied, dropped, _) =
                            self.snapshot_submitted_wait(&submitted);
                        if stopped {
                            return Err(ClientError::Stopped);
                        }
                        if let Some(tx) = applied {
                            return Ok(tx);
                        }
                        if dropped {
                            return self.poll_after_dropped(&submitted, overall_deadline).await;
                        }
                        let (chosen, seen_version) = {
                            let st = self.state.lock();
                            (st.choose_epoch(n), st.state_version)
                        };
                        if let Some(e) = chosen {
                            break e;
                        }
                        if self.clock.current() >= overall_deadline {
                            return Err(not_confirmed(&submitted));
                        }
                        select! {
                            _ = self.clock.sleep_until(overall_deadline) => {
                                if let Some(tx) = self.any_applied(&submitted) {
                                    return Ok(tx);
                                }
                                return Err(not_confirmed(&submitted));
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
                    if !submitted.contains(&tx) {
                        self.state.lock().reset_stale_dropped(&tx);
                        submitted.push(tx);
                    }
                    current = Some(tx);
                    tx
                }
            };

            let targets: Vec<Participant> = if pinned_start.is_some() {
                vec![self.validators[cursor % n].index]
            } else {
                let live_view = self.established_view().filter(|&v| v > View::zero());
                live_view.map_or_else(
                    || {
                        if self.binding == Binding::Proposer {
                            vec![self.validators[cursor % n].index]
                        } else {
                            // Rotate by one validator per retry so every validator is reached
                            // within n retries regardless of committee size or fanout.
                            self.select_targets(None, self.fanout)
                                .into_iter()
                                .map(|p| {
                                    let shifted = (p.get() as usize + cursor) % n;
                                    self.validators[shifted].index
                                })
                                .collect()
                        }
                    },
                    |v| {
                        if last_target_view.is_some_and(|prev| v > prev) {
                            view_shift = 0;
                        }
                        last_target_view = Some(v);
                        let base = View::new(v.get().saturating_add(view_shift as u64));
                        self.select_targets(Some(base), self.fanout)
                    },
                )
            };
            let proposer = targets[0];
            let Some(submission) = self.build_submission(tx, proposer) else {
                // This epoch lost its 4f + 1 keys. Clear current so the next iteration
                // immediately selects another usable epoch or waits on state_version if none
                // is ready.
                current = None;
                continue;
            };

            // Compute attempt_deadline once from attempt_start and share it across the reply
            // wait, the last-attempt check, and the confirmation wait. Queue onto every connected
            // target before awaiting replies so dropping receivers never cancels any send.
            let attempt_start = self.clock.current();
            let attempt_deadline = if resubmit_timeout.is_zero() {
                overall_deadline
            } else {
                add_deadline_saturating(attempt_start, resubmit_timeout).min(overall_deadline)
            };
            let reply_deadline =
                add_deadline_saturating(attempt_start, self.request_timeout).min(attempt_deadline);
            let retry_floor =
                add_deadline_saturating(attempt_start, RETRY_FLOOR).min(overall_deadline);
            let mut pending_replies = FuturesUnordered::new();
            let mut fatal_err: Option<ClientError> = None;
            for &target in &targets {
                match self.enqueue_submit(target, submission.clone()) {
                    Ok(reply_rx) => {
                        pending_replies.push(async move {
                            reply_rx
                                .await
                                .unwrap_or(Err(ClientError::Disconnected(target)))
                        });
                    }
                    Err(
                        err @ (ClientError::UnknownValidator(_)
                        | ClientError::Stopped
                        | ClientError::NotConfirmed { .. }),
                    ) => {
                        fatal_err.get_or_insert(err);
                    }
                    Err(ClientError::Disconnected(_) | ClientError::Timeout(_)) => {}
                }
            }
            let mut admitted = false;
            let mut any_epoch_not_open = false;
            while !admitted && !pending_replies.is_empty() {
                let (stopped, applied, dropped, seen_version) =
                    self.snapshot_submitted_wait(&submitted);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if let Some(tx) = applied {
                    return Ok(tx);
                }
                if dropped {
                    drop(pending_replies);
                    return self.poll_after_dropped(&submitted, overall_deadline).await;
                }
                if self.clock.current() >= reply_deadline {
                    break;
                }
                select! {
                    _ = self.clock.sleep_until(reply_deadline) => break,
                    _ = self.wait_for_state_change_since(seen_version) => {},
                    res = pending_replies.next() => {
                        let Some(reply) = res else { break; };
                        match reply {
                            Ok(Ok(())) => admitted = true,
                            Ok(Err(Rejection::EpochNotOpen)) => any_epoch_not_open = true,
                            Ok(Err(_))
                            | Err(ClientError::Disconnected(_) | ClientError::Timeout(_)) => {}
                            Err(
                                err @ (ClientError::UnknownValidator(_)
                                | ClientError::Stopped
                                | ClientError::NotConfirmed { .. }),
                            ) => {
                                fatal_err.get_or_insert(err);
                            }
                        }
                    },
                }
            }
            drop(pending_replies);

            if !admitted {
                let (stopped, applied, dropped, _) = self.snapshot_submitted_wait(&submitted);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if let Some(tx) = applied {
                    return Ok(tx);
                }
                if dropped {
                    return self.poll_after_dropped(&submitted, overall_deadline).await;
                }
                if let Some(err) = fatal_err {
                    return Err(err);
                }
                let step = if self.binding == Binding::Proposer || pinned_start.is_some() {
                    1
                } else {
                    self.fanout.clamp(1, n)
                };
                cursor = cursor.wrapping_add(1);
                view_shift = view_shift.wrapping_add(step);
                if (any_epoch_not_open && self.choose_epoch() != Some(tx.epoch))
                    || self.is_epoch_expired(tx.epoch)
                {
                    current = None;
                }
                while self.clock.current() < retry_floor {
                    let (stopped, applied, dropped, seen_version) =
                        self.snapshot_submitted_wait(&submitted);
                    if stopped {
                        return Err(ClientError::Stopped);
                    }
                    if let Some(tx) = applied {
                        return Ok(tx);
                    }
                    if dropped {
                        return self.poll_after_dropped(&submitted, overall_deadline).await;
                    }
                    select! {
                        _ = self.clock.sleep_until(retry_floor) => break,
                        _ = self.wait_for_state_change_since(seen_version) => {},
                    }
                }
                continue;
            }

            let (stopped, applied, dropped, _) = self.snapshot_submitted_wait(&submitted);
            if stopped {
                return Err(ClientError::Stopped);
            }
            if let Some(tx) = applied {
                return Ok(tx);
            }
            if dropped {
                return self.poll_after_dropped(&submitted, overall_deadline).await;
            }

            let now = self.clock.current();
            let Some(time_left) = overall_deadline
                .duration_since(now)
                .ok()
                .filter(|d| !d.is_zero())
            else {
                if let Some(tx) = self.any_applied(&submitted) {
                    return Ok(tx);
                }
                return Err(not_confirmed(&submitted));
            };

            if attempt_deadline >= overall_deadline {
                // Last attempt reserves time for one final account refresh before overall_deadline,
                // checks the positive rule, waits until overall_deadline, and never resubmits.
                let reserve = self.request_timeout.min(time_left / 2);
                let refresh_at = overall_deadline.checked_sub(reserve).unwrap_or(now);
                loop {
                    let (stopped, applied, dropped, seen_version) =
                        self.snapshot_submitted_wait(&submitted);
                    if stopped {
                        return Err(ClientError::Stopped);
                    }
                    if let Some(tx) = applied {
                        return Ok(tx);
                    }
                    if dropped {
                        return self.poll_after_dropped(&submitted, overall_deadline).await;
                    }
                    select! {
                        _ = self.clock.sleep_until(refresh_at) => break,
                        _ = self.wait_for_state_change_since(seen_version) => {},
                    }
                }
                self.fetch_fresh_accounts(Some(overall_deadline)).await;
                loop {
                    let (stopped, applied, dropped, seen_version) =
                        self.snapshot_submitted_wait(&submitted);
                    if stopped {
                        return Err(ClientError::Stopped);
                    }
                    if let Some(tx) = applied {
                        return Ok(tx);
                    }
                    if dropped {
                        return self.poll_after_dropped(&submitted, overall_deadline).await;
                    }
                    if self.clock.current() >= overall_deadline {
                        break;
                    }
                    select! {
                        _ = self.clock.sleep_until(overall_deadline) => break,
                        _ = self.wait_for_state_change_since(seen_version) => {},
                    }
                }
                let (stopped, applied, _, _) = self.snapshot_submitted_wait(&submitted);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if let Some(tx) = applied {
                    return Ok(tx);
                }
                return Err(not_confirmed(&submitted));
            }
            loop {
                let (stopped, applied, dropped, seen_version) =
                    self.snapshot_submitted_wait(&submitted);
                if stopped {
                    return Err(ClientError::Stopped);
                }
                if let Some(tx) = applied {
                    return Ok(tx);
                }
                if dropped {
                    return self.poll_after_dropped(&submitted, overall_deadline).await;
                }
                select! {
                    _ = self.clock.sleep_until(attempt_deadline) => {
                        self.fetch_fresh_accounts(Some(overall_deadline)).await;
                        let (stopped, applied, dropped, _) =
                            self.snapshot_submitted_wait(&submitted);
                        if stopped {
                            return Err(ClientError::Stopped);
                        }
                        if let Some(tx) = applied {
                            return Ok(tx);
                        }
                        if dropped {
                            return self.poll_after_dropped(&submitted, overall_deadline).await;
                        }
                        if self.clock.current() >= overall_deadline {
                            return Err(not_confirmed(&submitted));
                        }
                        let step = if self.binding == Binding::Proposer || pinned_start.is_some() {
                            1
                        } else {
                            self.fanout.clamp(1, n)
                        };
                        cursor = cursor.wrapping_add(1);
                        view_shift = view_shift.wrapping_add(step);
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
/// Picks a jittered keepalive delay in `[interval / 2, interval]` so sessions spread out.
fn jittered_keepalive(rng: &mut impl Rng, interval: Duration) -> Duration {
    let half = interval / 2;
    let span = interval.saturating_sub(half).as_nanos();
    if span == 0 {
        return interval;
    }
    let span_u64 = u64::try_from(span).unwrap_or(u64::MAX);
    let offset = if span_u64 == u64::MAX {
        rng.next_u64()
    } else {
        rng.next_u64() % (span_u64 + 1)
    };
    half.saturating_add(Duration::from_nanos(offset))
}

fn sleep_until_opt<C: Clock>(
    clock: &C,
    deadline: Option<SystemTime>,
) -> impl Future<Output = ()> + Send + 'static {
    deadline.map_or_else(
        || futures::future::Either::Right(std::future::pending()),
        |deadline| futures::future::Either::Left(clock.sleep_until(deadline)),
    )
}

type SubmitReply = oneshot::Sender<Result<Result<(), Rejection>, ClientError>>;

#[derive(Default)]
struct PendingSubmits {
    queues: HashMap<Sha256Digest, VecDeque<SubmitReply>>,
    total: usize,
}

impl PendingSubmits {
    fn try_push(&mut self, digest: Sha256Digest, reply: SubmitReply) -> Result<(), SubmitReply> {
        if self.total >= MAX_INFLIGHT_SUBMIT {
            return Err(reply);
        }
        self.queues.entry(digest).or_default().push_back(reply);
        self.total += 1;
        Ok(())
    }

    fn try_push_batch(
        &mut self,
        items: Vec<(Sha256Digest, SubmitReply)>,
    ) -> Result<(), Vec<(Sha256Digest, SubmitReply)>> {
        if self.total.saturating_add(items.len()) > MAX_INFLIGHT_SUBMIT {
            return Err(items);
        }
        for (digest, reply) in items {
            self.queues.entry(digest).or_default().push_back(reply);
            self.total += 1;
        }
        Ok(())
    }

    fn pop(&mut self, digest: &Sha256Digest) -> Option<SubmitReply> {
        let queue = self.queues.get_mut(digest)?;
        let waiter = queue.pop_front()?;
        self.total -= 1;
        if queue.is_empty() {
            self.queues.remove(digest);
        }
        Some(waiter)
    }

    fn drain_disconnect(&mut self, val_idx: Participant) {
        self.total = 0;
        for (_, mut queue) in self.queues.drain() {
            while let Some(waiter) = queue.pop_front() {
                waiter.send_lossy(Err(ClientError::Disconnected(val_idx)));
            }
        }
    }
}

/// Sends a frame with `write_timeout`, polling `sender.send` once before registering a timer
/// so non-blocking writes avoid touching the runtime timer wheel.
async fn send_with_timeout<C: Clock, S: commonware_stream::Sender>(
    clock: &C,
    sender: &mut S,
    buf: impl Into<commonware_runtime::IoBuf>,
    write_timeout: Duration,
) -> bool {
    let mut send_fut = std::pin::pin!(sender.send(buf.into()));
    if let Some(res) = std::future::poll_fn(|cx| match send_fut.as_mut().poll(cx) {
        std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
    })
    .await
    {
        return res.is_ok();
    }
    select! {
        res = &mut send_fut => res.is_ok(),
        _ = clock.sleep(write_timeout) => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_validator_connection<E: Spawner + Clock + Network + CryptoRng>(
    context: E,
    validators: Arc<Vec<Validator>>,
    val_pos: usize,
    upgrader: Arc<SessionUpgrader>,
    max_msg_size: u32,
    handshake_timeout: Duration,
    write_timeout: Duration,
    reconnect_initial: Duration,
    reconnect_max: Duration,
    subscribe_views: bool,
    keepalive_interval: Option<Duration>,
    state: Arc<Mutex<ClientState>>,
) {
    let participants = validators.len();
    let val_idx = validators[val_pos].index;
    let default_address = validators[val_pos].address;
    let mut backoff = reconnect_initial;
    loop {
        let address = state
            .lock()
            .addresses
            .get(&val_idx)
            .copied()
            .unwrap_or(default_address);

        // Bound dial plus SAKE/CUPS handshake under a single handshake_timeout deadline.
        // Box the handshake future so steady-state connection tasks do not retain ML-DSA/ML-KEM
        // handshake state in their generator frames.
        let hs_deadline = add_deadline_saturating(context.current(), handshake_timeout);
        let dial_fut = Box::pin(async {
            let (sink, stream) = context.dial(address).await.ok()?;
            (*upgrader)
                .clone()
                .dial(
                    context.child("handshake"),
                    SESSION_NAMESPACE,
                    max_msg_size,
                    validators[val_pos].key.clone(),
                    session_suite(),
                    stream,
                    sink,
                )
                .await
                .ok()
        });
        let upgraded = select! {
            _ = context.sleep_until(hs_deadline) => None,
            res = dial_fut => res,
        };
        let Some((mut sender, mut receiver)) = upgraded else {
            debug!(index = %val_idx, "client dial or handshake failed");
            context.sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(reconnect_max);
            continue;
        };

        backoff = reconnect_initial;
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        {
            let mut st = state.lock();
            st.active_conns.insert(val_idx, cmd_tx);
            st.notify_state();
        }

        // Split reader and writer tasks so CUPS receiver and sender are never canceled mid-I/O.
        // Online requests live in a 2-slot queue polled AFTER ConnCmd so inbound Epoch frames
        // can never grow memory or starve Submit/Account/Reconnect commands.
        let pending: Arc<Mutex<PendingSubmits>> = Arc::new(Mutex::new(PendingSubmits::default()));
        let pending_account: Arc<Mutex<VecDeque<oneshot::Sender<Option<AccountState>>>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let online_queue: Arc<Mutex<VecDeque<Epoch>>> = Arc::new(Mutex::new(VecDeque::new()));
        let online_pending = Arc::new(AtomicBool::new(false));
        let (online_wake_tx, mut online_wake_rx) = mpsc::channel::<()>(1);
        let online_wake_w = online_wake_tx.clone();
        let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<()>();
        let pending_w = Arc::clone(&pending);
        let pending_acct_w = Arc::clone(&pending_account);
        let online_w = Arc::clone(&online_queue);
        let online_pending_w = Arc::clone(&online_pending);
        let writer = context.child("writer").spawn(move |mut wctx| async move {
            if subscribe_views
                && !send_with_timeout(&wctx, &mut sender, Request::Views.encode(), write_timeout)
                    .await
            {
                writer_done_tx.send_lossy(());
                return;
            }
            let mut keepalive_deadline = keepalive_interval.map(|iv| {
                add_deadline_saturating(wctx.current(), jittered_keepalive(&mut wctx, iv))
            });
            let mut keepalive_sleep = Box::pin(sleep_until_opt(&wctx, keepalive_deadline));
            let mut last_activity = wctx.current();
            loop {
                let encoded = select! {
                    // Poll user commands first so inbound Epoch floods never starve them.
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else { break; };
                        match cmd {
                            ConnCmd::Reconnect => break,
                            ConnCmd::Submit {
                                digest,
                                encoded,
                                reply,
                            } => {
                                // Keep strict 1-to-1 FIFO correspondence between written
                                // Request::Submit frames and received Response::Submitted replies
                                // even when a waiter is closed so stale replies are discarded
                                // instead of shifting onto a later resend of the same digest.
                                let mut map = pending_w.lock();
                                if let Err(reply) = map.try_push(digest, reply) {
                                    reply.send_lossy(Err(ClientError::Timeout(val_idx)));
                                    continue;
                                }
                                encoded
                            }
                            ConnCmd::SubmitBatch { items, encoded } => {
                                let mut map = pending_w.lock();
                                if let Err(items) = map.try_push_batch(items) {
                                    for (_, reply) in items {
                                        reply.send_lossy(Err(ClientError::Timeout(val_idx)));
                                    }
                                    continue;
                                }
                                encoded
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
                        let epoch = {
                            let mut q = online_w.lock();
                            let ep = q.pop_front();
                            if q.is_empty() {
                                online_pending_w.store(false, Ordering::Release);
                            }
                            ep
                        };
                        let Some(epoch) = epoch else {
                            continue;
                        };
                        Request::Online { epoch }.encode()
                    },
                    _ = &mut keepalive_sleep => {
                        // Re-arm lazily when sends happened since the timer was armed.
                        if let Some(iv) = keepalive_interval {
                            let now = wctx.current();
                            let next_due = add_deadline_saturating(
                                last_activity,
                                jittered_keepalive(&mut wctx, iv),
                            );
                            if now < next_due {
                                keepalive_deadline = Some(next_due);
                                keepalive_sleep =
                                    Box::pin(sleep_until_opt(&wctx, keepalive_deadline));
                                continue;
                            }
                            keepalive_deadline = Some(add_deadline_saturating(
                                now,
                                jittered_keepalive(&mut wctx, iv),
                            ));
                            keepalive_sleep = Box::pin(sleep_until_opt(&wctx, keepalive_deadline));
                        }
                        // Use Request::Views on view-subscribed sessions (O(1) in-memory
                        // server handling) and an out-of-window Online probe on unsubscribed
                        // sessions so keepalives never subscribe them to view pushes.
                        if subscribe_views {
                            Request::Views.encode()
                        } else {
                            Request::Online {
                                epoch: Epoch::new(u64::MAX),
                            }
                            .encode()
                        }
                    },
                };
                if !send_with_timeout(&wctx, &mut sender, encoded, write_timeout).await {
                    break;
                }
                if keepalive_interval.is_some() {
                    last_activity = wctx.current();
                }
                if online_pending_w.load(Ordering::Acquire) {
                    let _ = online_wake_w.try_send(());
                }
            }
            writer_done_tx.send_lossy(());
        });

        let mut last_epoch: Option<Epoch> = None;
        let mut last_view: Option<View> = None;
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
                        online_pending.store(true, Ordering::Release);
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
                    st.cached_epoch_keys = None;
                    st.prune_keys(participants, val_idx, last_epoch);
                    st.notify_state();
                }
                Response::Unavailable { .. } => {}
                Response::Submitted { digest, result } => {
                    if let Some(waiter) = pending.lock().pop(&digest) {
                        waiter.send_lossy(Ok(result));
                    }
                }
                Response::SubmittedBatch(results) => {
                    let mut map = pending.lock();
                    for (digest, result) in results {
                        if let Some(waiter) = map.pop(&digest) {
                            waiter.send_lossy(Ok(result));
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
                Response::View { view } => {
                    if last_view.is_some_and(|prev| view <= prev) {
                        continue;
                    }
                    last_view = Some(view);
                    let mut st = state.lock();
                    st.reported_views.insert(val_idx, view);
                    st.notify_state();
                }
            }
        }

        // Tear down writer, forget stale reported view, fail in-flight requests, and reconnect.
        drop(online_wake_tx);
        {
            let mut st = state.lock();
            st.active_conns.remove(&val_idx);
            st.reported_views.remove(&val_idx);
            st.notify_state();
        }
        writer.abort();
        let _ = writer.await;
        pending.lock().drain_disconnect(val_idx);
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
                                    bitmap: 0,
                                }))
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::Views => {
                            tx.send(
                                Response::View {
                                    view: View::new(u64::MAX),
                                }
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::SubmitBatch(_) => {}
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
                    bitmap: 0,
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
                bitmap: 0,
            };
            assert_eq!(client.query_account().await, Some(0));
            assert_eq!(client.established_nonce(), Some(0));

            // Applied record missed, replay emits Dropped on stream while honest applied
            // nonce advanced to 1 -> Account query confirms Ok(tx). Byzantine v0 lies nonce = 0.
            *states[0].lock() = AccountState {
                balance: 100,
                nonce: 0,
                bitmap: 0,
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
                    bitmap: 0,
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
                bitmap: 0,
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
                    bitmap: 0,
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
                bitmap: 0,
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
                        bitmap: 0,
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
                    bitmap: 0,
                },
                Duration::from_millis(150),
            );
            publish_record(&store, &val_sks, &[0, 1], 1, vec![(tx0, false)]).await;
            context.sleep(Duration::from_millis(120)).await;
            *states[2].lock() = (
                AccountState {
                    balance: 90,
                    nonce: 1,
                    bitmap: 0,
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
                    bitmap: 0,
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
                    bitmap: 0,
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
                        bitmap: 0,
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
                        bitmap: 0,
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
                                    bitmap: 0,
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
                                    bitmap: 0,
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
                        Request::Views => {
                            tx.send(Response::View { view: View::zero() }.encode())
                                .await
                                .unwrap();
                        }
                        Request::SubmitBatch(_) => {}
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
                    nonce: 7,
                    bitmap: 0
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
                        bitmap: 0,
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
                        bitmap: 0,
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
                        bitmap: 0,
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
                            bitmap: 0,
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
                        bitmap: 0,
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

    #[test]
    fn client_view_stream_f_plus_one_resists_f_liars_and_selects_elector_targets() {
        let mut rng = test_rng();
        for n in [6usize, 11usize] {
            let f = N5f1::max_faults(n) as usize;
            let (_val_sks, validators) = sorted_committee(n, 16_800 + (n as u16) * 20, &mut rng);
            let participants: Set<ValidatorKey> = validators
                .iter()
                .map(|v| v.key.clone())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
            let expected_elector = <RoundRobin<Sha256> as ElectorConfig<ConsensusScheme>>::build(
                crate::validator::committee_elector_config(),
                &participants,
            );
            let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
            let cfg = Config::default_with(user_sk, validators, Binding::None, 64);
            assert_eq!(cfg.fanout, DEFAULT_UNBOUND_FANOUT);
            deterministic::Runner::seeded(131 + n as u64).start(move |context| async move {
                let (client, _runner) = Runner::new(context.child("client"), cfg);

                // Before f + 1 validators report, established_view is None.
                for i in 0..f {
                    client
                        .state
                        .lock()
                        .reported_views
                        .insert(Participant::new(i as u32), View::new(999_999));
                }
                assert_eq!(client.established_view(), None);

                // With f liars reporting u64::MAX and honest validators at views 40..42,
                // the (f + 1)-th highest never exceeds the highest honest view (42).
                {
                    let mut st = client.state.lock();
                    st.reported_views.clear();
                    for i in 0..f {
                        st.reported_views
                            .insert(Participant::new(i as u32), View::new(u64::MAX));
                    }
                    for i in f..n {
                        let honest_v = 40 + ((i - f) % 3) as u64;
                        st.reported_views
                            .insert(Participant::new(i as u32), View::new(honest_v));
                    }
                }
                assert_eq!(client.established_view(), Some(View::new(42)));

                // With f liars reporting 0 and honest validators at 50, estimate stays 50.
                {
                    let mut st = client.state.lock();
                    st.reported_views.clear();
                    for i in 0..f {
                        st.reported_views
                            .insert(Participant::new(i as u32), View::zero());
                    }
                    for i in f..n {
                        st.reported_views
                            .insert(Participant::new(i as u32), View::new(50));
                    }
                }
                assert_eq!(client.established_view(), Some(View::new(50)));

                // Target selection matches the validators' RoundRobin elector across 2 full rotations.
                for fanout in [1usize, 3] {
                    for v in 0..(2 * n as u64) {
                        let got = client.select_targets(Some(View::new(v)), fanout);
                        let expected: Vec<Participant> = (1..=fanout as u64)
                            .map(|off| {
                                expected_elector
                                    .elect(Round::new(Epoch::zero(), View::new(v + off)), ())
                            })
                            .collect();
                        assert_eq!(got, expected, "n={n} fanout={fanout} v={v}");
                    }
                }

                // Without a view estimate, fallback picks f + 1 evenly spaced validators.
                let fallback = client.select_targets(None, 3);
                let k = f + 1;
                let expected_fb: Vec<Participant> = (0..k)
                    .map(|i| Participant::new(((i * n) / k) as u32))
                    .collect();
                assert_eq!(fallback, expected_fb);
            });
        }
    }

    #[test]
    fn client_double_inclusion_applied_and_dropped_reports_applied() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let (val_sks, validators) = sorted_committee(n, 16_950, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(137).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk"),
                    checker_cfg(&format!("dbl_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    validators[i].address,
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) =
                    Server::init(context.child("srv"), cfg, checker_mb.clone(), pool.clone())
                        .await
                        .unwrap();
                let server_h = srv.start();
                nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();

            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Order 1: Applied in height 1, then Dropped in height 2 (fork/nullification duplicate).
            let to = Account::from_bytes([21u8; 32]);
            let tx0 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let store1 = store.clone();
            let sks1 = val_sks.clone();
            context.child("pub_dbl1").spawn(move |c| async move {
                c.sleep(Duration::from_millis(30)).await;
                publish_record(&store1, &sks1, &[0, 1], 1, vec![(tx0, true)]).await;
                publish_record(&store1, &sks1, &[0, 1], 2, vec![(tx0, false)]).await;
            });
            let confirmed0 = client
                .submit_until_applied(to, 0, 10, Duration::from_secs(2), Duration::from_secs(5))
                .await
                .expect("Applied followed by Dropped must confirm Applied");
            assert_eq!(confirmed0, tx0);
            context.sleep(Duration::from_millis(50)).await;
            assert!(client.is_applied(&tx0));

            // Order 2: Same block carries both Dropped and Applied -> Applied wins.
            let tx1 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 15,
            };
            let store2 = store.clone();
            let sks2 = val_sks.clone();
            context.child("pub_dbl2").spawn(move |c| async move {
                c.sleep(Duration::from_millis(30)).await;
                publish_record(&store2, &sks2, &[0, 1], 3, vec![(tx1, false), (tx1, true)]).await;
            });
            let confirmed1 = client
                .submit_until_applied(to, 1, 15, Duration::from_secs(2), Duration::from_secs(5))
                .await
                .expect("Dropped and Applied in same block must confirm Applied");
            assert_eq!(confirmed1, tx1);
            assert!(client.is_applied(&tx1));
        });
    }

    #[test]
    fn client_silent_target_does_not_stall_admission_or_rotation() {
        use crate::session::server::AccountReader;
        use std::{future::Future, pin::Pin};

        struct FixedReader(AccountState);
        impl AccountReader for FixedReader {
            fn read_account(
                &self,
                _account: Account,
            ) -> Pin<Box<dyn Future<Output = AccountState> + Send + '_>> {
                let state = self.0;
                Box::pin(async move { state })
            }
        }

        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 17_100u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());
        let nostore_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let nostore_acct = Account::from_public_key(&nostore_sk.public_key());

        deterministic::Runner::seeded(141).start(move |context| async move {
            // Silent validator v0 completes handshake, delivers keys and view, reads Submit,
            // and never replies to Submit.
            let silent_sk = val_sks[0].clone();
            let max_msg =
                Request::max_encode_size(n, tag_bits).max(Response::MAX_ENCODE_SIZE) as u32;
            let mut listener = context.bind(addr(base_port)).await.unwrap();
            let silent_received = Arc::new(Mutex::new(Vec::<Sha256Digest>::new()));
            let silent_rx_log = Arc::clone(&silent_received);
            let participants: Set<ValidatorKey> = validators
                .iter()
                .map(|v| v.key.clone())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
            let elector = committee_elector(&participants);
            // Pick a view v such that v0 is inside the first fanout-3 target set (v+1..=v+3).
            let base_view = (1..=20u64)
                .find(|&v| {
                    (1..=3).any(|k| {
                        elector.elect(Round::new(Epoch::zero(), View::new(v + k)), ())
                            == Participant::new(0)
                    })
                })
                .expect("v0 appears in round-robin rotation");
            let _silent_h = context.child("silent_v0").spawn(move |sctx| async move {
                let upgrader = build_upgrader(
                    silent_sk,
                    DEFAULT_SYNCHRONY_BOUND,
                    DEFAULT_MAX_HANDSHAKE_AGE,
                    DEFAULT_HANDSHAKE_TIMEOUT,
                );
                let mut conn_id = 0usize;
                while let Ok((_, sink, stream)) = listener.accept().await {
                    let upg = upgrader.clone();
                    let rx_log = Arc::clone(&silent_rx_log);
                    let id = conn_id;
                    conn_id += 1;
                    sctx.child("conn").with_attribute("id", id).spawn(move |cctx| async move {
                        let Ok((_, _, mut tx, mut rx)) = upg
                            .listen(
                                cctx.child("hs"),
                                SESSION_NAMESPACE,
                                max_msg,
                                |_| async { Some(commonware_utils::non_empty_vec![session_suite()]) },
                                stream,
                                sink,
                            )
                            .await
                        else {
                            return;
                        };
                        if tx
                            .send(
                                Response::Epoch {
                                    current: Epoch::zero(),
                                }
                                .encode(),
                            )
                            .await
                            .is_err()
                        {
                            return;
                        }
                        while let Ok(bufs) = rx.recv().await {
                            let raw = bufs.coalesce();
                            let req =
                                Request::decode_cfg(Copying(raw.as_ref()), &(n, tag_bits)).unwrap();
                            match req {
                                Request::Online { epoch } => {
                                    let _ = tx
                                        .send(
                                            Response::Online {
                                                epoch,
                                                key: TagKey::new([7u8; 32]),
                                            }
                                            .encode(),
                                        )
                                        .await;
                                }
                                Request::Views => {
                                    let _ = tx
                                        .send(
                                            Response::View {
                                                view: View::new(base_view),
                                            }
                                            .encode(),
                                        )
                                        .await;
                                }
                                Request::Submit(sub) => {
                                    rx_log.lock().push(sub.transaction.digest());
                                    // Intentionally never reply.
                                }
                                Request::SubmitBatch(_) => {}
                                Request::Account => {
                                    let _ = tx.send(Response::Account(None).encode()).await;
                                }
                            }
                        }
                    });
                }
            });

            let mut nodes = Vec::new();
            for i in 1..n {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("csil_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                server_mb.view_changed(View::new(base_view));
                server_mb.set_account_reader(Arc::new(FixedReader(AccountState {
                    balance: 100,
                    nonce: 1,
                    bitmap: 0,
                })));
                let server_h = srv.start();
                nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
            }

            // (ia) Admission ends the reply wait: no-store client confirms via Account nonces.
            // With resubmit_timeout=0 and deadline=1s < request_timeout=5s, exiting on first
            // admission is required to reach the pre-deadline Account refresh.
            let mut cfg_ns =
                Config::default_with(nostore_sk, validators.clone(), Binding::None, tag_bits);
            cfg_ns.request_timeout = Duration::from_secs(5);
            cfg_ns.reconnect_initial = Duration::from_millis(20);
            let (client_ns, runner_ns) = Runner::new(context.child("client_ns"), cfg_ns);
            let h_ns = runner_ns.start();
            while client_ns.connected_count() < n
                || client_ns.choose_epoch() != Some(Epoch::zero())
                || client_ns.established_view() != Some(View::new(base_view))
            {
                context.sleep(Duration::from_millis(10)).await;
            }
            let to = Account::from_bytes([31u8; 32]);
            let tx_admit = Transaction {
                account: nostore_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let t_ns = context.current();
            let got_ns = client_ns
                .submit_until_applied(to, 0, 10, Duration::ZERO, Duration::from_secs(1))
                .await
                .expect("first admission must exit reply wait to reach Account refresh");
            let elapsed_ns = context.current().duration_since(t_ns).unwrap();
            assert_eq!(got_ns, tx_admit);
            assert!(
                elapsed_ns < Duration::from_secs(1),
                "first admission stalled past deadline ({elapsed_ns:?})"
            );
            context.sleep(Duration::from_millis(20)).await;
            assert!(silent_received.lock().contains(&tx_admit.digest()));
            h_ns.abort();
            let _ = h_ns.await;

            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.request_timeout = Duration::from_secs(5);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();
            while client.connected_count() < n
                || client.choose_epoch() != Some(Epoch::zero())
                || client.established_view() != Some(View::new(base_view))
            {
                context.sleep(Duration::from_millis(10)).await;
            }

            // (ib) Applied observation ends the reply wait while all targets are silent
            // (pinned to silent v0 alone, so admitted stays false throughout).
            let tx0 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let store1 = store.clone();
            let sks1 = val_sks.clone();
            context.child("pub_sil1").spawn(move |c| async move {
                c.sleep(Duration::from_millis(100)).await;
                publish_record(&store1, &sks1, &[1, 2], 1, vec![(tx0, true)]).await;
            });
            let t0 = context.current();
            let got0 = client
                .submit_until_applied_from(
                    0,
                    to,
                    0,
                    10,
                    Duration::from_secs(2),
                    Duration::from_secs(10),
                )
                .await
                .unwrap();
            let elapsed0 = context.current().duration_since(t0).unwrap();
            assert_eq!(got0, tx0);
            assert!(
                elapsed0 < Duration::from_secs(1),
                "applied observation failed to end silent reply wait ({elapsed0:?})"
            );
            context.sleep(Duration::from_millis(20)).await;
            assert!(silent_received.lock().contains(&tx0.digest()));

            // (ii) Silent v0 plus refusing honest targets (pool full): rotates at resubmit_timeout (300ms << 5s).
            let first_targets = client.select_targets(Some(View::new(base_view)), 3);
            assert!(first_targets.contains(&Participant::new(0)));
            let mut dummy_tags = Tags::new(tag_bits);
            for _ in 0..n {
                dummy_tags.push(&Tag::zero());
            }
            for &t in &first_targets {
                if t == Participant::new(0) {
                    continue;
                }
                let node = &nodes[t.get() as usize - 1];
                for k in 0..16u64 {
                    node.pool.insert(Submission {
                        transaction: Transaction {
                            account: user_acct,
                            epoch: Epoch::zero(),
                            nonce: 100 + k,
                            to,
                            amount: 1,
                        },
                        tags: dummy_tags.clone(),
                    });
                }
            }
            let tx1 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 20,
            };
            let other_pools: Vec<SharedPool> = (1..n)
                .filter(|&i| !first_targets.contains(&Participant::new(i as u32)))
                .map(|i| nodes[i - 1].pool.clone())
                .collect();
            let store2 = store.clone();
            let sks2 = val_sks.clone();
            context.child("pub_sil2").spawn(move |c| async move {
                while !other_pools.iter().any(|p| p.contains(&tx1.digest())) {
                    c.sleep(Duration::from_millis(10)).await;
                }
                publish_record(&store2, &sks2, &[1, 2], 2, vec![(tx1, true)]).await;
            });
            let t1 = context.current();
            let got1 = client
                .submit_until_applied(
                    to,
                    1,
                    20,
                    Duration::from_millis(300),
                    Duration::from_secs(10),
                )
                .await
                .unwrap();
            let elapsed1 = context.current().duration_since(t1).unwrap();
            assert_eq!(got1, tx1);
            assert!(
                elapsed1 < Duration::from_secs(2),
                "silent target stalled rotation for {elapsed1:?} (resubmit_timeout=300ms, request_timeout=5s)"
            );
        });
    }

    #[test]
    fn client_retag_keeps_earlier_tx_applied_confirmation() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 17_200u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(142).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("cretag_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let server_h = srv.start();
                nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();
            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let to = Account::from_bytes([32u8; 32]);
            let tx_ep0 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let tx_ep2 = Transaction {
                account: user_acct,
                epoch: Epoch::new(2),
                nonce: 0,
                to,
                amount: 10,
            };
            let c_sub = client.clone();
            let sub_h = context.child("sub").spawn(move |_| async move {
                c_sub
                    .submit_until_applied(
                        to,
                        0,
                        10,
                        Duration::from_millis(200),
                        Duration::from_secs(3),
                    )
                    .await
            });

            // Wait for attempt 1 (epoch 0) to reach a validator pool, then expire epoch 0.
            while !nodes.iter().any(|v| v.pool.contains(&tx_ep0.digest())) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                assert!(node.checker.raise(Epoch::new(2)).await.unwrap());
                node.server.epoch_changed(Epoch::new(2));
            }
            while client.choose_epoch() != Some(Epoch::new(2)) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Wait for attempt 2 (re-tagged at epoch 2) to reach a validator pool.
            while !nodes.iter().any(|v| v.pool.contains(&tx_ep2.digest())) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Now the earlier tx_ep0 applies (while tx_ep2 is dropped): call must return Ok(tx_ep0).
            publish_record(
                &store,
                &val_sks,
                &[0, 1],
                1,
                vec![(tx_ep0, true), (tx_ep2, false)],
            )
            .await;
            let res = sub_h.await.unwrap();
            assert_eq!(
                res.expect("earlier applied tx_ep0 must confirm"),
                tx_ep0,
                "must return the earlier epoch-0 transaction that actually applied"
            );

            // (b) Separate blocks: older copy (epoch 2) Dropped first, then newer copy (epoch 4)
            // Applied after >350 ms (exceeding poll_after_dropped's 300 ms window). Dropping the
            // older copy must not trigger poll_after_dropped while the newer copy is still pending.
            let tx1_ep2 = Transaction {
                account: user_acct,
                epoch: Epoch::new(2),
                nonce: 1,
                to,
                amount: 11,
            };
            let tx1_ep4 = Transaction {
                account: user_acct,
                epoch: Epoch::new(4),
                nonce: 1,
                to,
                amount: 11,
            };
            let c_sub1 = client.clone();
            let sub1_h = context.child("sub_sep_old").spawn(move |_| async move {
                c_sub1
                    .submit_until_applied(
                        to,
                        1,
                        11,
                        Duration::from_millis(200),
                        Duration::from_secs(3),
                    )
                    .await
            });
            while !nodes.iter().any(|v| v.pool.contains(&tx1_ep2.digest())) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                assert!(node.checker.raise(Epoch::new(4)).await.unwrap());
                node.server.epoch_changed(Epoch::new(4));
            }
            while client.choose_epoch() != Some(Epoch::new(4)) {
                context.sleep(Duration::from_millis(10)).await;
            }
            while !nodes.iter().any(|v| v.pool.contains(&tx1_ep4.digest())) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(&store, &val_sks, &[0, 1], 2, vec![(tx1_ep2, false)]).await;
            context.sleep(Duration::from_millis(350)).await;
            publish_record(&store, &val_sks, &[0, 1], 3, vec![(tx1_ep4, true)]).await;
            let res1 = sub1_h.await.unwrap();
            assert_eq!(
                res1.expect("older Dropped must not abort wait for newer tx1_ep4"),
                tx1_ep4
            );

            // (c) Separate blocks: newer copy (epoch 6) Dropped first (entering poll_after_dropped),
            // then older copy (epoch 4) Applied during the dropped polling window.
            let tx2_ep4 = Transaction {
                account: user_acct,
                epoch: Epoch::new(4),
                nonce: 2,
                to,
                amount: 12,
            };
            let tx2_ep6 = Transaction {
                account: user_acct,
                epoch: Epoch::new(6),
                nonce: 2,
                to,
                amount: 12,
            };
            let c_sub2 = client.clone();
            let sub2_h = context.child("sub_sep_new").spawn(move |_| async move {
                c_sub2
                    .submit_until_applied(
                        to,
                        2,
                        12,
                        Duration::from_millis(200),
                        Duration::from_secs(3),
                    )
                    .await
            });
            while !nodes.iter().any(|v| v.pool.contains(&tx2_ep4.digest())) {
                context.sleep(Duration::from_millis(10)).await;
            }
            for node in &nodes {
                assert!(node.checker.raise(Epoch::new(6)).await.unwrap());
                node.server.epoch_changed(Epoch::new(6));
            }
            while client.choose_epoch() != Some(Epoch::new(6)) {
                context.sleep(Duration::from_millis(10)).await;
            }
            while !nodes.iter().any(|v| v.pool.contains(&tx2_ep6.digest())) {
                context.sleep(Duration::from_millis(10)).await;
            }
            publish_record(&store, &val_sks, &[0, 1], 4, vec![(tx2_ep6, false)]).await;
            context.sleep(Duration::from_millis(50)).await;
            publish_record(&store, &val_sks, &[0, 1], 5, vec![(tx2_ep4, true)]).await;
            let res2 = sub2_h.await.unwrap();
            assert_eq!(
                res2.expect("poll_after_dropped must confirm earlier tx2_ep4 when applied"),
                tx2_ep4
            );
        });
    }

    #[test]
    fn client_no_view_estimate_fallback_rotates_past_first_set() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 17_300u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(143).start(move |context| async move {
            let mut nodes = Vec::new();
            for i in 0..n {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("crot_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let server_h = srv.start();
                nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
            }
            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.subscribe_views = false;
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();
            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(client.established_view(), None);

            // Fill {0, 1, 3, 4} so only the third fallback set {2, 5} can admit.
            let first_set = client.select_targets(None, 3);
            assert_eq!(first_set, vec![Participant::new(0), Participant::new(3)]);
            let blocked: [usize; 4] = [0, 1, 3, 4];
            let to = Account::from_bytes([33u8; 32]);
            let mut dummy_tags = Tags::new(tag_bits);
            for _ in 0..n {
                dummy_tags.push(&Tag::zero());
            }
            for &idx in &blocked {
                for k in 0..16u64 {
                    nodes[idx].pool.insert(Submission {
                        transaction: Transaction {
                            account: user_acct,
                            epoch: Epoch::zero(),
                            nonce: 200 + k,
                            to,
                            amount: 1,
                        },
                        tags: dummy_tags.clone(),
                    });
                }
            }

            let tx = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let outside_pools: Vec<SharedPool> = [2usize, 5]
                .into_iter()
                .map(|i| nodes[i].pool.clone())
                .collect();
            let store1 = store.clone();
            let sks1 = val_sks.clone();
            context.child("pub_rot").spawn(move |c| async move {
                while !outside_pools.iter().any(|p| p.contains(&tx.digest())) {
                    c.sleep(Duration::from_millis(10)).await;
                }
                publish_record(&store1, &sks1, &[0, 1], 1, vec![(tx, true)]).await;
            });
            let got = client
                .submit_until_applied(to, 0, 10, Duration::from_millis(50), Duration::from_secs(2))
                .await
                .expect("fallback rotation must reach a validator outside {0, 3}");
            assert_eq!(got, tx);
        });
    }

    #[test]
    fn client_keepalive_preserves_idle_sessions_and_disabled_closes() {
        use crate::session::server::AdmissionPolicy;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct CountingAdmit(Arc<AtomicUsize>);
        impl AdmissionPolicy for CountingAdmit {
            fn admit(&self, _: &ValidatorKey) -> bool {
                self.0.fetch_add(1, Ordering::SeqCst);
                true
            }
        }

        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 17_400u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk_ka = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_sk_ka_noview = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_sk_noka = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);

        deterministic::Runner::seeded(144).start(move |context| async move {
            let server_idle = Duration::from_millis(300);
            let mut handshakes = Vec::new();
            let mut nodes = Vec::new();
            for i in 0..n {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("cka_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let count = Arc::new(AtomicUsize::new(0));
                let mut base_cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                base_cfg.idle_timeout = server_idle;
                let cfg = ServerConfig {
                    address: base_cfg.address,
                    validator_index: base_cfg.validator_index,
                    participants: base_cfg.participants,
                    tag_bits: base_cfg.tag_bits,
                    signer: base_cfg.signer,
                    policy: CountingAdmit(Arc::clone(&count)),
                    max_connections: base_cfg.max_connections,
                    accept_rate: base_cfg.accept_rate,
                    request_rate: base_cfg.request_rate,
                    max_request_size: base_cfg.max_request_size,
                    synchrony_bound: base_cfg.synchrony_bound,
                    max_handshake_age: base_cfg.max_handshake_age,
                    handshake_timeout: base_cfg.handshake_timeout,
                    idle_timeout: base_cfg.idle_timeout,
                    write_timeout: base_cfg.write_timeout,
                    notice_queue_size: base_cfg.notice_queue_size,
                };
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let server_h = srv.start();
                handshakes.push(count);
                nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
            }

            // Keepalive enabled (both subscribe_views=true and false): idle for 3x server_idle keeps sessions with 1 handshake each.
            let mut cfg_ka = Config::default_with(user_sk_ka, validators.clone(), Binding::None, tag_bits);
            cfg_ka.keepalive_interval = Some(Duration::from_millis(120));
            cfg_ka.reconnect_initial = Duration::from_millis(20);
            let (c_ka, r_ka) = Runner::new(context.child("c_ka"), cfg_ka);
            let h_ka = r_ka.start();
            let mut cfg_ka_nv = Config::default_with(user_sk_ka_noview, validators.clone(), Binding::None, tag_bits);
            cfg_ka_nv.subscribe_views = false;
            cfg_ka_nv.keepalive_interval = Some(Duration::from_millis(120));
            cfg_ka_nv.reconnect_initial = Duration::from_millis(20);
            let (c_ka_nv, r_ka_nv) = Runner::new(context.child("c_ka_nv"), cfg_ka_nv);
            let h_ka_nv = r_ka_nv.start();
            while c_ka.connected_count() < n
                || c_ka.choose_epoch() != Some(Epoch::zero())
                || c_ka_nv.connected_count() < n
                || c_ka_nv.choose_epoch() != Some(Epoch::zero())
            {
                context.sleep(Duration::from_millis(10)).await;
            }
            context.sleep(server_idle * 3 + Duration::from_millis(100)).await;
            assert_eq!(c_ka.connected_count(), n);
            assert_eq!(c_ka_nv.connected_count(), n);
            for (i, cnt) in handshakes.iter().enumerate() {
                assert_eq!(
                    cnt.load(Ordering::SeqCst),
                    2,
                    "validator {i} saw redial/re-handshake under keepalive (expected 2 total for 2 clients, got {})",
                    cnt.load(Ordering::SeqCst),
                );
            }
            // Push a view on every server after keepalives: subscribed client receives it while
            // unsubscribed client's keepalives must never have subscribed it to view pushes.
            for node in &nodes {
                node.server.view_changed(View::new(42));
            }
            context.sleep(Duration::from_millis(50)).await;
            assert_eq!(c_ka.established_view(), Some(View::new(42)));
            assert_eq!(
                c_ka_nv.established_view(),
                None,
                "unsubscribed keepalive must not subscribe the session to view pushes"
            );
            h_ka.abort();
            h_ka_nv.abort();
            let _ = h_ka.await;
            let _ = h_ka_nv.await;

            // Keepalive disabled: server idle timeout still closes sessions and client redials.
            for cnt in &handshakes {
                cnt.store(0, Ordering::SeqCst);
            }
            let mut cfg_noka = Config::default_with(user_sk_noka, validators, Binding::None, tag_bits);
            cfg_noka.keepalive_interval = None;
            cfg_noka.reconnect_initial = Duration::from_millis(20);
            let (c_noka, r_noka) = Runner::new(context.child("c_noka"), cfg_noka);
            let _h_noka = r_noka.start();
            while c_noka.connected_count() < n || c_noka.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            context.sleep(server_idle * 3 + Duration::from_millis(100)).await;
            for (i, cnt) in handshakes.iter().enumerate() {
                assert!(
                    cnt.load(Ordering::SeqCst) >= 3,
                    "validator {i} should close and redial idle client without keepalive (got {} handshakes)",
                    cnt.load(Ordering::SeqCst),
                );
            }
        });
    }

    #[test]
    fn client_zero_request_timeout_returns_not_confirmed_at_deadline() {
        let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let handle = std::thread::spawn(move || {
            let res = std::panic::catch_unwind(|| {
                let mut rng = test_rng();
                let n = 6usize;
                let tag_bits = 64u32;
                let base_port = 17_500u16;
                let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
                let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
                let user_acct = Account::from_public_key(&user_sk.public_key());

                deterministic::Runner::seeded(145).start(move |context| async move {
                    let mut nodes = Vec::new();
                    for i in 0..n {
                        let (checker, checker_mb) = Checker::init(
                            context.child("chk").with_attribute("i", i),
                            checker_cfg(&format!("czero_{i}"), Binding::None, tag_bits),
                        )
                        .await;
                        let checker_h = checker.start();
                        let pool = SharedPool::new(16, 64);
                        let cfg = ServerConfig::default_with(
                            addr(base_port + i as u16),
                            Participant::new(i as u32),
                            n,
                            tag_bits,
                            val_sks[i].clone(),
                        );
                        let (srv, server_mb) = Server::init(
                            context.child("srv").with_attribute("i", i),
                            cfg,
                            checker_mb.clone(),
                            pool.clone(),
                        )
                        .await
                        .unwrap();
                        let server_h = srv.start();
                        nodes.push(ValidatorNode {
                            checker: checker_mb,
                            server: server_mb,
                            pool,
                            checker_h,
                            server_h,
                        });
                    }
                    // Fill every validator pool so every Submit is refused.
                    let to = Account::from_bytes([35u8; 32]);
                    let mut dummy_tags = Tags::new(tag_bits);
                    for _ in 0..n {
                        dummy_tags.push(&Tag::zero());
                    }
                    for node in &nodes {
                        for k in 0..16u64 {
                            node.pool.insert(Submission {
                                transaction: Transaction {
                                    account: user_acct,
                                    epoch: Epoch::zero(),
                                    nonce: 500 + k,
                                    to,
                                    amount: 1,
                                },
                                tags: dummy_tags.clone(),
                            });
                        }
                    }

                    let mut cfg =
                        Config::default_with(user_sk, validators, Binding::None, tag_bits);
                    cfg.request_timeout = Duration::ZERO;
                    cfg.subscribe_views = false;
                    cfg.reconnect_initial = Duration::from_millis(20);
                    let (client, runner) = Runner::new(context.child("client"), cfg);
                    let _rh = runner.start();
                    while client.connected_count() < n
                        || client.choose_epoch() != Some(Epoch::zero())
                    {
                        context.sleep(Duration::from_millis(10)).await;
                    }

                    let deadline = Duration::from_millis(250);
                    let t0 = context.current();
                    let err = client
                        .submit_until_applied(to, 0, 10, Duration::from_millis(100), deadline)
                        .await
                        .expect_err(
                            "refusing targets with zero request_timeout must return NotConfirmed",
                        );
                    let elapsed = context.current().duration_since(t0).unwrap();
                    assert!(
                        matches!(
                            err,
                            ClientError::NotConfirmed {
                                observed_dropped: false,
                                ..
                            }
                        ),
                        "expected NotConfirmed, got {err:?}"
                    );
                    assert!(
                        elapsed >= deadline && elapsed < Duration::from_secs(1),
                        "expected return at overall deadline ({deadline:?}), got {elapsed:?}"
                    );
                });
            });
            let _ = done_tx.send(res.map_err(|e| format!("{e:?}")));
        });
        match done_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(())) => handle.join().unwrap(),
            Ok(Err(msg)) => panic!("inner test panicked: {msg}"),
            Err(_) => panic!(
                "submit_until_applied spun without advancing time under zero request_timeout"
            ),
        }
    }

    #[test]
    fn client_same_digest_resend_does_not_receive_stale_reply_from_dropped_waiter() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 17_600u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(146).start(move |context| async move {
            let v0_sk = val_sks[0].clone();
            let max_msg =
                Request::max_encode_size(n, tag_bits).max(Response::MAX_ENCODE_SIZE) as u32;
            let mut listener = context.bind(addr(base_port)).await.unwrap();
            let submit_seen = Arc::new(AtomicUsize::new(0));
            let submit_seen_srv = Arc::clone(&submit_seen);
            let _v0_h = context.child("scripted_v0").spawn(move |sctx| async move {
                let upgrader = build_upgrader(
                    v0_sk,
                    DEFAULT_SYNCHRONY_BOUND,
                    DEFAULT_MAX_HANDSHAKE_AGE,
                    DEFAULT_HANDSHAKE_TIMEOUT,
                );
                let (_, sink, stream) = listener.accept().await.unwrap();
                let (_, _, mut tx, mut rx) = upgrader
                    .listen(
                        sctx.child("hs"),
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
                let mut first_digest = None;
                while let Ok(bufs) = rx.recv().await {
                    let raw = bufs.coalesce();
                    let req = Request::decode_cfg(Copying(raw.as_ref()), &(n, tag_bits)).unwrap();
                    match req {
                        Request::Online { epoch } => {
                            tx.send(
                                Response::Online {
                                    epoch,
                                    key: TagKey::new([7u8; 32]),
                                }
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::Views => {
                            tx.send(Response::View { view: View::new(1) }.encode())
                                .await
                                .unwrap();
                        }
                        Request::Submit(sub) => {
                            let d = sub.transaction.digest();
                            let prev = submit_seen_srv.fetch_add(1, Ordering::SeqCst);
                            if prev == 0 {
                                first_digest = Some(d);
                                // Hold reply 1 until request 2 for the same digest arrives.
                            } else {
                                assert_eq!(first_digest, Some(d));
                                // Reply 1 (refused) for dropped waiter 1, then reply 2 (admitted) for waiter 2.
                                tx.send(
                                    Response::Submitted {
                                        digest: d,
                                        result: Err(Rejection::PoolFull),
                                    }
                                    .encode(),
                                )
                                .await
                                .unwrap();
                                tx.send(
                                    Response::Submitted {
                                        digest: d,
                                        result: Ok(()),
                                    }
                                    .encode(),
                                )
                                .await
                                .unwrap();
                            }
                        }
                        Request::Account => {
                            tx.send(Response::Account(None).encode()).await.unwrap();
                        }
                        Request::SubmitBatch(_) => {}
                    }
                }
            });

            let mut _nodes = Vec::new();
            for i in 1..n {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("cfifo_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let server_h = srv.start();
                _nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
            }

            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) = Runner::new(context.child("client"), cfg);
            let _rh = runner.start();
            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let tx = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to: Account::from_bytes([36u8; 32]),
                amount: 10,
            };
            let sub = client.build_submission(tx, Participant::new(0)).unwrap();

            // Request 1 written, then receiver dropped before reply 1 arrives.
            let rx1 = client
                .enqueue_submit(Participant::new(0), sub.clone())
                .unwrap();
            while submit_seen.load(Ordering::SeqCst) < 1 {
                context.sleep(Duration::from_millis(5)).await;
            }
            drop(rx1);
            context.sleep(Duration::from_millis(10)).await;

            // Request 2 written for the same digest. Waiter 2 must see reply 2 (admitted).
            let rx2 = client.enqueue_submit(Participant::new(0), sub).unwrap();
            let got = rx2
                .await
                .expect("waiter 2 channel must stay open")
                .expect("no client error");
            assert_eq!(
                got,
                Ok(()),
                "waiter 2 received stale reply 1 (refused) instead of reply 2 (admitted)"
            );

            // Verify PendingSubmits caps in-flight entries at MAX_INFLIGHT_SUBMIT so a silent
            // validator cannot grow per-connection waiter state without bound.
            let mut bounded = PendingSubmits::default();
            let d = tx.digest();
            let mut held = Vec::with_capacity(MAX_INFLIGHT_SUBMIT);
            for _ in 0..MAX_INFLIGHT_SUBMIT {
                let (wtx, wrx) = oneshot::channel();
                assert!(bounded.try_push(d, wtx).is_ok());
                held.push(wrx);
            }
            let (extra_tx, _extra_rx) = oneshot::channel();
            assert!(bounded.try_push(d, extra_tx).is_err());
            assert_eq!(bounded.total, MAX_INFLIGHT_SUBMIT);
        });
    }

    #[test]
    fn client_carried_over_tx_switches_epoch_immediately_after_key_prune() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 17_700u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(147).start(move |context| async move {
            // Only 5 of 6 validators are reachable (v5 stays offline).
            let mut nodes = Vec::new();
            for i in 0..5usize {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("cprune_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let server_h = srv.start();
                nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
            }

            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.subscribe_views = false;
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) =
                Runner::with_store(context.child("client"), cfg, Some(store.clone()));
            let _rh = runner.start();
            while client.connected_count() < 5
                || client.choose_epoch() != Some(Epoch::zero())
                || (0..5u32).any(|i| client.key(Participant::new(i), Epoch::new(1)).is_none())
            {
                context.sleep(Duration::from_millis(10)).await;
            }

            let to = Account::from_bytes([37u8; 32]);
            let tx_ep0 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let tx_ep1 = Transaction {
                account: user_acct,
                epoch: Epoch::new(1),
                nonce: 0,
                to,
                amount: 10,
            };
            let t0 = context.current();
            let c_sub = client.clone();
            let sub_h = context.child("sub").spawn(move |_| async move {
                c_sub
                    .submit_until_applied(
                        to,
                        0,
                        10,
                        Duration::from_millis(200),
                        Duration::from_secs(3),
                    )
                    .await
            });

            // Wait for attempt 1 (epoch 0) to be admitted by a reachable validator.
            while !nodes.iter().any(|v| v.pool.contains(&tx_ep0.digest())) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Advance v1..v4 to epoch 1 and v0 to epoch 2: v0 prunes its epoch 0 key
            // (leaving only 4 keys < 4f + 1 for epoch 0), while epoch 1 retains all 5 keys
            // and choose_epoch() == Some(Epoch(1)) (< 2 so epoch 0 is not yet "expired").
            for node in &nodes[1..] {
                assert!(node.checker.raise(Epoch::new(1)).await.unwrap());
                node.server.epoch_changed(Epoch::new(1));
            }
            assert!(nodes[0].checker.raise(Epoch::new(2)).await.unwrap());
            nodes[0].server.epoch_changed(Epoch::new(2));
            while client.choose_epoch() != Some(Epoch::new(1))
                || client.key(Participant::new(0), Epoch::zero()).is_some()
            {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Publish tx_ep1 as soon as attempt 2 switches to epoch 1 and reaches a pool.
            let pools: Vec<SharedPool> = nodes.iter().map(|v| v.pool.clone()).collect();
            let store1 = store.clone();
            let sks1 = val_sks.clone();
            context.child("pub_ep1").spawn(move |c| async move {
                while !pools.iter().any(|p| p.contains(&tx_ep1.digest())) {
                    c.sleep(Duration::from_millis(10)).await;
                }
                publish_record(&store1, &sks1, &[0, 1], 1, vec![(tx_ep1, true)]).await;
            });

            let got = sub_h
                .await
                .unwrap()
                .expect("client must switch to usable epoch 1 instead of blocking until deadline");
            let elapsed = context.current().duration_since(t0).unwrap();
            assert_eq!(got, tx_ep1);
            assert!(
                elapsed < Duration::from_secs(2),
                "client stalled for {elapsed:?} instead of switching to epoch 1 immediately"
            );
        });
    }

    #[test]
    fn client_dropped_tx_not_erased_by_epoch_not_open_and_refusals() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let base_port = 17_800u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(148).start(move |context| async move {
            // Custom v1 (targeted on attempt 2 alongside v4 when subscribe_views=false):
            // delivers keys and nonce=0, holds attempt 2's Submit until the test publishes
            // Dropped, then replies EpochNotOpen.
            let v1_sk = val_sks[1].clone();
            let max_msg =
                Request::max_encode_size(n, tag_bits).max(Response::MAX_ENCODE_SIZE) as u32;
            let mut listener = context.bind(addr(base_port + 1)).await.unwrap();
            let v1_saw_submit = Arc::new(AtomicBool::new(false));
            let v1_release = Arc::new(AtomicBool::new(false));
            let saw_srv = Arc::clone(&v1_saw_submit);
            let rel_srv = Arc::clone(&v1_release);
            let _v1_h = context.child("byz_v1").spawn(move |sctx| async move {
                let upgrader = build_upgrader(
                    v1_sk,
                    DEFAULT_SYNCHRONY_BOUND,
                    DEFAULT_MAX_HANDSHAKE_AGE,
                    DEFAULT_HANDSHAKE_TIMEOUT,
                );
                let (_, sink, stream) = listener.accept().await.unwrap();
                let (_, _, mut tx, mut rx) = upgrader
                    .listen(
                        sctx.child("hs"),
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
                while let Ok(bufs) = rx.recv().await {
                    let raw = bufs.coalesce();
                    let req = Request::decode_cfg(Copying(raw.as_ref()), &(n, tag_bits)).unwrap();
                    match req {
                        Request::Online { epoch } => {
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
                        Request::Views => {
                            tx.send(Response::View { view: View::new(1) }.encode())
                                .await
                                .unwrap();
                        }
                        Request::Submit(sub) => {
                            saw_srv.store(true, Ordering::SeqCst);
                            while !rel_srv.load(Ordering::SeqCst) {
                                sctx.sleep(Duration::from_millis(5)).await;
                            }
                            tx.send(
                                Response::Submitted {
                                    digest: sub.transaction.digest(),
                                    result: Err(Rejection::EpochNotOpen),
                                }
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::Account => {
                            tx.send(
                                Response::Account(Some(AccountState {
                                    balance: 1000,
                                    nonce: 0,
                                    bitmap: 0,
                                }))
                                .encode(),
                            )
                            .await
                            .unwrap();
                        }
                        Request::SubmitBatch(_) => {}
                    }
                }
            });

            let mut nodes: HashMap<usize, ValidatorNode> = HashMap::new();
            for i in 0..n {
                if i == 1 {
                    continue;
                }
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("cdrop_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let server_h = srv.start();
                nodes.insert(
                    i,
                    ValidatorNode {
                        checker: checker_mb,
                        server: server_mb,
                        pool,
                        checker_h,
                        server_h,
                    },
                );
            }

            // Fill v2, v4, v5 pools so attempt 2 ({1, 4}) gets EpochNotOpen + PoolFull
            // and later attempts also get PoolFull.
            let to = Account::from_bytes([38u8; 32]);
            let mut dummy_tags = Tags::new(tag_bits);
            for _ in 0..n {
                dummy_tags.push(&Tag::zero());
            }
            let fill_pool = |pool: &SharedPool| {
                for k in 0..16u64 {
                    pool.insert(Submission {
                        transaction: Transaction {
                            account: user_acct,
                            epoch: Epoch::zero(),
                            nonce: 600 + k,
                            to,
                            amount: 1,
                        },
                        tags: dummy_tags.clone(),
                    });
                }
            };
            for &i in &[2usize, 4, 5] {
                fill_pool(&nodes[&i].pool);
            }

            let store = MemoryStore::new();
            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.subscribe_views = false;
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
                to,
                amount: 10,
            };
            let t0 = context.current();
            let c_sub = client.clone();
            let sub_h = context.child("sub").spawn(move |_| async move {
                c_sub
                    .submit_until_applied(
                        to,
                        0,
                        10,
                        Duration::from_millis(200),
                        Duration::from_secs(5),
                    )
                    .await
            });

            // Wait for attempt 1 ({0, 3}) to admit tx, then fill v0 and v3 pools too.
            while !nodes[&0].pool.contains(&tx.digest()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            fill_pool(&nodes[&0].pool);
            fill_pool(&nodes[&3].pool);

            // Wait for attempt 2 to reach v1, publish Dropped for attempt 1's tx, then release
            // v1's EpochNotOpen reply.
            while !v1_saw_submit.load(Ordering::SeqCst) {
                context.sleep(Duration::from_millis(5)).await;
            }
            publish_record(&store, &val_sks, &[0, 2], 1, vec![(tx, false)]).await;
            while !client.is_dropped_observed(&tx) {
                context.sleep(Duration::from_millis(5)).await;
            }
            v1_release.store(true, Ordering::SeqCst);

            let err = sub_h
                .await
                .unwrap()
                .expect_err("dropped tx must not confirm");
            let elapsed = context.current().duration_since(t0).unwrap();
            assert!(
                matches!(
                    err,
                    ClientError::NotConfirmed {
                        transaction,
                        observed_dropped: true,
                        ..
                    } if transaction == tx
                ),
                "expected NotConfirmed with observed_dropped=true, got {err:?}"
            );
            assert!(
                elapsed < Duration::from_secs(3),
                "expected early exit via dropped path, stalled for {elapsed:?}"
            );
            assert!(
                client.is_dropped_observed(&tx),
                "dropped observation must remain set after call"
            );
        });
    }

    #[test]
    fn client_confirms_out_of_order_nonce_via_account_bitmap_without_store() {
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
        let base_port = 17_900u16;
        let (val_sks, validators) = sorted_committee(n, base_port, &mut rng);
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());

        deterministic::Runner::seeded(149).start(move |context| async move {
            let mut nodes = Vec::new();
            let mut states = Vec::new();
            for i in 0..n {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("cbit_{i}"), Binding::None, tag_bits),
                )
                .await;
                let checker_h = checker.start();
                let pool = SharedPool::new(16, 64);
                let cfg = ServerConfig::default_with(
                    addr(base_port + i as u16),
                    Participant::new(i as u32),
                    n,
                    tag_bits,
                    val_sks[i].clone(),
                );
                let (srv, server_mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    cfg,
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let st = Arc::new(Mutex::new(AccountState {
                    balance: 100,
                    nonce: 0,
                    bitmap: 0,
                }));
                server_mb.set_account_reader(Arc::new(MutableReader(Arc::clone(&st))));
                let server_h = srv.start();
                nodes.push(ValidatorNode {
                    checker: checker_mb,
                    server: server_mb,
                    pool,
                    checker_h,
                    server_h,
                });
                states.push(st);
            }

            // No store: confirmation relies on f + 1 Request::Account replies with consumed(n).
            let mut cfg =
                Config::default_with(user_sk.clone(), validators.clone(), Binding::None, tag_bits);
            cfg.subscribe_views = false;
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) = Runner::new(context.child("client"), cfg);
            let _rh = runner.start();
            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Byzantine v0 lies only about nonce 2 (bit 1). Honest v1 and v2 (exact f + 1 = 2)
            // mark nonce 3 consumed (bit 2 at base 0). Base stays 0 across all validators.
            *states[0].lock() = AccountState {
                balance: 90,
                nonce: 0,
                bitmap: 1u64 << 1,
            };
            for st in &states[1..=2] {
                *st.lock() = AccountState {
                    balance: 90,
                    nonce: 0,
                    bitmap: 1u64 << 2,
                };
            }

            let to = Account::from_bytes([39u8; 32]);
            let tx2 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 2,
                to,
                amount: 10,
            };
            let tx3 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 3,
                to,
                amount: 10,
            };

            // Base is still 0: nonce 2 has 1 (Byzantine) claim, nonce 3 has exact f + 1 = 2.
            assert_eq!(client.query_account().await, Some(0));
            assert!(!client.is_applied(&tx2));
            assert!(client.is_applied(&tx3));

            // submit_until_applied for nonce 3 confirms via bitmap even though base is 0.
            let got = client
                .submit_until_applied(to, 3, 10, Duration::ZERO, Duration::from_millis(500))
                .await
                .expect("f + 1 bitmap claims must confirm out-of-order nonce 3");
            assert_eq!(got, tx3);
            assert_eq!(client.established_nonce(), Some(0));

            // Polling refresh loop: submit nonce 5 before any validator sets bit 4, then set
            // bit 4 on exact f + 1 = 2 validators while submit_until_applied is polling.
            let tx5 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 5,
                to,
                amount: 10,
            };
            assert!(!client.is_applied(&tx5));
            let s1 = Arc::clone(&states[1]);
            let s2 = Arc::clone(&states[2]);
            context.child("set_bit4").spawn(move |ctx| async move {
                ctx.sleep(Duration::from_millis(80)).await;
                s1.lock().bitmap |= 1u64 << 4;
                s2.lock().bitmap |= 1u64 << 4;
            });
            let got5 = client
                .submit_until_applied(to, 5, 10, Duration::from_millis(40), Duration::from_secs(2))
                .await
                .expect("polling refresh loop must confirm nonce 5 via bitmap");
            assert_eq!(got5, tx5);
            assert_eq!(client.established_nonce(), Some(0));

            // poll_after_dropped: with a store reporting tx6 Dropped, poll_after_dropped
            // refreshes account states and confirms tx6 once f + 1 validators set bit 5.
            let store = MemoryStore::new();
            let mut scfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            scfg.subscribe_views = false;
            scfg.reconnect_initial = Duration::from_millis(20);
            let (stream_client, stream_runner) =
                Runner::with_store(context.child("sclient"), scfg, Some(store.clone()));
            let _srh = stream_runner.start();
            while stream_client.connected_count() < n
                || stream_client.choose_epoch() != Some(Epoch::zero())
            {
                context.sleep(Duration::from_millis(10)).await;
            }
            let tx6 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 6,
                to,
                amount: 10,
            };
            let s1 = Arc::clone(&states[1]);
            let s2 = Arc::clone(&states[2]);
            let store_bg = store.clone();
            let sks_bg = val_sks.clone();
            context
                .child("drop_then_bit5")
                .spawn(move |ctx| async move {
                    ctx.sleep(Duration::from_millis(30)).await;
                    publish_record(&store_bg, &sks_bg, &[1, 2], 1, vec![(tx6, false)]).await;
                    ctx.sleep(Duration::from_millis(40)).await;
                    s1.lock().bitmap |= 1u64 << 5;
                    s2.lock().bitmap |= 1u64 << 5;
                });
            let got6 = stream_client
                .submit_until_applied(to, 6, 10, Duration::from_secs(5), Duration::from_secs(5))
                .await
                .expect("poll_after_dropped must confirm nonce 6 via bitmap");
            assert_eq!(got6, tx6);
            assert!(stream_client.is_dropped_observed(&tx6));
            assert_eq!(stream_client.established_nonce(), Some(0));
        });
    }

    #[test]
    fn client_submit_batch_roundtrip_and_until_applied() {
        let mut rng = test_rng();
        let n = 6usize;
        let tag_bits = 64u32;
        let mut val_sks: Vec<MlDsaPrivateKey<MlDsa65>> =
            (0..n).map(|_| MlDsaPrivateKey::random(&mut rng)).collect();
        val_sks.sort_by_key(|sk| sk.public_key());
        let user_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let user_acct = Account::from_public_key(&user_sk.public_key());
        let to = Account::from_bytes([77u8; 32]);

        deterministic::Runner::seeded(777).start(move |context| async move {
            struct MapReader(Arc<Mutex<AccountState>>);
            impl crate::session::server::AccountReader for MapReader {
                fn read_account(
                    &self,
                    _account: Account,
                ) -> std::pin::Pin<Box<dyn Future<Output = AccountState> + Send + '_>>
                {
                    let st = *self.0.lock();
                    Box::pin(async move { st })
                }
            }

            let mut validators = Vec::new();
            let mut states = Vec::new();
            let mut _nodes = Vec::new();
            for (i, sk) in val_sks.iter().enumerate() {
                let (checker, checker_mb) = Checker::init(
                    context.child("chk").with_attribute("i", i),
                    checker_cfg(&format!("cbatch_{i}"), Binding::None, tag_bits),
                )
                .await;
                let ch = checker.start();
                let pool = SharedPool::new(16, 64);
                let a = addr(29_500 + i as u16);
                let (srv, mb) = Server::init(
                    context.child("srv").with_attribute("i", i),
                    crate::session::server::Config::default_with(
                        a,
                        Participant::new(i as u32),
                        n,
                        tag_bits,
                        sk.clone(),
                    ),
                    checker_mb.clone(),
                    pool.clone(),
                )
                .await
                .unwrap();
                let st = Arc::new(Mutex::new(AccountState {
                    balance: 1000,
                    nonce: 0,
                    bitmap: 0,
                }));
                mb.set_account_reader(Arc::new(MapReader(Arc::clone(&st))));
                let sh = srv.start();
                validators.push(Validator {
                    index: Participant::new(i as u32),
                    key: sk.public_key(),
                    address: a,
                });
                states.push(st);
                _nodes.push((ch, sh, pool));
            }

            let mut cfg = Config::default_with(user_sk, validators, Binding::None, tag_bits);
            cfg.subscribe_views = false;
            cfg.reconnect_initial = Duration::from_millis(20);
            let (client, runner) = Runner::new(context.child("client"), cfg);
            let _rh = runner.start();
            while client.connected_count() < n || client.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Direct submit_batch with mixed valid and invalid submissions.
            let tx0 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 0,
                to,
                amount: 10,
            };
            let tx1 = Transaction {
                account: user_acct,
                epoch: Epoch::zero(),
                nonce: 1,
                to,
                amount: 20,
            };
            let sub0 = client.build_submission(tx0, Participant::new(0)).unwrap();
            let mut sub1_bad = client.build_submission(tx1, Participant::new(0)).unwrap();
            sub1_bad.tags = Tags::new(tag_bits);
            let batch_res = client
                .submit_batch(Participant::new(0), vec![sub0, sub1_bad])
                .await
                .unwrap();
            assert_eq!(batch_res, vec![Ok(()), Err(Rejection::BadTagCount)]);

            // submit_batch_until_applied confirms a multi-transfer batch once f + 1 validators
            // report all nonces consumed.
            let s1 = Arc::clone(&states[1]);
            let s2 = Arc::clone(&states[2]);
            context
                .child("advance_nonces")
                .spawn(move |ctx| async move {
                    ctx.sleep(Duration::from_millis(40)).await;
                    s1.lock().nonce = 5;
                    s2.lock().nonce = 5;
                });
            let transfers = vec![(to, 2, 10), (to, 3, 15), (to, 4, 25)];
            let applied = client
                .submit_batch_until_applied(
                    &transfers,
                    Duration::from_millis(30),
                    Duration::from_secs(2),
                )
                .await
                .expect("batch of 3 transfers must confirm via f + 1 account nonces");
            assert_eq!(applied.len(), 3);
            assert_eq!(applied[0].nonce, 2);
            assert_eq!(applied[1].nonce, 3);
            assert_eq!(applied[2].nonce, 4);
        });
    }
}

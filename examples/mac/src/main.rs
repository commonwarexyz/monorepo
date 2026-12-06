#![doc = include_str!("../README.md")]

use clap::{Args, Parser, Subcommand, ValueEnum};
use commonware_cryptography::{
    Signer as _,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
};
use commonware_mac::{
    publish::{BlockStream, ExowareStore, StreamConfig},
    session::{
        client::{
            ClientError, Config as ClientConfig, Runner as ClientRunner,
            Validator as ClientValidator,
        },
        wire::MAX_SUBMIT_BATCH,
    },
    tag::{Binding, LOG2_TRANSACTIONS, SECURITY_BITS, tag_bits},
    types::{Account, ValidatorKey},
    validator::{self, Config as ValidatorConfig, NetworkConfig, RECOMMENDED_STACK_SIZE},
};
use commonware_runtime::{
    Clock as _, Runner as _, Supervisor as _,
    buffer::paged::CacheRef,
    tokio::{self, telemetry::Logs},
};
use commonware_utils::{
    NZU16, NZUsize, Participant,
    ordered::{Map, Set},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    path::PathBuf,
    time::Duration,
};
use tracing::{Level, info, warn};

/// Seed offset separating demo user keys from demo validator keys.
///
/// Demo key derivation from integer indices is insecure and exists only so nodes and users find
/// one another without manual key distribution.
const USER_SEED_OFFSET: u64 = 1_000_000;

/// Per-block transaction limit configured by the demo binary.
const BINARY_MAX_TRANSACTIONS: usize = 64;

/// Default local Exoware simulator URL.
const DEFAULT_EXOWARE_URL: &str = "http://127.0.0.1:8080";

/// CLI tag binding option (chain parameter shared by validators and users).
#[derive(Clone, Copy, Debug, ValueEnum)]
enum TagBindingArg {
    /// Algorithm 1 unbound tags (default, allows submitting to upcoming leaders).
    None,
    /// Section 4 proposer-bound tags (single fixed target per submission).
    Proposer,
}

impl From<TagBindingArg> for Binding {
    fn from(arg: TagBindingArg) -> Self {
        match arg {
            TagBindingArg::None => Self::None,
            TagBindingArg::Proposer => Self::Proposer,
        }
    }
}

#[derive(Parser)]
struct Cli {
    /// Minimum trace level emitted by the process.
    #[arg(long, default_value_t = Level::INFO)]
    log_level: Level,

    /// Number of Tokio worker threads.
    #[arg(long, default_value_t = 3)]
    worker_threads: usize,

    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a local Exoware simulator for executed block publishing.
    Simulator(SimulatorArgs),
    /// Run one validator node.
    Validator(ValidatorArgs),
    /// Run a demo user client that comes online and submits transfers.
    User(UserArgs),
    /// Follow and print verified executed blocks from an Exoware store.
    Stream(StreamArgs),
}

/// Arguments for the simulator subcommand.
#[derive(Args)]
struct SimulatorArgs {
    /// Data directory for the local Exoware simulator.
    #[arg(long, default_value = "./data/exoware")]
    dir: PathBuf,

    /// TCP port to bind for the local Exoware simulator.
    #[arg(long, default_value_t = 8080)]
    port: u16,
}

/// Arguments for the validator subcommand.
///
/// Every validator derives its ML-DSA-65 key from --index, listens for peers on
/// p2p_base_port + index, and listens for user sessions on session_base_port + index.
/// Never derive keys from sequential seeds outside a demo.
#[derive(Args)]
struct ValidatorArgs {
    /// Validator position in 0..validators.
    #[arg(long)]
    index: u64,

    /// Number of validators in the committee (minimum 6 for N5f1).
    #[arg(long, default_value_t = 6)]
    validators: u64,

    /// Base TCP port for validator-to-validator p2p (p2p_base_port + index).
    #[arg(long, default_value_t = 3000)]
    p2p_base_port: u16,

    /// Base TCP port for user sessions (session_base_port + index).
    #[arg(long, default_value_t = 4000)]
    session_base_port: u16,

    /// Heights per MAC key epoch.
    #[arg(long, default_value = "100")]
    key_epoch_length: NonZeroU64,

    /// MAC tag binding mode (chain parameter: must match across validators and users).
    #[arg(long, value_enum, default_value_t = TagBindingArg::None)]
    tag_binding: TagBindingArg,

    /// Number of demo user accounts (0..funded_accounts) funded at genesis.
    #[arg(long, default_value_t = 4)]
    funded_accounts: u64,

    /// Initial balance seeded to each funded demo account at genesis.
    #[arg(long, default_value_t = 1_000_000)]
    genesis_balance: u64,

    /// Base directory for validator storage (<storage_dir>/mac-<index>).
    #[arg(long, default_value = "./data")]
    storage_dir: PathBuf,

    /// Exoware store URL for publishing executed blocks.
    #[arg(long, default_value = DEFAULT_EXOWARE_URL)]
    exoware_url: String,

    /// Optional API key for the Exoware store.
    #[arg(long)]
    exoware_api_key: Option<String>,
}

/// Arguments for the user subcommand.
///
/// Derives a demo ML-DSA-65 user key from --index, connects to all validators' session ports,
/// fetches MAC keys for open epochs, and submits transfers.
#[derive(Args)]
struct UserArgs {
    /// Sender demo user index (0..funded_accounts).
    #[arg(long)]
    index: u64,

    /// Recipient demo user index.
    #[arg(long, default_value_t = 1)]
    to: u64,

    /// Number of validators in the committee (minimum 6 for N5f1).
    #[arg(long, default_value_t = 6)]
    validators: u64,

    /// Base TCP port for user sessions (session_base_port + validator_index).
    #[arg(long, default_value_t = 4000)]
    session_base_port: u16,

    /// Transfer amount per transaction.
    #[arg(long, default_value_t = 10)]
    amount: u64,

    /// Number of transfers to submit (0 submits continuously).
    #[arg(long, default_value_t = 3)]
    count: u64,

    /// Starting nonce for the sender account.
    ///
    /// Nonces are issued sequentially from `start_nonce`. Pipelined callers must keep at most
    /// 64 nonces beyond the lowest unconfirmed nonce (nonces above `base + 64` settle Dropped).
    #[arg(long, default_value_t = 0)]
    start_nonce: u64,

    /// MAC tag binding mode (chain parameter: must match validators).
    #[arg(long, value_enum, default_value_t = TagBindingArg::None)]
    tag_binding: TagBindingArg,

    /// Number of upcoming leaders targeted per submission (defaults to 3 with unbound tags, 1 with proposer binding).
    #[arg(long)]
    fanout: Option<usize>,

    /// Optional starting proposer participant index (bypasses upcoming-leader targeting when set).
    #[arg(long)]
    proposer: Option<usize>,

    /// Timeout in milliseconds before resubmitting to another validator.
    #[arg(long, default_value_t = 5000)]
    resubmit_timeout_ms: u64,

    /// Overall deadline in milliseconds per transfer before reporting not confirmed.
    #[arg(long, default_value_t = 30000)]
    deadline_ms: u64,

    /// Number of transfers packed per session batch frame (1..=16).
    #[arg(long, default_value_t = 1)]
    batch_size: usize,

    /// Delay in milliseconds between consecutive transfers or batches.
    #[arg(long, default_value_t = 200)]
    interval_ms: u64,

    /// Exoware store URL for reading accepted executed blocks.
    #[arg(long, default_value = DEFAULT_EXOWARE_URL)]
    exoware_url: String,

    /// Optional API key for the Exoware store.
    #[arg(long)]
    exoware_api_key: Option<String>,
}

/// Arguments for the stream subcommand.
///
/// Opens no validator session and needs no user key. Reads signed executed block records from the
/// Exoware store, verifies f + 1 matching committee signatures per height, and prints each
/// accepted block.
#[derive(Args)]
struct StreamArgs {
    /// Exoware store URL to subscribe to.
    #[arg(long, default_value = DEFAULT_EXOWARE_URL)]
    exoware_url: String,

    /// Optional API key for the Exoware store.
    #[arg(long)]
    exoware_api_key: Option<String>,

    /// Number of validators in the committee (minimum 6 for N5f1).
    #[arg(long, default_value_t = 6)]
    validators: u64,

    /// Inclusive store sequence number to start replaying from (ignored when --live is set).
    #[arg(long, default_value_t = 1)]
    since: u64,

    /// Start live from new records instead of replaying from --since.
    #[arg(long)]
    live: bool,
}

fn port_addr(base: u16, index: u64) -> SocketAddr {
    let port = u16::try_from(index)
        .ok()
        .and_then(|offset| base.checked_add(offset))
        .expect("port must fit in u16");
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

fn validator_signer(index: u64) -> MlDsaPrivateKey<MlDsa65> {
    MlDsaPrivateKey::<MlDsa65>::from_seed(index)
}

fn user_signer(index: u64) -> MlDsaPrivateKey<MlDsa65> {
    MlDsaPrivateKey::<MlDsa65>::from_seed(USER_SEED_OFFSET + index)
}

fn build_committee(validators: u64) -> (Set<ValidatorKey>, Vec<(Participant, ValidatorKey, u64)>) {
    assert!(
        validators >= 6,
        "N5f1 committee requires at least 6 validators"
    );
    let mut entries: Vec<(ValidatorKey, u64)> = (0..validators)
        .map(|i| (validator_signer(i).public_key(), i))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let participants = Set::try_from(entries.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>())
        .expect("validator keys must be unique");
    let ordered = entries
        .into_iter()
        .enumerate()
        .map(|(pos, (key, idx))| {
            (
                Participant::new(u32::try_from(pos).expect("participant fits u32")),
                key,
                idx,
            )
        })
        .collect();
    (participants, ordered)
}

fn build_validator_committee(
    validators: u64,
    p2p_base_port: u16,
) -> (Set<ValidatorKey>, Map<ValidatorKey, SocketAddr>) {
    let (participants, ordered) = build_committee(validators);
    let raw: Vec<(ValidatorKey, SocketAddr)> = ordered
        .into_iter()
        .map(|(_, key, idx)| (key, port_addr(p2p_base_port, idx)))
        .collect();
    let peers = Map::try_from(raw).expect("validator keys must be unique");
    (participants, peers)
}

fn build_client_validators(validators: u64, session_base_port: u16) -> Vec<ClientValidator> {
    let (_, ordered) = build_committee(validators);
    ordered
        .into_iter()
        .map(|(index, key, idx)| ClientValidator {
            index,
            key,
            address: port_addr(session_base_port, idx),
        })
        .collect()
}

fn run_simulator(log_level: Level, worker_threads: usize, args: SimulatorArgs) {
    std::fs::create_dir_all(&args.dir).expect("failed to create simulator data directory");
    let rt_cfg = tokio::Config::new()
        .with_worker_threads(worker_threads)
        .with_catch_panics(false);

    tokio::Runner::new(rt_cfg).start(move |context| async move {
        tokio::telemetry::init(
            context.child("telemetry"),
            Logs {
                level: log_level,
                json: false,
            },
            None,
            None,
        );
        info!(dir = %args.dir.display(), port = args.port, "starting exoware simulator");
        exoware_simulator::server::run(
            &args.dir,
            args.port,
            exoware_simulator::server::DEFAULT_MAX_OPEN_FILES,
        )
        .await
        .expect("exoware simulator exited with error");
    });
}

fn run_validator(log_level: Level, worker_threads: usize, args: ValidatorArgs) {
    assert!(
        args.index < args.validators,
        "validator index must be less than validator count"
    );
    let n = u32::try_from(args.validators).expect("validators must fit in u32");
    let binding: Binding = args.tag_binding.into();
    let bits = tag_bits(n, SECURITY_BITS, LOG2_TRANSACTIONS, binding)
        .expect("committee size must support derived tag_bits");
    let (participants, peers) = build_validator_committee(args.validators, args.p2p_base_port);
    let signer = validator_signer(args.index);
    let me = signer.public_key();
    let participant = participants
        .position(&me)
        .expect("validator key must belong to committee");
    let genesis_balances: Vec<(Account, u64)> = (0..args.funded_accounts)
        .map(|j| {
            let acct = Account::from_public_key(&user_signer(j).public_key());
            (acct, args.genesis_balance)
        })
        .collect();

    let p2p_listen = port_addr(args.p2p_base_port, args.index);
    let session_addr = port_addr(args.session_base_port, args.index);
    let mut val_cfg = ValidatorConfig::default_with(
        signer,
        participants,
        format!("mac-{}", args.index),
        session_addr,
        binding,
        bits,
        BINARY_MAX_TRANSACTIONS,
        args.key_epoch_length,
        genesis_balances,
    );
    val_cfg.parallel_threads = std::num::NonZeroUsize::new(worker_threads);
    // Size real-node I/O buffers and page cache above test defaults to reduce disk syscalls.
    val_cfg.page_cache = CacheRef::new(NZU16!(4096), NZUsize!(256));
    val_cfg.write_buffer = NZUsize!(64 * 1024);
    val_cfg.replay_buffer = NZUsize!(64 * 1024);

    let rt_cfg = tokio::Config::new()
        .with_worker_threads(worker_threads)
        .with_thread_stack_size(RECOMMENDED_STACK_SIZE)
        .with_catch_panics(false)
        .with_storage_directory(args.storage_dir.join(format!("mac-{}", args.index)));

    tokio::Runner::new(rt_cfg).start(move |context| async move {
        tokio::telemetry::init(
            context.child("telemetry"),
            Logs {
                level: log_level,
                json: false,
            },
            None,
            None,
        );
        let store = ExowareStore::new(&args.exoware_url, args.exoware_api_key.as_deref())
            .expect("failed to build exoware store client");
        let net_cfg = NetworkConfig {
            validator: val_cfg.with_store(Some(store)),
            p2p_listen,
            peers,
        };
        info!(
            index = args.index,
            participant,
            %p2p_listen,
            %session_addr,
            exoware_url = %args.exoware_url,
            ?binding,
            tag_bits = bits,
            key_epoch_length = args.key_epoch_length.get(),
            "starting mac validator"
        );
        match validator::start_network(context.child("validator"), net_cfg).await {
            Ok(node) => {
                if let Err(error) = node.wait().await {
                    warn!(?error, "validator exited abnormally");
                }
            }
            Err(error) => {
                warn!(?error, "validator failed to start");
            }
        }
    });
}

fn run_user(log_level: Level, worker_threads: usize, args: UserArgs) {
    let n = u32::try_from(args.validators).expect("validators must fit in u32");
    let binding: Binding = args.tag_binding.into();
    let bits = tag_bits(n, SECURITY_BITS, LOG2_TRANSACTIONS, binding)
        .expect("committee size must support derived tag_bits");
    let client_validators = build_client_validators(args.validators, args.session_base_port);
    let signer = user_signer(args.index);
    let sender = Account::from_public_key(&signer.public_key());
    let recipient = Account::from_public_key(&user_signer(args.to).public_key());

    let rt_cfg = tokio::Config::new()
        .with_worker_threads(worker_threads)
        .with_thread_stack_size(RECOMMENDED_STACK_SIZE)
        .with_catch_panics(false);

    tokio::Runner::new(rt_cfg).start(move |context| async move {
        tokio::telemetry::init(
            context.child("telemetry"),
            Logs {
                level: log_level,
                json: false,
            },
            None,
            None,
        );
        let store = ExowareStore::new(&args.exoware_url, args.exoware_api_key.as_deref())
            .expect("failed to build exoware store client");
        let mut client_cfg =
            ClientConfig::default_with(signer, client_validators, binding, bits);
        client_cfg.max_transactions = BINARY_MAX_TRANSACTIONS;
        if let Some(fanout) = args.fanout {
            assert!(fanout >= 1, "--fanout must be >= 1");
            client_cfg.fanout = fanout;
        }
        let (client, runner) =
            ClientRunner::with_store(context.child("client"), client_cfg, Some(store));
        let runner_h = runner.start();

        info!(
            user = args.index,
            account = %sender,
            to_user = args.to,
            to_account = %recipient,
            validators = args.validators,
            exoware_url = %args.exoware_url,
            tag_bits = bits,
            "connecting to validators"
        );
        let epoch = loop {
            let wait = client.wait_for_state_change();
            if let Some(ep) = client.choose_epoch() {
                break ep;
            }
            wait.await;
        };
        info!(
            user = args.index,
            %epoch,
            connected = client.connected_count(),
            "user online"
        );

        assert!(
            (1..=MAX_SUBMIT_BATCH).contains(&args.batch_size),
            "--batch-size must be in 1..={MAX_SUBMIT_BATCH}"
        );
        let resubmit_timeout = Duration::from_millis(args.resubmit_timeout_ms);
        let deadline = Duration::from_millis(args.deadline_ms);
        let interval = Duration::from_millis(args.interval_ms);
        let mut sent = 0u64;
        let mut nonce = args.start_nonce;
        while args.count == 0 || sent < args.count {
            let this_batch = if args.count == 0 {
                args.batch_size
            } else {
                args.batch_size
                    .min(usize::try_from(args.count - sent).unwrap_or(usize::MAX))
            };
            let result = if this_batch == 1 {
                let single = match args.proposer {
                    Some(start_proposer) => {
                        client
                            .submit_until_applied_from(
                                start_proposer,
                                recipient,
                                nonce,
                                args.amount,
                                resubmit_timeout,
                                deadline,
                            )
                            .await
                    }
                    None => {
                        client
                            .submit_until_applied(
                                recipient,
                                nonce,
                                args.amount,
                                resubmit_timeout,
                                deadline,
                            )
                            .await
                    }
                };
                single.map(|tx| vec![tx])
            } else {
                let transfers: Vec<(Account, u64, u64)> = (0..this_batch)
                    .map(|offset| (recipient, nonce.saturating_add(offset as u64), args.amount))
                    .collect();
                match args.proposer {
                    Some(start_proposer) => {
                        client
                            .submit_batch_until_applied_from(
                                start_proposer,
                                &transfers,
                                resubmit_timeout,
                                deadline,
                            )
                            .await
                    }
                    None => {
                        client
                            .submit_batch_until_applied(&transfers, resubmit_timeout, deadline)
                            .await
                    }
                }
            };
            match result {
                Ok(txs) => {
                    for tx in &txs {
                        info!(
                            nonce = tx.nonce,
                            epoch = %tx.epoch,
                            amount = tx.amount,
                            to = %tx.to,
                            "transfer applied"
                        );
                    }
                    let applied = txs.len() as u64;
                    nonce = nonce.saturating_add(applied);
                    sent = sent.saturating_add(applied);
                }
                Err(ClientError::NotConfirmed {
                    transaction,
                    observed_dropped,
                    observed_nonce,
                }) => {
                    warn!(
                        nonce = transaction.nonce,
                        epoch = %transaction.epoch,
                        amount = transaction.amount,
                        observed_dropped,
                        ?observed_nonce,
                        "transfer not confirmed (observation only, stays valid until epoch expires or nonce is spent)"
                    );
                    break;
                }
                Err(error) => {
                    warn!(?error, nonce, "transfer stopped before confirmation");
                    break;
                }
            }
            if args.count == 0 || sent < args.count {
                context.sleep(interval).await;
            }
        }
        runner_h.abort();
        let _ = runner_h.await;
    });
}

fn run_stream(log_level: Level, worker_threads: usize, args: StreamArgs) {
    let (participants, _) = build_committee(args.validators);
    let start = if args.live { None } else { Some(args.since) };

    let rt_cfg = tokio::Config::new()
        .with_worker_threads(worker_threads)
        .with_catch_panics(false);

    tokio::Runner::new(rt_cfg).start(move |context| async move {
        tokio::telemetry::init(
            context.child("telemetry"),
            Logs {
                level: log_level,
                json: false,
            },
            None,
            None,
        );
        let store = ExowareStore::new(&args.exoware_url, args.exoware_api_key.as_deref())
            .expect("failed to build exoware store client");
        info!(
            exoware_url = %args.exoware_url,
            validators = args.validators,
            max_transactions = BINARY_MAX_TRANSACTIONS,
            ?start,
            "starting executed block stream"
        );
        let mut stream = BlockStream::new(
            store,
            context.child("stream"),
            participants,
            BINARY_MAX_TRANSACTIONS,
            start,
            StreamConfig::default(),
        );
        loop {
            match stream.next().await {
                Ok(block) => {
                    println!(
                        "height={} executed={} transactions={}",
                        block.height.get(),
                        block.executed,
                        block.transactions.len(),
                    );
                    for (tx, applied) in &block.transactions {
                        let outcome = if *applied { "applied" } else { "dropped" };
                        println!(
                            "  tx from={} to={} nonce={} amount={} epoch={} outcome={outcome}",
                            tx.account, tx.to, tx.nonce, tx.amount, tx.epoch,
                        );
                    }
                }
                Err(error) => {
                    warn!(?error, "block stream ended with error");
                    break;
                }
            }
        }
    });
}

fn main() {
    let Cli {
        log_level,
        worker_threads,
        command,
    } = Cli::parse();
    match command {
        Command::Simulator(args) => run_simulator(log_level, worker_threads, args),
        Command::Validator(args) => run_validator(log_level, worker_threads, args),
        Command::User(args) => run_user(log_level, worker_threads, args),
        Command::Stream(args) => run_stream(log_level, worker_threads, args),
    }
}

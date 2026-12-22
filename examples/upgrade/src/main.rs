#![doc = include_str!("../README.md")]

use clap::{Args, Parser, Subcommand};
use commonware_runtime::{
    Runner as _, Supervisor as _,
    tokio::{self, telemetry::Logs},
};
use commonware_upgrade::{
    config::{self, Plan},
    handshake::Connections,
    keys::{Keys, Network},
    validator,
};
use commonware_utils::NZUsize;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
};
use tracing::{Level, warn};

#[derive(Parser)]
struct Cli {
    /// Minimum trace level emitted by the node.
    #[arg(long, default_value_t = Level::INFO)]
    log_level: Level,

    /// Number of Tokio worker threads.
    #[arg(long, default_value_t = NZUsize!(3))]
    worker_threads: NonZeroUsize,

    /// Command to run.
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Validator(Validator),
}

/// Run one node of a local network.
///
/// The node at position `index` derives its keys from `index` and listens on
/// `base_port + index`, so every node finds every other with no setup. Never derive keys
/// this way outside a demo.
#[derive(Args)]
struct Validator {
    /// Position of this node in the network.
    #[arg(long)]
    index: u64,

    /// Number of nodes that vote. They take the first positions.
    #[arg(long, default_value_t = 4)]
    validators: u64,

    /// Number of nodes that follow the chain without voting. They take the next positions.
    #[arg(long, default_value_t = 1)]
    observers: u64,

    /// Port of the node at position zero.
    #[arg(long, default_value_t = 3000)]
    base_port: u16,

    /// Number of heights in an epoch. It must exceed one.
    #[arg(long, default_value = "40")]
    epoch_length: NonZeroU64,

    /// First epoch that runs ML-DSA cryptography and coding marshal.
    #[arg(long, default_value = "2")]
    ml_dsa_epoch: NonZeroU64,

    /// First epoch that runs FN-DSA cryptography. It must exceed `ml_dsa_epoch`.
    #[arg(long, default_value = "6")]
    fn_dsa_epoch: NonZeroU64,

    /// First epoch in which every node uses its second FN-DSA key. It must exceed
    /// `fn_dsa_epoch`.
    #[arg(long, default_value = "10")]
    rekeyed_epoch: NonZeroU64,

    /// First epoch that runs handshakes over ML-KEM-1024. It must exceed `rekeyed_epoch`.
    #[arg(long, default_value = "14")]
    ml_kem_1024_epoch: NonZeroU64,

    /// First epoch with SLH-DSA identities, WOTS+C votes and signed plaintext records.
    /// Set this on every node to an epoch after `ml_kem_1024_epoch`.
    #[arg(long, requires = "run_id")]
    wots_c_epoch: Option<NonZeroU64>,

    /// Shared WOTS+C run id. Pick a fresh value for each new chain and keep it on restart.
    #[arg(long, requires = "wots_c_epoch")]
    run_id: Option<u64>,

    /// Directory that holds the storage of every node.
    #[arg(long, default_value = "./data")]
    storage_dir: PathBuf,
}

impl Validator {
    /// Returns the address of the node at position `index`.
    fn address(&self, index: u64) -> SocketAddr {
        let port = u16::try_from(index)
            .ok()
            .and_then(|index| self.base_port.checked_add(index))
            .expect("port of every node must fit in u16");
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    /// Returns what this node runs with.
    fn config(&self) -> validator::Config {
        let mut plan = Plan::new(
            self.epoch_length,
            [
                self.ml_dsa_epoch.get(),
                self.fn_dsa_epoch.get(),
                self.rekeyed_epoch.get(),
                self.ml_kem_1024_epoch.get(),
            ],
        );
        if let (Some(epoch), Some(run)) = (self.wots_c_epoch, self.run_id) {
            plan = plan.with_wots_c(epoch.get(), run);
        }
        validator::Config {
            keys: Keys::from_seed(self.index),
            network: Network::from_seeds(plan, self.validators, self.observers, |index| {
                self.address(index)
            }),
            listen: self.address(self.index),
            connections: Connections::default(),
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let Command::Validator(args) = cli.command;
    assert!(
        u16::try_from(args.validators).is_ok_and(config::supports_validators),
        "validators must be at least 4 and fit the Reed-Solomon coder of the coding marshal"
    );
    assert!(
        args.index < args.validators + args.observers,
        "index must name a node of the network"
    );

    // Build the plan and the keys before the runtime starts, so a plan that is not valid stops
    // the node here.
    let node = args.config();

    // Each node keeps its storage in a directory of its own.
    let config = tokio::Config::new()
        .with_worker_threads(cli.worker_threads)
        .with_catch_panics(false)
        .with_storage_directory(args.storage_dir.join(format!("node-{}", args.index)));
    tokio::Runner::new(config).start(|context| async move {
        tokio::telemetry::init(
            context.child("telemetry"),
            Logs {
                level: cli.log_level,
                json: false,
            },
            None,
            None,
        );

        // Run the node until one of its actors stops.
        let (handle, _started) = validator::start(context.child("validator"), node);
        if let Err(error) = handle.await {
            warn!(?error, "node failed");
        }
    });
}

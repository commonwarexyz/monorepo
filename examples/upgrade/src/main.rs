#![doc = include_str!("../README.md")]

use clap::{Args, Parser, Subcommand};
use commonware_consensus::types::Epoch;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    tokio::{self, telemetry::Logs},
};
use commonware_upgrade::{
    config::Plan,
    handshake::Connections,
    keys::{Keys, Network},
    validator,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    path::PathBuf,
};
use tracing::{Level, warn};

#[derive(Parser)]
struct Cli {
    /// Minimum trace level emitted by the node.
    #[arg(long, default_value_t = Level::INFO)]
    log_level: Level,

    /// Number of Tokio worker threads.
    #[arg(long, default_value_t = 3)]
    worker_threads: usize,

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

    /// First epoch that runs post-quantum cryptography and coding marshal in fixed mode.
    #[arg(long, default_value = "2")]
    upgrade_epoch: NonZeroU64,

    /// Pick the cryptographic era (Classical, ML-DSA, FN-DSA) and marshal mode (standard, coding)
    /// dynamically at each epoch boundary from the finalized boundary block digest.
    #[arg(long, default_value_t = false)]
    random: bool,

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
        let plan = if self.random {
            Plan::random(self.epoch_length)
        } else {
            Plan::fixed(self.epoch_length, Epoch::new(self.upgrade_epoch.get()))
        };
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
        (4..=u64::from(u16::MAX)).contains(&args.validators),
        "validators must be between 4 and {}",
        u16::MAX
    );
    assert!(args.epoch_length.get() > 1, "epoch length must exceed one");
    assert!(
        args.index < args.validators + args.observers,
        "index must name a node of the network"
    );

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
        let (node, _started) = validator::start(context.child("validator"), args.config());
        if let Err(error) = node.await {
            warn!(?error, "node failed");
        }
    });
}

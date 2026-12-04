//! `commonware-evm-deploy`: deployment bundle generator for local clusters and
//! remote AWS `commonware-deployer` fleets (modeled on Constantinople's `bin/deploy`).

use clap::{Args, Parser, Subcommand};
use commonware_evm::{
    deploy::{ClusterSpec, LocalSpec, RemoteSpec, generate_local_bundle, generate_remote_bundle},
    types::{DEFAULT_BLOCKS_PER_EPOCH, DEFAULT_CHAIN_ID, DEFAULT_TERM_LENGTH},
};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "commonware-evm-deploy",
    about = "Generate local and commonware-deployer remote bundles for commonware-evm"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a local or remote deployment bundle.
    Generate(GenerateArgs),
}

#[derive(Args)]
struct GenerateArgs {
    /// Number of primary consensus validators (minimum 4).
    #[arg(long, default_value_t = 4)]
    validators: usize,
    /// Include a non-voting Secondary Indexer node (Constantinople pattern).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    indexer: bool,
    /// Include the standalone Exoware-backed Ethereum JSON-RPC 2.0 server.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    rpc: bool,
    /// External production Exoware Store URL. When omitted, provisions an exoware-simulator instance.
    #[arg(long)]
    exoware_url: Option<String>,
    /// Optional bearer API key for an authenticated production Exoware Store endpoint.
    #[arg(long)]
    exoware_api_key: Option<String>,
    /// Deterministic key-generation seed.
    #[arg(long, default_value_t = 42)]
    seed: u64,
    /// Chain ID.
    #[arg(long, default_value_t = DEFAULT_CHAIN_ID)]
    chain_id: u64,
    /// Blocks per consensus epoch.
    #[arg(long, default_value_t = DEFAULT_BLOCKS_PER_EPOCH.get())]
    blocks_per_epoch: u64,
    /// Stable-leader term length in Simplex views (~36,000 = ~1 hour at ~100 ms/block).
    #[arg(long, default_value_t = DEFAULT_TERM_LENGTH.get() as u32)]
    leader_term_views: u32,
    /// Tokio runtime worker threads per node.
    #[arg(long, default_value_t = 4)]
    worker_threads: usize,
    /// Rayon parallel EVM execution threads per validator/indexer.
    #[arg(long, default_value_t = 4)]
    rayon_threads: usize,
    /// Output directory for generated configs, dashboard, and deployer config.yaml.
    #[arg(long, default_value = "./deploy")]
    output_dir: PathBuf,
    #[command(subcommand)]
    target: Target,
}

#[derive(Subcommand)]
enum Target {
    /// Generate a local loopback cluster bundle with peers.yaml and an mprocs command.
    Local {
        #[arg(long, default_value_t = 3000)]
        base_port: u16,
        #[arg(long, default_value_t = 8080)]
        base_http_port: u16,
        #[arg(long, default_value_t = 9090)]
        base_metrics_port: u16,
        #[arg(long, default_value_t = 8090)]
        exoware_port: u16,
        #[arg(long, default_value_t = 8545)]
        rpc_port: u16,
    },
    /// Generate an AWS commonware-deployer config.yaml, per-instance configs, and Grafana dashboard.json.
    Remote(Box<RemoteArgs>),
}

#[derive(Args)]
struct RemoteArgs {
    /// Unique deployment tag (defaults to a random UUID v4).
    #[arg(long)]
    tag: Option<String>,
    /// Comma-separated AWS regions for validator placement.
    #[arg(long, value_delimiter = ',', default_values_t = vec!["us-east-1".to_string(), "us-west-2".to_string()])]
    regions: Vec<String>,
    /// EC2 instance type for validators, indexer, exoware, and RPC.
    #[arg(long, default_value = "c8g.2xlarge")]
    instance_type: String,
    /// Root EBS volume size (GB) for binary instances.
    #[arg(long, default_value_t = 75)]
    storage_size: i32,
    /// EBS storage class for binary instances.
    #[arg(long, default_value = "gp3")]
    storage_class: String,
    /// EC2 instance type for the Prometheus/Loki/Tempo/Grafana monitoring host.
    #[arg(long, default_value = "c8g.xlarge")]
    monitoring_instance_type: String,
    /// Root EBS volume size (GB) for the monitoring instance.
    #[arg(long, default_value_t = 100)]
    monitoring_storage_size: i32,
    /// EBS storage class for the monitoring instance.
    #[arg(long, default_value = "gp3")]
    monitoring_storage_class: String,
    /// Path to the cross-compiled commonware-evm Linux binary relative to config.yaml.
    #[arg(long, default_value = "./commonware-evm")]
    binary: String,
    /// CIDR allowed to reach validator mempool HTTP (8080) and Exoware simulator (8090).
    /// Defaults to 0.0.0.0/0 because commonware-deployer connects instances via public IPs
    /// in hosts.yaml without binary-to-binary VPC peering; tighten when using private VPCs.
    #[arg(long, default_value = "0.0.0.0/0")]
    http_cidr: String,
    /// CIDR allowed to reach the standalone Ethereum JSON-RPC port (8545).
    #[arg(long, default_value = "0.0.0.0/0")]
    rpc_cidr: String,
    /// Enable continuous Pyroscope CPU profiling on deployed instances.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    profiling: bool,
    /// Optional path to a custom Grafana dashboard.json (defaults to bundled dashboard).
    #[arg(long)]
    dashboard: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Generate(args) => {
            let spec = ClusterSpec {
                validators: args.validators,
                include_indexer: args.indexer,
                include_rpc: args.rpc,
                external_exoware_url: args.exoware_url,
                exoware_api_key: args.exoware_api_key,
                seed: args.seed,
                chain_id: args.chain_id,
                blocks_per_epoch: args.blocks_per_epoch,
                leader_term_views: args.leader_term_views,
                block_gas_limit: commonware_evm::types::DEFAULT_BLOCK_GAS_LIMIT,
                worker_threads: args.worker_threads,
                rayon_threads: args.rayon_threads,
                output_dir: args.output_dir,
            };
            match args.target {
                Target::Local {
                    base_port,
                    base_http_port,
                    base_metrics_port,
                    exoware_port,
                    rpc_port,
                } => {
                    let bundle = generate_local_bundle(
                        &spec,
                        &LocalSpec {
                            base_p2p_port: base_port,
                            base_http_port,
                            base_metrics_port,
                            exoware_port,
                            rpc_port,
                        },
                    )?;
                    println!("Generated local bundle in {}", bundle.output_dir.display());
                    println!("  Admin address:        {}", bundle.admin_address);
                    println!(
                        "  Consensus + P2P + EL: Falcon-512 + ML-KEM-768 ({} validators)",
                        bundle.validator_count
                    );
                    println!("  Config files:         {}", bundle.config_files.len());
                    if let Some(cmd) = bundle.mprocs_command {
                        println!("\nStart the local cluster with:\n  {cmd}");
                    }
                }
                Target::Remote(remote) => {
                    let RemoteArgs {
                        tag,
                        regions,
                        instance_type,
                        storage_size,
                        storage_class,
                        monitoring_instance_type,
                        monitoring_storage_size,
                        monitoring_storage_class,
                        binary,
                        http_cidr,
                        rpc_cidr,
                        profiling,
                        dashboard,
                    } = *remote;
                    let tag = tag.unwrap_or_else(|| format!("evm-{}", Uuid::new_v4().simple()));
                    let bundle = generate_remote_bundle(
                        &spec,
                        &RemoteSpec {
                            tag: tag.clone(),
                            regions,
                            instance_type,
                            storage_size,
                            storage_class,
                            monitoring_instance_type,
                            monitoring_storage_size,
                            monitoring_storage_class,
                            binary_path: binary,
                            http_cidr,
                            rpc_cidr,
                            profiling,
                            dashboard_source: dashboard,
                        },
                    )?;
                    println!(
                        "Generated commonware-deployer bundle in {}",
                        bundle.output_dir.display()
                    );
                    println!("  Deployment tag:       {tag}");
                    println!("  Admin address:        {}", bundle.admin_address);
                    println!(
                        "  Consensus + P2P + EL: Falcon-512 + ML-KEM-768 ({} validators)",
                        bundle.validator_count
                    );
                    if let Some(cfg) = bundle.deployer_config_path {
                        println!("  Deployer config:      {}", cfg.display());
                        println!(
                            "\nDeploy to AWS with:\n  cd {} && deployer aws create --config config.yaml",
                            bundle.output_dir.display()
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

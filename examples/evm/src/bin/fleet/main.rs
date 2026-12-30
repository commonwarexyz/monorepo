//! Stable-leader experiment for commonware-deployer. Each deployment uses
//! fresh signing keys and a new storage directory on every validator.

mod config;
mod load;
mod workload;

use alloy_primitives::{B256, U256, hex};
use clap::{Parser, Subcommand};
use commonware_allocator::mimalloc::{Config, MiMalloc};
use commonware_codec::{Copying, DecodeExt as _};
use commonware_consensus::types::Epoch;
use commonware_cryptography::Signer as _;
use commonware_deployer::aws::Hosts;
use commonware_evm::{
    ChannelSink, EvmConfig, EvmNode, GenesisAccount, NetworkLimits, OrchestratorConfig,
    OutboxEvent, ValidatorNetwork, WotsCPreset,
    consensus::wots::{self, Identity, IdentityKey},
    lookup_peers,
    rules::{AdminValidatorPolicy, PEER_HISTORY, ValidatorPeer, aa::wots::Witness},
    state::PreloadedDb,
    types::P2P_NAMESPACE,
};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    authenticated::{self, lookup},
};
use commonware_parallel::{Rayon, Strategy as _};
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Spawner as _, Strategizer as _, Supervisor as _,
    buffer::paged::CacheRef,
    tokio::{
        self as runtime,
        telemetry::{self, Logs},
    },
};
use commonware_utils::{NZDuration, NZU16, NZU32, NZUsize, ordered::Map};
use config::{Generate, LEADER, PORT, Settings, secret};
use load::Load;
use std::{
    collections::BTreeSet,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracing::info;

#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc::new(Config::DEFAULT);

const READY: u64 = 7;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(long, requires = "hosts")]
    config: Option<PathBuf>,
    #[arg(long, requires = "config")]
    hosts: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Write a deployer manifest and private per-host configurations.
    Generate(Generate),
}

fn main() {
    let args = Args::parse();
    if let Some(Command::Generate(spec)) = args.command {
        spec.write();
        return;
    }

    // Never start a second signing process from the same disposable deployment.
    let path = args.config.expect("--config is required");
    let settings: Settings = serde_yaml::from_slice(&fs::read(&path).unwrap()).unwrap();
    let hosts: Hosts = serde_yaml::from_slice(&fs::read(args.hosts.unwrap()).unwrap()).unwrap();
    let storage = path.parent().unwrap().join(format!("evm-{}", settings.tag));
    fs::create_dir(&storage).expect("run already started, generate fresh keys");
    let config = runtime::Config::new()
        .with_storage_directory(storage)
        .with_worker_threads(NZUsize!(4));
    runtime::Runner::new(config).start(|ctx| run(ctx, settings, hosts));
}

async fn run(ctx: runtime::Context, settings: Settings, hosts: Hosts) {
    telemetry::init(
        ctx.child("telemetry"),
        Logs {
            level: tracing::Level::INFO,
            json: true,
        },
        Some((Ipv4Addr::UNSPECIFIED, 9090).into()),
        None,
    );
    let strategy: Rayon = ctx.strategy(NZUsize!(settings.workers));
    let signer =
        IdentityKey::decode(Copying(&hex::decode(&settings.key).unwrap())).expect("identity");
    let name = signer.public_key();
    let schedule = settings.schedule();
    let names = schedule[0].keys().clone();
    let leader = names.get(LEADER).unwrap().clone();
    let index = names.position(&name).expect("validator name");
    let preset = WotsCPreset::new(name.clone(), Some(&secret(&settings.votes)), schedule)
        .expect("matching validator schedule");

    // A single stable term spans every successful view of each real epoch.
    let wallets = settings.addresses();
    let expected = wallets.len() * settings.rounds;
    let mut evm = EvmConfig {
        term_length: 10_000,
        blocks_per_epoch: wots::EPOCH_LENGTH,
        block_gas_limit: settings.block_gas_limit,
        state_gas_per_byte: settings.state_gas_per_byte,
        partition_prefix: settings.tag.clone(),
        genesis_alloc: wallets
            .iter()
            .map(|&address| {
                (
                    address,
                    GenesisAccount {
                        balance: U256::from(10u128.pow(23)),
                        ..Default::default()
                    },
                )
            })
            .collect(),
        ..Default::default()
    };
    let limits = commonware_evm::BlockLimits::new(evm.block_gas_limit).expect("block limits");
    assert_eq!(evm.genesis_alloc.len(), wallets.len());
    let mut check = settings
        .workload
        .install(&mut evm.genesis_alloc, wallets.len());
    info!(
        index,
        expected,
        workload = ?settings.workload,
        gas_limit = evm.block_gas_limit,
        state_gas_per_byte = evm.state_gas_per_byte,
        workers = settings.workers,
        page_cache_mib = settings.page_cache_mib.get(),
        "preparing"
    );
    let mut load = Load::prepare(
        &settings,
        &wallets,
        PreloadedDb::from_genesis_alloc(&evm.genesis_alloc, Default::default()),
        &strategy,
    );
    assert_eq!(load.is_some(), name == leader);

    // Authenticate the SAKE handshake with SLH-DSA and each SIPS direction with WOTS+C.
    let (transport, entry) = wots::transport(
        name.clone(),
        signer,
        Duration::from_secs(30),
        Duration::from_secs(60),
        strategy.clone(),
    );
    let addresses = settings
        .peers
        .iter()
        .map(|p| {
            let ip = hosts
                .hosts
                .iter()
                .find(|h| h.name == p.name)
                .expect("deployer host")
                .ip;
            let id = p.identity();
            (
                id.clone(),
                ValidatorPeer::symmetric(id, SocketAddr::new(ip, PORT)),
            )
        })
        .collect::<Vec<_>>();
    let peers = Map::try_from(addresses).unwrap();
    let limit = authenticated::peer_set_limit(names.iter(), &name);
    let sizes = NetworkLimits::new::<WotsCPreset>(names.len() as u32, limits)
        .expect("valid network budget");
    let mut config = lookup::Config::recommended(
        transport,
        P2P_NAMESPACE,
        (Ipv4Addr::UNSPECIFIED, PORT).into(),
        limit,
        sizes.max_message_size(),
        NZUsize!(1024),
    );
    config.tracked_peer_sets = NZUsize!(PEER_HISTORY);
    config.dial_frequency = NZDuration!(Duration::from_millis(100));
    config.peer_connection_cooldown = Duration::from_secs(8);
    let (mut network, oracle) = lookup::Network::new(ctx.child("peers"), config);
    let mut track = lookup_peers(oracle.clone(), entry);
    track(Epoch::zero(), &peers).expect("install peers for the readiness barrier");
    let staking = AdminValidatorPolicy::new(alloy_primitives::Address::ZERO, peers);
    let quota = Quota::per_second(NZU32!(100_000)).allow_burst(NZU32!(128));
    let channels = ValidatorNetwork::register(
        |id| {
            let max_size = sizes.channel(id);
            let capacity = std::num::NonZeroUsize::new((64 << 20) / max_size as usize)
                .unwrap_or(std::num::NonZeroUsize::MIN);
            network.register_bounded(id, quota, max_size, capacity)
        },
        oracle.clone(),
        oracle,
        Some(track),
    );
    let (mut tx, mut rx) = network.register_bounded(READY, quota, 5, limit);
    let _network = network.start();

    // A validator can reach every peer while two of those peers are still dialing.
    // Start the view timer only after every validator has seen the full committee.
    let connected = Arc::new(AtomicBool::new(false));
    let announced = connected.clone();
    let beacon = ctx.child("ready").spawn(move |ctx| async move {
        loop {
            let status = if announced.load(Ordering::Relaxed) {
                b"ready"
            } else {
                b"hello"
            };
            tx.send(Recipients::All, status.as_slice(), false);
            ctx.sleep(Duration::from_millis(250)).await;
        }
    });
    let mut seen = BTreeSet::new();
    let mut ready = BTreeSet::<Identity>::new();
    info!(index, "waiting for authenticated peers");
    while ready.len() + 1 < names.len() {
        let (sender, status) = rx.recv().await.expect("readiness channel");
        if sender == name || names.position(&sender).is_none() {
            continue;
        }
        if !matches!(status.as_ref(), b"hello" | b"ready") {
            continue;
        }
        seen.insert(sender.clone());
        if seen.len() + 1 == names.len() {
            connected.store(true, Ordering::Relaxed);
        }
        if status.as_ref() == b"ready" {
            ready.insert(sender);
        }
    }
    // Let slower replicas hear the final announcement before dropping this channel.
    ctx.sleep(Duration::from_secs(1)).await;
    beacon.abort();
    info!(index, peers = ready.len(), "connected");

    let (sink, mut blocks) = ChannelSink::new();
    let options = OrchestratorConfig {
        rotate_epoch_leader: false,
        leader_timeout: Duration::from_secs(4),
        certification_timeout: Duration::from_secs(5),
        optimistic_views: 3,
        ..Default::default()
    };
    let page_size = NZU16!(4096);
    let pages_per_mib = (1 << 20) / usize::from(page_size.get());
    let pages = usize::from(settings.page_cache_mib.get()) * pages_per_mib;
    let cache = CacheRef::new(page_size, NZUsize!(pages));
    let (node, _driver) = EvmNode::builder(evm, preset, staking, strategy.clone())
        .with_sink(sink)
        .start(ctx.child("validator"), cache, channels, options)
        .await
        .expect("validator start");
    let pool = node.mempool();
    let start = Instant::now();
    if let Some(load) = &mut load {
        info!(index, time_us = now_us(), "submitting");
        load.start(&pool, &strategy);
    }

    // Only contiguous, successful, applied transactions count. Every replica records
    // the same height and hash so the collector can use the last observed finality.
    let mut total = 0;
    let mut height = 0;
    let mut previous: Option<B256> = None;
    while total < expected {
        let Some(OutboxEvent::Block(block)) = blocks.recv().await else {
            panic!("non-contiguous delivery");
        };
        let elapsed_us = start.elapsed().as_micros() as u64;
        let time_us = now_us();
        height += 1;
        assert_eq!(block.number(), height);
        assert!(previous.is_none_or(|hash| block.header.parent_hash == hash));
        assert!(block.header.block_access_list_hash.is_none());
        previous = Some(block.hash);
        assert_eq!(&block.leader[..], leader.as_ref());
        assert_eq!(block.receipts.len(), block.transactions.len());
        assert!(block.receipts.iter().all(|r| r.tx_type == 0x7a && r.status));
        // Replenishment uses the applied view while the workload checks the
        // same block. Report it only after both paths agree.
        let (fills, (openings, bytes)) = strategy.join(
            || {
                let fills = check.applied(&block);
                if let Some(load) = &mut load {
                    load.advance(&pool, &strategy, &block);
                }
                fills
            },
            || {
                strategy.fold(
                    block.transactions.iter().zip(&block.senders),
                    || (0usize, 0usize),
                    |(openings, bytes), (raw, sender)| {
                        let tx = commonware_evm::rules::TxAaNative::decode_2718(raw).unwrap();
                        assert_eq!(tx.sender, *sender);
                        assert_eq!(tx.nonce_key, 0);
                        assert_eq!(tx.signers.len(), 1);
                        let proof =
                            Witness::parse(&tx.signers[0].signature).expect("WOTS+C payment");
                        assert_eq!(proof.cursor(), tx.nonce);
                        assert_eq!(tx.value, settings.workload.amount());
                        (
                            openings + usize::from(!tx.bootstrap_spec.is_empty()),
                            bytes + raw.len(),
                        )
                    },
                    |a, b| (a.0 + b.0, a.1 + b.1),
                )
            },
        );
        let count = block.transactions.len();
        total += count;
        assert!(total <= expected);
        info!(index, height, epoch = block.epoch, view = block.view, elapsed_us, time_us,
            count, total, openings, fills, bytes,
            encoded = block.encoded_bytes, gas = block.header.gas_used,
            hash = %block.hash, state = %block.header.state_root, next = block.voting_commitment.is_some(), "applied");
    }
    assert!(load.as_ref().is_none_or(Load::drained));
    check.finish(total);
    info!(index, height, total, "complete");
    futures::future::pending::<()>().await;
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}
